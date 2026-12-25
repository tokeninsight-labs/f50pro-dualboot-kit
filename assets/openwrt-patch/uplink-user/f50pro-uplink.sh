#!/bin/sh
# f50pro-uplink.sh — 海外网络链路控制器
#
# 职责（唯一权威）：
#   * 维护 enabled 开关（用户可切，持久化）
#   * 驱动隧道连接（l2tp），维护状态机 down/connecting/up/error
#   * 管理默认路由：up → 走隧道；enabled 但未 up → blackhole（断网）；disabled → 直连 WAN
#   * 状态机是 kill-switch 的唯一实现点（掉线即断网）
#
# 约定：
#   * 所有外部依赖都可通过环境变量替换，便于离线测试
#   * 本脚本只被 f50pro-uplink.rpcd / init 调用，不直接面向用户
#   * 绝不打印、绝不返回任何凭据内容
#
# 环境覆盖（测试用）：
#   F50PRO_UPLINK_STATE_DIR  默认 /tmp/run
#   F50PRO_UPLINK_CFG_DIR    默认 /etc/f50pro/uplink
#   F50PRO_UPLINK_IP         默认 ip
#   F50PRO_UPLINK_PING       默认 ping
#   F50PRO_UPLINK_LOGGER     默认 logger
#   F50PRO_UPLINK_CONNECTOR  默认 /usr/libexec/f50pro-uplink-connector.sh
set -u

STATE_DIR="${F50PRO_UPLINK_STATE_DIR:-/tmp/run}"
CFG_DIR="${F50PRO_UPLINK_CFG_DIR:-/etc/f50pro/uplink}"
IP="${F50PRO_UPLINK_IP:-ip}"
PING="${F50PRO_UPLINK_PING:-ping}"
LOGGER="${F50PRO_UPLINK_LOGGER:-logger}"
CONNECTOR="${F50PRO_UPLINK_CONNECTOR:-/usr/libexec/f50pro-uplink-connector.sh}"
MIHOMO_BIN_OVERRIDE="${F50PRO_UPLINK_MIHOMO_BIN:-}"

STATE_FILE="$STATE_DIR/f50pro-uplink.state"
WAN_SAVED="$STATE_DIR/f50pro-uplink.wan"
ENABLED_FILE="$CFG_DIR/enabled"
CONFIG_FILE="$CFG_DIR/config.env"
EXITS_FILE="$CFG_DIR/exits.json"
SELECTED_FILE="$CFG_DIR/selected_exit"
MIHOMO_DIR="$CFG_DIR/mihomo"
MIHOMO_CFG="$MIHOMO_DIR/config.yaml"
MIHOMO_PID="$STATE_DIR/f50pro-uplink-mihomo.pid"
MIHOMO_LOG="$STATE_DIR/f50pro-uplink-mihomo.log"
MIHOMO_API="${F50PRO_UPLINK_MIHOMO_API:-127.0.0.1:9091}"   # 仅监听 loopback，供热重载 rule-provider

log() { "$LOGGER" -t f50pro-uplink "$*" 2>/dev/null || true; }
have() { command -v "$1" >/dev/null 2>&1; }

# mihomo 的 RESTful 控制口 secret（0600，只在本机回环使用）。
# 存在即复用；生成失败则返回非 0 → 配置里不写 external-controller，热重载退化为重启。
mihomo_api_secret() {
    _s="$MIHOMO_DIR/.api.secret"
    if [ -s "$_s" ]; then cat "$_s"; return 0; fi
    mkdir -p "$MIHOMO_DIR" 2>/dev/null || return 1
    _n="$(od -An -tx1 -N16 /dev/urandom 2>/dev/null | tr -d ' \n')"
    [ -n "$_n" ] || return 1
    printf '%s\n' "$_n" > "$_s" 2>/dev/null || return 1
    chmod 600 "$_s" 2>/dev/null || true
    cat "$_s"
}

# 热重载：provider 文件变了只需让 mihomo 重读配置（毫秒级，不断流）。
mihomo_reload() {
    mihomo_running || return 1
    have curl || return 1
    _sec="$(mihomo_api_secret 2>/dev/null)" || return 1
    [ -n "$_sec" ] || return 1
    _api="$(cfg UPLINK_MIHOMO_API "$MIHOMO_API")"
    _body="{\"path\":\"$(printf '%s' "$MIHOMO_CFG" | sed 's/\\\\/\\\\\\\\/g; s/\"/\\\\\"/g')\"}"
    curl -fsS --max-time 8 -X PUT -H "Authorization: Bearer $_sec" \
        -H 'Content-Type: application/json' -d "$_body" \
        "http://$_api/configs?force=true" >/dev/null 2>&1
}

# 资产（rule-provider / geodata）落盘后应用：先热重载，失败或 geodata 变更则整体重启。
mihomo_apply_assets() {
    if ! mihomo_running; then
        printf '{"ok":1,"applied":false,"reason":"not_running"}\n'
        return 0
    fi
    if mihomo_reload; then
        log "mihomo_reloaded"
        printf '{"ok":1,"applied":true,"mode":"reload"}\n'
        return 0
    fi
    log "mihomo_reload_failed_restart"
    mihomo_stop
    if ensure_mihomo; then
        printf '{"ok":1,"applied":true,"mode":"restart"}\n'
    else
        printf '{"ok":0,"applied":false,"mode":"restart_failed"}\n'
        return 1
    fi
}

json_esc() { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/	/ /g'; }

# ---------- 配置 ----------
# 在子 shell 里 source，避免污染本进程
cfg() {
    _key="$1"; _def="${2:-}"
    if [ -r "$CONFIG_FILE" ]; then
        ( . "$CONFIG_FILE" 2>/dev/null; eval "printf '%s' \"\${$_key:-$_def}\"" ) 2>/dev/null || printf '%s' "$_def"
    else
        printf '%s' "$_def"
    fi
}

enabled() { [ -r "$ENABLED_FILE" ] && [ "$(cat "$ENABLED_FILE" 2>/dev/null)" = "1" ]; }
# 管理端判定不可用（无专线/型号不支持/客户关闭）→ 直连，不应用 l2tp/socks5。
# 缺省为 1，兼容尚未接入资源模型的旧配置。
feature_allowed() { [ "$(cfg UPLINK_FEATURE_ALLOWED 1)" = "1" ]; }

# ---------- 出口节点（SOCKS5 proxy 池）----------
# 数据源：/etc/f50pro/uplink/exits.json（由签名配置下发写入；见 portal-api.md）
#   {"exits":[{"id":"hk-01","label":"出口-香港-01","region":"HK","host":"...","port":1080,...}],
#    "selected":"hk-01"}
# selected 的用户选择单独存，避免配置更新覆盖用户选择（与 enabled 同思路）。
exits_ids() { jsonfilter -i "$EXITS_FILE" -e '@.exits[*].id' 2>/dev/null; }
exits_present() {
    [ -r "$EXITS_FILE" ] || return 1
    _ids="$(exits_ids)"
    [ -n "$_ids" ]
}
exit_field() {   # exit_field <id> <field>
    jsonfilter -i "$EXITS_FILE" -e "@.exits[@.id='$1'].$2" 2>/dev/null | head -1
}
selected_id() {
    if [ -r "$SELECTED_FILE" ]; then head -1 "$SELECTED_FILE"; return 0; fi
    jsonfilter -i "$EXITS_FILE" -e '@.selected' 2>/dev/null | head -1
}
emit_exit_obj() {   # 当前出口的公开字段（绝不含 host/port/凭据）
    _sid="$(selected_id)"
    [ -n "$_sid" ] || { printf 'null'; return 0; }
    _lbl="$(exit_field "$_sid" label)"
    _reg="$(exit_field "$_sid" region)"
    [ -n "$_lbl" ] || { printf 'null'; return 0; }
    printf '{"id":"%s","label":"%s","region":"%s"}' \
        "$(json_esc "$_sid")" "$(json_esc "$_lbl")" "$(json_esc "$_reg")"
}

# ---------- 状态 ----------
state_write() {   # state [error]
    _st="$1"; _err="${2:-}"
    mkdir -p "$STATE_DIR" 2>/dev/null || true
    _since="$(date +%s)"
    # 状态没变就不刷新 since
    if [ -r "$STATE_FILE" ] && grep -q "^STATE=$_st\$" "$STATE_FILE" 2>/dev/null; then
        _since="$(sed -n 's/^SINCE=//p' "$STATE_FILE" 2>/dev/null)"
        [ -n "$_since" ] || _since="$(date +%s)"
    fi
    {
        printf 'STATE=%s\n' "$_st"
        printf 'SINCE=%s\n' "$_since"
        printf 'ERROR=%s\n' "$(printf '%s' "$_err" | tr '\n' ' ' | tr -d '"')"
    } > "$STATE_FILE" 2>/dev/null || { mkdir -p "$STATE_DIR"; } 
}

state_get() { sed -n "s/^$1=//p" "$STATE_FILE" 2>/dev/null | head -1; }

# ---------- 路由 ----------
# WAN 默认路由快照（切换前必须记录，否则无法恢复直连）
wan_snapshot() {
    [ -r "$WAN_SAVED" ] && return 0
    _line="$("$IP" -4 route show default 2>/dev/null | grep -v blackhole | head -1)"
    [ -n "$_line" ] || return 1
    _via="$(printf '%s' "$_line" | sed -n 's/.* via \([^ ]*\).*/\1/p')"
    _dev="$(printf '%s' "$_line" | sed -n 's/.* dev \([^ ]*\).*/\1/p')"
    [ -n "$_dev" ] || return 1
    mkdir -p "$STATE_DIR" 2>/dev/null || true
    printf 'WAN_VIA=%s\nWAN_DEV=%s\n' "$_via" "$_dev" > "$WAN_SAVED" 2>/dev/null || true
}

route_clear_probe() {
    _probe="$(cfg UPLINK_PROBE_IP 1.1.1.1)"
    "$IP" route del "$_probe/32" 2>/dev/null || true
}

route_direct() {
    wan_snapshot
    _via="$(sed -n 's/^WAN_VIA=//p' "$WAN_SAVED" 2>/dev/null | head -1)"
    _dev="$(sed -n 's/^WAN_DEV=//p' "$WAN_SAVED" 2>/dev/null | head -1)"
    [ -n "$_dev" ] || return 0
    if [ -n "$_via" ]; then
        "$IP" route replace default via "$_via" dev "$_dev" 2>/dev/null || true
    else
        "$IP" route replace default dev "$_dev" 2>/dev/null || true
    fi
}

route_tunnel() {
    _if="$1"
    "$IP" route replace default dev "$_if" 2>/dev/null || true
}

# kill-switch：enabled 但隧道未就绪 → 默认路由指向 blackhole（用户断网，符合 D3）
route_block() {
    "$IP" route replace default blackhole 2>/dev/null || true
}

# ---------- 隧道 ----------
tunnel_iface() {
    _want="$(cfg UPLINK_TUNNEL_IFACE ppp0)"
    if "$IP" -4 addr show "$_want" 2>/dev/null | grep -q 'inet '; then
        printf '%s' "$_want"; return 0
    fi
    # 兼容其它 ppp 接口
    for _i in $("$IP" -o link show 2>/dev/null | sed -n 's/^[0-9]*: \(ppp[0-9]*\).*/\1/p'); do
        if "$IP" -4 addr show "$_i" 2>/dev/null | grep -q 'inet '; then printf '%s' "$_i"; return 0; fi
    done
    return 1
}

tunnel_healthy() {
    _if="$1"
    _probe="$(cfg UPLINK_PROBE_IP 1.1.1.1)"
    # kill-switch 会把 default 指向 blackhole；探针若走正常路由就永远探不通（会自己把自己黑洞掉）。
    # 给探针 IP 钉一条固定走隧道的 /32 主机路由，保证健康检查独立于默认路由状态。
    "$IP" route replace "$_probe/32" dev "$_if" 2>/dev/null || true
    "$PING" -c 1 -W 2 -I "$_if" "$_probe" >/dev/null 2>&1
}

# ---------- 数据面：mihomo（socks5 出站 + TUN）----------
# 只做"LAN → TUN → socks5 → 真实网络"这一段；外层 L2TP 由 connector 负责（可叠加）。
mihomo_bin() {
    _b="$(cfg UPLINK_MIHOMO_BIN "")"
    [ -n "$_b" ] && { printf '%s' "$_b"; return 0; }
    [ -n "$MIHOMO_BIN_OVERRIDE" ] && { printf '%s' "$MIHOMO_BIN_OVERRIDE"; return 0; }
    for _c in /etc/f50pro/uplink/mihomo/mihomo /etc/openclash/core/clash_meta; do
        [ -x "$_c" ] && { printf '%s' "$_c"; return 0; }
    done
    return 1
}

tun_iface() { cfg UPLINK_TUN_IFACE f50tun0; }

mihomo_running() {
    [ -r "$MIHOMO_PID" ] || return 1
    _p="$(head -1 "$MIHOMO_PID" 2>/dev/null)"
    [ -n "$_p" ] && kill -0 "$_p" 2>/dev/null
}

yaml_quote() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/''/g")"; }

# WAN 设备名（用于国内直连的接口绑定）：优先取默认路由，其次 wwan/sta/eth
wan_iface() {
    wan_snapshot 2>/dev/null || true
    _d="$(sed -n 's/^WAN_DEV=//p' "$WAN_SAVED" 2>/dev/null | head -1)"
    if [ -n "$_d" ]; then printf '%s' "$_d"; return 0; fi
    _d="$("$IP" -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
    case "$_d" in ""|"$(tun_iface)"|ppp*) return 1 ;; esac
    printf '%s' "$_d"
}

# geodata（GeoSite.dat / Country.mmdb）必须躺在 mihomo 的 -d 目录里；
# 没有就尝试从 OpenClash 的目录软链一份（磁盘增量 0）
geodata_ready() {
    _g1="$MIHOMO_DIR/GeoSite.dat"; _g2="$MIHOMO_DIR/Country.mmdb"
    mkdir -p "$MIHOMO_DIR" 2>/dev/null || true
    [ -r "$_g1" ] || [ -r /etc/openclash/GeoSite.dat ] && [ -e "$_g1" ] || {
        [ -r /etc/openclash/GeoSite.dat ] && ln -sf /etc/openclash/GeoSite.dat "$_g1" 2>/dev/null
    }
    [ -r "$_g2" ] || [ -e "$_g2" ] || {
        [ -r /etc/openclash/Country.mmdb ] && ln -sf /etc/openclash/Country.mmdb "$_g2" 2>/dev/null
    }
    [ -e "$_g1" ] && [ -e "$_g2" ]
}

overseas_name() {   # 海外流量的出站名：有 socks5 出口就 exit，否则直接用 l2tp 接口
    if has_exit_selection; then printf 'exit'; else printf 'l2tp'; fi
}

write_mihomo_config() {   # 白名单分流配置（mode: rule，默认直连）
    _tun="$(tun_iface)"
    _wan="$(wan_iface 2>/dev/null || true)"
    _ov="$(overseas_name)"
    _dom_dns="$(cfg UPLINK_DNS_DOMESTIC '223.5.5.5,119.29.29.29')"
    _over_dns="$(cfg UPLINK_DNS_OVERSEAS 'https://1.1.1.1/dns-query')"
    # provider 名是平台契约（uplink-allow / uplink-deny），不带型号前缀；
    # 设备只按 role 决定挂哪张表，名字怎么来由服务端定。
    _provider="$MIHOMO_DIR/ruleset/uplink-allow.yaml"
    _deny="$MIHOMO_DIR/ruleset/uplink-deny.yaml"
    mkdir -p "$MIHOMO_DIR" 2>/dev/null || return 1
    _tmp="$MIHOMO_CFG.tmp"
    {
        printf 'mode: rule\n'
        printf 'log-level: warning\n'
        printf 'ipv6: false\n'
        printf 'allow-lan: false\n'
        printf 'mixed-port: 0\n'
        _sec="$(mihomo_api_secret 2>/dev/null || true)"
        if [ -n "$_sec" ]; then
            printf 'external-controller: %s\n' "$(yaml_quote "$(cfg UPLINK_MIHOMO_API "$MIHOMO_API")")"
            printf 'secret: %s\n' "$(yaml_quote "$_sec")"
        fi
        printf 'proxies:\n'
        [ -n "$_wan" ] && {
            printf '  - name: wan\n    type: direct\n    interface-name: %s\n' "$(yaml_quote "$_wan")"
        } || {
            printf '  - name: wan\n    type: direct\n'
        }
        printf '  - name: l2tp\n    type: direct\n    interface-name: %s\n' "$(yaml_quote "$(cfg UPLINK_L2TP_IFACE ppp0)")"
        if has_exit_selection; then
            _id="$(selected_id)"
            printf '  - name: exit\n    type: socks5\n    server: %s\n    port: %s\n' \
                "$(yaml_quote "$(exit_field "$_id" host)")" "$(exit_field "$_id" port)"
            _u="$(exit_field "$_id" user)"; _pw="$(exit_field "$_id" pass)"
            [ -n "$_u" ]  && printf '    username: %s\n' "$(yaml_quote "$_u")"
            [ -n "$_pw" ] && printf '    password: %s\n' "$(yaml_quote "$_pw")"
            printf '    udp: false\n'
        fi
        printf 'dns:\n'
        printf '  enable: true\n'
        printf '  listen: 127.0.0.1:1053\n'
        printf '  ipv6: false\n'
        printf '  enhanced-mode: normal\n'
        printf '  nameserver:\n'
        _oifs="$IFS"; IFS=','
        for _s in $_dom_dns; do IFS="$_oifs"; [ -n "$_s" ] && printf "    - '%s#wan'\n" "$_s"; IFS=','; done
        IFS="$_oifs"
        printf '  nameserver-policy:\n'
        printf "    'geosite:cn':\n"
        IFS=','; for _s in $_dom_dns; do IFS="$_oifs"; [ -n "$_s" ] && printf "      - '%s#wan'\n" "$_s"; IFS=','; done
        IFS="$_oifs"
        printf "    'geosite:geolocation-!cn':\n"
        printf "      - '%s#%s'\n" "$_over_dns" "$_ov"
        # sniffer：不用 fake-ip 时，mihomo 不会保存 IP→域名映射，
        # 必须从 TLS SNI / HTTP Host 里拿域名，否则域名规则（GEOSITE/RULE-SET）对 TCP 连接不生效。
        printf 'sniffer:\n'
        printf '  enable: true\n'
        printf '  override-destination: false\n'
        printf '  sniff:\n'
        printf '    TLS:\n'
        printf '      ports: [443, 8443]\n'
        printf '    HTTP:\n'
        printf '      ports: [80, 8080]\n'
        printf 'tun:\n'
        printf '  enable: true\n'
        printf '  device: %s\n' "$(yaml_quote "$_tun")"
        printf '  stack: gvisor\n'
        printf '  auto-route: false\n'
        printf '  auto-detect-interface: false\n'
        if [ -f "$_deny" ] || [ -f "$_provider" ]; then
            printf 'rule-providers:\n'
            # deny 在前：命中即不走专线（回直连），不是 REJECT
            [ -f "$_deny" ] && {
                printf '  uplink-deny:\n'
                printf '    type: file\n'
                printf '    behavior: domain\n'
                printf '    path: %s\n' "$(yaml_quote "$_deny")"
            }
            [ -f "$_provider" ] && {
                printf '  uplink-allow:\n'
                printf '    type: file\n'
                printf '    behavior: domain\n'
                printf '    path: %s\n' "$(yaml_quote "$_provider")"
            }
        fi
        printf 'rules:\n'
        [ -f "$_deny" ] && printf '  - RULE-SET,uplink-deny,wan\n'
        [ -f "$_provider" ] && printf '  - RULE-SET,uplink-allow,%s\n' "$_ov"
        geodata_ready && printf '  - GEOSITE,geolocation-!cn,%s\n' "$_ov"
        printf '  - GEOIP,!CN,%s,no-resolve\n' "$_ov"
        printf '  - MATCH,wan\n'
    } > "$_tmp" 2>/dev/null || return 1
    chmod 600 "$_tmp" 2>/dev/null || true
    mv -f "$_tmp" "$MIHOMO_CFG" || return 1
    sha256sum "$MIHOMO_CFG" 2>/dev/null | awk '{print $1}' > "$MIHOMO_DIR/.config.sha256" 2>/dev/null || true
    return 0
}

ensure_mihomo() {   # 配置没变就复用，变了才重启
    mihomo_bin >/dev/null 2>&1 || return 1
    _new="$MIHOMO_DIR/.config.new"
    cp -f "$MIHOMO_CFG" "$_new" 2>/dev/null || true
    write_mihomo_config || return 1
    _want="$(cat "$MIHOMO_DIR/.config.sha256" 2>/dev/null || true)"
    _have="$(sha256sum "$MIHOMO_CFG" 2>/dev/null | awk '{print $1}')"
    if mihomo_running && tun_ready && [ -n "$_have" ] && [ "$_have" = "$_want" ] && [ -f "$MIHOMO_DIR/.running.sha256" ] \
       && [ "$(cat "$MIHOMO_DIR/.running.sha256" 2>/dev/null)" = "$_have" ]; then
        rm -f "$_new" 2>/dev/null || true
        return 0
    fi
    mihomo_stop
    # DNS 缓存（cache.db）里可能残留切换前的（甚至被污染的）解析结果，重启时一并清掉
    rm -f "$MIHOMO_DIR/cache.db" 2>/dev/null || true
    mkdir -p "$STATE_DIR" 2>/dev/null || true
    ( cd "$MIHOMO_DIR" && "$(mihomo_bin)" -d "$MIHOMO_DIR" -f "$MIHOMO_CFG" >"$MIHOMO_LOG" 2>&1 & echo $! ) \
        > "$MIHOMO_PID" 2>/dev/null || return 1
    printf '%s\n' "$_have" > "$MIHOMO_DIR/.running.sha256" 2>/dev/null || true
    rm -f "$_new" 2>/dev/null || true
    _i=0
    while [ "$_i" -lt 6 ]; do
        tun_ready && return 0
        _i=$((_i + 1)); sleep 1
    done
    return 1
}

other_mihomo_running() {
    for _p in $(pidof clash_meta clash 2>/dev/null); do
        _cmd="$(tr '\0' ' ' < "/proc/$_p/cmdline" 2>/dev/null || true)"
        case "$_cmd" in
            *"$MIHOMO_CFG"*) : ;;   # 我们自己
            *) return 0 ;;
        esac
    done
    return 1
}

mihomo_stop() {
    if mihomo_running; then
        _p="$(head -1 "$MIHOMO_PID" 2>/dev/null)"
        kill "$_p" 2>/dev/null || true
        _i=0
        while [ "$_i" -lt 3 ] && kill -0 "$_p" 2>/dev/null; do _i=$((_i + 1)); sleep 1; done
        kill -9 "$_p" 2>/dev/null || true
    fi
    rm -f "$MIHOMO_PID" "$MIHOMO_DIR/.running.sha256" 2>/dev/null || true
    # pid 文件丢失时兜底：按 cmdline 匹配自己的配置文件，收掉残留（不碰 OpenClash）
    for _p in $(pidof clash_meta 2>/dev/null); do
        _cmd="$(tr '\0' ' ' < "/proc/$_p/cmdline" 2>/dev/null || true)"
        case "$_cmd" in
            *"$MIHOMO_CFG"*) kill "$_p" 2>/dev/null || true ;;
        esac
    done
}

tun_ready() { "$IP" -o link show "$(tun_iface)" >/dev/null 2>&1; }

# ---------- dnsmasq：把 LAN 的 DNS 指给 mihomo（双向解析）----------
DNSMASQ_ENTRY="127.0.0.1#1053"
dnsmasq_on() {
    command -v uci >/dev/null 2>&1 || return 0
    _dom="$(cfg UPLINK_DNS_FALLBACK 223.5.5.5)"
    # uci 返回的是空格分隔的一行；必须按词比较，否则每次 tick 都会重复追加（真机踩过：48 份）
    _cur="$(uci -q get dhcp.@dnsmasq[0].server 2>/dev/null)"
    _ok_mihomo=0; _ok_dom=0; _need=0
    for _s in $_cur; do
        [ "$_s" = "$DNSMASQ_ENTRY" ] && { _ok_mihomo=$((_ok_mihomo + 1)); continue; }
        [ "$_s" = "$_dom" ] && _ok_dom=$((_ok_dom + 1))
    done
    if [ "$_ok_mihomo" = "1" ] && [ "$_ok_dom" -ge 1 ]; then
        return 0
    fi
    # 需要重建：保留其它条目（去重），再确保 mihomo + 国内备用各一条
    _keep=""
    for _s in $_cur; do
        [ "$_s" = "$DNSMASQ_ENTRY" ] && continue
        case " $_keep " in *" $_s "*) continue ;; esac
        _keep="$_keep $_s"
    done
    uci -q delete dhcp.@dnsmasq[0].server 2>/dev/null || true
    uci add_list "dhcp.@dnsmasq[0].server=$DNSMASQ_ENTRY" 2>/dev/null || true
    uci add_list "dhcp.@dnsmasq[0].server=$_dom" 2>/dev/null || true
    for _s in $_keep; do
        [ "$_s" = "$_dom" ] && continue
        uci add_list "dhcp.@dnsmasq[0].server=$_s" 2>/dev/null || true
    done
    uci commit dhcp 2>/dev/null || true
    printf '1\n' > "$CFG_DIR/.dnsmasq-managed" 2>/dev/null || true
    /etc/init.d/dnsmasq restart >/dev/null 2>&1 || true
}

dnsmasq_off() {
    [ -f "$CFG_DIR/.dnsmasq-managed" ] || return 0
    command -v uci >/dev/null 2>&1 || return 0
    _cur="$(uci -q get dhcp.@dnsmasq[0].server 2>/dev/null)"
    _keep=""
    for _s in $_cur; do
        [ "$_s" = "$DNSMASQ_ENTRY" ] && continue
        case " $_keep " in *" $_s "*) continue ;; esac
        _keep="$_keep $_s"
    done
    uci -q delete dhcp.@dnsmasq[0].server 2>/dev/null || true
    for _s in $_keep; do uci add_list "dhcp.@dnsmasq[0].server=$_s" 2>/dev/null || true; done
    uci commit dhcp 2>/dev/null || true
    rm -f "$CFG_DIR/.dnsmasq-managed" 2>/dev/null || true
    /etc/init.d/dnsmasq restart >/dev/null 2>&1 || true
}

connector() {   # up|down|status
    [ -x "$CONNECTOR" ] || { printf 'missing_connector'; return 1; }
    "$CONNECTOR" "$1"
}

# ---------- 状态机 ----------
has_exit_selection() {
    exits_present || return 1
    _sid="$(selected_id)"
    [ -n "$_sid" ] || return 1
    [ -n "$(exit_field "$_sid" host)" ]
}

# socks5 服务器必须走 WAN 主机路由，否则默认路由指向 TUN 后会自己回环
pin_socks5_host_route() {
    _sid="$(selected_id)"
    _host="$(exit_field "$_sid" host)"
    [ -n "$_host" ] || return 1
    wan_snapshot || return 1
    _via="$(sed -n 's/^WAN_VIA=//p' "$WAN_SAVED" 2>/dev/null | head -1)"
    _dev="$(sed -n 's/^WAN_DEV=//p' "$WAN_SAVED" 2>/dev/null | head -1)"
    [ -n "$_dev" ] || return 1
    if [ -n "$_via" ]; then
        "$IP" route replace "$_host/32" via "$_via" dev "$_dev" 2>/dev/null || true
    else
        "$IP" route replace "$_host/32" dev "$_dev" 2>/dev/null || true
    fi
    return 0
}

# 数据面：mihomo（LAN → TUN，按规则分流）
tick() {
    if ! enabled || ! feature_allowed; then
        state_write down ""
        mihomo_stop
        dnsmasq_off
        route_clear_probe
        route_direct
        [ -x "$CONNECTOR" ] && "$CONNECTOR" down >/dev/null 2>&1 || true
        return 0
    fi

    # 与 OpenClash 等其它 mihomo 实例互斥（同抢 TUN/默认路由，一起跑会时通时断）
    if other_mihomo_running; then
        mihomo_stop
        dnsmasq_off
        route_direct
        state_write error "conflict:openclash"
        return 0
    fi

    # 1) 配了 L2TP 就先建链（它既是 socks5 的承载路径，也可单独作为出口）
    _l2tp_err=""
    if [ -n "$(cfg UPLINK_L2TP_SERVER '')" ]; then
        _res="$(connector up 2>/dev/null)"
        case "$_res" in
            up|started|ok) : ;;
            missing_*|error:*) _l2tp_err="$_res" ;;
        esac
    fi

    # 2) socks5 服务器必须走 WAN 或 ppp0 主机路由，否则默认路由进 TUN 后自己回环
    pin_socks5_host_route || true

    # 3) 数据面：配置变了才重启
    if ! ensure_mihomo; then
        mihomo_stop
        dnsmasq_off
        route_clear_probe
        route_direct
        state_write error "missing_dependency:mihomo"
        return 0
    fi

    # 4) 默认路由常驻 TUN：国内命中 MATCH,DIRECT 直连，海外命中规则走出口
    _tun="$(tun_iface)"
    if mihomo_running && tun_ready; then
        dnsmasq_on
        route_tunnel "$_tun"
        if [ -n "$_l2tp_err" ]; then
            state_write up "$_l2tp_err"      # 国内仍可用，海外不可用
        elif [ -n "$(cfg UPLINK_L2TP_SERVER '')" ] && ! tunnel_iface >/dev/null 2>&1; then
            state_write up "l2tp_down"
        else
            state_write up ""
        fi
        return 0
    fi

    dnsmasq_off
    route_direct
    state_write connecting ""
}

supervise() {
    mkdir -p "$STATE_DIR" 2>/dev/null || true
    log "supervisor start"
    while :; do
        tick
        sleep 3
    done
}

# ---------- 输出（JSON，供 rpcd 与测试使用） ----------
emit_status() {
    _en=0; enabled && _en=1
    _st="$(state_get STATE)"; [ -n "$_st" ] || _st="down"
    _since="$(state_get SINCE)"; [ -n "$_since" ] || _since="$(date +%s)"
    _err="$(state_get ERROR)"
    _mode="$(cfg UPLINK_CONNECTOR l2tp)"
    _if="$(tunnel_iface 2>/dev/null || true)"
    # socks5 数据面：对外暴露的 iface 是 TUN 设备
    mihomo_running && tun_ready && _if="$(tun_iface)"
    printf '{"ok":1,"enabled":%s,"state":"%s","mode":"%s","since":%s,"iface":"%s","error":"%s","exit":%s}\n' \
        "$_en" "$_st" "$(json_esc "$_mode")" "$_since" "$(json_esc "${_if:-}")" "$(json_esc "$_err")" \
        "$(emit_exit_obj)"
}

# ---------- 命令 ----------
case "${1:-}" in
    status)  emit_status ;;
    enable)
        mkdir -p "$CFG_DIR" 2>/dev/null || true
        printf '1\n' > "$ENABLED_FILE" 2>/dev/null
        state_write connecting ""
        tick
        printf '{"ok":1,"accepted":true,"enabled":true}\n' ;;
    disable)
        mkdir -p "$CFG_DIR" 2>/dev/null || true
        printf '0\n' > "$ENABLED_FILE" 2>/dev/null
        mihomo_stop
        dnsmasq_off
        route_clear_probe
        [ -x "$CONNECTOR" ] && "$CONNECTOR" down >/dev/null 2>&1 || true
        state_write down ""
        route_direct
        printf '{"ok":1,"accepted":true,"enabled":false}\n' ;;
    reload)
        tick
        printf '{"ok":1,"reloaded":true}\n' ;;
    reload-assets)
        # 资产更新后调用：热重载 provider，必要时重启（geodata 变更）
        mihomo_apply_assets || exit 1 ;;
    exits)
        _sup=false; _first=1
        exits_present && _sup=true
        printf '{"ok":1,"supported":%s,"current":%s,"exits":[' "$_sup" "$(emit_exit_obj)"
        if [ "$_sup" = "true" ]; then
            for _id in $(exits_ids); do
                [ "$_first" = "1" ] || printf ','
                _first=0
                printf '{"id":"%s","label":"%s","region":"%s","available":true}' \
                    "$(json_esc "$_id")" \
                    "$(json_esc "$(exit_field "$_id" label)")" \
                    "$(json_esc "$(exit_field "$_id" region)")"
            done
        fi
        printf ']}\n' ;;
    set_exit)
        # 入参：{"id":"<exit id>"}
        _req="$(cat 2>/dev/null || true)"
        _want="$(printf '%s' "$_req" | jsonfilter -e '@.id' 2>/dev/null | head -1)"
        case "$_want" in
            "") printf '{"ok":0,"error":"invalid_id"}\n'; exit 0 ;;
        esac
        exits_present || { printf '{"ok":0,"error":"no_exits"}\n'; exit 0; }
        _found=0
        for _id in $(exits_ids); do [ "$_id" = "$_want" ] && _found=1; done
        [ "$_found" = "1" ] || { printf '{"ok":0,"error":"unknown_exit"}\n'; exit 0; }
        mkdir -p "$CFG_DIR" 2>/dev/null || true
        printf '%s\n' "$_want" > "$SELECTED_FILE" 2>/dev/null
        # 已开启时立刻按新出口重建链路（换配置 + 重启 mihomo）
        if enabled; then
            mihomo_stop
            tick
        fi
        printf '{"ok":1,"accepted":true,"current":%s}\n' "$(emit_exit_obj)" ;;
    diag)
        printf '{"ok":1,"enabled":%s,"state":"%s","error":"%s","tunnel_iface":"%s","connector":"%s","config_present":%s,"mihomo_running":%s,"mihomo_cfg":%s}\n' \
            "$(enabled && echo 1 || echo 0)" \
            "$(state_get STATE)" \
            "$(json_esc "$(state_get ERROR)")" \
            "$(json_esc "$(mihomo_running && tun_ready && tun_iface || tunnel_iface 2>/dev/null || true)")" \
            "$(json_esc "$(cfg UPLINK_CONNECTOR l2tp)")" \
            "$([ -r "$CONFIG_FILE" ] && echo true || echo false)" \
            "$(mihomo_running && echo true || echo false)" \
            "$([ -r "$MIHOMO_CFG" ] && echo true || echo false)" ;;
    supervise) supervise ;;
    *)
        printf '{"ok":0,"error":"invalid_action"}\n'; exit 1 ;;
esac
