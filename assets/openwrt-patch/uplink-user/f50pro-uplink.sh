#!/bin/sh
# f50pro-uplink.sh — 海外网络链路控制器
#
# 职责（唯一权威）：
#   * 维护 enabled 开关（用户可切，持久化）
#   * 驱动隧道连接（l2tp），维护状态机 down/connecting/up/error
#   * LAN 进 TUN 分流，普通出站走 WAN，专线出站只允许指定 PPP 接口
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
#   F50PRO_UPLINK_LOGGER     默认 logger
#   F50PRO_UPLINK_CONNECTOR  默认 /usr/libexec/f50pro-uplink-connector.sh
set -u

STATE_DIR="${F50PRO_UPLINK_STATE_DIR:-/tmp/run}"
CFG_DIR="${F50PRO_UPLINK_CFG_DIR:-/etc/f50pro/uplink}"
IP="${F50PRO_UPLINK_IP:-ip}"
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
    if [ "${1:-}" != geodata ] && mihomo_reload; then
        log "mihomo_reloaded"
        printf '{"ok":1,"applied":true,"mode":"reload"}\n'
        return 0
    fi
    log "mihomo_restart_assets:${1:-rules}"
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
# 数据源：/etc/f50pro/uplink/exits.json（由签名配置下发写入）
#   {"exits":[{"id":"hk-01","label":"出口-香港-01","region":"HK","host":"...","port":1080,...}],
#    "selected":"hk-01"}
# selected 的用户选择单独存，避免配置更新覆盖用户选择（与 enabled 同思路）。
exits_ids() { jsonfilter -i "$EXITS_FILE" -e '@.exits[*].id' 2>/dev/null; }
exit_field() {   # exit_field <id> <field>
    jsonfilter -i "$EXITS_FILE" -e "@.exits[@.id='$1'].$2" 2>/dev/null | head -1
}
# @default is outside the node ID alphabet. Only a valid empty pool overrides a stale preference.
resolve_exit() {
    _exit_mode=unavailable; _sid=''; _ov=REJECT
    [ "$(jsonfilter -i "$EXITS_FILE" -t '@.exits' 2>/dev/null)" = array ] || return 0
    case "$(jsonfilter -i "$EXITS_FILE" -e '@.exits' 2>/dev/null)" in
        '[]'|'[ ]') _exit_mode=default; _ov=l2tp; return 0 ;;
        '['*']') ;;
        *) return 0 ;;
    esac
    [ -n "$(exits_ids)" ] || return 0
    if [ -e "$SELECTED_FILE" ]; then
        _sid="$(cat "$SELECTED_FILE" 2>/dev/null)" || return 0
        if [ "$_sid" = @default ]; then _exit_mode=default; _ov=l2tp; _sid=''; return 0; fi
    else
        _sid="$(jsonfilter -i "$EXITS_FILE" -e '@.selected' 2>/dev/null)"
    fi
    _exit_mode=invalid
    case "$_sid" in ''|*[!a-zA-Z0-9._-]*) return 0 ;; esac
    if [ -n "$(exit_field "$_sid" host)" ] && [ -n "$(exit_field "$_sid" port)" ]; then
        _exit_mode=node; _ov=exit
    fi
}
emit_exit_obj() {
    [ "$_exit_mode" = node ] || { printf 'null'; return 0; }
    _lbl="$(exit_field "$_sid" label)"
    _reg="$(exit_field "$_sid" region)"
    [ -n "$_lbl" ] || _lbl="$_sid"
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
# 主表归 netifd。升级时仅恢复旧版本接管的默认路由。
restore_legacy_wan() {
    [ -s "$WAN_SAVED" ] || return 0
    local dev via
    dev="$(sed -n 's/^WAN_DEV=//p' "$WAN_SAVED")"
    via="$(sed -n 's/^WAN_VIA=//p' "$WAN_SAVED")"
    if "$IP" -4 route show default | awk -v tun="$(tun_iface)" '
        $1=="default" && $2=="dev" && $3==tun {found=1} END {exit !found}'; then
        case "$dev" in ''|ppp*|"$(tun_iface)") return 1 ;; esac
        if [ -n "$via" ]; then
            "$IP" -4 route replace default via "$via" dev "$dev" || return 1
        else
            "$IP" -4 route replace default dev "$dev" || return 1
        fi
    fi
    rm -f "$WAN_SAVED"
}

# 接口消失时内核会删除对应路由。保留低优先级不可达路由，防止查找继续落入主表。
policy_guard() {
    local pref="$1" table="$2" selector="$3" value="$4" rules="$5" rule
    rule="$(printf '%s\n' "$rules" | awk -v p="$pref:" '$1==p {$1=$1; print}')"
    case "$rule" in
        ''|"$pref: from all $selector $value lookup $table") ;;
        *) return 1 ;;
    esac
    "$IP" -4 route replace unreachable default table "$table" metric 32767 || return 1
    [ -n "$rule" ] || "$IP" -4 rule add pref "$pref" "$selector" "$value" lookup "$table"
}

route_guards() {
    local rules
    rules="$("$IP" -4 rule show)" || return 1
    policy_guard 10502 205 iif br-lan "$rules" && policy_guard 10501 206 fwmark 0xf50 "$rules"
}

route_direct() {
    if "$IP" -4 rule del pref 10502 iif br-lan lookup 205 2>/dev/null; then
        "$IP" -4 route del default dev "$(tun_iface)" table 205 metric 10 2>/dev/null || true
        "$IP" -4 route del unreachable default table 205 metric 32767 2>/dev/null || true
    fi
    if "$IP" -4 rule del pref 10501 fwmark 0xf50 lookup 206 2>/dev/null; then
        "$IP" -4 route del default dev "$(ppp_iface)" table 206 metric 10 2>/dev/null || true
        "$IP" -4 route del unreachable default table 206 metric 32767 2>/dev/null || true
    fi
}

ppp_iface() { cfg UPLINK_TUNNEL_IFACE ppp0; }

tunnel_iface() {
    local dev
    dev="$(ppp_iface)"
    "$IP" -4 addr show "$dev" 2>/dev/null | grep -q 'inet ' || return 1
    printf '%s' "$dev"
}

# ---------- 数据面：mihomo 规则分流 ----------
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

wan_iface() {
    "$IP" -4 route show default 2>/dev/null | awk -v tun="$(tun_iface)" '
        $1=="default" {for(i=1;i<=NF;i++) if($i=="dev" && $(i+1)!=tun && $(i+1)!~/^ppp/) {print $(i+1); exit}}'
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

dns_servers() {
    local server IFS=','
    for server in $1; do
        [ -z "$server" ] || printf "%s- %s\n" "$3" "$(yaml_quote "$server#$2")"
    done
}

write_mihomo_config() {
    _tun="$(tun_iface)"
    _wan="$(wan_iface)"
    _ppp="$(ppp_iface)"
    resolve_exit
    _id="$_sid"
    _dom_dns="$(cfg UPLINK_DNS_DOMESTIC '223.5.5.5,119.29.29.29')"
    _over_dns="$(cfg UPLINK_DNS_OVERSEAS 'https://1.1.1.1/dns-query,https://8.8.8.8/dns-query')"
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
        printf '  - name: l2tp\n    type: direct\n    interface-name: %s\n    routing-mark: 3920\n' "$(yaml_quote "$_ppp")"
        if [ "$_ov" = exit ]; then
            printf '  - name: exit\n    type: socks5\n    server: %s\n    port: %s\n' \
                "$(yaml_quote "$(exit_field "$_id" host)")" "$(exit_field "$_id" port)"
            _u="$(exit_field "$_id" user)"; _pw="$(exit_field "$_id" pass)"
            [ -n "$_u" ]  && printf '    username: %s\n' "$(yaml_quote "$_u")"
            [ -n "$_pw" ] && printf '    password: %s\n' "$(yaml_quote "$_pw")"
            # 不声明 UDP 时内核会跳过命中规则，继续匹配 MATCH,wan。
            printf '    udp: true\n    interface-name: %s\n    routing-mark: 3920\n' "$(yaml_quote "$_ppp")"
        fi
        printf 'dns:\n'
        printf '  enable: true\n'
        printf '  listen: 127.0.0.1:1053\n'
        printf '  ipv6: false\n'
        printf '  enhanced-mode: normal\n'
        printf '  nameserver:\n'
        dns_servers "$_dom_dns" wan '    '
        printf '  nameserver-policy:\n'
        if [ -f "$MIHOMO_DIR/ruleset/uplink-deny.yaml" ]; then
            printf "    'rule-set:uplink-deny':\n"
            dns_servers "$_dom_dns" wan '      '
        fi
        if [ -f "$MIHOMO_DIR/ruleset/uplink-allow.yaml" ]; then
            printf "    'rule-set:uplink-allow':\n"
            dns_servers "$_over_dns" "$_ov" '      '
        fi
        printf "    'geosite:cn':\n"
        dns_servers "$_dom_dns" wan '      '
        printf "    'geosite:geolocation-!cn':\n"
        dns_servers "$_over_dns" "$_ov" '      '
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
        # 两类 deny 都优先于 allow，命中时走直连。
        _providers=''
        for _role in deny deny-ipcidr allow allow-ipcidr; do
            _path="$MIHOMO_DIR/ruleset/uplink-$_role.yaml"
            [ -f "$_path" ] || continue
            [ -n "$_providers" ] || printf 'rule-providers:\n'
            _providers="$_providers $_role"
            case "$_role" in *-ipcidr) _behavior=ipcidr ;; *) _behavior=domain ;; esac
            printf '  uplink-%s:\n    type: file\n    behavior: %s\n    path: %s\n' \
                "$_role" "$_behavior" "$(yaml_quote "$_path")"
        done
        printf 'rules:\n'
        for _role in $_providers; do
            case "$_role" in deny*) _route=wan ;; *) _route="$_ov" ;; esac
            printf '  - RULE-SET,uplink-%s,%s\n' "$_role" "$_route"
        done
        geodata_ready && printf '  - GEOSITE,geolocation-!cn,%s\n' "$_ov"
        printf '  - GEOIP,!CN,%s,no-resolve\n' "$_ov"
        printf '  - MATCH,wan\n'
    } > "$_tmp" 2>/dev/null || return 1
    chmod 600 "$_tmp" 2>/dev/null || true
    mv -f "$_tmp" "$MIHOMO_CFG" || return 1
    sha256sum "$MIHOMO_CFG" 2>/dev/null | awk '{print $1}' > "$MIHOMO_DIR/.config.sha256" 2>/dev/null || true
    return 0
}

ensure_mihomo() {
    _start_error=missing_dependency:mihomo
    start_mihomo && mihomo_running && tun_ready || return 1
    _start_error=policy_route_failed
    "$IP" -4 route replace default dev "$(tun_iface)" table 205 metric 10
}

start_mihomo() {   # 配置没变就复用，变了才重启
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
    # 仅后台运行内核，避免 $! 指向执行 cd && ... 的中间 shell。
    (
        cd "$MIHOMO_DIR" || exit 1
        "$(mihomo_bin)" -d "$MIHOMO_DIR" -f "$MIHOMO_CFG" >"$MIHOMO_LOG" 2>&1 &
        echo $!
    ) > "$MIHOMO_PID" 2>/dev/null || return 1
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
    for _p in $(pidof mihomo clash_meta clash 2>/dev/null); do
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
    for _p in $(pidof mihomo clash_meta 2>/dev/null); do
        _cmd="$(tr '\0' ' ' < "/proc/$_p/cmdline" 2>/dev/null || true)"
        case "$_cmd" in
            *"$MIHOMO_CFG"*) kill "$_p" 2>/dev/null || true ;;
        esac
    done
}

tun_ready() { "$IP" -o link show "$(tun_iface)" >/dev/null 2>&1; }

# ---------- dnsmasq：把 LAN 的 DNS 指给 mihomo（双向解析）----------
DNSMASQ_ENTRY="127.0.0.1#1053"
# 用同一次 UCI 提交保存原选项和接管标记，保留列表、缺省值和关闭前的 noresolv。
dnsmasq_apply() (
    have uci || return 0
    key='dhcp.@dnsmasq[0]'
    legacy="$CFG_DIR/.dnsmasq-managed"
    pending="$STATE_DIR/dnsmasq-restart"
    managed="$(uci -q get "$key.f50_dns_managed")"
    servers="$(uci -q get "$key.server")"
    if [ "$1" = on ]; then
        netstat -lnu | grep -q ' 127\.0\.0\.1:1053 ' || return 1
        if [ "$managed" = 1 ] && [ "$servers" = "$DNSMASQ_ENTRY" ] &&
           [ "$(uci -q get "$key.noresolv")" = 1 ]; then
            [ -f "$pending" ] || return 0
        fi
    elif [ "$managed" != 1 ] && [ ! -f "$legacy" ] && [ ! -f "$pending" ]; then
        return 0
    fi

    # 独立暂存，失败时不留下半套配置，也不提交用户尚未保存的修改。
    changes="$(uci -q changes dhcp)" && [ -z "$changes" ] || return 1
    delta="$(mktemp -d)" || return 1
    trap 'rm -rf "$delta"' EXIT
    edit() { uci -q -t "$delta" "$@"; }
    if [ "$managed" != 1 ] && [ -f "$legacy" ]; then
        # 旧版关闭时只移除本机解析器，保留原有备用服务器。
        case " $servers " in
            *" $DNSMASQ_ENTRY "*) edit del_list "$key.server=$DNSMASQ_ENTRY" || return 1 ;;
        esac
    fi
    for opt in server noresolv; do
        if [ "$1" = on ] && [ "$managed" != 1 ]; then
            if edit get "$key.$opt" >/dev/null; then
                edit rename "$key.$opt=f50_saved_$opt" || return 1
            fi
        elif [ "$managed" = 1 ]; then
            if edit get "$key.$opt" >/dev/null; then
                edit delete "$key.$opt" || return 1
            fi
            if [ "$1" = off ] && edit get "$key.f50_saved_$opt" >/dev/null; then
                edit rename "$key.f50_saved_$opt=$opt" || return 1
            fi
        fi
    done
    if [ "$1" = on ]; then
        edit add_list "$key.server=$DNSMASQ_ENTRY" &&
        edit set "$key.noresolv=1" &&
        edit set "$key.f50_dns_managed=1" || return 1
    elif [ "$managed" = 1 ]; then
        edit delete "$key.f50_dns_managed" || return 1
    fi
    touch "$pending" && edit commit dhcp || return 1
    rm -f "$legacy"
    /etc/init.d/dnsmasq restart >/dev/null 2>&1 || return 1
    rm -f "$pending"
)

connector() {   # up|down|status
    [ -x "$CONNECTOR" ] || { printf 'missing_connector'; return 1; }
    "$CONNECTOR" "$1"
}

# ---------- 状态机 ----------
# Portal 操作和定时检查共用同一拨号过程。后台服务不能继承锁。
tick() (
    if have flock; then
        exec 9>"$STATE_DIR/f50pro-uplink.lock" || return 1
        flock 9 || return 1
    fi
    if [ "${1:-}" = select ]; then switch_exit 9>&-; else run_tick 9>&-; fi
)

switch_exit() {
    local old='' had=0
    resolve_exit
    [ "$_exit_mode" != unavailable ] || { echo '{"ok":0,"error":"no_exits"}'; return; }
    if [ "$choice" != @default ]; then
        [ -n "$(exits_ids)" ] || { echo '{"ok":0,"error":"no_exits"}'; return; }
        [ -n "$(exit_field "$choice" host)" ] && [ -n "$(exit_field "$choice" port)" ] || {
            echo '{"ok":0,"error":"unknown_exit"}'; return
        }
    fi
    if [ -e "$SELECTED_FILE" ]; then
        old="$(cat "$SELECTED_FILE")" || { echo '{"ok":0,"error":"save_failed"}'; return; }
        had=1
    fi
    save_selection "$choice" || { echo '{"ok":0,"error":"save_failed"}'; return; }
    if enabled && feature_allowed && { ! run_tick || [ "$(state_get STATE)" = error ] || [ "$(state_get ERROR)" = policy_route_failed ]; }; then
        if [ "$had" = 1 ]; then save_selection "$old"; else rm -f "$SELECTED_FILE"; fi || {
            echo '{"ok":0,"error":"save_failed"}'; return
        }
        run_tick || true
        echo '{"ok":0,"error":"apply_failed"}'; return
    fi
    resolve_exit
    printf '{"ok":1,"accepted":true,"current":%s}\n' "$(emit_exit_obj)"
}

save_selection() {
    printf '%s\n' "$1" > "$SELECTED_FILE.$$" && mv -f "$SELECTED_FILE.$$" "$SELECTED_FILE" || {
        rm -f "$SELECTED_FILE.$$"; return 1
    }
}

run_tick() {
    local active=0
    if enabled && feature_allowed; then
        active=1
        if ! route_guards; then
            state_write error policy_route_failed
            return 1
        fi
    fi
    if ! restore_legacy_wan; then
        state_write error wan_restore_failed
        return 1
    fi
    if [ "$active" = 0 ]; then
        mihomo_stop
        route_direct
        [ -x "$CONNECTOR" ] && "$CONNECTOR" down >/dev/null 2>&1 || true
        dnsmasq_apply off || { state_write error dnsmasq_failed; return 1; }
        state_write down ""
        return 0
    fi

    if other_mihomo_running; then
        mihomo_stop
        dnsmasq_apply off || log "dnsmasq restore failed"
        state_write error "conflict:openclash"
        return 0
    fi

    # 首次拨号也可能阻塞。先让普通流量可以直连，断线重拨时保持 TUN。
    if ! ensure_mihomo; then
        mihomo_stop
        dnsmasq_apply off || log "dnsmasq restore failed"
        state_write error "$_start_error"
        return 1
    fi
    local dns_ok=1
    dnsmasq_apply on || dns_ok=0
    _err=""
    if [ -n "$(cfg UPLINK_L2TP_SERVER '')" ]; then
        _res="$(connector up 2>/dev/null)"
        case "$_res" in
            up|started|ok) : ;;
            missing_*|not_configured|error:ipsec_*) _err="$_res" ;;
            *) _err=l2tp_failed ;;
        esac
    else
        _err=not_configured
    fi
    if [ -z "$_err" ] && _dev="$(tunnel_iface)"; then
        "$IP" -4 route replace default dev "$_dev" table 206 metric 10 || _err=policy_route_failed
    else
        "$IP" -4 route del default dev "$(ppp_iface)" table 206 metric 10 2>/dev/null || true
        [ -n "$_err" ] || _err=l2tp_down
    fi
    case "$_exit_mode" in
        invalid) _err=invalid_exit ;;
        unavailable) [ -n "$_err" ] || _err=exit_config_unavailable ;;
    esac
    [ "$dns_ok" = 1 ] || { state_write error dnsmasq_failed; return 1; }
    state_write up "$_err"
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
    resolve_exit
    _en=0; enabled && _en=1
    _allowed=false; feature_allowed && _allowed=true
    _configured=false; [ -n "$(cfg UPLINK_L2TP_SERVER '')" ] && _configured=true
    _st="$(state_get STATE)"; [ -n "$_st" ] || _st="down"
    _since="$(state_get SINCE)"; [ -n "$_since" ] || _since="$(date +%s)"
    _err="$(state_get ERROR)"
    _mode="$(cfg UPLINK_CONNECTOR l2tp)"
    _if="$(tunnel_iface 2>/dev/null || true)"
    # Passive warning only. Never return log lines or initiate an external probe.
    if [ "$_exit_mode" = node ] && [ "$_st" = up ] && [ -z "$_err" ] && [ -s "$MIHOMO_LOG" ]; then
        _mtime="$(stat -c %Y "$MIHOMO_LOG" 2>/dev/null || stat -f %m "$MIHOMO_LOG" 2>/dev/null)"
        case "$_mtime" in ''|*[!0-9]*) ;;
            *) if [ "$(( $(date +%s) - _mtime ))" -lt 60 ] &&
                  tail -n 1 "$MIHOMO_LOG" | grep -q 'level=warning .*] dial exit .* error:'; then
                   _err=exit_dial_failed
               fi ;;
        esac
    fi
    # socks5 数据面：对外暴露的 iface 是 TUN 设备
    mihomo_running && tun_ready && _if="$(tun_iface)"
    printf '{"ok":1,"enabled":%s,"feature_allowed":%s,"configured":%s,"state":"%s","mode":"%s","since":%s,"iface":"%s","error":"%s","exit_mode":"%s","exit":%s}\n' \
        "$_en" "$_allowed" "$_configured" "$_st" "$(json_esc "$_mode")" "$_since" "$(json_esc "${_if:-}")" "$(json_esc "$_err")" \
        "$_exit_mode" "$(emit_exit_obj)"
}

# 独立的回环探针。复用生产配置生成器，以拒绝出站模拟专线故障，不改开关、路由或 DNS。
verify_split() (
    set -e
    umask 077
    core="$MIHOMO_DIR/mihomo"
    [ -x "$core" ] && [ ! -L "$core" ] || exit 1
    [ -c /dev/net/tun ]
    have xl2tpd && have xl2tpd-control && have pppd && have curl || exit 1
    ls /usr/lib/pppd/*/pppol2tp.so >/dev/null
    "$IP" -4 rule show >/dev/null
    if enabled && feature_allowed; then
        mihomo_running && tun_ready || exit 1
        [ "$(uci -q get 'dhcp.@dnsmasq[0].server')" = "$DNSMASQ_ENTRY" ] || exit 1
        [ "$(uci -q get 'dhcp.@dnsmasq[0].noresolv')" = 1 ] || exit 1
        netstat -lnu | grep -q ' 127\.0\.0\.1:1053 ' || exit 1
        "$IP" -4 rule show | grep -q 'iif br-lan lookup 205'
        "$IP" -4 rule show | grep -q 'fwmark 0xf50 lookup 206'
        "$IP" -4 route show table 205 | grep -Fq "default dev $(tun_iface) "
        "$IP" -4 route show table 206 | grep -q '^unreachable default'
    fi
    probe_pid=
    dir="$(mktemp -d /tmp/f50-split.XXXXXX)"
    trap 'if [ -n "${probe_pid:-}" ]; then kill "$probe_pid" 2>/dev/null || true; wait "$probe_pid" || true; fi; rm -rf "$dir"' EXIT
    trap 'exit 1' INT TERM HUP
    for db in GeoSite.dat Country.mmdb; do
        [ -s "$MIHOMO_DIR/$db" ] && [ ! -L "$MIHOMO_DIR/$db" ] || exit 1
        cp "$MIHOMO_DIR/$db" "$dir/"
    done
    # -t alone does not validate a file provider's contents. Use the signed sync snapshot.
    if [ -f "$CFG_DIR/.sync.sha256" ]; then
        awk -v root="$MIHOMO_DIR/" 'index($2,root)==1' "$CFG_DIR/.sync.sha256" > "$dir/checks"
        if [ -s "$dir/checks" ]; then sha256sum -c "$dir/checks" >/dev/null; fi
    fi
    # Test the installed providers and selected exit without touching live configuration files.
    if [ -d "$MIHOMO_DIR/ruleset" ]; then cp -R "$MIHOMO_DIR/ruleset" "$dir/"; fi
    MIHOMO_DIR="$dir"; MIHOMO_CFG="$dir/config.yaml"
    write_mihomo_config
    ln -s "$core" "$dir/split-probe"
    "$dir/split-probe" -t -d "$dir" -f "$MIHOMO_CFG" >"$dir/test.log" 2>&1
    CONFIG_FILE="$dir/config.env"; EXITS_FILE="$dir/exits.json"; SELECTED_FILE="$dir/selected_exit"
    echo '{"exits":[]}' > "$EXITS_FILE"
    rm -rf "$dir/ruleset"
    mkdir "$dir/ruleset"
    printf "payload:\n  - 'hit.invalid'\n" > "$dir/ruleset/uplink-allow.yaml"
    write_mihomo_config
    port=$((20000 + $$ % 10000))
    cat > "$dir/probe.yaml" <<EOF
mode: rule
mixed-port: $port
allow-lan: false
ipv6: false
hosts:
  direct.invalid: 127.0.0.1
  hit.invalid: 127.0.0.1
  www.google.com: 127.0.0.1
proxies:
  - {name: wan, type: direct, interface-name: lo}
  - {name: l2tp, type: reject}
EOF
    sed -n '/^rule-providers:/,$p' "$MIHOMO_CFG" >> "$dir/probe.yaml"
    "$dir/split-probe" -d "$dir" -f "$dir/probe.yaml" >"$dir/probe.log" 2>&1 &
    probe_pid=$!
    for i in 1 2 3 4 5 6 7 8 9 10; do
        kill -0 "$probe_pid"
        grep -q "listening at: 127.0.0.1:$port" "$dir/probe.log" && break
        sleep 1
    done
    grep -q "listening at: 127.0.0.1:$port" "$dir/probe.log"
    probe() {
        code=$(curl -s --max-time 4 --noproxy '' -x "http://127.0.0.1:$port" -o /dev/null -w '%{http_code}' "http://$1/")
        [ "$code" = "$2" ]
        grep -F "$1:80 match $3" "$dir/probe.log" | grep -Fq "using $4"
    }
    probe direct.invalid 200 Match wan
    probe hit.invalid 502 RuleSet l2tp
    probe www.google.com 502 GeoSite l2tp
    echo UPLINK_SPLIT_OK
)

# ---------- 命令 ----------
case "${1:-}" in
    verify-split) verify_split ;;
    status)  emit_status ;;
    enable|disable)
        flag=0; value=false
        if [ "$1" = enable ]; then
            feature_allowed || { echo '{"ok":0,"error":"not_allowed"}'; exit 0; }
            [ -n "$(cfg UPLINK_L2TP_SERVER '')" ] || { echo '{"ok":0,"error":"not_configured"}'; exit 0; }
            flag=1; value=true
        fi
        mkdir -p "$CFG_DIR" && printf '%s\n' "$flag" > "$ENABLED_FILE.$$" && mv -f "$ENABLED_FILE.$$" "$ENABLED_FILE" || {
            rm -f "$ENABLED_FILE.$$"; echo '{"ok":0,"error":"save_failed"}'; exit 0
        }
        [ "$flag" = 0 ] || state_write connecting ""
        tick || { echo '{"ok":0,"error":"apply_failed"}'; exit 0; }
        printf '{"ok":1,"accepted":true,"enabled":%s}\n' "$value" ;;
    reload)
        tick || { printf '{"ok":0,"reloaded":false}\n'; exit 1; }
        printf '{"ok":1,"reloaded":true}\n' ;;
    reload-assets)
        # 资产更新后调用：热重载 provider，必要时重启（geodata 变更）
        mihomo_apply_assets "${2:-rules}" || exit 1 ;;
    exits)
        _sup=false; _first=1
        resolve_exit
        [ "$_exit_mode" != unavailable ] && [ -n "$(exits_ids)" ] && _sup=true
        printf '{"ok":1,"supported":%s,"exit_mode":"%s","current":%s,"exits":[' "$_sup" "$_exit_mode" "$(emit_exit_obj)"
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
        req="$(cat)"
        choice="$(printf '%s' "$req" | jsonfilter -e '@.id' 2>/dev/null)"
        mode="$(printf '%s' "$req" | jsonfilter -e '@.mode' 2>/dev/null)"
        if [ "$mode" = default ] && [ -z "$choice" ]; then
            choice=@default
        else
            case "$choice" in ''|*[!a-zA-Z0-9._-]*) echo '{"ok":0,"error":"invalid_id"}'; exit 0 ;; esac
            [ -z "$mode" ] || { echo '{"ok":0,"error":"invalid_id"}'; exit 0; }
        fi
        tick select || echo '{"ok":0,"error":"apply_failed"}' ;;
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
