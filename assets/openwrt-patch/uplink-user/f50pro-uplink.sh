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

log() { "$LOGGER" -t f50pro-uplink "$*" 2>/dev/null || true; }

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

write_mihomo_config() {   # write_mihomo_config <exit-id> → 0/1
    _id="$1"
    _host="$(exit_field "$_id" host)"
    _port="$(exit_field "$_id" port)"
    _user="$(exit_field "$_id" user)"
    _pass="$(exit_field "$_id" pass)"
    [ -n "$_host" ] && [ -n "$_port" ] || return 1
    _tun="$(tun_iface)"
    mkdir -p "$MIHOMO_DIR" 2>/dev/null || return 1
    _tmp="$MIHOMO_CFG.tmp"
    {
        printf 'mode: global\n'
        printf 'log-level: warning\n'
        printf 'ipv6: false\n'
        printf 'allow-lan: false\n'
        printf 'mixed-port: 0\n'
        printf 'proxies:\n'
        printf '  - name: exit\n'
        printf '    type: socks5\n'
        printf '    server: %s\n' "$(yaml_quote "$_host")"
        printf '    port: %s\n' "$_port"
        if [ -n "$_user" ]; then printf '    username: %s\n' "$(yaml_quote "$_user")"; fi
        if [ -n "$_pass" ]; then printf '    password: %s\n' "$(yaml_quote "$_pass")"; fi
        printf '    udp: false\n'
        printf 'proxy-groups:\n'
        printf '  - name: GLOBAL\n'
        printf '    type: select\n'
        printf '    proxies:\n'
        printf "      - 'exit'\n"
        printf 'tun:\n'
        printf '  enable: true\n'
        printf '  device: %s\n' "$(yaml_quote "$_tun")"
        printf '  stack: gvisor\n'
        printf '  auto-route: false\n'
        printf '  auto-detect-interface: false\n'
        printf 'rules: []\n'
    } > "$_tmp" 2>/dev/null || return 1
    chmod 600 "$_tmp" 2>/dev/null || true
    mv -f "$_tmp" "$MIHOMO_CFG" || return 1
    return 0
}

mihomo_start() {   # mihomo_start <exit-id>
    _id="$1"
    mihomo_bin >/dev/null 2>&1 || return 1
    write_mihomo_config "$_id" || return 1
    mihomo_stop
    mkdir -p "$STATE_DIR" 2>/dev/null || true
    ( cd "$MIHOMO_DIR" && "$(mihomo_bin)" -d "$MIHOMO_DIR" -f "$MIHOMO_CFG" >"$MIHOMO_LOG" 2>&1 & echo $! ) \
        > "$MIHOMO_PID" 2>/dev/null || return 1
    # 等 TUN 设备出现（最多 ~6s）
    _i=0
    while [ "$_i" -lt 6 ]; do
        "$IP" -o link show "$(tun_iface)" >/dev/null 2>&1 && return 0
        _i=$((_i + 1)); sleep 1
    done
    return 1
}

# 设备上是否还有别的 mihomo 实例（OpenClash 等）在占用 TUN/路由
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
    rm -f "$MIHOMO_PID" 2>/dev/null || true
    # pid 文件丢失时兜底：按 cmdline 匹配自己的配置文件，收掉残留（不碰 OpenClash）
    for _p in $(pidof clash_meta 2>/dev/null); do
        _cmd="$(tr '\0' ' ' < "/proc/$_p/cmdline" 2>/dev/null || true)"
        case "$_cmd" in
            *"$MIHOMO_CFG"*) kill "$_p" 2>/dev/null || true ;;
        esac
    done
}

tun_ready() { "$IP" -o link show "$(tun_iface)" >/dev/null 2>&1; }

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

# 数据面：mihomo（LAN → TUN → socks5）
tick_socks5() {
    _sid="$(selected_id)"
    _tun="$(tun_iface)"
    # 与 OpenClash 等其它 mihomo 实例互斥（同抢 TUN/默认路由，一起跑会时通时断）
    if other_mihomo_running; then
        route_block
        state_write error "conflict:openclash"
        return 0
    fi
    pin_socks5_host_route || true
    if ! mihomo_running || ! tun_ready; then
        if ! mihomo_start "$_sid"; then
            route_block
            state_write error "missing_dependency:mihomo"
            return 0
        fi
    fi
    # TUN 就绪后用隧道做健康检查，失败则断网（不回落直连）
    if tunnel_healthy "$_tun"; then
        state_write up ""
        route_tunnel "$_tun"
        return 0
    fi
    route_block
    state_write connecting ""
    return 0
}

tick() {
    if ! enabled || ! feature_allowed; then
        state_write down ""
        mihomo_stop
        route_clear_probe
        route_direct
        [ -x "$CONNECTOR" ] && "$CONNECTOR" down >/dev/null 2>&1 || true
        return 0
    fi

    # 有出口配置时以 socks5 数据面为主；没有才回落到 L2TP 连接器
    if has_exit_selection; then
        tick_socks5
        return 0
    fi
    mihomo_stop

    # enabled：先看隧道是否已经好了
    if _if="$(tunnel_iface)" && tunnel_healthy "$_if"; then
        state_write up ""
        route_tunnel "$_if"
        return 0
    fi

    # 未就绪：断网保护（不回落直连）
    route_block

    # 配置不完整就不反复重试（避免刷日志）
    _server="$(cfg UPLINK_L2TP_SERVER "")"
    if [ -z "$_server" ]; then
        state_write error "not_configured"
        return 0
    fi

    # 尝试建链（连接器负责去重/幂等）
    _res="$(connector up 2>/dev/null)"
    case "$_res" in
        up|started|ok) state_write connecting "" ;;
        missing_*|error:*) state_write error "$_res" ;;
        *) state_write connecting "" ;;
    esac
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
        [ -x "$CONNECTOR" ] && "$CONNECTOR" down >/dev/null 2>&1 || true
        state_write down ""
        route_direct
        printf '{"ok":1,"accepted":true,"enabled":false}\n' ;;
    reload)
        tick
        printf '{"ok":1,"reloaded":true}\n' ;;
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
