#!/bin/sh
# f50pro-cfgpull.sh — 拉取签名配置并原子渲染到 /etc/f50pro/uplink/
#
# 职责只有三件：
#   1) 用每台设备自己的 device.key 计算 HMAC，向管理端拉取 uplink.json + .sig
#   2) 用 usign 公钥验签（默认失败即拒绝写入）
#   3) 把 payload 渲染成设备侧文件：config.env / exits.json / rules.dns / rules.ip
#
# 绝不覆盖：
#   - enabled（用户开关）
#   - selected_exit（用户在设备门户选的出口）
#
# 用法：
#   f50pro-cfgpull.sh            # 拉一次（cron/procd 定时调用）
#   f50pro-cfgpull.sh daemon     # 常驻：每 CFGPULL_INTERVAL 秒拉一次（默认 900，带 0–60s 抖动）
#   f50pro-cfgpull.sh render F   # 只渲染本地 payload（离线测试 / 排障）
#
# 配置：/etc/f50pro/uplink/cfgpull.conf（0600）
#   CFGPULL_URL=https://admin.example.com
#   CFGPULL_DEVICE_ID=645R4678
#   CFGPULL_INTERVAL=900
#   CFGPULL_INSECURE=0            # 1 = 跳过 TLS 证书校验（仅调试）
#   CFGPULL_ALLOW_UNSIGNED=0      # 1 = 无 usign/公钥时也写入（仅调试，默认拒绝）
#
# 依赖：jsonfilter（OpenWrt 自带）、openssl（计算 HMAC）、usign（验签）、
#       curl / uclient-fetch / wget 任一（HTTP 客户端）。
set -u

CFG_DIR="${F50PRO_UPLINK_CFG_DIR:-/etc/f50pro/uplink}"
STATE_DIR="${F50PRO_UPLINK_STATE_DIR:-/tmp/run}"
CONF="$CFG_DIR/cfgpull.conf"
KEY_FILE="$CFG_DIR/device.key"
PUB_FILE="$CFG_DIR/pubkey.usign"
LOG_FILE="$STATE_DIR/f50pro-cfgpull.state"
LOGGER="${F50PRO_UPLINK_LOGGER:-logger}"
UPLINK_BIN="${F50PRO_UPLINK_BIN:-/usr/libexec/f50pro-uplink.sh}"

log() { "$LOGGER" -t f50pro-cfgpull "$*" 2>/dev/null || true; }
have() { command -v "$1" >/dev/null 2>&1; }

mkdir -p "$STATE_DIR" "$CFG_DIR" 2>/dev/null || true

state_write() {
    printf 'LAST=%s\nSTATUS=%s\nDETAIL=%s\n' "$(date +%s)" "$1" "${2:-}" > "$LOG_FILE" 2>/dev/null || true
}

conf_get() {
    [ -r "$CONF" ] || return 0
    ( . "$CONF" >/dev/null 2>&1; eval "printf '%s' \"\${$1:-}\"" ) 2>/dev/null || true
}

json_esc() {
    printf '%s' "$1" | tr '\n\r' '  ' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/	/ /g'
}

# 单引号把值包成 config.env 里可安全 source 的形式
sh_quote() {
    printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

hmac_hex() {   # hmac_hex <hexkey> <data>
    printf '%s' "$2" | openssl dgst -sha256 -mac HMAC -macopt "hexkey:$1" -binary 2>/dev/null \
        | od -An -v -tx1 | tr -d ' \n'
}

# ---------------------------------------------------------------- HTTP

fetch_one() {   # fetch_one <url> <out> <device> <ts> <sig>
    local _furl _fout _fdev _fts _fsig _fins
    _furl="$1"; _fout="$2"; _fdev="$3"; _fts="$4"; _fsig="$5"
    if have curl; then
        _fins=""
        [ "$(conf_get CFGPULL_INSECURE)" = "1" ] && _fins="-k"
        # shellcheck disable=SC2086
        curl -fsS --max-time 20 $_fins \
            -H "X-F50-Device: $_fdev" -H "X-F50-Ts: $_fts" -H "X-F50-Sig: $_fsig" \
            -o "$_fout" "$_furl"
        return $?
    fi
    if have uclient-fetch; then
        _fins=""
        [ "$(conf_get CFGPULL_INSECURE)" = "1" ] && _fins="--no-check-certificate"
        # shellcheck disable=SC2086
        uclient-fetch -q $_fins -O "$_fout" \
            --header "X-F50-Device: $_fdev" --header "X-F50-Ts: $_fts" --header "X-F50-Sig: $_fsig" \
            "$_furl"
        return $?
    fi
    if have wget; then
        _fins=""
        [ "$(conf_get CFGPULL_INSECURE)" = "1" ] && _fins="--no-check-certificate"
        # shellcheck disable=SC2086
        wget -q $_fins -O "$_fout" \
            --header="X-F50-Device: $_fdev" --header="X-F50-Ts: $_fts" --header="X-F50-Sig: $_fsig" \
            "$_furl"
        return $?
    fi
    log "missing_dependency:curl|uclient-fetch|wget"
    return 1
}

# ---------------------------------------------------------------- 渲染

render_payload() {   # render_payload <payload.json>
    _p="$1"
    [ -r "$_p" ] || { log "payload_missing"; return 1; }
    have jsonfilter || { log "missing_dependency:jsonfilter"; return 1; }

    _stage="$(mktemp -d "$CFG_DIR/.stage.XXXXXX" 2>/dev/null)" || { log "staging_failed"; return 1; }

    jf() { jsonfilter -i "$_p" -e "$1" 2>/dev/null | head -1; }

    # ---- config.env（L2TP + 特性开关）----
    _server="$(jf '@.l2tp.server')"
    _user="$(jf '@.l2tp.user')"
    _pass="$(jf '@.l2tp.pass')"
    _psk="$(jf '@.l2tp.psk')"
    _mtu="$(jf '@.l2tp.mtu')"
    _ipsec="$(jf '@.l2tp.ipsec')"
    _allowed="$(jf '@.feature_allowed')"
    [ -n "$_mtu" ] || _mtu=1400
    [ "$_allowed" = "true" ] && _allowed=1 || _allowed=0
    case "$_ipsec" in true|1) _ipsec=1 ;; *) _ipsec=0 ;; esac

    {
        echo "UPLINK_CONNECTOR=l2tp"
        echo "UPLINK_TUNNEL_IFACE=ppp0"
        echo "UPLINK_PROBE_IP=1.1.1.1"
        printf 'UPLINK_L2TP_SERVER=%s\n' "$(sh_quote "$_server")"
        printf 'UPLINK_L2TP_USER=%s\n' "$(sh_quote "$_user")"
        printf 'UPLINK_L2TP_PASS=%s\n' "$(sh_quote "$_pass")"
        printf 'UPLINK_L2TP_MTU=%s\n' "$(sh_quote "$_mtu")"
        printf 'UPLINK_IPSEC_ENABLE=%s\n' "$_ipsec"
        printf 'UPLINK_IPSEC_PSK=%s\n' "$(sh_quote "$_psk")"
        printf 'UPLINK_FEATURE_ALLOWED=%s\n' "$_allowed"
    } > "$_stage/config.env"

    # ---- exits.json（设备侧 SOCKS5 出口池）----
    # payload.exits 已按设备字段（id/label/region/host/port/user/pass）输出
    _ids="$(jsonfilter -i "$_p" -e '@.exits[*].id' 2>/dev/null)"
    _body=""
    for _id in $_ids; do
        [ -n "$_id" ] || continue
        _label="$(jf "@.exits[@.id='$_id'].label")"
        _region="$(jf "@.exits[@.id='$_id'].region")"
        _host="$(jf "@.exits[@.id='$_id'].host")"
        _port="$(jf "@.exits[@.id='$_id'].port")"
        _eu="$(jf "@.exits[@.id='$_id'].user")"
        _ep="$(jf "@.exits[@.id='$_id'].pass")"
        [ -n "$_host" ] || continue
        [ -n "$_body" ] && _body="$_body,"
        _body="$_body{\"id\":\"$(json_esc "$_id")\",\"label\":\"$(json_esc "$_label")\",\"region\":\"$(json_esc "$_region")\",\"host\":\"$(json_esc "$_host")\",\"port\":${_port:-1080},\"user\":\"$(json_esc "$_eu")\",\"pass\":\"$(json_esc "$_ep")\"}"
    done
    _selected="$(jf '@.default_socks5_id')"
    printf '{"exits":[%s],"selected":"%s"}\n' "$_body" "$(json_esc "$_selected")" > "$_stage/exits.json"

    # ---- 规则（供规则引擎/排障使用；设备侧规则引擎接入前先落盘）----
    jsonfilter -i "$_p" -e '@.rules.dns_block[*]' > "$_stage/rules.dns" 2>/dev/null || true
    jsonfilter -i "$_p" -e '@.rules.ip_block[*]' > "$_stage/rules.ip" 2>/dev/null || true

    # ---- 首次默认开关：只在 enabled 文件不存在时写 ----
    if [ ! -e "$CFG_DIR/enabled" ]; then
        _def="$(jf '@.default_enabled')"
        case "$_def" in
            true|1) printf '1\n' > "$_stage/enabled" ;;
            false|0|"") printf '0\n' > "$_stage/enabled" ;;
        esac
    fi

    chmod 600 "$_stage"/* 2>/dev/null || true
    # 原子替换；enabled 若有值一并带过去（仅首次）
    for _f in config.env exits.json rules.dns rules.ip enabled; do
        [ -e "$_stage/$_f" ] || continue
        mv -f "$_stage/$_f" "$CFG_DIR/$_f" || { rm -rf "$_stage"; log "apply_failed:$_f"; return 1; }
    done
    rm -rf "$_stage"
    sha256sum "$_p" 2>/dev/null | awk '{print $1}' > "$CFG_DIR/.config.sha256" 2>/dev/null || true
    return 0
}

reload_uplink() {
    [ "${F50PRO_UPLINK_NO_RELOAD:-0}" = "1" ] && return 0
    [ -x "$UPLINK_BIN" ] || return 0
    "$UPLINK_BIN" reload >/dev/null 2>&1 || true
}

# ---------------------------------------------------------------- 拉取

do_fetch() {
    _base="$(conf_get CFGPULL_URL)"
    _dev="$(conf_get CFGPULL_DEVICE_ID)"
    if [ -z "$_base" ] || [ -z "$_dev" ]; then
        log "not_configured"
        return 0
    fi
    [ -r "$KEY_FILE" ] || { state_write error "device_key_missing"; log "device_key_missing"; return 1; }

    _key="$(tr -d '[:space:]' < "$KEY_FILE" 2>/dev/null)"
    case "$_key" in
        ""|*[!0-9a-fA-F]*) state_write error "device_key_invalid"; log "device_key_invalid"; return 1 ;;
    esac
    have openssl || { state_write error "missing_dependency:openssl"; log "missing_dependency:openssl"; return 1; }

    _ts="$(date +%s)"
    _tmp="$(mktemp -d /tmp/f50pro-cfgpull.XXXXXX 2>/dev/null)" || return 1
    _json_path="/v1/device/$_dev/uplink.json"
    _sig_path="/v1/device/$_dev/uplink.json.sig"

    _sig="$(hmac_hex "$_key" "$_dev
$_ts
$_json_path")"
    if ! fetch_one "${_base%/}$_json_path" "$_tmp/payload" "$_dev" "$_ts" "$_sig"; then
        rm -rf "$_tmp"; state_write error "fetch_failed"; log "fetch_failed:config"; return 1
    fi
    _sig="$(hmac_hex "$_key" "$_dev
$_ts
$_sig_path")"
    if ! fetch_one "${_base%/}$_sig_path" "$_tmp/sig" "$_dev" "$_ts" "$_sig"; then
        rm -rf "$_tmp"; state_write error "fetch_failed"; log "fetch_failed:sig"; return 1
    fi

    # 验签：默认失败即拒绝；没有公钥/工具时也拒绝（除非显式允许调试）
    if have usign && [ -r "$PUB_FILE" ]; then
        if ! usign -V -q -p "$PUB_FILE" -x "$_tmp/sig" -m "$_tmp/payload" >/dev/null 2>&1; then
            rm -rf "$_tmp"; state_write error "signature_invalid"; log "signature_invalid"; return 1
        fi
    elif [ "$(conf_get CFGPULL_ALLOW_UNSIGNED)" = "1" ]; then
        log "warning:unsigned_allowed"
    else
        rm -rf "$_tmp"; state_write error "signature_unavailable"; log "signature_unavailable"; return 1
    fi

    if ! render_payload "$_tmp/payload"; then
        rm -rf "$_tmp"; state_write error "render_failed"; log "render_failed"; return 1
    fi
    rm -rf "$_tmp"
    state_write ok ""
    reload_uplink
    return 0
}

# ---------------------------------------------------------------- 入口

case "${1:-fetch}" in
    render)
        [ -n "${2:-}" ] || { echo "用法：$0 render <payload.json>" >&2; exit 2; }
        render_payload "$2" && { echo '{"ok":1,"rendered":true}'; } \
            || { echo '{"ok":0,"error":"render_failed"}'; exit 1; }
        ;;
    daemon)
        _interval="$(conf_get CFGPULL_INTERVAL)"
        case "$_interval" in ''|*[!0-9]*) _interval=900 ;; esac
        _backoff="$_interval"
        while :; do
            if do_fetch; then
                _backoff="$_interval"
            else
                # 失败退避：interval → 3× → 封顶 15 分钟（成功后恢复正常间隔）
                _backoff=$((_backoff * 3))
                [ "$_backoff" -gt 900 ] && _backoff=900
            fi
            # 0–60s 抖动，避免一批设备同时打点
            sleep "$((_backoff + (RANDOM % 60)))" 2>/dev/null || sleep "$_backoff"
        done
        ;;
    fetch|"")
        if do_fetch; then
            echo '{"ok":1}'
        else
            echo '{"ok":0,"error":"fetch_failed"}'
            exit 1
        fi
        ;;
    *)
        echo "用法：$0 [fetch|daemon|render <payload.json>]" >&2
        exit 2
        ;;
esac
