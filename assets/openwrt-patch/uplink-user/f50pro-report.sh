#!/bin/sh
# f50pro-report.sh — 把设备运行状态上报给管理端（HMAC 鉴权）
#
# 上报内容只有运行信息与配置指纹，**绝不包含** L2TP/SOCKS5 凭据。
# 数据来源：
#   - f50pro-uplink.sh status（enabled/state/mode/iface/error/当前出口）
#   - /etc/f50pro/uplink/ 下的 config.env / .config.sha256 / exits.json /
#     selected_exit / assets.versions（已同步的资产版本）
#
# 用法：
#   f50pro-report.sh           # 上报一次
#   f50pro-report.sh daemon    # 常驻：每 REPORT_INTERVAL 秒上报（默认 60）
#
# 复用 cfgpull 的连接配置（/etc/f50pro/uplink/cfgpull.conf）：
#   CFGPULL_URL=https://admin.example.com
#   CFGPULL_DEVICE_ID=SIM00001
#   REPORT_INTERVAL=60
#   CFGPULL_INSECURE=0            # 仅调试
#
# 依赖：openssl（HMAC）、jsonfilter、多入口使用 curl 和 flock。
set -u

CFG_DIR="${F50PRO_UPLINK_CFG_DIR:-/etc/f50pro/uplink}"
# shellcheck source=f50pro-sync.sh
. "$(dirname "$0")/f50pro-sync.sh"
CONF="$CFG_DIR/cfgpull.conf"
KEY_FILE="$CFG_DIR/device.key"
CONFIG_FILE="$CFG_DIR/config.env"
UPLINK_BIN="${F50PRO_UPLINK_BIN:-/usr/libexec/f50pro-uplink.sh}"
CFGPULL_BIN="${F50PRO_CFGPULL_BIN:-/usr/libexec/f50pro-cfgpull.sh}"
LOGGER="${F50PRO_UPLINK_LOGGER:-logger}"

log() { "$LOGGER" -t f50pro-report "$*" 2>/dev/null || true; }
have() { command -v "$1" >/dev/null 2>&1; }

cfg() {   # 读 config.env 里的变量
    _key="$1"; _def="${2:-}"
    if [ -r "$CONFIG_FILE" ]; then
        ( . "$CONFIG_FILE" 2>/dev/null; eval "printf '%s' \"\${$_key:-$_def}\"" ) 2>/dev/null || printf '%s' "$_def"
    else
        printf '%s' "$_def"
    fi
}

json_esc() {
    printf '%s' "$1" | tr '\n\r' '  ' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/	/ /g'
}

file_mtime() {
    [ -r "$1" ] || { printf '0'; return 0; }
    _m="$(stat -c %Y "$1" 2>/dev/null || true)"
    [ -n "$_m" ] || _m="$(stat -f %m "$1" 2>/dev/null || true)"
    [ -n "$_m" ] || _m=0
    printf '%s' "$_m"
}

do_report() {
    local rc=0
    sync_start || { log invalid_sync_settings; return 1; }
    [ -n "$_base" ] || { log not_configured; return 0; }
    if [ "${1:-}" = confirm ]; then
        origin_known "$2" || return 1
        _base=$2
    elif [ "$(date +%s)" -lt "$_retry_at" ]; then
        return 1
    fi
    [ -r "$KEY_FILE" ] || { log "device_key_missing"; return 1; }
    have openssl || { log "missing_dependency:openssl"; return 1; }
    have jsonfilter || { log "missing_dependency:jsonfilter"; return 1; }

    # 精简版 BusyBox tr 只传显式空白，避免误删十六进制字符。
    _key="$(tr -d ' \t\r\n' < "$KEY_FILE" 2>/dev/null)"
    case "$_key" in
        ""|*[!0-9a-fA-F]*) log "device_key_invalid"; return 1 ;;
    esac

    _status="$("$UPLINK_BIN" status 2>/dev/null || true)"
    ujf() { printf '%s' "$_status" | jsonfilter -e "$1" 2>/dev/null | head -1; }

    _state="$(ujf '@.state')"; [ -n "$_state" ] || _state="down"
    _mode="$(ujf '@.mode')"
    _iface="$(ujf '@.iface')"
    _error="$(ujf '@.error')"
    _enabled="$(ujf '@.enabled')"
    case "$_enabled" in true|1) _enabled=true ;; *) _enabled=false ;; esac

    _allowed="$(cfg UPLINK_FEATURE_ALLOWED 1)"
    case "$_allowed" in 1|true) _allowed=true ;; *) _allowed=false ;; esac

    _sha="$(head -1 "$CFG_DIR/.config.sha256" 2>/dev/null | tr -d ' \t\r\n')"
    _age=0
    _mt="$(file_mtime "$CFG_DIR/.config.sha256")"
    _now="$(date +%s)"
    case "$_mt" in ''|0|*[!0-9]*) _age=0 ;; *) [ "$_mt" -le "$_now" ] && _age=$((_now - _mt)) ;; esac

    # Only the resolved node is current. An empty ID can be an explicit choice.
    _sel="$(ujf '@.exit.id')"
    _exit_count="$(jsonfilter -i "$CFG_DIR/exits.json" -e '@.exits[*].id' 2>/dev/null | wc -l | tr -d ' ')"
    case "$_exit_count" in ''|*[!0-9]*) _exit_count=0 ;; esac
    # 与拉取器原子替换的版本清单取同一份快照。
    _tmp="$(mktemp /tmp/f50pro-report.XXXXXX 2>/dev/null)" || return 1
    _asset_count=0
    _assets_sha=''
    if [ -r "$CFG_DIR/assets.versions" ]; then
        cat "$CFG_DIR/assets.versions" > "$_tmp" || { rm -f "$_tmp"; return 1; }
        _asset_count="$(awk 'NF{n++} END{print n+0}' "$_tmp")"
        _assets_sha="$(sha256sum "$_tmp" | awk '{print $1}')"
    fi

    _uptime="$(cut -d. -f1 /proc/uptime 2>/dev/null || printf '0')"
    case "$_uptime" in ''|*[!0-9]*) _uptime=0 ;; esac
    _ver="$(conf_get F50PRO_CLIENT_VERSION)"

    _remote=''
    # Omitting the boot ID on a confirmation would signal that diagnostics were disabled.
    if [ "$(conf_get REPORT_DIAGNOSTICS)" = 1 ] && [ -x /usr/libexec/f50diag ] && [ -r /proc/sys/kernel/random/boot_id ]; then
        _remote=',"remote_boot":"'"$(cat /proc/sys/kernel/random/boot_id)"'"'
    fi
    cat > "$_tmp" <<EOF
{"state":"$(json_esc "$_state")","error":"$(json_esc "$_error")","mode":"$(json_esc "$_mode")","iface":"$(json_esc "$_iface")","enabled":$_enabled,"feature_allowed":$_allowed,"config_sha256":"$(json_esc "$_sha")","config_age_sec":$_age,"selected_exit_id":"$(json_esc "$_sel")","exit_count":$_exit_count,"asset_count":$_asset_count,"assets_sha256":"$_assets_sha","client_version":"$(json_esc "$_ver")","uptime_sec":$_uptime$_remote}
EOF

    _path="/v1/device/$_dev/status"
    _reply="$(mktemp /tmp/f50pro-reply.XXXXXX)" || { rm -f "$_tmp"; return 1; }
    (ulimit -f 16 && sync_request "$_path" "$_reply" status "$_tmp") || rc=$?
    if [ "$rc" = 0 ] && [ "$_strict" = 1 ] && [ "$(jsonfilter -i "$_reply" -e '@.ok' 2>/dev/null)" != true ]; then
        rc=1
    fi
    if [ "$rc" = 0 ]; then
        if [ "${1:-}" != confirm ] && [ -n "$_remote" ] && grep -q '"remote"' "$_reply"; then
            {
                /usr/libexec/f50diag "${_base%/}" "$_dev" "$(conf_get REPORT_DIAGNOSTICS_LAB)" <&3 >/dev/null 2>&1 &
            } 3< "$_reply"
        fi
        if [ "${1:-}" = sync ]; then
            _version="$(jsonfilter -i "$_reply" -e '@.config_version' 2>/dev/null)"
            _digest="$(jsonfilter -i "$_reply" -e '@.config_sha256' 2>/dev/null)"
        fi
        rm -f "$_tmp" "$_reply"
        return 0
    fi
    rm -f "$_tmp" "$_reply"
    log "report_failed"
    return "$rc"
}

ack_if_changed() {
    # Candidate validation already reported the previous state.
    if [ "$_sha" != "$(cat "$CFG_DIR/.config.sha256" 2>/dev/null)" ] ||
       [ "$_assets_sha" != "$(sha256sum "$CFG_DIR/assets.versions" 2>/dev/null | awk '{print $1}')" ]; then
        do_report
    fi
}

report_and_sync() {
    local _version='' _digest='' _reported_origin rc=0
    do_report sync || rc=$?
    if [ "$rc" != 0 ]; then
        [ "$rc" = 75 ] && [ "$_origins" != "$_primary" ] && [ -x "$CFGPULL_BIN" ] || return 1
        "$CFGPULL_BIN" recover "$_base" >/dev/null && ack_if_changed
        return $?
    fi
    [ -n "$_base" ] || return 0
    # Process a version hint only against the origin that issued it.
    if [ "$_base" != "$_primary" ] && [ "$(date +%s)" -ge "$_probe_at" ] && [ -x "$CFGPULL_BIN" ]; then
        _reported_origin=$_base
        if "$CFGPULL_BIN" probe "$_base" >/dev/null; then
            sync_start || return 1
            if [ "$_base" != "$_reported_origin" ]; then ack_if_changed; return $?; fi
        fi
    fi
    case "$_version" in ''|0*|*[!0-9]*) return 0 ;; esac
    [ "${#_version}" -le 19 ] || return 0
    case "$_digest" in *[!0-9a-f]*) return 0 ;; esac
    [ -z "$_digest" ] || [ "${#_digest}" = 64 ] || return 0
    if [ "$_version" = "$(cat "$CFG_DIR/config_version" 2>/dev/null)" ] &&
       [ -n "$_sha" ] && [ "${_digest:-$_sha}" = "$_sha" ]; then
        return 0
    fi
    # 响应只触发本地拉取器，应用成功后补报一次，不递归拉取。
    if have flock && [ -x "$CFGPULL_BIN" ] && "$CFGPULL_BIN" fetch >/dev/null; then
        do_report || true
    fi
    return 0
}

case "${1:-once}" in
    once|fetch|"") report_and_sync ;;
    confirm) [ "$#" = 2 ] && do_report confirm "$2" ;;
    daemon)
        _interval="$(conf_get REPORT_INTERVAL)"
        case "$_interval" in ''|0*|*[!0-9]*) _interval=60 ;; esac
        while :; do
            report_and_sync || true
            sleep "$_interval"
        done
        ;;
    *)
        echo "用法：$0 [once|daemon]" >&2
        exit 2
        ;;
esac
