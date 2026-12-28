#!/bin/sh
# f50pro-cfgpull.sh — 拉取签名配置并原子渲染到 /etc/f50pro/uplink/
#
# 职责：
#   1) 用每台设备自己的 device.key 计算 HMAC，向管理端拉取 uplink.json + .sig
#   2) 用 usign 公钥验签（默认失败即拒绝写入）
#   3) 把 payload 渲染成设备侧文件：config.env / exits.json（访问规则不再走这里，见 assets[]）
#   4) 按 payload.assets[] 做**版本检查**，只下载 rev/sha256 变了的资产（rule-provider / geodata），
#      校验解压后的 sha256，原子替换（留 .prev），然后热重载 mihomo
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
MIHOMO_DIR="${F50PRO_UPLINK_MIHOMO_DIR:-$CFG_DIR/mihomo}"
AV_FILE="$CFG_DIR/assets.versions"    # 每行：<name> <rev> <sha256>（设备侧缓存，不是权威）
ETAG_FILE="$CFG_DIR/etag"
VERSION_FILE="$CFG_DIR/config_version"
RENDER_CHECK="$CFG_DIR/.rendered.sha256"
CACHE_CHECK="$CFG_DIR/.sync.sha256"
RELOAD_PENDING="$CFG_DIR/.reload-pending"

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
    local _furl _fout _fdev _fts _fsig _fins _match
    _furl="$1"; _fout="$2"; _fdev="$3"; _fts="$4"; _fsig="$5"
    if have curl; then
        _fins=""
        [ "$(conf_get CFGPULL_INSECURE)" = "1" ] && _fins="-k"
        # 只有配置请求传第六个参数，不把条件头带到签名、资产请求。
        if [ "$#" = 6 ]; then
            _match="$6"
            set -- -D "$_tmp/headers" -w '%{http_code}'
            [ -z "$_match" ] || set -- "$@" -H "If-None-Match: $_match"
        else
            set --
        fi
        curl -fsS --max-time 20 $_fins "$@" \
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
        printf 'UPLINK_L2TP_SERVER=%s\n' "$(sh_quote "$_server")"
        printf 'UPLINK_L2TP_USER=%s\n' "$(sh_quote "$_user")"
        printf 'UPLINK_L2TP_PASS=%s\n' "$(sh_quote "$_pass")"
        printf 'UPLINK_L2TP_MTU=%s\n' "$(sh_quote "$_mtu")"
        printf 'UPLINK_IPSEC_ENABLE=%s\n' "$_ipsec"
        printf 'UPLINK_IPSEC_PSK=%s\n' "$(sh_quote "$_psk")"
        printf 'UPLINK_FEATURE_ALLOWED=%s\n' "$_allowed"
    } > "$_stage/config.env" || { rm -rf "$_stage"; return 1; }

    # ---- exits.json（设备侧 SOCKS5 出口池）----
    # payload.exits 已按设备字段（id/label/region/host/port/user/pass）输出
    [ "$(jsonfilter -i "$_p" -t '@.exits' 2>/dev/null)" = array ] || { rm -rf "$_stage"; return 1; }
    case "$(jf '@.exits')" in
        '[]'|'[ ]') _ids='' ;;
        '['*']')
            _ids="$(jsonfilter -i "$_p" -e '@.exits[*].id' 2>/dev/null)"
            _count="$(jsonfilter -i "$_p" -e '@.exits[*]' 2>/dev/null | wc -l)"
            [ -n "$_ids" ] && [ "$(printf '%s\n' "$_ids" | sort -u | wc -l)" -eq "$_count" ] || { rm -rf "$_stage"; return 1; } ;;
        *) rm -rf "$_stage"; return 1 ;;
    esac
    _body=""
    if [ -n "$_ids" ] && printf '%s\n' "$_ids" | grep -Eqv '^[A-Za-z0-9._-]+$'; then
        rm -rf "$_stage"; return 1
    fi
    for _id in $_ids; do
        _label="$(jf "@.exits[@.id='$_id'].label")"
        _region="$(jf "@.exits[@.id='$_id'].region")"
        _host="$(jf "@.exits[@.id='$_id'].host")"
        _port="$(jf "@.exits[@.id='$_id'].port")"
        _eu="$(jf "@.exits[@.id='$_id'].user")"
        _ep="$(jf "@.exits[@.id='$_id'].pass")"
        case "$_port" in ''|*[!0-9]*) rm -rf "$_stage"; return 1 ;; esac
        [ -n "$_host" ] && [ "$_port" -gt 0 ] && [ "$_port" -le 65535 ] || { rm -rf "$_stage"; return 1; }
        [ -n "$_body" ] && _body="$_body,"
        _body="$_body{\"id\":\"$(json_esc "$_id")\",\"label\":\"$(json_esc "$_label")\",\"region\":\"$(json_esc "$_region")\",\"host\":\"$(json_esc "$_host")\",\"port\":${_port:-1080},\"user\":\"$(json_esc "$_eu")\",\"pass\":\"$(json_esc "$_ep")\"}"
    done
    _selected="$(jf '@.default_socks5_id')"
    if [ -z "$_ids" ]; then _selected=''
    elif ! printf '%s\n' "$_ids" | grep -Fxq -e "$_selected"; then rm -rf "$_stage"; return 1; fi
    printf '{"exits":[%s],"selected":"%s"}\n' "$_body" "$(json_esc "$_selected")" > "$_stage/exits.json" || { rm -rf "$_stage"; return 1; }

    # 说明：payload.rules{dns_block,ip_block} 已废弃（无消费者）。访问规则走 assets[]
    # 的 role，由 sync_assets 分别落成域名和 CIDR 的 rule-provider。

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
    for _f in config.env exits.json enabled; do
        [ -e "$_stage/$_f" ] || continue
        mv -f "$_stage/$_f" "$CFG_DIR/$_f" || { rm -rf "$_stage"; log "apply_failed:$_f"; return 1; }
    done
    rm -rf "$_stage"
    _digest="$(sha256sum "$_p")" || return 1
    printf '%s\n' "${_digest%% *}" > "$CFG_DIR/.config.sha256" || return 1
    sha256sum "$CFG_DIR/config.env" "$CFG_DIR/exits.json" "$CFG_DIR/.config.sha256" > "$RENDER_CHECK"
}

# 只复用完整验签并应用过的版本。缺失或损坏的本地文件要走 200 恢复。
cache_valid() {
    [ ! -e "$RELOAD_PENDING" ] && [ -s "$ETAG_FILE" ] && [ -s "$CACHE_CHECK" ] && [ -f "$CFG_DIR/enabled" ] &&
        have usign && sha256sum -c "$RENDER_CHECK" >/dev/null 2>&1 &&
        sha256sum -c "$CACHE_CHECK" >/dev/null 2>&1
}

save_cache() {
    # 只接收与已验签配置的 SHA-256 前 16 字节对应的强 ETag。
    [ "$_verified" = 1 ] && [ "$_code" = 200 ] && [ -s "$_tmp/headers" ] && [ -n "$_list" ] || return 0
    _tag="$(awk 'tolower($1)=="etag:" {gsub(/\r/,"",$2); tag=$2} END {print tag}' "$_tmp/headers")"
    [ "$_tag" = "\"$(printf '%.32s' "$_sha_config")\"" ] || return 0
    [ -n "$_version" ] || return 0
    printf '%s\n' "$_tag" > "$ETAG_FILE.tmp" || return 1
    sha256sum "$CONF" "$PUB_FILE" "$VERSION_FILE" "$AV_FILE" "$RENDER_CHECK" >> "$_tmp/checks" || return 1
    cp "$_tmp/checks" "$CACHE_CHECK.tmp" && mv -f "$CACHE_CHECK.tmp" "$CACHE_CHECK" &&
        mv -f "$ETAG_FILE.tmp" "$ETAG_FILE"
}

reload_uplink() {
    [ "${F50PRO_UPLINK_NO_RELOAD:-0}" = "1" ] && return 0
    [ -x "$UPLINK_BIN" ] || return 1
    "$UPLINK_BIN" reload >/dev/null 2>&1 || return 1
    [ "$ASSETS_CHANGED" = 1 ] || return 0
    "$UPLINK_BIN" reload-assets "$_asset_mode" >/dev/null 2>&1
}

# ---------------------------------------------------------------- 资产同步

asset_target() {   # asset_target <kind> <role> <name> → 设备侧落点
    case "$1" in
        rule-provider)
            # 落点由 role 决定（设备只认 role，不靠资产名猜）
            case "$2" in
                allow|deny|allow-ipcidr|deny-ipcidr) printf '%s/ruleset/uplink-%s.yaml' "$MIHOMO_DIR" "$2" ;;
                *) return 1 ;;
            esac
            ;;
        geodata) [ "$3" != mihomo ] || return 1  # reserved standalone executable
            printf '%s/%s' "$MIHOMO_DIR" "$3" ;;
        *) return 1 ;;
    esac
}

download_asset() {
    _ts="$(date +%s)"
    _sig="$(hmac_hex "$_key" "$_dev
$_ts
$_apath")"
    if ! fetch_one "${_base%/}$_apath" "$_stage/asset.gz" "$_dev" "$_ts" "$_sig"; then
        log "asset_fetch_failed:$_name"; return 1
    fi
    if ! $_gunzip "$_stage/asset.gz" > "$_stage/asset.raw" 2>/dev/null; then
        log "asset_gunzip_failed:$_name"; return 1
    fi
    if [ "$(sha256sum "$_stage/asset.raw" | awk '{print $1}')" != "$_sha" ]; then
        log "asset_sha_mismatch:$_name"; return 1
    fi
    [ -f "$_target" ] && cp -f "$_target" "$_target.prev" 2>/dev/null
    if ! cp "$_stage/asset.raw" "$_target.tmp" || ! mv -f "$_target.tmp" "$_target"; then
        rm -f "$_target.tmp"
        log "asset_apply_failed:$_name"; return 1
    fi
    chmod 644 "$_target" 2>/dev/null || true
    ASSETS_CHANGED=1
    [ "$_kind" = geodata ] && _asset_mode=geodata
    log "asset_updated:$_name:rev=$_rev:kind=$_kind:role=${_role:-none}"
}

# 只有显式清单可以撤销规则。旧版配置缺少 assets 时保持本地文件。
sync_assets() {
    _ap="$1"
    : > "$_tmp/checks" || return 1
    _list="$(jsonfilter -i "$_ap" -e '@.assets' 2>/dev/null)"
    case "$_list" in
        '') return 0 ;;
        '[]'|'[ ]') _names='' ;;
        '['*']') _names="$(jsonfilter -i "$_ap" -e '@.assets[*].name' 2>/dev/null)" || return 1
                 [ -n "$_names" ] || return 1 ;;
        *) return 1 ;;
    esac
    if have gunzip; then _gunzip="gunzip -c"; else _gunzip="gzip -dc"; fi
    mkdir -p "$MIHOMO_DIR/ruleset" || return 1
    _stage="$_tmp"
    _roles=''
    : > "$_stage/versions" || return 1
    _jfa() { jsonfilter -i "$_ap" -e "@.assets[@.name='$_name'].$1" 2>/dev/null | head -1; }
    for _name in $_names; do
        case "$_name" in ''|.*|*[!A-Za-z0-9._-]*) log "asset_name_invalid"; return 1 ;; esac
        _engine="$(_jfa engine)"
        case "$_engine" in ''|mihomo) : ;; *) continue ;; esac
        _kind="$(_jfa kind)"
        _role="$(_jfa role)"
        _rev="$(_jfa rev)"
        _sha="$(_jfa sha256)"
        _apath="$(_jfa path)"
        _target="$(asset_target "$_kind" "$_role" "$_name")" || { log "asset_unsupported:$_name"; return 1; }
        if [ "$_kind" = rule-provider ]; then
            case " $_roles " in *" $_role "*) log "asset_role_conflict:$_role"; return 1 ;; esac
            _roles="$_roles $_role"
        fi
        [ -n "$_apath" ] && [ -n "$_rev" ] && [ -n "$_sha" ] || return 1
        # 按下发顺序记录实际文件版本。下载失败保留仍可用的旧版，下一轮重试。
        _old=''
        if [ -f "$_target" ] && [ -r "$AV_FILE" ]; then
            _actual="$(sha256sum "$_target" | awk '{print $1}')"
            _old="$(awk -v n="$_name" -v h="$_actual" '$1==n && $3==h {print; exit}' "$AV_FILE")"
        fi
        _line="$_name $_rev $_sha"
        if [ "$_old" != "$_line" ] && ! download_asset; then
            _incomplete=1
            [ -n "$_old" ] || continue
            _line="$_old"
        fi
        if [ "$_kind" = rule-provider ] && [ ! -f "$_target.managed" ]; then
            : > "$_target.managed" || return 1
        fi
        printf '%s\n' "$_line" >> "$_stage/versions" || return 1
        printf '%s  %s\n' "$_sha" "$_target" >> "$_tmp/checks" || return 1
    done
    for _role in allow deny allow-ipcidr deny-ipcidr; do
        case " $_roles " in *" $_role "*) continue ;; esac
        _target="$(asset_target rule-provider "$_role" '')"
        [ -f "$_target" ] || continue
        # 旧版本未标记接管，用版本表识别旧文件，保留未接管的配网基线。
        if [ ! -f "$_target.managed" ]; then
            [ -r "$AV_FILE" ] || continue
            _actual="$(sha256sum "$_target" | awk '{print $1}')"
            awk -v h="$_actual" '$3==h {found=1} END {exit !found}' "$AV_FILE" || continue
        fi
        rm -f "$_target" "$_target.prev" "$_target.managed" || return 1
        ASSETS_CHANGED=1
    done
    # 先记录待重载类型，再提交版本表，重试时可直接使用已校验的文件。
    if [ "$ASSETS_CHANGED" = 1 ]; then
        printf '%s\n' "$_asset_mode" > "$RELOAD_PENDING" || return 1
    fi
    if ! cmp -s "$_stage/versions" "$AV_FILE"; then
        cp "$_stage/versions" "$AV_FILE.tmp" && mv -f "$AV_FILE.tmp" "$AV_FILE" || return 1
    fi
    return 0
}

# ---------------------------------------------------------------- 拉取

# 定时检查与状态上报可能同时触发，后台服务不能继承锁。
do_fetch() (
    if have flock; then
        exec 8>"$STATE_DIR/f50pro-cfgpull.lock" || return 1
        flock -n 8 || return 1
    fi
    fetch_config 8>&-
)

fetch_config() {
    _base="$(conf_get CFGPULL_URL)"
    _dev="$(conf_get CFGPULL_DEVICE_ID)"
    if [ -z "$_base" ] || [ -z "$_dev" ]; then
        log "not_configured"
        return 0
    fi
    [ -r "$KEY_FILE" ] || { state_write error "device_key_missing"; log "device_key_missing"; return 1; }

    # 精简版 BusyBox tr 会把字符类名里的 a、c、e 也从十六进制串中删掉。
    _key="$(tr -d ' \t\r\n' < "$KEY_FILE" 2>/dev/null)"
    case "$_key" in
        ""|*[!0-9a-fA-F]*) state_write error "device_key_invalid"; log "device_key_invalid"; return 1 ;;
    esac
    have openssl || { state_write error "missing_dependency:openssl"; log "missing_dependency:openssl"; return 1; }

    _ts="$(date +%s)"
    _tmp="$(mktemp -d /tmp/f50pro-cfgpull.XXXXXX 2>/dev/null)" || return 1
    _json_path="/v1/device/$_dev/uplink.json"
    _sig_path="/v1/device/$_dev/uplink.json.sig"

    _etag=''
    if have curl && cache_valid; then
        _etag="$(head -1 "$ETAG_FILE")"
        [ "$_etag" = "\"$(cut -c1-32 "$CFG_DIR/.config.sha256")\"" ] || _etag=''
    fi
    _sig="$(hmac_hex "$_key" "$_dev
$_ts
$_json_path")"
    if ! _code="$(fetch_one "${_base%/}$_json_path" "$_tmp/payload" "$_dev" "$_ts" "$_sig" "$_etag")"; then
        rm -rf "$_tmp"; state_write error "fetch_failed"; log "fetch_failed:config"; return 1
    fi
    if [ "$_code" = 304 ] && [ -n "$_etag" ]; then
        rm -rf "$_tmp"; state_write ok "not_modified assets_changed=0"; return 0
    fi
    # uclient-fetch / wget 无统一状态码输出，沿用完整下载和验签。
    if { [ -n "$_code" ] && [ "$_code" != 200 ]; } || [ ! -s "$_tmp/payload" ]; then
        rm -rf "$_tmp"; state_write error "bad_config_response"; return 1
    fi
    _sig="$(hmac_hex "$_key" "$_dev
$_ts
$_sig_path")"
    if ! fetch_one "${_base%/}$_sig_path" "$_tmp/sig" "$_dev" "$_ts" "$_sig"; then
        rm -rf "$_tmp"; state_write error "fetch_failed"; log "fetch_failed:sig"; return 1
    fi

    # 验签：默认失败即拒绝；没有公钥/工具时也拒绝（除非显式允许调试）
    _verified=0
    if have usign && [ -r "$PUB_FILE" ]; then
        if ! usign -V -q -p "$PUB_FILE" -x "$_tmp/sig" -m "$_tmp/payload" >/dev/null 2>&1; then
            rm -rf "$_tmp"; state_write error "signature_invalid"; log "signature_invalid"; return 1
        fi
        _verified=1
    elif [ "$(conf_get CFGPULL_ALLOW_UNSIGNED)" = "1" ]; then
        log "warning:unsigned_allowed"
    else
        rm -rf "$_tmp"; state_write error "signature_unavailable"; log "signature_unavailable"; return 1
    fi

    apply_payload
    _rc=$?
    rm -rf "$_tmp"
    return "$_rc"
}

apply_payload() {
    case "$(jsonfilter -i "$_tmp/payload" -e '@.feature_allowed' 2>/dev/null)" in
        true|false|1|0) ;;
        *) state_write error invalid_config; return 1 ;;
    esac
    _device_id="$(jsonfilter -i "$_tmp/payload" -e '@.device_id' 2>/dev/null)"
    if [ -n "$_device_id" ] && [ "$_device_id" != "$_dev" ]; then
        state_write error wrong_device; return 1
    fi
    _version="$(jsonfilter -i "$_tmp/payload" -e '@.version' 2>/dev/null)"
    case "$_version" in 0*|*[!0-9]*) state_write error invalid_version; return 1 ;; esac
    _sha_config="$(sha256sum "$_tmp/payload")" || return 1
    _sha_config="${_sha_config%% *}"
    # 开始变更前使上次的条件请求失效，中途断电或部分下载失败也能恢复。
    rm -f "$ETAG_FILE" || return 1
    _rendered=0
    if [ ! -f "$CFG_DIR/enabled" ] || [ "$(cat "$VERSION_FILE" 2>/dev/null)" != "$_version" ] ||
       [ "$(cat "$CFG_DIR/.config.sha256" 2>/dev/null)" != "$_sha_config" ] ||
       ! sha256sum -c "$RENDER_CHECK" >/dev/null 2>&1; then
        if ! render_payload "$_tmp/payload"; then
            state_write error render_failed; return 1
        fi
        _rendered=1
    fi
    ASSETS_CHANGED=0
    _asset_mode=rules
    if [ -f "$RELOAD_PENDING" ]; then
        ASSETS_CHANGED=1
        [ "$(cat "$RELOAD_PENDING")" = geodata ] && _asset_mode=geodata
    fi
    _incomplete=0
    if ! sync_assets "$_tmp/payload"; then
        rm -f "$CFG_DIR/.config.sha256"
        state_write error assets_sync_failed; return 1
    fi
    if [ "$_rendered" = 1 ] || [ "$ASSETS_CHANGED" = 1 ]; then
        if ! reload_uplink; then
            rm -f "$CFG_DIR/.config.sha256"
            state_write error reload_failed; return 1
        fi
        rm -f "$RELOAD_PENDING" || return 1
    fi
    if [ "$_rendered" = 1 ]; then
        printf '%s\n' "$_version" > "$VERSION_FILE.tmp" && mv -f "$VERSION_FILE.tmp" "$VERSION_FILE" || return 1
    fi
    if [ "$_incomplete" = 1 ]; then
        state_write error assets_incomplete; return 1
    fi
    save_cache || { state_write error cache_write_failed; return 1; }
    state_write ok "assets_changed=$ASSETS_CHANGED"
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
        case "$_interval" in ''|0*|*[!0-9]*) _interval=900 ;; esac
        _backoff=60
        while :; do
            if do_fetch; then
                _delay="$_interval"
                _backoff=60
            else
                _delay="$_backoff"
                _backoff=$((_backoff * 3))
                [ "$_backoff" -gt 900 ] && _backoff=900
            fi
            _jitter="${RANDOM:-0}"
            sleep "$((_delay + _jitter % 61))" 2>/dev/null || sleep "$_delay"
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
