#!/bin/sh
# Shared by the puller and reporter. Only the puller changes origin under its lock.
STATE_DIR="${F50PRO_UPLINK_STATE_DIR:-/tmp/run}"
ORIGIN_STATE="$STATE_DIR/f50pro-origin.state"

# Read literal settings (including the provisioner's quoted values), never run them.
conf_get() {
    [ -r "$CONF" ] || return 0
    awk -v key="$1=" 'index($0,key)==1 {v=substr($0,length(key)+1)}
        END {q=substr(v,1,1); if ((q=="\047" || q=="\"") && substr(v,length(v))==q) v=substr(v,2,length(v)-2); print v}' "$CONF"
}

sync_start() {
    local first second origin stamp active since probe_at candidate retry delay
    _dev=$(conf_get CFGPULL_DEVICE_ID)
    _primary=$(conf_get CFGPULL_URL)
    _base=''
    [ -n "$_primary" ] && [ -n "$_dev" ] || return 0
    case "$_dev" in *[!A-Za-z0-9_.-]*|[!A-Za-z0-9]*) return 1 ;; esac
    [ "${#_dev}" -le 64 ] || return 1
    first=$(conf_get CFGPULL_BACKUP_URL_1)
    second=$(conf_get CFGPULL_BACKUP_URL_2)
    _origins=''
    _strict=0
    if [ -n "$first$second" ]; then
        _strict=1
        have curl && have flock && [ "$(conf_get CFGPULL_INSECURE)" != 1 ] && [ "$(conf_get CFGPULL_ALLOW_UNSIGNED)" != 1 ] || return 1
    fi
    for origin in "$_primary" "$first" "$second"; do
        [ -n "$origin" ] || continue
        case "$origin" in
            https://*) ;;
            http://*) [ "$_strict" = 0 ] || return 1 ;;
            *) return 1 ;;
        esac
        origin=$(printf '%s\n' "${origin%/}" | awk '{print tolower($0)}')
        case "$origin" in https://*) origin=${origin%:443} ;; esac
        case "${origin#*://}" in ''|*[!a-z0-9.:-]*) return 1 ;; esac
        printf '%s\n' "${origin#*://}" | awk -F: '
            NF > 2 || !length($1) || length($1)>253 || (NF==2 && ($2 !~ /^[1-9][0-9]*$/ || $2>65535)) {exit 1}
            {n=split($1,a,"[.]"); for(i=1;i<=n;i++) if (!length(a[i]) || length(a[i])>63 || a[i] ~ /^-|-$|[^a-z0-9-]/) exit 1}' || return 1
        case " $_origins " in *" $origin "*) continue ;; esac
        _origins="${_origins:+$_origins }$origin"
    done
    _primary=${_origins%% *}
    _current=$_primary
    _since=0; _probe_at=0; _candidate=''; _retry_at=0; _delay=0
    if [ "$_origins" != "$_primary" ]; then
        _stamp=$(sha256sum "$CONF") || return 1
        _stamp=${_stamp%% *}
        if [ -f "$ORIGIN_STATE" ] && read -r stamp active since probe_at candidate retry delay < "$ORIGIN_STATE" &&
           [ "$stamp" = "$_stamp" ] && origin_known "$active" && { [ "$candidate" = - ] || origin_known "$candidate"; } &&
           printf '%s\n' "$since" "$probe_at" "$retry" "$delay" | awk '
             !/^(0|[1-9][0-9]*)$/ || length>10 || (NR==4 && $1>900) {exit 1}'; then
            _current=$active; _since=$since; _probe_at=$probe_at; _candidate=$candidate
            _retry_at=$retry; _delay=$delay
        fi
    fi
    _base=$_current
}

origin_known() {
    local item
    for item in $_origins; do [ "$item" != "$1" ] || return 0; done
    return 1
}

# A request always uses one validated origin and a fresh path-bound HMAC. Return 75 only
# for transport / gateway failures. Never follow a redirect with device headers.
sync_request() {  # path, output, [config etag | status body]
    local path="$1" out="$2" kind="${3:-asset}" ts sig url http rc=0 post='' etag=''
    case "$path" in /*) ;; *) return 1 ;; esac
    ts=$(date +%s)
    sig=$(printf '%s\n%s\n%s' "$_dev" "$ts" "$path" | openssl dgst -sha256 -mac HMAC -macopt "hexkey:$_key" -binary 2>/dev/null | od -An -v -tx1 | tr -d ' \n')
    [ "${#sig}" = 64 ] || return 1
    url="$_base$path"
    case "$kind" in
        status) post=$4 ;;
        config) etag=$4; _code='' ;;
    esac
    if have curl; then
        set -- -q -gfsS --connect-timeout 6 --max-time 20 -o "$out" -w '%{http_code}' \
            -H "X-F50-Device: $_dev" -H "X-F50-Ts: $ts" -H "X-F50-Sig: $sig"
        if [ "$_strict" = 0 ] && [ "$(conf_get CFGPULL_INSECURE)" = 1 ]; then set -- "$@" -k; fi
        if [ -n "$post" ]; then
            set -- "$@" -H 'Content-Type: application/json' --data-binary "@$post"
        elif [ "$kind" = config ]; then
            set -- "$@" -D "$_tmp/headers"
            [ -z "$etag" ] || set -- "$@" -H "If-None-Match: $etag"
        fi
        http=$(curl "$@" "$url") || rc=$?
        case "$http" in 4??|500) log "http_error:$http"; return 1 ;; esac
        case "$rc" in
            0|22) ;;
            5|6|7|16|18|28|35|52|55|56|60|92|95|97) log "transport_error:$rc"; return 75 ;;
            *) return 1 ;;
        esac
        if [ "$kind" = config ]; then _code=$http; fi
        case "$http" in
            200) [ "$rc" = 0 ] ;;
            304) [ -n "$etag" ] ;;
            3??|502|503|504) log "origin_error:$http"; return 75 ;;
            *) log "http_error:$http"; return 1 ;;
        esac
        return $?
    fi
    # Keep old single-origin clients working. They do not support classified retries.
    [ "$_strict" = 0 ] || return 1
    set -- -q -O "$out"
    if [ "$(conf_get CFGPULL_INSECURE)" = 1 ]; then set -- "$@" --no-check-certificate; fi
    if have uclient-fetch; then
        if [ -n "$post" ]; then set -- "$@" --header 'Content-Type: application/json' --post-data "$(cat "$post")"; fi
        uclient-fetch "$@" --header "X-F50-Device: $_dev" --header "X-F50-Ts: $ts" --header "X-F50-Sig: $sig" "$url"
        return $?
    fi
    if [ -n "$post" ]; then set -- "$@" '--header=Content-Type: application/json' "--post-data=$(cat "$post")"; fi
    wget "$@" "--header=X-F50-Device: $_dev" "--header=X-F50-Ts: $ts" "--header=X-F50-Sig: $sig" "$url"
}
