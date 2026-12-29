#!/bin/sh
# f50pro-uplink-connector.sh — 隧道连接器（up|down|status）
#
# 只做"建链/拆链"，不碰路由（分流与路由 由 f50pro-uplink.sh 统一负责）。
# 输出约定（被 f50pro-uplink.sh 解析）：
#   up      → up | started | missing_dependency:<x> | not_configured | error:<msg>
#   down    → down
#   status  → 隧道接口名，或空
#
# OpenWrt 连接方式：
#    xl2tpd(LAC) + ppp(chap-secrets) [ + strongswan(PSK transport) ]
#
# 配置（/etc/f50pro/uplink/config.env，0600）：
#   UPLINK_CONNECTOR=l2tp
#   UPLINK_TUNNEL_IFACE=ppp0
#   UPLINK_L2TP_SERVER=...
#   UPLINK_L2TP_USER=...
#   UPLINK_L2TP_PASS=...
#   UPLINK_L2TP_MTU=1400
#   UPLINK_IPSEC_ENABLE=1|0
#   UPLINK_IPSEC_PSK=...
set -u

CFG_DIR="${F50PRO_UPLINK_CFG_DIR:-/etc/f50pro/uplink}"
CONFIG_FILE="$CFG_DIR/config.env"
IP="${F50PRO_UPLINK_IP:-ip}"
LOGGER="${F50PRO_UPLINK_LOGGER:-logger}"

log() { "$LOGGER" -t f50pro-uplink "$*" 2>/dev/null || true; }

cfg() {
    _key="$1"; _def="${2:-}"
    if [ -r "$CONFIG_FILE" ]; then
        ( . "$CONFIG_FILE" 2>/dev/null; eval "printf '%s' \"\${$_key:-$_def}\"" ) 2>/dev/null || printf '%s' "$_def"
    else
        printf '%s' "$_def"
    fi
}

have() { command -v "$1" >/dev/null 2>&1; }

tunnel_up() {
    _want="$(cfg UPLINK_TUNNEL_IFACE ppp0)"
    "$IP" -4 addr show "$_want" 2>/dev/null | grep -q 'inet '
}

connect_lac() {
    # procd 异步启动 xl2tpd，restart 返回时控制管道可能还不存在。
    _ctl="${F50PRO_XL2TP_CTL:-/var/run/xl2tpd/l2tp-control}"
    for _attempt in 1 2 3 4 5; do
        [ -p "$_ctl" ] && break
        sleep 1
    done
    [ -p "$_ctl" ] || return 1
    xl2tpd-control -c "$_ctl" disconnect-lac f50pro >/dev/null 2>&1 || true
    xl2tpd-control -c "$_ctl" remove-lac f50pro >/dev/null 2>&1 || true
    xl2tpd-control -c "$_ctl" add-lac f50pro pppoptfile=/etc/ppp/options.f50pro lns="$1" >/dev/null 2>&1 || return 1
    xl2tpd-control -c "$_ctl" connect-lac f50pro >/dev/null 2>&1
}

ipsec_ready() {
    swanctl --list-sas --child f50pro-l2tp 2>/dev/null | grep -q 'INSTALLED, TRANSPORT'
}

ipsec_config() {
    case "$1" in ''|*[!a-zA-Z0-9._:-]*) return 1 ;; esac
    case "${3:-dynamic}" in dynamic|*[0-9.]*) ;; *) return 1 ;; esac
    _local_ts="${3:-dynamic}"
    [ "$_local_ts" = dynamic ] || _local_ts="${_local_ts}/32"
    _hex=$(printf '%s' "$2" | od -An -tx1 -v | tr -d ' \n')
    [ -n "$_hex" ] || return 1
    cat <<EOF
connections {
  f50pro-l2tp {
    version = 1
    remote_addrs = $1
    local_addrs = $3
    encap = yes
    proposals = aes256-sha256-modp2048,aes256-sha1-modp2048,aes128-sha1-modp2048
    dpd_delay = 30s
    local {
      auth = psk
    }
    remote {
      auth = psk
      id = %any
    }
    children {
      f50pro-l2tp {
        mode = transport
        reqid = 1701
        local_ts = ${_local_ts}[udp/1701]
        remote_ts = dynamic[udp/1701]
        esp_proposals = aes256-sha256,aes128-sha256,aes256-sha1,aes128-sha1
      }
    }
  }
}
secrets {
  ike-f50pro {
    secret = 0x$_hex
  }
}
EOF
}

ipsec_load() {
    for _attempt in 1 2 3 4 5; do
        swanctl --stats >/dev/null 2>&1 && break
        sleep 1
    done
    swanctl --load-all --noprompt >/dev/null 2>&1 || return 1
    swanctl --initiate --child f50pro-l2tp --timeout 15 >/dev/null 2>&1 || return 1
    ipsec_ready
}

route_source_for() {
    "$IP" -4 route get "$1" 2>/dev/null |
        sed -n 's/.* src \([^ ]*\).*/\1/p' | head -n 1
}

ipsec_up() {
    mkdir -p /etc/swanctl/conf.d || return 1
    ipsec_config "$1" "$2" "$3" > "$ipsec_file.new" && mv -f "$ipsec_file.new" "$ipsec_file" || return 1
    # xl2tpd 会自行重拨。即使 SA 在两次检查之间消失，也不能明文发送 L2TP。
    nft -f - <<'EOF' || return 1
add table inet f50_l2tp
flush table inet f50_l2tp
table inet f50_l2tp {
  chain output {
    type filter hook output priority filter; policy accept;
    udp sport 1701 udp dport 1701 ipsec out reqid 1701 accept
    udp sport 1701 udp dport 1701 drop
  }
}
EOF
    if ! swanctl --stats >/dev/null 2>&1; then
        /etc/init.d/swanctl start >/dev/null 2>&1 || return 1
        touch /var/run/f50pro-swanctl
    fi
    ipsec_load
}

ipsec_file=/etc/swanctl/conf.d/f50pro-l2tp.conf

do_up() {
    _server="$(cfg UPLINK_L2TP_SERVER "")"
    _user="$(cfg UPLINK_L2TP_USER "")"
    _pass="$(cfg UPLINK_L2TP_PASS "")"
    [ -n "$_server" ] && [ -n "$_user" ] && [ -n "$_pass" ] || { printf 'not_configured'; return 0; }

    _secure="$(cfg UPLINK_IPSEC_ENABLE 0)"
    if [ "$_secure" != 1 ] && [ -f "$ipsec_file" ]; then
        do_down >/dev/null
    elif tunnel_up; then
        if [ "$_secure" != 1 ] || ipsec_ready; then printf 'up'; return 0; fi
        do_down >/dev/null
    fi

    have xl2tpd || { printf 'missing_dependency:xl2tpd'; return 0; }
    have pppd   || { printf 'missing_dependency:ppp'; return 0; }

    _mtu="$(cfg UPLINK_L2TP_MTU 1400)"
    umask 077

    mkdir -p /etc/ppp /var/etc 2>/dev/null || true

    # --- PPP 参数（口令放 chap-secrets，权限 600） ---
    cat > /etc/ppp/options.f50pro <<EOF
nodefaultroute
ipcp-accept-local
ipcp-accept-remote
refuse-eap
require-mschap-v2
noccp
noauth
mtu $_mtu
mru $_mtu
name $_user
EOF
    chmod 600 /etc/ppp/options.f50pro 2>/dev/null || true

    _tmp="$(mktemp)"
    printf '"%s" * "%s" *\n' "$_user" "$_pass" > "$_tmp"
    chmod 600 "$_tmp"
    mv "$_tmp" /etc/ppp/chap-secrets

    # --- xl2tpd（LAC 角色） ---
    # 注意：这个 openwrt 包的 /etc/config/xl2tp 默认 use_legacy_config=1，
    # init 脚本因此固定读 /etc/xl2tpd/xl2tpd.conf（实机验证：写 /var/etc 里根本不生效）。
    _l2tp_conf="/etc/xl2tpd/xl2tpd.conf"
    mkdir -p /etc/xl2tpd 2>/dev/null || true
    if [ -f "$_l2tp_conf" ] && [ ! -f "${_l2tp_conf}.f50pro-orig" ]; then
        cp -p "$_l2tp_conf" "${_l2tp_conf}.f50pro-orig" 2>/dev/null || true
    fi
    cat > "$_l2tp_conf" <<EOF
[global]
port = 1701
access control = no

[lac f50pro]
lns = $_server
require authentication = yes
name = $_user
pppoptfile = /etc/ppp/options.f50pro
length bit = yes
redial = yes
redial timeout = 15
max redials = 10
EOF
    chmod 600 "$_l2tp_conf" 2>/dev/null || true

    # --- 可选：IPsec 保护（L2TP over IPsec，PSK + transport 模式） ---
    if [ "$_secure" = 1 ]; then
        _psk="$(cfg UPLINK_IPSEC_PSK "")"
        [ -n "$_psk" ] || { printf 'error:ipsec_psk_missing'; return 0; }
        have swanctl || { printf 'missing_dependency:strongswan'; return 0; }
        # The TUN interface may already own a default route. Pin the L2TP
        # transport selector to the source chosen for the real WAN route.
        _ipsec_src="$(route_source_for "$_server")"
        [ -n "$_ipsec_src" ] || { printf 'error:ipsec_source_unresolved'; return 0; }
        ipsec_up "$_server" "$_psk" "$_ipsec_src" || { printf 'error:ipsec_failed'; return 0; }
    fi

    # --- 启动 xl2tpd 并发起 LAC 连接 ---
    if [ -x /etc/init.d/xl2tpd ]; then /etc/init.d/xl2tpd restart >/dev/null 2>&1 || true; fi
    have xl2tpd-control || { printf 'error:xl2tpd_control_missing'; return 0; }

    connect_lac "$_server" || { printf 'error:l2tp_control'; return 0; }

    sleep 4
    tunnel_up && printf 'up' || printf 'started'
}

do_down() {
    if have xl2tpd-control; then
        _ctl="${F50PRO_XL2TP_CTL:-/var/run/xl2tpd/l2tp-control}"
        xl2tpd-control -c "$_ctl" disconnect-lac f50pro >/dev/null 2>&1 || true
        xl2tpd-control -c "$_ctl" remove-lac f50pro >/dev/null 2>&1 || true
    fi
    [ -x /etc/init.d/xl2tpd ] && /etc/init.d/xl2tpd stop >/dev/null 2>&1 || true
    if [ -f "$ipsec_file" ]; then
        nft delete table inet f50_l2tp >/dev/null 2>&1 || true
        swanctl --terminate --ike f50pro-l2tp >/dev/null 2>&1 || true
        rm -f "$ipsec_file"
        if [ -f /var/run/f50pro-swanctl ]; then
            /etc/init.d/swanctl stop >/dev/null 2>&1 && rm -f /var/run/f50pro-swanctl
        else
            swanctl --load-all --noprompt >/dev/null 2>&1 || true
        fi
    fi
    printf 'down'
}

case "${1:-}" in
    up)     do_up ;;
    down)   do_down ;;
    status) tunnel_up && printf '%s' "$(cfg UPLINK_TUNNEL_IFACE ppp0)" || printf '' ;;
    *)      printf 'error:invalid_action' ;;
esac
