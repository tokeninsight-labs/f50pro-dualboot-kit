#!/bin/sh
# f50pro-uplink-connector.sh — 隧道连接器（up|down|status）
#
# 只做"建链/拆链"，不碰路由（路由与 kill-switch 由 f50pro-uplink.sh 统一负责）。
# 输出约定（被 f50pro-uplink.sh 解析）：
#   up      → up | started | missing_dependency:<x> | not_configured | error:<msg>
#   down    → down
#   status  → 隧道接口名，或空
#
# ⚠️ 状态：**未实测**（等待 L2TP 服务端参数）。逻辑按 OpenWrt 标准做法实现：
#    xl2tpd(LAC) + ppp(chap-secrets) [ + strongswan(PSK transport) ]
#
# 配置（/etc/f50pro/uplink/config.env，0600）：
#   UPLINK_CONNECTOR=l2tp
#   UPLINK_TUNNEL_IFACE=ppp0
#   UPLINK_PROBE_IP=1.1.1.1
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

do_up() {
    _server="$(cfg UPLINK_L2TP_SERVER "")"
    _user="$(cfg UPLINK_L2TP_USER "")"
    _pass="$(cfg UPLINK_L2TP_PASS "")"
    [ -n "$_server" ] && [ -n "$_user" ] && [ -n "$_pass" ] || { printf 'not_configured'; return 0; }

    tunnel_up && { printf 'up'; return 0; }

    have xl2tpd || { printf 'missing_dependency:xl2tpd'; return 0; }
    have pppd   || { printf 'missing_dependency:ppp'; return 0; }

    _mtu="$(cfg UPLINK_L2TP_MTU 1400)"
    _iface="$(cfg UPLINK_TUNNEL_IFACE ppp0)"

    mkdir -p /etc/ppp /var/etc 2>/dev/null || true

    # --- PPP 参数（口令放 chap-secrets，权限 600） ---
    cat > /etc/ppp/options.f50pro <<EOF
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
    if [ "$(cfg UPLINK_IPSEC_ENABLE 0)" = "1" ]; then
        _psk="$(cfg UPLINK_IPSEC_PSK "")"
        if [ -z "$_psk" ]; then printf 'error:ipsec_psk_missing'; return 0; fi
        have swanctl || { printf 'missing_dependency:strongswan'; return 0; }
        mkdir -p /etc/swanctl/conf.d 2>/dev/null || true
        cat > /etc/swanctl/conf.d/f50pro-l2tp.conf <<EOF
connections {
  f50pro-l2tp {
    version = 1
    remote_addrs = $_server
    local_addrs = %any
    proposals = aes128-sha1-modp1024,aes256-sha1-modp1024
    keyingtries = 0
    dpd_delay = 30s
    local { auth = psk }
    remote { auth = psk }
    children {
      f50pro-l2tp { mode = transport; esp_proposals = aes128-sha1,aes256-sha1 }
    }
  }
}
secrets {
  ike-f50pro { secret = "$_psk" }
}
EOF
        chmod 600 /etc/swanctl/conf.d/f50pro-l2tp.conf 2>/dev/null || true
        # 这个 BSP 的服务是 /etc/init.d/swanctl（strongswan 6）；ipsec 服务已废弃且不会拉起 charon
        if [ -x /etc/init.d/swanctl ]; then
            /etc/init.d/swanctl restart >/dev/null 2>&1 || true
        else
            /etc/init.d/ipsec restart >/dev/null 2>&1 || true
        fi
        sleep 2
        swanctl --load-all >/dev/null 2>&1 || true
        sleep 1
    fi

    # --- 启动 xl2tpd 并发起 LAC 连接 ---
    if [ -x /etc/init.d/xl2tpd ]; then /etc/init.d/xl2tpd restart >/dev/null 2>&1 || true; fi
    have xl2tpd-control || { printf 'error:xl2tpd_control_missing'; return 0; }

    # 清理旧会话后重建
    _ctl="${F50PRO_XL2TP_CTL:-/var/run/xl2tpd/l2tp-control}"
    xl2tpd-control -c "$_ctl" disconnect-lac f50pro >/dev/null 2>&1 || true
    xl2tpd-control -c "$_ctl" remove-lac f50pro >/dev/null 2>&1 || true
    # 1.3.18 的 add-lac 需要带参数（参考 /lib/netifd/proto/l2tp.sh）：
    #   add-lac <name> pppoptfile=<file> lns=<server>
    _add_out="$(xl2tpd-control -c "$_ctl" add-lac f50pro pppoptfile=/etc/ppp/options.f50pro lns="$_server" 2>&1)" || true
    _con_out="$(xl2tpd-control -c "$_ctl" connect-lac f50pro 2>&1)" || true
    case "$_add_out$_con_out" in
        *error*|*Error*|*failed*|*Failed*)
            printf 'error:l2tp_control:%s' "$(printf '%s' "$_add_out$_con_out" | tr '\n' ' ' | cut -c1-120)"
            return 0 ;;
    esac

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
    if [ -f /etc/swanctl/conf.d/f50pro-l2tp.conf ] && have swanctl; then
        swanctl --terminate --ike f50pro-l2tp >/dev/null 2>&1 || true
        rm -f /etc/swanctl/conf.d/f50pro-l2tp.conf 2>/dev/null || true
    fi
    printf 'down'
}

case "${1:-}" in
    up)     do_up ;;
    down)   do_down ;;
    status) tunnel_up && printf '%s' "$(cfg UPLINK_TUNNEL_IFACE ppp0)" || printf '' ;;
    *)      printf 'error:invalid_action' ;;
esac
