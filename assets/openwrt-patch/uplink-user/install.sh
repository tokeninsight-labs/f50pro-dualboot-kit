#!/bin/sh
# install.sh — 安装「用户门户后端」：f50pro-uplink + f50pro-sim + ACL + 用户账号
#
# 幂等：可反复执行。provision 后续会直接调用本脚本，保持与手工安装完全一致的落点。
#
# 用法：
#   ./install.sh --user-password '<机身打印密码>'      # 建/改 user 账号并安装服务
#   ./install.sh                                      # 只装服务（不动账号）
#   ./install.sh --dry-run                            # 只打印将要做的事
#
# 落点（与同目录 README.md 的落点表一致）：
#   /usr/libexec/rpcd/f50pro-uplink          rpcd exec 插件
#   /usr/libexec/rpcd/f50pro-sim
#   /usr/libexec/f50pro-uplink.sh            状态机与策略路由
#   /usr/libexec/f50pro-uplink-connector.sh  隧道连接器
#   /etc/init.d/f50pro-uplink                procd supervisor
#   /usr/share/rpcd/acl.d/f50pro-user.json   ACL 组
#   /etc/f50pro/uplink/                      配置目录（0700，含凭据，不入库）
set -eu

SRC_DIR="$(cd "$(dirname "$0")" && pwd)"
DRY=0
USER_PW=""
USER_NAME="user"

while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run) DRY=1 ;;
        --user-password) shift; USER_PW="${1:-}" ;;
        --user-name)     shift; USER_NAME="${1:-user}" ;;
        -h|--help) sed -n '3,20p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "未知参数：$1" >&2; exit 2 ;;
    esac
    shift
done

run() {
    if [ "$DRY" = "1" ]; then echo "  [dry] $*"; else "$@"; fi
}

say() { echo "==> $*"; }

say "1/6 目录与权限"
run mkdir -p /etc/f50pro/uplink /usr/libexec/rpcd /usr/share/rpcd/acl.d /etc/init.d
run chmod 700 /etc/f50pro/uplink
run chmod 600 /etc/f50pro/uplink/config.env 2>/dev/null || true

say "2/6 安装状态机、连接器与配置拉取器"
run install -m 0755 "$SRC_DIR/f50pro-uplink.sh" /usr/libexec/f50pro-uplink.sh
run install -m 0755 "$SRC_DIR/f50pro-uplink-connector.sh" /usr/libexec/f50pro-uplink-connector.sh
run install -m 0755 "$SRC_DIR/f50pro-sync.sh" /usr/libexec/f50pro-sync.sh
run install -m 0755 "$SRC_DIR/f50pro-cfgpull.sh" /usr/libexec/f50pro-cfgpull.sh
run install -m 0755 "$SRC_DIR/f50pro-report.sh" /usr/libexec/f50pro-report.sh

say "3/6 安装 rpcd 插件"
run install -m 0755 "$SRC_DIR/f50pro-uplink.rpcd" /usr/libexec/rpcd/f50pro-uplink
run install -m 0755 "$SRC_DIR/f50pro-sim.rpcd" /usr/libexec/rpcd/f50pro-sim

run install -m 0755 "$SRC_DIR/f50pro-wifi.rpcd" /usr/libexec/rpcd/f50pro-wifi

say "4/6 安装 init 与 ACL"
run install -m 0755 "$SRC_DIR/f50pro-uplink.init" /etc/init.d/f50pro-uplink
run install -m 0755 "$SRC_DIR/f50pro-cfgpull.init" /etc/init.d/f50pro-cfgpull
run install -m 0755 "$SRC_DIR/f50pro-report.init" /etc/init.d/f50pro-report
run install -m 0644 "$SRC_DIR/f50pro-user.acl.json" /usr/share/rpcd/acl.d/f50pro-user.json

say "5/6 用户账号（${USER_NAME}）"
if [ -n "$USER_PW" ]; then
    if grep -q "^${USER_NAME}:" /etc/passwd 2>/dev/null; then
        say "    账号已存在，更新密码"
    else
        run sh -c "echo '${USER_NAME}:x:1000:1000:F50 Pro User:/var:/bin/false' >> /etc/passwd"
        run sh -c "echo '${USER_NAME}:!:0:0:99999:7:::' >> /etc/shadow"
        run sh -c "grep -q '^${USER_NAME}:' /etc/group || echo '${USER_NAME}:x:1000:' >> /etc/group"
    fi
    if [ "$DRY" = "1" ]; then
        echo "  [dry] passwd $USER_NAME （设置机身打印密码）"
    else
        printf '%s\n%s\n' "$USER_PW" "$USER_PW" | passwd "$USER_NAME" >/dev/null
        echo "    已设置密码"
    fi
else
    echo "    （未提供 --user-password，跳过密码设置）"
fi

say "6/6 LAN 分流转发、rpcd 登录映射与服务"
# TUN 不属于 WAN 区域。仅允许 LAN 主动转发到专用 IPv4 TUN。
run uci set firewall.f50tun=zone
run uci set firewall.f50tun.name=f50tun
run uci set firewall.f50tun.family=ipv4
run uci set firewall.f50tun.device=f50tun0
run uci set firewall.f50tun.input=REJECT
run uci set firewall.f50tun.output=ACCEPT
run uci set firewall.f50tun.forward=REJECT
run uci set firewall.f50lan_tun=forwarding
run uci set firewall.f50lan_tun.src=lan
run uci set firewall.f50lan_tun.dest=f50tun
run uci commit firewall
run /etc/init.d/firewall reload

if [ "$DRY" = "1" ]; then
    echo "  [dry] uci 写入 rpcd 登录段（$USER_NAME → ACL 组 f50pro-user）并 reload"
else
    uci -q delete "rpcd.${USER_NAME}_acl" >/dev/null 2>&1 || true
    uci set "rpcd.${USER_NAME}_acl=login"
    uci set "rpcd.${USER_NAME}_acl.username=${USER_NAME}"
    # 关键：rpcd 的 login 段必须有 password 指针，否则 session.login 一律 Permission denied。
    #   $p$<账户名> = "用 /etc/shadow 里该账户的口令"
    uci set "rpcd.${USER_NAME}_acl.password=\$p\$${USER_NAME}"
    uci add_list "rpcd.${USER_NAME}_acl.read=f50pro-user"
    uci add_list "rpcd.${USER_NAME}_acl.write=f50pro-user"
    uci commit rpcd
    /etc/init.d/rpcd reload >/dev/null 2>&1 || /etc/init.d/rpcd restart >/dev/null 2>&1 || true
    /etc/init.d/f50pro-uplink enable >/dev/null 2>&1 || true
    /etc/init.d/f50pro-uplink restart >/dev/null 2>&1 || true
    # 拉取器：未配置 cfgpull.conf 时只待机，无副作用
    /etc/init.d/f50pro-cfgpull enable >/dev/null 2>&1 || true
    /etc/init.d/f50pro-cfgpull restart >/dev/null 2>&1 || true
    /etc/init.d/f50pro-report enable >/dev/null 2>&1 || true
    /etc/init.d/f50pro-report restart >/dev/null 2>&1 || true
fi

echo
echo "✓ 完成。自检："
echo "    ubus call f50pro-uplink status"
echo "    ubus call f50pro-sim status"
echo "    （用 user 账号验证越权：应只能调 README.md 白名单里列出的方法）"
