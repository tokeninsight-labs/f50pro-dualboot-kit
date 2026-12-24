"""用户门户后端（uplink-user 资产）的离线测试。

覆盖：
  1. 所有 shell 脚本语法（sh -n）
  2. ACL 形状：只授予白名单方法，**不得**出现 openclash / unisoc / file
  3. rpcd 插件的 `list` 输出可被 JSON 解析、且方法集合与契约一致
  4. 状态机三条主分支（用桩程序跑真实脚本，不需要设备）
  5. 全仓库 lint：禁止 `$var` 紧跟非 ASCII（bash/ash 会把中文首字节并入变量名）
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
ASSET_DIR = REPO / "assets" / "openwrt-patch" / "uplink-user"
UPLINK_SH = ASSET_DIR / "f50pro-uplink.sh"
UPLINK_RPCD = ASSET_DIR / "f50pro-uplink.rpcd"
SIM_RPCD = ASSET_DIR / "f50pro-sim.rpcd"
ACL = ASSET_DIR / "f50pro-user.acl.json"
INSTALL = ASSET_DIR / "install.sh"

SHELL_FILES = sorted(
    p for p in ASSET_DIR.iterdir() if p.is_file() and p.suffix in (".sh", ".rpcd", ".init")
)


# ---------------------------------------------------------------- 1) 语法
@pytest.mark.parametrize("path", SHELL_FILES, ids=lambda p: p.name)
def test_shell_syntax(path: Path) -> None:
    r = subprocess.run(["sh", "-n", str(path)], capture_output=True, text=True)
    assert r.returncode == 0, f"{path.name}: {r.stderr}"


# ---------------------------------------------------------------- 2) ACL
def test_acl_grants_only_whitelisted_methods() -> None:
    acl = json.loads(ACL.read_text(encoding="utf-8"))
    assert set(acl) == {"f50pro-user"}
    grp = acl["f50pro-user"]

    assert grp["read"]["ubus"] == {
        "f50pro-repeater": ["status", "scan"],
        "f50pro-sim": ["status"],
        "f50pro-uplink": ["status"],
        # rpcd 的 uci 是 ubus 对象：除了下面 "uci" 文件授权，还必须给这些方法（否则 uci.get 一律 Access denied）
        "uci": ["get", "state", "changes", "configs"],
    }
    assert grp["write"]["ubus"] == {
        "f50pro-repeater": ["connect", "disconnect"],
        "f50pro-sim": ["set_slot"],
        "f50pro-uplink": ["enable", "disable"],
        "uci": ["set", "delete", "commit", "apply", "add", "rename", "order"],
    }
    assert grp["read"]["uci"] == ["wireless", "network"]
    assert grp["write"]["uci"] == ["wireless"]


def test_acl_never_exposes_admin_surfaces() -> None:
    raw = ACL.read_text(encoding="utf-8").lower()
    for forbidden in ("openclash", "unisoc", "f50pro-updater", "f50pro-addons",
                      '"file"', "network.*write", "firewall", "dhcp"):
        assert forbidden not in raw, f"ACL 不应包含 {forbidden}"
    # 明确不允许用户读取/修改 VPN 配置
    for cfg in ("strongswan", "xl2tpd"):
        assert cfg not in raw
    # 白名单里不能出现通配
    acl = json.loads(ACL.read_text(encoding="utf-8"))
    blob = json.dumps(acl)
    assert '"*"' not in blob, "禁止使用通配符授权"


def test_uplink_admin_methods_not_granted() -> None:
    acl = json.loads(ACL.read_text(encoding="utf-8"))
    granted = set(acl["f50pro-user"]["read"]["ubus"].get("f50pro-uplink", []))
    granted |= set(acl["f50pro-user"]["write"]["ubus"].get("f50pro-uplink", []))
    assert granted == {"status", "enable", "disable"}
    for admin_only in ("reload", "diag"):
        assert admin_only not in granted


# ---------------------------------------------------------------- 3) rpcd 协议
@pytest.mark.parametrize("path", [UPLINK_RPCD, SIM_RPCD], ids=lambda p: p.name)
def test_rpcd_list_is_valid_json(path: Path) -> None:
    r = subprocess.run(["sh", str(path), "list"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    methods = json.loads(r.stdout)
    assert isinstance(methods, dict) and methods


def test_uplink_rpcd_exposes_contract_methods() -> None:
    r = subprocess.run(["sh", str(UPLINK_RPCD), "list"], capture_output=True, text=True)
    assert set(json.loads(r.stdout)) == {"status", "enable", "disable", "reload", "diag"}


def test_sim_rpcd_exposes_contract_methods() -> None:
    r = subprocess.run(["sh", str(SIM_RPCD), "list"], capture_output=True, text=True)
    assert set(json.loads(r.stdout)) == {"status", "set_slot"}


# ---------------------------------------------------------------- 4) 状态机
@pytest.fixture()
def sandbox(tmp_path: Path) -> dict[str, Path]:
    """造一套假命令（ip/ping/logger/ubus），用真实脚本跑状态机。"""
    bindir = tmp_path / "bin"
    state = tmp_path / "state"
    cfg = tmp_path / "cfg"
    for d in (bindir, state, cfg):
        d.mkdir(parents=True, exist_ok=True)

    (bindir / "logger").write_text("#!/bin/sh\nexit 0\n")
    # ip：支持 -4 route show default / -4 addr show <if> / -o link show / route replace
    (bindir / "ip").write_text(
        "#!/bin/sh\n"
        'echo "ip $*" >> "$IPLOG"\n'
        'case "$*" in\n'
        '  "-4 route show default") printf "default via 10.0.0.1 dev wwan0 proto dhcp\\n" ;;\n'
        '  "-4 addr show ppp0") [ -n "${STUB_TUNNEL_UP:-}" ] && printf "3: ppp0    inet 10.9.9.2/32 scope global ppp0\\n" || exit 1 ;;\n'
        '  *"-4 addr show "*) exit 1 ;;\n'
        '  "-o link show") printf "1: lo: <LOOPBACK> mtu 65536\\n3: ppp0: <POINTOPOINT> mtu 1400\\n" ;;\n'
        "esac\n"
        "exit 0\n"
    )
    # ping：健康检查结果由 STUB_PING_OK 控制
    (bindir / "ping").write_text(
        '#!/bin/sh\necho "ping $*" >> "$IPLOG"\n[ -n "${STUB_PING_OK:-}" ] && exit 0 || exit 1\n'
    )
    for f in bindir.iterdir():
        f.chmod(0o755)
    return {"bin": bindir, "state": state, "cfg": cfg, "tmp": tmp_path}


def _run_uplink(sandbox: dict[str, Path], args: list[str], *,
                tunnel_up: bool = False, ping_ok: bool = False) -> dict:
    env = dict(os.environ)
    env["PATH"] = f"{sandbox['bin']}:{env['PATH']}"
    env["IPLOG"] = str(sandbox["tmp"] / "ip.log")
    env["F50PRO_UPLINK_STATE_DIR"] = str(sandbox["state"])
    env["F50PRO_UPLINK_CFG_DIR"] = str(sandbox["cfg"])
    env["F50PRO_UPLINK_CONNECTOR"] = str(sandbox["tmp"] / "no-connector")
    if tunnel_up:
        env["STUB_TUNNEL_UP"] = "1"
    if ping_ok:
        env["STUB_PING_OK"] = "1"
    r = subprocess.run(["sh", str(UPLINK_SH), *args], capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def test_state_disabled_restores_direct_route(sandbox: dict[str, Path]) -> None:
    (sandbox["cfg"] / "enabled").write_text("0\n")
    out = _run_uplink(sandbox, ["reload"])
    assert out["ok"] == 1
    state = _run_uplink(sandbox, ["status"])
    assert state["enabled"] == 0 and state["state"] == "down"
    log = (sandbox["tmp"] / "ip.log").read_text()
    # 直连：恢复 default via WAN
    assert "route replace default via 10.0.0.1 dev wwan0" in log


def test_state_enabled_without_config_blocks_network(sandbox: dict[str, Path]) -> None:
    (sandbox["cfg"] / "enabled").write_text("1\n")
    (sandbox["cfg"] / "config.env").write_text("UPLINK_L2TP_SERVER=\n")
    _run_uplink(sandbox, ["reload"])
    state = _run_uplink(sandbox, ["status"])
    assert state["enabled"] == 1
    assert state["state"] == "error"
    assert state["error"] == "not_configured"
    log = (sandbox["tmp"] / "ip.log").read_text()
    assert "route replace default blackhole" in log, "未就绪时必须断网（kill-switch）"
    assert "via 10.0.0.1" not in log.split("blackhole")[-1], "不得回落直连"


def test_state_enabled_and_tunnel_healthy_goes_up(sandbox: dict[str, Path]) -> None:
    (sandbox["cfg"] / "enabled").write_text("1\n")
    (sandbox["cfg"] / "config.env").write_text("UPLINK_L2TP_SERVER=1.2.3.4\n")
    _run_uplink(sandbox, ["reload"], tunnel_up=True, ping_ok=True)
    state = _run_uplink(sandbox, ["status"], tunnel_up=True, ping_ok=True)
    assert state["enabled"] == 1 and state["state"] == "up"
    assert state["iface"] == "ppp0"
    log = (sandbox["tmp"] / "ip.log").read_text()
    assert "route replace default dev ppp0" in log


def test_enable_disable_writes_flag(sandbox: dict[str, Path]) -> None:
    out = _run_uplink(sandbox, ["enable"])
    assert out["accepted"] is True and out["enabled"] is True
    assert (sandbox["cfg"] / "enabled").read_text().strip() == "1"
    out = _run_uplink(sandbox, ["disable"])
    assert out["accepted"] is True and out["enabled"] is False
    assert (sandbox["cfg"] / "enabled").read_text().strip() == "0"


def test_status_never_leaks_credentials(sandbox: dict[str, Path]) -> None:
    (sandbox["cfg"] / "enabled").write_text("1\n")
    (sandbox["cfg"] / "config.env").write_text(
        "UPLINK_L2TP_SERVER=1.2.3.4\nUPLINK_L2TP_USER=alice\nUPLINK_L2TP_PASS=SuperSecret123\n"
        "UPLINK_IPSEC_PSK=AnotherSecret\n"
    )
    blob = json.dumps(_run_uplink(sandbox, ["status"]))
    for secret in ("SuperSecret123", "AnotherSecret", "alice", "1.2.3.4"):
        assert secret not in blob, f"status 泄露了 {secret}"


# ---------------------------------------------------------------- 5) lint
VAR_THEN_NON_ASCII = re.compile(r"\$[A-Za-z_][A-Za-z0-9_]*(?=[^\x00-\x7F])")


def test_no_bare_variable_before_non_ascii() -> None:
    """bash 3.2 / busybox ash 会把紧跟 `$var` 的中文首字节并入变量名 → unbound variable。

    已踩过三次（kit.sh 两次、install.sh 一次），这里做成全仓库闸门。
    """
    offenders = []
    for path in sorted(REPO.rglob("*")):
        if path.is_dir() or ".git" in path.parts or path.suffix not in (".sh", ".rpcd", ".init"):
            continue
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if VAR_THEN_NON_ASCII.search(line):
                offenders.append(f"{path.relative_to(REPO)}:{lineno}")
    assert not offenders, "这些位置需要在变量后加花括号： " + ", ".join(offenders)


def test_installer_is_dry_run_safe() -> None:
    r = subprocess.run(["sh", str(INSTALL), "--dry-run", "--user-password", "x"],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert "[dry]" in r.stdout
    # dry-run 不得真的写文件
    assert "/etc/f50pro" not in "".join(
        p for p in r.stdout.splitlines() if not p.strip().startswith("[dry]") and not p.strip().startswith("==>")
    )
