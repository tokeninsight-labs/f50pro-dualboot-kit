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
        "f50pro-uplink": ["status", "exits"],
        # rpcd 的 uci 是 ubus 对象：除了下面 "uci" 文件授权，还必须给这些方法（否则 uci.get 一律 Access denied）
        "uci": ["get", "state", "changes", "configs"],
    }
    assert grp["write"]["ubus"] == {
        "f50pro-repeater": ["connect", "disconnect"],
        "f50pro-sim": ["set_slot"],
        "f50pro-uplink": ["enable", "disable", "set_exit"],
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
    assert granted == {"status", "exits", "enable", "disable", "set_exit"}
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
    assert set(json.loads(r.stdout)) == {"status", "enable", "disable", "exits", "set_exit", "reload", "diag"}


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
    # jsonfilter 桩：只实现本脚本用到的四种表达式（macOS 上没有 jsonfilter）
    (bindir / "jsonfilter").write_text(
        "#!/usr/bin/env python3\n"
        "import json,re,sys\n"
        "args=sys.argv[1:]\n"
        "path=args[args.index('-e')+1] if '-e' in args else ''\n"
        "src=args[args.index('-i')+1] if '-i' in args else None\n"
        "doc=json.load(open(src,encoding='utf-8')) if src else json.load(sys.stdin)\n"
        "def emit(v):\n"
        "    if v is None: return\n"
        "    print('true' if v is True else ('false' if v is False else v))\n"
        "if path == '@.selected':\n"
        "    emit(doc.get('selected')); sys.exit(0)\n"
        "if path == '@.id':\n"
        "    emit(doc.get('id')); sys.exit(0)\n"
        "if path.endswith('exits[*].id'):\n"
        "    for e in (doc.get('exits') or []): emit(e.get('id'))\n"
        "    sys.exit(0)\n"
        "m=re.match(r\"@\\.exits\\[@\\.id='([^']*)'\\]\\.(\\w+)\\Z\", path)\n"
        "if m:\n"
        "    want,field=m.group(1),m.group(2)\n"
        "    for e in (doc.get('exits') or []):\n"
        "        if str(e.get('id'))==want: emit(e.get(field))\n"
        "    sys.exit(0)\n"
        "sys.exit(1)\n"
    )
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


# ---------------------------------------------------------------- 5) 出口节点（SOCKS5）
EXITS_DOC = {
    "exits": [
        {"id": "hk-01", "label": "出口-香港-01", "region": "HK", "host": "10.0.0.1", "port": 1080,
         "user": "u1", "pass": "p1"},
        {"id": "jp-02", "label": "出口-日本-02", "region": "JP", "host": "10.0.0.2", "port": 1080,
         "user": "u2", "pass": "p2"},
    ],
    "selected": "hk-01",
}


def _write_exits(sandbox: dict[str, Path], doc: dict | None = EXITS_DOC) -> None:
    if doc is None:
        (sandbox["cfg"] / "exits.json").unlink(missing_ok=True)
        return
    (sandbox["cfg"] / "exits.json").write_text(json.dumps(doc), encoding="utf-8")


def _run_stdin(sandbox: dict[str, Path], args: list[str], payload: str) -> dict:
    env = dict(os.environ)
    env["PATH"] = f"{sandbox['bin']}:{env['PATH']}"
    env["F50PRO_UPLINK_STATE_DIR"] = str(sandbox["state"])
    env["F50PRO_UPLINK_CFG_DIR"] = str(sandbox["cfg"])
    env["F50PRO_UPLINK_CONNECTOR"] = str(sandbox["tmp"] / "no-connector")
    r = subprocess.run(["sh", str(UPLINK_SH), *args], input=payload,
                       capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def test_exits_lists_public_fields_only(sandbox: dict[str, Path]) -> None:
    _write_exits(sandbox)
    out = _run_uplink(sandbox, ["exits"])
    assert out["ok"] == 1 and out["supported"] is True
    assert [e["id"] for e in out["exits"]] == ["hk-01", "jp-02"]
    assert out["current"] == {"id": "hk-01", "label": "出口-香港-01", "region": "HK"}
    blob = json.dumps(out)
    for secret in ("10.0.0.1", "10.0.0.2", '"u1"', '"p1"', '"port":'):
        assert secret not in blob, f"出口列表不得泄露 {secret}"


def test_exits_unsupported_without_config(sandbox: dict[str, Path]) -> None:
    _write_exits(sandbox, None)
    out = _run_uplink(sandbox, ["exits"])
    assert out["supported"] is False and out["exits"] == [] and out["current"] is None


def test_set_exit_persists_selection(sandbox: dict[str, Path]) -> None:
    _write_exits(sandbox)
    out = _run_stdin(sandbox, ["set_exit"], '{"id":"jp-02"}')
    assert out["ok"] == 1 and out["accepted"] is True
    assert out["current"]["id"] == "jp-02"
    assert (sandbox["cfg"] / "selected_exit").read_text().strip() == "jp-02"
    # 用户选择覆盖配置里的 selected
    assert _run_uplink(sandbox, ["status"])["exit"]["id"] == "jp-02"


def test_set_exit_rejects_unknown_and_missing(sandbox: dict[str, Path]) -> None:
    _write_exits(sandbox)
    assert _run_stdin(sandbox, ["set_exit"], '{"id":"nope"}')["error"] == "unknown_exit"
    assert _run_stdin(sandbox, ["set_exit"], '{}')["error"] == "invalid_id"
    _write_exits(sandbox, None)
    assert _run_stdin(sandbox, ["set_exit"], '{"id":"hk-01"}')["error"] == "no_exits"


def test_status_reports_current_exit(sandbox: dict[str, Path]) -> None:
    _write_exits(sandbox)
    st = _run_uplink(sandbox, ["status"])
    assert st["exit"] == {"id": "hk-01", "label": "出口-香港-01", "region": "HK"}


# ---------------------------------------------------------------- 6) 数据面（mihomo + TUN）
def _add_mihomo_stub(sandbox: dict[str, Path]) -> Path:
    """假 mihomo：记录 argv 与 config，按需创建/删除 TUN。"""
    stub = sandbox["bin"] / "mihomo-stub"
    stub.write_text(
        "#!/bin/sh\n"
        'echo "$*" >> "$MIHOMOLOG"\n'
        'cfg=$(printf "%s\\n" "$*" | sed -n "s/.*-f //p")\n'
        'cp "$cfg" "$MIHOMOLOG.cfg" 2>/dev/null || true\n'
        'trap \'rm -f "$FAKE_TUN_FILE"; exit 0\' TERM INT\n'
        '[ -n "${STUB_TUN_UP:-}" ] && : > "$FAKE_TUN_FILE"\n'
        'while :; do sleep 1; done\n'
    )
    stub.chmod(0o755)
    # ip -o link show <tun> 只在"TUN 文件存在"时成功
    (sandbox["bin"] / "ip").write_text(
        (sandbox["bin"] / "ip").read_text()
        .replace('  "-o link show") printf "1: lo: <LOOPBACK> mtu 65536\\n3: ppp0: <POINTOPOINT> mtu 1400\\n" ;;',
                 '  "-o link show f50tun0") [ -f "$FAKE_TUN_FILE" ] && printf "9: f50tun0: <POINTOPOINT,NOARP,UP> mtu 9000\\n" || exit 1 ;;\n'
                 '  "-o link show") printf "1: lo: <LOOPBACK> mtu 65536\\n3: ppp0: <POINTOPOINT> mtu 1400\\n" ;;')
        .replace('  "-4 addr show ppp0") [ -n "${STUB_TUNNEL_UP:-}" ]',
                 '  "-4 addr show f50tun0") [ -f "$FAKE_TUN_FILE" ] && printf "9: f50tun0    inet 198.18.0.1/16 scope global f50tun0\\n" && exit 0 || exit 1 ;;\n'
                 '  "-4 addr show ppp0") [ -n "${STUB_TUNNEL_UP:-}" ]')
    )
    return stub


def _run_dataplane(sandbox: dict[str, Path], args: list[str], *, stub_tun: bool = True,
                   payload: str | None = None) -> dict:
    env = dict(os.environ)
    env["PATH"] = f"{sandbox['bin']}:{env['PATH']}"
    env["IPLOG"] = str(sandbox["tmp"] / "ip.log")
    env["MIHOMOLOG"] = str(sandbox["tmp"] / "mihomo.log")
    env["FAKE_TUN_FILE"] = str(sandbox["tmp"] / "tun.present")
    env["F50PRO_UPLINK_STATE_DIR"] = str(sandbox["state"])
    env["F50PRO_UPLINK_CFG_DIR"] = str(sandbox["cfg"])
    env["F50PRO_UPLINK_CONNECTOR"] = str(sandbox["tmp"] / "no-connector")
    env["F50PRO_UPLINK_MIHOMO_BIN"] = str(sandbox["bin"] / "mihomo-stub")
    if stub_tun:
        env["STUB_TUN_UP"] = "1"
        env["STUB_PING_OK"] = "1"
    r = subprocess.run(["sh", str(UPLINK_SH), *args], input=payload or "",
                       capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def test_mihomo_config_generated_from_selected_exit(sandbox: dict[str, Path]) -> None:
    _add_mihomo_stub(sandbox)
    _write_exits(sandbox)
    (sandbox["cfg"] / "selected_exit").write_text("jp-02\n")
    (sandbox["cfg"] / "enabled").write_text("1\n")
    out = _run_dataplane(sandbox, ["reload"])
    assert out["ok"] == 1
    cfg = (sandbox["cfg"] / "mihomo" / "config.yaml").read_text()
    assert "type: socks5" in cfg
    assert "server: '10.0.0.2'" in cfg          # jp-02 的 host
    assert "port: 1080" in cfg
    assert "username: 'u2'" in cfg and "password: 'p2'" in cfg
    assert "device: 'f50tun0'" in cfg
    assert "auto-route: false" in cfg            # 路由由 kill-switch 独占
    assert oct((sandbox["cfg"] / "mihomo" / "config.yaml").stat().st_mode)[-3:] == "600"


def test_enabled_with_exit_starts_mihomo_and_routes_into_tun(sandbox: dict[str, Path]) -> None:
    _add_mihomo_stub(sandbox)
    _write_exits(sandbox)
    (sandbox["cfg"] / "enabled").write_text("1\n")
    out = _run_dataplane(sandbox, ["reload"])
    assert out["ok"] == 1
    st = _run_dataplane(sandbox, ["status"])
    assert st["state"] == "up" and st["iface"] == "f50tun0"
    log = (sandbox["tmp"] / "ip.log").read_text()
    assert "route replace default dev f50tun0" in log
    assert "-d " in (sandbox["tmp"] / "mihomo.log").read_text()


def test_switch_exit_restarts_mihomo_with_new_config(sandbox: dict[str, Path]) -> None:
    _add_mihomo_stub(sandbox)
    _write_exits(sandbox)
    (sandbox["cfg"] / "enabled").write_text("1\n")
    _run_dataplane(sandbox, ["reload"])
    first = (sandbox["tmp"] / "mihomo.log").read_text().count("-d ")
    out = _run_dataplane(sandbox, ["set_exit"], payload='{"id":"jp-02"}')
    assert out["current"]["id"] == "jp-02"
    cfg = (sandbox["cfg"] / "mihomo" / "config.yaml").read_text()
    assert "server: '10.0.0.2'" in cfg
    assert (sandbox["tmp"] / "mihomo.log").read_text().count("-d ") > first, "换出口必须重启数据面"


def test_disable_stops_mihomo_and_restores_direct(sandbox: dict[str, Path]) -> None:
    _add_mihomo_stub(sandbox)
    _write_exits(sandbox)
    (sandbox["cfg"] / "enabled").write_text("1\n")
    _run_dataplane(sandbox, ["reload"])
    _run_dataplane(sandbox, ["disable"])
    st = _run_dataplane(sandbox, ["status"])
    assert st["enabled"] == 0 and st["state"] == "down"
    log = (sandbox["tmp"] / "ip.log").read_text()
    assert "via 10.0.0.1" in log.split("dev f50tun0")[-1]


def test_without_exit_selection_falls_back_to_connector_path(sandbox: dict[str, Path]) -> None:
    _add_mihomo_stub(sandbox)
    _write_exits(sandbox, None)          # 没有出口池
    (sandbox["cfg"] / "enabled").write_text("1\n")
    (sandbox["cfg"] / "config.env").write_text("UPLINK_L2TP_SERVER=\n")
    _run_dataplane(sandbox, ["reload"])
    st = _run_dataplane(sandbox, ["status"])
    assert st["state"] == "error" and st["error"] == "not_configured"
    assert not (sandbox["cfg"] / "mihomo" / "config.yaml").exists()


def test_conflicting_mihomo_instance_blocks_and_reports(sandbox: dict[str, Path]) -> None:
    """设备上还有 OpenClash 的 mihomo 时，不得抢 TUN —— 直接断网并报 conflict:openclash。"""
    _add_mihomo_stub(sandbox)
    _write_exits(sandbox)
    (sandbox["cfg"] / "enabled").write_text("1\n")
    # 造一个"别的" clash_meta 进程：pidof 桩返回 pid，/proc 不可用时按 cmdline 判定
    (sandbox["bin"] / "pidof").write_text("#!/bin/sh\necho 4242\n")
    (sandbox["bin"] / "pidof").chmod(0o755)
    env = dict(os.environ)
    env.update({
        "PATH": f"{sandbox['bin']}:{env['PATH']}",
        "IPLOG": str(sandbox["tmp"] / "ip.log"),
        "MIHOMOLOG": str(sandbox["tmp"] / "mihomo.log"),
        "FAKE_TUN_FILE": str(sandbox["tmp"] / "tun.present"),
        "F50PRO_UPLINK_STATE_DIR": str(sandbox["state"]),
        "F50PRO_UPLINK_CFG_DIR": str(sandbox["cfg"]),
        "F50PRO_UPLINK_CONNECTOR": str(sandbox["tmp"] / "no-connector"),
        "F50PRO_UPLINK_MIHOMO_BIN": str(sandbox["bin"] / "mihomo-stub"),
    })
    r = subprocess.run(["sh", str(UPLINK_SH), "reload"], capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stderr
    st = json.loads(subprocess.run(["sh", str(UPLINK_SH), "status"], capture_output=True,
                                   text=True, env=env).stdout)
    assert st["state"] == "error" and st["error"] == "conflict:openclash"
    assert "route replace default blackhole" in (sandbox["tmp"] / "ip.log").read_text()
    assert not (sandbox["cfg"] / "mihomo" / "config.yaml").exists(), "冲突时不得启动自己的数据面"
