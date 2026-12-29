"""用户门户后端（uplink-user 资产）的离线测试。

覆盖：
  1. 所有 shell 脚本语法（sh -n）
  2. ACL 形状：只授予白名单方法，**不得**出现 openclash / unisoc / file
  3. rpcd 插件的 `list` 输出可被 JSON 解析、且方法集合与契约一致
  4. 状态机三条主分支（用桩程序跑真实脚本，不需要设备）
  5. 全仓库 lint：禁止 `$var` 紧跟非 ASCII（bash/ash 会把中文首字节并入变量名）
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
ASSET_DIR = REPO / "assets" / "openwrt-patch" / "uplink-user"
UPLINK_SH = ASSET_DIR / "f50pro-uplink.sh"
CONNECTOR_SH = ASSET_DIR / "f50pro-uplink-connector.sh"
UPLINK_RPCD = ASSET_DIR / "f50pro-uplink.rpcd"
SIM_RPCD = ASSET_DIR / "f50pro-sim.rpcd"
ACL = ASSET_DIR / "f50pro-user.acl.json"
INSTALL = ASSET_DIR / "install.sh"

SHELL_FILES = sorted(
    p for p in ASSET_DIR.iterdir() if p.is_file() and p.name != "f50pro-wifi.rpcd" and p.suffix in (".sh", ".rpcd", ".init")
)


# ---------------------------------------------------------------- 1) 语法
@pytest.mark.parametrize("path", SHELL_FILES, ids=lambda p: p.name)
def test_shell_syntax(path: Path) -> None:
    r = subprocess.run(["sh", "-n", str(path)], capture_output=True, text=True)
    assert r.returncode == 0, f"{path.name}: {r.stderr}"


def test_l2tp_ipsec_selector_uses_wan_source_outside_nft_heredoc() -> None:
    text = CONNECTOR_SH.read_text(encoding="utf-8")
    route_fn = text.index("route_source_for() {")
    nft_start = text.index("nft -f - <<'EOF'")
    assert route_fn < nft_start
    assert "_ipsec_src=\"$(route_source_for \"$_server\")\"" in text
    assert 'ipsec_config "$1" "$2" "$3"' in text
    assert "local_addrs = $3" in text


# ---------------------------------------------------------------- 2) ACL
def test_acl_grants_only_whitelisted_methods() -> None:
    acl = json.loads(ACL.read_text(encoding="utf-8"))
    assert set(acl) == {"f50pro-user"}
    grp = acl["f50pro-user"]

    assert grp["read"]["ubus"] == {
        "f50pro-repeater": ["status", "scan"],
        "f50pro-wifi": ["status"],
        "f50pro-sim": ["status"],
        "f50pro-uplink": ["status", "exits"],
    }
    assert grp["write"]["ubus"] == {
        "f50pro-repeater": ["connect", "disconnect"],
        "f50pro-wifi": ["update"],
        "session": ["destroy"],
        "f50pro-sim": ["set_slot"],
        "f50pro-uplink": ["enable", "disable", "set_exit"],
    }
    assert "uci" not in grp["read"]
    assert "uci" not in grp["write"]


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
def sandbox(tmp_path: Path) -> Iterator[dict[str, Path]]:
    """造一套假命令（ip/ping/logger/ubus），用真实脚本跑状态机。"""
    bindir = tmp_path / "bin"
    state = tmp_path / "state"
    cfg = tmp_path / "cfg"
    for d in (bindir, state, cfg):
        d.mkdir(parents=True, exist_ok=True)

    (bindir / "logger").write_text("#!/bin/sh\nexit 0\n")
    # jsonfilter 桩（macOS 上没有 jsonfilter）
    (bindir / "jsonfilter").write_text(
        "#!/usr/bin/env python3\n"
        "import json,re,sys\n"
        "args=sys.argv[1:]\n"
        "path=args[args.index('-e')+1] if '-e' in args else ''\n"
        "src=args[args.index('-i')+1] if '-i' in args else None\n"
        "doc=json.load(open(src,encoding='utf-8')) if src else json.load(sys.stdin)\n"
        "if '-t' in args: print('array' if isinstance(doc.get('exits'), list) else 'invalid'); sys.exit(0)\n"
        "def emit(v):\n"
        "    if v is None: return\n"
        "    print('true' if v is True else ('false' if v is False else v))\n"
        "if path == '@.exits':\n"
        "    print(json.dumps(doc['exits'])); sys.exit(0)\n"
        "if path == '@.selected':\n"
        "    emit(doc.get('selected')); sys.exit(0)\n"
        "if re.fullmatch(r'@\\.\\w+', path): emit(doc.get(path[2:])); sys.exit(0)\n"
        "if path.startswith('@.devices['): emit(doc['devices'][int(path[-2])]); sys.exit(0)\n"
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
        '  "-4 rule show") cat "$IPLOG.rules" 2>/dev/null ;;\n'
        '  "-4 rule add pref "*) echo "$5: from all $6 $7 lookup $9" >> "$IPLOG.rules" ;;\n'
        '  "-4 addr show ppp7") [ -f "$IPLOG.up" ] && echo "inet 10.1.0.1/32" || exit 1 ;;\n'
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
    yield {"bin": bindir, "state": state, "cfg": cfg, "tmp": tmp_path}
    pid = state / "f50pro-uplink-mihomo.pid"
    if pid.exists():
        try:
            os.kill(int(pid.read_text()), 15)
        except ProcessLookupError:
            pass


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
    assert "rule del pref 10502 iif br-lan lookup 205" in log
    assert "route replace default" not in log


def test_enabled_without_any_exit_still_serves_domestic(sandbox: dict[str, Path]) -> None:
    """白名单分流后：没有任何出口也要起 TUN（国内走直连、海外失败），不再整机 blackhole。"""
    _add_mihomo_stub(sandbox)
    _write_exits(sandbox, None)
    (sandbox["cfg"] / "enabled").write_text("1\n")
    (sandbox["cfg"] / "config.env").write_text("UPLINK_L2TP_SERVER=\n")
    _run_dataplane(sandbox, ["reload"])
    state = _run_dataplane(sandbox, ["status"])
    assert state["enabled"] == 1 and state["state"] == "up"
    log = (sandbox["tmp"] / "ip.log").read_text()
    assert "route replace default dev f50tun0 table 205 metric 10" in log
    assert "blackhole" not in log, "不应再使用整机 blackhole"


def test_tunnel_up_routes_through_tun_for_split(sandbox: dict[str, Path]) -> None:
    """L2TP 起来后入口仍是 TUN（分流在 mihomo 内部做），不是把默认路由直接指 ppp0。"""
    _add_mihomo_stub(sandbox)
    _write_exits(sandbox, {"exits": []})
    (sandbox["cfg"] / "enabled").write_text("1\n")
    (sandbox["cfg"] / "config.env").write_text("UPLINK_L2TP_SERVER=1.2.3.4\n")
    _run_dataplane(sandbox, ["reload"], stub_tun=True)
    state = _run_dataplane(sandbox, ["status"], stub_tun=True)
    assert state["enabled"] == 1 and state["state"] == "up"
    assert state["iface"] == "f50tun0"
    # 沙箱里没有真实连接器 → error 会带 missing_connector（表示海外不可用）；关键是国内路径仍在
    assert state["error"] in ("", "missing_connector")
    log = (sandbox["tmp"] / "ip.log").read_text()
    assert "route replace default dev f50tun0 table 205 metric 10" in log


def test_deny_rule_precedes_oversea_rule(sandbox: dict[str, Path]) -> None:
    """deny 必须排在 oversea 之前：命中即回直连，不能被后面的 allow 抢走。"""
    _add_mihomo_stub(sandbox)
    _write_exits(sandbox, {"exits": []})
    ruleset = sandbox["cfg"] / "mihomo" / "ruleset"
    ruleset.mkdir(parents=True, exist_ok=True)
    for role in ("deny", "allow"):
        (ruleset / f"uplink-{role}-ipcidr.yaml").write_text("payload:\n  - '192.0.2.0/24'\n")
    (ruleset / "uplink-deny.yaml").write_text("payload:\n  - '+.bad.example'\n")
    (ruleset / "uplink-allow.yaml").write_text("payload:\n  - '+.google.com'\n")
    (sandbox["cfg"] / "enabled").write_text("1\n")
    _run_dataplane(sandbox, ["reload"])
    cfg = (sandbox["cfg"] / "mihomo" / "config.yaml").read_text()
    assert "  uplink-deny:\n" in cfg and "  uplink-allow:\n" in cfg
    assert "  - RULE-SET,uplink-deny,wan\n" in cfg
    assert cfg.count("behavior: ipcidr") == 2
    assert cfg.count("behavior: domain") == 2
    assert cfg.index("RULE-SET,uplink-deny-ipcidr,wan") < cfg.index("RULE-SET,uplink-allow,")
    assert "RULE-SET,uplink-allow-ipcidr,l2tp" in cfg
    assert "    QUIC:\n      ports: [443]\n" in cfg and ",REJECT" not in cfg
    deny_at = cfg.index("- RULE-SET,uplink-deny,wan")
    allow_at = cfg.index("- RULE-SET,uplink-allow,")
    assert deny_at < allow_at, "deny 必须排在 oversea 前面"
    assert "REJECT" not in cfg, "deny 的语义是回直连，不是 REJECT"
    # 控制口只监听回环 + secret 落盘 0600（供热重载）
    assert "external-controller: '127.0.0.1:9091'" in cfg
    secret = (sandbox["cfg"] / "mihomo" / ".api.secret").read_text().strip()
    assert secret and f"secret: '{secret}'" in cfg
    assert oct((sandbox["cfg"] / "mihomo" / ".api.secret").stat().st_mode)[-3:] == "600"


def test_no_deny_provider_is_backward_compatible(sandbox: dict[str, Path]) -> None:
    """老设备没有 uplink-deny.yaml：不写该 provider、不写该规则，行为与之前一致。"""
    _add_mihomo_stub(sandbox)
    _write_exits(sandbox, None)
    ruleset = sandbox["cfg"] / "mihomo" / "ruleset"
    ruleset.mkdir(parents=True, exist_ok=True)
    (ruleset / "uplink-allow.yaml").write_text("payload:\n  - '+.google.com'\n")
    (sandbox["cfg"] / "enabled").write_text("1\n")
    _run_dataplane(sandbox, ["reload"])
    cfg = (sandbox["cfg"] / "mihomo" / "config.yaml").read_text()
    assert "uplink-deny" not in cfg
    assert "- RULE-SET,uplink-allow," in cfg


def test_reload_assets_falls_back_to_restart(sandbox: dict[str, Path]) -> None:
    """控制口不可用时 reload-assets 必须自己重启，而不是静默成功。"""
    _add_mihomo_stub(sandbox)
    _write_exits(sandbox, None)
    (sandbox["cfg"] / "enabled").write_text("1\n")
    _run_dataplane(sandbox, ["reload"])
    out = _run_dataplane(sandbox, ["reload-assets"])
    assert out["ok"] == 1 and out["applied"] is True
    assert out["mode"] in ("reload", "restart")


def test_enable_disable_writes_flag(sandbox: dict[str, Path]) -> None:
    assert _run_uplink(sandbox, ["enable"])["error"] == "not_configured"
    cfg = sandbox["cfg"] / "config.env"
    cfg.write_text("UPLINK_FEATURE_ALLOWED=0\nUPLINK_L2TP_SERVER=vpn.example\n")
    assert _run_uplink(sandbox, ["enable"])["error"] == "not_allowed"
    st = _run_uplink(sandbox, ["status"])
    assert st["feature_allowed"] is False and st["configured"] is True and not st["enabled"]
    cfg.write_text("UPLINK_FEATURE_ALLOWED=1\nUPLINK_L2TP_SERVER=vpn.example\n")
    _add_mihomo_stub(sandbox)
    out = _run_dataplane(sandbox, ["enable"])
    assert out["accepted"] is True and out["enabled"] is True
    assert (sandbox["cfg"] / "enabled").read_text().strip() == "1"
    out = _run_dataplane(sandbox, ["disable"])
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
    assert "firewall.f50tun.device=f50tun0" in r.stdout
    assert "firewall.f50lan_tun.src=lan" in r.stdout
    assert "firewall.f50lan_tun.dest=f50tun" in r.stdout
    assert "firewall.f50tun.forward=REJECT" in r.stdout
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
    env["IPLOG"] = str(sandbox["tmp"] / "ip.log")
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
        'echo "$$" > "$MIHOMOLOG.pid"\n'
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
    assert "auto-route: false" in cfg            # 路由由状态机管理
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
    assert "route replace default dev f50tun0 table 205 metric 10" in log
    assert "-d " in (sandbox["tmp"] / "mihomo.log").read_text()
    assert (sandbox["state"] / "f50pro-uplink-mihomo.pid").read_text() == (sandbox["tmp"] / "mihomo.log.pid").read_text()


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
    assert "rule del pref 10501 fwmark 0xf50 lookup 206" in log
    assert "rule del pref 10502 iif br-lan lookup 205" in log
    assert "route replace default via" not in log


def test_without_exit_selection_falls_back_to_connector_path(sandbox: dict[str, Path]) -> None:
    _add_mihomo_stub(sandbox)
    _write_exits(sandbox, None)          # 没有出口池
    (sandbox["cfg"] / "enabled").write_text("1\n")
    (sandbox["cfg"] / "config.env").write_text("UPLINK_L2TP_SERVER=\n")
    _run_dataplane(sandbox, ["reload"])
    st = _run_dataplane(sandbox, ["status"])
    assert st["state"] == "up", "分流后即使没有出口，国内也应可用"
    assert (sandbox["cfg"] / "mihomo" / "config.yaml").exists(), "应生成分流配置（MATCH,wan）"


def test_conflicting_mihomo_instance_blocks_and_reports(sandbox: dict[str, Path]) -> None:
    """设备上还有 OpenClash 的 mihomo 时，不得抢 TUN —— 保留 LAN 保护并报 conflict:openclash。"""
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
    log = (sandbox["tmp"] / "ip.log").read_text()
    assert "route replace unreachable default table 205" in log
    assert "rule del" not in log and "route replace default via" not in log
    assert "blackhole" not in log
    assert not (sandbox["cfg"] / "mihomo" / "config.yaml").exists(), "冲突时不得启动自己的数据面"


# ---------------------------------------------------------------- 6) 配置拉取器
CFGPULL_SH = ASSET_DIR / "f50pro-cfgpull.sh"

CFGPULL_PAYLOAD = {
    "feature_allowed": True,
    "default_enabled": False,
    "l2tp": {"server": "vpn.example.com", "user": "u1", "pass": "p1",
             "psk": "psk-1", "mtu": 1380, "ipsec": True},
    "exits": [
        {"id": "hk-01", "label": "出口-香港-01", "region": "HK", "host": "10.0.0.1",
         "port": 1080, "user": "eu1", "pass": "ep1"},
        {"id": "jp-02", "label": "出口-日本-02", "region": "JP", "host": "10.0.0.2",
         "port": 1081, "user": "eu2", "pass": "ep2"},
    ],
    "default_socks5_id": "jp-02",
    "rules": {"dns_block": ["ads.example.com", "tracker.example.net"],
              "ip_block": ["203.0.113.0/24"]},
}

_JSONFILTER_STUB = r'''#!/usr/bin/env python3
import json, re, sys
args = sys.argv[1:]
expr = args[args.index('-e') + 1] if '-e' in args else ''
src = args[args.index('-i') + 1] if '-i' in args else None
doc = json.load(open(src, encoding='utf-8')) if src else json.load(sys.stdin)
if '-t' in args:
    print('array' if isinstance(doc.get('exits'), list) else 'invalid')
    sys.exit(0)

def emit(v):
    if v is None:
        return
    if v is True:
        print('true')
    elif v is False:
        print('false')
    else:
        print(v)

m = re.fullmatch(r"@\.([\w.]+)\[@\.[\w]+='([^']*)'\]\.(\w+)", expr)
if m:
    path, want, field = m.groups()
    cur = doc
    for part in path.split('.'):
        cur = cur.get(part) if isinstance(cur, dict) else None
    for e in cur or []:
        if str(e.get('id') or e.get('name')) == want:
            emit(e.get(field))
    sys.exit(0)
m = re.fullmatch(r"@\.exits\[@\.id='([^']*)'\]\.(\w+)", expr)
if m:
    want, field = m.groups()
    for e in doc.get('exits') or []:
        if str(e.get('id')) == want:
            emit(e.get(field))
    sys.exit(0)
if expr.endswith('[*]'):
    cur = doc
    for part in expr[2:-3].split('.'):
        cur = cur.get(part) if isinstance(cur, dict) else None
    for v in cur or []:
        emit(v)
    sys.exit(0)
m = re.fullmatch(r"@\.([\w.]+)\[\*\]\.(\w+)", expr)
if m:
    cur = doc
    for part in m.group(1).split('.'):
        cur = cur.get(part) if isinstance(cur, dict) else None
    for v in cur or []:
        emit(v.get(m.group(2)))
    sys.exit(0)
cur = doc
for part in expr.lstrip('@.').split('.'):
    if not part:
        continue
    cur = cur.get(part) if isinstance(cur, dict) else None
emit(cur)
'''


def _cfgpull_sandbox(tmp_path: Path, payload: dict) -> dict[str, Path]:
    bindir = tmp_path / "bin"
    cfg = tmp_path / "cfg"
    state = tmp_path / "state"
    for d in (bindir, cfg, state):
        d.mkdir(parents=True, exist_ok=True)
    jf = bindir / "jsonfilter"
    jf.write_text(_JSONFILTER_STUB, encoding="utf-8")
    jf.chmod(0o755)
    logger = bindir / "logger"
    logger.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    logger.chmod(0o755)
    # Minimal BusyBox tr treats the names of character classes as literal letters.
    tr = bindir / "tr"
    tr.write_text('#!/bin/sh\n[ "$2" != "[:space:]" ] || set -- -d "space"\n'
                  f'exec "{shutil.which("tr")}" "$@"\n')
    tr.chmod(0o755)
    payload_file = tmp_path / "payload.json"
    payload_file.write_text(json.dumps(payload), encoding="utf-8")
    return {"bin": bindir, "cfg": cfg, "state": state, "payload": payload_file, "tmp": tmp_path}


def _run_cfgpull(sandbox: dict[str, Path], *args: str, env_extra: dict | None = None) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PATH"] = f"{sandbox['bin']}:{env['PATH']}"
    env["F50PRO_UPLINK_CFG_DIR"] = str(sandbox["cfg"])
    env["F50PRO_UPLINK_STATE_DIR"] = str(sandbox["state"])
    env["F50PRO_UPLINK_NO_RELOAD"] = "1"
    env["F50PRO_UPLINK_LOGGER"] = str(sandbox["bin"] / "logger")
    if env_extra:
        env.update(env_extra)
    return subprocess.run(["sh", str(CFGPULL_SH), *args], capture_output=True, text=True, env=env)


def _serve_assets(payload: dict, assets: dict[str, tuple[int, bytes]]) -> tuple[str, list[str]]:
    """起一个最小 HTTP 服务：/uplink.json + /uplink.json.sig + /assets/<name>.gz。
    assets: name -> (rev, raw)。返回 (base_url, 请求路径记录)。"""
    import gzip, hashlib, threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    hits: list[str] = []
    sig = b"unsigned"

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):  # 静音
            pass

        def do_POST(self):
            hits.append(self.path)
            self.rfile.read(int(self.headers['Content-Length']))
            hint = {'ok': True, 'config_version': payload.get('version'),
                    'config_sha256': hashlib.sha256(json.dumps(payload).encode()).hexdigest()}
            self._send(200, json.dumps(hint).encode())

        def do_GET(self):
            hits.append(self.path)
            name = self.path.rsplit("/", 1)[-1]
            if self.path.endswith("/uplink.json"):
                data = json.dumps(payload).encode()
                etag = '"' + hashlib.sha256(data).hexdigest()[:32] + '"'
                if self.headers.get("If-None-Match") == etag:
                    return self._send(304, b"", etag)
                return self._send(200, data, etag)
            if self.path.endswith("/uplink.json.sig"):
                return self._send(200, sig)
            for n, (_rev, raw) in assets.items():
                if name == f"{n}.gz":
                    return self._send(200, gzip.compress(raw))
            return self._send(404, b"")

        def _send(self, code: int, data: bytes, etag: str = ""):
            self.send_response(code)
            if etag:
                self.send_header("ETag", etag)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{srv.server_address[1]}", hits


def _asset_payload(assets: list[dict]) -> dict:
    p = dict(CFGPULL_PAYLOAD)
    p["assets"] = assets
    return p


def test_cfgpull_syncs_assets_and_skips_unchanged(tmp_path: Path) -> None:
    """版本检查：rev+sha 未变不重复下载；变了才下载、校验解压后 sha、留 .prev。"""
    import hashlib

    raw_v1 = b"payload:\n  - '+.bad.example'\n"
    sha_v1 = hashlib.sha256(raw_v1).hexdigest()
    assets = {"uplink-deny": (3, raw_v1)}
    payload = _asset_payload([{
        "name": "uplink-deny", "kind": "rule-provider", "role": "deny", "engine": "mihomo",
        "rev": 3, "sha256": sha_v1,
        "size_gz": 0, "size_raw": len(raw_v1), "path": "/assets/uplink-deny.gz",
    }])
    base, hits = _serve_assets(payload, assets)

    sandbox = _cfgpull_sandbox(tmp_path, payload)
    (sandbox["cfg"] / "cfgpull.conf").write_text(
        f"CFGPULL_URL={base}\nCFGPULL_DEVICE_ID=dev1\nCFGPULL_ALLOW_UNSIGNED=1\n"
        f"CFGPULL_INTERVAL=900\n"
    )
    (sandbox["cfg"] / "device.key").write_text("00" * 32 + "\n")

    r = _run_cfgpull(sandbox, "fetch")
    assert r.returncode == 0, r.stderr
    # role=deny → 落点固定为 uplink-deny.yaml（与资产名无关）
    target = sandbox["cfg"] / "mihomo" / "ruleset" / "uplink-deny.yaml"
    assert target.read_text() == raw_v1.decode()
    assert (sandbox["cfg"] / "assets.versions").read_text().split() == ["uplink-deny", "3", sha_v1]
    downloads = [h for h in hits if h.endswith(".gz")]
    assert downloads == ["/assets/uplink-deny.gz"], hits

    # 第二轮：本地 rev/sha 与 payload 一致 → 不再下载
    hits.clear()
    r = _run_cfgpull(sandbox, "fetch")
    assert r.returncode == 0, r.stderr
    assert [h for h in hits if h.endswith(".gz")] == []

    # 第三轮：发布新 rev → 下载、内容替换、旧内容留 .prev
    raw_v2 = b"payload:\n  - '+.worse.example'\n"
    sha_v2 = hashlib.sha256(raw_v2).hexdigest()
    assets["uplink-deny"] = (4, raw_v2)
    payload["assets"][0].update(rev=4, sha256=sha_v2)
    hits.clear()
    r = _run_cfgpull(sandbox, "fetch")
    assert r.returncode == 0, r.stderr
    assert target.read_text() == raw_v2.decode()
    assert (target.parent / "uplink-deny.yaml.prev").read_text() == raw_v1.decode()
    assert (sandbox["cfg"] / "assets.versions").read_text().split()[1] == "4"

    del payload["assets"]
    assert _run_cfgpull(sandbox, "fetch").returncode == 0
    assert target.read_bytes() == raw_v2
    payload["assets"] = []
    baseline = target.with_name("uplink-allow.yaml")
    baseline.write_text("local baseline")
    assert _run_cfgpull(sandbox, "fetch").returncode == 0
    assert not target.exists() and not target.with_suffix(".yaml.prev").exists()
    assert baseline.read_text() == "local baseline"
    assert (sandbox["cfg"] / "assets.versions").read_bytes() == b""


def test_cfgpull_rejects_sha_mismatch(tmp_path: Path) -> None:
    """解压后 sha256 对不上 → 不落盘、不推进版本（下一轮重试）。"""
    raw = b"payload:\n  - '+.bad.example'\n"
    payload = _asset_payload([{
        "name": "uplink-deny", "kind": "rule-provider", "role": "deny", "rev": 3,
        "sha256": "deadbeef" * 8, "size_gz": 0, "size_raw": len(raw), "path": "/assets/uplink-deny.gz",
    }])
    base, _ = _serve_assets(payload, {"uplink-deny": (3, raw)})
    sandbox = _cfgpull_sandbox(tmp_path, payload)
    (sandbox["cfg"] / "cfgpull.conf").write_text(
        f"CFGPULL_URL={base}\nCFGPULL_DEVICE_ID=dev1\nCFGPULL_ALLOW_UNSIGNED=1\n"
    )
    (sandbox["cfg"] / "device.key").write_text("00" * 32 + "\n")
    r = _run_cfgpull(sandbox, "fetch")
    assert r.returncode != 0
    assert "assets_incomplete" in (sandbox["state"] / "f50pro-cfgpull.state").read_text()
    assert not (sandbox["cfg"] / "mihomo" / "ruleset" / "uplink-deny.yaml").exists()
    assert (sandbox["cfg"] / "assets.versions").read_bytes() == b""


def test_cfgpull_render_writes_config_exits_and_rules(tmp_path: Path) -> None:
    sandbox = _cfgpull_sandbox(tmp_path, CFGPULL_PAYLOAD)
    (sandbox["cfg"] / "enabled").write_text("0\n")
    (sandbox["cfg"] / "selected_exit").write_text("hk-01\n")

    r = _run_cfgpull(sandbox, "render", str(sandbox["payload"]))
    assert r.returncode == 0, r.stderr

    env_text = (sandbox["cfg"] / "config.env").read_text()
    assert "UPLINK_L2TP_SERVER='vpn.example.com'" in env_text
    assert "UPLINK_L2TP_USER='u1'" in env_text
    assert "UPLINK_L2TP_PASS='p1'" in env_text
    assert "UPLINK_IPSEC_ENABLE=1" in env_text
    assert "UPLINK_L2TP_MTU='1380'" in env_text
    assert "UPLINK_FEATURE_ALLOWED=1" in env_text

    exits = json.loads((sandbox["cfg"] / "exits.json").read_text())
    assert [e["id"] for e in exits["exits"]] == ["hk-01", "jp-02"]
    assert exits["exits"][0] == {
        "id": "hk-01", "label": "出口-香港-01", "region": "HK", "host": "10.0.0.1",
        "port": 1080, "user": "eu1", "pass": "ep1",
    }
    assert exits["selected"] == "jp-02"

    # payload.rules.* 已废弃：既不落盘也不报错（老服务端仍下发时保持兼容）
    assert not (sandbox["cfg"] / "rules.dns").exists()
    assert not (sandbox["cfg"] / "rules.ip").exists()

    # 用户开关与已选出口绝不被覆盖
    assert (sandbox["cfg"] / "enabled").read_text().strip() == "0"
    assert (sandbox["cfg"] / "selected_exit").read_text().strip() == "hk-01"


def test_cfgpull_render_creates_default_enabled_once(tmp_path: Path) -> None:
    sandbox = _cfgpull_sandbox(tmp_path, CFGPULL_PAYLOAD)
    _run_cfgpull(sandbox, "render", str(sandbox["payload"]))
    assert (sandbox["cfg"] / "enabled").read_text().strip() == "0"

    # 用户后来打开，再拉一次不得覆盖
    (sandbox["cfg"] / "enabled").write_text("1\n")
    _run_cfgpull(sandbox, "render", str(sandbox["payload"]))
    assert (sandbox["cfg"] / "enabled").read_text().strip() == "1"


def test_cfgpull_render_feature_disallowed_and_empty_exits(tmp_path: Path) -> None:
    payload = {"feature_allowed": False, "l2tp": {}, "exits": [],
               "default_socks5_id": "", "rules": {"dns_block": []}}
    sandbox = _cfgpull_sandbox(tmp_path, payload)
    _run_cfgpull(sandbox, "render", str(sandbox["payload"]))
    env_text = (sandbox["cfg"] / "config.env").read_text()
    assert "UPLINK_FEATURE_ALLOWED=0" in env_text
    exits = json.loads((sandbox["cfg"] / "exits.json").read_text())
    assert exits["exits"] == [] and exits["selected"] == ""


@pytest.mark.skipif(shutil.which("openssl") is None, reason="需要 openssl 计算 HMAC")
def test_cfgpull_fetch_signs_path_and_verifies(tmp_path: Path) -> None:
    import hmac
    from hashlib import sha256

    sandbox = _cfgpull_sandbox(tmp_path, CFGPULL_PAYLOAD)
    key_hex = "00112233445566778899aabbccddeeff" * 2
    (sandbox["cfg"] / "device.key").write_text(key_hex + "\n")
    (sandbox["cfg"] / "pubkey.usign").write_text("fake-pub\n")
    (sandbox["cfg"] / "cfgpull.conf").write_text(
        "CFGPULL_URL=https://admin.example.com\nCFGPULL_DEVICE_ID=SIM00001\n")

    # 桩 curl：按 URL 写 payload/sig，并把参数记到日志
    curl = sandbox["bin"] / "curl"
    curl.write_text(
        "#!/bin/sh\n"
        'echo "$@" >> "' + str(sandbox["tmp"] / "curl.log") + '"\n'
        'out=""; last=""\n'
        'while [ $# -gt 0 ]; do case "$1" in -o) shift; out="$1" ;; -H|--max-time|-k) shift ;; esac; last="$1"; shift; done\n'
        'case "$last" in\n'
        '  *.sig) printf "c2ln\n" > "$out" ;;\n'
        '  *) cp "' + str(sandbox["payload"]) + '" "$out" ;;\n'
        'esac\n'
        'printf 200\n'
    )
    curl.chmod(0o755)
    usign = sandbox["bin"] / "usign"
    usign.write_text("#!/bin/sh\nexit 0\n")
    usign.chmod(0o755)

    r = _run_cfgpull(sandbox, "fetch")
    assert r.returncode == 0, r.stdout + r.stderr
    assert (sandbox["cfg"] / "exits.json").exists()

    log = (sandbox["tmp"] / "curl.log").read_text().splitlines()
    assert len(log) == 2
    key = bytes.fromhex(key_hex)
    for line in log:
        parts = line.split()
        dev = parts[parts.index("X-F50-Device:") + 1]
        ts = parts[parts.index("X-F50-Ts:") + 1]
        sig = parts[parts.index("X-F50-Sig:") + 1]
        url = parts[-1]
        path = "/" + url.split("/", 3)[3]
        want = hmac.new(key, f"{dev}\n{ts}\n{path}".encode(), sha256).hexdigest()
        assert sig == want, f"签名不匹配：{path}"


# ---------------------------------------------------------------- 7) 状态上报
REPORT_SH = ASSET_DIR / "f50pro-report.sh"


def test_report_sends_status_without_credentials(tmp_path: Path) -> None:
    import hmac

    sandbox = _cfgpull_sandbox(tmp_path, CFGPULL_PAYLOAD)
    cfg = sandbox["cfg"]
    key_hex = "00112233445566778899aabbccddeeff" * 2
    (cfg / "device.key").write_text(key_hex + "\n")
    (cfg / "cfgpull.conf").write_text(
        "CFGPULL_URL=https://admin.example.com\nCFGPULL_DEVICE_ID=SIM00001\nF50PRO_CLIENT_VERSION=9.9.9\n")
    (cfg / "config.env").write_text("UPLINK_FEATURE_ALLOWED=1\n")
    (cfg / ".config.sha256").write_text("a" * 64 + "\n")
    (cfg / "exits.json").write_text(json.dumps({"exits": CFGPULL_PAYLOAD["exits"], "selected": "jp-02"}))
    (cfg / "selected_exit").write_text("hk-01\n")
    (cfg / "assets.versions").write_text(
        "uplink-deny 3 " + "b" * 64 + "\nuplink-allow 4 " + "c" * 64 + "\n")

    uplink = sandbox["bin"] / "uplink-stub"
    uplink.write_text(
        "#!/bin/sh\n"
        'printf \'%s\\n\' \'{"ok":1,"enabled":1,"state":"up","mode":"socks5","iface":"f50tun0",'
        '"error":"","exit":{"id":"hk-01","label":"输出","region":"HK"}}\'\n'
    )
    uplink.chmod(0o755)

    capture = tmp_path / "body.json"
    curl = sandbox["bin"] / "curl"
    curl.write_text(
        "#!/bin/sh\n"
        'echo "$@" >> "' + str(tmp_path / "curl.log") + '"\n'
        'body=""; last=""\n'
        'while [ $# -gt 0 ]; do\n'
        '  case "$1" in\n'
        '    --data-binary) shift; case "$1" in @*) body="$(cat "${1#@}")" ;; *) body="$1" ;; esac ;;\n'
        '    -o) shift; out="$1" ;;\n'
        '    -H|--max-time|-X) shift ;;\n'
        '  esac\n'
        '  last="$1"; shift\n'
        'done\n'
        'printf "%s" "$body" > "' + str(capture) + '"\n'
        'printf "{}" > "$out"; printf 200\n'
    )
    curl.chmod(0o755)

    env = dict(os.environ)
    env["PATH"] = f"{sandbox['bin']}:{env['PATH']}"
    env["F50PRO_UPLINK_CFG_DIR"] = str(cfg)
    env["F50PRO_UPLINK_STATE_DIR"] = str(sandbox["state"])
    env["F50PRO_UPLINK_BIN"] = str(uplink)
    env["F50PRO_UPLINK_LOGGER"] = str(sandbox["bin"] / "logger")
    r = subprocess.run(["sh", str(REPORT_SH), "once"], capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stderr

    body = json.loads(capture.read_text())
    assert "remote_boot" not in body and r.stdout == ""
    assert body["state"] == "up" and body["mode"] == "socks5"
    assert body["enabled"] is True and body["feature_allowed"] is True
    assert body["selected_exit_id"] == "hk-01"
    assert body["exit_count"] == 2
    assert body["asset_count"] == 2
    assert body["assets_sha256"] == hashlib.sha256((cfg / "assets.versions").read_bytes()).hexdigest()
    assert "rules_dns_count" not in body and "rules_ip_count" not in body
    assert body["client_version"] == "9.9.9"
    assert body["config_sha256"] == "a" * 64

    # 凭据绝不能出现在上报体里
    blob = json.dumps(body)
    for secret in ("eu1", "ep1", "eu2", "ep2", "10.0.0.1", "10.0.0.2"):
        assert secret not in blob, f"上报泄露了 {secret}"

    # 签名覆盖 /v1/device/<id>/status
    log = (tmp_path / "curl.log").read_text()
    assert "/v1/device/SIM00001/status" in log
    parts = log.split()
    device = parts[parts.index("X-F50-Device:") + 1]
    ts = parts[parts.index("X-F50-Ts:") + 1]
    path = "/" + parts[-1].split("/", 3)[3]
    assert parts[parts.index("X-F50-Sig:") + 1] == hmac.new(
        bytes.fromhex(key_hex), f"{device}\n{ts}\n{path}".encode(), hashlib.sha256).hexdigest()
    uplink.write_text("#!/bin/sh\necho '{\"ok\":1,\"exit_mode\":\"default\",\"exit\":null}'\n")
    subprocess.run(["sh", str(REPORT_SH), "once"], env=env, check=True)
    assert json.loads(capture.read_text())["selected_exit_id"] == ""


def test_report_triggers_signed_fetch_and_acknowledges_once(tmp_path: Path) -> None:
    import fcntl

    payload = _asset_payload([])
    payload.update(device_id="dev1")
    base, hits = _serve_assets(payload, {})
    box = _cfgpull_sandbox(tmp_path, payload)
    cfg = box["cfg"]
    (cfg / "cfgpull.conf").write_text(f"CFGPULL_URL={base}\nCFGPULL_DEVICE_ID=dev1\n")
    (cfg / "device.key").write_text("00" * 32)
    (cfg / "pubkey.usign").write_text("test key")
    (cfg / "enabled").write_text("0\n")
    (cfg / "selected_exit").write_text("hk-01\n")
    if not shutil.which("flock"):
        flock = box["bin"] / "flock"
        flock.write_text("#!/usr/bin/env python3\nimport fcntl, sys\n"
                         "fcntl.flock(int(sys.argv[-1]), fcntl.LOCK_EX | fcntl.LOCK_NB)\n")
        flock.chmod(0o755)
    pull = box["bin"] / "pull"
    shutil.copy(CFGPULL_SH, pull)
    shutil.copy(ASSET_DIR / 'f50pro-sync.sh', box['bin'])
    pull.chmod(0o755)
    usign = box["bin"] / "usign"
    usign.write_text("#!/bin/sh\nexit 1\n")
    usign.chmod(0o755)
    env = dict(os.environ, PATH=f"{box['bin']}:{os.environ['PATH']}", F50PRO_UPLINK_CFG_DIR=str(cfg),
               F50PRO_UPLINK_STATE_DIR=str(box["state"]), F50PRO_UPLINK_BIN="/bin/true",
               F50PRO_UPLINK_NO_RELOAD="1", F50PRO_CFGPULL_BIN=str(pull))
    status = "/v1/device/dev1/status"
    config = "/v1/device/dev1/uplink.json"

    def report(*expected):
        hits.clear()
        r = subprocess.run(["sh", str(REPORT_SH), "once"], env=env, capture_output=True, timeout=15, check=True)
        assert not r.stdout and hits == [status, *expected], (hits, r.stderr)

    for version in (None, 0, -1, "2x"):
        payload["version"] = version
        report()
    payload["version"] = 1
    with (box["state"] / "f50pro-cfgpull.lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        report()
    report(config, config + ".sig")
    assert not (cfg / "config_version").exists()
    usign.write_text("#!/bin/sh\nexit 0\n")
    report(config, config + ".sig", status)
    report()
    payload.update(version=2, exits=[])
    report(config, config + ".sig", status)
    assert (cfg / "config_version").read_text().strip() == "2"
    assert json.loads((cfg / "exits.json").read_text())["exits"] == []
    assert (cfg / "selected_exit").read_text() == "hk-01\n" and (cfg / "enabled").read_text() == "0\n"
    (cfg / ".config.sha256").unlink()
    report(config, config + ".sig", status)
    report()


def test_report_without_config_is_noop(tmp_path: Path) -> None:
    sandbox = _cfgpull_sandbox(tmp_path, {})
    curl = sandbox["bin"] / "curl"
    curl.write_text("#!/bin/sh\ntouch " + str(tmp_path / "called") + "\n")
    curl.chmod(0o755)
    env = dict(os.environ)
    env["PATH"] = f"{sandbox['bin']}:{env['PATH']}"
    env["F50PRO_UPLINK_CFG_DIR"] = str(sandbox["cfg"])
    env["F50PRO_UPLINK_STATE_DIR"] = str(sandbox["state"])
    env["F50PRO_UPLINK_BIN"] = "/bin/true"
    env["F50PRO_UPLINK_LOGGER"] = str(sandbox["bin"] / "logger")
    r = subprocess.run(["sh", str(REPORT_SH), "once"], capture_output=True, text=True, env=env)
    assert r.returncode == 0
    assert not (tmp_path / "called").exists()


# ---------------------------------------------------------------- 7) 白名单分流配置
def _render_config_for_test(sandbox: dict[str, Path], *, exits: dict | None = EXITS_DOC,
                            provider: bool = False, geodata: bool = False) -> str:
    _add_mihomo_stub(sandbox)
    _write_exits(sandbox, exits)
    if provider:
        ruleset = sandbox["cfg"] / "mihomo" / "ruleset"
        ruleset.mkdir(parents=True, exist_ok=True)
        (ruleset / "uplink-allow.yaml").write_text("payload:\n  - '+.example.com'\n", encoding="utf-8")
    if geodata:
        (sandbox["cfg"] / "mihomo").mkdir(parents=True, exist_ok=True)
        for n in ("GeoSite.dat", "Country.mmdb"):
            (sandbox["cfg"] / "mihomo" / n).write_bytes(b"x")
    (sandbox["cfg"] / "enabled").write_text("1\n")
    _run_dataplane(sandbox, ["reload"])
    return (sandbox["cfg"] / "mihomo" / "config.yaml").read_text(encoding="utf-8")


@pytest.mark.parametrize("proxy", [True, False])
def test_ppp_failure_and_recovery_leave_direct_path_intact(sandbox, proxy):
    _add_mihomo_stub(sandbox)
    _write_exits(sandbox, EXITS_DOC if proxy else {"exits": []})
    connector = sandbox["tmp"] / "no-connector"
    connector.write_text("#!/bin/sh\necho started\n")
    connector.chmod(0o755)
    (sandbox["cfg"] / "config.env").write_text("UPLINK_L2TP_SERVER=vpn.example\nUPLINK_TUNNEL_IFACE=ppp7\n")
    up = sandbox["tmp"] / "ip.log.up"
    up.touch()
    _run_dataplane(sandbox, ["enable"])
    assert _run_dataplane(sandbox, ["status"])["error"] == ""
    cfg = (sandbox["cfg"] / "mihomo/config.yaml").read_text()
    assert cfg.count("interface-name: 'ppp7'\n    routing-mark: 3920") == (2 if proxy else 1)
    assert "interface-name: 'wwan0'" in cfg and "MATCH,wan" in cfg
    assert ("udp: true" in cfg) == proxy
    up.unlink()
    _run_dataplane(sandbox, ["reload"])
    assert _run_dataplane(sandbox, ["status"])["error"] == "l2tp_down"
    up.touch()
    _run_dataplane(sandbox, ["reload"])
    assert _run_dataplane(sandbox, ["status"])["error"] == ""
    log = (sandbox["tmp"] / "ip.log").read_text()
    assert log.count("rule add pref 10502 iif br-lan lookup 205") == 1
    assert log.count("rule add pref 10501 fwmark 0xf50 lookup 206") == 1
    assert "route replace unreachable default table 206" in log
    assert log.count("route replace default dev ppp7 table 206 metric 10") == 2
    assert "route del default dev ppp7 table 206 metric 10" in log
    assert "rule del" not in log and " via " not in log and "/32" not in log
    assert (sandbox["tmp"] / "mihomo.log").read_text().count("-d ") == 1
    (sandbox["cfg"] / "config.env").write_text("UPLINK_FEATURE_ALLOWED=0\n")
    _run_dataplane(sandbox, ["reload"])
    assert "rule del pref 10502 iif br-lan lookup 205" in (sandbox["tmp"] / "ip.log").read_text()


@pytest.mark.parametrize("exits", [EXITS_DOC, None])
def test_invalid_exit_cannot_silently_use_bare_ppp(sandbox, exits):
    (sandbox["cfg"] / "selected_exit").write_text("removed\n")
    cfg = _render_config_for_test(sandbox, exits=exits, provider=True, geodata=True)
    assert "RULE-SET,uplink-allow,REJECT" in cfg and "GEOSITE,geolocation-!cn,REJECT" in cfg
    assert "MATCH,wan" in cfg and "dns-query#REJECT" in cfg
    assert _run_dataplane(sandbox, ["exits"])["exit_mode"] == ("invalid" if exits else "unavailable")
    if exits:
        assert _run_dataplane(sandbox, ["status"])["error"] == "invalid_exit"


def test_explicit_empty_pool_allows_ppp_and_preserves_selection(sandbox):
    selection = sandbox["cfg"] / "selected_exit"
    selection.write_text("removed\n")
    cfg = _render_config_for_test(sandbox, exits={"exits": []}, provider=True)
    assert "RULE-SET,uplink-allow,l2tp" in cfg and selection.read_text() == "removed\n"


def test_policy_priority_conflict_does_not_replace_foreign_rule(sandbox):
    (sandbox["tmp"] / "ip.log.rules").write_text("10502: from all lookup 77\n")
    (sandbox["cfg"] / "config.env").write_text("UPLINK_L2TP_SERVER=vpn.example\n")
    assert _run_uplink(sandbox, ["enable"])["error"] == "apply_failed"
    assert (sandbox["tmp"] / "ip.log").read_text().strip() == "ip -4 rule show"
    assert _run_uplink(sandbox, ["status"])["error"] == "policy_route_failed"


def test_legacy_wan_restored_only_once_after_lan_guard(sandbox):
    ip = sandbox["bin"] / "ip"
    ip.write_text(ip.read_text().replace("default via 10.0.0.1 dev wwan0 proto dhcp", "default dev f50tun0"))
    snapshot = sandbox["state"] / "f50pro-uplink.wan"
    snapshot.write_text("WAN_DEV=wwan0\nWAN_VIA=10.0.0.1\n")
    _render_config_for_test(sandbox)
    assert not snapshot.exists()
    log = (sandbox["tmp"] / "ip.log").read_text()
    assert log.index("rule add pref 10502") < log.index("route replace default via 10.0.0.1 dev wwan0")


def test_split_config_is_whitelist_mode_with_direct_default(sandbox: dict[str, Path]) -> None:
    cfg = _render_config_for_test(sandbox, geodata=True)
    assert "mode: rule" in cfg, "必须是规则模式（不是 global 全量代理）"
    assert "MATCH,wan" in cfg, "默认直连（白名单模式，且必须绑 WAN，否则会被 mihomo 判为回环）"
    assert "GEOSITE,geolocation-!cn,exit" in cfg
    assert "GEOIP,!CN,exit,no-resolve" in cfg


def test_split_config_binds_wan_and_l2tp_interfaces(sandbox: dict[str, Path]) -> None:
    cfg = _render_config_for_test(sandbox)
    assert "name: wan" in cfg and "type: direct" in cfg
    assert "interface-name: 'wwan0'" in cfg, "国内直连必须绑 WAN 接口（沙箱里默认路由是 wwan0）"
    assert "name: l2tp" in cfg and "interface-name: 'ppp0'" in cfg


def test_split_config_without_geodata_falls_back_to_geoip(sandbox: dict[str, Path]) -> None:
    """没有 GeoSite.dat 时不得写入 GEOSITE 规则（否则 mihomo 启动失败），仍有 GEOIP 兜底。"""
    cfg = _render_config_for_test(sandbox, geodata=False)
    assert "GEOSITE," not in cfg
    assert "GEOIP,!CN,exit,no-resolve" in cfg


def test_quic_sniffing_preserves_proxy_rules(sandbox):
    rules = sandbox["cfg"] / "mihomo/ruleset"
    rules.mkdir(parents=True)
    for role in ("deny", "deny-ipcidr", "allow-ipcidr"):
        (rules / f"uplink-{role}.yaml").write_text("payload: []\n")
    cfg = _render_config_for_test(sandbox, provider=True, geodata=True)
    assert "    QUIC:\n      ports: [443]\n" in cfg
    assert cfg.split("rules:\n", 1)[1].splitlines() == [
        "  - RULE-SET,uplink-deny,wan",
        "  - RULE-SET,uplink-deny-ipcidr,wan",
        "  - RULE-SET,uplink-allow,exit",
        "  - RULE-SET,uplink-allow-ipcidr,exit",
        "  - GEOSITE,geolocation-!cn,exit",
        "  - GEOIP,!CN,exit,no-resolve",
        "  - MATCH,wan",
    ]


def test_split_config_dns_policy_is_bidirectional(sandbox: dict[str, Path]) -> None:
    cfg = _render_config_for_test(sandbox)
    assert "listen: 127.0.0.1:1053" in cfg
    assert "'geosite:cn'" in cfg and "223.5.5.5" in cfg
    assert "'geosite:geolocation-!cn'" in cfg
    assert "https://1.1.1.1/dns-query#exit" in cfg
    assert "https://8.8.8.8/dns-query#exit" in cfg
    assert "enhanced-mode: normal" in cfg, "不使用 fake-ip"
    assert "sniffer:" in cfg and "enable: true" in cfg, "无 fake-ip 时必须开 sniffer 才能拿到域名"


def test_dns_domain_providers_follow_exit_and_respect_override(sandbox):
    rules = sandbox["cfg"] / "mihomo/ruleset"
    rules.mkdir(parents=True)
    for role in ("deny", "allow-ipcidr"):
        (rules / f"uplink-{role}.yaml").write_text("payload: []\n")
    (sandbox["cfg"] / "config.env").write_text("UPLINK_DNS_OVERSEAS=https://dns.example/query\n")
    cfg = _render_config_for_test(sandbox, provider=True, exits={"exits": []})
    policy = cfg.split("nameserver-policy:")[1].split("sniffer:")[0]
    deny, allow = policy.split("'rule-set:uplink-allow':")
    assert "'rule-set:uplink-deny':" in deny and "#wan" in deny and "#l2tp" not in deny
    assert "https://dns.example/query#l2tp" in allow.split("'geosite:cn'")[0]
    assert "ipcidr" not in policy and "dns-query" not in policy


def test_split_config_uses_rule_set_only_when_provider_exists(sandbox: dict[str, Path]) -> None:
    plain = _render_config_for_test(dict(sandbox))
    assert "rule-set:" not in plain
    assert "RULE-SET" not in plain and "rule-providers" not in plain
    shutil.rmtree(sandbox["cfg"] / "mihomo", ignore_errors=True)
    (sandbox["cfg"] / "enabled").write_text("1\n")
    with_provider = _render_config_for_test(
        {"bin": sandbox["bin"], "cfg": sandbox["cfg"], "state": sandbox["state"], "tmp": sandbox["tmp"]},
        provider=True)
    assert "RULE-SET,uplink-allow,exit" in with_provider
    assert "rule-providers" in with_provider


def test_asset_engine_other_is_skipped(tmp_path: Path) -> None:
    """engine 不认识（如 sing-box）的资产不落盘——同平台未来可能有别的引擎。"""
    raw = b"payload:\n  - '+.bad.example'\n"
    import hashlib
    payload = _asset_payload([{
        "name": "uplink-deny", "kind": "rule-provider", "role": "deny", "engine": "sing-box",
        "rev": 1, "sha256": hashlib.sha256(raw).hexdigest(), "size_gz": 0,
        "size_raw": len(raw), "path": "/assets/uplink-deny.gz",
    }])
    base, _ = _serve_assets(payload, {"uplink-deny": (1, raw)})
    sandbox = _cfgpull_sandbox(tmp_path, payload)
    (sandbox["cfg"] / "cfgpull.conf").write_text(
        f"CFGPULL_URL={base}\nCFGPULL_DEVICE_ID=dev1\nCFGPULL_ALLOW_UNSIGNED=1\n")
    (sandbox["cfg"] / "device.key").write_text("00" * 32 + "\n")
    r = _run_cfgpull(sandbox, "fetch")
    assert r.returncode == 0, r.stderr
    assert not (sandbox["cfg"] / "mihomo" / "ruleset" / "uplink-deny.yaml").exists()


def test_cfgpull_conditional_fetch_and_reload_retry(tmp_path: Path) -> None:
    import hashlib

    raw = b"test geodata"
    payload = _asset_payload([{
        "name": "GeoSite.dat", "kind": "geodata", "rev": 1,
        "sha256": hashlib.sha256(raw).hexdigest(), "path": "/assets/GeoSite.dat.gz",
    }])
    payload.update(version=1, device_id="dev1", exits=[])
    base, hits = _serve_assets(payload, {"GeoSite.dat": (1, raw)})
    sandbox = _cfgpull_sandbox(tmp_path, payload)
    cfg = sandbox["cfg"]
    (cfg / "cfgpull.conf").write_text(f"CFGPULL_URL={base}\nCFGPULL_DEVICE_ID=dev1\n")
    (cfg / "device.key").write_text("00" * 32 + "\n")
    (cfg / "pubkey.usign").write_text("test key\n")
    usign = sandbox["bin"] / "usign"
    usign.write_text("#!/bin/sh\nexit 0\n")
    usign.chmod(0o755)
    uplink = sandbox["bin"] / "uplink"
    uplink.write_text('#!/bin/sh\necho "$*" >> "$F50PRO_UPLINK_STATE_DIR/log"\n'
                      '[ "$1" != reload-assets ] || [ -f "$F50PRO_UPLINK_STATE_DIR/ready" ]\n')
    uplink.chmod(0o755)
    env = {"F50PRO_UPLINK_NO_RELOAD": "0", "F50PRO_UPLINK_BIN": str(uplink)}
    config = "/v1/device/dev1/uplink.json"
    log = sandbox["state"] / "log"

    def fetch(ok: bool = True) -> None:
        hits.clear()
        log.write_text("")
        r = _run_cfgpull(sandbox, "fetch", env_extra=env)
        assert (r.returncode == 0) == ok, r.stderr

    fetch(False)
    assert not (cfg / "etag").exists()
    assert hits == [config, config + ".sig", "/assets/GeoSite.dat.gz"]
    (sandbox["state"] / "ready").touch()
    fetch()
    assert hits == [config, config + ".sig"]
    assert log.read_text().splitlines() == ["reload", "reload-assets geodata"]
    assert (cfg / "config_version").read_text().strip() == "1"
    fetch()
    assert hits == [config] and not log.read_text()
    (cfg / "mihomo" / "GeoSite.dat").unlink()
    fetch()
    assert hits == [config, config + ".sig", "/assets/GeoSite.dat.gz"]
    assert (cfg / "mihomo" / "GeoSite.dat").read_bytes() == raw
    for change in ({"version": 0}, {"version": 2, "device_id": "dev2"}):
        payload.update(change)
        fetch(False)
        assert not log.read_text() and (cfg / "config_version").read_text().strip() == "1"
    payload.update(device_id="dev1")
    fetch()
    assert hits == [config, config + ".sig"] and log.read_text() == "reload\n"
    assert (cfg / "config_version").read_text().strip() == "2"


def test_cfgpull_daemon_backoff_and_reset(tmp_path: Path) -> None:
    sandbox = _cfgpull_sandbox(tmp_path, {})
    # 缺少密钥模拟连续失败。短暂清空配置进入待机，验证恢复周期和下次退避。
    conf = sandbox["cfg"] / "cfgpull.conf"
    conf.write_text("CFGPULL_URL=https://example.com\nCFGPULL_DEVICE_ID=dev1\n")
    script = '''
        n=0
        sleep() {
            echo "$1"
            n=$((n+1))
            case "$n" in
                5) mv "$CONF" "$CONF.saved" ;;
                6) mv "$CONF.saved" "$CONF" ;;
                7) exit 0 ;;
            esac
        }
        . "$PULL_SCRIPT"
    '''
    env = dict(os.environ, PULL_SCRIPT=str(CFGPULL_SH), F50PRO_UPLINK_CFG_DIR=str(sandbox["cfg"]),
               F50PRO_UPLINK_STATE_DIR=str(sandbox["state"]), F50PRO_UPLINK_LOGGER="true")
    r = subprocess.run(["sh", "-c", script, str(CFGPULL_SH), "daemon"], env=env, text=True,
                       timeout=10, capture_output=True, check=True)
    delays = list(map(int, r.stdout.splitlines()))
    expected = [60, 180, 540, 900, 900, 900, 60]
    assert len(delays) == len(expected)
    assert all(base <= actual <= base + 60 for base, actual in zip(expected, delays))


@pytest.mark.parametrize('failure', ['', 'timeout', 'add-lac', 'connect-lac'])
def test_l2tp_waits_for_control_pipe(tmp_path: Path, failure: str) -> None:
    connector = ASSET_DIR / 'f50pro-uplink-connector.sh'
    control = tmp_path / 'xl2tpd-control'
    control.write_text('''#!/bin/sh
[ -p "$2" ] || exit 2
echo "$3" >> calls
[ "$3" != "$FAIL" ] || exit 255
''')
    control.chmod(0o755)
    result = subprocess.run(['sh', '-c', '''
. "$0" >/dev/null
sleep() { [ "$FAIL" = timeout ] || mkfifo control; }
connect_lac example.test
''', str(connector)], cwd=tmp_path, timeout=5,
        env=dict(os.environ, PATH=f"{tmp_path}:{os.environ['PATH']}", F50PRO_XL2TP_CTL='control', FAIL=failure))
    assert (result.returncode == 0) == (not failure)
    calls = tmp_path / 'calls'
    if failure == 'timeout':
        assert not calls.exists()
    else:
        assert calls.read_text().splitlines() == ['disconnect-lac', 'remove-lac', 'add-lac'] + (
            [] if failure == 'add-lac' else ['connect-lac'])


def test_geodata_cannot_replace_standalone_executable(tmp_path):
    payload = _asset_payload([{"name": "mihomo", "kind": "geodata", "rev": 1,
                               "sha256": "a" * 64, "path": "/assets/mihomo.gz"}])
    base, hits = _serve_assets(payload, {})
    sandbox = _cfgpull_sandbox(tmp_path, payload)
    cfg = sandbox["cfg"]
    (cfg / "cfgpull.conf").write_text(f"CFGPULL_URL={base}\nCFGPULL_DEVICE_ID=dev1\nCFGPULL_ALLOW_UNSIGNED=1\n")
    (cfg / "device.key").write_text("00" * 32 + "\n")
    (cfg / "mihomo").mkdir(exist_ok=True)
    core = cfg / "mihomo" / "mihomo"
    core.write_bytes(b"core")
    assert _run_cfgpull(sandbox, "fetch").returncode != 0
    assert "/assets/mihomo.gz" not in hits
    assert core.read_bytes() == b"core"


def test_l2tp_ipsec_config(tmp_path: Path) -> None:
    connector = ASSET_DIR / 'f50pro-uplink-connector.sh'
    psk = 'test " psk # ' * 4
    result = subprocess.run(['sh', '-c', '. "$0" >/dev/null; ipsec_config example.test "$1" 192.0.2.47',
                             str(connector), psk], cwd=tmp_path, text=True, capture_output=True, check=True)
    lines = [line.strip() for line in result.stdout.splitlines()]
    assert 'mode = transport' in lines and 'reqid = 1701' in lines
    assert 'local_ts = 192.0.2.47/32[udp/1701]' in lines
    assert 'remote_ts = dynamic[udp/1701]' in lines
    assert 'secret = 0x' + psk.encode().hex() in lines


@pytest.mark.parametrize('failure', ['', '--load-all', '--initiate', 'tunnel'])
def test_l2tp_requires_installed_transport(tmp_path: Path, failure: str) -> None:
    connector = ASSET_DIR / 'f50pro-uplink-connector.sh'
    result = subprocess.run(['sh', '-c', '''
. "$0" >/dev/null
swanctl() {
    echo "$*" >> calls
    [ "$1" != "$FAIL" ] || return 1
    if [ "$1" = --list-sas ]; then
        if [ "$FAIL" = tunnel ]; then echo 'INSTALLED, TUNNEL'; else echo 'INSTALLED, TRANSPORT'; fi
    fi
}
ipsec_load
''', str(connector)], cwd=tmp_path, env=dict(os.environ, FAIL=failure), timeout=5)
    assert (result.returncode == 0) == (not failure)
    calls = (tmp_path / 'calls').read_text()
    assert ('--initiate --child f50pro-l2tp' in calls) == (failure != '--load-all')


def test_data_sim_job(sandbox):
    ubus = sandbox['bin'] / 'ubus'
    ubus.write_text('''#!/bin/sh
case "$*" in
  '-v list mu300dash') echo '"data_sim_set": {"target":"String"}' ;;
  'call mu300dash data_sim_get {}') echo "$INFO" ;;
  'call mu300dash data_sim_set {"target":"1"}') echo "$START" ;;
  'call mu300dash data_sim_status {"id":"job1234567"}') echo '{"ok":1,"state":"done","snapshot":{"private":1}}' ;;
  *) exit 1 ;;
esac
''')
    ubus.chmod(0o755)
    info = dict(ok=1, ready=True, actual_sim=0, saved_sim=1, devices=['a', 'b'], data_connected=True)
    def call(method, **args):
        env = dict(os.environ, PATH=f"{sandbox['bin']}:{os.environ['PATH']}", INFO=json.dumps(info), START=json.dumps(start))
        return json.loads(subprocess.check_output(['sh', SIM_RPCD, 'call', method], env=env, text=True, input=json.dumps(args)))
    start = dict(ok=1, started=1, id='job1234567')
    status = call('status')
    assert status['current_slot'] == 1 and status['available_slots'] == [1, 2]
    assert call('set_slot', slot=2)['job_id'] == start['id']
    assert call('set_slot', slot=1)['error'] == 'invalid_slot'
    assert call('set_slot', slot=22)['error'] == 'invalid_slot'
    start['ok'] = 0
    assert call('set_slot', slot=2)['error'] == 'call_failed'
    info['actual_sim'] = 1
    result = call('status', job_id=start['id'])
    assert result['current_slot'] == 2 and result['job_state'] == 'done' and 'snapshot' not in result
    info['devices'][1] = ''
    assert call('set_slot', slot=1)['ok'] == 0 and not call('status')['supported']


def test_explicit_default_survives_reassignment_and_switches_back(sandbox):
    _write_exits(sandbox)
    select = lambda doc: _run_stdin(sandbox, ['set_exit'], json.dumps(doc))
    assert select({'id': 'hk-01', 'mode': 'default'})['error'] == 'invalid_id'
    assert select({'id': '@default'})['error'] == 'invalid_id'
    assert select({'mode': 'default'})['current'] is None
    _write_exits(sandbox, {'exits': []})
    pool = _run_uplink(sandbox, ['exits'])
    assert not pool['supported'] and pool['exit_mode'] == 'default'
    cfg = _render_config_for_test(sandbox, exits=dict(EXITS_DOC, selected='jp-02'), provider=True)
    assert 'dns-query#l2tp' in cfg and 'RULE-SET,uplink-allow,l2tp' in cfg and 'type: socks5' not in cfg
    assert _run_uplink(sandbox, ['status'])['exit_mode'] == 'default'
    result = _run_dataplane(sandbox, ['set_exit'], payload='{"id":"jp-02"}')
    assert result['current']['id'] == 'jp-02'
    assert 'dns-query#exit' in (sandbox['cfg'] / 'mihomo/config.yaml').read_text()


def test_failed_exit_apply_restores_previous_preference(sandbox):
    _write_exits(sandbox)
    (sandbox['cfg'] / 'enabled').write_text('1\n')
    (sandbox['tmp'] / 'ip.log.rules').write_text('10502: from all lookup 77\n')
    assert _run_stdin(sandbox, ['set_exit'], '{"mode":"default"}')['error'] == 'apply_failed'
    assert not (sandbox['cfg'] / 'selected_exit').exists()
    assert _run_uplink(sandbox, ['exits'])['current']['id'] == 'hk-01'


@pytest.mark.parametrize('pool', [None, '[]', [{}], [{'id': 'bad', 'port': 1080}]])
def test_malformed_pool_keeps_last_good_config(tmp_path, pool):
    payload = dict(CFGPULL_PAYLOAD, exits=pool)
    sb = _cfgpull_sandbox(tmp_path, payload)
    target = sb['cfg'] / 'exits.json'
    target.write_text(json.dumps(EXITS_DOC))
    assert _run_cfgpull(sb, 'render', str(sb['payload'])).returncode != 0
    assert json.loads(target.read_text()) == EXITS_DOC


def test_exit_failure_warning_is_temporary_and_private(sandbox):
    _write_exits(sandbox)
    (sandbox['state'] / 'f50pro-uplink.state').write_text('STATE=up\nERROR=\n')
    log = sandbox['state'] / 'f50pro-uplink-mihomo.log'
    log.write_text('level=warning msg="[TCP] dial exit (match Match/) error: private-detail"\n')
    st = _run_uplink(sandbox, ['status'])
    assert st['error'] == 'exit_dial_failed' and 'private-detail' not in str(st)
    assert st['exit']['id'] == 'hk-01'
    os.utime(log, (1, 1))
    assert not _run_uplink(sandbox, ['status'])['error']
