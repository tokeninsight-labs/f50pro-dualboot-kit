"""Cross-platform host resolution, selectable release downloads, route parsers, and Termux USB invocation tests."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from brom_backup import build_spd_invocation
from common import detect_host_platform, resolve_tool, write_json
from fetch_assets import list_available_packs, select_pack_keys
from host_network import (
    parse_linux_ip_routes,
    parse_macos_hardware_ports,
    parse_macos_netstat_routes,
)
from kit import main as kit_main
from provision_android import wait_for_adb_slot_a
from verify_e2e import verify_environment


def test_plan_verify_skips_unrelated_android_after_openwrt_match(tmp_path: Path) -> None:
    plan = tmp_path / "flash_plan.json"
    write_json(plan, {"profile": "3-dual-full", "android_slot": "a", "openwrt_slot": "b"})
    openwrt = {
        "reachable": True, "plan_identity_verified": True, "model": "f50pro",
        "slot_suffix": "_b", "luci_http_status": 200,
    }
    with (
        patch("verify_e2e.audit_default_routes", return_value={"usb_default_route_leak": False}),
        patch("verify_e2e._probe_openwrt", return_value=openwrt),
        patch("verify_e2e._probe_android", side_effect=AssertionError("Unrelated ADB probe")),
    ):
        report = verify_environment(plan_path=plan)
    assert report["overall_status"] == "PASS"
    assert report["checks"]["plan_device_identity"]["status"] == "PASS"


@pytest.mark.parametrize("live_usb_state,expected", [("charging,adb", "PASS"), ("rndis,adb", "FAIL"), ("", "FAIL")])
def test_plan_verify_termux_checks_live_usb_state(
    tmp_path: Path, live_usb_state: str, expected: str
) -> None:
    plan = tmp_path / "flash_plan.json"
    write_json(plan, {"profile": "3-dual-full", "android_slot": "a", "openwrt_slot": "b"})
    android = {
        "reachable": True, "plan_identity_verified": True, "slot_suffix": "_a", "su_id": "0",
        "ports": ":2333 :1146", "usb_config": "charging,adb", "usb_state": live_usb_state,
    }
    with (
        patch("verify_e2e.audit_default_routes", return_value={
            "usb_default_route_leak": False, "audit_incomplete": True, "usb_interface_unobserved": True,
        }),
        patch("verify_e2e._probe_android", return_value=android),
        patch("verify_e2e._probe_openwrt", side_effect=AssertionError("Unexpected OpenWrt probe")),
    ):
        report = verify_environment(plan_path=plan, expected_active_os="android")
    assert report["overall_status"] == expected


def test_detect_host_platform_matrix() -> None:
    """detect_host_platform must distinguish win64, macos, linux-x64, linux-arm64, and android-arm64."""
    with patch("common.sys.platform", "win32"):
        assert detect_host_platform() == "win64"
    with patch("common.sys.platform", "darwin"):
        assert detect_host_platform() == "macos"
    with patch("common.sys.platform", "linux"), patch("common.os.environ", {"TERMUX_VERSION": "0.118.0"}):
        assert detect_host_platform() == "android-arm64"
    with (
        patch("common.sys.platform", "linux"),
        patch("common.os.environ", {}),
        patch("common.Path.is_dir", return_value=False),
        patch("common.Path.is_file", return_value=False),
        patch("common.platform.machine", return_value="aarch64"),
    ):
        assert detect_host_platform() == "linux-arm64"
    with (
        patch("common.sys.platform", "linux"),
        patch("common.os.environ", {}),
        patch("common.Path.is_dir", return_value=False),
        patch("common.Path.is_file", return_value=False),
        patch("common.platform.machine", return_value="x86_64"),
    ):
        assert detect_host_platform() == "linux-x64"


def test_resolve_tool_cross_platform(tmp_path: Path) -> None:
    """resolve_tool selects platform-appropriate spd_dump/adb including Termux su vs --usb-fd variants."""
    tools = tmp_path / "tools"
    pairs = {
        "win64": [
            tools / "host-tools-win64/spd_dump_251/spd_dump.exe",
            tools / "host-tools-win64/platform-tools/adb.exe",
        ],
        "linux-x64": [
            tools / "host-tools-linux-x64/bin/spd_dump",
            tools / "host-tools-linux-x64/platform-tools/adb",
        ],
        "linux-arm64": [
            tools / "host-tools-linux-arm64/bin/spd_dump",
        ],
        "macos": [
            tools / "host-tools-macos/bin/spd_dump",
            tools / "host-tools-macos/platform-tools/adb",
        ],
        "android-arm64": [
            tools / "host-tools-android-arm64/bin/spd_dump-su",
            tools / "host-tools-android-arm64/bin/spd_dump-termux-usb",
        ],
    }
    for paths in pairs.values():
        for p in paths:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(b"bin")

    assert resolve_tool("spd_dump", tools, platform_id="linux-x64").name == "spd_dump"
    assert resolve_tool("adb", tools, platform_id="linux-x64") == tools / "host-tools-linux-x64/platform-tools/adb"
    assert resolve_tool("spd_dump", tools, platform_id="linux-arm64").name == "spd_dump"
    assert resolve_tool("spd_dump", tools, platform_id="macos") == tools / "host-tools-macos/bin/spd_dump"
    assert (
        resolve_tool("spd_dump", tools, platform_id="android-arm64", prefer_variant="su").name == "spd_dump-su"
    )
    assert (
        resolve_tool("spd_dump", tools, platform_id="android-arm64", prefer_variant="termux-usb").name
        == "spd_dump-termux-usb"
    )


def test_select_pack_keys_filters() -> None:
    """Selectable download resolver honors host_platform, profile filter, OpenClash, and explicit pack keys."""
    manifest = {
        "release_tag": "v1.1.0",
        "base_url": "https://example.invalid/v1.1.0",
        "packs": {
            "openwrt_base": {"filename": "ow.tar.xz", "sha256": "a" * 64, "bytes": 100},
            "android_pkgs": {"filename": "an.zip", "sha256": "b" * 64, "bytes": 200},
            "openclash_offline": {"filename": "oc.tar.gz", "sha256": "c" * 64, "bytes": 300, "optional": True},
            "host_tools_win64": {"filename": "w.zip", "sha256": "d" * 64, "bytes": 400},
            "host_tools_linux_x64": {"filename": "lx.tar.gz", "sha256": "e" * 64, "bytes": 500},
            "host_tools_linux_arm64": {"filename": "la.tar.gz", "sha256": "f" * 64, "bytes": 600},
            "host_tools_macos": {"filename": "m.tar.gz", "sha256": "1" * 64, "bytes": 700},
            "host_tools_android_arm64": {"filename": "aa.tar.gz", "sha256": "2" * 64, "bytes": 800},
        },
    }
    assert select_pack_keys(manifest, host_platform="macos", profile="1-android-ufi", include_openclash=True) == [
        "android_pkgs",
        "host_tools_macos",
    ]
    assert select_pack_keys(
        manifest, host_platform="linux-arm64", profile="2-dual-stock-openwrt", include_openclash=False
    ) == ["openwrt_base", "host_tools_linux_arm64"]
    assert select_pack_keys(
        manifest, host_platform="android-arm64", profile="3-dual-full", include_openclash=True
    ) == ["openwrt_base", "android_pkgs", "openclash_offline", "host_tools_android_arm64"]
    assert len(select_pack_keys(manifest, host_platform="all", profile="all", include_openclash=True)) == 8
    assert select_pack_keys(
        manifest, explicit_packs=["host_tools_linux_x64,openwrt_base", "host_tools_linux_x64"]
    ) == ["host_tools_linux_x64", "openwrt_base"]
    with pytest.raises(ValueError, match="Unknown release pack"):
        select_pack_keys(manifest, explicit_packs=["nonexistent_pack"])

    rows = list_available_packs(manifest)
    assert any(r["pack"] == "host_tools_macos" and r["url"].endswith("/m.tar.gz") for r in rows)


def test_kit_list_packs_cli(capsys: pytest.CaptureFixture[str]) -> None:
    """kit.py fetch-assets --list-packs prints valid JSON catalog with URLs and SHA-256 digests."""
    rc = kit_main(["fetch-assets", "--list-packs"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert "packs" in payload and len(payload["packs"]) >= 3


def test_linux_and_macos_host_network_parsers() -> None:
    """Linux ip-json and macOS netstat/networksetup parsers catch USB CDC-NCM / RNDIS gateway leaks."""
    v4_leak = json.dumps([{"dst": "default", "gateway": "192.168.77.1", "dev": "usb0", "metric": 100}])
    v4_clean = json.dumps([{"dst": "default", "gateway": "192.168.1.1", "dev": "wlan0", "metric": 600}])
    res_l = parse_linux_ip_routes(v4_leak, "[]", {"usb0"})
    res_c = parse_linux_ip_routes(v4_clean, "[]", {"usb0"})
    assert res_l["usb_default_route_leak"] is True and len(res_l["leaks"]) == 1
    assert res_c["usb_default_route_leak"] is False

    hw = """Hardware Port: Wi-Fi
Device: en0
Ethernet Address: 11:22:33:44:55:66

Hardware Port: CDC NCM
Device: en9
Ethernet Address: aa:bb:cc:dd:ee:ff
"""
    ports = parse_macos_hardware_ports(hw)
    assert ports[1]["port"] == "CDC NCM" and ports[1]["device"] == "en9"

    mac_v4_leak = """Routing tables
Destination        Gateway            Flags               Netif Expire
default            192.168.77.1       UGScg                 en9
default            192.168.1.1        UGScIg                en0
"""
    mac_v4_clean = """Routing tables
Destination        Gateway            Flags               Netif Expire
default            192.168.1.1        UGScg                 en0
"""
    assert parse_macos_netstat_routes(mac_v4_leak, "", {"en9"})["usb_default_route_leak"] is True
    assert parse_macos_netstat_routes(mac_v4_clean, "", {"en9"})["usb_default_route_leak"] is False


def test_build_spd_invocation_cross_platform(tmp_path: Path) -> None:
    """build_spd_invocation generates proper sudo, su, and termux-usb (--usb-fd) command arrays."""
    tools = tmp_path / "tools"
    (tools / "host-tools-macos/bin").mkdir(parents=True)
    (tools / "host-tools-macos/bin/spd_dump").write_bytes(b"mac")
    (tools / "host-tools-android-arm64/bin").mkdir(parents=True)
    (tools / "host-tools-android-arm64/bin/spd_dump-su").write_bytes(b"su")
    (tools / "host-tools-android-arm64/bin/spd_dump-termux-usb").write_bytes(b"fd")

    base_args = ["--wait", "120", "--kickto", "2", "--verbose", "1", "r", "all", "reset"]
    with patch("brom_backup.detect_host_platform", return_value="macos"):
        cmd_mac, meta_mac = build_spd_invocation(tools, base_args, spd_mode="sudo")
        assert cmd_mac[0] == "sudo" and meta_mac["mode"] == "sudo" and "--kickto" in cmd_mac

    with patch("brom_backup.detect_host_platform", return_value="android-arm64"):
        cmd_su, meta_su = build_spd_invocation(tools, base_args, spd_mode="su")
        assert cmd_su[:2] == ["su", "-c"] and "--kickto 2" in cmd_su[2] and meta_su["mode"] == "su"

        with patch("brom_backup.shutil.which", return_value="/data/data/com.termux/files/usr/bin/termux-usb"):
            cmd_fd, meta_fd = build_spd_invocation(
                tools, base_args, spd_mode="termux-usb", usb_dev="/dev/bus/usb/001/002"
            )
            assert meta_fd["mode"] == "termux-usb"
            assert meta_fd["requires_pre_autodloader"] is True
            assert cmd_fd[1] == "-e" and "--usb-fd" in cmd_fd[2]
            assert "--kickto" not in cmd_fd[2] and "--wait" not in cmd_fd[2]
            assert cmd_fd[3] == "/dev/bus/usb/001/002"


def test_wireless_adb_connect_for_nonroot_termux(tmp_path: Path) -> None:
    """wait_for_adb_slot_a connects over TCP when serial contains host:port (e.g. 192.168.0.1:5555)."""
    seen: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        seen.append(cmd)
        if "get-state" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout="device\n", stderr="")
        if "ro.boot.slot_suffix" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout="_a\n", stderr="")
        if "sys.boot_completed" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout="1\n", stderr="")
        if any("id -u" in str(part) for part in cmd):
            return subprocess.CompletedProcess(cmd, 0, stdout="0\n", stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    with patch("provision_android.subprocess.run", side_effect=fake_run):
        slot = wait_for_adb_slot_a(tmp_path / "adb", timeout=5, serial="192.168.0.1:5555")
    assert slot == "_a"
    assert any(c[-2:] == ["connect", "192.168.0.1:5555"] for c in seen)


def test_v124_adb_binding_ssh_pinning_planless_guards_and_network_restore(tmp_path: Path) -> None:
    """Verify F50 Pro ADB reboot matching + exit check, SSH host-key pinning, planless/slot guards, E2E role inference, and exact network metrics/VID filters."""
    from unittest.mock import MagicMock

    import brom_backup as bb
    import host_network as hn
    import provision_openwrt as po

    # 1. _try_adb_reboot_once refuses unrelated phone & failed exit code; accepts single MU3356 with rc=0
    adb_exe = tmp_path / "adb.exe"
    adb_exe.write_bytes(b"MZ")

    def _run_other_phone(cmd, **_kw):
        if cmd[-2:] == ["devices", "-l"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="List of devices attached\nPIXEL99  device product:husky model:Pixel_8\n", stderr="")
        if "getprop" in cmd[-1]:
            return subprocess.CompletedProcess(cmd, 0, stdout="Pixel 8|husky\n", stderr="")
        raise AssertionError(f"Must not run {cmd} on unrelated device")

    with (
        patch.object(bb, "resolve_tool", return_value=adb_exe),
        patch.object(bb.subprocess, "run", side_effect=_run_other_phone),
    ):
        assert bb._try_adb_reboot_once(adb_serial=None) is None

    rb_called = {"n": 0}

    def _run_mu3356_fail_rb(cmd, **_kw):
        if cmd[-2:] == ["devices", "-l"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="List of devices attached\nF50SER1  device model:MU3356\n", stderr="")
        if "getprop" in cmd[-1]:
            return subprocess.CompletedProcess(cmd, 0, stdout="MU3356|ums9632_2h10\n", stderr="")
        if cmd[-1] == "get-state":
            return subprocess.CompletedProcess(cmd, 0, stdout="device\n", stderr="")
        if cmd[-1] == "reboot":
            rb_called["n"] += 1
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="reboot rejected")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    with (
        patch.object(bb, "resolve_tool", return_value=adb_exe),
        patch.object(bb.subprocess, "run", side_effect=_run_mu3356_fail_rb),
    ):
        assert bb._try_adb_reboot_once(adb_serial=None) is None
    assert rb_called["n"] == 1

    # 2. _PinnedHostKeyPolicy enforces SHA-256 fingerprint before authentication
    class _FakeKey:
        def __init__(self, payload: bytes) -> None:
            self._p = payload

        def get_name(self) -> str:
            return "ssh-ed25519"

        def asbytes(self) -> bytes:
            return self._p

    fake_client = MagicMock()
    good_k = _FakeKey(b"host-key-1")
    bad_k = _FakeKey(b"host-key-evil")
    import hashlib

    good_hex = hashlib.sha256(b"host-key-1").hexdigest()
    pol = po._PinnedHostKeyPolicy(good_hex)
    pol.missing_host_key(fake_client, "192.168.77.1", good_k)
    import paramiko

    with pytest.raises(paramiko.SSHException, match="SSH host key mismatch"):
        pol.missing_host_key(fake_client, "192.168.77.1", bad_k)

    # 3. provision_openwrt refuses planless call by default & refuses live linux_slot mismatch BEFORE mu300-next-boot
    with pytest.raises(ValueError, match="requires a verified flash_plan.json"):
        po.provision_openwrt(profile_id="2-dual-stock-openwrt")

    plan_p = tmp_path / "slot_plan.json"
    bdir_s = tmp_path / "bak_slot"
    bdir_s.mkdir()
    (bdir_s / "SHA256SUMS.txt").write_bytes(b"dummy\n")
    plan_obj = {
        "profile": "2-dual-stock-openwrt",
        "android_slot": "b",
        "openwrt_slot": "a",
        "backup_dir": str(bdir_s),
        "backup_sha256sums_sha256": hashlib.sha256(b"dummy\n").hexdigest(),
    }
    write_json(plan_p, plan_obj)
    ssh_slot = MagicMock()
    with (
        patch.dict("os.environ", {"F50PRO_PATCH_PUBKEY_HEX": "11" * 32}),
        patch.object(po, "detect_host_platform", return_value="linux-x64"),
        patch("brom_backup.verify_backup_dir", return_value={"checks_passed": True}),
        patch.object(po, "wait_for_openwrt_ssh", return_value=ssh_slot),
        patch.object(po, "_probe_remote_identity_and_usb_mode", return_value={"board_id": "6", "usb_mode": "ncm", "host_hash": "h", "linux_slot": "b"}),
        patch.object(po, "verify_openwrt_target_identity", return_value={"verified": True}),
        patch.object(po, "ssh_run", side_effect=AssertionError("Must not call mu300-next-boot on slot mismatch")),
    ):
        with pytest.raises(RuntimeError, match="mismatches flash_plan openwrt_slot"):
            po.provision_openwrt(profile_id="2-dual-stock-openwrt", plan_path=plan_p, isolate_host=False, reboot_after=False)

    # 4. verify_environment infers reverse slot _a when /run/mu300/linux-slot=a is observed, and fails closed when unestablished
    with (
        patch("verify_e2e.audit_default_routes", return_value={"usb_default_route_leak": False}),
        patch("verify_e2e._probe_openwrt", return_value={"reachable": True, "active_os": "openwrt", "model": "f50pro", "linux_slot": "a", "slot_suffix": "_a", "luci_http_status": 200}),
        patch("verify_e2e._probe_android", return_value={"reachable": False, "slot_suffix": "UNKNOWN", "active_os": "UNKNOWN"}),
    ):
        rep_inf = verify_environment(plan_path=None, expected_active_os="openwrt")
        assert rep_inf["overall_status"] == "PASS"

    with (
        patch("verify_e2e.audit_default_routes", return_value={"usb_default_route_leak": False}),
        patch("verify_e2e._probe_openwrt", return_value={"reachable": False, "active_os": "UNKNOWN", "slot_suffix": "UNKNOWN"}),
        patch("verify_e2e._probe_android", return_value={"reachable": False, "slot_suffix": "UNKNOWN", "active_os": "UNKNOWN"}),
    ):
        rep_un = verify_environment(plan_path=None, expected_active_os="openwrt")
        assert rep_un["overall_status"] == "FAIL" and rep_un["checks"]["slot_role_binding"]["status"] == "FAIL"

    # 5. host_network exact 19D2:024* matching + Win32 metric preservation + Linux nmcli fail-closed
    sel_zte = hn.select_target_usb_adapters(
        [
            {"name": "eth0", "vid": "19d2", "pid": "0246", "pnp_id": r"USB\VID_19D2&PID_0246\1"},
            {"name": "eth1", "vid": "19d2", "pid": "0016", "pnp_id": r"USB\VID_19D2&PID_0016\2"},
        ],
        include_zte_android=True,
    )
    assert [t["name"] for t in sel_zte["targets"]] == ["eth0"]

    snap_m = tmp_path / "snap_metric.json"
    write_json(snap_m, {
        "applied_static_ip": "192.168.77.12",
        "entries": [{
            "platform": "win64",
            "name": "EthMetric",
            "dhcp": False,
            "automatic_metric": False,
            "interface_metric": 42,
            "ips": [{"IPAddress": "192.168.10.5", "PrefixLength": 24, "PrefixOrigin": "Manual"}],
            "gateways": ["192.168.10.1"],
            "dns": ["1.1.1.1"],
            "ipv6_enabled": True,
            "register_dns": True,
        }],
    })
    ps_cmds: list[str] = []
    with (
        patch("host_network._check_windows_f50_usb_disconnected", return_value={"query_ok": True, "connected_count": 0}),
        patch("host_network._snapshot_windows_adapter", return_value={"platform": "win64", "name": "EthMetric", "ips": [{"IPAddress": "192.168.77.12"}]}),
        patch("host_network._ps", side_effect=lambda c, **_k: ps_cmds.append(c) or '{"found":true,"errors":[]}'),
    ):
        rm = hn.restore_network_snapshot(snap_m)
    assert rm["all_restored"] is True
    assert "-AutomaticMetric Disabled -InterfaceMetric 42" in ps_cmds[0]

    snap_lin = tmp_path / "snap_lin.json"
    write_json(snap_lin, {
        "applied_static_ip": "192.168.77.12",
        "entries": [{"platform": "linux", "iface": "usb0", "nm_connection": "F50", "nm_state": {"ipv4.method": "auto"}}],
    })
    with (
        patch("host_network._snapshot_linux_iface", return_value={"platform": "linux", "iface": "usb0", "ip_addr_json": [{"addr_info": [{"local": "192.168.77.12"}]}]}),
        patch("host_network.shutil.which", return_value="/usr/bin/nmcli"),
        patch(
            "host_network._run_priv_posix",
            side_effect=[
                subprocess.CompletedProcess(["nmcli"], 0, stdout="", stderr=""),
                subprocess.CompletedProcess(["nmcli"], 1, stdout="", stderr="reapply failed"),
                subprocess.CompletedProcess(["nmcli"], 1, stdout="", stderr="up failed"),
            ],
        ),
    ):
        with pytest.raises(RuntimeError, match="Failed applying restored NetworkManager"):
            hn.restore_network_snapshot(snap_lin)


def test_v124_round2_ssh_pin_adb_serial_nextboot_e2e_and_net_restore(
    synthetic_env: dict[str, Path], tmp_path: Path
) -> None:
    """Round-2 multiplatform tests: connect_ssh mismatch no-auth_none & pin wiring, explicit adb_serial check, verified mu300-next-boot, E2E CLI slot flags, and per-entry host_network restore."""
    import hashlib
    from unittest.mock import MagicMock

    import brom_backup as bb
    import host_network as hn
    import paramiko
    import provision_openwrt as po
    import verify_e2e as ve
    from common import build_slot_bcab_block, build_trial_bcab, resolve_auth_context

    # 1. Real connect_ssh: host-key mismatch on pw='' NEVER calls auth_none or tries 2nd password; unpinned non-default password fails BEFORE connect()
    class _KeyObj:
        def __init__(self, payload: bytes) -> None:
            self._p = payload

        def get_name(self) -> str:
            return "ssh-ed25519"

        def asbytes(self) -> bytes:
            return self._p

    good_hex = hashlib.sha256(b"trusted-router-key").hexdigest()
    bad_key = _KeyObj(b"evil-mitm-key")
    auth_none_calls = {"n": 0}
    connect_calls = {"n": 0}

    class _FakeTransport:
        def is_active(self) -> bool:
            return True

        def get_remote_server_key(self):
            return bad_key

        def auth_none(self, _u: str) -> None:
            auth_none_calls["n"] += 1

    class _FakeClient:
        def __init__(self) -> None:
            self._policy = None
            self._tr = _FakeTransport()

        def set_missing_host_key_policy(self, pol) -> None:
            self._policy = pol

        def connect(self, host, **_kw) -> None:
            connect_calls["n"] += 1
            self._policy.missing_host_key(self, host, bad_key)

        def get_transport(self):
            return self._tr

        def close(self) -> None:
            pass

    with patch.object(paramiko, "SSHClient", _FakeClient):
        with pytest.raises(RuntimeError, match="SSH host key verification failed"):
            po.connect_ssh("192.168.77.1", passwords=("", "root"), pinned_host_key=good_hex)
    assert connect_calls["n"] == 1
    assert auth_none_calls["n"] == 0

    connect_calls["n"] = 0
    with patch.object(paramiko, "SSHClient", _FakeClient):
        with pytest.raises(RuntimeError, match="without a trusted pinned_host_key"):
            po.connect_ssh("192.168.77.1", passwords=("CustomSecretPw!",), pinned_host_key=None)
    assert connect_calls["n"] == 0

    # AuthContext loads ssh_host_key_sha256 from credentials_file and sibling openwrt-host-key.json, passing pinned_host_key in BROM & E2E
    hk_dir = tmp_path / "hk_store"
    hk_dir.mkdir()
    cred_f = hk_dir / "openwrt-credentials.json"
    write_json(cred_f, {"host": "192.168.77.1", "username": "root", "password": "Pw1!"})
    write_json(hk_dir / "openwrt-host-key.json", {"host": "192.168.77.1", "ssh_host_key_sha256": good_hex})
    ctx_pin = resolve_auth_context(explicit_password="OverridePw!", credentials_file=cred_f)
    assert ctx_pin.ssh_host_key_sha256 == good_hex

    seen_pins: list[str | None] = []
    ssh_stub = MagicMock()
    with (
        patch("brom_backup.socket.create_connection", return_value=MagicMock(__enter__=lambda s: s, __exit__=lambda *a: False)),
        patch("provision_openwrt.connect_ssh", side_effect=lambda _h, **k: seen_pins.append(k.get("pinned_host_key")) or ssh_stub),
        patch("provision_openwrt.ssh_run", side_effect=[(0, "f50pro\n", ""), (0, "", "")]),
    ):
        assert bb._try_openwrt_ssh_reboot_once("192.168.77.1", auth_context=ctx_pin) == {
            "method": "openwrt_ssh_reboot",
            "host": "192.168.77.1",
        }
    with (
        patch("verify_e2e.connect_ssh", side_effect=lambda _h, **k: seen_pins.append(k.get("pinned_host_key")) or ssh_stub),
        patch("verify_e2e.ssh_run", return_value=(0, "model=f50pro\nboard_id=6\ncmdline=androidboot.slot_suffix=_b\n", "")),
        patch("verify_e2e.urllib.request.urlopen", return_value=MagicMock(__enter__=lambda s: MagicMock(status=200), __exit__=lambda *a: False)),
    ):
        ve._probe_openwrt("192.168.77.1", ctx_pin, check_openclash=False)
    assert seen_pins == [good_hex, good_hex]

    # 2. _try_adb_reboot_once enforces exact MU3356 + ums9632 getprop even when adb_serial is explicitly supplied
    adb_exe = tmp_path / "adb_explicit.exe"
    adb_exe.write_bytes(b"MZ")
    rb_exp = {"n": 0}

    def _explicit_adb(cmd, **_kw):
        if "getprop" in cmd[-1]:
            if cmd[2] == "OTHER_PHONE":
                return subprocess.CompletedProcess(cmd, 0, stdout="MU3356_CLONE|qcom\n", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="MU3356|ums9632_2h10\n", stderr="")
        if cmd[-1] == "get-state":
            return subprocess.CompletedProcess(cmd, 0, stdout="device\n", stderr="")
        if cmd[-1] == "reboot":
            rb_exp["n"] += 1
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    with patch.object(bb, "resolve_tool", return_value=adb_exe), patch.object(bb.subprocess, "run", side_effect=_explicit_adb):
        assert bb._try_adb_reboot_once(adb_serial="OTHER_PHONE") is None
        assert rb_exp["n"] == 0
        assert bb._try_adb_reboot_once(adb_serial="F50_EXPLICIT") == {
            "method": "adb_reboot",
            "serial_sha256": f"sha256:{hashlib.sha256(b'F50_EXPLICIT').hexdigest()[:12]}",
        }
        assert rb_exp["n"] == 1

    # 3. Bound plan rejects runtime_ow_slot='unknown', AND _commit_openwrt_next_boot_verified catches non-BCAB misc mutation on both SSH & serial
    bdir_v = tmp_path / "bak_slot_unk"
    bdir_v.mkdir()
    (bdir_v / "SHA256SUMS.txt").write_bytes(b"dummy\n")
    plan_unk = tmp_path / "unk_plan.json"
    write_json(
        plan_unk,
        {
            "profile": "2-dual-stock-openwrt",
            "android_slot": "a",
            "openwrt_slot": "b",
            "backup_dir": str(bdir_v),
            "backup_sha256sums_sha256": hashlib.sha256(b"dummy\n").hexdigest(),
        },
    )
    with (
        patch.dict("os.environ", {"F50PRO_PATCH_PUBKEY_HEX": "11" * 32}),
        patch.object(po, "detect_host_platform", return_value="linux-x64"),
        patch("brom_backup.verify_backup_dir", return_value={"checks_passed": True}),
        patch.object(po, "wait_for_openwrt_ssh", return_value=MagicMock()),
        patch.object(po, "_probe_remote_identity_and_usb_mode", return_value={"board_id": "6", "usb_mode": "ncm", "host_hash": "h", "linux_slot": "unknown"}),
        patch.object(po, "verify_openwrt_target_identity", return_value={"verified": True}),
        patch.object(po, "ssh_run", side_effect=AssertionError("Must not touch mu300-next-boot when linux_slot unknown")),
    ):
        with pytest.raises(RuntimeError, match="Cannot verify live OpenWrt A/B runtime slot"):
            po.provision_openwrt(profile_id="2-dual-stock-openwrt", plan_path=plan_unk, isolate_host=False, reboot_after=False)

    bc_good_b = build_trial_bcab(build_slot_bcab_block("a", trial=False), "b", tries=6).hex()
    mut_cnt = {"n": 0}

    def _mutated_tail_exec(cmd: str, _t: float) -> tuple[int, str]:
        if "MISC_BCAB=" in cmd:
            mut_cnt["n"] += 1
            tail = "1" * 64 if mut_cnt["n"] > 1 else "f" * 64
            return (
                0,
                f"MISC_SIZE=1048576\nMISC_HEAD_LEN=2048\nMISC_BCAB_LEN=32\nMISC_TAIL_LEN=1046496\n"
                f"MISC_HEAD={'0' * 64}\nMISC_BCAB={bc_good_b}\nMISC_TAIL={tail}\n",
            )
        return (0, "")

    with pytest.raises(RuntimeError, match="misc partition mutated outside BCAB"):
        po._commit_openwrt_next_boot_verified(_mutated_tail_exec, expected_ow_slot="b")

    # 4. verify_e2e CLI exposes --expected-openwrt-slot / --expected-android-slot, and role-less plan does NOT silently default to _b/_a
    roleless_plan = tmp_path / "roleless_plan.json"
    write_json(roleless_plan, {"profile": "2-dual-stock-openwrt"})
    with (
        patch("verify_e2e.audit_default_routes", return_value={"usb_default_route_leak": False}),
        patch("verify_e2e._probe_openwrt", return_value={"reachable": False, "active_os": "UNKNOWN", "slot_suffix": "UNKNOWN"}),
    ):
        rep_roleless = ve.verify_environment(plan_path=roleless_plan)
    assert rep_roleless["overall_status"] == "FAIL"
    assert rep_roleless["checks"]["slot_role_binding"]["status"] == "FAIL"

    import sys as _sys

    with (
        patch.object(_sys, "argv", ["verify_e2e.py", "--profile", "2-dual-stock-openwrt", "--expected-openwrt-slot", "a", "--expected-android-slot", "b"]),
        patch("verify_e2e.audit_default_routes", return_value={"usb_default_route_leak": False}),
        patch("verify_e2e._probe_openwrt", return_value={"reachable": True, "active_os": "openwrt", "model": "f50pro", "linux_slot": "a", "slot_suffix": "_a", "luci_http_status": 200}),
    ):
        assert ve.main() == 0

    # 5. host_network --zte-android-only excludes 1D6B:0104, shared snapshot preserves per-entry IPs, and Linux restore readback enforces nm_state
    sel_only_zte = hn.select_target_usb_adapters(
        [
            {"name": "eth_ow", "vid": "1d6b", "pid": "0104", "pnp_id": r"USB\VID_1D6B&PID_0104\1"},
            {"name": "eth_zte", "vid": "19d2", "pid": "0246", "pnp_id": r"USB\VID_19D2&PID_0246\2"},
        ],
        include_zte_android=True,
        zte_android_only=True,
    )
    assert [t["name"] for t in sel_only_zte["targets"]] == ["eth_zte"]

    multi_snap = tmp_path / "multi_subnet_snap.json"
    hn._save_initial_snapshot(
        multi_snap,
        "192.168.0.12",
        [{"platform": "win64", "name": "StockEth", "dhcp": True, "ips": [{"IPAddress": "192.168.0.50"}]}],
    )
    hn._save_initial_snapshot(
        multi_snap,
        "192.168.77.12",
        [{"platform": "win64", "name": "OpenWrtEth", "dhcp": True, "ips": [{"IPAddress": "192.168.77.50"}]}],
    )
    snap_map = {"StockEth": "192.168.0.12", "OpenWrtEth": "192.168.77.12"}
    with (
        patch("host_network._check_windows_f50_usb_disconnected", return_value={"query_ok": True, "connected_count": 0}),
        patch("host_network._snapshot_windows_adapter", side_effect=lambda n: {"platform": "win64", "name": n, "ips": [{"IPAddress": snap_map[n]}]}),
        patch("host_network._ps", return_value='{"found":true,"errors":[]}'),
    ):
        rest_multi = hn.restore_network_snapshot(multi_snap)
    assert rest_multi["all_restored"] is True and rest_multi["restored_count"] == 2

    bad_rb_snap = tmp_path / "linux_rb_bad.json"
    write_json(
        bad_rb_snap,
        {
            "applied_static_ip": "192.168.77.12",
            "entries": [{"platform": "linux", "iface": "usb0", "nm_connection": "F50", "nm_state": {"ipv4.method": "auto", "ipv4.never-default": "no"}}],
        },
    )
    with (
        patch(
            "host_network._snapshot_linux_iface",
            side_effect=[
                {"platform": "linux", "iface": "usb0", "ip_addr_json": [{"addr_info": [{"local": "192.168.77.12"}]}]},
                {"platform": "linux", "iface": "usb0", "nm_state": {"ipv4.method": "manual", "ipv4.never-default": "yes"}},
            ],
        ),
        patch("host_network.shutil.which", return_value="/usr/bin/nmcli"),
        patch("host_network._run_priv_posix", return_value=subprocess.CompletedProcess(["nmcli"], 0, stdout="", stderr="")),
    ):
        with pytest.raises(RuntimeError, match="Linux NetworkManager restore readback mismatch"):
            hn.restore_network_snapshot(bad_rb_snap)


def test_v124_round3_ssh_pin_serial_slot_conflict_verify_and_net_restore(
    synthetic_env: dict[str, Path], tmp_path: Path
) -> None:
    """Round-3 SSH pin fail-fast & standalone host-key save, strict misc probe, serial plan gate, slot conflict fail-closed, kit verify flags, and host_network coverage."""
    import shutil
    from unittest.mock import MagicMock

    import common
    import host_network as hn
    import kit
    import paramiko
    import provision_openwrt as po
    import verify_e2e as ve

    # 1. SSHHostKeyError aborts wait_for_openwrt_ssh immediately (1 attempt, 0 serial fallback); unpinned custom pw fails
    mono_seq = iter([0.0, 0.1, 6.0, 7.0, 8.0])
    with (
        patch.object(po, "detect_host_platform", return_value="win64"),
        patch.object(po, "connect_ssh", side_effect=po.SSHHostKeyError("pin mismatch")) as mock_conn,
        patch.object(po, "_find_win_broken_ncm_serial_port", side_effect=AssertionError("Must not fall back to serial on host-key mismatch")),
        patch.object(po.time, "monotonic", side_effect=lambda: next(mono_seq, 99.0)),
        patch.object(po.time, "sleep"),
    ):
        with pytest.raises(po.SSHHostKeyError, match="pin mismatch"):
            po.wait_for_openwrt_ssh("192.168.77.1", timeout=30, isolate_host=False, pinned_host_key="aa" * 32)
    mock_conn.assert_called_once()

    mono_seq2 = iter([0.0, 0.1, 6.0, 7.0, 8.0])
    with (
        patch.object(po, "detect_host_platform", return_value="win64"),
        patch.object(po, "connect_ssh", side_effect=paramiko.AuthenticationException("Authentication failed.")),
        patch.object(po, "_find_win_broken_ncm_serial_port", side_effect=AssertionError("Must not fall back to serial without pin for custom pw")),
        patch.object(po.time, "monotonic", side_effect=lambda: next(mono_seq2, 99.0)),
        patch.object(po.time, "sleep"),
    ):
        with pytest.raises(po.SSHHostKeyError, match="refuses non-default password"):
            po.wait_for_openwrt_ssh("192.168.77.1", passwords=("CustomSecret!", "", "root"), timeout=30, isolate_host=False)

    # 2. Standalone provision_openwrt with --plan and out_dir=None saves & reloads openwrt-host-key.json in plan["out_dir"]
    import build_images as bi

    bdir_hk = tmp_path / "r3_hk_bdir"
    shutil.copytree(synthetic_env["backup_dir"], bdir_hk)
    out_hk = tmp_path / "r3_hk_plan_out"
    plan_hk = bi.build_profile(backup_dir=bdir_hk, profile_id="2-dual-stock-openwrt", out_dir=out_hk, tools_dir=synthetic_env["tools_dir"])
    plan_moved = tmp_path / "moved_dir" / "flash_plan.json"
    plan_moved.parent.mkdir(parents=True)
    plan_moved.write_text(json.dumps(plan_hk), encoding="utf-8")

    hk_expected = "ef" * 32
    ssh_hk = MagicMock()
    ssh_hk._f50pro_host_key = hk_expected
    misc_orig_hk = (bdir_hk / "misc").read_bytes()[2048:2080]
    bcab_b_hk = common.build_trial_bcab(misc_orig_hk, "b", tries=6)
    with (
        patch.dict("os.environ", {"F50PRO_PATCH_PUBKEY_HEX": "11" * 32}),
        patch.object(po, "detect_host_platform", return_value="linux-x64"),
        patch.object(po, "wait_for_openwrt_ssh", return_value=ssh_hk),
        patch.object(po, "_probe_remote_identity_and_usb_mode", return_value={"board_id": "6", "usb_mode": "ncm", "host_hash": "h", "linux_slot": "b"}),
        patch.object(po, "verify_openwrt_target_identity", return_value={"verified": True}),
        patch.object(po, "open_remote_fs", return_value=MagicMock()),
        patch("provision_openwrt._ensure_build_stamp", return_value={"path": "/etc/f50pro/build-stamp", "read_back_verified": True}),
        patch("provision_openwrt._ensure_uplink_user", return_value={"installed": True, "files": [], "user_account": "created_or_updated", "status": {}}),
        patch("provision_openwrt._ensure_http_split_ports", return_value={"verified": True}),
        patch.object(po, "_ensure_rootfs_grown", return_value={"status": "ok"}),
        patch.object(po, "_ensure_board6_card_patch", return_value="sha"),
        patch.object(po, "_ensure_capacity_ui", return_value={"ok": True}),
        patch.object(po, "_ensure_5s_buttons", return_value={"ok": True}),
        patch.object(po, "_ensure_wifi_repeater", return_value={"ok": True}),
        patch.object(po, "_ensure_openwrt_updater", return_value={"installed": True}),
        patch.object(
            po,
            "ssh_run",
            side_effect=lambda _s, c, **_k: (
                (0, f"MISC_SIZE=1048576\nMISC_HEAD_LEN=2048\nMISC_BCAB_LEN=32\nMISC_TAIL_LEN=1046496\nMISC_HEAD={'0' * 64}\nMISC_BCAB={bcab_b_hk.hex()}\nMISC_TAIL={'f' * 64}\n", "")
                if "MISC_BCAB=" in c
                else (0, "", "")
            ),
        ),
        patch.object(po, "sftp_get_bytes", return_value=bcab_b_hk),
    ):
        po.provision_openwrt(profile_id="2-dual-stock-openwrt", plan_path=plan_moved, out_dir=None, isolate_host=False, reboot_after=False)
    hk_saved_p = out_hk / "openwrt-host-key.json"
    assert hk_saved_p.is_file() and json.loads(hk_saved_p.read_text(encoding="utf-8"))["ssh_host_key_sha256"] == hk_expected

    # 3. Strict _read_remote_misc_state & _commit_openwrt_next_boot_verified + planless serial refusal
    with pytest.raises(RuntimeError, match="Failed probing misc boot-control partition"):
        po._read_remote_misc_state(lambda _c, _t: (5, ""))
    with pytest.raises(RuntimeError, match="Truncated or inconsistent misc partition read lengths"):
        po._read_remote_misc_state(
            lambda _c, _t: (0, f"MISC_SIZE=1048576\nMISC_HEAD_LEN=1024\nMISC_BCAB_LEN=32\nMISC_TAIL_LEN=1046496\nMISC_HEAD={'0' * 64}\nMISC_BCAB={bcab_b_hk.hex()}\nMISC_TAIL={'f' * 64}\n")
        )
    wrong_minor_b = common.build_trial_bcab(common.build_slot_bcab_block("a", trial=False), "b", tries=6)
    with pytest.raises(RuntimeError, match="Preimage misc\\+2048 BCAB mismatches backup/plan-derived state"):
        po._commit_openwrt_next_boot_verified(
            lambda c, _t: (
                (0, f"MISC_SIZE=1048576\nMISC_HEAD_LEN=2048\nMISC_BCAB_LEN=32\nMISC_TAIL_LEN=1046496\nMISC_HEAD={'0' * 64}\nMISC_BCAB={wrong_minor_b.hex()}\nMISC_TAIL={'f' * 64}\n")
                if "MISC_BCAB=" in c
                else (0, "")
            ),
            expected_ow_slot="b",
            plan_obj=plan_hk,
        )
    # First-boot OpenWrt resets misc+2048 to the Android safety-net BCAB (_a) before mu300-next-boot arms linux (_b)
    firstboot_pre_a = common.build_slot_bcab_block("a", trial=False)
    firstboot_post_b = common.build_slot_bcab_block("b", trial=True, tries=6)
    fb_state = {"bcab": firstboot_pre_a}

    def fake_firstboot_exec(cmd, _t):
        if "mu300-next-boot linux" in cmd:
            fb_state["bcab"] = firstboot_post_b
            return 0, ""
        if "MISC_BCAB=" in cmd:
            return (
                0,
                f"MISC_SIZE=1048576\nMISC_HEAD_LEN=2048\nMISC_BCAB_LEN=32\nMISC_TAIL_LEN=1046496\n"
                f"MISC_HEAD={'0' * 64}\nMISC_BCAB={fb_state['bcab'].hex()}\nMISC_TAIL={'f' * 64}\n",
            )
        return 0, ""

    assert (
        po._commit_openwrt_next_boot_verified(
            fake_firstboot_exec,
            expected_ow_slot="b",
            plan_obj=plan_hk,
        )
        == firstboot_post_b
    )

    class _MinSer:
        @property
        def in_waiting(self) -> int:
            return len(getattr(self, "_buf", b""))
        def reset_input_buffer(self) -> None: ...
        def write(self, data: bytes) -> int:
            txt = data.decode("utf-8", "replace")
            if "cat /etc/mu300/model" in txt:
                self._buf = f"{txt.split('echo ')[1].split('_B;')[0]}_B\r\nf50pro\r\n{txt.split('echo ')[1].split('_B;')[0]}_E:0\r\n".encode("utf-8")
            else:
                self._buf = b"\r\nroot@OpenWrt:/# "
            return len(data)
        def read(self, n: int = 1) -> bytes:
            out = getattr(self, "_buf", b"")[:n]
            self._buf = getattr(self, "_buf", b"")[n:]
            return out
        def flush(self) -> None: ...
        def close(self) -> None: ...

    with (
        patch.dict("sys.modules", {"serial": __import__("types").SimpleNamespace(Serial=lambda *a, **k: _MinSer())}),
        patch.object(po.time, "sleep"),
        pytest.raises(RuntimeError, match="without a verified flash_plan\\.json"),
    ):
        po._recover_broken_ncm_via_serial("COM7", expected_plan=None)

    # 4. Contradictory runtime slots & explicit-vs-plan slot mismatch fail closed + kit verify parser options
    ssh_conf = MagicMock()
    with patch.object(
        po,
        "ssh_run",
        return_value=(0, "board_id=6\ncmdline=androidboot.slot_suffix=_a\nbootargs=androidboot.slot_suffix=_b\nlinux_slot=b\nandroid_slot=a\nusb_mode=ncm\nhost_hash=h\n", ""),
    ):
        probe_conf = po._probe_remote_identity_and_usb_mode(ssh_conf)
    assert probe_conf["linux_slot"] == "conflict" and probe_conf.get("slot_evidence_conflict") is True

    ev_conf = ve._parse_openwrt_boot_evidence("model=f50pro\nopenwrt_id=OpenWrt\ncmdline=slot_suffix=_a\nbootargs=slot_suffix=_b\nlinux_slot=b\n")
    assert ev_conf["slot_suffix"] == "CONFLICT" and ev_conf["slot_evidence_conflict"] is True

    with pytest.raises(ValueError, match="conflicts with plan openwrt_slot"):
        ve.verify_environment(plan_path=out_hk / "flash_plan.json", expected_openwrt_slot="a")

    parsed_v = kit.build_parser().parse_args([
        "verify", "--profile", "2-dual-stock-openwrt",
        "--ssh-host-key-sha256", hk_expected,
        "--expected-openwrt-slot", "b",
        "--expected-android-slot", "a",
    ])
    assert parsed_v.ssh_host_key_sha256 == hk_expected and parsed_v.expected_openwrt_slot == "b" and parsed_v.expected_android_slot == "a"

    # 5. host_network Linux/macOS selectors, repeat snapshot, Linux 6-field + live IP readback, Windows composite & static readback
    lin_cands = [
        {"name": "usb0", "device": "usb0", "vid": "1d6b", "pid": "0104", "pnp_id": "USB\\VID_1D6B&PID_0104\\1"},
        {"name": "usb1", "device": "usb1", "vid": "19d2", "pid": "0246", "pnp_id": "USB\\VID_19D2&PID_0246\\ZTE1"},
    ]
    with (
        patch.object(hn.sys, "platform", "linux"),
        patch.object(hn, "detect_host_platform", return_value="linux-x64"),
        patch.object(hn, "_detect_linux_net_candidates", return_value=lin_cands),
        patch.object(hn, "_snapshot_linux_iface", return_value={"platform": "linux", "iface": "usb1", "ip_addr_json": [], "nm_connection": "", "nm_state": {}}),
        patch.object(hn, "_run_priv_posix", return_value=subprocess.CompletedProcess(["ip"], 0, stdout="", stderr="")),
        patch.object(hn.shutil, "which", return_value="/sbin/ip"),
        patch.object(hn, "_run_cmd", return_value=subprocess.CompletedProcess(["ip"], 0, stdout="[]", stderr="")),
    ):
        iso_l = hn.isolate_usb_rndis_adapter(static_ip="192.168.0.12", zte_android_only=True, target_pnp_id="USB\\VID_19D2&PID_0246\\ZTE1")
        aud_l = hn.audit_default_routes(zte_android_only=True, target_pnp_id="USB\\VID_19D2&PID_0246\\ZTE1")
    assert [x["name"] for x in iso_l["isolated"]] == ["usb1"]
    assert [x["name"] for x in aud_l["usb_adapters"]] == ["usb1"]

    mac_cands = [
        {"network_service": "OW", "device": "en5", "vid": "1d6b", "pid": "0104", "pnp_id": "USB\\VID_1D6B&PID_0104\\1"},
        {"network_service": "ZTE", "device": "en6", "vid": "19d2", "pid": "0246", "pnp_id": "USB\\VID_19D2&PID_0246\\ZTE1"},
    ]
    with (
        patch.object(hn.sys, "platform", "darwin"),
        patch.object(hn, "detect_host_platform", return_value="macos"),
        patch.object(hn, "_detect_macos_candidates", return_value=mac_cands),
        patch.object(hn, "_snapshot_macos_service", return_value={"platform": "macos", "network_service": "ZTE", "device": "en6", "getinfo": "", "getdnsservers": ""}),
        patch.object(hn, "_run_priv_posix", return_value=subprocess.CompletedProcess(["networksetup"], 0, stdout="", stderr="")),
        patch.object(hn, "_run_cmd", return_value=subprocess.CompletedProcess(["netstat"], 0, stdout="", stderr="")),
    ):
        iso_m = hn.isolate_usb_rndis_adapter(static_ip="192.168.0.12", zte_android_only=True, target_pnp_id="USB\\VID_19D2&PID_0246\\ZTE1")
        aud_m = hn.audit_default_routes(zte_android_only=True, target_pnp_id="USB\\VID_19D2&PID_0246\\ZTE1")
    assert [x["device"] for x in iso_m["isolated"]] == ["en6"]
    assert [x["device"] for x in aud_m["usb_adapters"]] == ["en6"]

    rep_snap = tmp_path / "repeat_snap.json"
    hn._save_initial_snapshot(rep_snap, "192.168.0.12", [{"platform": "linux", "iface": "usb0", "nm_state": {"ipv4.method": "auto"}}])
    hn._save_initial_snapshot(rep_snap, "192.168.77.12", [{"platform": "linux", "iface": "usb0", "nm_state": {"ipv4.method": "manual"}}])
    rep_loaded = json.loads(rep_snap.read_text(encoding="utf-8"))
    assert rep_loaded["entries"][0]["nm_state"]["ipv4.method"] == "auto" and rep_loaded["entries"][0]["applied_static_ip"] == "192.168.77.12"

    # Linux NM 6-field mismatch + Windows composite match & static gateway/prefix/DNS readback emission
    lin_stale_snap = tmp_path / "lin_stale.json"
    write_json(lin_stale_snap, {
        "applied_static_ip": "192.168.77.12",
        "entries": [{
            "platform": "linux",
            "iface": "usb0",
            "nm_connection": "F50",
            "ip_addr_json": [{"addr_info": [{"local": "10.0.0.5", "family": "inet"}]}],
            "nm_state": {
                "ipv4.method": "manual",
                "ipv4.addresses": "10.0.0.5/24",
                "ipv4.gateway": "10.0.0.1",
                "ipv4.never-default": "no",
                "ipv4.ignore-auto-dns": "no",
                "ipv6.method": "auto",
            },
        }],
    })
    with (
        patch.object(
            hn,
            "_snapshot_linux_iface",
            side_effect=[
                {"platform": "linux", "iface": "usb0", "ip_addr_json": [{"addr_info": [{"local": "192.168.77.12"}]}]},
                {
                    "platform": "linux",
                    "iface": "usb0",
                    "ip_addr_json": [{"addr_info": [{"local": "192.168.77.12", "family": "inet"}]}],
                    "nm_state": {"ipv4.method": "manual", "ipv4.addresses": "10.0.0.5/24", "ipv4.gateway": "10.0.0.1", "ipv4.never-default": "no", "ipv4.ignore-auto-dns": "no", "ipv6.method": "auto"},
                },
            ],
        ),
        patch.object(hn.shutil, "which", return_value="/usr/bin/nmcli"),
        patch.object(hn, "_run_priv_posix", return_value=subprocess.CompletedProcess(["nmcli"], 0, stdout="", stderr="")),
    ):
        with pytest.raises(RuntimeError, match="stale_isolated_ip_still_active"):
            hn.restore_network_snapshot(lin_stale_snap)

    win_static_snap = tmp_path / "win_static.json"
    write_json(win_static_snap, {
        "applied_static_ip": "192.168.77.12",
        "entries": [{
            "platform": "win64",
            "name": "EthF50",
            "dhcp": False,
            "ips": [{"IPAddress": "10.0.0.9", "PrefixLength": 25, "PrefixOrigin": "Manual"}],
            "gateways": ["10.0.0.1"],
            "static_dns": ["1.1.1.1"],
            "ipv6_enabled": True,
            "register_dns": True,
        }],
    })
    ps_static_cmds: list[str] = []
    with (
        patch.object(hn, "_check_windows_f50_usb_disconnected", return_value={"query_ok": True, "connected_count": 0}),
        patch.object(hn, "_snapshot_windows_adapter", return_value={"platform": "win64", "name": "EthF50", "ips": [{"IPAddress": "192.168.77.12"}]}),
        patch.object(hn, "_ps", side_effect=lambda c, **_k: ps_static_cmds.append(c) or '{"found":true,"errors":[]}'),
    ):
        hn.restore_network_snapshot(win_static_snap)
    assert "PrefixLength -eq 25" in ps_static_cmds[0] and "readback_gateway_missing" in ps_static_cmds[0] and "readback_dns_missing" in ps_static_cmds[0]

    win_cand_json = json.dumps([{"name": "EthF50", "ifIndex": 44, "desc": "RNDIS", "pnp_id": "USB\\VID_1D6B&PID_0104\\X1", "vid": "1d6b", "pid": "0104", "serial": "X1"}])
    ps_iso_capture: list[str] = []

    def _fake_win_iso_ps(cmd: str, **_k) -> str:
        ps_iso_capture.append(cmd)
        if "$ads = @(Get-NetAdapter -ErrorAction SilentlyContinue" in cmd:
            return win_cand_json
        if "$ad = Get-NetAdapter -Name" in cmd:
            return '{"name":"EthF50","ifIndex":44}'
        return json.dumps({
            "isolated": [{"name": "EthF50", "ifIndex": 44, "pnp_id": "USB\\VID_1D6B&PID_0104\\X1", "ip": "192.168.77.12"}],
            "readback": [],
            "target_default_routes": [],
            "query_errors": [],
        })

    with (
        patch.object(hn, "detect_host_platform", return_value="win64"),
        patch.object(hn, "_ps", side_effect=_fake_win_iso_ps),
        patch.object(hn, "audit_default_routes", return_value={"usb_default_route_leak": False, "audit_incomplete": False}),
    ):
        hn.isolate_usb_rndis_adapter(static_ip="192.168.77.12")
    iso_ps_mut = next(c for c in ps_iso_capture if "[int]$_.ifIndex -eq 44" in c)
    assert "$_.Name -eq 'EthF50'" in iso_ps_mut and "$_.PnpDeviceID -eq 'USB\\VID_1D6B&PID_0104\\X1'" in iso_ps_mut


def test_v124_round4_serial_android_slot_conflict() -> None:
    """Round-4 P2 fix: _recover_broken_ncm_via_serial detects contradiction between /run/mu300/linux-slot and /run/mu300/android-slot."""
    import types

    import provision_openwrt as po

    seen_cmds: list[str] = []

    class _ConfSer:
        def __init__(self) -> None:
            self._buf = b""

        @property
        def in_waiting(self) -> int:
            return len(self._buf)

        def reset_input_buffer(self) -> None:
            pass

        def write(self, data: bytes) -> int:
            txt = data.decode("utf-8", "replace")
            seen_cmds.append(txt)
            if txt == "\r\n":
                self._buf = b"\r\nroot@OpenWrt:/# "
            elif "_B;" in txt:
                tag = txt.split("echo ")[1].split("_B;")[0]
                if "cat /etc/mu300/model" in txt:
                    body = "f50pro"
                elif "android_slot=" in txt:
                    # linux_slot=a contradicts android_slot=a (both claim a)
                    body = "linux_slot=a\nandroid_slot=a\ncmdline=\nbootargs="
                else:
                    body = ""
                self._buf = f"{tag}_B\r\n{body}\r\n{tag}_E:0\r\n".encode("utf-8")
            return len(data)

        def read(self, n: int = 1) -> bytes:
            out = self._buf[:n]
            self._buf = self._buf[n:]
            return out

        def flush(self) -> None:
            pass

        def close(self) -> None:
            pass

    plan = {"profile": "2-dual-stock-openwrt", "android_slot": "a", "openwrt_slot": "b", "device_identity": {}}
    with (
        patch.dict("sys.modules", {"serial": types.SimpleNamespace(Serial=lambda *a, **k: _ConfSer())}),
        patch.object(po, "verify_target_identity_with_runner", return_value={"verified": True}),
        patch.object(po.time, "sleep"),
        pytest.raises(RuntimeError, match="Contradictory OpenWrt A/B slot evidence over serial"),
    ):
        po._recover_broken_ncm_via_serial("COM7", expected_plan=plan)
    assert not any("mu300-next-boot" in c for c in seen_cmds)
