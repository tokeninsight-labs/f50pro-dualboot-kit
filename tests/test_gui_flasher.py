"""Behavioral & adversarial fault-injection tests for Windows GUI, trust-anchored updater, rollback-a, host restore, and worker safety."""
from __future__ import annotations

import hashlib
import io
import json
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path
from unittest.mock import patch

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from brom_backup import parse_partition_xml, verify_backup_dir
from build_images import build_profile
from common import sha256_bytes, write_json
from fetch_assets import _build_download_urls, _locate_or_fetch_archive, fetch_and_extract
from flash_images import execute_rollback_a
from gui.diagnostics import (
    build_sanitized_diagnostic_report,
    check_native_tool_path_compat,
    diagnose_failure,
    evaluate_driver_install_result,
    extract_last_json_object,
    parse_pnp_usb_devices,
    parse_pnputil_unisoc_drivers,
    repair_usb_network_via_worker,
    sanitize_diagnostic_text,
    verify_win64_driver_installer_integrity,
)
from gui.github_updater import (
    _safe_extract_tar_gz,
    download_and_verify_kit_release,
    normalize_mirror_prefix,
    parse_sha256sums,
    verify_cached_kit_tree,
)
from host_network import restore_network_snapshot
from kit import _merge_stdin_secrets, build_parser


def _make_sym_info(name: str, target: str) -> tarfile.TarInfo:
    ti = tarfile.TarInfo(name)
    ti.type = tarfile.SYMTYPE
    ti.linkname = target
    return ti


def _make_file_info(name: str, data: bytes) -> tarfile.TarInfo:
    ti = tarfile.TarInfo(name)
    ti.size = len(data)
    return ti


def _make_dir_info(name: str) -> tarfile.TarInfo:
    ti = tarfile.TarInfo(name)
    ti.type = tarfile.DIRTYPE
    return ti


def _build_compat_kit_tar_bytes(
    prefix: str,
    *,
    protocol_version: int = 2,
    rootfs_name: str = "openwrt-f50pro-25.12.6-base-rootfs.ext4",
    openwrt_base_sha: str = "d32470e6f5eaa54854a974d38f44a7cfa1e98d1d0e45716bfaaab11b81bdc0d0",
    extra_kit_text: str = "",
) -> bytes:
    buf = io.BytesIO()
    kit_body = (
        f"KIT_PROTOCOL_VERSION = {protocol_version}\n"
        f"CAPABILITIES = ('--secrets-stdin', '--expected-plan-sha256', 'rollback-a')\n"
        f"{extra_kit_text}\n"
    ).encode("utf-8")
    build_body = f'ROOTFS = "{rootfs_name}"\n'.encode("utf-8")
    manifest_body = json.dumps(
        {"release_tag": "v1.4.0", "packs": {"openwrt_base": {"sha256": openwrt_base_sha}}}
    ).encode("utf-8")
    flasher_body = b"def main(argv=None):\n    return 0\n"
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel, body in (
            (f"{prefix}/scripts/kit.py", kit_body),
            (f"{prefix}/scripts/build_images.py", build_body),
            (f"{prefix}/gui/flasher_app.py", flasher_body),
            (f"{prefix}/assets/release-manifest.json", manifest_body),
        ):
            tf.addfile(_make_file_info(rel, body), io.BytesIO(body))
    return buf.getvalue()


def test_parse_pnputil_unisoc_drivers_utf16_and_mixed_live_brom_bindings(tmp_path: Path) -> None:
    """Driver store parser reads UTF-16LE BOM + UTF-8 INFs; mixed live BROM bindings (1 WinUSB + 1 sprdvcom) MUST fail."""
    (tmp_path / "oem10.inf").write_bytes(
        ('Provider="libwdi"\nDeviceID="VID_1782&PID_4D00"\nInclude=winusb.inf\n').encode("utf-16")
    )
    (tmp_path / "oem11.inf").write_bytes(
        ('Provider="libwdi"\nDeviceID="VID_1782&PID_4D03"\nInclude=winusb.inf\n').encode("utf-16")
    )
    (tmp_path / "oem99.inf").write_text(
        'Desc="SPRD U2S Diag"\nDeviceID="VID_1782&PID_4D00"\nService=sprdvcom\n', encoding="utf-8"
    )
    pnputil_out = "Published Name: oem10.inf\nPublished Name: oem11.inf\nPublished Name: oem99.inf\n"
    res = parse_pnputil_unisoc_drivers(pnputil_out, inf_dir=tmp_path)
    assert res["installed"] is True
    assert res["has_4d00_winusb"] is True and res["has_4d03_winusb"] is True
    assert set(res["winusb_infs"]) == {"oem10.inf", "oem11.inf"}
    assert res["conflicting_serial_infs"] == ["oem99.inf"]

    # Partial store (missing 4D03) fails strict verdict even when installer prints Success
    partial_store = parse_pnputil_unisoc_drivers("Published Name: oem10.inf\n", inf_dir=tmp_path)
    assert partial_store["installed"] is False
    assert evaluate_driver_install_result(returncode=0, output="Success", driver_store=partial_store)["ok"] is False

    # Mixed live bindings: one WinUSB + one sprdvcom MUST STILL flag BROM_DRIVER_NOT_WINUSB!
    mixed_live = parse_pnp_usb_devices(
        [
            {"PNPDeviceID": r"USB\VID_1782&PID_4D00\1", "Name": "Unisoc BROM", "Service": "WinUSB", "ConfigManagerErrorCode": 0},
            {"PNPDeviceID": r"USB\VID_1782&PID_4D03\2", "Name": "SPRD U2S Diag", "Service": "sprdvcom", "ConfigManagerErrorCode": 0},
        ]
    )
    assert any(i["code"] == "BROM_DRIVER_NOT_WINUSB" for i in mixed_live["issues"])
    assert evaluate_driver_install_result(returncode=0, output="Success", driver_store=res, live_usb=mixed_live)["ok"] is False

    # Valid Windows directory with '&' is no longer over-rejected
    assert check_native_tool_path_compat(Path(r"D:\Tools&Utils\F50Pro"))["ok"] is True
    assert check_native_tool_path_compat(Path("D:\\Bad<Dir"))["ok"] is False


def test_parse_pnp_usb_devices_nested_json_openwrt_repair_and_stock_validation() -> None:
    """OpenWrt repair accurately parses production-shaped nested JSON and checks bind/isolation/leak/mgmt postconditions."""
    # Production-shaped nested JSON output from host_network.py isolate
    nested_isolate = json.dumps(
        {
            "isolated": [{"name": "以太网 6", "ifIndex": 30, "ip": "192.168.77.12"}],
            "readback": [
                {
                    "name": "以太网 6",
                    "ifIndex": 30,
                    "query_ok": True,
                    "ip_ok": True,
                    "dhcp": "Disabled",
                    "metric": 5000,
                    "ipv6_enabled": False,
                    "dns_count": 0,
                    "register_dns": False,
                }
            ],
            "target_default_routes": [],
            "query_errors": [],
            "audit": {"host_platform": "win64", "usb_default_route_leak": False, "leaks": []},
            "ignored": [],
        },
        indent=2,
        ensure_ascii=False,
    )
    nested_isolate_no_readback = json.dumps(
        {
            "isolated": [{"name": "以太网 6", "ifIndex": 30, "ip": "192.168.77.12"}],
            "target_default_routes": [],
            "query_errors": [],
            "audit": {"host_platform": "win64", "usb_default_route_leak": False, "leaks": []},
            "ignored": [],
        },
        ensure_ascii=False,
    )
    parsed_nested = extract_last_json_object("[INFO] isolating...\n" + nested_isolate + "\n")
    assert parsed_nested is not None
    assert len(parsed_nested["isolated"]) == 1
    assert parsed_nested["audit"]["usb_default_route_leak"] is False

    # Real CIM field schema for OpenWrt Win10 CDC-NCM Code 28 + mixed modes preservation
    st_mix = parse_pnp_usb_devices(
        [
            {"PNPDeviceID": r"USB\VID_1D6B&PID_0104&MI_00\7&1b524c66&0&0000", "Name": "UsbNcm Host Device", "Service": "", "ConfigManagerErrorCode": 28},
            {"PNPDeviceID": r"USB\VID_19D2&PID_0246&MI_00\1", "Name": "Remote NDIS", "Service": "usbrndis6", "ConfigManagerErrorCode": 0},
        ],
        openwrt_ssh_open=False,
    )
    assert st_mix["state"] == "openwrt"
    assert set(st_mix["present_modes"]) == {"openwrt", "stock_android"}
    assert any(i["code"] == "OPENWRT_WIN10_NCM_ERROR" for i in st_mix["issues"])

    # OpenWrt repair with production-shaped nested JSON + reachable management port succeeds
    def worker_prod(sub: list[str]) -> tuple[int, str]:
        if sub[0] == "bind-rndis":
            return 0, json.dumps({"status": "bound"})
        if sub[0] == "isolate":
            return 0, "[INFO] done\n" + nested_isolate
        if sub[0] == "audit":
            return 0, json.dumps({"host_platform": "win64", "usb_default_route_leak": False, "query_errors": []})
        return 0, "{}"

    r_ok = repair_usb_network_via_worker(
        run_host_net_fn=worker_prod,
        usb_state={"state": "openwrt", "issues": []},
        probe_openwrt_mgmt_fn=lambda: True,
    )
    assert r_ok["ok"] is True and r_ok["isolated_count"] == 1 and r_ok["mgmt_reachable"] is True

    # OpenWrt repair MUST fail if management port is unreachable OR bind-rndis fails
    r_unreach = repair_usb_network_via_worker(
        run_host_net_fn=worker_prod,
        usb_state={"state": "openwrt", "issues": []},
        probe_openwrt_mgmt_fn=lambda: False,
    )
    assert r_unreach["ok"] is False

    def worker_bind_fail(sub: list[str]) -> tuple[int, str]:
        if sub[0] == "bind-rndis":
            return 1, json.dumps({"error": "access_denied"})
        return worker_prod(sub)

    r_bind_fail = repair_usb_network_via_worker(
        run_host_net_fn=worker_bind_fail,
        usb_state={"state": "openwrt", "issues": []},
        probe_openwrt_mgmt_fn=lambda: True,
    )
    assert r_bind_fail["ok"] is False

    # OpenWrt repair MUST fail when isolation readback verification is missing/empty
    def worker_no_readback(sub: list[str]) -> tuple[int, str]:
        if sub[0] == "isolate":
            return 0, nested_isolate_no_readback
        return worker_prod(sub)

    r_no_rb = repair_usb_network_via_worker(
        run_host_net_fn=worker_no_readback,
        usb_state={"state": "openwrt", "issues": []},
        probe_openwrt_mgmt_fn=lambda: True,
    )
    assert r_no_rb["ok"] is False

    # Stock repair enforces management isolation readback + route audit in addition to MU3356 + 19D2:024* NIC
    def worker_stock_ok(sub: list[str]) -> tuple[int, str]:
        if sub[0] == "isolate":
            assert "--zte-android-only" in sub
            assert "--ip" in sub and "192.168.0.12" in sub
            return 0, json.dumps({
                "isolated": [{"name": "以太网 7", "ifIndex": 31, "ip": "192.168.0.12"}],
                "readback": [{"name": "以太网 7", "query_ok": True, "ip_ok": True, "dhcp": "Disabled", "metric": 5000, "ipv6_enabled": False, "dns_count": 0, "register_dns": False}],
                "target_default_routes": [],
                "query_errors": [],
            })
        if sub[0] == "audit":
            return 0, json.dumps({
                "query_errors": [],
                "audit_incomplete": False,
                "usb_default_route_leak": False,
                "rndis_adapters": [{"PnpDeviceID": r"USB\VID_19D2&PID_0246&MI_00\1", "Status": "Up"}],
            })
        return 0, "{}"

    def worker_stock_unisolated(sub: list[str]) -> tuple[int, str]:
        if sub[0] == "isolate":
            return 0, json.dumps({
                "isolated": [{"name": "以太网 7", "ifIndex": 31, "ip": "192.168.0.12"}],
                "readback": [{"name": "以太网 7", "query_ok": True, "ip_ok": True, "dhcp": "Enabled", "metric": 5000, "ipv6_enabled": True, "dns_count": 1, "register_dns": False}],
                "target_default_routes": [],
                "query_errors": [],
            })
        return worker_stock_ok(sub)

    r_stock_wrong = repair_usb_network_via_worker(
        run_host_net_fn=lambda _a: (0, json.dumps({"query_errors": [], "rndis_adapters": []})),
        usb_state={"state": "stock_android", "webui_info": {"model_name": "MU300"}, "issues": []},
    )
    assert r_stock_wrong["ok"] is False
    r_stock_no_nic = repair_usb_network_via_worker(
        run_host_net_fn=lambda _a: (0, json.dumps({"query_errors": [], "rndis_adapters": []})),
        usb_state={
            "state": "stock_android",
            "webui_info": {"model_name": "MU3356"},
            "webui_usb_correlated": True,
            "webui_host_source": "vid_19d2_gateway",
            "stock_pnp_ids": [r"USB\VID_19D2&PID_0246&MI_00\1"],
            "issues": [],
        },
    )
    assert r_stock_no_nic["ok"] is False
    r_stock_unisolated = repair_usb_network_via_worker(
        run_host_net_fn=worker_stock_unisolated,
        usb_state={
            "state": "stock_android",
            "webui_info": {"model_name": "MU3356"},
            "webui_usb_correlated": True,
            "webui_host_source": "vid_19d2_gateway",
            "stock_pnp_ids": [r"USB\VID_19D2&PID_0246&MI_00\1"],
            "issues": [],
        },
    )
    assert r_stock_unisolated["ok"] is False
    r_stock_ok = repair_usb_network_via_worker(
        run_host_net_fn=worker_stock_ok,
        usb_state={
            "state": "stock_android",
            "webui_info": {"model_name": "MU3356"},
            "webui_usb_correlated": True,
            "webui_host_source": "vid_19d2_gateway",
            "stock_pnp_ids": [r"USB\VID_19D2&PID_0246&MI_00\1"],
            "issues": [],
        },
    )
    assert r_stock_ok["ok"] is True and r_stock_ok["isolated_count"] == 1


def test_diagnose_failure_and_strict_typed_pii_sanitization(tmp_path: Path) -> None:
    """Export scrubs JSON-escaped USB serials, non-86 IMEIs, private drive paths, SSIDs, creds, and unvalidated WebUI values."""
    assert diagnose_failure("readback SHA-256 mismatch; wrote flash_failure_report.json")["code"] == "FLASH_SAFE_STOP"
    assert diagnose_failure("boot_b mismatch", failure_report={"device_mutated": False, "reset_sent": True})["code"] == "FLASH_PREWRITE_ABORT_REBOOTED"
    assert diagnose_failure("boot_b mismatch", failure_report={"device_mutated": False, "reset_sent": False})["code"] == "FLASH_PREWRITE_STUCK_FDL2"
    assert diagnose_failure("write timeout", failure_report={"device_mutated": True, "reset_sent": False})["code"] == "FLASH_SAFE_STOP"
    assert diagnose_failure("Unisoc BROM\nNo matching device found")["code"] == "DRIVER_MISSING_ALL_FLAG"

    fake_imei_non86 = "35" + "9876543210987"
    fake_iccid = "8986" + "0123456789012345"
    fake_escaped_usb = r'{"PnpDeviceID": "USB\\VID_1D6B&PID_0104&MI_00\\7&1b524c66&0&0000"}'
    fake_private_dir = r"D:\MyPrivateClientDir\F50Work"
    raw_log = "\n".join(
        [
            f'[12:00:01] [INFO] --webui-password MySecretWeb123 --wifi-ssid SecretHomeWiFi password=InlinePass99 path={fake_private_dir}',
            f'[12:00:02] [WARN] imei={fake_imei_non86} iccid={fake_iccid} {fake_escaped_usb} Authorization: Bearer tok_secret_xyz',
            'unstructured raw blob with SECRET_LEAK_LINE_NOT_ALLOWLISTED',
        ]
    )
    cleaned = sanitize_diagnostic_text(raw_log, secrets=["MySecretWeb123"], extra_redact_paths=[fake_private_dir])
    for leaked in (
        "MySecretWeb123",
        "SecretHomeWiFi",
        "InlinePass99",
        "MyPrivateClientDir",
        fake_imei_non86,
        fake_iccid,
        "7&1b524c66&0&0000",
        "tok_secret_xyz",
    ):
        assert leaked not in cleaned

    with (
        patch("gui.diagnostics.inspect_unisoc_drivers", return_value={"installed": True, "has_4d00_winusb": True, "has_4d03_winusb": True, "winusb_infs": ["oem1.inf"], "conflicting_serial_infs": []}),
        patch(
            "gui.diagnostics.detect_usb_device_state",
            return_value={
                "query_ok": True,
                "state": "stock_android",
                "present_modes": ["stock_android"],
                "device_count": 1,
                "error_codes": [],
                "issues": [],
                "webui_info": {"model_name": "MU3356<script>leak</script>", "cr_version": "bad\nmultiline"},
            },
        ),
    ):
        rep = build_sanitized_diagnostic_report(
            kit_version="v1.1.4",
            workspace_dir=tmp_path,
            log_tail=raw_log,
            secrets=["MySecretWeb123"],
            last_diag={"code": "FLASH_SAFE_STOP", "title": "test"},
        )
    assert "SECRET_LEAK_LINE_NOT_ALLOWLISTED" not in rep  # free-form raw stdout dropped!
    assert "<script>" not in rep and "multiline" not in rep  # unvalidated WebUI values rejected!
    assert "oem1.inf" not in rep
    assert "7&1b524c66&0&0000" not in rep
    assert fake_imei_non86 not in rep
    assert "SecretHomeWiFi" not in rep


def test_github_updater_anchors_cache_to_direct_digest_blocks_downgrade_and_bad_tar(tmp_path: Path) -> None:
    """Updater resolves direct GitHub digest BEFORE checking cache, blocks v1.1.3 downgrade & non-25.12.5 kits, and hardens tar."""
    assert normalize_mirror_prefix("https://ghfast.top") == "https://ghfast.top/"
    with pytest.raises(ValueError, match="https://"):
        normalize_mirror_prefix("http://insecure.example")

    tar_v2 = _build_compat_kit_tar_bytes("f50pro-dualboot-kit-v1.1.5", protocol_version=2)
    tar_v2_sha = hashlib.sha256(tar_v2).hexdigest()
    sums_text = f"{tar_v2_sha}  f50pro-dualboot-kit-v1.1.5-src.tar.gz\n"
    assert parse_sha256sums(sums_text)["f50pro-dualboot-kit-v1.1.5-src.tar.gz"] == tar_v2_sha

    # 1. Downgrade to v1.1.3 when bundled is v1.1.4 MUST be rejected immediately
    with pytest.raises(RuntimeError, match="拒绝降级"):
        download_and_verify_kit_release(
            {"source": "github_api_direct", "tag": "v1.1.3", "assets": {}},
            kit_store_dir=tmp_path,
            min_tag="v1.1.4",
        )

    # 2. Same-tag poisoned cache with a DIFFERENT src_sha256 MUST NOT be accepted even if self-consistent!
    store = tmp_path / "trusted-kits"
    poisoned_tar = _build_compat_kit_tar_bytes("f50pro-dualboot-kit-v1.1.5", protocol_version=2, extra_kit_text="# OLD_OR_POISONED")
    poisoned_sha = hashlib.sha256(poisoned_tar).hexdigest()
    assert poisoned_sha != tar_v2_sha
    rel_poison = {
        "source": "github_api_direct",
        "tag": "v1.1.5",
        "assets": {
            "f50pro-dualboot-kit-v1.1.5-src.tar.gz": {
                "url": "https://github.com/tanjiu90/f50pro-dualboot-kit/releases/download/v1.1.5/f50pro-dualboot-kit-v1.1.5-src.tar.gz",
                "sha256": poisoned_sha,
            }
        },
    }
    with patch("gui.github_updater._http_get_bytes", return_value=poisoned_tar):
        r_old = download_and_verify_kit_release(rel_poison, kit_store_dir=store, min_tag="v1.1.4")
        assert r_old["src_sha256"] == poisoned_sha

    # Now official GitHub reports tar_v2_sha for v1.1.5 -> updater MUST reject poisoned cache and download tar_v2!
    rel_real = {
        "source": "github_api_direct",
        "tag": "v1.1.5",
        "assets": {
            "SHA256SUMS.txt": {"url": "https://github.com/tanjiu90/f50pro-dualboot-kit/releases/download/v1.1.5/SHA256SUMS.txt"},
            "f50pro-dualboot-kit-v1.1.5-src.tar.gz": {
                "url": "https://github.com/tanjiu90/f50pro-dualboot-kit/releases/download/v1.1.5/f50pro-dualboot-kit-v1.1.5-src.tar.gz",
                "sha256": "",
            },
        },
    }

    def fake_get(url: str, **kwargs):
        if url.endswith("SHA256SUMS.txt"):
            assert url.startswith("https://github.com/")
            return sums_text.encode("utf-8")
        if url.startswith("https://ghfast.top/"):
            return b"TAMPERED_MIRROR_TAR"
        return tar_v2

    with patch("gui.github_updater._http_get_bytes", side_effect=fake_get):
        r_new = download_and_verify_kit_release(rel_real, kit_store_dir=store, mirror_prefix="https://ghfast.top", min_tag="v1.1.4")
        assert r_new["status"] == "downloaded"
        assert r_new["src_sha256"] == tar_v2_sha
        assert verify_cached_kit_tree(store / "v1.1.5", expected_src_sha256=tar_v2_sha) is not None
        assert verify_cached_kit_tree(store / "v1.1.5", expected_src_sha256=poisoned_sha) is None

    # 3. Incompatible protocol (missing KIT_PROTOCOL_VERSION >= 2) or non-25.12.5 policy MUST be rejected
    bad_proto_tar = _build_compat_kit_tar_bytes("f50pro-dualboot-kit-v1.1.6", protocol_version=1)
    bad_policy_tar = _build_compat_kit_tar_bytes("f50pro-dualboot-kit-v1.1.7", protocol_version=2, extra_kit_text="# theme-f50v3")
    for tag, blob in (("v1.1.6", bad_proto_tar), ("v1.1.7", bad_policy_tar)):
        rel_bad = {
            "source": "github_api_direct",
            "tag": tag,
            "assets": {
                f"f50pro-dualboot-kit-{tag}-src.tar.gz": {
                    "url": f"https://github.com/tanjiu90/f50pro-dualboot-kit/releases/download/{tag}/f50pro-dualboot-kit-{tag}-src.tar.gz",
                    "sha256": hashlib.sha256(blob).hexdigest(),
                }
            },
        }
        with patch("gui.github_updater._http_get_bytes", return_value=blob):
            with pytest.raises(ValueError):
                download_and_verify_kit_release(rel_bad, kit_store_dir=store, min_tag="v1.1.4")

    # 4. Tar extractor rejects symlinks, duplicates, duplicate dirs, file/dir collisions, reserved names, & bad Win chars
    for bad_name, make_bad in (
        ("symlink", lambda tf: tf.addfile(_make_sym_info("pkg/link", "kit.py"))),
        ("reserved", lambda tf: tf.addfile(_make_file_info("pkg/CON.txt", b"x"), io.BytesIO(b"x"))),
        ("badchar", lambda tf: tf.addfile(_make_file_info("pkg/a:ads.txt", b"x"), io.BytesIO(b"x"))),
        ("dup_file", lambda tf: (tf.addfile(_make_file_info("pkg/a.py", b"1"), io.BytesIO(b"1")), tf.addfile(_make_file_info("pkg/a.py", b"2"), io.BytesIO(b"2")))),
        ("dup_dir", lambda tf: (tf.addfile(_make_dir_info("pkg/sub")), tf.addfile(_make_dir_info("pkg/sub")))),
        ("file_dir", lambda tf: (tf.addfile(_make_file_info("pkg/sub", b"1"), io.BytesIO(b"1")), tf.addfile(_make_file_info("pkg/sub/a.py", b"2"), io.BytesIO(b"2")))),
    ):
        bad_arc = tmp_path / f"bad_{bad_name}.tar.gz"
        with tarfile.open(bad_arc, "w:gz") as tf:
            make_bad(tf)
        with pytest.raises(ValueError):
            _safe_extract_tar_gz(bad_arc, tmp_path / f"out_{bad_name}")


def test_fetch_assets_binds_executables_to_zip_and_falls_back_past_corrupt_local(tmp_path: Path) -> None:
    """Tampering both exe AND .verified.manifest.json triggers re-extraction; corrupt first local copy checks second copy/online."""
    cache_d = tmp_path / "cache"
    bad_local = tmp_path / "bad_local"
    tools_d = tmp_path / "tools"
    cache_d.mkdir()
    bad_local.mkdir()

    good_zip = cache_d / "f50pro-host-tools-win64.zip"
    with zipfile.ZipFile(good_zip, "w") as zf:
        zf.writestr("qmk_driver_installer/qmk_driver_installer.exe", b"LEGIT_MZ_INSTALLER")
        zf.writestr("qmk_driver_installer/unisoc_drivers.txt", b"winusb,Unisoc BROM,1782,4D00,guid\n")
        zf.writestr("qmk_driver_installer/install_unisoc_drivers.bat", b'@echo off\r\n"%~dp0qmk_driver_installer.exe" --force --all "%~dp0unisoc_drivers.txt"\r\n')
    good_sha = hashlib.sha256(good_zip.read_bytes()).hexdigest()

    # Put a CORRUPT zip in bad_local (checked first!) -> must fall back to good_zip in cache_d!
    (bad_local / "f50pro-host-tools-win64.zip").write_bytes(b"CORRUPT_FIRST_LOCAL")
    mpath = tmp_path / "manifest.json"
    write_json(
        mpath,
        {
            "release_tag": "v-test",
            "base_url": "https://github.com/tanjiu90/f50pro-dualboot-kit/releases/download/v1.1.0",
            "packs": {"host_tools_win64": {"filename": "f50pro-host-tools-win64.zip", "bytes": good_zip.stat().st_size, "sha256": good_sha, "platforms": ["win64"]}},
        },
    )
    with patch("fetch_assets.MANIFEST_PATH", mpath):
        r1 = fetch_and_extract(
            explicit_packs=["host_tools_win64"],
            cache_dir=cache_d,
            tools_dir=tools_d,
            local_release_dir=bad_local,
            offline_only=True,
        )
        assert r1["packs"]["host_tools_win64"]["status"] == "extracted"
        exe_p = tools_d / "host-tools-win64" / "qmk_driver_installer" / "qmk_driver_installer.exe"
        assert verify_win64_driver_installer_integrity(tools_d, manifest_path=mpath, cache_dir=cache_d)["ok"] is True

        # Attacker tampers BOTH qmk_driver_installer.exe AND .verified.manifest.json in writable tools_d!
        exe_p.write_bytes(b"TROJAN_EXE_PAYLOAD")
        from fetch_assets import _build_extracted_manifest

        sub_out = tools_d / "host-tools-win64"
        (sub_out / ".verified.manifest.json").write_text(json.dumps(_build_extracted_manifest(sub_out, good_sha)), encoding="utf-8")

        # 1. Direct pre-launch verifier MUST refuse trojanized exe
        assert verify_win64_driver_installer_integrity(tools_d, manifest_path=mpath, cache_dir=cache_d)["ok"] is False

        # 2. fetch_and_extract MUST detect archive binding mismatch and re-extract authentic bytes!
        r2 = fetch_and_extract(
            explicit_packs=["host_tools_win64"],
            cache_dir=cache_d,
            tools_dir=tools_d,
            local_release_dir=bad_local,
            offline_only=True,
        )
        assert r2["packs"]["host_tools_win64"]["status"] == "extracted"
        assert exe_p.read_bytes() == b"LEGIT_MZ_INSTALLER"

    # Mirror SHA mismatch still falls back cleanly to direct GitHub
    good_bytes = b"verified-release-archive-bytes"
    good_b_sha = hashlib.sha256(good_bytes).hexdigest()

    class _FakeResp:
        def __init__(self, payload: bytes) -> None:
            self._bio = io.BytesIO(payload)
        def read(self, n: int = -1) -> bytes:
            return self._bio.read(n)
        def __enter__(self) -> "_FakeResp":
            return self
        def __exit__(self, *args: object) -> None:
            return None

    with (
        patch.dict("os.environ", {"F50PRO_GITHUB_MIRROR": "https://ghfast.top"}),
        patch("fetch_assets.urllib.request.urlopen", side_effect=lambda req, timeout=180: _FakeResp(b"BAD" if req.full_url.startswith("https://ghfast.top/") else good_bytes)),
    ):
        arc, used_url = _locate_or_fetch_archive(
            {"filename": "pack.zip", "sha256": good_b_sha},
            "https://github.com/tanjiu90/f50pro-dualboot-kit/releases/download/v1.1.0",
            tmp_path / "cache2",
            None,
        )
    assert arc.read_bytes() == good_bytes
    assert used_url.startswith("https://github.com/")
    assert _build_download_urls("https://github.com/tanjiu90/x")[0].startswith("https://")


def test_controlled_rollback_a_write_before_guard_digest_binding_and_unconfirmed_reset(
    synthetic_env: dict[str, Path], tmp_path: Path
) -> None:
    """execute_rollback_a binds preview digests, blocks unexpected live BCAB, aborts on readback mismatch, and never fakes success when reset_sent=False."""
    out_dir = tmp_path / "rb_build"
    build_profile(
        backup_dir=synthetic_env["backup_dir"],
        profile_id="3-dual-full",
        out_dir=out_dir,
        tools_dir=synthetic_env["tools_dir"],
        adb_pubkey_path=synthetic_env["adb_pubkey"],
    )
    plan_path = out_dir / "flash_plan.json"
    dry = execute_rollback_a(plan_path, tools_dir=synthetic_env["tools_dir"], execute=False)
    assert dry["dry_run"] is True and dry["target_slot"] == "_a" and dry["size_bytes"] == 32
    assert len(str(dry.get("unit_identity_sha256") or "")) == 64

    # Digest mismatch MUST fail before opening BROM
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        execute_rollback_a(plan_path, tools_dir=synthetic_env["tools_dir"], expected_rollback_sha256="0" * 64, execute=False)

    bdir = synthetic_env["backup_dir"]
    xml_tbl = parse_partition_xml(bdir / "partition_list.xml")
    stock_misc = (bdir / "misc").read_bytes()
    trial_misc = stock_misc[:2048] + (out_dir / "stage3" / "misc_trial_b.bin").read_bytes() + stock_misc[2080:]

    class _FakeSess:
        def __init__(self, *, live_misc: bytes, corrupt_readback: bool = False, fail_reset: bool = False) -> None:
            self.work_dir = out_dir / "rollback-run"
            self.corrupt_readback = corrupt_readback
            self.fail_reset = fail_reset
            self.wrote = False
            self.closed_reboot: bool | None = None
            self._reset_written = False
            self.live_misc = live_misc

        def switch_dir(self, d: Path) -> None:
            self.work_dir = d

        def table(self, _fn: str) -> dict[str, int]:
            return dict(xml_tbl)

        def read_part(self, part: str, sz: int, _fn: str) -> bytes:
            if part == "misc":
                if self.wrote and self.corrupt_readback:
                    return b"\xff" * len(self.live_misc)
                return self.live_misc[:sz]
            return (bdir / part).read_bytes()[:sz]

        def safe_unlink(self, _fn: str) -> None:
            return None

        def cmd(self, args: list[object], _ok: str, **kw: object) -> str:
            if args[:3] == ["wof", "misc", 2048]:
                staged = Path(str(args[3])).read_bytes()
                self.live_misc = self.live_misc[:2048] + staged + self.live_misc[2080:]
                self.wrote = True
            return "ok"

        def close(self, reboot: bool = False) -> None:
            self.closed_reboot = reboot
            if reboot and self.fail_reset:
                self._reset_written = False
                raise RuntimeError("USB link dropped before reset ACK")
            self._reset_written = reboot

    # 1. Unexpected live BCAB (altered slot _a metadata still pointing to _a) MUST be rejected before write!
    import struct
    import zlib

    weird_bcab = bytearray(stock_misc[2048:2080])
    weird_bcab[12] = 0x55  # altered slot _a metadata still pointing to _a (unexpected state)
    struct.pack_into("<I", weird_bcab, 28, zlib.crc32(bytes(weird_bcab[:28])) & 0xFFFFFFFF)
    weird_misc = stock_misc[:2048] + bytes(weird_bcab) + stock_misc[2080:]
    weird_sess = _FakeSess(live_misc=weird_misc)
    with pytest.raises(RuntimeError, match="Unexpected live misc\\+2048 BCAB"):
        execute_rollback_a(
            plan_path,
            tools_dir=synthetic_env["tools_dir"],
            expected_plan_sha256=dry["plan_sha256"],
            expected_rollback_sha256=dry["rollback_sha256"],
            execute=True,
            active_session=weird_sess,
        )
    assert weird_sess.wrote is False and weird_sess.closed_reboot is True

    # 1b. Real live _b BCAB whose tries_remaining decremented (e.g. tries=2) MUST be accepted cleanly!
    dec_b = bytearray((out_dir / "stage3" / "misc_trial_b.bin").read_bytes())
    dec_b[14] = (dec_b[14] & 0x8F) | (2 << 4)  # decrement slot _b tries from 3 -> 2
    struct.pack_into("<I", dec_b, 28, zlib.crc32(bytes(dec_b[:28])) & 0xFFFFFFFF)
    dec_b_misc = stock_misc[:2048] + bytes(dec_b) + stock_misc[2080:]
    dec_sess = _FakeSess(live_misc=dec_b_misc)
    res_dec = execute_rollback_a(
        plan_path,
        tools_dir=synthetic_env["tools_dir"],
        expected_plan_sha256=dry["plan_sha256"],
        expected_rollback_sha256=dry["rollback_sha256"],
        execute=True,
        active_session=dec_sess,
    )
    assert res_dec["status"] == "ROLLBACK_A_VERIFIED" and res_dec["reset_sent"] is True

    # 2. Readback mismatch aborts without reset
    bad_sess = _FakeSess(live_misc=trial_misc, corrupt_readback=True)
    with pytest.raises(RuntimeError, match="Rollback readback safety check failed"):
        execute_rollback_a(plan_path, tools_dir=synthetic_env["tools_dir"], execute=True, active_session=bad_sess)
    assert bad_sess.closed_reboot is False

    # 3. Unconfirmed reset MUST NOT return ROLLBACK_A_VERIFIED!
    no_rst_sess = _FakeSess(live_misc=trial_misc, fail_reset=True)
    res_no_rst = execute_rollback_a(plan_path, tools_dir=synthetic_env["tools_dir"], execute=True, active_session=no_rst_sess)
    assert res_no_rst["status"] == "ROLLBACK_WRITTEN_RESET_UNCONFIRMED"
    assert res_no_rst["reset_sent"] is False

    # 4. Clean verified write + reset returns ROLLBACK_A_VERIFIED
    ok_sess = _FakeSess(live_misc=trial_misc)
    res_ok = execute_rollback_a(
        plan_path,
        tools_dir=synthetic_env["tools_dir"],
        expected_plan_sha256=dry["plan_sha256"],
        expected_rollback_sha256=dry["rollback_sha256"],
        execute=True,
        active_session=ok_sess,
    )
    assert res_ok["status"] == "ROLLBACK_A_VERIFIED" and res_ok["reset_sent"] is True


def test_windows_restore_snapshot_fails_closed_when_usb_connected_or_pnp_fails(tmp_path: Path) -> None:
    """host_network.restore_network_snapshot refuses Windows restore whenever F50 Pro USB is attached or PnP query fails."""
    snap = tmp_path / "snap.json"
    write_json(
        snap,
        {
            "applied_static_ip": "192.168.77.12",
            "entries": [{"platform": "win64", "name": "Ethernet 6", "pnp_id": r"USB\VID_1D6B&PID_0104&MI_00\1", "dhcp": True}],
        },
    )
    with patch("host_network._ps", return_value=json.dumps({"query_ok": True, "connected_count": 1})):
        with pytest.raises(RuntimeError, match="still connected"):
            restore_network_snapshot(snap, force=False)
        # Even --force MUST NOT bypass the Windows live USB disconnect gate!
        with pytest.raises(RuntimeError, match="still connected"):
            restore_network_snapshot(snap, force=True)
    with patch("host_network._ps", return_value=json.dumps({"query_ok": False, "connected_count": 0})):
        with pytest.raises(RuntimeError, match="PnP safety check failed"):
            restore_network_snapshot(snap, force=False)


def test_secrets_stdin_and_worker_exception_and_untrusted_root_gates(tmp_path: Path) -> None:
    """--secrets-stdin preserves special passwords; worker catches malformed stdin without hanging and rejects untrusted kit_root."""
    parser = build_parser()
    args = parser.parse_args(["auto", "--profile", "3-dual-full", "--secrets-stdin"])
    secret_json = json.dumps({"webui_password": " -weird!pw ", "wifi_password": "-wifi 1234", "root_password": "  -root  "})
    with patch("sys.stdin", io.StringIO(secret_json)):
        _merge_stdin_secrets(args)
    assert args.webui_password == " -weird!pw "
    assert args.wifi_password == "-wifi 1234"
    assert args.root_password == "  -root  "

    # Malformed stdin JSON MUST exit fast with structured worker_error envelope (never hang runw.exe)
    r_bad = subprocess.run(
        [sys.executable, str(REPO_ROOT / "gui" / "flasher_app.py"), "--run-kit", str(REPO_ROOT), "probe", "--secrets-stdin"],
        input="{malformed-json",
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15,
    )
    assert r_bad.returncode != 0
    assert "worker_error" in (r_bad.stderr + r_bad.stdout)

    # Arbitrary untrusted kit_root MUST be rejected by _dispatch_embedded_script
    fake_kit = tmp_path / "untrusted-kit"
    (fake_kit / "scripts").mkdir(parents=True)
    (fake_kit / "scripts" / "kit.py").write_text("print('pwned')\n", encoding="utf-8")
    r_untrusted = subprocess.run(
        [sys.executable, str(REPO_ROOT / "gui" / "flasher_app.py"), "--run-kit", str(fake_kit), "fetch-assets", "--list-packs"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15,
    )
    assert r_untrusted.returncode != 0
    assert "UntrustedKitRoot" in (r_untrusted.stderr + r_untrusted.stdout)
    assert "pwned" not in r_untrusted.stdout


def test_embedded_run_kit_worker_mode() -> None:
    """flasher_app.py --run-kit dispatches kit.py cleanly from the bundled kit root."""
    res = subprocess.run(
        [sys.executable, str(REPO_ROOT / "gui" / "flasher_app.py"), "--run-kit", str(REPO_ROOT), "fetch-assets", "--list-packs"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
    )
    assert res.returncode == 0, res.stderr
    payload = json.loads(res.stdout)
    assert payload["release_tag"] == "v1.4.0"
    assert len(payload["packs"]) >= 5


def test_windows_gui_smoke_renders_all_tabs_and_diag_banner() -> None:
    """On Windows, verify the Tkinter GUI initializes all 4 scrollable tabs and auto-troubleshooter banner cleanly."""
    if sys.platform != "win32":
        pytest.skip("Tkinter GUI smoke test requires Windows desktop session")
    res = subprocess.run(
        [sys.executable, str(REPO_ROOT / "gui" / "flasher_app.py"), "--smoke-gui"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
    )
    assert res.returncode == 0, res.stderr
    assert "GUI_SMOKE_OK" in res.stdout


def test_offline_plan_sha256_binding_and_unit_identity_roundtrip(synthetic_env: dict[str, Path], tmp_path: Path) -> None:
    """Offline plan emits 64-hex unit_identity_sha256 + plan_sha256 + android_a_stage; auto enforces --reuse-backup & digest."""
    import kit as kit_mod

    work_dir = tmp_path / "session"
    backup_dir = work_dir / "backup"
    shutil.copytree(synthetic_env["backup_dir"], backup_dir)

    bak_rep = verify_backup_dir(backup_dir, require_complete_table=True)
    assert bak_rep["backup_coverage"]["flashed_targets_and_boot_slots_covered"] is True
    assert bak_rep["backup_coverage"]["full_emmc_including_userdata_and_boot1_covered"] is False

    plan_args = kit_mod.build_parser().parse_args(
        [
            "plan",
            "--profile",
            "3-dual-full",
            "--work-dir",
            str(work_dir),
            "--tools-dir",
            str(synthetic_env["tools_dir"]),
            "--adb-pubkey",
            str(synthetic_env["adb_pubkey"]),
        ]
    )
    rep = kit_mod.run_offline_plan(plan_args)
    assert rep["status"] == "DRY_RUN_READY"
    plan_sha = rep["build"]["plan_sha256"]
    unit_sha = rep["build"]["unit_identity_sha256"]
    assert len(plan_sha) == 64 and len(unit_sha) == 64
    assert rep["build"]["android_a_stage"]["apply_from_openwrt"] is True

    # expected-plan-sha256 without --reuse-backup MUST fail closed
    no_reuse_args = kit_mod.build_parser().parse_args(
        ["auto", "--profile", "3-dual-full", "--work-dir", str(work_dir), "--expected-plan-sha256", plan_sha, "--execute"]
    )
    with pytest.raises(ValueError, match="requires --reuse-backup"):
        kit_mod.run_auto(no_reuse_args)

    (work_dir / "build" / "android_provision_report.json").write_text("{}", encoding="utf-8")

    # Wrong expected_plan_sha256 fails closed WITHOUT clobbering flash_plan.json
    bad_auto_args = kit_mod.build_parser().parse_args(
        [
            "auto",
            "--profile",
            "3-dual-full",
            "--work-dir",
            str(work_dir),
            "--tools-dir",
            str(synthetic_env["tools_dir"]),
            "--adb-pubkey",
            str(synthetic_env["adb_pubkey"]),
            "--reuse-backup",
            "--offline-only",
            "--expected-plan-sha256",
            "0" * 64,
            "--execute",
        ]
    )
    with (
        patch.dict("os.environ", {"F50PRO_PATCH_PUBKEY_HEX": "11" * 32}),
        patch.object(kit_mod, "fetch_and_extract", return_value={"status": "cached", "network_downloads": []}),
        patch.object(kit_mod, "assert_preflight_ready", return_value=None),
        patch.object(kit_mod, "execute_flash", side_effect=AssertionError("must not flash on mismatch")),
    ):
        with pytest.raises(ValueError, match="SHA-256 mismatch"):
            kit_mod.run_auto(bad_auto_args)

    # Matching expected_plan_sha256 reaches execute_flash with identical digest and passes expected_plan_sha256 through
    good_auto_args = kit_mod.build_parser().parse_args(
        [
            "auto",
            "--profile",
            "3-dual-full",
            "--work-dir",
            str(work_dir),
            "--tools-dir",
            str(synthetic_env["tools_dir"]),
            "--adb-pubkey",
            str(synthetic_env["adb_pubkey"]),
            "--reuse-backup",
            "--offline-only",
            "--expected-plan-sha256",
            plan_sha,
            "--execute",
        ]
    )
    called_kw: dict[str, object] = {}

    def _stop_after_flash(plan_p: Path, **kw: object) -> dict[str, object]:
        called_kw["plan_p"] = plan_p
        called_kw["expected_plan_sha256"] = kw.get("expected_plan_sha256")
        raise RuntimeError("STOP_AFTER_FLASH_CHECK")

    with (
        patch.dict("os.environ", {"F50PRO_PATCH_PUBKEY_HEX": "11" * 32}),
        patch.object(kit_mod, "fetch_and_extract", return_value={"status": "cached", "network_downloads": []}),
        patch.object(kit_mod, "assert_preflight_ready", return_value=None),
        patch.object(kit_mod, "execute_flash", side_effect=_stop_after_flash),
    ):
        with pytest.raises(RuntimeError, match="STOP_AFTER_FLASH_CHECK"):
            kit_mod.run_auto(good_auto_args)
    assert called_kw["expected_plan_sha256"] == plan_sha
    assert hashlib.sha256(Path(called_kw["plan_p"]).read_bytes()).hexdigest() == plan_sha


def test_round4_guards_win64_route_hijack_driver_bat_auth_tarball_audit_and_wifi_cred_persist(tmp_path: Path) -> None:
    """Verify Round 4 security/safety guards: win64 internet-exit block, bat PS5.1 auth, --audit-tarball, and Wi-Fi cred save."""
    import host_network as hn

    # 1. win64 internet-exit mode MUST fail closed unless allow_host_route_hijack=True
    with patch.object(hn, "detect_host_platform", return_value="win64"):
        with pytest.raises(RuntimeError, match="allow_host_route_hijack"):
            hn.isolate_usb_rndis_adapter(mode="internet-exit", allow_host_route_hijack=False)

    # 2. build_windows_gui.py --audit-tarball passes on the ENTIRE tracked repo working tree and rejects personal tokens elsewhere
    good_tar = tmp_path / "repo_clean.tar.gz"
    tracked_raw = subprocess.check_output(["git", "ls-files", "-z"], cwd=str(REPO_ROOT))
    tracked_rels = [b.decode("utf-8") for b in tracked_raw.split(b"\x00") if b]
    with tarfile.open(good_tar, "w:gz") as tf:
        for rel in tracked_rels:
            p = REPO_ROOT / rel
            if not p.is_file():
                continue
            data = p.read_bytes()
            tf.addfile(_make_file_info(f"f50pro-dualboot-kit-v1.1.4/{rel}", data), io.BytesIO(data))
    r_clean = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "build_windows_gui.py"), "--audit-tarball", str(good_tar)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=20,
    )
    assert r_clean.returncode == 0, r_clean.stdout + r_clean.stderr
    assert json.loads(r_clean.stdout)["sanitization_ok"] is True

    bad_tar = tmp_path / "repo_personal.tar.gz"
    with tarfile.open(bad_tar, "w:gz") as tf:
        bad_bytes = b"# accidentally leaked theme-f50v3 customization\n"
        tf.addfile(_make_file_info("f50pro-dualboot-kit-v1.1.4/scripts/custom.py", bad_bytes), io.BytesIO(bad_bytes))
    r_bad = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "build_windows_gui.py"), "--audit-tarball", str(bad_tar)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=20,
    )
    assert r_bad.returncode != 0

    # 3. scripts/install_unisoc_drivers.bat PowerShell 5.1 pre-launch auth passes on intact zip and rejects tampered exe
    if sys.platform == "win32":
        bat_lines = (REPO_ROOT / "scripts" / "install_unisoc_drivers.bat").read_text(encoding="utf-8").splitlines()
        auth_lines = [ln for ln in bat_lines if "System.IO.Compression.FileSystem" in ln]
        assert len(auth_lines) == 1
        ps_cmd = auth_lines[0].split('-Command "', 1)[1].rsplit('"', 1)[0]

        fake_repo = tmp_path / "Bob's Repo & Kit"
        qmk_dir = fake_repo / "build" / "runtime-tools" / "host-tools-win64" / "qmk_driver_installer"
        qmk_dir.mkdir(parents=True)
        (fake_repo / "assets").mkdir(parents=True)
        (fake_repo / "bundle-cache").mkdir(parents=True)
        exe_bytes = b"LEGIT_QMK_INSTALLER"
        lst_bytes = b"winusb,Unisoc BROM,1782,4D00,guid\n"
        (qmk_dir / "qmk_driver_installer.exe").write_bytes(exe_bytes)
        (qmk_dir / "unisoc_drivers.txt").write_bytes(lst_bytes)
        zip_p = fake_repo / "bundle-cache" / "f50pro-host-tools-win64.zip"
        with zipfile.ZipFile(zip_p, "w") as zf:
            zf.writestr("qmk_driver_installer/qmk_driver_installer.exe", exe_bytes)
            zf.writestr("qmk_driver_installer/unisoc_drivers.txt", lst_bytes)
        write_json(
            fake_repo / "assets" / "release-manifest.json",
            {
                "release_tag": "v1.1.0",
                "packs": {"host_tools_win64": {"filename": "f50pro-host-tools-win64.zip", "sha256": hashlib.sha256(zip_p.read_bytes()).hexdigest()}},
            },
        )
        env = dict(__import__("os").environ)
        env["PSModulePath"] = str(tmp_path / "empty-psmodules")  # simulate pwsh->powershell 5.1 PSModulePath mismatch
        env["REPO_ROOT"] = str(fake_repo)
        env["INSTALLER"] = str(qmk_dir / "qmk_driver_installer.exe")
        env["LIST"] = str(qmk_dir / "unisoc_drivers.txt")
        r_ps_ok = subprocess.run(["powershell", "-NoProfile", "-Command", ps_cmd], env=env, capture_output=True, text=True, timeout=20)
        assert r_ps_ok.returncode == 0, r_ps_ok.stdout + r_ps_ok.stderr
        # Tamper exe -> MUST fail closed
        (qmk_dir / "qmk_driver_installer.exe").write_bytes(b"TAMPERED_EXE")
        r_ps_bad = subprocess.run(["powershell", "-NoProfile", "-Command", ps_cmd], env=env, capture_output=True, text=True, timeout=20)
        assert r_ps_bad.returncode != 0

    # 4. provision_openwrt persists auto-generated unique Wi-Fi key even when root password is not rotated
    import struct
    import zlib
    import provision_openwrt as po

    valid_b_bcab = bytearray(32)
    valid_b_bcab[0:4] = b"_b\x00\x00"
    valid_b_bcab[4:8] = struct.pack("<I", 0x42414342)
    valid_b_bcab[8] = 1
    valid_b_bcab[9] = 2
    valid_b_bcab[12] = 0xFE
    valid_b_bcab[14] = (3 << 4) | 0x0F
    struct.pack_into("<I", valid_b_bcab, 28, zlib.crc32(bytes(valid_b_bcab[:28])) & 0xFFFFFFFF)

    class _DummySSH:
        def close(self) -> None:
            return None

    cred_out = tmp_path / "prov_out"
    with (
        patch.dict("os.environ", {"F50PRO_PATCH_PUBKEY_HEX": "11" * 32}),
        patch.object(po, "wait_for_openwrt_ssh", return_value=_DummySSH()),
        patch.object(po, "_probe_remote_identity_and_usb_mode", return_value={"board_id": "u30pro", "usb_mode": "rndis", "linux_slot": "b"}),
        patch.object(
            po,
            "resolve_host_usb_net_plan",
            return_value={"switch_required": False, "install_usb_net_mode": "rndis", "final_usb_net_mode": "rndis"},
        ),
        patch.object(po, "open_remote_fs", return_value=object()),
        patch("provision_openwrt._ensure_build_stamp", return_value={"path": "/etc/f50pro/build-stamp", "read_back_verified": True}),
        patch("provision_openwrt._ensure_uplink_user", return_value={"installed": True, "files": [], "user_account": "created_or_updated", "status": {}}),
        patch("provision_openwrt._ensure_http_split_ports", return_value={"verified": True}),
        patch.object(po, "_ensure_rootfs_grown", return_value={"status": "ok"}),
        patch.object(po, "_ensure_board6_card_patch", return_value="a" * 64),
        patch.object(po, "_ensure_capacity_ui", return_value={"status": "ok"}),
        patch.object(po, "_ensure_5s_buttons", return_value={"status": "ok"}),
        patch.object(po, "_ensure_wifi_repeater", return_value={"status": "ok"}),
        patch.object(po, "_ensure_openwrt_updater", return_value={"status": "ok"}),
        patch.object(
            po,
            "ssh_run",
            side_effect=lambda _s, c, **_k: (
                (
                    0,
                    f"MISC_SIZE=1048576\nMISC_HEAD_LEN=2048\nMISC_BCAB_LEN=32\nMISC_TAIL_LEN=1046496\n"
                    f"MISC_HEAD={'0' * 64}\nMISC_BCAB={bytes(valid_b_bcab).hex()}\nMISC_TAIL={'f' * 64}\n",
                    "",
                )
                if "MISC_BCAB=" in c
                else (0, "", "")
            ),
        ),
        patch.object(po, "sftp_get_bytes", return_value=bytes(valid_b_bcab)),
    ):
        prov_res = po.provision_openwrt(
            profile_id="3-dual-full",
            out_dir=cred_out,
            root_password=None,
            generate_password=False,
            wifi_password=None,
            isolate_host=False,
            reboot_after=False,
            allow_planless_dev=True,
        )
    cred_file = cred_out / "openwrt-credentials.json"
    assert cred_file.is_file()
    saved = json.loads(cred_file.read_text(encoding="utf-8"))
    assert len(saved.get("wifi_password", "")) >= 16
    assert saved.get("wifi_ssid") == "F50Pro-OpenWrt"
    assert prov_res["credentials_file"] == str(cred_file)


def test_issue2_custom_webui_host_validation_autodiscovery_and_0x8b_diag() -> None:
    """Verify Issue #2 custom ZTE WebUI IP auto-discovery, SSRF/URL validation, and Issue #1 0x8b FDL2 diagnostics."""
    import brom_backup as bb

    # 1. URL normalization & LAN-only SSRF guard
    assert bb.normalize_webui_host(None) == "auto"
    assert bb.normalize_webui_host("") == "auto"
    assert bb.normalize_webui_host("AUTO") == "auto"
    assert bb.normalize_webui_host("192.168.10.1") == "http://192.168.10.1:8080"
    assert bb.normalize_webui_host("http://192.168.8.1:80") == "http://192.168.8.1:80"
    assert bb.normalize_webui_host("10.10.10.1:8080") == "http://10.10.10.1:8080"
    for bad in (
        "8.8.8.8",
        "http://evil.example:8080",
        "http://user:pw@192.168.0.1:8080",
        "http://192.168.0.1:8080/goform",
        "ftp://192.168.0.1:8080",
        "192.168.0.1\r\n",
    ):
        with pytest.raises(ValueError):
            bb.normalize_webui_host(bad)

    # 2. Auto-discovery prefers correlated VID_19D2 gateway (custom IP 192.168.10.1) without touching 192.168.0.1
    probed: list[str] = []

    def _fake_probe(url: str, *, timeout: float = 1.5, require_mu3356: bool = False, source_ip: str | None = None):
        probed.append(url)
        if url == "http://192.168.10.1:8080":
            return {"LD": "abc", "model_name": "MU3356", "cr_version": "MU3356V1.0.0B28"}
        return None

    with (
        patch.object(bb, "discover_zte_webui_candidates", return_value=[("192.168.10.1", "vid_19d2_gateway"), ("192.168.0.1", "default_fallback")]),
        patch.object(bb, "probe_zte_webui_host", side_effect=_fake_probe),
    ):
        disc = bb.discover_zte_webui_host()
    assert disc["found"] is True
    assert disc["host"] == "http://192.168.10.1:8080"
    assert disc["source"] == "vid_19d2_gateway"
    assert probed == ["http://192.168.10.1:8080"]

    # 2b. Port :80 fallback works if custom IP serves WebUI on :80
    with (
        patch.object(bb, "discover_zte_webui_candidates", return_value=[("192.168.8.1", "vid_19d2_subnet")]),
        patch.object(
            bb,
            "probe_zte_webui_host",
            side_effect=lambda u, timeout=1.5, require_mu3356=False, source_ip=None: (
                {"LD": "xyz", "model_name": "MU3356"} if u == "http://192.168.8.1:80" else None
            ),
        ),
    ):
        disc80 = bb.discover_zte_webui_host()
    assert disc80["found"] is True and disc80["host"] == "http://192.168.8.1:80"

    # 2c. Multiple responding VID_19D2 devices (including TWO sharing default 192.168.0.1) MUST fail closed
    with (
        patch.object(
            bb,
            "discover_zte_webui_candidates",
            return_value=[
                ("192.168.0.1", "vid_19d2_gateway", "192.168.0.101"),
                ("192.168.0.1", "vid_19d2_gateway", "192.168.0.102"),
            ],
        ),
        patch.object(
            bb,
            "probe_zte_webui_host",
            side_effect=lambda u, timeout=1.5, require_mu3356=False, source_ip=None: (
                {"LD": "abc", "model_name": "MU3356"} if u.endswith(":8080") else None
            ),
        ),
    ):
        disc_amb = bb.discover_zte_webui_host()
        assert disc_amb["found"] is False and disc_amb.get("reason") == "ambiguous_multiple_devices"
        # trigger_zte_webui_reboot and trigger_online_reboot_once MUST raise immediately (never retry 90s or fall through!)
        with pytest.raises(RuntimeError, match="Multiple ZTE WebUI"):
            bb.trigger_zte_webui_reboot("secret", host="auto", timeout_sec=5.0)
        with pytest.raises(RuntimeError, match="Multiple ZTE WebUI"):
            bb.trigger_online_reboot_once(webui_password="secret", webui_host="auto")

    # 2c-ii. macOS `ioreg -a` XML plist parser extracts child BSD interface under idVendor=6610 parent
    import plistlib

    macos_plist = plistlib.dumps(
        [
            {
                "IORegistryEntryName": "OtherUSB",
                "idVendor": 1234,
                "IORegistryEntryChildren": [{"BSD Name": "en9"}],
            },
            {
                "IORegistryEntryName": "ZTE F50 Pro",
                "idVendor": 6610,
                "IORegistryEntryChildren": [
                    {
                        "IORegistryEntryName": "IOUSBHostInterface",
                        "IORegistryEntryChildren": [{"BSD Name": "en7"}],
                    }
                ],
            },
        ]
    )
    assert bb._parse_macos_ioreg_vid19d2_bsd_names(macos_plist) == ["en7"]

    # 2d. Redirect refusal, non-MU3356 rejection before LOGIN, and non-LD ZTE visibility for identity radar
    import urllib.error
    import urllib.request

    with pytest.raises(urllib.error.URLError, match="Refused HTTP 302 redirect"):
        bb._NoRedirectHandler().redirect_request(
            urllib.request.Request("http://192.168.10.1:8080/goform/goform_get_cmd_process"),
            None,
            302,
            "Found",
            {},
            "http://evil.example/",
        )

    class _FakeResp:
        def __init__(self, payload: bytes) -> None:
            self._payload = payload
        def read(self, n: int = -1) -> bytes:
            return self._payload if n < 0 else self._payload[:n]
        def __enter__(self):
            return self
        def __exit__(self, *_a):
            return False

    class _WrongModelOpener:
        def __init__(self, payload: bytes) -> None:
            self.payload = payload
            self.calls: list[str] = []
        def open(self, req, timeout: float = 3.0):
            self.calls.append(req.full_url)
            return _FakeResp(self.payload)

    fake_opener = _WrongModelOpener(b'{"LD":"salt123","model_name":"MU5120","cr_version":"OTHER"}')
    with patch.object(bb, "_build_webui_opener", return_value=fake_opener), patch.object(bb, "_lookup_vid19d2_source_ip", return_value=None):
        op_ret, info_ret = bb._zte_webui_login_session("secret", host="192.168.10.1:8080")
    assert op_ret is None and info_ret["reason"] == "wrong_model"
    assert len(fake_opener.calls) == 1  # NEVER sent POST LOGIN to non-MU3356 endpoint!

    # Older/other ZTE device returning model_name WITHOUT LD is still visible when require_mu3356=False (for WRONG_DEVICE_MODEL guard)
    nold_opener = _WrongModelOpener(b'{"model_name":"MF920U"}')
    with patch.object(bb, "_build_webui_opener", return_value=nold_opener):
        assert bb.probe_zte_webui_host("192.168.10.1:8080", require_mu3356=False) == {"model_name": "MF920U"}
        assert bb.probe_zte_webui_host("192.168.10.1:8080", require_mu3356=True) is None

    # Direct trigger_zte_webui_reboot preserves bare IP so :8080 -> :80 retry stays active
    reboot_seen_hosts: list[str] = []
    with patch.object(
        bb,
        "_attempt_zte_webui_reboot_once",
        side_effect=lambda pw, host="auto", timeout=2.5: (reboot_seen_hosts.append(host) or {"method": "webui_reboot_device", "webui_host": "http://192.168.10.1:80"}),
    ):
        bb.trigger_zte_webui_reboot("secret", host="192.168.10.1", timeout_sec=2.0)
    assert reboot_seen_hosts == ["192.168.10.1"]

    # 3. GUI diagnostics test_webui_password preserves raw bare IP (:8080 -> :80 fallback), handles wrong_model, rejects bad URL
    from gui.diagnostics import test_webui_password

    bad_pw_res = test_webui_password("secret", host="8.8.8.8")
    assert bad_pw_res["ok"] is False and bad_pw_res["reason"] == "invalid_host"

    seen_hosts: list[str] = []

    def _capture_verify(pw: str, host: str = "auto", timeout: float = 3.0):
        seen_hosts.append(host)
        return {"ok": True, "resolved_host": "http://192.168.10.1:80", "model_name": "MU3356", "cr_version": "MU3356V1.0.0B28"}

    with patch.object(bb, "verify_zte_webui_login", side_effect=_capture_verify):
        ok_pw_res = test_webui_password("custom_pw", host="192.168.10.1")
    assert ok_pw_res["ok"] is True
    assert seen_hosts == ["192.168.10.1"]  # Raw bare IP preserved so :80 retry stays active
    assert ok_pw_res["resolved_host"] == "http://192.168.10.1:80"

    with patch.object(
        bb,
        "verify_zte_webui_login",
        return_value={"ok": False, "reason": "wrong_model", "resolved_host": "http://192.168.10.1:8080", "model_name": "MU5120"},
    ):
        wm_res = test_webui_password("custom_pw", host="192.168.10.1:8080")
    assert wm_res["ok"] is False and wm_res["reason"] == "wrong_model"

    # 4. Diagnose 0x8b wrong mode (FDL2 stuck) WITHOUT overmatching bare BSL_REP_OPERATION_FAILED or random hex 0x8b123456
    d_8b = diagnose_failure("BSL_REP_OPERATION_FAILED: 0x8b wrong mode")
    assert d_8b["code"] == "FDL2_STUCK_0X8B"
    d_generic_bsl = diagnose_failure("BSL_REP_OPERATION_FAILED while writing partition")
    assert d_generic_bsl["code"] != "FDL2_STUCK_0X8B"
    d_crc_hex = diagnose_failure("BCAB CRC32 mismatch: stored=0x8b123456 calc=0x11223344")
    assert d_crc_hex["code"] != "FDL2_STUCK_0X8B"
    d_web = diagnose_failure("Stock WebUI unreachable at http://192.168.10.1:8080")
    assert d_web["code"] == "WEBUI_UNREACHABLE"


def test_issue1_symmetric_post_ota_android_b_openwrt_a_initramfs_build_rollback_and_e2e(
    synthetic_env: dict[str, Path], tmp_path: Path
) -> None:
    """Verify Issue #1: post-OTA Android on _b is protected, OpenWrt builds symmetrically to _a with retargeted initramfs, and rollback targets _b."""
    import struct
    import zlib
    from common import (
        build_slot_bcab_block,
        decompress_lz4_legacy,
        encode_lz4_legacy_stored,
        encode_newc_cpio,
        parse_boot_control,
        parse_newc_cpio,
    )
    from flash_images import validate_plan_safety
    from inspect_backup import inspect_backup_dir
    from verify_e2e import evaluate_e2e_checks

    # 1. Canonical BCAB generator matches upstream initramfs blocks byte-for-byte
    assert build_slot_bcab_block("a", trial=False).hex() == "5f6100004243414201020000ff000f0000000000000000000000000096b18d84"
    assert build_slot_bcab_block("b", trial=True, tries=2).hex() == "5f62000042434142010200009e002f000000000000000000000000009bf8546d"

    # 2. Construct realistic post-OTA backup where active stock Android lives on _b (misc suffix=_b)
    src_bdir = synthetic_env["backup_dir"]
    b_active_dir = tmp_path / "post_ota_b_backup"
    shutil.copytree(src_bdir, b_active_dir)
    # Mirror valid stock Android partitions from _a -> _b, and replace _a with distinct/empty opposite-slot data
    for base in ("boot", "vendor_boot", "init_boot", "trustos", "sml", "uboot", "teecfg", "dtbo", "vbmeta", "vbmeta_system", "vbmeta_vendor", "vbmeta_system_ext", "vbmeta_product", "vbmeta_odm", "logo", "fbootlogo"):
        shutil.copy2(b_active_dir / f"{base}_a", b_active_dir / f"{base}_b")
    for empty_a in ("boot_a", "vendor_boot_a", "init_boot_a"):
        sz = (b_active_dir / empty_a).stat().st_size
        (b_active_dir / empty_a).write_bytes(b"\x00" * sz)
    stock_misc_b = bytearray((b_active_dir / "misc").read_bytes())
    bcab_b = build_slot_bcab_block("b", trial=False)
    stock_misc_b[2048:2080] = bcab_b
    (b_active_dir / "misc").write_bytes(bytes(stock_misc_b))
    # Recompute valid SHA256SUMS.txt for the post-OTA backup
    sums_lines = []
    for f in sorted(b_active_dir.iterdir()):
        if f.is_file() and f.name not in ("SHA256SUMS.txt", "verification_report.json"):
            sums_lines.append(f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}")
    (b_active_dir / "SHA256SUMS.txt").write_text("\n".join(sums_lines) + "\n", encoding="utf-8")

    # Replace synthetic tools initramfs with realistic upstream-shaped etc/mu300-android-slot CPIO
    tools_copy = tmp_path / "tools_sym"
    shutil.copytree(synthetic_env["tools_dir"], tools_copy)
    sym_init = (
        b"#!/bin/sh\nrescue() {\n"
        b"    log \"stage=rescue reason=$*\"\n"
        b"    [ -z \"$misc\" ] || restore_android || log 'Android next-boot restoration failed'\n"
        b"    setup_usb_gadget || true\n"
        b"}\n"
    )
    upstream_cpio = encode_newc_cpio(
        [
            {"name": "init", "mode": 0o100755, "data": sym_init},
            {"name": "etc", "mode": 0o040755, "data": b""},
            {"name": "etc/mu300-android-slot", "mode": 0o100644, "data": b"a\n"},
            {"name": "etc/misc-bc-slot-a.bin", "mode": 0o100644, "data": build_slot_bcab_block("a", trial=False)},
            {"name": "etc/misc-bc-slot-b-trial.bin", "mode": 0o100644, "data": build_slot_bcab_block("b", trial=True, tries=2)},
        ]
    )
    (tools_copy / "openwrt-base" / "initramfs-f50pro-generic.cpio.lz4").write_bytes(encode_lz4_legacy_stored(upstream_cpio))

    # 3. inspect_backup_dir detects active Android on _b & opposite OpenWrt slot _a
    hw = inspect_backup_dir(b_active_dir)
    assert hw["android_slot"] == "b" and hw["openwrt_slot"] == "a" and hw["active_slot_from_misc"] == "_b"

    # 4. Overriding android_slot='a' on a _b-active device MUST fail closed (protects live Android _b)
    with pytest.raises(ValueError, match="overwriting the currently running Android OS slot"):
        build_profile(
            backup_dir=b_active_dir,
            profile_id="2-dual-stock-openwrt",
            out_dir=tmp_path / "out_bad",
            tools_dir=tools_copy,
            android_slot="a",
        )

    # 5. Profile 2 (Stock Android _b untouched + OpenWrt _a)
    out2 = tmp_path / "out_p2_b_active"
    p2 = build_profile(
        backup_dir=b_active_dir,
        profile_id="2-dual-stock-openwrt",
        out_dir=out2,
        tools_dir=tools_copy,
    )
    assert p2["android_slot"] == "b" and p2["openwrt_slot"] == "a"
    assert p2["initramfs_retargeted_for_slot_a"] is True
    assert p2["touches_slot_a"] is True and p2["touches_slot_b"] is False
    op_parts = [o["partition"] for o in p2["operations"]]
    assert "uboot_a" in op_parts and "trustos_a" in op_parts and "boot_a" in op_parts and "vendor_boot_a" in op_parts and "init_boot_a" in op_parts
    assert not any(p.endswith("_b") for p in op_parts)
    validate_plan_safety(p2)

    # Verify generated boot_a ramdisk has retargeted /etc/mu300-android-slot=b + misc-bc-slot-b.bin + misc-bc-slot-a-trial.bin
    boot_a_img = (out2 / "stage3" / "boot_a.6.12.94.img").read_bytes()
    k_sz = struct.unpack_from("<I", boot_a_img, 8)[0]
    r_sz = struct.unpack_from("<I", boot_a_img, 12)[0]
    r_off = 4096 + ((k_sz + 4095) // 4096) * 4096
    re_entries = {e["name"]: e["data"] for e in parse_newc_cpio(decompress_lz4_legacy(boot_a_img[r_off : r_off + r_sz]))}
    assert re_entries["etc/mu300-android-slot"] == b"b\n"
    assert parse_boot_control(b"\x00" * 2048 + re_entries["etc/misc-bc-slot-b.bin"])["suffix"] == "_b"
    assert parse_boot_control(b"\x00" * 2048 + re_entries["etc/misc-bc-slot-a-trial.bin"])["suffix"] == "_a"

    # 6. Profile 3 stages Magisk/trustos onto active Android _b with slot_suffix == "_b" scripts
    out3 = tmp_path / "out_p3_b_active"
    p3 = build_profile(
        backup_dir=b_active_dir,
        profile_id="3-dual-full",
        out_dir=out3,
        tools_dir=tools_copy,
        adb_pubkey_path=synthetic_env["adb_pubkey"],
    )
    assert p3["android_a_stage"]["android_slot"] == "b"
    assert p3["android_a_stage"]["trustos_part"] == "trustos_b"
    assert p3["android_a_stage"]["init_boot_part"] == "init_boot_b"
    ib_b_img = Path(p3["android_a_stage"]["init_boot_b"]["file"]).read_bytes()
    ik_sz = struct.unpack_from("<I", ib_b_img, 8)[0]
    ir_sz = struct.unpack_from("<I", ib_b_img, 12)[0]
    ir_off = 4096 + ((ik_sz + 4095) // 4096) * 4096
    ib_entries = {e["name"]: e["data"] for e in parse_newc_cpio(decompress_lz4_legacy(ib_b_img[ir_off : ir_off + ir_sz]))}
    assert b'"$SLOT" = "_b"' in ib_entries["overlay.d/sbin/f50pro-root-onboot.sh"]
    assert b'"_b"' in ib_entries["overlay.d/sbin/f50pro-test-return-b.sh"]

    # 7. Controlled rollback restores Android _b when OpenWrt is on _a
    plan2_p = out2 / "flash_plan.json"
    dry_rb = execute_rollback_a(plan2_p, tools_dir=tools_copy, execute=False)
    assert dry_rb["target_slot"] == "_b"
    trial_a = bytearray((out2 / "stage3" / "misc_trial_a.bin").read_bytes())
    trial_a[12] = (trial_a[12] & 0x8F) | (2 << 4)  # decremented slot _a tries
    struct.pack_into("<I", trial_a, 28, zlib.crc32(bytes(trial_a[:28])) & 0xFFFFFFFF)
    live_misc_a = bytes(stock_misc_b[:2048]) + bytes(trial_a) + bytes(stock_misc_b[2080:])
    xml_tbl = parse_partition_xml(b_active_dir / "partition_list.xml")

    class _FakeSymSess:
        def __init__(self) -> None:
            self.work_dir = out2 / "rollback-run"
            self.live_misc = live_misc_a
            self._reset_written = False
        def switch_dir(self, d: Path) -> None:
            self.work_dir = d
        def table(self, _fn: str) -> dict[str, int]:
            return dict(xml_tbl)
        def read_part(self, part: str, sz: int, _fn: str) -> bytes:
            return self.live_misc[:sz] if part == "misc" else (b_active_dir / part).read_bytes()[:sz]
        def safe_unlink(self, _fn: str) -> None:
            return None
        def cmd(self, args: list[object], _ok: str, **kw: object) -> str:
            if args[:3] == ["wof", "misc", 2048]:
                staged = Path(str(args[3])).read_bytes()
                self.live_misc = self.live_misc[:2048] + staged + self.live_misc[2080:]
            return "ok"
        def close(self, reboot: bool = False) -> None:
            self._reset_written = reboot

    rb_res = execute_rollback_a(
        plan2_p,
        tools_dir=tools_copy,
        expected_plan_sha256=dry_rb["plan_sha256"],
        expected_rollback_sha256=dry_rb["rollback_sha256"],
        execute=True,
        active_session=_FakeSymSess(),
    )
    assert rb_res["status"] == "ROLLBACK_A_VERIFIED" and rb_res["reset_sent"] is True

    # 7b. Controlled rollback ALSO succeeds after OpenWrt runtime-rearms canonical BCAB even when stock misc had distinct verity/reserved bytes
    noncanon_bdir = tmp_path / "post_ota_noncanon_backup"
    shutil.copytree(b_active_dir, noncanon_bdir)
    noncanon_stock_bc = bytearray(bcab_b)
    noncanon_stock_bc[15] = 0x01  # slot_b verity/flags byte differing from canonical 0x00 (keeps slot_b successful=True!)
    noncanon_stock_bc[16] = 0x55  # non-zero stock reserved tail byte
    struct.pack_into("<I", noncanon_stock_bc, 28, zlib.crc32(bytes(noncanon_stock_bc[:28])) & 0xFFFFFFFF)
    nc_misc = bytearray((noncanon_bdir / "misc").read_bytes())
    nc_misc[2048:2080] = noncanon_stock_bc
    (noncanon_bdir / "misc").write_bytes(bytes(nc_misc))
    nc_sums = [
        f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}"
        for f in sorted(noncanon_bdir.iterdir())
        if f.is_file() and f.name not in ("SHA256SUMS.txt", "verification_report.json")
    ]
    (noncanon_bdir / "SHA256SUMS.txt").write_text("\n".join(nc_sums) + "\n", encoding="utf-8")
    out2_nc = tmp_path / "out_p2_noncanon"
    build_profile(backup_dir=noncanon_bdir, profile_id="2-dual-stock-openwrt", out_dir=out2_nc, tools_dir=tools_copy)
    # Confirm initramfs retarget preserved non-canonical stock slot_b verity byte & reserved tail
    nc_boot_a = (out2_nc / "stage3" / "boot_a.6.12.94.img").read_bytes()
    nc_ksz, nc_rsz = struct.unpack_from("<II", nc_boot_a, 8)
    nc_roff = 4096 + ((nc_ksz + 4095) // 4096) * 4096
    nc_entries = {e["name"]: e["data"] for e in parse_newc_cpio(decompress_lz4_legacy(nc_boot_a[nc_roff : nc_roff + nc_rsz]))}
    assert nc_entries["etc/misc-bc-slot-b.bin"] == bytes(noncanon_stock_bc)
    assert nc_entries["etc/misc-bc-slot-a-trial.bin"][15] == 0x01 and nc_entries["etc/misc-bc-slot-a-trial.bin"][16] == 0x55
    plan2_nc_p = out2_nc / "flash_plan.json"
    dry_rb_nc = execute_rollback_a(plan2_nc_p, tools_dir=tools_copy, execute=False)
    # Canonical OpenWrt runtime-rearmed slot _a block (tries=4, successful=1, verity=0x00, zero reserved tail)
    rearmed_a = bytearray(build_slot_bcab_block("a", trial=False))
    rearmed_a[12] = 0xCF
    struct.pack_into("<I", rearmed_a, 28, zlib.crc32(bytes(rearmed_a[:28])) & 0xFFFFFFFF)
    sess_rearmed = _FakeSymSess()
    sess_rearmed.live_misc = bytes(nc_misc[:2048]) + bytes(rearmed_a) + bytes(nc_misc[2080:])
    sess_rearmed.read_part = lambda part, sz, _fn: (
        sess_rearmed.live_misc[:sz] if part == "misc" else (noncanon_bdir / part).read_bytes()[:sz]
    )
    rb_rearmed = execute_rollback_a(
        plan2_nc_p,
        tools_dir=tools_copy,
        expected_plan_sha256=dry_rb_nc["plan_sha256"],
        expected_rollback_sha256=dry_rb_nc["rollback_sha256"],
        execute=True,
        active_session=sess_rearmed,
    )
    assert rb_rearmed["status"] == "ROLLBACK_A_VERIFIED" and rb_rearmed["reset_sent"] is True

    # 7c. execute_flash MUST reject a live misc slot switch BEFORE sending the first partition write!
    from flash_images import execute_flash

    written_cmds: list[list[object]] = []

    class _SwitchedSlotSess(_FakeSymSess):
        def __init__(self) -> None:
            super().__init__()
            # Live device switched to _a after backup (backup had _b) -> MUST abort before any partition write!
            self.live_misc = bytes(stock_misc_b[:2048]) + build_slot_bcab_block("a", trial=False) + bytes(stock_misc_b[2080:])
        def cmd(self, args: list[object], _ok: str, **kw: object) -> str:
            written_cmds.append(list(args))
            return "ok"

    with pytest.raises(RuntimeError, match="Live misc\\+2048 active slot"):
        execute_flash(plan2_p, tools_dir=tools_copy, execute=True, active_session=_SwitchedSlotSess())
    assert written_cmds == []  # Zero writes occurred before precheck_misc_slot blocked!
    precheck_state = json.loads((out2 / "flash-run" / "flash_state.json").read_text(encoding="utf-8"))
    assert precheck_state["failed_stage"] == "precheck_misc_slot"

    # 7d. Provisioning target identity check MUST ignore tampered immutable_stock_vendor_boot_part (no shell injection!)
    from provision_openwrt import verify_target_identity_with_runner

    tampered_plan = json.loads(plan2_p.read_text(encoding="utf-8"))
    tampered_plan["device_identity"]["firmware_build"]["immutable_stock_vendor_boot_part"] = "vendor_boot_b; id"
    seen_cmds: list[str] = []

    def _safe_runner(cmd: str) -> str:
        seen_cmds.append(cmd)
        if "board_id" in cmd:
            return str(tampered_plan["device_identity"].get("board_id") or "")
        for p in (*tampered_plan["device_identity"]["unit_identity_partitions"].keys(), "vendor_boot_b"):
            if f"/dev/block/by-name/{p}" in cmd:
                return hashlib.sha256((b_active_dir / p).read_bytes()).hexdigest()
        return ""

    verify_target_identity_with_runner(_safe_runner, tampered_plan)
    assert all("; id" not in c for c in seen_cmds)
    assert any("/dev/block/by-name/vendor_boot_b" in c for c in seen_cmds)

    # 8. E2E evaluation passes for inverted slots (_a OpenWrt / _b Android) and standalone kit verify accepts --plan
    e2e_ok = evaluate_e2e_checks(
        profile_id="2-dual-stock-openwrt",
        host_routes={"usb_default_route_leak": False},
        openwrt={"reachable": True, "model": "f50pro", "active_os": "openwrt", "slot_suffix": "_a", "luci_http_status": 200},
        android={"reachable": False},
        expected_openwrt_slot="_a",
        expected_android_slot="_b",
    )
    assert e2e_ok["overall_status"] == "PASS"

    import kit as kit_mod

    kit_parser = kit_mod.build_parser()
    parsed_vf = kit_parser.parse_args(["verify", "--plan", str(plan2_p), "--profile", "2-dual-stock-openwrt"])
    assert parsed_vf.plan == plan2_p
    parsed_pr = kit_parser.parse_args(["probe", "--plan", str(plan2_p), "--profile", "2-dual-stock-openwrt"])
    assert parsed_pr.plan == plan2_p

    # Explicit missing/malformed --plan to verify_environment MUST fail closed (never silently fall back to _b/_a)
    from verify_e2e import verify_environment

    with pytest.raises(FileNotFoundError, match="Requested --plan file does not exist"):
        verify_environment(plan_path=tmp_path / "does_not_exist_plan.json")


def test_driver_install_streaming_timeout_and_backup_completed_event(tmp_path: Path) -> None:
    """Driver installer streams Popen lines, calls on_proc lifecycle, handles timeout, and matches BACKUP_COMPLETED."""
    import threading
    from gui.diagnostics import extract_typed_diagnostic_events, install_unisoc_winusb_drivers

    qmk_dir = tmp_path / "tools" / "host-tools-win64" / "qmk_driver_installer"
    qmk_dir.mkdir(parents=True)
    (qmk_dir / "qmk_driver_installer.exe").write_bytes(b"MZ")
    (qmk_dir / "unisoc_drivers.txt").write_text("winusb,Unisoc BROM,1782,4D00,guid\n", encoding="utf-8")

    # 1. Streaming success: live lines emitted + on_proc(proc) then on_proc(None)
    streamed_lines: list[str] = []
    proc_events: list[object] = []

    class _StreamProc:
        def __init__(self, *a, **kw) -> None:
            self.stdout = io.StringIO("line one installing\r\nline two complete\r\n")
            self.returncode = 0

        def wait(self, timeout=None) -> int:
            return 0

        def terminate(self) -> None:
            self.returncode = -15

        def kill(self) -> None:
            self.returncode = -9

    ok_store = {"installed": True, "has_4d00_winusb": True, "has_4d03_winusb": True, "winusb_infs": ["oem1.inf"]}
    ok_usb = {"query_ok": True, "issues": []}
    with (
        patch("gui.diagnostics.is_windows_admin", return_value=True),
        patch("gui.diagnostics.check_native_tool_path_compat", return_value={"ok": True}),
        patch("gui.diagnostics.subprocess.Popen", _StreamProc),
        patch("gui.diagnostics.inspect_unisoc_drivers", return_value=ok_store),
        patch("gui.diagnostics.detect_usb_device_state", return_value=ok_usb),
    ):
        res_ok = install_unisoc_winusb_drivers(
            tmp_path / "tools",
            log_cb=streamed_lines.append,
            on_proc=proc_events.append,
            timeout_sec=10.0,
        )
    assert res_ok["ok"] is True
    assert any("[driver] line one installing" in ln for ln in streamed_lines)
    assert any("[driver] line two complete" in ln for ln in streamed_lines)
    assert len(proc_events) == 2 and isinstance(proc_events[0], _StreamProc) and proc_events[1] is None

    # 2. Hanging process triggers watchdog termination cleanly and clears on_proc
    hang_proc_events: list[object] = []

    class _HangStdout:
        def __init__(self, done_ev: threading.Event) -> None:
            self._ev = done_ev
            self._sent = False

        def __iter__(self):
            return self

        def __next__(self) -> str:
            if not self._sent:
                self._sent = True
                return "waiting for security prompt...\n"
            self._ev.wait(timeout=5.0)
            raise StopIteration

        def close(self) -> None:
            self._ev.set()

    class _HangProc:
        def __init__(self, *a, **kw) -> None:
            self._ev = threading.Event()
            self.stdout = _HangStdout(self._ev)

        def terminate(self) -> None:
            self._ev.set()

        def kill(self) -> None:
            self._ev.set()

        def wait(self, timeout=None) -> int:
            self._ev.wait(timeout=2.0)
            return -15

    with (
        patch("gui.diagnostics.is_windows_admin", return_value=True),
        patch("gui.diagnostics.check_native_tool_path_compat", return_value={"ok": True}),
        patch("gui.diagnostics.subprocess.Popen", _HangProc),
    ):
        res_to = install_unisoc_winusb_drivers(
            tmp_path / "tools",
            on_proc=hang_proc_events.append,
            timeout_sec=0.05,
        )
    assert res_to["ok"] is False
    assert "超时" in res_to["error"]
    assert "waiting for security prompt..." in res_to["output"]
    assert len(hang_proc_events) == 2 and hang_proc_events[1] is None

    # 3. Both legacy and current backup completion log messages emit BACKUP_COMPLETED
    ev_old = extract_typed_diagnostic_events("[12:00:00] [OK] 原厂全量备份成功")
    ev_new = extract_typed_diagnostic_events("[12:00:00] [OK] 原厂分区备份已校验。已校验启动槽和刷写目标。")
    assert [e["event_code"] for e in ev_old] == ["BACKUP_COMPLETED"]
    assert [e["event_code"] for e in ev_new] == ["BACKUP_COMPLETED"]


def test_post_ota_bcab_promotion_init_boot_sig_zero_rescue_init_and_coproc_visibility(
    synthetic_env: dict[str, Path], tmp_path: Path
) -> None:
    """Cover fallback tries=0 promotion, init_boot signature_size=0, rescue() hardening, and opp coproc audit."""
    import hashlib
    import struct
    import zlib
    from common import (
        build_slot_bcab_block,
        build_trial_bcab,
        decompress_lz4_legacy,
        encode_lz4_legacy_stored,
        encode_newc_cpio,
        parse_newc_cpio,
    )
    from build_images import retarget_openwrt_initramfs_for_slots
    from inspect_backup import inspect_backup_dir

    # 1. build_trial_bcab promotes healthy stock 0x8F (succ=1, tries=0) -> 0x9E (succ=1, tries=1, prio=14),
    #    preserves non-zero tries (0xFF -> 0xFE), and preserves unbootable 0x0F (succ=0, tries=0) -> 0x0E
    bc_b_canon = bytearray(build_slot_bcab_block("b", trial=False))
    assert bc_b_canon[14] == 0xFF
    assert build_trial_bcab(bytes(bc_b_canon), "a", tries=3)[14] == 0xFE

    bc_b_stock = bytearray(bc_b_canon)
    bc_b_stock[14] = 0x8F
    struct.pack_into("<I", bc_b_stock, 28, zlib.crc32(bytes(bc_b_stock[:28])) & 0xFFFFFFFF)
    trial_a = build_trial_bcab(bytes(bc_b_stock), "a", tries=3)
    assert trial_a[12] == (15 | (3 << 4))
    assert trial_a[14] == 0x9E

    bc_unbootable = bytearray(bc_b_stock)
    bc_unbootable[14] = 0x0F
    struct.pack_into("<I", bc_unbootable, 28, zlib.crc32(bytes(bc_unbootable[:28])) & 0xFFFFFFFF)
    trial_unboot = build_trial_bcab(bytes(bc_unbootable), "a", tries=3)
    assert trial_unboot[14] == 0x0E

    # 2. retarget_openwrt_initramfs_for_slots patches rescue() cleanly (LF-only, resolves misc, writes rescue log)
    realistic_init = (
        "#!/bin/busybox sh\n"
        "rescue() {\n"
        '    log "stage=rescue reason=$*"\n'
        "    # Restore the trial's next boot only when the verified misc node exists.\n"
        "    [ -z \"$misc\" ] || restore_android || log 'Android next-boot restoration failed'\n"
        "    setup_usb_gadget || log 'USB rescue gadget unavailable'\n"
        "}\n"
    ).encode("utf-8")
    ram_in = encode_lz4_legacy_stored(
        encode_newc_cpio(
            [
                {"name": "init", "mode": 0o100755, "data": realistic_init},
                {"name": "etc", "mode": 0o040755, "data": b""},
                {"name": "etc/mu300-android-slot", "mode": 0o100644, "data": b"a\n"},
            ]
        )
    )
    ram_out = retarget_openwrt_initramfs_for_slots(
        ram_in,
        android_slot="b",
        openwrt_slot="a",
        stock_android_bcab=bytes(bc_b_stock),
    )
    out_entries = {e["name"]: e["data"] for e in parse_newc_cpio(decompress_lz4_legacy(ram_out))}
    patched_init_bytes = out_entries["init"]
    assert b"\r\n" not in patched_init_bytes
    patched_init = patched_init_bytes.decode("utf-8")
    assert "MU300-PERSIST-BEGIN (initramfs-rescue" in patched_init
    assert "/run/mu300-rescue.txt" in patched_init
    assert "seek=12288" not in patched_init and "of=\"$_bdev\"" not in patched_init
    assert '[ -b "$misc" ] || misc=$(readlink -f /dev/block/by-name/misc' in patched_init
    assert patched_init.index('[ -b "$misc" ] || misc=') < patched_init.index(
        "[ -z \"$misc\" ] || restore_android"
    ) < patched_init.index("MU300-PERSIST-BEGIN (initramfs-rescue")
    # Factory layout (android_slot='a', openwrt_slot='b') preserves slot 'a' AND enforces safe rescue invariant!
    ram_ab = retarget_openwrt_initramfs_for_slots(ram_in, android_slot="a", openwrt_slot="b")
    ab_entries = {e["name"]: e["data"] for e in parse_newc_cpio(decompress_lz4_legacy(ram_ab))}
    ab_init = ab_entries["init"].decode("utf-8")
    assert ab_entries["etc/mu300-android-slot"] == b"a\n"
    assert "MU300-PERSIST-BEGIN (initramfs-rescue" in ab_init and "/run/mu300-rescue.txt" in ab_init
    assert "seek=12288" not in ab_init and 'of="$_bdev"' not in ab_init
    assert '[ -b "$misc" ] || misc=$(readlink -f /dev/block/by-name/misc' in ab_init

    # Initramfs missing expected rescue_anchor MUST fail loudly on ALL layouts instead of silently skipping
    bad_ram = encode_lz4_legacy_stored(encode_newc_cpio([{"name": "init", "mode": 0o100755, "data": b"#!/bin/sh\necho no_anchor\n"}]))
    with pytest.raises(ValueError, match="restore_android anchor"):
        retarget_openwrt_initramfs_for_slots(bad_ram, android_slot="a", openwrt_slot="b")

    # 3. build_profile zeroes signature_size (offset 1580) on init_boot_ow + inspect_backup_dir surfaces opp coproc
    bdir = tmp_path / "b28_ota_bak"
    shutil.copytree(synthetic_env["backup_dir"], bdir)
    for base in (
        "boot", "vendor_boot", "init_boot", "trustos", "sml", "uboot", "teecfg", "dtbo",
        "vbmeta", "vbmeta_system", "vbmeta_vendor", "vbmeta_system_ext", "vbmeta_product", "vbmeta_odm",
        "logo", "fbootlogo",
    ):
        shutil.copy2(bdir / f"{base}_a", bdir / f"{base}_b")
    # Set non-zero signature_size at offset 1580 in stock init_boot_b template
    ib_b = bytearray((bdir / "init_boot_b").read_bytes())
    struct.pack_into("<I", ib_b, 1580, 4096)
    (bdir / "init_boot_b").write_bytes(bytes(ib_b))
    # Set misc active slot to _b
    misc_raw = bytearray((bdir / "misc").read_bytes())
    misc_raw[2048:2080] = bc_b_stock
    (bdir / "misc").write_bytes(bytes(misc_raw))
    # Add opposite-slot co-processor partitions: l_agdsp_a non-zero, pm_sys_a all-zero
    (bdir / "l_agdsp_a").write_bytes(b"\x5a" * 4096)
    (bdir / "pm_sys_a").write_bytes(b"\x00" * 4096)
    (bdir / "SHA256SUMS.txt").write_text(
        "\n".join(
            f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}"
            for f in sorted(bdir.iterdir())
            if f.is_file() and f.name not in ("SHA256SUMS.txt", "verification_report.json")
        )
        + "\n",
        encoding="utf-8",
    )

    hw = inspect_backup_dir(bdir)
    assert hw["slot_opposite_coprocessor_populated"]["l_agdsp_a"] is True
    assert hw["slot_opposite_coprocessor_populated"]["pm_sys_a"] is False

    tools_copy = tmp_path / "tools_b28"
    shutil.copytree(synthetic_env["tools_dir"], tools_copy)
    (tools_copy / "openwrt-base" / "initramfs-f50pro-generic.cpio.lz4").write_bytes(ram_in)
    out_b28 = tmp_path / "out_b28"
    plan = build_profile(
        backup_dir=bdir,
        profile_id="2-dual-stock-openwrt",
        out_dir=out_b28,
        tools_dir=tools_copy,
    )
    assert plan["slot_opposite_coprocessor_populated"]["l_agdsp_a"] is True
    assert "l_agdsp_a" in plan["slot_layout_verification_note"]
    ib_a_out = (out_b28 / "stage3" / "init_boot_a.img").read_bytes()
    assert struct.unpack_from("<I", ib_a_out, 1580)[0] == 0


def test_v124_reverse_slot_preview_omitted_agdsp_and_dist_release_gate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """GUI reverse-slot preview announces l_agdsp_a wipe ONLY when l_agdsp_a is in operations, and release dist env gate fails when absent."""
    from gui.flasher_app import _format_slot_preview_note
    import test_sanitization

    note_no_wipe = _format_slot_preview_note(
        "2-dual-stock-openwrt",
        "b",
        "a",
        {"operations": [{"partition": "boot_a"}, {"partition": "vendor_boot_a"}]},
    )
    assert "B→A" in note_no_wipe
    assert "l_agdsp_a" not in note_no_wipe

    note_with_wipe = _format_slot_preview_note(
        "2-dual-stock-openwrt",
        "b",
        "a",
        {"operations": [{"partition": "l_agdsp_a"}, {"partition": "boot_a"}]},
    )
    assert "l_agdsp_a" in note_with_wipe and "全零清空" in note_with_wipe

    monkeypatch.setenv("F50PRO_REQUIRE_DIST_RELEASE", "1")
    with pytest.raises(AssertionError, match="F50PRO_REQUIRE_DIST_RELEASE=1"):
        test_sanitization.verify_release_manifest_against_dir(
            test_sanitization.MANIFEST_PATH,
            Path(__file__).resolve().parent / "__missing_dist__",
            require_dist=True,
        )


def test_v124_round2_gui_preview_stock_precheck_isolated_release_and_ci_smoke(
    synthetic_env: dict[str, Path], tmp_path: Path
) -> None:
    """Round-2 GUI & CI tests: stock RNDIS precheck gate, real kit.py preview dict wiring, isolated tmp_path release archive gate, and CI smoke script AST/shape verification."""
    import hashlib
    import shutil
    import textwrap
    from unittest.mock import patch

    import test_sanitization
    from common import MANIFEST_PATH
    from fetch_assets import list_available_packs
    from gui.diagnostics import parse_pnp_usb_devices, repair_usb_network_via_worker
    from gui.flasher_app import _format_slot_preview_note
    from kit import run_offline_plan

    # 1. Stock RNDIS repair refuses BEFORE invoking worker when model mismatches or driver error present; passes --zte-android-only & --target-pnp-id when valid
    worker_calls: list[list[str]] = []
    r_err = repair_usb_network_via_worker(
        run_host_net_fn=lambda a: worker_calls.append(a) or (0, "{}"),
        usb_state={"state": "stock_android", "webui_info": {"model_name": "MU3356"}, "issues": [{"code": "STOCK_RNDIS_DRIVER_ERROR"}]},
    )
    assert r_err["ok"] is False and worker_calls == []

    r_bad_model = repair_usb_network_via_worker(
        run_host_net_fn=lambda a: worker_calls.append(a) or (0, "{}"),
        usb_state={"state": "stock_android", "webui_info": {"model_name": "MU300"}, "issues": []},
    )
    assert r_bad_model["ok"] is False and worker_calls == []

    parsed_stock = parse_pnp_usb_devices(
        [{"PNPDeviceID": r"USB\VID_19D2&PID_0246&MI_00\ZTE1", "Name": "Remote NDIS", "Service": "usbrndis6", "ConfigManagerErrorCode": 0}],
        webui_info={
            "model_name": "MU3356",
            "webui_host": "http://192.168.0.1:8080",
            "webui_host_source": "vid_19d2_gateway",
            "webui_usb_correlated": True,
        },
    )
    assert parsed_stock["stock_pnp_ids"] == [r"USB\VID_19D2&PID_0246&MI_00\ZTE1"]

    seen_cmds: list[list[str]] = []

    def _stock_spy(sub: list[str]) -> tuple[int, str]:
        seen_cmds.append(sub)
        if sub[0] == "isolate":
            return 0, json.dumps({
                "isolated": [{"name": "EthStock", "ip": "192.168.0.12"}],
                "readback": [{"name": "EthStock", "query_ok": True, "ip_ok": True, "dhcp": "Disabled", "metric": 5000, "ipv6_enabled": False, "dns_count": 0, "register_dns": False}],
                "target_default_routes": [],
                "query_errors": [],
            })
        return 0, json.dumps({
            "query_errors": [],
            "audit_incomplete": False,
            "usb_default_route_leak": False,
            "rndis_adapters": [{"PnpDeviceID": r"USB\VID_19D2&PID_0246&MI_00\ZTE1", "Status": "Up"}],
        })

    r_ok_target = repair_usb_network_via_worker(run_host_net_fn=_stock_spy, usb_state=parsed_stock)
    assert r_ok_target["ok"] is True
    assert "--zte-android-only" in seen_cmds[0] and "--target-pnp-id" in seen_cmds[0]
    assert "--zte-android-only" in seen_cmds[1] and "--target-pnp-id" in seen_cmds[1]

    # 2. Wire real kit.run_offline_plan output structure into GUI _format_slot_preview_note (operations live in parsed['flash'], not parsed['build'])
    work_dsp = tmp_path / "gui_real_plan"
    bdir_dsp = work_dsp / "backup"
    shutil.copytree(synthetic_env["backup_dir"], bdir_dsp)
    (bdir_dsp / "l_agdsp_b").write_bytes(b"\x5a" * (1 << 20))
    xml_l = (bdir_dsp / "partition_list.xml").read_text(encoding="utf-8").splitlines()
    (bdir_dsp / "partition_list.xml").write_text("\n".join(xml_l[:-1] + ['  <Partition id="l_agdsp_b" size="1"/>', xml_l[-1]]), encoding="utf-8")
    (bdir_dsp / "SHA256SUMS.txt").write_text(
        "\n".join(
            f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}"
            for f in sorted(bdir_dsp.iterdir())
            if f.is_file() and f.name not in ("SHA256SUMS.txt", "verification_report.json")
        )
        + "\n",
        encoding="utf-8",
    )

    class _Args:
        profile = "2-dual-stock-openwrt"
        work_dir = work_dsp
        backup_dir = None
        tools_dir = synthetic_env["tools_dir"]
        cache_dir = tmp_path / "cache"
        adb_pubkey = synthetic_env["adb_pubkey"]
        usb_mode = None

    with patch("kit.fetch_and_extract", return_value={"status": "ok"}):
        parsed_real = run_offline_plan(_Args())
    assert "operations" not in parsed_real["build"]
    assert any(o["partition"] == "l_agdsp_b" for o in parsed_real["flash"]["operations"])
    gui_note = _format_slot_preview_note(
        "2-dual-stock-openwrt",
        parsed_real["build"]["android_slot"],
        parsed_real["build"]["openwrt_slot"],
        parsed_real["flash"],
    )
    assert "l_agdsp_b" in gui_note and "全零清空" in gui_note

    # Verify flasher_app.py calls _format_slot_preview_note(..., fl), NOT bld
    flasher_src = (Path(__file__).resolve().parents[1] / "gui" / "flasher_app.py").read_text(encoding="utf-8")
    assert "_format_slot_preview_note(prof, android_slot, openwrt_slot, fl)" in flasher_src

    # 3. Isolated tmp_path release-gate verification (missing, valid, corrupted) independent of repo checkout dist/
    raw_man = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    syn_man_p = tmp_path / "release-manifest.json"
    syn_packs: dict[str, dict] = {}
    dist_ok = tmp_path / "dist_ok"
    rel_ok = dist_ok / f"release-{raw_man['release_tag']}"
    rel_ok.mkdir(parents=True)
    for k, meta in raw_man["packs"].items():
        payload = f"synthetic-pack-{k}".encode("utf-8")
        arc = rel_ok / meta["filename"]
        arc.write_bytes(payload)
        syn_packs[k] = {**meta, "bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest()}
    syn_man_p.write_text(json.dumps({**raw_man, "packs": syn_packs}), encoding="utf-8")

    with pytest.raises(AssertionError, match="F50PRO_REQUIRE_DIST_RELEASE=1"):
        test_sanitization.verify_release_manifest_against_dir(syn_man_p, tmp_path / "dist_missing", require_dist=True)
    test_sanitization.verify_release_manifest_against_dir(syn_man_p, dist_ok, require_dist=True)
    (rel_ok / syn_packs["openwrt_base"]["filename"]).write_bytes(b"corrupted")
    with pytest.raises(AssertionError, match="byte count mismatch"):
        test_sanitization.verify_release_manifest_against_dir(syn_man_p, dist_ok, require_dist=True)

    # 4. Extract & compile inline Python CI blocks from build-windows-gui.yml and verify list[dict] pack lookup logic
    wf_lines = (Path(__file__).resolve().parents[1] / ".github" / "workflows" / "build-windows-gui.yml").read_text(encoding="utf-8").splitlines()
    py_blocks: list[str] = []
    idx = 0
    while idx < len(wf_lines):
        if 'python -c "' in wf_lines[idx]:
            idx += 1
            blk: list[str] = []
            while idx < len(wf_lines) and wf_lines[idx].strip() != '"':
                blk.append(wf_lines[idx])
                idx += 1
            py_blocks.append(textwrap.dedent("\n".join(blk)))
        idx += 1
    assert len(py_blocks) == 2
    for src in py_blocks:
        compile(src, "<build-windows-gui.yml>", "exec")
    # Exercise real list_available_packs() return shape against the smoke block's exact lookup expression
    packs_payload = {"release_tag": raw_man["release_tag"], "packs": list_available_packs(raw_man)}
    by_pack = {row["pack"]: row for row in packs_payload["packs"]}
    assert len(by_pack) == len(raw_man["packs"])
    for k, m in raw_man["packs"].items():
        assert by_pack[k]["sha256"] == m["sha256"] and by_pack[k]["bytes"] == m["bytes"]


def test_v124_round3_stock_rndis_correlation_and_preflight_audit(tmp_path: Path) -> None:
    """Round-3 USB safety: uncorrelated/ambiguous stock WebUI refuses repair, custom subnet IP derived via urllib.parse, and kit preflight audits VID_19D2."""
    from unittest.mock import patch

    import kit
    from gui import diagnostics as diag

    called: list[list[str]] = []

    def _forbid_worker(cmd: list[str]) -> tuple[int, str]:
        called.append(cmd)
        return 0, "{}"

    # 1. Default fallback & uncorrelated explicit WebUI & multi-adapter ambiguity MUST fail closed with 0 worker calls
    for bad_state in (
        {
            "state": "stock_android",
            "webui_info": {"model_name": "MU3356"},
            "webui_host": "http://192.168.0.1:8080",
            "webui_host_source": "default_fallback",
            "webui_usb_correlated": False,
            "stock_pnp_ids": [r"USB\VID_19D2&PID_0246&MI_00\1"],
            "issues": [],
        },
        {
            "state": "stock_android",
            "webui_info": {"model_name": "MU3356"},
            "webui_host": "http://192.168.8.1:8080",
            "webui_host_source": "explicit",
            "webui_usb_correlated": False,
            "stock_pnp_ids": [r"USB\VID_19D2&PID_0246&MI_00\1"],
            "issues": [],
        },
        {
            "state": "stock_android",
            "webui_info": {"model_name": "MU3356"},
            "webui_host": "http://192.168.0.1:8080",
            "webui_host_source": "vid_19d2_gateway",
            "webui_usb_correlated": True,
            "stock_pnp_ids": [r"USB\VID_19D2&PID_0246&MI_00\1", r"USB\VID_19D2&PID_0246&MI_00\2"],
            "issues": [],
        },
    ):
        res_bad = diag.repair_usb_network_via_worker(run_host_net_fn=_forbid_worker, usb_state=bad_state)
        assert res_bad["ok"] is False
    assert called == []

    # 2. Mismatched PnP ID in audit rndis_adapters or ambiguous=True is rejected
    def _mismatch_audit_worker(sub: list[str]) -> tuple[int, str]:
        if sub[0] == "isolate":
            return 0, json.dumps({
                "isolated": [{"name": "EthA", "pnp_id": r"USB\VID_19D2&PID_0246&MI_00\1", "ip": "192.168.8.12"}],
                "readback": [{"query_ok": True, "ip_ok": True, "dhcp": "Disabled", "metric": 5000, "ipv6_enabled": False, "dns_count": 0, "register_dns": False}],
                "target_default_routes": [],
                "query_errors": [],
            })
        return 0, json.dumps({
            "query_errors": [],
            "audit_incomplete": False,
            "usb_default_route_leak": False,
            "rndis_adapters": [{"Name": "EthOther", "PnpDeviceID": r"USB\VID_19D2&PID_0246&MI_00\OTHER", "Status": "Up"}],
        })

    res_mis_aud = diag.repair_usb_network_via_worker(
        run_host_net_fn=_mismatch_audit_worker,
        usb_state={
            "state": "stock_android",
            "webui_info": {"model_name": "MU3356"},
            "webui_host": "http://192.168.8.1:8080",
            "webui_host_source": "vid_19d2_gateway",
            "webui_usb_correlated": True,
            "stock_pnp_ids": [r"USB\VID_19D2&PID_0246&MI_00\1"],
            "issues": [],
        },
    )
    assert res_mis_aud["ok"] is False

    # 3. probe_zte_webui_identity sets webui_usb_correlated from VID_19D2 lookup & _derive_stock_mgmt_static_ip handles URLs
    assert diag._derive_stock_mgmt_static_ip("http://192.168.8.1:8080") == "192.168.8.12"
    with (
        patch.object(
            diag,
            "_import_brom_webui_helpers",
            return_value=(
                lambda **_k: {"found": False},
                lambda h: h,
                lambda url, **_k: {"model_name": "MU3356"},
                lambda **_k: "192.168.8.1",
                lambda *_a, **_k: True,
                lambda h: [f"http://{h}:8080"],
            ),
        ),
        patch("brom_backup._lookup_vid19d2_adapter_for_ip", return_value=None),
    ):
        uncorr = diag.probe_zte_webui_identity("192.168.8.1")
    assert uncorr is not None and uncorr["webui_usb_correlated"] is False
    with (
        patch.object(
            diag,
            "_import_brom_webui_helpers",
            return_value=(
                lambda **_k: {"found": False},
                lambda h: h,
                lambda url, **_k: {"model_name": "MU3356"},
                lambda **_k: "192.168.8.1",
                lambda *_a, **_k: True,
                lambda h: [f"http://{h}:8080"],
            ),
        ),
        patch(
            "brom_backup._lookup_vid19d2_adapter_for_ip",
            return_value={"adapter_name": "EthZTE", "adapter_pnp_id": r"USB\VID_19D2&PID_0246\ZTE8", "source_ip": "192.168.8.50"},
        ),
    ):
        corr = diag.probe_zte_webui_identity("192.168.8.1")
    assert corr is not None and corr["webui_usb_correlated"] is True and corr["stock_adapter_name"] == "EthZTE"

    # 4. kit.run_preflight audits with include_zte_android=True
    with patch("kit.audit_default_routes", return_value={"usb_default_route_leak": False}) as mock_aud:
        rep_pf = kit.run_preflight(tools_dir=tmp_path / "tools_pf")
    mock_aud.assert_called_once_with(include_zte_android=True)
    assert rep_pf["host_routes"]["usb_default_route_leak"] is False


def test_v124_round4_vid19d2_enum_incomplete_and_source_ip_guard() -> None:
    """Round-4 P2 fix: _lookup_vid19d2_adapter_for_ip fails closed when enum_incomplete=True and probe_zte_webui_identity requires source_ip bind."""
    from unittest.mock import patch

    import brom_backup as bb
    from gui import diagnostics as diag

    partial_rec = [{
        "adapter_id": "1",
        "gateway_ip": "192.168.8.1",
        "local_ip": "192.168.8.50",
        "networks": [],
        "adapter_name": "EthZTE",
        "adapter_pnp_id": r"USB\VID_19D2&PID_0246\ZTE8",
    }]
    with patch.object(bb, "_discover_zte_adapter_records_ex", return_value=(partial_rec, True)):
        assert bb._lookup_vid19d2_adapter_for_ip("192.168.8.1") is None

    with (
        patch.object(
            diag,
            "_import_brom_webui_helpers",
            return_value=(
                lambda **_k: {"found": False},
                lambda h: h,
                lambda url, **_k: {"model_name": "MU3356"},
                lambda **_k: "192.168.8.1",
                lambda *_a, **_k: True,
                lambda h: [f"http://{h}:8080"],
            ),
        ),
        patch(
            "brom_backup._lookup_vid19d2_adapter_for_ip",
            return_value={"adapter_name": "EthZTE", "adapter_pnp_id": r"USB\VID_19D2&PID_0246\ZTE8", "source_ip": None},
        ),
    ):
        no_src_ip = diag.probe_zte_webui_identity("192.168.8.1")
    assert no_src_ip is not None and no_src_ip["webui_usb_correlated"] is False


def test_v124_round5_usb_correlation_end_to_end_fail_closed() -> None:
    """Round-5 P1/P2 fix: unbound probe_zte_webui_identity must omit adapter fields and downstream MUST honor explicit webui_usb_correlated=False."""
    from unittest.mock import patch

    from gui import diagnostics as diag

    called: list[list[str]] = []

    def _forbid_worker(cmd: list[str]) -> tuple[int, str]:
        called.append(cmd)
        return 0, "{}"

    # 1. Explicit probe with source_ip=None -> omits stock_adapter_* -> parse_pnp_usb_devices -> repair_usb_network_via_worker refuses (0 calls)
    with (
        patch.object(
            diag,
            "_import_brom_webui_helpers",
            return_value=(
                lambda **_k: {"found": False},
                lambda h: h,
                lambda url, **_k: {"model_name": "MU3356"},
                lambda **_k: "192.168.8.1",
                lambda *_a, **_k: True,
                lambda h: [f"http://{h}:8080"],
            ),
        ),
        patch(
            "brom_backup._lookup_vid19d2_adapter_for_ip",
            return_value={"adapter_name": "EthZTE", "adapter_pnp_id": r"USB\VID_19D2&PID_0246\ZTE8", "source_ip": None},
        ),
    ):
        no_src = diag.probe_zte_webui_identity("192.168.8.1")
    assert no_src is not None
    assert no_src["webui_usb_correlated"] is False
    assert "stock_adapter_name" not in no_src and "stock_adapter_pnp_id" not in no_src

    devs = [{"PNPDeviceID": r"USB\VID_19D2&PID_0246&MI_00\ZTE8", "Name": "Remote NDIS", "Service": "usbrndis6", "ConfigManagerErrorCode": 0}]
    parsed_no_src = diag.parse_pnp_usb_devices(devs, webui_info=no_src)
    assert parsed_no_src["state"] == "stock_android"
    assert parsed_no_src["webui_usb_correlated"] is False
    assert parsed_no_src["stock_adapter_name"] == "" and parsed_no_src["stock_adapter_pnp_id"] == ""
    rep_no_src = diag.repair_usb_network_via_worker(run_host_net_fn=_forbid_worker, usb_state=parsed_no_src)
    assert rep_no_src["ok"] is False and called == []

    # 2. Even if adapter fields or vid_19d2_gateway source are present alongside webui_usb_correlated=False (or missing flag), downstream fails closed
    for flag_patch in ({"webui_usb_correlated": False}, {}):
        spoofed_web = {
            "model_name": "MU3356",
            "webui_host": "http://192.168.8.1:8080",
            "webui_host_source": "vid_19d2_gateway",
            "stock_adapter_name": "EthZTE",
            "stock_adapter_pnp_id": r"USB\VID_19D2&PID_0246\ZTE8",
            **flag_patch,
        }
        parsed_spoof = diag.parse_pnp_usb_devices(devs, webui_info=spoofed_web)
        assert parsed_spoof["webui_usb_correlated"] is False
        assert parsed_spoof["stock_adapter_name"] == "" and parsed_spoof["stock_adapter_pnp_id"] == ""

        direct_spoof_state = {
            "state": "stock_android",
            "webui_info": {"model_name": "MU3356"},
            "webui_host": "http://192.168.8.1:8080",
            "webui_host_source": "vid_19d2_gateway",
            "stock_adapter_name": "EthZTE",
            "stock_adapter_pnp_id": r"USB\VID_19D2&PID_0246\ZTE8",
            "stock_pnp_ids": [r"USB\VID_19D2&PID_0246&MI_00\ZTE8"],
            "issues": [],
            **flag_patch,
        }
        rep_spoof = diag.repair_usb_network_via_worker(run_host_net_fn=_forbid_worker, usb_state=direct_spoof_state)
        assert rep_spoof["ok"] is False and called == []

    # 3. Auto branch also requires non-empty source_ip alongside vid_19d2_* before correlating or exposing adapter identity
    for src_ip, expect_ok in ((None, False), ("192.168.0.50", True)):
        with patch.object(
            diag,
            "_import_brom_webui_helpers",
            return_value=(
                lambda **_k: {
                    "found": True,
                    "host": "http://192.168.0.1:8080",
                    "source": "vid_19d2_gateway",
                    "source_ip": src_ip,
                    "adapter_name": "EthZTE",
                    "adapter_pnp_id": r"USB\VID_19D2&PID_0246\ZTE0",
                    "probe_info": {"model_name": "MU3356"},
                },
                lambda h: h,
                lambda url, **_k: {"model_name": "MU3356"},
                lambda **_k: "192.168.0.1",
                lambda *_a, **_k: True,
                lambda h: [f"http://{h}:8080"],
            ),
        ):
            auto_res = diag.probe_zte_webui_identity("auto")
        assert auto_res is not None
        assert auto_res["webui_usb_correlated"] is expect_ok
        if expect_ok:
            assert auto_res["stock_adapter_name"] == "EthZTE"
            assert auto_res["stock_adapter_pnp_id"] == r"USB\VID_19D2&PID_0246\ZTE0"
        else:
            assert "stock_adapter_name" not in auto_res and "stock_adapter_pnp_id" not in auto_res


def test_v1210_diagnostics_super_trial_fallback_usb_bounce_and_super_preview(
    synthetic_env: dict[str, Path], tmp_path: Path
) -> None:
    """Real build/ADB error texts map to the new Chinese diagnoses; GUI preview renders super slot readiness."""
    from types import SimpleNamespace

    import provision_android as pa
    from gui.flasher_app import _format_super_slot_note
    from test_non_fresh_and_slots import _make_liblp_super

    mib = 1 << 20

    # 1. Empty super target slot: the exact build_profile refusal text -> SUPER_SLOT_EMPTY (export_diag, 0 writes).
    bdir = tmp_path / "super_empty_bdir"
    shutil.copytree(synthetic_env["backup_dir"], bdir)
    (bdir / "super").write_bytes(_make_liblp_super({"system_a": 0, "vendor_a": 0, "system_b": 4 * mib, "vendor_b": 2 * mib}))
    (bdir / "SHA256SUMS.txt").write_text(
        "\n".join(
            f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}"
            for f in sorted(bdir.iterdir())
            if f.is_file() and f.name not in ("SHA256SUMS.txt", "verification_report.json")
        )
        + "\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError) as ei_super:
        build_profile(
            backup_dir=bdir,
            profile_id="2-dual-stock-openwrt",
            out_dir=tmp_path / "out_super_empty",
            tools_dir=synthetic_env["tools_dir"],
        )
    d_super = diagnose_failure(f"[ERR] {ei_super.value}")
    assert d_super["code"] == "SUPER_SLOT_EMPTY"
    assert "super" in d_super["title"] and "疯狂跳 USB" in d_super["cause"]
    assert d_super["fix_action"] == "export_diag"

    # 2. Android trial failed and U-Boot fell back to OpenWrt: the exact wait_for_adb_slot_a text.
    clock = {"t": 0.0}
    with (
        patch("provision_android.time.monotonic", side_effect=lambda: clock["t"]),
        patch("provision_android.time.sleep", side_effect=lambda s: clock.__setitem__("t", clock["t"] + s)),
        patch("provision_android.subprocess.run", return_value=SimpleNamespace(returncode=1, stdout="", stderr="")),
    ):
        with pytest.raises(RuntimeError) as ei_fb:
            pa.wait_for_adb_slot_a(
                tmp_path / "adb.exe",
                timeout=180,
                expected_slot="_a",
                openwrt_fallback_probe=lambda: "OpenWrt _b answered on 192.168.77.1:22 with verified identity",
            )
    d_fb = diagnose_failure(str(ei_fb.value))
    assert d_fb["code"] == "ANDROID_TRIAL_FELL_BACK_TO_OPENWRT"
    assert "自动安全回退到 OpenWrt" in d_fb["title"] and "无需拔线断电" in " ".join(d_fb["steps"])

    # 3. Repeated USB re-enumeration during BROM catch -> USB_BOUNCE_BROM_RECOVERY; a single drop keeps the old rule.
    bounce_log = (
        "Waiting for boot_diag/cali_diag/dl_diag connection (120s)\n"
        "Fatal spd_dump output: Connection failed\n"
        "--- pre-handshake retry attempt 2 ---\n"
        "LIBUSB_ERROR_NO_DEVICE\n"
        "find port failed\n"
    )
    d_bounce = diagnose_failure(bounce_log)
    assert d_bounce["code"] == "USB_BOUNCE_BROM_RECOVERY"
    assert "疯狂跳 USB" in d_bounce["title"] and d_bounce["fix_action"] == "install_drivers"
    assert diagnose_failure("Waiting for boot_diag\nConnection failed\nfind port failed")["code"] == "BROM_HANDSHAKE_FAILED"
    assert diagnose_failure("ssh Connection failed\nConnection failed")["code"] != "USB_BOUNCE_BROM_RECOVERY"
    assert diagnose_failure(bounce_log, failure_report={"device_mutated": True})["code"] != "USB_BOUNCE_BROM_RECOVERY"
    # Existing mappings are unchanged.
    assert diagnose_failure("BSL_REP_OPERATION_FAILED: 0x8b wrong mode")["code"] == "FDL2_STUCK_0X8B"

    # 4. GUI dry-run preview super slot note.
    parsed_ok = {
        "present": True,
        "lp_parsed": True,
        "slots": {
            "a": {"system_bytes": 4 * mib, "vendor_bytes": 2 * mib, "bootable": True},
            "b": {"system_bytes": 0, "vendor_bytes": 0, "bootable": False},
        },
        "bootable_slots": ["a"],
    }
    note_ok = _format_super_slot_note(parsed_ok, "a")
    assert "super 动态分区" in note_ok and "_a system 4.0 MiB / vendor 2.0 MiB（可启动）" in note_ok
    assert "_b system 0.0 MiB / vendor 0.0 MiB（空槽）" in note_ok and "✅ 目标安卓 _a 槽数据完整" in note_ok
    note_bad = _format_super_slot_note(parsed_ok, "b")
    assert "⛔ 目标安卓 _b 槽为空" in note_bad and "疯狂跳 USB" in note_bad
    assert "已跳过空槽位检测" in _format_super_slot_note({"present": True, "lp_parsed": False, "slots": {}, "bootable_slots": []}, "a")
    assert _format_super_slot_note({"present": False, "lp_parsed": False, "slots": {}, "bootable_slots": []}, "a") == ""
    assert _format_super_slot_note(None, "a") == ""

    flasher_src = (Path(__file__).resolve().parents[1] / "gui" / "flasher_app.py").read_text(encoding="utf-8")
    assert "_format_slot_preview_note(prof, android_slot, openwrt_slot, fl)" in flasher_src
    assert 'slot_note += _format_super_slot_note(ins.get("super_slots"), android_slot)' in flasher_src


# ----------------------------------------------------------------------------------------------------------------------
# Tab ④ Fault Repair & Rescue Center
# ----------------------------------------------------------------------------------------------------------------------
FAULT_KEYS = ("usb_bootloop", "usb_net", "brom_driver", "interrupted_lock", "controlled_rollback", "health_probe")
FAULT_TOOL_BUTTONS = (
    "btn_probe",
    "btn_repair_usb_net",
    "btn_restore_host_net",
    "btn_rollback_a",
    "btn_install_drivers",
    "btn_rescue_probe",
    "btn_reconcile_check",
)
FAULT_ALL_BUTTONS = (*FAULT_TOOL_BUTTONS, "btn_rescue_execute", "btn_reconcile_clear")


def _synthetic_rescue_preview(*, with_targets: bool = True) -> dict:
    import rescue_tools as rt

    slots = {
        "a": {"os": "android", "bootable": with_targets, "reason": "boot/vendor_boot/init_boot_a 均为有效安卓 v4 镜像"},
        "b": {
            "os": "android_empty_super",
            "bootable": False,
            "reason": "super 动态分区该槽为空（system_b=0 B / vendor_b=0 B），切入会疯狂跳 USB 连接，已禁止切入！",
        },
    }
    unbootable = [{"slot": s, "os": slots[s]["os"], "reason": slots[s]["reason"]} for s in ("a", "b") if not slots[s]["bootable"]]
    return {
        "status": "RESCUE_PREVIEW_READY",
        "preview_sha256": "ab" * 32,
        "misc": {"bcab_valid": True, "active_suffix": "_b"},
        "slots": slots,
        "targets": rt._build_targets(slots, "auto"),
        "unbootable_slots": unbootable,
    }


def _run_gui_hook(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, hook, *, degraded: bool = False) -> None:
    if sys.platform != "win32":
        pytest.skip("Tkinter GUI in-process test requires Windows desktop session")
    import gui.flasher_app as fa

    monkeypatch.delenv("F50PRO_ACTIVE_PATCH_ROOT", raising=False)
    monkeypatch.setattr(fa, "default_workspace_dir", lambda: tmp_path / "ws")
    if degraded:
        monkeypatch.setenv("F50PRO_KIT_STORE_DISABLED", "1")
    else:
        monkeypatch.delenv("F50PRO_KIT_STORE_DISABLED", raising=False)
        monkeypatch.setattr(fa, "default_trusted_kit_store_dir", lambda: tmp_path / "store")
        monkeypatch.setattr(fa, "default_trusted_tools_dir", lambda: tmp_path / "tools")
    ran: dict[str, bool] = {}

    def _wrapped(app) -> None:
        hook(app)
        ran["ok"] = True

    assert fa.launch_gui(smoke_test=True, _test_hook=_wrapped) == 0
    assert ran.get("ok") is True


def test_fault_center_scenarios_widgets_rescue_targets_and_reconcile(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Tab ④ switches all 6 symptom scenarios, keeps legacy buttons, and never lets users pick an unbootable slot."""
    from gui.flasher_app import _WORKER_KIT_SCRIPT_MODULES, FAULT_SCENARIOS

    assert tuple(k for k, _ in FAULT_SCENARIOS) == FAULT_KEYS
    assert "rescue_tools" in _WORKER_KIT_SCRIPT_MODULES

    def hook(app) -> None:
        assert app._trusted_runtime_available is True
        assert app.nb.tab(app.tab_tools, "text") == " ④ 故障修复与急救中心 "
        assert set(app.fault_frames) == set(FAULT_KEYS) == set(app.fault_radio_buttons)
        for name in FAULT_ALL_BUTTONS:
            assert hasattr(app, name), name
        for name in FAULT_TOOL_BUTTONS:
            assert getattr(app, name).instate(["!disabled"]), name
        # Execute / unlock stay disabled until a read-only check has produced a usable result.
        assert app.btn_rescue_execute.instate(["disabled"]) and app.btn_reconcile_clear.instate(["disabled"])

        for key in (*FAULT_KEYS, *reversed(FAULT_KEYS)):
            app.fault_scenario_var.set(key)
            app._on_fault_scenario_changed()
            app.root.update_idletasks()
            assert [k for k, fr in app.fault_frames.items() if fr.winfo_manager()] == [key]
        app.fault_scenario_var.set("bogus")
        app._on_fault_scenario_changed()
        assert app.fault_scenario_var.get() == "usb_bootloop"

        app._open_fault_center("interrupted_lock")
        assert app.fault_scenario_var.get() == "interrupted_lock" and app.nb.select() == str(app.tab_tools)
        app.nb.select(app.tab_env)
        app.last_diag = diagnose_failure("Refusing new write: build/flash-run/active_write_intent.json still present")
        app._run_diag_fix()
        assert app.fault_scenario_var.get() == "interrupted_lock" and app.nb.select() == str(app.tab_tools)
        app.last_diag = {"fix_action": "open_fault_usb_bootloop"}
        app._run_diag_fix()
        assert app.fault_scenario_var.get() == "usb_bootloop"

        # Rescue preview: only verified-bootable targets are selectable; the empty super _b slot is shown but disabled.
        app._apply_rescue_preview(_synthetic_rescue_preview())
        assert app.btn_rescue_execute.instate(["!disabled"])
        enabled = [ch for _rb, ch in app._rescue_target_widgets if ch["enabled"]]
        blocked = [(rb, ch) for rb, ch in app._rescue_target_widgets if not ch["enabled"]]
        assert enabled and all(ch["target"]["slot"] == "a" for ch in enabled)
        assert [ch["key"] for _rb, ch in blocked] == ["blocked:b"] and blocked[0][0].instate(["disabled"])
        assert all(rb.instate(["!disabled"]) for rb, ch in app._rescue_target_widgets if ch["enabled"])
        assert set(app._rescue_choice_map) == {ch["key"] for ch in enabled} and "blocked:b" not in app._rescue_choice_map
        assert app.rescue_target_var.get() in app._rescue_choice_map
        status_txt = app.rescue_status_lbl.cget("text")
        assert "✅ 槽位 _a" in status_txt and "⛔ 槽位 _b" in status_txt

        app._apply_rescue_preview(_synthetic_rescue_preview(with_targets=False))
        assert app.btn_rescue_execute.instate(["disabled"]) and not app._rescue_choice_map
        assert app.rescue_target_var.get() == ""
        app._apply_rescue_preview(None)
        assert app.btn_rescue_execute.instate(["disabled"]) and app._rescue_preview is None

        # Reconcile: unlock button follows the read-only report.
        for status, expect_enabled in (
            ("clean", False),
            ("safe_to_clear", True),
            ("partial_write_detected", True),
        ):
            app._apply_reconcile_preview(
                {"status": status, "report_sha256": "cd" * 32, "summary_zh": f"synthetic {status}", "recommended_action": "x"}
            )
            assert app.btn_reconcile_clear.instate(["!disabled"] if expect_enabled else ["disabled"]), status
        app._apply_reconcile_preview({"status": "safe_to_clear", "report_sha256": "short"})
        assert app.btn_reconcile_clear.instate(["disabled"])
        app._apply_reconcile_preview(None)
        assert app.btn_reconcile_clear.instate(["disabled"]) and "尚未核查" in app.reconcile_status_lbl.cget("text")

        # Changing the session directory drops stale rescue/reconcile approvals.
        app._apply_rescue_preview(_synthetic_rescue_preview())
        app._apply_reconcile_preview({"status": "safe_to_clear", "report_sha256": "cd" * 32})
        app.session_dir_var.set(str(tmp_path / "other-session"))
        assert app._rescue_preview is None and app.btn_rescue_execute.instate(["disabled"])
        assert app._reconcile_preview is None and app.btn_reconcile_clear.instate(["disabled"])

    _run_gui_hook(monkeypatch, tmp_path, hook)


def test_fault_center_degraded_runtime_disables_tools_keeps_export(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Degraded (untrusted runtime) mode disables every repair/tool button but keeps sanitized diagnostic export."""

    def hook(app) -> None:
        assert app._trusted_runtime_available is False
        for name in FAULT_ALL_BUTTONS:
            assert getattr(app, name).instate(["disabled"]), name
        assert app.btn_export_diag_tools.instate(["!disabled"])
        # Even a valid-looking preview / report must not re-enable writes in degraded mode.
        app._apply_rescue_preview(_synthetic_rescue_preview())
        assert app.btn_rescue_execute.instate(["disabled"])
        app._apply_reconcile_preview({"status": "safe_to_clear", "report_sha256": "cd" * 32})
        assert app.btn_reconcile_clear.instate(["disabled"])
        for key in FAULT_KEYS:
            app._open_fault_center(key)
            app.root.update_idletasks()
            assert [k for k, fr in app.fault_frames.items() if fr.winfo_manager()] == [key]

    _run_gui_hook(monkeypatch, tmp_path, hook, degraded=True)


def test_fault_center_diagnose_rules_and_legacy_mappings() -> None:
    """New rescue / write-lock diagnoses route into Tab ④ without changing any pre-existing mapping."""
    import rescue_tools as rt

    lock = diagnose_failure("Refusing new write: build/rescue-run/active_write_intent.json exists")
    assert lock["code"] == "INTERRUPTED_WRITE_LOCK" and lock["fix_action"] == "open_fault_interrupted_lock"
    assert "④ 故障修复与急救中心" in " ".join(lock["steps"])
    refused_clear = (
        "拒绝解锁：检测到部分写入 / Refusing to clear write locks: partial write detected; repair the boot slot first"
    )
    assert diagnose_failure(refused_clear)["code"] == "INTERRUPTED_WRITE_LOCK"

    with pytest.raises(ValueError) as ei_unboot:
        rt.compute_rescue_bcab("b", {"a": {"os": "android", "bootable": True}, "b": {"os": "android_empty_super", "bootable": False, "reason": "super 空槽"}})
    unboot = diagnose_failure(f"[ERR] {ei_unboot.value}")
    assert unboot["code"] == "RESCUE_TARGET_UNBOOTABLE" and unboot["fix_action"] == "open_fault_usb_bootloop"
    assert diagnose_failure("Rescue target _a is no longer bootable on the live unit")["code"] == "RESCUE_TARGET_UNBOOTABLE"

    stale = diagnose_failure("RuntimeError: Live misc changed unexpectedly since the read-only preview (preview sha256=...)")
    assert stale["code"] == "RESCUE_PREVIEW_STALE" and stale["fix_action"] == "open_fault_usb_bootloop"
    assert diagnose_failure("Approved rescue preview SHA-256 mismatch (expected=...)")["code"] == "RESCUE_PREVIEW_STALE"

    safe_stop = diagnose_failure("Rescue readback safety check failed on misc+2048; aborting without reboot.")
    assert safe_stop["code"] == "RESCUE_SAFE_STOP" and safe_stop["fix_action"] == "export_diag"

    # Legacy mappings unchanged.
    assert diagnose_failure("readback SHA-256 mismatch; wrote flash_failure_report.json")["code"] == "FLASH_SAFE_STOP"
    assert diagnose_failure("Unisoc BROM\nNo matching device found")["code"] == "DRIVER_MISSING_ALL_FLAG"
    assert diagnose_failure("Waiting for boot_diag\nConnection failed\nfind port failed")["code"] == "BROM_HANDSHAKE_FAILED"
    for d in (lock, unboot, stale, safe_stop):
        assert "刷后体检与受控回退" not in json.dumps(d, ensure_ascii=False)
