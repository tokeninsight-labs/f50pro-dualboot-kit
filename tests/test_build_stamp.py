"""Device build-stamp: 记录"这台机器是哪个 kit 版本刷出来的"。

覆盖：
  1. render_build_stamp 的键序与格式稳定（设备侧就是逐行 KEY=value）
  2. evaluate_e2e_checks 的 openwrt_build_stamp 三种结论（有 stamp / 无 stamp / 未测槽位）
  3. provision 结果字典里带 build_stamp 字段
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SCRIPTS = REPO / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from provision_openwrt import BUILD_STAMP_PATH, render_build_stamp  # noqa: E402
import provision_openwrt as po  # noqa: E402
from verify_e2e import evaluate_e2e_checks  # noqa: E402


def test_render_build_stamp_is_stable_and_ordered() -> None:
    text = render_build_stamp(
        {
            "PROVISIONED_AT": "2026-12-24T13:49:00Z",
            "KIT_COMMIT": "f9eb666",
            "STAMP_VERSION": "1",
            "PROFILE": "3-dual-full",
            "PLAN_SHA256": "abc123",
            "KIT_REF": "integration",
            "KIT_DESCRIBE": "v1.4.0-2-gc14d666",
        }
    )
    assert text.splitlines() == [
        "STAMP_VERSION=1",
        "KIT_COMMIT=f9eb666",
        "KIT_REF=integration",
        "KIT_DESCRIBE=v1.4.0-2-gc14d666",
        "PROFILE=3-dual-full",
        "PLAN_SHA256=abc123",
        "PROVISIONED_AT=2026-12-24T13:49:00Z",
    ]
    assert text.endswith("\n")


def test_render_build_stamp_keeps_unknown_keys_sorted_last() -> None:
    text = render_build_stamp({"STAMP_VERSION": "1", "ZZZ": "1", "AAA": "2"})
    assert text.splitlines() == ["STAMP_VERSION=1", "AAA=2", "ZZZ=1"]


def test_stamp_path_is_under_etc_f50pro() -> None:
    assert BUILD_STAMP_PATH == "/etc/f50pro/build-stamp"


def _checks(openwrt: dict) -> dict:
    rep = evaluate_e2e_checks(
        profile_id="3-dual-full",
        host_routes={"usb_default_route_leak": False},
        openwrt=openwrt,
        android={},
        expected_active_os="openwrt",
        expected_openwrt_slot="_b",
        expected_android_slot="_a",
    )
    return rep["checks"]


def test_build_stamp_pass_reports_commit_and_plan() -> None:
    checks = _checks(
        {
            "reachable": True,
            "model": "f50pro",
            "slot_suffix": "_b",
            "luci_http_status": 200,
            "build_stamp": {
                "KIT_COMMIT": "f9eb666",
                "KIT_REF": "integration",
                "PLAN_SHA256": "0123456789abcdef",
                "PROVISIONED_AT": "2026-12-24T13:49:00Z",
            },
        }
    )
    rec = checks["openwrt_build_stamp"]
    assert rec["status"] == "PASS"
    assert "kit_commit=f9eb666" in rec["detail"]
    assert "ref=integration" in rec["detail"]


def test_missing_build_stamp_is_reported_as_not_tested() -> None:
    checks = _checks(
        {
            "reachable": True,
            "model": "f50pro",
            "slot_suffix": "_b",
            "luci_http_status": 200,
            "build_stamp": {},
        }
    )
    rec = checks["openwrt_build_stamp"]
    assert rec["status"] == "NOT_TESTED"
    assert BUILD_STAMP_PATH in rec["detail"]


def test_build_stamp_is_not_tested_when_android_is_booted() -> None:
    rep = evaluate_e2e_checks(
        profile_id="3-dual-full",
        host_routes={"usb_default_route_leak": False},
        openwrt={},
        android={"reachable": True, "slot_suffix": "_a", "su_id": "0", "ports": ":2333 :1146"},
        expected_active_os="android",
        expected_openwrt_slot="_b",
        expected_android_slot="_a",
    )
    assert rep["checks"]["openwrt_build_stamp"]["status"] == "NOT_TESTED"


def test_build_stamp_not_applicable_without_openwrt_profile() -> None:
    rep = evaluate_e2e_checks(
        profile_id="1-android-ufi",
        host_routes={"usb_default_route_leak": False},
        openwrt={},
        android={},
        expected_active_os="android",
    )
    assert rep["checks"]["openwrt_build_stamp"]["status"] == "NOT_APPLICABLE"


def _stamp_env(monkeypatch: pytest.MonkeyPatch, readback) -> list[bytes]:
    """Wire ssh_run/sftp_put_bytes so the stamp upload is observable without a device."""
    written: list[bytes] = []

    def _ssh_run(_client, cmd, **_kw):
        if cmd.startswith("cat "):
            return 0, readback(written), ""
        return 0, "", ""

    def _put(_sftp, data, remote_path, *, mode=0o644):
        assert remote_path == BUILD_STAMP_PATH
        assert mode == 0o644
        written.append(data)

    monkeypatch.setattr(po, "ssh_run", _ssh_run)
    monkeypatch.setattr(po, "sftp_put_bytes", _put)
    return written


def test_ensure_build_stamp_verifies_identical_read_back(monkeypatch: pytest.MonkeyPatch) -> None:
    written = _stamp_env(monkeypatch, lambda w: w[0].decode("utf-8") if w else "")
    res = po._ensure_build_stamp(object(), object(), profile_id="3-dual-full")
    assert res["read_back_verified"] is True
    assert res["fields"]["PROFILE"] == "3-dual-full"
    assert res["fields"]["STAMP_VERSION"] == "1"
    assert "KIT_COMMIT=" in written[0].decode("utf-8")


def test_ensure_build_stamp_tolerates_empty_read_back(monkeypatch: pytest.MonkeyPatch) -> None:
    _stamp_env(monkeypatch, lambda _w: "")
    res = po._ensure_build_stamp(object(), object(), profile_id="3-dual-full")
    assert res["read_back_verified"] is False
    assert "not confirmed" in res["note"]


def test_ensure_build_stamp_rejects_clobbered_content(monkeypatch: pytest.MonkeyPatch) -> None:
    _stamp_env(monkeypatch, lambda _w: "KIT_COMMIT=deadbeef\n")
    with pytest.raises(RuntimeError, match="read-back mismatch"):
        po._ensure_build_stamp(object(), object(), profile_id="3-dual-full")


def test_ensure_build_stamp_records_plan_sha(monkeypatch: pytest.MonkeyPatch) -> None:
    _stamp_env(monkeypatch, lambda w: w[0].decode("utf-8") if w else "")
    res = po._ensure_build_stamp(object(), object(), profile_id="3-dual-full", plan_obj={"plan_version": 3})
    assert len(res["fields"]["PLAN_SHA256"]) == 64


def test_local_build_info_uses_safe_directory(monkeypatch: pytest.MonkeyPatch) -> None:
    """provision 以 root 运行时，git 需要 safe.directory 才肯读仓库（否则 stamp 写成 unknown）。"""
    import subprocess as sp

    seen: list[list[str]] = []

    class _R:
        returncode = 0
        stdout = "abc123\n"

    def _run(argv, **kw):
        seen.append(list(argv))
        return _R()

    monkeypatch.setattr(sp, "run", _run)
    info = po._local_kit_build_info()
    assert info["commit"] == "abc123"
    assert any(a.startswith("safe.directory=") for a in seen[0])
