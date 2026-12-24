"""端口分离：用户页面占 :80 根路径，LuCI 单独端口（默认 8088）。

覆盖：
  1. 生成的 uci 命令把 :80 的 docroot 指到用户页面目录，并**删掉** cgi_prefix
  2. LuCI 实例带 cgi_prefix / index_page / rfc1918，端口可配
  3. 校验失败时自动回滚 /etc/config/uhttpd 并抛错
  4. 校验通过时返回结构里两个端口/docroot 都对
  5. verify 的 openwrt_http_split 检查：正确 → PASS；80 还有 cgi → FAIL；没配置 → NOT_TESTED
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SCRIPTS = REPO / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import provision_openwrt as po  # noqa: E402
from verify_e2e import evaluate_e2e_checks  # noqa: E402


def _wire(monkeypatch: pytest.MonkeyPatch, *, home="/www-portal", cgi="", admin_listen="0.0.0.0:8088",
          admin_up="1", user_up="1", body='<body data-f50pro-user-page="1">'):
    cmds: list[str] = []
    files: dict[str, bytes] = {}

    def _ssh_run(_c, cmd, **_kw):
        cmds.append(cmd)
        if cmd.startswith("printf 'HOME="):
            return 0, (f"HOME={home}\nCGI={cgi}\nADMIN_PORT={admin_listen}\n"
                       f"LISTEN_ADMIN={admin_up}\nLISTEN_80={user_up}\n"), ""
        if "wget -q -O - http://127.0.0.1/" in cmd:
            return 0, body, ""
        if "echo HAS_INDEX" in cmd:
            return 0, "NO_INDEX", ""
        return 0, "", ""

    def _put(_sftp, data, remote_path, *, mode=0o644):
        files[remote_path] = data

    monkeypatch.setattr(po, "ssh_run", _ssh_run)
    monkeypatch.setattr(po, "sftp_put_bytes", _put)
    return cmds, files


def test_applies_split_with_separate_docroots(monkeypatch: pytest.MonkeyPatch) -> None:
    cmds, files = _wire(monkeypatch)
    res = po._ensure_http_split_ports(object(), object())
    apply_cmd = next(c for c in cmds if "uci commit uhttpd" in c)
    assert "uci set uhttpd.main.home='/www-portal'" in apply_cmd
    assert "uci -q delete uhttpd.main.cgi_prefix" in apply_cmd
    assert "uci set uhttpd.admin.cgi_prefix='/cgi-bin'" in apply_cmd
    assert "uci set uhttpd.admin.home='/www'" in apply_cmd
    assert "uci set uhttpd.admin.index_page='cgi-bin/luci'" in apply_cmd
    assert "uci set uhttpd.admin.rfc1918='1'" in apply_cmd
    assert "listen_http='0.0.0.0:8088'" in apply_cmd
    assert "/etc/init.d/uhttpd restart" in apply_cmd
    assert res["user_page"]["docroot"] == "/www-portal"
    assert res["admin"]["port"] == 8088
    assert res["verified"] is True
    assert "/www-portal/index.html" in files, "a placeholder page must exist so :80 is not empty"


def test_admin_port_is_configurable(monkeypatch: pytest.MonkeyPatch) -> None:
    cmds, _files = _wire(monkeypatch, admin_listen="0.0.0.0:9000", admin_up="1")
    res = po._ensure_http_split_ports(object(), object(), admin_port=9000)
    apply_cmd = next(c for c in cmds if "uci commit uhttpd" in c)
    assert "listen_http='0.0.0.0:9000'" in apply_cmd
    assert res["admin"]["port"] == 9000


def test_does_not_overwrite_deployed_user_page(monkeypatch: pytest.MonkeyPatch) -> None:
    cmds: list[str] = []
    files: dict[str, bytes] = {}

    def _ssh_run(_c, cmd, **_kw):
        cmds.append(cmd)
        if cmd.startswith("printf 'HOME="):
            return 0, "HOME=/www-portal\nCGI=\nADMIN_PORT=0.0.0.0:8088\nLISTEN_ADMIN=1\nLISTEN_80=1\n", ""
        if "wget -q -O - http://127.0.0.1/" in cmd:
            return 0, '<body data-f50pro-user-page="1">real page', ""
        if "echo HAS_INDEX" in cmd:
            return 0, "HAS_INDEX", ""
        return 0, "", ""

    monkeypatch.setattr(po, "ssh_run", _ssh_run)
    monkeypatch.setattr(po, "sftp_put_bytes", lambda *a, **k: files.setdefault("x", b""))
    res = po._ensure_http_split_ports(object(), object())
    assert res["user_page"]["placeholder_written"] is False
    assert "/www-portal/index.html" not in files


def test_failure_rolls_back_config(monkeypatch: pytest.MonkeyPatch) -> None:
    cmds, _files = _wire(monkeypatch, home="/www", cgi="/cgi-bin")  # 没生效的状态
    with pytest.raises(RuntimeError, match="rolled back"):
        po._ensure_http_split_ports(object(), object())
    assert any("cp -p /etc/config/uhttpd.pre-http-split /etc/config/uhttpd" in c for c in cmds), \
        "a failed split must restore the pre-split uhttpd config"


def test_missing_user_page_marker_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    _wire(monkeypatch, body="<html>luci</html>")
    with pytest.raises(RuntimeError, match="user page"):
        po._ensure_http_split_ports(object(), object())


# ---------------------------------------------------------------- verify 侧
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


BASE = {"reachable": True, "model": "f50pro", "slot_suffix": "_b", "luci_http_status": 200}


def test_verify_passes_when_split_is_correct() -> None:
    checks = _checks(dict(BASE, http_split={"user_root": "/www-portal", "user_cgi": "", "admin_listen": "0.0.0.0:8088", "admin_up": "1", "user_up": "1"}))
    rec = checks["openwrt_http_split"]
    assert rec["status"] == "PASS"
    assert "8088" in rec["detail"]


def test_verify_fails_when_cgi_still_on_80() -> None:
    checks = _checks(dict(BASE, http_split={"user_root": "/www", "user_cgi": "/cgi-bin", "admin_listen": "0.0.0.0:8088", "admin_up": "1", "user_up": "1"}))
    rec = checks["openwrt_http_split"]
    assert rec["status"] == "FAIL"
    assert "cgi_prefix" in rec["detail"]


def test_verify_fails_when_admin_port_not_listening() -> None:
    checks = _checks(dict(BASE, http_split={"user_root": "/www-portal", "user_cgi": "", "admin_listen": "0.0.0.0:8088", "admin_up": "0", "user_up": "1"}))
    assert checks["openwrt_http_split"]["status"] == "FAIL"


def test_verify_not_tested_without_probe_data() -> None:
    checks = _checks(dict(BASE))
    assert checks["openwrt_http_split"]["status"] == "NOT_TESTED"
