"""端口分离：用户页面独占 :80，管理界面（LuCI）走独立实例/端口。

本模块**不写死**任何部署取值：docroot 与端口都由调用方传入，verify 侧也只校验属性
（:80 无 CGI、docroot 不是管理界面的、另有一个带 CGI 的非 main 实例）。

覆盖：
  1. 生成的 uci 命令使用调用方给的值，且 :80 删掉 cgi_prefix
  2. 参数校验（相对路径 / 端口等于 80 / 越界）
  3. 校验失败自动回滚 /etc/config/uhttpd 并抛错
  4. 占位页只在没有 index.html 时写；已部署的页面不覆盖
  5. verify 的 openwrt_http_split：属性正确 → PASS；:80 仍有 CGI → FAIL；未配置 → NOT_TESTED
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SCRIPTS = REPO / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import provision_openwrt as po  # noqa: E402
from verify_e2e import evaluate_e2e_checks  # noqa: E402

ROOT = "/srv/user-page"
PORT = 9080


def _wire(monkeypatch: pytest.MonkeyPatch, *, home=ROOT, cgi="", lua="", admin_sections="",
          has_index=False, body="",
          stock_lua="/cgi-bin/luci=/usr/lib/lua/luci/sgi/uhttpd.lua", stock_cgi="/cgi-bin",
          stock_idx="cgi-bin/luci", admin_lua=None, admin_cgi=None, admin_idx=None,
          code_root="200", code_luci80="404", code_admin="403"):
    cmds: list[str] = []
    files: dict[str, bytes] = {}
    # 校验探针里 admin 实例的状态：默认假设"已正确搬过去"
    if admin_lua is None:
        admin_lua = stock_lua
    if admin_cgi is None:
        admin_cgi = stock_cgi
    if admin_idx is None:
        admin_idx = "cgi-bin/luci"

    def _ssh_run(_c, cmd, **_kw):
        cmds.append(cmd)
        if cmd.startswith("printf 'M_LUA="):
            return 0, (f"M_LUA={stock_lua}\nM_CGI={stock_cgi}\nM_IDX={stock_idx}\n"
                       f"A_LUA={admin_lua}\nA_CGI={admin_cgi}\nA_IDX={admin_idx}\n"), ""
        if cmd.startswith("printf 'HOME="):
            base = (f"HOME={home}\nCGI={cgi}\nLUA={lua}\nADMIN_PORT=0.0.0.0:{PORT}\n"
                    f"LISTEN_ADMIN=1\nLISTEN_80=1\n")
            if "ADMIN_CGI=" in cmd:
                base += (f"ADMIN_CGI={admin_cgi}\nADMIN_LUA={admin_lua}\nADMIN_ENTRY={admin_idx or 'cgi-bin/luci'}\n")
            if "CODE_ROOT=" in cmd:
                base += f"CODE_ROOT={code_root}\nCODE_ADMIN={code_luci80}\nCODE_ADMIN_AT={code_admin}\n"
            return 0, base, ""
        if "wget -q -O - http://127.0.0.1/" in cmd:
            return 0, body, ""
        if "echo HAS_INDEX" in cmd:
            return 0, ("HAS_INDEX" if has_index else "NO_INDEX"), ""
        return 0, "", ""

    monkeypatch.setattr(po, "ssh_run", _ssh_run)
    monkeypatch.setattr(po, "sftp_put_bytes", lambda _s, data, path, **k: files.setdefault(path, data))
    return cmds, files


def test_applies_split_with_caller_supplied_values(monkeypatch: pytest.MonkeyPatch) -> None:
    cmds, files = _wire(monkeypatch)
    res = po._ensure_http_split_ports(object(), object(), user_page_root=ROOT, admin_port=PORT)
    apply_cmd = next(c for c in cmds if "uci commit uhttpd" in c)
    assert f"uci set uhttpd.main.home='{ROOT}'" in apply_cmd
    assert "uci -q delete uhttpd.main.cgi_prefix" in apply_cmd
    assert f"listen_http='0.0.0.0:{PORT}'" in apply_cmd
    assert "uci set uhttpd.admin.home='/www'" in apply_cmd
    assert res["user_page"]["docroot"] == ROOT
    assert res["admin"]["port"] == PORT
    assert f"{ROOT}/index.html" in files


@pytest.mark.parametrize("root,port", [("relative/dir", PORT), (ROOT, 80), (ROOT, 0), (ROOT, 70000)])
def test_rejects_bad_arguments(monkeypatch: pytest.MonkeyPatch, root: str, port: int) -> None:
    _wire(monkeypatch)
    with pytest.raises(ValueError):
        po._ensure_http_split_ports(object(), object(), user_page_root=root, admin_port=port)


def test_does_not_overwrite_deployed_page(monkeypatch: pytest.MonkeyPatch) -> None:
    _cmds, files = _wire(monkeypatch, has_index=True)
    res = po._ensure_http_split_ports(object(), object(), user_page_root=ROOT, admin_port=PORT)
    assert res["user_page"]["placeholder_written"] is False
    assert f"{ROOT}/index.html" not in files


def test_failure_rolls_back_config(monkeypatch: pytest.MonkeyPatch) -> None:
    cmds, _files = _wire(monkeypatch, home="/www", cgi="/cgi-bin")
    with pytest.raises(RuntimeError, match="rolled back"):
        po._ensure_http_split_ports(object(), object(), user_page_root=ROOT, admin_port=PORT)
    assert any("cp -p /etc/config/uhttpd.pre-http-split /etc/config/uhttpd" in c for c in cmds)


def test_user_page_not_answerable_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    _wire(monkeypatch, code_root="000")
    with pytest.raises(RuntimeError, match=":80 root returned"):
        po._ensure_http_split_ports(object(), object(), user_page_root=ROOT, admin_port=PORT)


def test_admin_entry_point_still_reachable_on_80_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    """80 上 /cgi-bin/luci 若返回 200（例如 lua_prefix 没删干净）就必须判失败。"""
    _wire(monkeypatch, code_luci80="200")
    with pytest.raises(RuntimeError, match="must not be reachable"):
        po._ensure_http_split_ports(object(), object(), user_page_root=ROOT, admin_port=PORT)


def test_admin_port_unreachable_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    _wire(monkeypatch, code_admin="000")
    with pytest.raises(RuntimeError, match="admin UI unreachable"):
        po._ensure_http_split_ports(object(), object(), user_page_root=ROOT, admin_port=PORT)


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


def test_verify_passes_on_any_values_when_property_holds() -> None:
    for root, section in (("/srv/user-page", "admin"), ("/www-portal", "admin"), ("/data/page", "mgmt")):
        checks = _checks(dict(BASE, http_split={"main_home": root, "main_cgi": "", "admin_sections": section, "main_up": "1"}))
        assert checks["openwrt_http_split"]["status"] == "PASS", root
        assert root in checks["openwrt_http_split"]["detail"]


def test_verify_fails_when_cgi_still_on_user_port() -> None:
    checks = _checks(dict(BASE, http_split={"main_home": "/srv/user-page", "main_cgi": "/cgi-bin", "admin_sections": "admin", "main_up": "1"}))
    rec = checks["openwrt_http_split"]
    assert rec["status"] == "FAIL"
    assert "admin entry point" in rec["detail"] and "/cgi-bin" in rec["detail"]


def test_verify_fails_when_user_page_shares_admin_docroot() -> None:
    checks = _checks(dict(BASE, http_split={"main_home": "/www", "main_cgi": "", "admin_sections": "admin", "main_up": "1"}))
    assert checks["openwrt_http_split"]["status"] == "FAIL"


def test_verify_not_tested_without_split() -> None:
    checks = _checks(dict(BASE, http_split={"main_home": "/www", "main_cgi": "", "admin_sections": "", "main_up": "1"}))
    rec = checks["openwrt_http_split"]
    assert rec["status"] == "NOT_TESTED"
    assert "no split" in rec["detail"]


def test_verify_not_tested_without_probe_data() -> None:
    assert _checks(dict(BASE))["openwrt_http_split"]["status"] == "NOT_TESTED"


# ---------------------------------------------------------------- BSP 差异（lua_prefix）
def test_moves_lua_prefix_to_admin_and_removes_it_from_user_page(monkeypatch: pytest.MonkeyPatch) -> None:
    """这台 BSP 的 LuCI 走 lua_prefix（同时还带 cgi_prefix）：两个都必须从 :80 移走。"""
    cmds, _files = _wire(
        monkeypatch,
        stock_lua="/cgi-bin/luci=/usr/lib/lua/luci/sgi/uhttpd.lua",
        stock_cgi="/cgi-bin",
    )
    res = po._ensure_http_split_ports(object(), object(), user_page_root=ROOT, admin_port=PORT)
    apply_cmd = next(c for c in cmds if "uci commit uhttpd" in c)
    assert "uci -q delete uhttpd.main.lua_prefix || true" in apply_cmd
    assert "uci -q delete uhttpd.main.cgi_prefix || true" in apply_cmd
    assert "uci add_list uhttpd.admin.lua_prefix='/cgi-bin/luci=/usr/lib/lua/luci/sgi/uhttpd.lua'" in apply_cmd
    assert "uci set uhttpd.admin.cgi_prefix='/cgi-bin'" in apply_cmd
    assert "uci set uhttpd.admin.index_page='cgi-bin/luci'" in apply_cmd
    assert res["admin"]["entry"] == "lua_prefix"


def test_refuses_when_no_admin_entry_anywhere(monkeypatch: pytest.MonkeyPatch) -> None:
    """两个实例都找不到 LuCI 入口时拒绝动手——否则会把管理面彻底弄没（真机踩过）。"""
    cmds, _files = _wire(monkeypatch, stock_lua="", stock_cgi="")
    with pytest.raises(RuntimeError, match="cannot locate the admin UI entry point"):
        po._ensure_http_split_ports(object(), object(), user_page_root=ROOT, admin_port=PORT)
    assert not any("uci commit uhttpd" in c for c in cmds)


def test_rerun_picks_entry_from_admin_section(monkeypatch: pytest.MonkeyPatch) -> None:
    """第二次运行时 main 已被剥空、入口在 admin 上：必须从 admin 取，不能搬空。"""
    cmds, _files = _wire(
        monkeypatch,
        stock_lua="", stock_cgi="",            # main 已无入口（上一次已搬走）
        admin_lua="/cgi-bin/luci=/usr/lib/lua/luci/sgi/uhttpd.lua", admin_cgi="/cgi-bin",
    )
    res = po._ensure_http_split_ports(object(), object(), user_page_root=ROOT, admin_port=PORT)
    apply_cmd = next(c for c in cmds if "uci commit uhttpd" in c)
    assert "uci add_list uhttpd.admin.lua_prefix='/cgi-bin/luci=/usr/lib/lua/luci/sgi/uhttpd.lua'" in apply_cmd
    assert res["verified"] is True


def test_fails_when_admin_instance_lost_its_entry(monkeypatch: pytest.MonkeyPatch) -> None:
    """校验必须发现 admin 实例没有 cgi/lua（真机上曾出现只有 -I index.html 的坏状态）。"""
    _wire(monkeypatch, admin_lua="", admin_cgi="")
    with pytest.raises(RuntimeError, match="admin UI would be unreachable"):
        po._ensure_http_split_ports(object(), object(), user_page_root=ROOT, admin_port=PORT)


def test_verify_fails_when_lua_prefix_still_on_user_port() -> None:
    checks = _checks(dict(BASE, http_split={
        "main_home": "/www-portal", "main_cgi": "", "main_lua": "/cgi-bin/luci=/usr/lib/lua/luci/sgi/uhttpd.lua",
        "admin_sections": "", "main_up": "1"}))
    rec = checks["openwrt_http_split"]
    assert rec["status"] == "FAIL"
    assert "lua" in rec["detail"].lower() or "admin entry point" in rec["detail"]


def test_verify_passes_when_admin_uses_lua_prefix() -> None:
    checks = _checks(dict(BASE, http_split={
        "main_home": "/www-portal", "main_cgi": "", "main_lua": "",
        "admin_sections": "admin", "main_up": "1"}))
    assert checks["openwrt_http_split"]["status"] == "PASS"


def test_preserves_ipv6_listener(monkeypatch: pytest.MonkeyPatch) -> None:
    """stock 是双栈（0.0.0.0:80 + [::]:80），拆分后不能把 IPv6 弄丢。"""
    cmds: list[str] = []

    def _ssh_run(_c, cmd, **_kw):
        cmds.append(cmd)
        if cmd.startswith("printf 'M_LUA="):
            return 0, (f"M_LUA=/cgi-bin/luci=/usr/lib/lua/luci/sgi/uhttpd.lua\nM_CGI=/cgi-bin\nM_IDX=cgi-bin/luci\n"
                       f"A_LUA=\nA_CGI=\nA_IDX=\nM_V6=1\n"), ""
        if cmd.startswith("printf 'HOME="):
            return 0, ("HOME=/srv/user-page\nCGI=\nLUA=\nADMIN_PORT=0.0.0.0:9080\n"
                       "ADMIN_CGI=/cgi-bin\nADMIN_LUA=\nADMIN_ENTRY=cgi-bin/luci\n"
                       "LISTEN_ADMIN=1\nLISTEN_80=1\nCODE_ROOT=200\nCODE_ADMIN=404\nCODE_ADMIN_AT=403\n"), ""
        if "echo HAS_INDEX" in cmd:
            return 0, "HAS_INDEX", ""
        return 0, "", ""

    monkeypatch.setattr(po, "ssh_run", _ssh_run)
    monkeypatch.setattr(po, "sftp_put_bytes", lambda *a, **k: None)
    po._ensure_http_split_ports(object(), object(), user_page_root=ROOT, admin_port=PORT)
    apply_cmd = next(c for c in cmds if "uci commit uhttpd" in c)
    assert "uci add_list uhttpd.main.listen_http=\'0.0.0.0:80\'" in apply_cmd
    assert "uci add_list uhttpd.main.listen_http=\'[::]:80\'" in apply_cmd
