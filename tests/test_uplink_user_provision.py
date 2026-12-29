"""设备侧后端（f50pro-uplink / f50pro-sim + ACL）的接线：

覆盖：
  1. _ensure_uplink_user 上传全部资产并落到正确路径/权限
  2. 安装前先过 sh -n（busybox ash 语法闸门）
  3. 账号密码只出现在 install.sh 调用里，不出现在返回值（不落日志）
  4. rpcd 未注册 → 报错（不能"装完就算成功"）
  5. verify 的三个新检查项：uplink / sim_ubus / acl
"""

from __future__ import annotations

import base64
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

ASSET_DIR = REPO / "assets" / "openwrt-patch" / "uplink-user"


class _FakeSFTP:
    def __init__(self) -> None:
        self.files: dict[str, tuple[bytes, int]] = {}

    def put(self, data: bytes, remote_path: str, *, mode: int) -> None:
        self.files[remote_path] = (data, mode)


def _wire(monkeypatch: pytest.MonkeyPatch, *, ubus_ok: bool, status_payload: dict | None = None):
    cmds: list[str] = []
    sftp = _FakeSFTP()

    def _put(_sftp, data, remote_path, *, mode=0o644):
        sftp.put(data, remote_path, mode=mode)

    def _ssh_run(_client, cmd, **_kw):
        cmds.append(cmd)
        if "echo UPLINK_UBUS_OK" in cmd or "UPLINK_UBUS_MISSING" in cmd:
            return 0, ("UPLINK_UBUS_OK\n" if ubus_ok else "UPLINK_UBUS_MISSING\n"), ""
        if "ubus call f50pro-uplink status" in cmd:
            return 0, json.dumps(status_payload or {"ok": 1, "enabled": False, "state": "down"}), ""
        if "ubus call f50pro-sim status" in cmd:
            return 0, json.dumps({"ok": 1, "supported": False, "reason": "method_unknown"}), ""
        return 0, "", ""

    monkeypatch.setattr(po, "sftp_put_bytes", _put)
    monkeypatch.setattr(po, "ssh_run", _ssh_run)
    return cmds, sftp


def test_uploads_every_asset_with_expected_path_and_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    cmds, sftp = _wire(monkeypatch, ubus_ok=True)
    res = po._ensure_uplink_user(object(), object(), user_password="s3cret")
    assert res["installed"] is True
    expected = {local: (remote, mode) for local, remote, mode in po.UPLINK_USER_FILES}
    assert len(expected) == len(po.UPLINK_USER_FILES), "落点表应与 UPLINK_USER_FILES 一致"
    for _local, (remote, mode) in expected.items():
        assert remote in sftp.files, remote
        assert sftp.files[remote][1] == mode
        assert sftp.files[remote][0] == (ASSET_DIR / _local).read_bytes().replace(b"\r\n", b"\n")


def test_syntax_gate_runs_before_install(monkeypatch: pytest.MonkeyPatch) -> None:
    cmds, _sftp = _wire(monkeypatch, ubus_ok=True)
    po._ensure_uplink_user(object(), object(), user_password="s3cret")
    syntax_idx = next(i for i, c in enumerate(cmds) if "sh -n /usr/libexec/f50pro-uplink.sh" in c)
    install_idx = next(i for i, c in enumerate(cmds) if "sh install.sh" in c)
    assert syntax_idx < install_idx, "asset syntax must be checked before the installer runs"


def test_install_passes_password_and_cleans_stage(monkeypatch: pytest.MonkeyPatch) -> None:
    cmds, _sftp = _wire(monkeypatch, ubus_ok=True)
    res = po._ensure_uplink_user(object(), object(), user_password="s3cret")
    install_cmd = next(c for c in cmds if "sh install.sh" in c)
    assert "--user-password 's3cret'" in install_cmd
    assert "--user-name 'user'" in install_cmd
    assert any(c.startswith("rm -rf /tmp/f50pro-uplink-user") for c in cmds), "stage dir must be removed"
    assert "s3cret" not in json.dumps(res), "password must never be echoed back in the result"


def test_without_password_services_still_install_but_account_is_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    cmds, _sftp = _wire(monkeypatch, ubus_ok=True)
    res = po._ensure_uplink_user(object(), object(), user_password=None)
    install_cmd = next(c for c in cmds if "sh install.sh" in c)
    assert "--user-password" not in install_cmd
    assert res["user_account"] == "skipped_no_password"


def test_missing_ubus_registration_is_fatal(monkeypatch: pytest.MonkeyPatch) -> None:
    _wire(monkeypatch, ubus_ok=False)
    with pytest.raises(RuntimeError, match="did not register with rpcd"):
        po._ensure_uplink_user(object(), object(), user_password="s3cret")


def test_status_is_collected_for_both_services(monkeypatch: pytest.MonkeyPatch) -> None:
    _wire(monkeypatch, ubus_ok=True)
    res = po._ensure_uplink_user(object(), object(), user_password="s3cret")
    assert res["status"]["f50pro-uplink"]["state"] == "down"
    assert res["status"]["f50pro-sim"]["supported"] is False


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


GOOD_ACL = (ASSET_DIR / "f50pro-user.acl.json").read_text(encoding="utf-8")

BASE = {"reachable": True, "model": "f50pro", "slot_suffix": "_b", "luci_http_status": 200}


def test_backend_checks_pass_on_provisioned_unit() -> None:
    checks = _checks(
        dict(
            BASE,
            user_backend={
                "uplink_obj": "f50pro-uplink",
                "sim_obj": "f50pro-sim",
                "uplink_status": json.dumps({"ok": 1, "enabled": False, "state": "down"}),
                "sim_status": json.dumps({"ok": 1, "supported": False, "reason": "method_unknown"}),
                "uplink_dir": "1",
                "acl": GOOD_ACL,
            },
        )
    )
    assert checks["openwrt_uplink_ubus"]["status"] == "PASS"
    assert "state=down" in checks["openwrt_uplink_ubus"]["detail"]
    assert checks["openwrt_sim_ubus"]["status"] == "PASS"
    assert "supported=False" in checks["openwrt_sim_ubus"]["detail"]
    assert checks["openwrt_uplink_acl"]["status"] == "PASS"


def test_expected_backend_but_not_registered_fails() -> None:
    checks = _checks(dict(BASE, user_backend={"uplink_dir": "1", "uplink_obj": "", "sim_obj": ""}))
    assert checks["openwrt_uplink_ubus"]["status"] == "FAIL"
    assert checks["openwrt_sim_ubus"]["status"] == "FAIL"


def test_unit_without_backend_is_not_tested() -> None:
    checks = _checks(dict(BASE, user_backend={"uplink_dir": "0", "uplink_obj": "", "sim_obj": ""}))
    assert checks["openwrt_uplink_ubus"]["status"] == "NOT_TESTED"
    assert checks["openwrt_sim_ubus"]["status"] == "NOT_TESTED"
    assert checks["openwrt_uplink_acl"]["status"] == "NOT_TESTED"


def test_over_granting_acl_fails() -> None:
    bad = json.dumps({"f50pro-user": {"read": {"ubus": {"openclash": ["status"]}}, "write": {"uci": ["wireless"]}}})
    checks = _checks(dict(BASE, user_backend={"uplink_dir": "1", "uplink_obj": "f50pro-uplink", "sim_obj": "f50pro-sim", "acl": bad}))
    assert checks["openwrt_uplink_acl"]["status"] == "FAIL"
    assert "forbidden" in checks["openwrt_uplink_acl"]["detail"]


def test_acl_that_allows_network_write_fails() -> None:
    bad = json.loads(GOOD_ACL)
    bad["f50pro-user"]["write"]["uci"] = ["wireless", "network"]
    checks = _checks(dict(BASE, user_backend={"uplink_dir": "1", "uplink_obj": "f50pro-uplink", "sim_obj": "f50pro-sim", "acl": json.dumps(bad)}))
    assert checks["openwrt_uplink_acl"]["status"] == "FAIL"
    assert "write.uci" in checks["openwrt_uplink_acl"]["detail"]


@pytest.mark.parametrize("methods", [["set"], ["set", "commit", "apply"]])
def test_acl_matches_installed_methods(methods) -> None:
    acl = json.loads(GOOD_ACL)
    acl["f50pro-user"]["write"]["ubus"]["uci"] = methods
    checks = _checks(dict(BASE, user_backend={"uplink_dir": "1", "acl": json.dumps(acl)}))
    assert checks["openwrt_uplink_acl"]["status"] == "FAIL"


def test_installer_sets_rpcd_password_pointer() -> None:
    """rpcd login 段缺 password 指针时，user 登录会一律 Permission denied（真机踩过）。"""
    text = (ASSET_DIR / "install.sh").read_text(encoding="utf-8")
    assert 'rpcd.${USER_NAME}_acl.password=\\$p\\$${USER_NAME}' in text
    assert 'uci set "rpcd.${USER_NAME}_acl.username=${USER_NAME}"' in text


# ---------------------------------------------------------------- L2TP 依赖（本地 apk extract）
def test_l2tp_deps_skip_when_already_present(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls: list[str] = []

    def _ssh_run(_c, cmd, **_k):
        calls.append(cmd)
        return 0, "L2TP_DEPS_OK=1\n", ""

    monkeypatch.setattr(po, "ssh_run", _ssh_run)
    res = po._ensure_l2tp_deps(object(), object(), pkg_dir=tmp_path)
    assert res == {"installed": False, "already_present": True}
    assert not any("apk extract" in c for c in calls)


def test_l2tp_deps_skips_without_pkg_dir(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(po, "ssh_run", lambda *_a, **_k: (0, "L2TP_DEPS_OK=0\n", ""))
    res = po._ensure_l2tp_deps(object(), object(), pkg_dir=None)
    assert res["installed"] is False and res["skipped"] == "no_l2tp_pkg_dir"


def test_l2tp_deps_installs_via_apk_extract(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    (tmp_path / "xl2tpd-1.3.18-r2.apk").write_bytes(b"PKG-XL2TPD")
    (tmp_path / "ppp-mod-pppol2tp-2.5.2-r5.apk").write_bytes(b"PKG-PPPOL2TP")
    state = {"present": False}
    calls: list[str] = []
    put: list[tuple[str, bytes]] = []

    def _ssh_run(_c, cmd, **_k):
        calls.append(cmd)
        if "L2TP_DEPS_OK" in cmd:
            return 0, f"L2TP_DEPS_OK={1 if state['present'] else 0}\n", ""
        if "apk extract" in cmd:
            state["present"] = True
        return 0, "", ""

    monkeypatch.setattr(po, "ssh_run", _ssh_run)
    monkeypatch.setattr(po, "sftp_put_bytes", lambda _s, data, remote, **k: put.append((remote, data)))
    res = po._ensure_l2tp_deps(object(), object(), pkg_dir=tmp_path)
    assert res["installed"] is True
    assert {p for p, _ in put} == {"/tmp/xl2tpd-1.3.18-r2.apk", "/tmp/ppp-mod-pppol2tp-2.5.2-r5.apk"}
    extract = next(c for c in calls if "apk extract" in c)
    assert "--allow-untrusted" in extract and "cd /" in extract


def test_l2tp_deps_missing_files_raise(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(po, "ssh_run", lambda *_a, **_k: (0, "L2TP_DEPS_OK=0\n", ""))
    with pytest.raises(FileNotFoundError, match="L2TP packages not found"):
        po._ensure_l2tp_deps(object(), object(), pkg_dir=tmp_path)


def test_strongswan_deps_install_from_bundle(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    bundle = tmp_path / "strongswan"
    bundle.mkdir()
    (bundle / "strongswan-swanctl-test.apk").write_bytes(b"PKG-SWANCTL")
    (bundle / "strongswan-charon-test.apk").write_bytes(b"PKG-CHARON")
    state = {"present": False}
    calls: list[str] = []
    put: list[str] = []

    def _ssh_run(_c, cmd, **_k):
        calls.append(cmd)
        if "STRONGSWAN_DEPS_OK" in cmd:
            return 0, f"STRONGSWAN_DEPS_OK={1 if state['present'] else 0}\n", ""
        if "apk extract" in cmd:
            state["present"] = True
        return 0, "", ""

    monkeypatch.setattr(po, "ssh_run", _ssh_run)
    monkeypatch.setattr(po, "sftp_put_bytes", lambda _s, _data, remote, **_k: put.append(remote))
    res = po._ensure_strongswan_deps(object(), object(), pkg_dir=tmp_path)
    assert res["installed"] is True
    assert set(put) == {"/tmp/strongswan-swanctl-test.apk", "/tmp/strongswan-charon-test.apk"}
    assert "--allow-untrusted" in next(c for c in calls if "apk extract" in c)


def test_strongswan_deps_skips_without_bundle(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(po, "ssh_run", lambda *_a, **_k: (0, "STRONGSWAN_DEPS_OK=0\n", ""))
    res = po._ensure_strongswan_deps(object(), object(), pkg_dir=tmp_path)
    assert res == {"installed": False, "skipped": "no_strongswan_pkg_dir"}


# ---------------------------------------------------------------- cfgpull 接线（device.key/conf/基线）
def test_cfgpull_setup_skips_without_url_or_device(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(po, "ssh_run", lambda *_a, **_k: (0, "", ""))
    monkeypatch.setattr(po, "sftp_put_bytes", lambda *_a, **_k: None)
    res = po._ensure_cfgpull_setup(object(), object())
    assert res["installed"] is False
    assert "nothing_to_do" in res["skipped"], "一个参数都没给时必须什么都不做"

    # 只给了密钥、没给 URL：应明确报告缺 URL（而不是静默）
    kf = tmp_path / "k"
    kf.write_text("c" * 64, encoding="utf-8")
    res2 = po._ensure_cfgpull_setup(object(), object(), device_key_file=kf)
    assert "no_cfg_url_or_device_code" in res2["skipped"]


def test_cfgpull_setup_writes_conf_and_key(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    puts: dict[str, bytes] = {}
    monkeypatch.setattr(po, "sftp_put_bytes", lambda _s, data, path, **k: puts.__setitem__(path, data))
    monkeypatch.setattr(po, "ssh_run", lambda *_a, **_k: (0, "", ""))
    keyf = tmp_path / "device.key"
    keyf.write_text("a" * 64 + "\n", encoding="utf-8")
    public = tmp_path / "public"
    public.write_bytes(b"untrusted comment: test\n" + base64.b64encode(b"Ed" + bytes(40)) + b"\n")
    res = po._ensure_cfgpull_setup(
        object(), object(), pubkey_file=public, device_code="SIM00001", cfg_url="https://admin.example.com",
        device_key_file=keyf, interval=600,
    )
    assert res["installed"] is True
    conf = puts["/etc/f50pro/uplink/cfgpull.conf"].decode()
    assert "CFGPULL_URL=" in conf and "admin.example.com" in conf
    assert "CFGPULL_DEVICE_ID=" in conf and "SIM00001" in conf
    assert puts["/etc/f50pro/uplink/pubkey.usign"] == public.read_bytes()
    assert "CFGPULL_ALLOW_UNSIGNED=0" in conf
    assert "CFGPULL_INTERVAL=600" in conf
    assert puts["/etc/f50pro/uplink/device.key"].decode().strip() == "a" * 64


def test_cfgpull_origins():
    primary = 'https://one.example.test'
    conf = po.cfgpull_conf('SIM-1', primary, ('https://ONE.example.test:443', primary)).decode()
    assert conf.splitlines()[:3] == [f"{name}='{primary}'" for name in (
        'CFGPULL_URL', 'CFGPULL_BACKUP_URL_1', 'CFGPULL_BACKUP_URL_2')]
    assert 'BACKUP' not in po.cfgpull_conf('SIM-1', primary).decode()
    for value in ('', 'http://two.test', 'https://u:p@host', 'https://host/v1', 'https://host:65536',
                  'https://a..b', 'https://-host', 'https://host?x', 'https://host#x', 'https://host\nx=1'):
        with pytest.raises(ValueError):
            po.cfgpull_conf('sim', primary, (value,))
    for code, url, backups in [('', primary, (primary,)), ('sim', '', (primary,)),
                               ('sim', primary, (primary,) * 3), ('../sim', primary, ())]:
        with pytest.raises(ValueError):
            po.cfgpull_conf(code, url, backups)


def test_cfgpull_rejects_raw_public_key_before_writes(tmp_path: Path) -> None:
    public = tmp_path / "public"
    public.write_bytes(base64.b64encode(bytes(32)))
    with pytest.raises(ValueError, match="usign"):
        po._ensure_cfgpull_setup(object(), object(), device_code="sim", cfg_url="https://example.test", pubkey_file=public)


def test_cfgpull_setup_rejects_bad_device_key(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(po, "sftp_put_bytes", lambda *_a, **_k: None)
    monkeypatch.setattr(po, "ssh_run", lambda *_a, **_k: (0, "", ""))
    keyf = tmp_path / "device.key"
    keyf.write_text("not-a-hex-key\n", encoding="utf-8")
    with pytest.raises(ValueError, match="64 hex"):
        po._ensure_cfgpull_setup(
            object(), object(), device_code="X", cfg_url="https://a", device_key_file=keyf,
        )


def test_cfgpull_setup_seeds_geodata_and_whitelist(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    puts: dict[str, bytes] = {}
    monkeypatch.setattr(po, "sftp_put_bytes", lambda _s, data, path, **k: puts.__setitem__(path, data))
    monkeypatch.setattr(po, "ssh_run", lambda *_a, **_k: (0, "", ""))
    gd = tmp_path / "geodata"; gd.mkdir()
    (gd / "GeoSite.dat").write_bytes(b"GEO")
    (gd / "Country.mmdb").write_bytes(b"MMDB")
    wl = tmp_path / "uplink-allow.yaml"; wl.write_text("payload:\n  - '+.google.com'\n", encoding="utf-8")
    keyf = tmp_path / "k"; keyf.write_text("b" * 64, encoding="utf-8")
    res = po._ensure_cfgpull_setup(
        object(), object(), device_code="X", cfg_url="https://a", device_key_file=keyf,
        geodata_dir=gd, base_whitelist_file=wl,
    )
    assert res["geodata"] == ["GeoSite.dat", "Country.mmdb"]
    assert puts["/etc/f50pro/uplink/mihomo/GeoSite.dat"] == b"GEO"
    assert "/etc/f50pro/uplink/mihomo/ruleset/uplink-allow.yaml" in puts
    assert '"source": "provision-base"' in puts["/etc/f50pro/uplink/versions.json"].decode()


def test_provision_cli_forwards_cfgpull_options(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import kit

    options = {
        "device_code": "sim", "cfg_url": "https://example.test", "cfg_interval": 600,
        "cfg_device_key_file": tmp_path / "device.key", "cfg_pubkey_file": tmp_path / "public key",
        "geodata_dir": tmp_path / "geo", "base_whitelist_file": tmp_path / "allow.yaml",
    }
    passed = {}
    monkeypatch.setattr(kit, "assert_preflight_ready", lambda **kw: None)
    monkeypatch.setattr(kit, "provision_openwrt", lambda **kw: passed.update(kw) or {})
    argv = ["provision-openwrt", "--profile", "3-dual-full", "--plan", str(tmp_path / "plan")]
    for name, value in options.items():
        argv.extend(["--" + name.replace("_", "-"), str(value)])
    backups = ('https://backup.example.test', 'https://secondary.example.test')
    for url in backups:
        argv.extend(['--cfg-backup-url', url])
    from io import StringIO
    monkeypatch.setattr("sys.stdin", StringIO('{"root_password":"fixture-a","user_account_password":"fixture-b"}'))
    assert kit.main(argv + ["--secrets-stdin"]) == 0
    assert passed["root_password"] == "fixture-a"
    assert passed["user_account_password"] == "fixture-b"
    assert passed['cfg_backup_urls'] == backups
    assert {name: passed[name] for name in options} == options


def test_standalone_bundle_and_install(monkeypatch, tmp_path):
    import gzip
    import io
    import tarfile

    archive = tmp_path / "bundle.tar.gz"
    with tarfile.open(archive, "w:gz") as pack:
        for name, body in [("packages/mihomo-linux-arm64-test.gz", gzip.compress(b"core")),
                           ("packages/plugin.apk", b"unused"), ("geo/GeoSite.dat", b"geo"),
                           ("geo/Country.mmdb", b"db")]:
            info = tarfile.TarInfo(name)
            info.size = len(body)
            pack.addfile(info, io.BytesIO(body))
    digest = po.sha256_file(archive)
    monkeypatch.setattr(po, "read_verified_json", lambda _: {"packs": {"openclash_offline": {"sha256": digest}}})
    (tmp_path / "Country.mmdb").write_bytes(b"local")
    files = po.read_mihomo_bundle(archive, tmp_path)
    assert files == {"mihomo": b"core", "GeoSite.dat": b"geo", "Country.mmdb": b"local"}
    cmds, sftp = _wire(monkeypatch, ubus_ok=True)

    def probe(_ssh, cmd, **kwargs):
        cmds.append(cmd)
        return (1 if cmd.startswith("test -s") and "Country.mmdb" in cmd else 0), "", ""

    monkeypatch.setattr(po, "ssh_run", probe)
    result = po._install_standalone_mihomo(None, sftp, files)
    assert result["GeoSite.dat"] == "preserved"
    assert sftp.files == {f"{po.MIHOMO_DIR}/mihomo": (b"core", 0o755),
                          f"{po.MIHOMO_DIR}/Country.mmdb": (b"local", 0o644)}
    assert all("openclash" not in cmd and "apk " not in cmd for cmd in cmds)
    archive.write_bytes(b"corrupted")
    with pytest.raises(ValueError, match="SHA-256"):
        po.read_mihomo_bundle(archive)


def test_standalone_cli_and_optional_openclash(monkeypatch):
    import kit

    passed = {}
    monkeypatch.setattr(kit, "assert_preflight_ready", lambda **kw: None)
    monkeypatch.setattr(kit, "provision_openwrt", lambda **kw: passed.update(kw) or {})
    monkeypatch.setattr(kit, "verify_environment", lambda **kw: passed.update(kw) or {"overall_status": "PASS"})
    argv = ["provision-openwrt", "--profile", "3-dual-full", "--plan", "plan.json"]
    assert kit.main(argv + ["--standalone-mihomo"]) == 0
    assert passed["standalone_mihomo"] and not passed["include_openclash"]
    assert kit.main(argv + ["--openclash"]) == 0
    assert passed["include_openclash"] and not passed["standalone_mihomo"]
    assert kit.main(["verify", "--uplink-split"]) == 0
    assert passed["check_uplink_split"] and not passed["check_openclash"]


@pytest.mark.parametrize("ok", [True, False, None])
def test_split_gate_is_required_only_for_active_openwrt(ok):
    args = dict(profile_id="3-dual-full", host_routes={"usb_default_route_leak": False},
                openwrt=dict(BASE, uplink_split_ok=ok), android={}, check_uplink_split=True)
    report = evaluate_e2e_checks(**args, expected_active_os="openwrt")
    assert report["checks"]["openwrt_uplink_split"]["status"] == ("PASS" if ok else "FAIL")
    assert "openclash_9090" not in report["checks"]
    if not ok:
        assert report["overall_status"] == "FAIL"
    assert "openwrt_uplink_split" not in evaluate_e2e_checks(**args, expected_active_os="android")["checks"]
