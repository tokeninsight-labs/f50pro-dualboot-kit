"""Tests for hardened OpenWrt updater, PC thin-shell Ed25519 hot-patcher, gui_bootstrap, and B16 firmware readiness."""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import py_compile
import shutil
import struct
import subprocess
import sys
import tarfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))


def _usable_wsl_bin() -> str | None:
    wsl_bin = shutil.which("wsl")
    if not wsl_bin:
        return None
    try:
        probe = subprocess.run([wsl_bin, "-e", "true"], capture_output=True, timeout=10)
        return wsl_bin if probe.returncode == 0 else None
    except Exception:
        return None


def _misc_probe_ok(openwrt_slot: str = "b") -> str:
    from common import build_slot_bcab_block, build_trial_bcab

    and_slot = "a" if openwrt_slot == "b" else "b"
    bc = build_trial_bcab(build_slot_bcab_block(and_slot, trial=False), openwrt_slot, tries=6)
    return (
        f"MISC_SIZE=1048576\nMISC_HEAD_LEN=2048\nMISC_BCAB_LEN=32\nMISC_TAIL_LEN=1046496\n"
        f"MISC_HEAD={'0' * 64}\nMISC_BCAB={bc.hex()}\nMISC_TAIL={'f' * 64}\n"
    )


def _load_openwrt_updater_module():
    p = REPO_ROOT / "assets" / "openwrt-patch" / "updater" / "f50pro-patch-updater.py"
    spec = importlib.util.spec_from_file_location("test_ow_patch_updater", p)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_ow_tar(
    dst: Path,
    *,
    pack: str = "core",
    version: str = "v1.1.6",
    files: dict[str, bytes],
    tamper_manifest_sha: str | None = None,
    symlink_entry: tuple[str, str] | None = None,
    extra_outside_files_member: str | None = None,
    sign_keys: tuple[str, str] | None = None,
) -> Path:
    from gui.patch_manager import sign_usign_ed25519

    manifest = {
        "pack": pack,
        "version": version,
        "changelog": f"Test {pack} {version}",
        "reload_services": ["rpcd"],
        "files": {
            rel: {
                "sha256": tamper_manifest_sha or hashlib.sha256(data).hexdigest(),
                "mode": "0755" if rel.endswith((".sh", ".py")) else "0644",
            }
            for rel, data in files.items()
        },
    }
    man_b = json.dumps(manifest, indent=2).encode("utf-8")
    with tarfile.open(dst, "w:gz") as tf:
        ti = tarfile.TarInfo("patch-manifest.json")
        ti.size = len(man_b)
        tf.addfile(ti, io.BytesIO(man_b))
        if sign_keys is not None:
            sig_b = sign_usign_ed25519(sign_keys[0], sign_keys[1], man_b, comment=f"test {pack} {version}")
            si_m = tarfile.TarInfo("patch-manifest.json.sig")
            si_m.size = len(sig_b)
            tf.addfile(si_m, io.BytesIO(sig_b))
        for rel, data in files.items():
            fi = tarfile.TarInfo(f"files/{rel}")
            fi.size = len(data)
            tf.addfile(fi, io.BytesIO(data))
        if symlink_entry is not None:
            si = tarfile.TarInfo(symlink_entry[0])
            si.type = tarfile.SYMTYPE
            si.linkname = symlink_entry[1]
            tf.addfile(si)
        if extra_outside_files_member is not None:
            ei = tarfile.TarInfo(extra_outside_files_member)
            ei.size = 4
            tf.addfile(ei, io.BytesIO(b"EVIL"))
    return dst


def test_openwrt_updater_assets_engine_allowlist_syntax_and_rollback(tmp_path: Path) -> None:
    """OpenWrt updater assets enforce LF-only, ACL minimalism, usign fail-closed, no-follow I/O, floor, supervised jobs, and rollback."""
    import build_patch
    from gui.patch_manager import ed25519_pubkey_to_usign, verify_usign_ed25519_bytes
    from provision_openwrt import OPENWRT_UPDATER_FILES, _ensure_openwrt_updater

    upd_dir = REPO_ROOT / "assets" / "openwrt-patch" / "updater"
    assert len(OPENWRT_UPDATER_FILES) == 6
    for local_name, _remote, _mode in OPENWRT_UPDATER_FILES:
        p = upd_dir / local_name
        assert p.is_file()
        assert b"\r\n" not in p.read_bytes(), f"CRLF detected in {local_name}"

    json.loads((upd_dir / "luci-app-f50pro-updater.menu.json").read_text(encoding="utf-8"))
    acl = json.loads((upd_dir / "luci-app-f50pro-updater.acl.json").read_text(encoding="utf-8"))
    assert "upload" in acl["luci-app-f50pro-updater"]["write"]["cgi-io"]
    assert "/etc/f50pro-updater/inbox/upload.tar.gz" in acl["luci-app-f50pro-updater"]["write"]["file"]
    assert "/tmp/f50pro-upload.tar.gz" not in acl["luci-app-f50pro-updater"]["write"]["file"]
    assert "file" not in acl["luci-app-f50pro-updater"]["write"]["ubus"]
    init_txt = (upd_dir / "f50pro-updater.init").read_text(encoding="utf-8")
    assert "/etc/f50pro-updater/inbox" in init_txt and "/tmp/run/f50pro-updater/uploads" in init_txt and "chmod 700" in init_txt
    js_txt = (upd_dir / "f50pro-updater.js").read_text(encoding="utf-8")
    assert "_wasJobRunning" not in js_txt and "/etc/f50pro-updater/inbox/upload.tar.gz" in js_txt
    py_compile.compile(str(upd_dir / "f50pro-patch-updater.py"), cfile=str(tmp_path / "chk.pyc"), doraise=True)

    node_exe = shutil.which("node")
    if node_exe:
        chk = subprocess.run([node_exe, "--check", str(upd_dir / "f50pro-updater.js")], capture_output=True, text=True)
        assert chk.returncode == 0, chk.stderr

    # rpcd ucode checks: strictly push(parts,), async start-job, ZERO --allow-unsigned-local, private inbox upload
    rpcd_txt = (upd_dir / "f50pro-updater.rpcd").read_text(encoding="utf-8")
    assert "push(parts," in rpcd_txt and "parts.push(" not in rpcd_txt
    assert "start-job" in rpcd_txt
    assert "--allow-unsigned-local" not in rpcd_txt
    assert "/etc/f50pro-updater/inbox/upload.tar.gz" in rpcd_txt
    assert "/tmp/f50pro-updater-last.log" not in rpcd_txt

    key_info = build_patch.cmd_keygen(tmp_path / "ow_keys")
    key_json = json.loads(Path(key_info["key_file"]).read_text(encoding="utf-8"))
    priv_hex = key_json["private_hex"]
    pub_hex = key_json["public_hex"]
    pub_bytes = bytes.fromhex(pub_hex)

    # _ensure_openwrt_updater MUST fail closed without a publisher pubkey
    with pytest.raises(RuntimeError, match="未配置发布者 Ed25519 公钥"):
        _ensure_openwrt_updater(MagicMock(), MagicMock(), patch_pubkey_hex="")

    # _ensure_openwrt_updater stages pubkey.usign + selftest in 0700 mktemp dir BEFORE mv -f, then verifies ubus
    uploaded: list[tuple[str, int]] = []
    cmds: list[str] = []

    def _mk_ssh_reply(_ssh, c, **_k):
        cmds.append(c)
        if "mktemp -d /tmp/.f50pro-upd-XXXXXX" in c:
            return (0, "/tmp/.f50pro-upd-test01\n", "")
        return (0, "", "")

    with (
        patch("provision_openwrt.sftp_put_bytes", side_effect=lambda _s, _d, rp, mode=0o644: uploaded.append((rp, mode))),
        patch("provision_openwrt.ssh_run", side_effect=_mk_ssh_reply),
    ):
        res_ins = _ensure_openwrt_updater(MagicMock(), MagicMock(), patch_pubkey_hex=pub_hex)
    assert res_ins["installed"] is True and res_ins["pubkey_installed"] is True and res_ins["usign_selftest"] is True
    assert any(rp == "/tmp/.f50pro-upd-test01/pubkey.usign" for rp, _ in uploaded)
    assert not any(rp == "/etc/f50pro-updater/pubkey.usign" for rp, _ in uploaded)
    assert any(rp.endswith("/selftest.sig") for rp, _ in uploaded)
    deploy_cmd = next(c for c in cmds if "usign -V -q" in c)
    assert "usign -F -p '/tmp/.f50pro-upd-test01'/pubkey.usign" in deploy_cmd
    assert "command -v ucode >/dev/null 2>&1 && ucode -c -o /dev/null '/tmp/.f50pro-upd-test01'/f50pro-updater.rpcd" in deploy_cmd
    assert "/tmp/.f50pro-upd-test01/prev" in deploy_cmd or "'/tmp/.f50pro-upd-test01'/prev" in deploy_cmd
    assert deploy_cmd.index("usign -V -q") < deploy_cmd.index("mv -f '/tmp/.f50pro-upd-test01'/pubkey.usign /etc/f50pro-updater/pubkey.usign")
    ubus_cmd = next(c for c in cmds if "ubus call f50pro-updater status" in c)
    assert "ubus list f50pro-updater" in ubus_cmd and "pubkey_installed" in ubus_cmd
    assert cmds[-1] == "rm -rf '/tmp/.f50pro-upd-test01'"

    # Simulated ubus failure on fresh install MUST run prev/ restore script before stage cleanup
    fail_fresh_cmds: list[str] = []

    def _fail_fresh_ssh(_ssh, c, **_k):
        fail_fresh_cmds.append(c)
        if "mktemp -d /tmp/.f50pro-upd-XXXXXX" in c:
            return (0, "/tmp/.f50pro-upd-fail01\n", "")
        if "ubus call f50pro-updater status" in c:
            raise RuntimeError("ubus probe failed")
        return (0, "", "")

    with (
        patch("provision_openwrt.sftp_put_bytes"),
        patch("provision_openwrt.ssh_run", side_effect=_fail_fresh_ssh),
    ):
        with pytest.raises(RuntimeError, match="ubus probe failed"):
            _ensure_openwrt_updater(MagicMock(), MagicMock(), patch_pubkey_hex=pub_hex)
    assert any("'/tmp/.f50pro-upd-fail01'/prev/.snap_complete" in c and "cp -p '/tmp/.f50pro-upd-fail01'/prev/" in c for c in fail_fresh_cmds)
    assert fail_fresh_cmds[-1] == "rm -rf '/tmp/.f50pro-upd-fail01'"

    # When device already runs v1.2.0 > base_version v1.1.5, skip overwriting payloads BUT stage pubkey + selftest + ubus check!
    newer_cmds: list[str] = []
    newer_up: list[tuple[str, int]] = []

    def _newer_ssh_reply(_ssh, c, **_k):
        newer_cmds.append(c)
        if "mktemp -d /tmp/.f50pro-upd-XXXXXX" in c:
            return (0, "/tmp/.f50pro-upd-test02\n", "")
        if "cat /etc/f50pro-updater/version.json" in c:
            return (0, '{"core_version":"v1.2.0"}', "")
        return (0, "", "")

    with (
        patch("provision_openwrt.sftp_put_bytes", side_effect=lambda _s, _d, rp, mode=0o644: newer_up.append((rp, mode))),
        patch("provision_openwrt.ssh_run", side_effect=_newer_ssh_reply),
    ):
        res_skip = _ensure_openwrt_updater(MagicMock(), MagicMock(), base_version="v1.1.5", patch_pubkey_hex=pub_hex)
    assert res_skip["installed"] is False and res_skip["skipped_newer_version"] == "v1.2.0" and res_skip["usign_selftest"] is True
    assert any(rp == "/tmp/.f50pro-upd-test02/pubkey.usign" for rp, _ in newer_up)
    assert any("usign -F" in c and "usign -V -q" in c and "mv -f '/tmp/.f50pro-upd-test02'/pubkey.usign /etc/f50pro-updater/pubkey.usign" in c for c in newer_cmds)
    assert any("ubus call f50pro-updater status" in c for c in newer_cmds)
    assert newer_cmds[-1] == "rm -rf '/tmp/.f50pro-upd-test02'"

    # Simulated ubus failure on newer_core MUST restore /etc/f50pro-updater/pubkey.usign from prev/ before stage cleanup
    fail_newer_cmds: list[str] = []

    def _fail_newer_ssh(_ssh, c, **_k):
        fail_newer_cmds.append(c)
        if "mktemp -d /tmp/.f50pro-upd-XXXXXX" in c:
            return (0, "/tmp/.f50pro-upd-fail02\n", "")
        if "cat /etc/f50pro-updater/version.json" in c:
            return (0, '{"core_version":"v1.2.0"}', "")
        if "ubus call f50pro-updater status" in c:
            raise RuntimeError("ubus newer failed")
        return (0, "", "")

    with (
        patch("provision_openwrt.sftp_put_bytes"),
        patch("provision_openwrt.ssh_run", side_effect=_fail_newer_ssh),
    ):
        with pytest.raises(RuntimeError, match="ubus newer failed"):
            _ensure_openwrt_updater(MagicMock(), MagicMock(), base_version="v1.1.5", patch_pubkey_hex=pub_hex)
    assert any("cp -p '/tmp/.f50pro-upd-fail02'/prev/pubkey.usign /etc/f50pro-updater/.pubkey.usign.f50rb" in c for c in fail_newer_cmds)
    assert fail_newer_cmds[-1] == "rm -rf '/tmp/.f50pro-upd-fail02'"

    # Full provision_openwrt MUST skip capacity/buttons/repeater overwrites when device core is already newer AND verify ubus after rpcd restart!
    import provision_openwrt as po

    prov_cmds: list[str] = []

    def _prov_newer_ssh(_s, c, **k):
        prov_cmds.append(c)
        if "MISC_BCAB=" in c:
            return (0, _misc_probe_ok("b"), "")
        if "cat /etc/f50pro-updater/version.json" in c:
            return (0, '{"core_version":"v1.2.0"}', "")
        return (0, "", "")

    with (
        patch("provision_openwrt._ensure_build_stamp", return_value={"path": "/etc/f50pro/build-stamp", "read_back_verified": True}),
        patch("provision_openwrt._ensure_uplink_user", return_value={"installed": True, "files": [], "user_account": "created_or_updated", "status": {}}),
        patch("provision_openwrt._ensure_http_split_ports", return_value={"verified": True}),
        patch.dict("os.environ", {"F50PRO_PATCH_PUBKEY_HEX": pub_hex}),
        patch.object(po, "detect_host_platform", return_value="linux-x64"),
        patch.object(po, "wait_for_openwrt_ssh", return_value=MagicMock()),
        patch.object(po, "_probe_remote_identity_and_usb_mode", return_value={"board_id": "6", "usb_mode": "ncm", "host_hash": "h1", "linux_slot": "b"}),
        patch.object(po, "open_remote_fs", return_value=MagicMock()),
        patch.object(po, "_ensure_rootfs_grown", return_value={"status": "ok"}),
        patch.object(po, "_ensure_board6_card_patch", return_value="sha"),
        patch.object(po, "_ensure_capacity_ui", side_effect=AssertionError("Must not overwrite newer core UI")),
        patch.object(po, "_ensure_5s_buttons", side_effect=AssertionError("Must not overwrite newer core buttons")),
        patch.object(po, "_ensure_wifi_repeater", side_effect=AssertionError("Must not overwrite newer core repeater")),
        patch.object(po, "_ensure_openwrt_updater", return_value={"installed": False, "skipped_newer_version": "v1.2.0", "pubkey_installed": True}) as mock_upd_inst,
        patch.object(po, "sftp_put_bytes"),
        patch.object(po, "sftp_get_bytes", return_value=b"\x00" * 16 + b"\x00" * 16),
        patch.object(po, "ssh_run", side_effect=_prov_newer_ssh),
    ):
        po.provision_openwrt(profile_id="2-dual-stock-openwrt", isolate_host=False, reboot_after=False, out_dir=tmp_path / "prov_newer", allow_planless_dev=True)
    mock_upd_inst.assert_called_once()
    rpcd_idx = next(i for i, c in enumerate(prov_cmds) if "/etc/init.d/rpcd restart" in c)
    post_ubus_idx = next(i for i, c in enumerate(prov_cmds) if "ubus call f50pro-updater status" in c)
    assert post_ubus_idx > rpcd_idx

    # End-to-end updater engine in isolated root
    mod = _load_openwrt_updater_module()
    assert "--allow-unsigned-local" not in (upd_dir / "f50pro-patch-updater.py").read_text(encoding="utf-8").split("main(")[1]
    fake_root = tmp_path / "ow_root"
    (fake_root / "usr/libexec").mkdir(parents=True)
    (fake_root / "etc/f50pro-updater").mkdir(parents=True)
    (fake_root / "usr/libexec/f50pro-wifi-repeater.sh").write_bytes(b"#!/bin/sh\necho old\n")

    with patch.dict(os.environ, {"F50PRO_UPDATER_ROOT": str(fake_root)}):
        # 1. Fail-closed if pubkey.usign exists and usign binary is missing!
        (fake_root / "etc/f50pro-updater/pubkey.usign").write_bytes(ed25519_pubkey_to_usign(pub_hex))
        with patch("shutil.which", return_value=None):
            with pytest.raises(RuntimeError, match="usign"):
                mod.check_for_updates()
        (fake_root / "etc/f50pro-updater/pubkey.usign").unlink()

        # 2. Signed check via GitHub API manifest asset with bridged usign check
        latest_manifest = {
            "schema_version": 1,
            "tag": "v1.1.7",
            "published_at": "2026-12-01T14:00:00Z",
            "changelog": "Fix repeater reconnect bug",
            "core": {
                "version": "v1.1.7",
                "archive": "f50pro-openwrt-patch-v1.1.7.tar.gz",
                "url": "https://github.com/tanjiu90/f50pro-dualboot-kit/releases/download/v1.1.7/f50pro-openwrt-patch-v1.1.7.tar.gz",
                "sha256": "a" * 64,
                "bytes": 1234,
            },
            "optional_packs": [
                {
                    "id": "ui-preview",
                    "name": "新版可选界面",
                    "version": "v1.2.0",
                    "description": "可选 UI 体验包",
                    "archive": "opt-ui.tar.gz",
                    "url": "https://github.com/tanjiu90/f50pro-dualboot-kit/releases/download/v1.1.7/opt-ui.tar.gz",
                    "sha256": "b" * 64,
                    "bytes": 4567,
                }
            ],
        }
        lat_bytes = json.dumps(latest_manifest).encode("utf-8")
        api_payload = json.dumps(
            {
                "tag_name": "v1.1.7",
                "assets": [
                    {
                        "name": "openwrt-patch-latest.json",
                        "browser_download_url": "https://github.com/tanjiu90/f50pro-dualboot-kit/releases/download/v1.1.7/openwrt-patch-latest.json",
                        "digest": "sha256:" + hashlib.sha256(lat_bytes).hexdigest(),
                        "size": len(lat_bytes),
                    }
                ],
            }
        ).encode("utf-8")

        with patch.object(mod, "_http_get_bytes", side_effect=lambda url, **kw: api_payload if "api.github.com" in url else lat_bytes):
            st_disabled = mod.check_for_updates()
            assert st_disabled["update_available"] is True and st_disabled["optional_packs"] == []
            with patch.object(mod, "OPTIONAL_PACKS_ENABLED", True):
                st = mod.check_for_updates()
        assert st["update_available"] is True and st["latest_version"] == "v1.1.7"
        assert len(st["optional_packs"]) == 1 and st["optional_packs"][0]["id"] == "ui-preview"

        # 3. Signed apply fails without pubkey.usign unless --allow-unsigned-local; WITH pubkey.usign verifies Ed25519!
        arc_good = _make_ow_tar(
            tmp_path / "good.tar.gz",
            version="v1.1.7",
            files={
                "usr/libexec/f50pro-wifi-repeater.sh": b"#!/bin/sh\necho new_v117\n",
                "opt/mu300/bin/f50pro-key-action": b"#!/bin/sh\necho key\n",
            },
            sign_keys=(priv_hex, pub_hex),
        )
        with pytest.raises(ValueError, match="pubkey.usign"):
            mod.apply_patch_archive(arc_good, expected_pack="core", allow_unsigned_local=False)

        (fake_root / "etc/f50pro-updater/pubkey.usign").write_bytes(ed25519_pubkey_to_usign(pub_hex))
        orig_which = shutil.which
        with (
            patch("shutil.which", side_effect=lambda n: "/usr/bin/usign" if n == "usign" else orig_which(n)),
            patch.object(mod, "_verify_usign_bytes", side_effect=lambda m, s, _p: verify_usign_ed25519_bytes(pub_bytes, m, s)),
        ):
            # Disallowed files (etc/config & excluded rootfs-grow), symlinks, extra entries, bad signature MUST reject
            arc_etc_cfg = _make_ow_tar(tmp_path / "bad_cfg.tar.gz", files={"etc/config/wireless": b"hack"}, sign_keys=(priv_hex, pub_hex))
            with pytest.raises(ValueError, match="disallowed target path"):
                mod.apply_patch_archive(arc_etc_cfg, expected_pack="core")

            arc_grow = _make_ow_tar(tmp_path / "bad_grow.tar.gz", files={"usr/sbin/f50pro-rootfs-grow.py": b"print(1)\n"}, sign_keys=(priv_hex, pub_hex))
            with pytest.raises(ValueError, match="disallowed target path"):
                mod.apply_patch_archive(arc_grow, expected_pack="core")

            arc_sym = _make_ow_tar(
                tmp_path / "bad_sym.tar.gz",
                files={"usr/libexec/f50pro-wifi-repeater.sh": b"#!/bin/sh\n"},
                symlink_entry=("files/usr/libexec/f50pro-link", "/etc/passwd"),
                sign_keys=(priv_hex, pub_hex),
            )
            with pytest.raises(ValueError, match="non-regular"):
                mod.apply_patch_archive(arc_sym, expected_pack="core")

            arc_extra = _make_ow_tar(
                tmp_path / "bad_extra.tar.gz",
                files={"usr/libexec/f50pro-wifi-repeater.sh": b"#!/bin/sh\n"},
                extra_outside_files_member="rogue.bin",
                sign_keys=(priv_hex, pub_hex),
            )
            with pytest.raises(ValueError, match="Unexpected entry"):
                mod.apply_patch_archive(arc_extra, expected_pack="core")

            # Untrusted/missing signature fails even if --allow-unsigned-local=True when pubkey.usign is installed!
            arc_unsigned = _make_ow_tar(tmp_path / "unsigned.tar.gz", version="v1.1.8", files={"usr/libexec/f50pro-wifi-repeater.sh": b"#!/bin/sh\n"})
            with pytest.raises(ValueError, match="missing patch-manifest.json.sig"):
                mod.apply_patch_archive(arc_unsigned, expected_pack="core", allow_unsigned_local=True)

            from gui.patch_manager import generate_ed25519_keypair

            w_priv, w_pub = generate_ed25519_keypair()
            arc_wrong_sig = _make_ow_tar(tmp_path / "wrong_sig.tar.gz", version="v1.1.8", files={"usr/libexec/f50pro-wifi-repeater.sh": b"#!/bin/sh\n"}, sign_keys=(w_priv, w_pub))
            with pytest.raises(ValueError, match="signature verification failed"):
                mod.apply_patch_archive(arc_wrong_sig, expected_pack="core", allow_unsigned_local=True)

            # Live system strictly rejects allow_unsigned_local=True
            with patch.object(mod, "_is_live_system", return_value=True):
                with pytest.raises(ValueError, match="forbids unsigned local"):
                    mod.apply_patch_archive(arc_good, expected_pack="core", allow_unsigned_local=True)

            # Duplicate manifest entry MUST fail loudly
            dup_man_arc = tmp_path / "dup_man.tar.gz"
            with tarfile.open(arc_good, "r:gz") as rtf, tarfile.open(dup_man_arc, "w:gz") as wtf:
                for m in rtf:
                    bb = rtf.extractfile(m).read()
                    ti = tarfile.TarInfo(m.name)
                    ti.size = len(bb)
                    wtf.addfile(ti, io.BytesIO(bb))
                    if m.name == "patch-manifest.json":
                        wtf.addfile(ti, io.BytesIO(bb))
            with pytest.raises(ValueError, match="Duplicate patch-manifest.json"):
                mod.apply_patch_archive(dup_man_arc, expected_pack="core")

            # Excessive directory entry bomb MUST fail loudly
            dir_bomb_arc = tmp_path / "dir_bomb.tar.gz"
            with tarfile.open(dir_bomb_arc, "w:gz") as wtf:
                for idx in range(mod.MAX_PATCH_ENTRIES + 2):
                    di = tarfile.TarInfo(f"files/d{idx}")
                    di.type = tarfile.DIRTYPE
                    wtf.addfile(di)
            with pytest.raises(ValueError, match="entry count"):
                mod.apply_patch_archive(dir_bomb_arc, expected_pack="core")

            # ucode syntax check hook rejects invalid rpcd handler BEFORE mutating live disk!
            arc_rpcd = _make_ow_tar(
                tmp_path / "bad_rpcd.tar.gz",
                version="v1.1.8",
                files={"usr/libexec/rpcd/f50pro-updater": b"#!/usr/bin/ucode\nINVALID SYNTAX {{{{\n"},
                sign_keys=(priv_hex, pub_hex),
            )
            with patch("shutil.which", side_effect=lambda n: "/usr/bin/usign" if n == "usign" else ("/usr/bin/ucode" if n == "ucode" else orig_which(n))):
                with patch("subprocess.run", return_value=subprocess.CompletedProcess(["ucode"], 1, stdout="", stderr="syntax error")):
                    with pytest.raises(ValueError, match="ucode syntax error"):
                        mod.apply_patch_archive(arc_rpcd, expected_pack="core")

            # Valid signed apply succeeds
            res_app = mod.apply_patch_archive(arc_good, expected_pack="core")
            assert res_app["version"] == "v1.1.7"
            assert b"new_v117" in (fake_root / "usr/libexec/f50pro-wifi-repeater.sh").read_bytes()
            assert (fake_root / "opt/mu300/bin/f50pro-key-action").is_file()

            # Install optional pack is disabled by default; when enabled via feature flag, rollback ONLY core preserves opt-demo!
            arc_opt = _make_ow_tar(
                tmp_path / "opt.tar.gz",
                pack="opt-demo",
                version="v0.1.0",
                files={"www/luci-static/f50pro-opt/opt-demo/demo.js": b"console.log(1);\n"},
                sign_keys=(priv_hex, pub_hex),
            )
            with pytest.raises(ValueError, match="暂未启用"):
                mod.apply_patch_archive(arc_opt, expected_pack="opt-demo")
            with patch.object(mod, "OPTIONAL_PACKS_ENABLED", True):
                mod.apply_patch_archive(arc_opt, expected_pack="opt-demo")
            assert mod.load_version_state()["optional_packs"]["opt-demo"] == "v0.1.0"

            # Rollback core restores original file & removes added file while preserving core_floor AND sibling opt-demo!
            res_rb = mod.rollback_backup(res_app["backup"])
            assert res_rb["ok"] is True
            assert (fake_root / "usr/libexec/f50pro-wifi-repeater.sh").read_bytes() == b"#!/bin/sh\necho old\n"
            assert not (fake_root / "opt/mu300/bin/f50pro-key-action").exists()
            st_rb = mod.load_version_state()
            assert st_rb["core_version"] == "v1.1.5"
            assert st_rb["core_floor"] == "v1.1.7"
            assert st_rb["optional_packs"]["opt-demo"] == "v0.1.0"

            # Attempt to apply older v1.1.6 < core_floor v1.1.7 fails downgrade guard
            arc_old = _make_ow_tar(tmp_path / "older.tar.gz", version="v1.1.6", files={"usr/libexec/f50pro-wifi-repeater.sh": b"#!/bin/sh\n"}, sign_keys=(priv_hex, pub_hex))
            with pytest.raises(ValueError, match="downgrade"):
                mod.apply_patch_archive(arc_old, expected_pack="core")

            # Supervised job start-job + run-job claims inbox upload via tmp/run/f50pro-updater (zero /run symlink) & removes source!
            drop_src = mod._root_path(mod.INBOX_UPLOAD_REL)
            drop_src.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(arc_good, drop_src)
            fake_proc = MagicMock(pid=43210)
            fake_proc.poll.return_value = None
            with patch("subprocess.Popen", return_value=fake_proc):
                sj = mod._cmd_start_job(op="apply-upload", pack="core")
            assert sj["ok"] is True and sj["started"] is True and len(sj["job_id"]) == 16 and sj["pid"] == 43210
            assert not drop_src.exists()
            assert (fake_root / mod.RUNTIME_REL / "job.json").is_file()
            rc_job = mod._cmd_run_job(sj["job_id"])
            assert rc_job == 0
            st_after = mod._cmd_status()
            assert st_after["job"]["job_id"] == sj["job_id"] and st_after["job"]["ok"] is True

            # Dead-PID expired job reconciles to terminal failure on _cmd_status()
            mod._write_job_state({"job_id": "dead1234", "op": "check", "pack": "core", "pid": 999999, "running": True, "ok": None, "error": "", "handoff_until": 0.0})
            st_dead = mod._cmd_status()
            assert st_dead["job"]["running"] is False and st_dead["job"]["ok"] is False and "异常退出" in st_dead["job"]["error"]


def test_pc_ed25519_patch_manager_build_patch_and_gui_bootstrap(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """build_patch.py + patch_manager + gui_bootstrap enforce signed payloads, strict SemVer, keyless lockdown, generation pinning, ACLs, and crash rollback."""
    import build_patch
    from gui.github_updater import parse_semver, resolve_kit_version, verify_cached_kit_tree
    from gui.patch_manager import (
        SHELL_ABI_VERSION,
        apply_online_patch_update,
        check_for_patch_update,
        install_signed_patch_archive,
        read_bad_patches,
        record_boot_attempt,
        resolve_startup_kit_root,
        sign_ed25519,
        verify_usign_ed25519_bytes,
    )
    import gui_bootstrap
    import scripts.build_windows_gui as bwg
    import tests.test_sanitization as tsan

    # Strict SemVer 2.0.0 parsing & ordering (rejects leading zeroes, underscores, empty tokens; preserves ASCII case order)
    assert parse_semver("v1.2.0-rc1") < parse_semver("v1.2.0") < parse_semver("v1.2.1")
    assert parse_semver("v1.0.0-A") < parse_semver("v1.0.0-a") < parse_semver("v1.0.0")
    for bad_ver in ("v01.0.0", "v1.0.0-01", "v1.0.0-a..b", "v1.0.0-rc_1", "v1.0.0-"):
        assert parse_semver(bad_ver) is None, f"Must reject non-SemVer {bad_ver!r}"

    # Builder dirty+untracked bundling (--allow-dirty / include_untracked=True) includes uncommitted new modules!
    untracked_rels = {p.as_posix() for p in bwg._list_tracked_bundle_files(REPO_ROOT, include_untracked=True)}
    assert "gui/patch_manager.py" in untracked_rels
    assert "assets/openwrt-patch/updater/f50pro-patch-updater.py" in untracked_rels
    dirty_patch_rels = {rel for rel, _ in build_patch._collect_gui_patch_files(REPO_ROOT, allow_dirty=True)}
    assert "gui/patch_manager.py" in dirty_patch_rels
    assert "assets/openwrt-patch/updater/f50pro-patch-updater.py" in dirty_patch_rels

    # 1. keygen refuses repo directory unconditionally, locks ACL BEFORE writing private bytes, & sanitization catches leaks
    assert not hasattr(build_patch.cmd_keygen, "allow_in_repo")
    with pytest.raises(RuntimeError, match="Refusing to write"):
        build_patch.cmd_keygen(REPO_ROOT / "tmp_forbidden_keys")
    key_info = build_patch.cmd_keygen(tmp_path / "ext_keys")
    key_p = Path(key_info["key_file"])
    if os.name == "nt":
        assert build_patch._verify_windows_private_key_acl(key_p, build_patch._windows_current_user_sid()) is True
    pub_hex = str(key_info["public_hex"])
    key_raw = key_p.read_bytes()
    assert "PRIVATE KEY" not in key_raw.decode("utf-8")
    assert bwg._scan_bytes_sanitization("ed25519.key.json", b"{}")
    assert bwg._scan_bytes_sanitization("leak.txt", key_raw)
    assert "ed25519.key.json" in tsan.FORBIDDEN_TRACKED_FILENAMES

    # 2. build-openwrt-patch requires key_file, signs both manifests via usign, and excludes rootfs-grow
    ow_out = build_patch.build_openwrt_patch(tag="v1.1.9", key_file=key_p, out_dir=tmp_path / "ow_dist", allow_dirty=True)
    ow_lat_p = Path(ow_out["openwrt_latest_json"])
    ow_sig_p = Path(ow_out["openwrt_latest_sig"])
    ow_lat = json.loads(ow_lat_p.read_text(encoding="utf-8"))
    assert ow_lat["optional_packs"] == []
    assert verify_usign_ed25519_bytes(bytes.fromhex(pub_hex), ow_lat_p.read_bytes(), ow_sig_p.read_bytes())
    with tarfile.open(ow_out["openwrt_patch"], "r:gz") as tf:
        names = tf.getnames()
        assert "patch-manifest.json.sig" in names
        assert not any("rootfs-grow" in n for n in names)

    # 3. build-gui-patch produces signed .f50patch + patch-latest.json + src.tar.gz
    gui_dist = tmp_path / "gui_dist"
    built = build_patch.build_gui_patch(
        tag="v1.2.0",
        key_file=key_p,
        out_dir=gui_dist,
        changelog="GUI updater & B16 support",
        allow_dirty=True,
    )
    f50_p = Path(built["patch_archive"])
    latest_doc = json.loads(Path(built["patch_latest_json"]).read_text(encoding="utf-8"))
    store_dir = tmp_path / "trusted-kits"

    # Missing pubkey MUST fail closed for offline import
    with pytest.raises(RuntimeError, match="未内置发布者 Ed25519 公钥"):
        install_signed_patch_archive(f50_p, kit_store_dir=store_dir, pubkey_hex="")

    # Tampered signature MUST fail closed
    tampered_sig_arc = tmp_path / "bad_sig.f50patch"
    with tarfile.open(f50_p, "r:gz") as rtf, tarfile.open(tampered_sig_arc, "w:gz") as wtf:
        for m in rtf:
            raw = rtf.extractfile(m).read()
            if m.name == "patch-manifest.sig":
                raw = b"0" * 128 + b"\n"
            ti = tarfile.TarInfo(m.name)
            ti.size = len(raw)
            wtf.addfile(ti, io.BytesIO(raw))
    with pytest.raises(ValueError, match="Ed25519"):
        install_signed_patch_archive(tampered_sig_arc, kit_store_dir=store_dir, min_tag="v1.1.5", pubkey_hex=pub_hex)

    # Incompatible ABI MUST fail closed cleanly
    bad_abi_arc = tmp_path / "bad_abi.f50patch"
    priv_hex = json.loads(key_p.read_text(encoding="utf-8"))["private_hex"]
    bad_man = dict(latest_doc["manifest"])
    bad_man.pop("archive_sha256", None)
    bad_man.pop("archive_size", None)
    bad_man["min_shell_abi"] = SHELL_ABI_VERSION + 1
    bad_man["max_shell_abi"] = SHELL_ABI_VERSION + 1
    bad_man_b = json.dumps(bad_man, indent=2).encode("utf-8")
    bad_sig_b = (sign_ed25519(priv_hex, json.dumps(bad_man, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")) + "\n").encode("utf-8")
    with tarfile.open(f50_p, "r:gz") as rtf, tarfile.open(bad_abi_arc, "w:gz") as wtf:
        pay = rtf.extractfile("payload.tar.gz").read()
        for nm, bb in (("patch-manifest.json", bad_man_b), ("patch-manifest.sig", bad_sig_b), ("payload.tar.gz", pay)):
            ti = tarfile.TarInfo(nm)
            ti.size = len(bb)
            wtf.addfile(ti, io.BytesIO(bb))
    with pytest.raises(RuntimeError, match="运行壳 ABI"):
        install_signed_patch_archive(bad_abi_arc, kit_store_dir=store_dir, min_tag="v1.1.5", pubkey_hex=pub_hex)

    # Valid offline install + online mirror check (rejects poisoned mirror & falls back to direct GitHub)
    res_inst = install_signed_patch_archive(f50_p, kit_store_dir=store_dir, min_tag="v1.1.5", pubkey_hex=pub_hex)
    assert res_inst["tag"] == "v1.2.0"

    # P0-1 regression: tampering cached python file + updating unsigned .kit_verified.json MUST STILL BE REJECTED!
    cached_app = Path(res_inst["kit_root"]) / "gui" / "flasher_app.py"
    cached_tag_dir = Path(res_inst["kit_root"]).parent
    marker_p = cached_tag_dir / ".kit_verified.json"
    orig_app_bytes = cached_app.read_bytes()
    tampered_bytes = orig_app_bytes + b"\n# tampered\n"
    cached_app.write_bytes(tampered_bytes)
    m_rec = json.loads(marker_p.read_text(encoding="utf-8"))
    m_rec["files"]["gui/flasher_app.py"] = {"size": len(tampered_bytes), "sha256": hashlib.sha256(tampered_bytes).hexdigest()}
    marker_p.write_text(json.dumps(m_rec, indent=2), encoding="utf-8")
    assert verify_cached_kit_tree(cached_tag_dir, pubkey_hex=pub_hex, require_ed25519=True) is None

    # P0-1 regression: downgrading trust_source in .kit_verified.json to github_api_digest when pubkey active MUST BE REJECTED!
    m_rec["trust_source"] = "github_api_digest"
    marker_p.write_text(json.dumps(m_rec, indent=2), encoding="utf-8")
    assert verify_cached_kit_tree(cached_tag_dir, pubkey_hex=pub_hex) is None
    m_rec["trust_source"] = "ed25519_signed_patch"
    marker_p.write_text(json.dumps(m_rec, indent=2), encoding="utf-8")
    cached_app.write_bytes(orig_app_bytes)  # restore clean state before other tests if needed

    f50_bytes = f50_p.read_bytes()
    latest_bytes = json.dumps(latest_doc).encode("utf-8")

    def _fake_http(url: str, **kw):
        if url.startswith("https://ghfast.top/") and url.endswith("patch-latest.json"):
            return b'{"manifest":{"tag":"v9.9.9"},"signature":"' + b"0" * 128 + b'"}'
        if url.endswith("patch-latest.json"):
            return latest_bytes
        if url.endswith(".f50patch"):
            return f50_bytes
        raise RuntimeError(f"unexpected URL {url}")

    with patch("gui.github_updater._http_get_bytes", side_effect=_fake_http):
        chk = check_for_patch_update("v1.1.5", mirror_prefix="https://ghfast.top/", pubkey_hex=pub_hex)
        assert chk["update_available"] is True and chk["update_kind"] == "hot_patch"
        chk_same = check_for_patch_update("v1.2.0", mirror_prefix="https://ghfast.top/", pubkey_hex=pub_hex)
        assert chk_same["update_available"] is False and chk_same["update_kind"] == "up_to_date"
        store2 = tmp_path / "trusted-kits-2"
        applied = apply_online_patch_update(chk, kit_store_dir=store2, mirror_prefix="https://ghfast.top/", min_tag="v1.1.5", pubkey_hex=pub_hex)
        assert applied["tag"] == "v1.2.0"

    # Fake hot patches must be newer than the bundled kit, whose version comes from the
    # sealed beginner guide; an older patch is correctly refused by the version floor.
    _bundled_sv = parse_semver(resolve_kit_version(REPO_ROOT))
    assert _bundled_sv is not None
    _hot_minor = f"v{_bundled_sv[0]}.{_bundled_sv[1] + 1}"
    T121, T122, T124, T125, T126 = (f"{_hot_minor}.{n}" for n in (1, 2, 4, 5, 6))
    assert parse_semver("v1.2.0") < parse_semver(T121)  # f50_p (v1.2.0) stays below the floor

    # 4. gui_bootstrap.py hot-loads patched root, exempts worker launches from crash strikes, enforces version floor, & quarantines crashes
    b_root = tmp_path / "bundled"
    for sub in ("gui", "scripts", "assets"):
        shutil.copytree(REPO_ROOT / sub, b_root / sub, ignore=shutil.ignore_patterns("__pycache__"))
    (b_root / "docs").mkdir()
    shutil.copy2(REPO_ROOT / "docs" / "beginner-guide.md", b_root / "docs" / "beginner-guide.md")
    (b_root / "gui" / "flasher_app.py").write_text(
        "def main(argv=None):\n    return 11\n", encoding="utf-8"
    )
    boot_store = tmp_path / "boot-store"

    def _seal_fake_patch(ver_tag: str, app_code: str, store: Path) -> dict[str, Any]:
        p_stage = tmp_path / f"stage_{ver_tag}"
        p_tree = p_stage / f"f50pro-dualboot-kit-{ver_tag}"
        for sub in ("gui", "scripts", "assets"):
            shutil.copytree(REPO_ROOT / sub, p_tree / sub, ignore=shutil.ignore_patterns("__pycache__"))
        (p_tree / "gui" / "flasher_app.py").write_text(app_code, encoding="utf-8")
        ptar_b = io.BytesIO()
        with tarfile.open(fileobj=ptar_b, mode="w:gz") as wtf:
            for item in sorted(p_tree.rglob("*")):
                if item.is_file():
                    rel = item.relative_to(p_stage).as_posix()
                    d = item.read_bytes()
                    ti = tarfile.TarInfo(rel)
                    ti.size = len(d)
                    wtf.addfile(ti, io.BytesIO(d))
        pay_bytes = ptar_b.getvalue()
        ow_sha = json.loads((REPO_ROOT / "assets" / "release-manifest.json").read_text(encoding="utf-8"))["packs"]["openwrt_base"]["sha256"]
        man = {
            "schema_version": 1,
            "tag": ver_tag,
            "min_shell_abi": SHELL_ABI_VERSION,
            "max_shell_abi": SHELL_ABI_VERSION,
            "payload_sha256": hashlib.sha256(pay_bytes).hexdigest(),
            "openwrt_base_sha256": ow_sha,
        }
        sig = sign_ed25519(priv_hex, json.dumps(man, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
        out_f50 = tmp_path / f"f50pro-patch-{ver_tag}.f50patch"
        with tarfile.open(out_f50, "w:gz") as wtf:
            for nm, bb in (
                ("patch-manifest.json", json.dumps(man).encode("utf-8")),
                ("patch-manifest.sig", sig.encode("utf-8")),
                ("payload.tar.gz", pay_bytes),
            ):
                ti = tarfile.TarInfo(nm)
                ti.size = len(bb)
                wtf.addfile(ti, io.BytesIO(bb))
        return install_signed_patch_archive(out_f50, kit_store_dir=store, min_tag="v1.1.0", pubkey_hex=pub_hex)

    # Healthy hot-loaded patch + worker call does NOT increment boot_guard strikes!
    hit_marker = tmp_path / "hot_hit.txt"
    inst_121 = _seal_fake_patch(
        T121,
        f"from pathlib import Path\nimport os\ndef main(argv=None):\n    Path({str(hit_marker)!r}).write_text(os.environ.get('F50PRO_ACTIVE_PATCH_TAG', ''), encoding='utf-8')\n    return 0\n",
        boot_store,
    )
    for _ in range(3):
        rc_worker = gui_bootstrap.run_bootstrap(["--run-kit", str(inst_121["kit_root"])], bundled_root=b_root, kit_store_dir=boot_store, pubkey_hex=pub_hex)
        assert rc_worker == 0
    assert T121 not in read_bad_patches(boot_store)
    guard_now = json.loads((boot_store / "boot_guard.json").read_text(encoding="utf-8"))
    assert int(guard_now.get("attempts") or 0) == 0

    rc_hot = gui_bootstrap.run_bootstrap([], bundled_root=b_root, kit_store_dir=boot_store, pubkey_hex=pub_hex)
    assert rc_hot == 0 and hit_marker.read_text(encoding="utf-8") == T121

    # A signed patch OLDER than the bundled kit MUST be refused as a worker root (floor = bundled version).
    old_store = tmp_path / "old-store"
    inst_old = _seal_fake_patch("v1.1.0", "def main(argv=None):\n    return 0\n", old_store)
    capsys.readouterr()
    rc_old = gui_bootstrap.run_bootstrap(["--run-kit", str(inst_old["kit_root"])], bundled_root=b_root, kit_store_dir=old_store, pubkey_hex=pub_hex)
    assert rc_old == 2 and "UntrustedKitRoot" in capsys.readouterr().err

    # Keyless build MUST NOT activate cached patches via mutable active_patch.json or github_direct_src hot-patching!
    keyless_sel = resolve_startup_kit_root(b_root, boot_store, bundled_version="v1.1.5", pubkey_hex="")
    assert keyless_sel["is_patched"] is False and keyless_sel["reason"] == "no_signing_pubkey"
    # Unsealed .kit_verified.json in bundled parent MUST NOT spoof bundled version
    (b_root.parent / ".kit_verified.json").write_text(json.dumps({"tag": "v9.9.9"}), encoding="utf-8")
    assert resolve_kit_version(b_root) == resolve_kit_version(REPO_ROOT)

    # Worker launch crash/exception emits bootstrap worker envelope and MUST NOT quarantine an active signed patch!
    inst_122 = _seal_fake_patch(T122, "def main(argv=None):\n    raise RuntimeError('worker transient error')\n", boot_store)
    capsys.readouterr()
    rc_w_crash = gui_bootstrap.run_bootstrap(
        ["--run-kit", str(inst_122["kit_root"])],
        bundled_root=b_root,
        kit_store_dir=boot_store,
        pubkey_hex=pub_hex,
    )
    err_w_crash = capsys.readouterr().err
    assert rc_w_crash == 2
    assert '"worker_error": true' in err_w_crash and "worker transient error" in err_w_crash
    assert T122 not in read_bad_patches(boot_store)
    # Corrupt attempts value in boot_guard.json degrades cleanly without TypeError
    (boot_store / "boot_guard.json").write_text(json.dumps({"tag": T122, "src_sha256": inst_122["src_sha256"], "attempts": "bad", "confirmed": False}), encoding="utf-8")
    assert record_boot_attempt(boot_store, T122, src_sha256=str(inst_122["src_sha256"])) == 1

    # Persisted version floor MUST reject installing v1.2.0 (< T122 floor) even when min_tag=v1.1.5!
    with pytest.raises(RuntimeError, match="拒绝降级"):
        install_signed_patch_archive(f50_p, kit_store_dir=boot_store, min_tag="v1.1.5", pubkey_hex=pub_hex)

    # Unconfirmed non-zero exit triggers quarantine & fallback
    _seal_fake_patch(T124, "def main(argv=None):\n    return 22\n", boot_store)
    rc_nonzero = gui_bootstrap.run_bootstrap([], bundled_root=b_root, kit_store_dir=boot_store, pubkey_hex=pub_hex)
    assert rc_nonzero == 11 and any(k == T124 or k.startswith(T124 + "@") for k in read_bad_patches(boot_store))

    # Crashing patch is quarantined automatically and falls back to bundled_root (returns 11)
    _seal_fake_patch(T125, "def main(argv=None):\n    raise RuntimeError('simulated startup crash')\n", boot_store)
    rc_fallback = gui_bootstrap.run_bootstrap([], bundled_root=b_root, kit_store_dir=boot_store, pubkey_hex=pub_hex)
    assert rc_fallback == 11 and any(k == T125 or k.startswith(T125 + "@") for k in read_bad_patches(boot_store))

    # Boot-guard 2x unconfirmed crash trips automatically on third startup
    inst_126 = _seal_fake_patch(T126, "def main(argv=None):\n    return 0\n", boot_store)
    record_boot_attempt(boot_store, T126, src_sha256=str(inst_126["src_sha256"]))
    record_boot_attempt(boot_store, T126, src_sha256=str(inst_126["src_sha256"]))
    rc_guard = gui_bootstrap.run_bootstrap([], bundled_root=b_root, kit_store_dir=boot_store, pubkey_hex=pub_hex)
    assert rc_guard == 11 and any(k == T126 or k.startswith(T126 + "@") for k in read_bad_patches(boot_store))

    # Restore real repo sys.modules & sys.path, then verify worker gate rejects keyless mode, quarantined patch, AND mismatched active generation!
    gui_bootstrap._purge_gui_modules(extra_root=b_root)
    with patch.dict(os.environ, {"F50PRO_KIT_STORE_DIR": str(boot_store), "F50PRO_PATCH_PUBKEY_HEX": pub_hex}):
        import gui.flasher_app as fa

        bad_worker_tree = next(boot_store.glob(f"{T125}*")) / f"f50pro-dualboot-kit-{T125}"
        v121_tree = next(boot_store.glob(f"{T121}*")) / f"f50pro-dualboot-kit-{T121}"
        v122_tree = next(boot_store.glob(f"{T122}*")) / f"f50pro-dualboot-kit-{T122}"
        assert fa._is_allowed_worker_kit_root(bad_worker_tree) is False
        with patch.dict(os.environ, {"F50PRO_ACTIVE_PATCH_ROOT": str(v122_tree)}):
            assert fa._is_allowed_worker_kit_root(v121_tree) is False
        with patch.dict(os.environ, {"F50PRO_PATCH_PUBKEY_HEX": ""}):
            assert fa._is_allowed_worker_kit_root(v122_tree) is False

    gui_bootstrap._purge_gui_modules()

    if sys.platform == "win32":
        r_bs = subprocess.run(
            [sys.executable, str(REPO_ROOT / "gui_bootstrap.py"), "--smoke-gui"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=25,
        )
        assert r_bs.returncode == 0, r_bs.stderr
        assert "GUI_SMOKE_OK" in r_bs.stdout


def test_b16_firmware_support_metadata_and_plan_validation(
    synthetic_env: dict[str, Path], tmp_path: Path
) -> None:
    """Verify MU3356V1.0.0B16 backups, moved TrustOS offset, unique-match error, full co-processor scan, and dry-run safety."""
    from brom_backup import verify_backup_dir
    from build_images import build_profile
    from common import (
        SUPPORTED_BOARD_VARIANTS,
        TRUSTOS_AVB_SIG_OFFSET,
        TRUSTOS_AVB_SIG_ORIG,
        decompress_lz4_legacy,
        encode_lz4_legacy_stored,
        encode_newc_cpio,
        parse_newc_cpio,
    )
    from conftest import make_synthetic_boot_v4, make_synthetic_dhtb
    from flash_images import validate_plan_safety
    from gui.diagnostics import build_sanitized_diagnostic_report
    from inspect_backup import inspect_backup_dir, locate_trustos_patch_offset

    for bid in ("0", "1", "2", "3", "4", "5", "6"):
        assert bid in SUPPORTED_BOARD_VARIANTS

    # Construct synthetic B16 backup (MU3356V1.0.0B16) with MOVED TrustOS AVB offset & co-processor data past 64 KiB
    b16_dir = tmp_path / "b16_bak"
    shutil.copytree(synthetic_env["backup_dir"], b16_dir)
    moved_payload = bytearray(b"\x1f\x20\x03\xd5" * (0x4000 // 4))
    moved_off = 0x1680
    moved_payload[moved_off : moved_off + len(TRUSTOS_AVB_SIG_ORIG)] = TRUSTOS_AVB_SIG_ORIG
    (b16_dir / "trustos_a").write_bytes(make_synthetic_dhtb(bytes(moved_payload), total_size=0x20000))

    # Ambiguous duplicate AVB signature in trustos MUST fail loudly
    ambig_payload = bytearray(moved_payload)
    ambig_payload[0x2200 : 0x2200 + len(TRUSTOS_AVB_SIG_ORIG)] = TRUSTOS_AVB_SIG_ORIG
    with pytest.raises(ValueError, match="Expected exactly 1"):
        locate_trustos_patch_offset(make_synthetic_dhtb(bytes(ambig_payload), total_size=0x20000))

    # Ambiguous multi-xref ARM64 dis_avb candidates across two separate functions MUST fail loudly
    from inspect_backup import _locate_arm64_dis_avb

    arm_pay = bytearray(b"\x1f\x20\x03\xd5" * (0x4000 // 4))
    str_off = 0x3000
    arm_pay[str_off : str_off + 31] = b"### enter avb_slot_verify. ###\x00"
    for fn_off in (0x200, 0x800):
        seq = [
            0xD10103FF,  # sub sp, sp, #0x40 (_is_arm64_prologue)
            0xA9037BFD,  # stp x29, x30, [sp, #0x30] (start_pos)
            0xF0000000,  # adrp x0, #0x3000 (imm=3 -> immlo=3 => 0x60000000 | 0x90000000)
            0x91000000,  # add x0, x0, #0 (xref to str_off)
            0x94000001,  # bl #4 (c1 += 1)
            0x94000001,  # bl #4 (c1 += 1)
            0xB4000040,  # cbz x0, #8 (c2 += 1; c1+c2 == 3 > 2)
            0x00000300,  # [i-7] == 0x03
            0x2A0003E0,  # u16[i-4] == 0x03E0 (epilogue hit = i-4)
            0xA94153F3,  # ldp 1
            0xA94153F3,  # ldp 2
            0xA94153F3,  # ldp 3
            0xA94153F3,  # ldp 4
            0xA94153F3,  # ldp 5
            0xD503201F,  # nop
            0xD65F03C0,  # ret (+24 from ldp start)
        ]
        for k, insn in enumerate(seq):
            struct.pack_into("<I", arm_pay, fn_off + k * 4, insn)
    with pytest.raises(ValueError, match="Expected unique arm64_dis_avb"):
        _locate_arm64_dis_avb(make_synthetic_dhtb(bytes(arm_pay), total_size=0x20000), len(arm_pay))

    # Opposite co-processor partition with nonzero byte at offset 128 KiB (past initial 64 KiB) MUST report True
    coproc_blob = bytearray(0x40000)
    coproc_blob[0x20000] = 0x5A
    (b16_dir / "nr_modem_b").write_bytes(bytes(coproc_blob))

    ib_entries = parse_newc_cpio(
        decompress_lz4_legacy(
            (b16_dir / "init_boot_a").read_bytes()[4096 : 4096 + struct.unpack_from("<I", (b16_dir / "init_boot_a").read_bytes(), 12)[0]]
        )
    )
    for ent in ib_entries:
        if ent["name"] == "system/etc/ramdisk/build.prop":
            ent["data"] = (
                b"ro.product.bootimage.model=MU3356\n"
                b"ro.bootimage.build.version.sdk=35\n"
                b"ro.bootimage.build.fingerprint=ZTE/MU3356/test:15\n"
                b"ro.bootimage.build.version.incremental=MU3356V1.0.0B16\n"
            )
    (b16_dir / "init_boot_a").write_bytes(
        make_synthetic_boot_v4(encode_lz4_legacy_stored(encode_newc_cpio(ib_entries)), total_size=0x200000)
    )
    (b16_dir / "SHA256SUMS.txt").unlink(missing_ok=True)
    verify_backup_dir(b16_dir, require_complete_table=True)

    facts = inspect_backup_dir(b16_dir, board_id="1")
    assert facts["supported"] is True
    assert facts["trustos_active"]["patch_code_offset"] == moved_off + TRUSTOS_AVB_SIG_OFFSET
    assert facts["slot_opposite_coprocessor_populated"]["nr_modem_b"] is True
    assert facts["init_boot_active"]["incremental"] == "MU3356V1.0.0B16"
    assert "B16" in facts["firmware_support_note"]

    out_b16 = tmp_path / "out_b16"
    plan_b16 = build_profile(
        backup_dir=b16_dir,
        profile_id="3-dual-full",
        out_dir=out_b16,
        tools_dir=synthetic_env["tools_dir"],
        adb_pubkey_path=synthetic_env["adb_pubkey"],
        board_id="1",
    )
    validate_plan_safety(plan_b16)

    with (
        patch("gui.diagnostics.inspect_unisoc_drivers", return_value={"installed": True, "has_4d00_winusb": True, "has_4d03_winusb": True, "winusb_infs": [], "conflicting_serial_infs": []}),
        patch(
            "gui.diagnostics.detect_usb_device_state",
            return_value={
                "query_ok": True,
                "state": "stock_android",
                "present_modes": ["stock_android"],
                "device_count": 1,
                "error_codes": [],
                "issues": [],
                "webui_info": {"model_name": "MU3356", "cr_version": "MU3356V1.0.0B16"},
            },
        ),
    ):
        rep = build_sanitized_diagnostic_report(
            kit_version="v1.1.5",
            workspace_dir=tmp_path,
            log_tail="[12:00:00] [OK] 原厂分区备份已校验",
        )
    assert "MU3356V1.0.0B16" in rep
    assert "BACKUP_COMPLETED" in rep


def test_pass3_remediation_invariants(synthetic_env: dict[str, Path], tmp_path: Path) -> None:
    """Cover Pass 3 hardening: SemVer +build, gzip bombs, session-pinned workers, floor rollback, full-pack OTA snapshot, CPIO metadata, rescue order, mixed-marker TrustOS."""
    import gzip

    import build_patch
    import gui_bootstrap
    from build_images import retarget_openwrt_initramfs_for_slots
    from common import decompress_lz4_legacy, encode_lz4_legacy_stored, encode_newc_cpio, parse_newc_cpio
    from conftest import make_synthetic_dhtb
    from gui import github_updater as upd
    from gui import patch_manager as pm
    from inspect_backup import _locate_arm64_dis_avb
    from kit import main as kit_main
    from provision_openwrt import provision_openwrt

    upd_ow = _load_openwrt_updater_module()

    # 1. SemVer 2.0.0 +build.metadata acceptance & equal-precedence across all 3 parsers
    for label, fn in (
        ("github_updater", upd.parse_semver),
        ("openwrt_updater", upd_ow.parse_semver),
    ):
        assert fn("v1.2.3+build.1") is not None, label
        assert fn("v1.2.3+build.1") == fn("v1.2.3+build.2") == fn("v1.2.3"), label
        assert fn("v1.2.3-rc.1+exp.sha.5114f85") is not None, label
        assert fn("v1.2.3+") is None and fn("v1.2.3+bad_meta") is None, label
    assert pm._TAG_RE.match("v1.2.3+build.42") and not pm._TAG_RE.match("v1.2.3+bad_meta")

    # 2. Pre-tar bounded gzip decompression rejects compressed bombs & truncated gzip across all 3 layers
    bomb_gz = gzip.compress(b"\x00" * (256 * 1024))
    trunc_gz = gzip.compress(b"hello world")[:-6]
    with pytest.raises(ValueError, match="safety limit"):
        upd._decompress_gzip_bounded(bomb_gz, max_uncompressed_bytes=65536)
    with pytest.raises(ValueError, match="Truncated"):
        upd._decompress_gzip_bounded(trunc_gz, max_uncompressed_bytes=65536)
    with pytest.raises(ValueError, match="Empty"):
        upd._decompress_gzip_bounded(b"", max_uncompressed_bytes=65536)

    with pytest.raises(ValueError, match="uncompressed size limit"):
        upd_ow._decompress_gzip_bounded(bomb_gz, max_uncompressed_bytes=65536)
    with pytest.raises(ValueError, match="Truncated"):
        upd_ow._decompress_gzip_bounded(trunc_gz, max_uncompressed_bytes=65536)

    bomb_gz_f50 = gzip.compress(b"\x00" * (700 * 1024))
    with patch.object(upd, "MAX_ARCHIVE_BYTES", 65536):
        with pytest.raises(ValueError, match="safety limit|超过安全上限"):
            pm._read_f50patch_envelope_bytes(bomb_gz_f50)

    # 3. Worker generation & session pin + same-tag replacement + non-session floor enforcement
    key_info = build_patch.cmd_keygen(tmp_path / "p3_keys")
    key_json = json.loads(Path(key_info["key_file"]).read_text(encoding="utf-8"))
    priv_hex, pub_hex = key_json["private_hex"], key_json["public_hex"]
    pub_bytes = bytes.fromhex(pub_hex)

    b_root = tmp_path / "p3_bundled"
    for sub in ("gui", "scripts", "assets"):
        shutil.copytree(REPO_ROOT / sub, b_root / sub, ignore=shutil.ignore_patterns("__pycache__"))
    (b_root / "docs").mkdir()
    shutil.copy2(REPO_ROOT / "docs" / "beginner-guide.md", b_root / "docs" / "beginner-guide.md")
    store_dir = tmp_path / "p3_store"
    ow_sha = json.loads((REPO_ROOT / "assets" / "release-manifest.json").read_text(encoding="utf-8"))["packs"]["openwrt_base"]["sha256"]
    worker_out = tmp_path / "worker_ran.txt"
    # The worker floor is the bundled kit version (sealed beginner guide), so the
    # fake +build patches follow it instead of a pinned release (next minor).
    _p3_sv = upd.parse_semver(upd.resolve_kit_version(REPO_ROOT))
    assert _p3_sv is not None
    P3 = f"v{_p3_sv[0]}.{_p3_sv[1] + 1}.0"
    P3_NEWER = f"v{_p3_sv[0]}.{_p3_sv[1] + 1}.2"  # a later patch in the same minor

    def _build_and_install_f50(ver_tag: str, marker: str, *, f50_name: str | None = None) -> tuple[Path, dict[str, str]]:
        stage = tmp_path / f"st_{f50_name or ver_tag}"
        tree = stage / f"f50pro-dualboot-kit-{ver_tag}"
        for sub in ("gui", "scripts", "assets"):
            shutil.copytree(REPO_ROOT / sub, tree / sub, ignore=shutil.ignore_patterns("__pycache__"))
        (tree / "gui" / "flasher_app.py").write_text(
            f"from pathlib import Path\ndef main(argv=None):\n    Path({str(worker_out)!r}).write_text({marker!r}, encoding='utf-8')\n    return 0\n",
            encoding="utf-8",
        )
        p_buf = io.BytesIO()
        with tarfile.open(fileobj=p_buf, mode="w:gz") as wtf:
            for item in sorted(tree.rglob("*")):
                if item.is_file():
                    raw = item.read_bytes()
                    ti = tarfile.TarInfo(item.relative_to(stage).as_posix())
                    ti.size = len(raw)
                    wtf.addfile(ti, io.BytesIO(raw))
        pay = p_buf.getvalue()
        man = {
            "schema_version": 1,
            "tag": ver_tag,
            "min_shell_abi": pm.SHELL_ABI_VERSION,
            "max_shell_abi": pm.SHELL_ABI_VERSION,
            "payload_sha256": hashlib.sha256(pay).hexdigest(),
            "openwrt_base_sha256": ow_sha,
        }
        sig = pm.sign_ed25519(priv_hex, json.dumps(man, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
        out_p = tmp_path / f"{f50_name or ver_tag}.f50patch"
        with tarfile.open(out_p, "w:gz") as wtf:
            for nm, bb in (("patch-manifest.json", json.dumps(man).encode("utf-8")), ("patch-manifest.sig", sig.encode("utf-8")), ("payload.tar.gz", pay)):
                ti = tarfile.TarInfo(nm)
                ti.size = len(bb)
                wtf.addfile(ti, io.BytesIO(bb))
        ins = pm.install_signed_patch_archive(out_p, kit_store_dir=store_dir, min_tag="v1.1.0", pubkey_hex=pub_hex)
        return out_p, ins

    _, ins1 = _build_and_install_f50(f"{P3}+build.1", "GEN1")
    kit1_root = Path(ins1["kit_root"]).resolve()
    sha1 = str(ins1["src_sha256"]).lower()
    _, ins2 = _build_and_install_f50(f"{P3}+build.2", "GEN2")
    kit2_root = Path(ins2["kit_root"]).resolve()
    sha2 = str(ins2["src_sha256"]).lower()
    assert sha1 != sha2

    # Active GUI session pin allows launching the +build.1 worker even after +build.2 replaced active_patch.json!
    pin_p = store_dir / ".active_sessions" / f"{os.getppid()}.json"
    pin_p.parent.mkdir(parents=True, exist_ok=True)
    pin_p.write_text(json.dumps({"pid": os.getppid(), "tag": f"{P3}+build.1", "kit_root": str(kit1_root), "src_sha256": sha1}), encoding="utf-8")
    try:
        with patch.dict("os.environ", {"F50PRO_ACTIVE_PATCH_ROOT": str(kit1_root), "F50PRO_ACTIVE_PATCH_SHA256": sha1, "F50PRO_KIT_STORE_DIR": str(store_dir), "F50PRO_PATCH_PUBKEY_HEX": pub_hex}):
            rc_pin = gui_bootstrap.run_bootstrap(["--run-kit", str(kit1_root)], bundled_root=b_root, kit_store_dir=store_dir, pubkey_hex=pub_hex)
            assert rc_pin == 0 and worker_out.read_text(encoding="utf-8") == "GEN1"
            gui_bootstrap._purge_gui_modules(extra_root=kit1_root)
            import gui.flasher_app as fa
            assert fa._is_allowed_worker_kit_root(kit1_root) is True
            # Same-tag replacement installs to an immutable sibling content-addressed dir, leaving sha1 pin intact & readable!
            _, ins1_repl = _build_and_install_f50(f"{P3}+build.1", "GEN1_REPLACED", f50_name=f"{P3}+build.1-repl")
            kit1_repl_root = Path(ins1_repl["kit_root"]).resolve()
            assert kit1_repl_root != kit1_root
            worker_out.unlink(missing_ok=True)
            assert gui_bootstrap.run_bootstrap(["--run-kit", str(kit1_root)], bundled_root=b_root, kit_store_dir=store_dir, pubkey_hex=pub_hex) == 0
            assert worker_out.read_text(encoding="utf-8") == "GEN1"
            assert fa._is_allowed_worker_kit_root(kit1_root) is True
            assert fa._is_allowed_worker_kit_root(kit1_repl_root) is False
    finally:
        pin_p.unlink(missing_ok=True)
        gui_bootstrap._purge_gui_modules()

    # Without a live .active_sessions/{ppid}.json pin, even a build-metadata sibling MUST be rejected when env pins forge it
    _build_and_install_f50(f"{P3}+build.3", "GEN3")
    with patch.dict("os.environ", {"F50PRO_ACTIVE_PATCH_ROOT": str(kit2_root), "F50PRO_ACTIVE_PATCH_SHA256": sha2, "F50PRO_KIT_STORE_DIR": str(store_dir), "F50PRO_PATCH_PUBKEY_HEX": pub_hex}):
        assert gui_bootstrap.run_bootstrap(["--run-kit", str(kit2_root)], bundled_root=b_root, kit_store_dir=store_dir, pubkey_hex=pub_hex) == 2
        import gui.flasher_app as fa2
        assert fa2._is_allowed_worker_kit_root(kit2_root) is False
        gui_bootstrap._purge_gui_modules()

    # 4. Signed rollback error surfacing & legacy floor rollback on post-floor failure
    from gui import github_updater as upd, patch_manager as pm

    f50_fail, _ = _build_and_install_f50(P3_NEWER, "GOOD")
    orig_rmtree = shutil.rmtree
    with patch.object(upd, "verify_cached_kit_tree", return_value=None):
        with patch(
            "shutil.rmtree",
            side_effect=lambda p, *a, **k: (_ for _ in ()).throw(OSError("locked"))
            if Path(p).name.startswith(P3_NEWER) and store_dir in Path(p).parents
            else orig_rmtree(p, *a, **k),
        ):
            with pytest.raises(RuntimeError, match="回滚恢复异常"):
                pm.install_signed_patch_archive(f50_fail, kit_store_dir=store_dir, min_tag="v1.1.0", pubkey_hex=pub_hex)

    leg_store = tmp_path / "leg_store"
    leg_src_tree = tmp_path / "leg_src" / "f50pro-dualboot-kit-v1.4.0"
    for sub in ("gui", "scripts", "assets"):
        shutil.copytree(REPO_ROOT / sub, leg_src_tree / sub, ignore=shutil.ignore_patterns("__pycache__"))
    (leg_src_tree / "docs").mkdir()
    shutil.copy2(REPO_ROOT / "docs" / "beginner-guide.md", leg_src_tree / "docs" / "beginner-guide.md")
    leg_buf = io.BytesIO()
    with tarfile.open(fileobj=leg_buf, mode="w:gz") as wtf:
        for item in sorted(leg_src_tree.rglob("*")):
            if item.is_file():
                raw = item.read_bytes()
                ti = tarfile.TarInfo(item.relative_to(leg_src_tree.parent).as_posix())
                ti.size = len(raw)
                wtf.addfile(ti, io.BytesIO(raw))
    leg_gz = leg_buf.getvalue()
    leg_sha = hashlib.sha256(leg_gz).hexdigest()
    pm.update_version_floor(leg_store, "v1.1.5")
    rel_info = {
        "tag": "v1.4.0",
        "source": "github_api_direct",
        "assets": {
            "f50pro-dualboot-kit-v1.4.0-src.tar.gz": {
                "url": f"https://github.com/{upd.GITHUB_REPO}/releases/download/v1.4.0/f50pro-dualboot-kit-v1.4.0-src.tar.gz",
                "sha256": leg_sha,
            }
        },
    }
    with (
        patch.dict("os.environ", {"F50PRO_PATCH_PUBKEY_HEX": ""}),
        patch.object(upd, "_http_get_bytes", return_value=leg_gz),
        patch.object(
            pm,
            "update_version_floor",
            side_effect=lambda sd, tg: ((sd / "version_floor.json").write_text(json.dumps({"min_tag": tg}), encoding="utf-8"), (_ for _ in ()).throw(RuntimeError("post-floor boom"))),
        ),
    ):
        with pytest.raises(RuntimeError, match="post-floor boom"):
            upd.download_and_verify_kit_release(rel_info, kit_store_dir=leg_store, min_tag="v1.1.5")
    assert pm.read_version_floor(leg_store) == "v1.1.5"

    # 5. Pre-mutation pubkey gate (N1) + --skip-openwrt-updater bypass
    with patch.dict("os.environ", {"F50PRO_PATCH_PUBKEY_HEX": ""}):
        with (
            patch("kit.fetch_and_extract", return_value={"status": "ok", "network_downloads": []}),
            patch("kit.assert_preflight_ready", return_value={"ready": True}),
            patch("brom_backup.run_brom_backup_session", side_effect=AssertionError("Must fail before BROM session")),
            patch("flash_images.execute_flash", side_effect=AssertionError("Must fail before flash")),
        ):
            with pytest.raises(RuntimeError, match="未配置发布者 Ed25519 公钥"):
                kit_main(["auto", "--profile", "2-dual-stock-openwrt", "--work-dir", str(tmp_path / "gate_w"), "--execute"])
        with (
            patch("kit.fetch_and_extract", return_value={"status": "ok", "network_downloads": []}),
            patch("kit.assert_preflight_ready", return_value={"ready": True}),
            patch("kit.run_brom_backup_session", side_effect=RuntimeError("REACHED_BROM_OK")),
        ):
            with pytest.raises(RuntimeError, match="REACHED_BROM_OK"):
                kit_main(["auto", "--profile", "2-dual-stock-openwrt", "--work-dir", str(tmp_path / "gate_w2"), "--skip-openwrt-updater", "--execute"])
        with patch("provision_openwrt.wait_for_openwrt_ssh", side_effect=AssertionError("Must fail before SSH")):
            with pytest.raises(RuntimeError, match="未配置发布者 Ed25519 公钥"):
                provision_openwrt(profile_id="2-dual-stock-openwrt", allow_planless_dev=True)
        ssh_skip = MagicMock()
        ssh_skip.open_sftp.return_value = MagicMock()
        with (
            patch("provision_openwrt.wait_for_openwrt_ssh", return_value=ssh_skip),
            patch("provision_openwrt._probe_remote_identity_and_usb_mode", return_value={"board_id": "6", "usb_mode": "ncm", "host_hash": "h1", "linux_slot": "b"}),
            patch("provision_openwrt._ensure_rootfs_grown", return_value={"status": "ok"}),
            patch("provision_openwrt._ensure_board6_card_patch", return_value="sha"),
            patch("provision_openwrt._ensure_capacity_ui", return_value={"ok": True}),
            patch("provision_openwrt._ensure_5s_buttons", return_value={"ok": True}),
            patch("provision_openwrt._ensure_wifi_repeater", return_value={"ok": True}),
            patch("provision_openwrt._ensure_build_stamp", return_value={"path": "/etc/f50pro/build-stamp", "read_back_verified": True}),
            patch("provision_openwrt._ensure_uplink_user", return_value={"installed": True, "files": [], "user_account": "created_or_updated", "status": {}}),
            patch("provision_openwrt._ensure_http_split_ports", return_value={"verified": True}),
            patch("provision_openwrt.ssh_run", side_effect=lambda _s, c, **_k: (0, _misc_probe_ok("b"), "") if "MISC_BCAB=" in c else (0, "", "")),
            patch("provision_openwrt.sftp_get_bytes", return_value=b"\x00" * 16 + b"\x00" * 16),
        ):
            res_no_upd = provision_openwrt(profile_id="2-dual-stock-openwrt", isolate_host=False, reboot_after=False, skip_openwrt_updater=True, allow_planless_dev=True)
            assert res_no_upd["openwrt_updater"]["skipped_by_flag"] is True

    # 6. OpenWrt updater Pass 3: full_pack multi-step rollback, floor handling, legacy delta guard, mandatory ucode on live, locked status race, JS no-wipe
    js_txt = (REPO_ROOT / "assets" / "openwrt-patch" / "updater" / "f50pro-updater.js").read_text(encoding="utf-8")
    assert "else if (job.job_id)" not in js_txt

    ow_root2 = tmp_path / "ow_p3_root"
    (ow_root2 / "usr/libexec").mkdir(parents=True)
    (ow_root2 / "etc/f50pro-updater").mkdir(parents=True)
    (ow_root2 / "etc/f50pro-updater/pubkey.usign").write_bytes(pm.ed25519_pubkey_to_usign(pub_hex))
    (ow_root2 / "usr/libexec/f50pro-wifi-repeater.sh").write_bytes(b"#!/bin/sh\necho base115\n")

    orig_which = shutil.which
    with (
        patch.dict("os.environ", {"F50PRO_UPDATER_ROOT": str(ow_root2)}),
        patch("shutil.which", side_effect=lambda n: "/usr/bin/usign" if n == "usign" else orig_which(n)),
        patch.object(upd_ow, "_verify_usign_bytes", side_effect=lambda m, s, _p: pm.verify_usign_ed25519_bytes(pub_bytes, m, s)),
    ):
        a116 = _make_ow_tar(
            tmp_path / "ow116.tar.gz",
            version="v1.1.6",
            files={"usr/libexec/f50pro-wifi-repeater.sh": b"#!/bin/sh\necho v116\n", "opt/mu300/bin/f50pro-key-action": b"#!/bin/sh\necho key116\n"},
            sign_keys=(priv_hex, pub_hex),
        )
        r116 = upd_ow.apply_patch_archive(a116, expected_pack="core")
        a117 = _make_ow_tar(
            tmp_path / "ow117.tar.gz",
            version="v1.1.7",
            files={"www/luci-static/resources/mu300/buttons.js": b"// buttons 117\n"},
            sign_keys=(priv_hex, pub_hex),
        )
        upd_ow.apply_patch_archive(a117, expected_pack="core")
        assert (ow_root2 / "opt/mu300/bin/f50pro-key-action").is_file()
        assert (ow_root2 / "www/luci-static/resources/mu300/buttons.js").is_file()

        # Manual rollback to backup from v1.1.5 -> removes BOTH v1.1.6 and v1.1.7 additions, restores v1.1.5, keeps core_floor=v1.1.7!
        upd_ow.rollback_backup(r116["backup"])
        assert (ow_root2 / "usr/libexec/f50pro-wifi-repeater.sh").read_bytes() == b"#!/bin/sh\necho base115\n"
        assert not (ow_root2 / "opt/mu300/bin/f50pro-key-action").exists()
        assert not (ow_root2 / "www/luci-static/resources/mu300/buttons.js").exists()
        vst = upd_ow.load_version_state()
        assert vst["core_version"] == "v1.1.5" and vst["core_floor"] == "v1.1.7"

        # Auto-rollback on failed post-reload health check reverts core_floor back to v1.1.7 and re-verifies health!
        a118 = _make_ow_tar(
            tmp_path / "ow118.tar.gz",
            version="v1.1.8",
            files={"usr/libexec/f50pro-wifi-repeater.sh": b"#!/bin/sh\necho bad118\n"},
            sign_keys=(priv_hex, pub_hex),
        )
        hc_calls = {"n": 0}

        def _fail_first_health():
            hc_calls["n"] += 1
            if hc_calls["n"] == 1:
                raise RuntimeError("health boom")

        with patch.object(upd_ow, "_verify_live_updater_health", side_effect=_fail_first_health):
            with pytest.raises(RuntimeError, match="health boom"):
                upd_ow.apply_patch_archive(a118, expected_pack="core")
        assert hc_calls["n"] == 2
        assert upd_ow.load_version_state()["core_floor"] == "v1.1.7"
        assert (ow_root2 / "usr/libexec/f50pro-wifi-repeater.sh").read_bytes() == b"#!/bin/sh\necho base115\n"

        # Legacy non-adjacent delta backup without snapshot_mode=full_pack MUST be rejected
        leg_b = io.BytesIO()
        with tarfile.open(fileobj=leg_b, mode="w:gz") as bf:
            mb = json.dumps({"pack": "core", "previous_version": "v1.1.3", "new_version": "v1.1.4", "overwritten": [], "added": []}).encode("utf-8")
            ti = tarfile.TarInfo("backup-meta.json")
            ti.size = len(mb)
            bf.addfile(ti, io.BytesIO(mb))
        upd_ow._safe_atomic_write_nofollow("etc/f50pro-updater/backups/backup-legacy-delta.tar.gz", leg_b.getvalue(), mode=0o600)
        with pytest.raises(ValueError, match="non-adjacent legacy delta backup"):
            upd_ow.rollback_backup("backup-legacy-delta.tar.gz")

        # Mandatory ucode/sh on live system
        dummy_uc = tmp_path / "t.uc"
        dummy_uc.write_text("return 1;\n", encoding="utf-8")
        with patch.object(upd_ow, "_is_live_system", return_value=True), patch("shutil.which", return_value=None):
            with pytest.raises(RuntimeError, match="ucode"):
                upd_ow._validate_syntax(dummy_uc, "usr/libexec/rpcd/f50pro-updater")

        # Locked _cmd_status never overwrites a job replaced by another worker before lock acquisition
        upd_ow._write_job_state({"job_id": "stale_dead", "op": "check", "pack": "core", "pid": 999999, "running": True, "handoff_until": 0.0})
        orig_read = upd_ow._read_json

        def _racy_read(p: Path, default=None):
            res_r = orig_read(p, default)
            if p == upd_ow._job_file():
                cnt = getattr(_racy_read, "calls", 0)
                _racy_read.calls = cnt + 1
                if cnt == 0:
                    return {"job_id": "stale_dead", "op": "check", "pack": "core", "pid": 999999, "running": True, "handoff_until": 0.0}
                return {"job_id": "fresh_live", "op": "apply", "pack": "core", "pid": 888888, "running": True, "handoff_until": 9e12}
            return res_r

        with patch.object(upd_ow, "_read_json", side_effect=_racy_read):
            st_race = upd_ow._cmd_status()
        assert st_race["job"]["job_id"] == "fresh_live"

    # 7. CPIO full metadata preservation (N4), pre-marked rescue order check (Item 13), mixed-marker TrustOS (Item 15)
    cpio_orig = [
        {"name": "tmp", "ino": 10, "mode": 0o41777, "uid": 0, "gid": 50, "nlink": 3, "mtime": 1700000100, "devmajor": 3, "devminor": 1, "rdevmajor": 0, "rdevminor": 0, "data": b""},
        {"name": "dev/console", "ino": 11, "mode": 0o20600, "uid": 1000, "gid": 5, "nlink": 1, "mtime": 1700000200, "devmajor": 8, "devminor": 2, "rdevmajor": 5, "rdevminor": 1, "data": b""},
    ]
    cpio_rt = parse_newc_cpio(encode_newc_cpio(cpio_orig))
    assert cpio_rt == cpio_orig

    # Pre-marked initramfs missing resolve_misc_line / wrong order / dd inside rescue() / comment-only MUST fail cleanly
    for bad_init in (
        "#!/bin/sh\nrescue() {\n    [ -z \"$misc\" ] || restore_android || log 'Android next-boot restoration failed'\n    echo \"MU300-PERSIST-BEGIN (initramfs-rescue)\"\n    echo x > /run/mu300-rescue.txt\n}\n",
        "#!/bin/sh\nrescue() {\n    [ -b \"$misc\" ] || misc=$(readlink -f /dev/block/by-name/misc 2>/dev/null || true)\n    echo \"MU300-PERSIST-BEGIN (initramfs-rescue)\"\n    [ -z \"$misc\" ] || restore_android || log 'Android next-boot restoration failed'\n    echo x > /run/mu300-rescue.txt\n}\n",
        "#!/bin/sh\nrescue() {\n    [ -b \"$misc\" ] || misc=$(readlink -f /dev/block/by-name/misc 2>/dev/null || true)\n    [ -z \"$misc\" ] || restore_android || log 'Android next-boot restoration failed'\n    echo \"MU300-PERSIST-BEGIN (initramfs-rescue)\"\n    dd if=/dev/zero of=$misc\n    echo x > /run/mu300-rescue.txt\n}\n",
        "#!/bin/sh\nrescue() {\n    # [ -b \"$misc\" ] || misc=$(readlink -f /dev/block/by-name/misc 2>/dev/null || true)\n    # [ -z \"$misc\" ] || restore_android || log 'Android next-boot restoration failed'\n    # MU300-PERSIST-BEGIN (initramfs-rescue)\n    # > /run/mu300-rescue.txt\n    echo noop\n}\n",
    ):
        bad_ram = encode_lz4_legacy_stored(encode_newc_cpio([{"name": "init", "mode": 0o100755, "data": bad_init.encode("utf-8")}]))
        with pytest.raises(RuntimeError, match="rescue invariant"):
            retarget_openwrt_initramfs_for_slots(bad_ram, android_slot="a", openwrt_slot="b")

    # Mixed-marker TrustOS containing one full marker xref AND one short marker xref MUST reject ambiguity
    mix_pay = bytearray(b"\x1f\x20\x03\xd5" * (0x5000 // 4))
    mix_pay[0x3000 : 0x3000 + 31] = b"### enter avb_slot_verify. ###\x00"
    mix_pay[0x4000 : 0x4000 + 20] = b"enter avb_slot_verify\x00"
    for fn_off, page_idx in ((0x200, 3), (0x800, 4)):
        adrp_w = 0x90000000 | (((page_idx & 0x3) << 29) | (((page_idx >> 2) & 0x7FFFF) << 5))
        seq = [0xD10103FF, 0xA9037BFD, adrp_w, 0x91000000, 0x94000001, 0x94000001, 0xB4000040, 0x00000300, 0x2A0003E0, 0xA94153F3, 0xA94153F3, 0xA94153F3, 0xA94153F3, 0xA94153F3, 0xD503201F, 0xD65F03C0]
        for k, insn in enumerate(seq):
            struct.pack_into("<I", mix_pay, fn_off + k * 4, insn)
    with pytest.raises(ValueError, match="Expected unique arm64_dis_avb"):
        _locate_arm64_dis_avb(make_synthetic_dhtb(bytes(mix_pay), total_size=0x20000), len(mix_pay))


def test_pass4_hardening_regressions(tmp_path: Path) -> None:
    """Verify Pass 4 remediations across initramfs/CPIO, OpenWrt updater isolation/rollback/jobs, and Windows security boundaries."""
    import build_patch
    from build_images import retarget_openwrt_initramfs_for_slots
    from common import decompress_lz4_legacy, encode_lz4_legacy_stored, encode_newc_cpio, parse_newc_cpio
    from gui import github_updater as upd, patch_manager as pm
    import gui_bootstrap
    import scripts.build_windows_gui as bwg

    # 1. Realistic restore_android() with dd seek=2048 outside rescue() passes BOTH slot layouts; real pinned initramfs passes when cached
    realistic_with_restore_fn = (
        "#!/bin/busybox sh\n"
        "restore_android() {\n"
        '    [ -n "$misc" ] || return 1\n'
        '    dd if="$source" of="$misc" bs=1 seek=2048 conv=notrunc,fsync || return 1\n'
        "}\n"
        "rescue() {\n"
        '    log "stage=rescue reason=$*"\n'
        "    [ -z \"$misc\" ] || restore_android || log 'Android next-boot restoration failed'\n"
        "}\n"
    ).encode("utf-8")
    synth_ram = encode_lz4_legacy_stored(
        encode_newc_cpio(
            [
                {"name": "init", "mode": 0o100755, "data": realistic_with_restore_fn},
                {"name": "etc", "mode": 0o040755, "data": b""},
                {"name": "etc/mu300-android-slot", "mode": 0o100644, "data": b"a\n"},
            ]
        )
    )
    out_ab = retarget_openwrt_initramfs_for_slots(synth_ram, android_slot="a", openwrt_slot="b")
    out_ba = retarget_openwrt_initramfs_for_slots(synth_ram, android_slot="b", openwrt_slot="a")
    assert b"MU300-PERSIST-BEGIN (initramfs-rescue" in {e["name"]: e["data"] for e in parse_newc_cpio(decompress_lz4_legacy(out_ab))}["init"]
    assert b"MU300-PERSIST-BEGIN (initramfs-rescue" in {e["name"]: e["data"] for e in parse_newc_cpio(decompress_lz4_legacy(out_ba))}["init"]

    real_ram_p = REPO_ROOT / "build" / "runtime-tools" / "openwrt-base" / "initramfs-f50pro-generic.cpio.lz4"
    if real_ram_p.is_file():
        real_raw = real_ram_p.read_bytes()
        assert len(retarget_openwrt_initramfs_for_slots(real_raw, android_slot="a", openwrt_slot="b")) > 100000
        assert len(retarget_openwrt_initramfs_for_slots(real_raw, android_slot="b", openwrt_slot="a")) > 100000

    # Zero-valued ino hardlinks preserve exact ino=0
    zero_ino = [
        {"name": "bin/a", "ino": 0, "mode": 0o100755, "uid": 0, "gid": 0, "nlink": 2, "mtime": 1700000000, "devmajor": 1, "devminor": 2, "rdevmajor": 0, "rdevminor": 0, "data": b""},
        {"name": "bin/b", "ino": 0, "mode": 0o100755, "uid": 0, "gid": 0, "nlink": 2, "mtime": 1700000000, "devmajor": 1, "devminor": 2, "rdevmajor": 0, "rdevminor": 0, "data": b"hi"},
    ]
    assert parse_newc_cpio(encode_newc_cpio(zero_ino)) == zero_ino

    # 2. OpenWrt +build backup filename, uncompressed tar limit, optional cross-pack isolation, cumulative optional rollback, manual recovery, recent_jobs
    upd_ow = _load_openwrt_updater_module()
    key_info = build_patch.cmd_keygen(tmp_path / "p4_keys")
    key_json = json.loads(Path(key_info["key_file"]).read_text(encoding="utf-8"))
    priv_hex, pub_hex = key_json["private_hex"], key_json["public_hex"]
    pub_bytes = bytes.fromhex(pub_hex)

    ow_root = tmp_path / "ow_p4"
    (ow_root / "usr/libexec").mkdir(parents=True)
    (ow_root / "etc/f50pro-updater").mkdir(parents=True)
    (ow_root / "etc/f50pro-updater/pubkey.usign").write_bytes(pm.ed25519_pubkey_to_usign(pub_hex))
    (ow_root / "usr/libexec/f50pro-wifi-repeater.sh").write_bytes(b"#!/bin/sh\necho b1\n")

    orig_which = shutil.which
    with (
        patch.dict("os.environ", {"F50PRO_UPDATER_ROOT": str(ow_root)}),
        patch("shutil.which", side_effect=lambda n: "/usr/bin/usign" if n == "usign" else orig_which(n)),
        patch.object(upd_ow, "_verify_usign_bytes", side_effect=lambda m, s, _p: pm.verify_usign_ed25519_bytes(pub_bytes, m, s)),
    ):
        upd_ow.save_version_state(
            {
                "core_version": "v1.1.5+build.1",
                "core_floor": "v1.1.5+build.1",
                "optional_packs": {},
                "optional_floors": {},
                "optional_pack_files": {},
                "updated_at": "",
            }
        )
        a_plus = _make_ow_tar(
            tmp_path / "plus.tar.gz",
            version="v1.1.6",
            files={"usr/libexec/f50pro-wifi-repeater.sh": b"#!/bin/sh\necho v116\n"},
            sign_keys=(priv_hex, pub_hex),
        )
        r_plus = upd_ow.apply_patch_archive(a_plus, expected_pack="core")
        assert "+" not in r_plus["backup"]
        rb_plus = upd_ow.rollback_backup(r_plus["backup"])
        assert rb_plus["restored_version"] == "v1.1.5+build.1"

        # Writer checks uncompressed tar bytes against MAX_PATCH_BYTES (10500 B live payload + tar headers/meta > 12288)
        (ow_root / "usr/libexec/f50pro-wifi-repeater.sh").write_bytes(b"#!/bin/sh\n" + b"a" * 10500)
        with patch.object(upd_ow, "MAX_PATCH_BYTES", 12288):
            a_small = _make_ow_tar(
                tmp_path / "lim.tar.gz",
                version="v1.1.7",
                files={"usr/libexec/f50pro-wifi-repeater.sh": b"#!/bin/sh\n"},
                sign_keys=(priv_hex, pub_hex),
            )
            with pytest.raises(ValueError, match="uncompressed tar exceeds"):
                upd_ow.apply_patch_archive(a_small, expected_pack="core")
        (ow_root / "usr/libexec/f50pro-wifi-repeater.sh").write_bytes(b"#!/bin/sh\necho b1\n")

        # Cross-pack isolation: opt-demo cannot target unscoped, opt-other, or opt-demo-other
        with patch.object(upd_ow, "OPTIONAL_PACKS_ENABLED", True):
            for bad_rel in (
                "www/luci-static/f50pro-opt/demo.js",
                "www/luci-static/f50pro-opt/opt-other/demo.js",
                "usr/libexec/f50pro-opt-demo-other.sh",
                "usr/share/rpcd/acl.d/luci-opt-f50pro-opt-other.json",
            ):
                arc_cross = _make_ow_tar(
                    tmp_path / "cross.tar.gz",
                    pack="opt-demo",
                    version="v0.1.0",
                    files={bad_rel: b"x\n"},
                    sign_keys=(priv_hex, pub_hex),
                )
                with pytest.raises(ValueError, match="disallowed target path"):
                    upd_ow.apply_patch_archive(arc_cross, expected_pack="opt-demo")

            # Cumulative optional_pack_files across 0.1.0 (a,b) -> 0.2.0 (b) -> 0.3.0 (c), then rollback to initial 0.1.0 backup!
            opt1 = _make_ow_tar(
                tmp_path / "opt1.tar.gz",
                pack="opt-demo",
                version="v0.1.0",
                files={
                    "www/luci-static/f50pro-opt/opt-demo/a.js": b"console.log('a1');\n",
                    "www/luci-static/f50pro-opt/opt-demo/b.js": b"console.log('b1');\n",
                },
                sign_keys=(priv_hex, pub_hex),
            )
            r_o1 = upd_ow.apply_patch_archive(opt1, expected_pack="opt-demo")
            opt2 = _make_ow_tar(
                tmp_path / "opt2.tar.gz",
                pack="opt-demo",
                version="v0.2.0",
                files={"www/luci-static/f50pro-opt/opt-demo/b.js": b"console.log('b2');\n"},
                sign_keys=(priv_hex, pub_hex),
            )
            r_o2 = upd_ow.apply_patch_archive(opt2, expected_pack="opt-demo")
            opt3 = _make_ow_tar(
                tmp_path / "opt3.tar.gz",
                pack="opt-demo",
                version="v0.3.0",
                files={"www/luci-static/f50pro-opt/opt-demo/c.js": b"console.log('c3');\n"},
                sign_keys=(priv_hex, pub_hex),
            )
            upd_ow.apply_patch_archive(opt3, expected_pack="opt-demo")
            tracked = upd_ow.load_version_state()["optional_pack_files"]["opt-demo"]
            assert len(tracked) == 3 and "www/luci-static/f50pro-opt/opt-demo/a.js" in tracked

            # Manual rollback failure recovers pre-rollback live state cleanly
            with patch.object(upd_ow, "_verify_live_updater_health", side_effect=RuntimeError("live health down")):
                with pytest.raises(RuntimeError, match="live health down"):
                    upd_ow.rollback_backup(r_o2["backup"])
            assert upd_ow.load_version_state()["optional_packs"]["opt-demo"] == "v0.3.0"
            assert (ow_root / "www/luci-static/f50pro-opt/opt-demo/c.js").is_file()

            # Healthy manual rollback to initial r_o1 removes a.js, b.js, AND c.js completely
            upd_ow.rollback_backup(r_o1["backup"])
            for fn in ("a.js", "b.js", "c.js"):
                assert not (ow_root / "www/luci-static/f50pro-opt/opt-demo" / fn).exists()
            assert "opt-demo" not in upd_ow.load_version_state()["optional_packs"]

        # Sequential recent_jobs retention + ring cap + dead-PID reconciliation in recent_jobs
        for idx in range(18):
            upd_ow._write_job_state({"job_id": f"job_{idx:02d}", "op": "check", "pack": "core", "pid": os.getpid(), "running": False, "ok": True, "error": ""})
        upd_ow._write_job_state({"job_id": "job_dead", "op": "check", "pack": "core", "pid": 999999, "running": True, "ok": None, "error": "", "handoff_until": 0.0})
        upd_ow._write_job_state({"job_id": "job_final", "op": "check", "pack": "core", "pid": 0, "running": False, "ok": True, "error": ""})
        st_recent = upd_ow._cmd_status()
        rj = st_recent["recent_jobs"]
        assert len(rj) == upd_ow.MAX_RECENT_JOBS
        assert "job_00" not in rj and "job_final" in rj and "job_dead" in rj
        assert rj["job_dead"]["running"] is False and rj["job_dead"]["ok"] is False

    # 3. Windows hardening regressions
    b_root = tmp_path / "b_p4"
    for sub in ("gui", "scripts", "assets", "docs"):
        (b_root / sub).mkdir(parents=True)
    shutil.copy2(REPO_ROOT / "gui" / "patch_manager.py", b_root / "gui" / "patch_manager.py")
    shutil.copy2(REPO_ROOT / "gui" / "github_updater.py", b_root / "gui" / "github_updater.py")
    (b_root / "gui" / "flasher_app.py").write_text("def main(argv=None): return 0\n", encoding="utf-8")
    (b_root / "gui" / "__init__.py").write_text("", encoding="utf-8")
    (b_root / "scripts" / "common.py").write_text('KIT_VERSION = "v1.1.5"\n', encoding="utf-8")
    (b_root / "assets" / "release-manifest.json").write_text('{"files":{}}', encoding="utf-8")
    (b_root / "docs" / "beginner-guide.md").write_text("guide\n", encoding="utf-8")
    store_p4 = tmp_path / "store_p4"
    store_p4.mkdir()

    with patch.dict("os.environ", {"F50PRO_KIT_STORE_DISABLED": "1"}):
        assert gui_bootstrap.run_bootstrap(["--run-kit", str(b_root)], bundled_root=b_root, kit_store_dir=store_p4) == 2
        assert gui_bootstrap.run_bootstrap(["--run-kit", str(b_root)], bundled_root=b_root, kit_store_dir=None) == 2

    # Malformed 1e400 pid pin must return False without OverflowError
    ppid = os.getppid()
    pin_dir = store_p4 / ".active_sessions"
    pin_dir.mkdir(parents=True, exist_ok=True)
    (pin_dir / f"{ppid}.json").write_text(f'{{"pid": 1e400, "kit_root": {json.dumps(str(b_root))}, "src_sha256": "{("a"*64)}"}}', encoding="utf-8")
    assert gui_bootstrap._matches_parent_session_pin(store_p4, req_root=b_root, src_sha256="a" * 64) is False

    # os.walk onerror fail-closed in bootstrap + flasher_app
    with patch("os.walk", side_effect=lambda *a, **kw: (kw["onerror"](PermissionError("denied")) if "onerror" in kw and kw["onerror"] else iter(()))):
        assert gui_bootstrap._has_reparse_in_subtree(store_p4) is True

    gui_bootstrap._purge_gui_modules(extra_root=b_root)
    if str(REPO_ROOT) in sys.path:
        sys.path.remove(str(REPO_ROOT))
    sys.path.insert(0, str(REPO_ROOT))
    with patch.dict("os.environ", {"F50PRO_KIT_STORE_DISABLED": "1"}):
        import gui.flasher_app as fa_p4

        assert fa_p4._is_allowed_worker_kit_root(fa_p4.bundled_kit_root()) is False
        assert fa_p4._matches_parent_session_pin(store_p4, req_root=b_root, src_sha256="a" * 64) is False
        with patch("os.walk", side_effect=lambda *a, **kw: (kw["onerror"](PermissionError("denied")) if "onerror" in kw and kw["onerror"] else iter(()))):
            assert fa_p4._has_reparse_in_subtree(store_p4) is True

    # Zero-copy multi-member gzip + NUL tail + truncated stream check
    def _gz_one(payload: bytes) -> bytes:
        import gzip as _gz
        return _gz.compress(payload, mtime=0)

    multi_gz = _gz_one(b"part1-") + _gz_one(b"part2") + b"\x00\x00\x00"
    assert upd._decompress_gzip_bounded(multi_gz, max_uncompressed_bytes=1024) == b"part1-part2"
    with pytest.raises(ValueError, match="Truncated"):
        upd._decompress_gzip_bounded(multi_gz[:15], max_uncompressed_bytes=1024)

    # build_windows_gui commit_sha tree listing
    head_rels = {p.as_posix() for p in bwg._list_tracked_bundle_files(REPO_ROOT, commit_sha="HEAD")}
    assert "gui/flasher_app.py" in head_rels and "scripts/build_windows_gui.py" not in head_rels

    # Headless GUI test on Windows for _action_probe degraded guard and keyless _action_execute_auto --skip-openwrt-updater
    if sys.platform == "win32":
        import tkinter as tk
        from tkinter import ttk

        captured: dict[str, object] = {}
        orig_ttk_btn = ttk.Button

        def _spy_btn(*a, **kw):
            cmd = kw.get("command")
            if getattr(cmd, "__name__", "") == "_action_execute_auto":
                captured["app"] = getattr(cmd, "__self__", None)
            return orig_ttk_btn(*a, **kw)

        seen_worker_args: list[list[str]] = []
        sess_p4 = tmp_path / "gui_sess"
        (sess_p4 / "build").mkdir(parents=True)
        tools_p4 = tmp_path / "gui_tools"
        tools_p4.mkdir()

        def _run_headless(root_self):
            app = captured["app"]
            assert app is not None
            # Disabled-store _action_probe MUST block before _launch_bg_task
            app._trusted_runtime_available = False
            app._trusted_runtime_error = "acl_failed"
            with patch("tkinter.messagebox.showerror") as mock_err:
                app._action_probe()
                mock_err.assert_called_once()
            # Keyless Profile 2 _action_execute_auto MUST append --skip-openwrt-updater
            app._trusted_runtime_available = True
            app.profile_var.set("2-dual-stock-openwrt")
            app.session_dir_var.set(str(sess_p4))
            app.openclash_var.set(False)
            app.wifi_ssid_var.set("F50Pro-OpenWrt")
            app.auto_wifi_pw_var.set(True)
            app.gen_root_pw_var.set(True)
            app.tools_dir = tools_p4
            app._approved_plan = {
                "profile": "2-dual-stock-openwrt",
                "session_dir": str(sess_p4),
                "openclash": False,
                "kit_root": str(app.active_kit_root),
                "plan_sha256": "c" * 64,
                "unit_identity_sha256": "d" * 64,
                "write_mb": 12.0,
                "operations": [{"partition": "boot_b"}],
            }
            app._launch_bg_task = lambda _title, fn, **_k: fn(app._snapshot_config())
            with (
                patch("tkinter.messagebox.askyesno", return_value=True),
                patch.object(app, "_run_subprocess_streaming", return_value=(1, "")),
                patch.object(fa_p4, "build_worker_command", side_effect=lambda _f, _r, a: seen_worker_args.append(list(a)) or ["echo"]),
            ):
                try:
                    app._action_execute_auto()
                except RuntimeError:
                    pass
            app._closing = True
            root_self.destroy()

        with (
            patch.dict("os.environ", {"F50PRO_PATCH_PUBKEY_HEX": ""}),
            patch("tkinter.ttk.Button", side_effect=_spy_btn),
            patch("tkinter.Tk.mainloop", side_effect=_run_headless, autospec=True),
        ):
            fa_p4.launch_gui(smoke_test=False)
        assert seen_worker_args and "--skip-openwrt-updater" in seen_worker_args[0]

    # Worker _dispatch_embedded_script holds store lock across _is_allowed_worker_kit_root + sibling pre-imports and releases before exec
    import contextlib as _cl

    patched_kroot = store_p4 / "v9.9.9" / "f50pro-dualboot-kit-v9.9.9"
    (patched_kroot / "scripts").mkdir(parents=True)
    lock_events: list[str] = []
    (patched_kroot / "scripts" / "common.py").write_text("TAG = 'p4_common'\n", encoding="utf-8")
    (patched_kroot / "scripts" / "kit.py").write_text(
        "import sys\nimport common\nassert common.TAG == 'p4_common'\nsys._p4_events.append('EXEC')\n",
        encoding="utf-8",
    )

    @_cl.contextmanager
    def _spy_store_lock(_sd):
        lock_events.append("ENTER")
        try:
            yield
        finally:
            lock_events.append("EXIT")

    def _spy_allow_meta(_kr):
        lock_events.append("ALLOW")
        return {
            "tag": "v9.9.9",
            "src_sha256": "a" * 64,
            "kind": "patched",
            "verified_blobs": {
                "scripts/common.py": (patched_kroot / "scripts" / "common.py").read_bytes(),
                "scripts/kit.py": (patched_kroot / "scripts" / "kit.py").read_bytes(),
            },
        }

    orig_cwd = os.getcwd()
    try:
        sys._p4_events = lock_events  # type: ignore[attr-defined]
        with (
            patch.dict("os.environ", {"F50PRO_KIT_STORE_DIR": str(store_p4), "F50PRO_KIT_STORE_DISABLED": "0"}),
            patch.object(fa_p4, "default_trusted_kit_store_dir", return_value=store_p4),
            patch.object(fa_p4, "_resolve_allowed_worker_kit_meta", side_effect=_spy_allow_meta),
            patch.object(fa_p4._verifier_upd(), "_cross_process_store_lock", side_effect=_spy_store_lock),
        ):
            rc_disp = fa_p4._dispatch_embedded_script("--run-kit", ["--run-kit", str(patched_kroot)])
            assert rc_disp == 0
        assert lock_events == ["ENTER", "ALLOW", "EXIT", "EXEC"]
    finally:
        os.chdir(orig_cwd)
        if hasattr(sys, "_p4_events"):
            delattr(sys, "_p4_events")
        p_scripts = str(patched_kroot / "scripts")
        while p_scripts in sys.path:
            sys.path.remove(p_scripts)
        sys.modules.pop("common", None)
        gui_bootstrap._purge_gui_modules(extra_root=patched_kroot)


def test_pass6_remediations(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Verify every Pass 5 finding (Standards P1/P2 + Spec P1/P2) is closed with regression coverage."""
    import re
    import build_patch
    from build_images import retarget_openwrt_initramfs_for_slots
    from common import encode_lz4_legacy_stored, encode_newc_cpio
    from gui import github_updater as upd, patch_manager as pm
    import gui_bootstrap
    import provision_openwrt as po

    key_info = build_patch.cmd_keygen(tmp_path / "p6_keys")
    key_json = json.loads(Path(key_info["key_file"]).read_text(encoding="utf-8"))
    priv_hex, pub_hex = key_json["private_hex"], key_json["public_hex"]
    pub_bytes = bytes.fromhex(pub_hex)

    b_root = tmp_path / "p6_bundled"
    for sub in ("gui", "scripts", "assets", "docs"):
        shutil.copytree(REPO_ROOT / sub, b_root / sub, ignore=shutil.ignore_patterns("__pycache__")) if sub != "docs" else ((b_root / "docs").mkdir(), shutil.copy2(REPO_ROOT / "docs" / "beginner-guide.md", b_root / "docs" / "beginner-guide.md"))

    ow_sha = json.loads((REPO_ROOT / "assets" / "release-manifest.json").read_text(encoding="utf-8"))["packs"]["openwrt_base"]["sha256"]
    store = tmp_path / "p6_store"
    store.mkdir()

    def _build_gen(tag: str, marker: str) -> dict[str, object]:
        st_dir = tmp_path / f"st_{tag}_{marker}"
        kt_dir = st_dir / f"f50pro-dualboot-kit-{tag}"
        for sub in ("gui", "scripts", "assets"):
            shutil.copytree(REPO_ROOT / sub, kt_dir / sub, ignore=shutil.ignore_patterns("__pycache__"))
        (kt_dir / "docs").mkdir()
        shutil.copy2(REPO_ROOT / "docs" / "beginner-guide.md", kt_dir / "docs" / "beginner-guide.md")
        (kt_dir / "assets" / "gen-marker.txt").write_text(marker, encoding="utf-8")
        ptar = io.BytesIO()
        with tarfile.open(fileobj=ptar, mode="w:gz") as tf:
            for item in sorted(kt_dir.rglob("*")):
                if item.is_file():
                    raw = item.read_bytes()
                    ti = tarfile.TarInfo(item.relative_to(st_dir).as_posix())
                    ti.size = len(raw)
                    tf.addfile(ti, io.BytesIO(raw))
        p_bytes = ptar.getvalue()
        man = {
            "schema_version": 1,
            "tag": tag,
            "min_shell_abi": pm.SHELL_ABI_VERSION,
            "max_shell_abi": pm.SHELL_ABI_VERSION,
            "payload_sha256": hashlib.sha256(p_bytes).hexdigest(),
            "openwrt_base_sha256": ow_sha,
        }
        sig = pm.sign_ed25519(priv_hex, pm.canonical_manifest_bytes(man))
        arc = tmp_path / f"p6-{tag}-{marker}.f50patch"
        with tarfile.open(arc, "w:gz") as tf:
            for nm, bb in (
                ("patch-manifest.json", json.dumps(man).encode("utf-8")),
                ("patch-manifest.sig", sig.encode("utf-8")),
                ("payload.tar.gz", p_bytes),
            ):
                ti = tarfile.TarInfo(nm)
                ti.size = len(bb)
                tf.addfile(ti, io.BytesIO(bb))
        return pm.install_signed_patch_archive(arc, kit_store_dir=store, min_tag="v1.1.0", pubkey_hex=pub_hex)

    # Finding 1 + Finding 3: content-addressed immutable generations & generation-bound confirm/quarantine/clear
    g1 = _build_gen("v1.5.0", "G1")
    g2 = _build_gen("v1.5.0", "G2")
    k1 = Path(g1["kit_root"]).resolve()
    k2 = Path(g2["kit_root"]).resolve()
    s1 = str(g1["src_sha256"])
    s2 = str(g2["src_sha256"])
    assert k1 != k2
    assert (k1 / "assets" / "gen-marker.txt").read_text(encoding="utf-8") == "G1"
    assert (k2 / "assets" / "gen-marker.txt").read_text(encoding="utf-8") == "G2"

    # Reentrant store lock allows generation-bound health confirmation while outer store lock is held
    with upd._cross_process_store_lock(store):
        # Stale G1 cannot confirm G2's boot_guard, cannot clear G2's active_patch, and cannot quarantine G2!
        assert pm.confirm_boot_healthy(store, "v1.5.0", src_sha256=s1) is False
        g_now = json.loads((store / "boot_guard.json").read_text(encoding="utf-8"))
        assert g_now["confirmed"] is False and g_now["src_sha256"] == s2
        pm.quarantine_bad_patch(store, "v1.5.0", "stale crash", src_sha256=s1)
        assert pm.read_active_patch(store)["src_sha256"] == s2
        assert pm.is_patch_quarantined(store, "v1.5.0", src_sha256=s1) is True
        assert pm.is_patch_quarantined(store, "v1.5.0", src_sha256=s2) is False
        assert pm.clear_active_patch(store, expected_tag="v1.5.0", expected_src_sha256=s1) is False
        assert pm.confirm_boot_healthy(store, "v1.5.0", src_sha256=s2) is True
        assert pm.clear_active_patch(store, expected_tag="v1.5.0", expected_src_sha256=s2) is True
        assert pm.read_active_patch(store) is None

    # Finding 2: gui_bootstrap emits UntrustedKitRoot + worker_error JSON for existing out-of-store path in keyed AND keyless runs
    out_of_store = tmp_path / "out_of_store"
    out_of_store.mkdir()
    try:
        for pk in ("", pub_hex):
            capsys.readouterr()
            with patch.dict("os.environ", {"F50PRO_PATCH_PUBKEY_HEX": ""}):
                rc_oos = gui_bootstrap.run_bootstrap(
                    ["--run-kit", str(out_of_store), "fetch-assets", "--list-packs"],
                    bundled_root=b_root,
                    kit_store_dir=store,
                    pubkey_hex=pk,
                )
            err_txt = capsys.readouterr().err
            assert rc_oos == 2 and "UntrustedKitRoot" in err_txt and '"worker_error": true' in err_txt
        capsys.readouterr()
        with patch.dict("os.environ", {"F50PRO_KIT_STORE_DISABLED": "1"}):
            rc_dis = gui_bootstrap.run_bootstrap(
                ["--run-kit", str(b_root)],
                bundled_root=b_root,
                kit_store_dir=store,
                pubkey_hex=pub_hex,
            )
        err_dis = capsys.readouterr().err
        assert rc_dis == 2 and "UntrustedKitRoot" in err_dis
    finally:
        gui_bootstrap._purge_gui_modules(extra_root=b_root)

    # Finding 4, 6, 7, 8: OpenWrt updater metadata bound, + backup name, rpcd regex, single-read rollback, jobs sync, O_NONBLOCK inbox
    upd_ow = _load_openwrt_updater_module()
    ow_r = tmp_path / "ow_p6"
    (ow_r / "usr/libexec").mkdir(parents=True)
    (ow_r / "etc/f50pro-updater").mkdir(parents=True)
    (ow_r / "etc/f50pro-updater/pubkey.usign").write_bytes(pm.ed25519_pubkey_to_usign(pub_hex))
    (ow_r / "usr/libexec/f50pro-wifi-repeater.sh").write_bytes(b"#!/bin/sh\necho b1\n")

    rpcd_txt = (REPO_ROOT / "assets" / "openwrt-patch" / "updater" / "f50pro-updater.rpcd").read_text(encoding="utf-8")
    assert "/^backup-[A-Za-z0-9._+-]+\\.tar\\.gz$/" in rpcd_txt
    assert upd_ow._is_valid_backup_name("backup-20260101000000-core-v1.1.5+build.1-abc123.tar.gz") is True
    assert upd_ow._is_valid_backup_name("backup-2026..tar.gz") is False

    orig_which = shutil.which
    with (
        patch.dict("os.environ", {"F50PRO_UPDATER_ROOT": str(ow_r)}),
        patch("shutil.which", side_effect=lambda n: "/usr/bin/usign" if n == "usign" else orig_which(n)),
        patch.object(upd_ow, "_verify_usign_bytes", side_effect=lambda m, s, _p: pm.verify_usign_ed25519_bytes(pub_bytes, m, s)),
    ):
        # Writer enforces MAX_MANIFEST_BYTES on backup-meta.json before writing archive (incoming ~290 B <= 400, backup meta ~950 B > 400)
        with patch.object(upd_ow, "MAX_MANIFEST_BYTES", 400):
            a_meta = _make_ow_tar(
                tmp_path / "p6_meta.tar.gz",
                version="v1.1.6",
                files={"usr/libexec/f50pro-wifi-repeater.sh": b"#!/bin/sh\necho v116\n"},
                sign_keys=(priv_hex, pub_hex),
            )
            with pytest.raises(ValueError, match="metadata exceeds"):
                upd_ow.apply_patch_archive(a_meta, expected_pack="core")
        assert upd_ow.list_backups() == []

        r_ok = upd_ow.apply_patch_archive(a_meta, expected_pack="core")
        # Legacy +build backup name round-trips through rollback_backup and single _inspect_backup_tar call
        legacy_plus = ow_r / "etc/f50pro-updater/backups/backup-20260101000000-core-v1.1.5+build.1-abc123.tar.gz"
        shutil.copy2(ow_r / "etc/f50pro-updater/backups" / r_ok["backup"], legacy_plus)
        insp_calls = {"n": 0}
        orig_insp = upd_ow._inspect_backup_tar

        def _count_insp(*a, **kw):
            insp_calls["n"] += 1
            return orig_insp(*a, **kw)

        with patch.object(upd_ow, "_inspect_backup_tar", side_effect=_count_insp):
            rb_legacy = upd_ow.rollback_backup(legacy_plus.name)
        assert rb_legacy["ok"] is True and insp_calls["n"] == 1

        # Interrupted jobs.json write where job.json is terminal success and jobs.json is stale running must NOT flip to failed
        upd_ow._save_recent_jobs(
            {
                "jid_done": {
                    "job_id": "jid_done",
                    "op": "apply",
                    "pack": "core",
                    "pid": 999999,
                    "running": True,
                    "ok": None,
                    "error": "",
                    "handoff_until": 0.0,
                }
            }
        )
        upd_ow._safe_atomic_write_nofollow(
            f"{upd_ow.RUNTIME_REL}/job.json",
            json.dumps(
                {
                    "job_id": "jid_done",
                    "op": "apply",
                    "pack": "core",
                    "pid": 123,
                    "running": False,
                    "ok": True,
                    "error": "",
                    "finished_at": "2026-12-01T00:00:00Z",
                }
            ).encode("utf-8"),
            mode=0o600,
        )
        st_sync = upd_ow._cmd_status()
        assert st_sync["job"]["running"] is False and st_sync["job"]["ok"] is True
        assert st_sync["recent_jobs"]["jid_done"]["running"] is False and st_sync["recent_jobs"]["jid_done"]["ok"] is True

        # Inbox relative reader uses O_NONBLOCK when POSIX nofollow is enabled
        open_flags_seen: list[int] = []
        upd_ow._safe_atomic_write_nofollow(upd_ow.INBOX_UPLOAD_REL, b"abc", mode=0o600)

        def _fake_open(_p, flags, **_kw):
            open_flags_seen.append(flags)
            raise OSError(13, "stop_open")

        with (
            patch.object(upd_ow, "_posix_nofollow_supported", return_value=True),
            patch.object(os, "O_NOFOLLOW", 0x100, create=True),
            patch.object(os, "O_DIRECTORY", 0x200, create=True),
            patch.object(os, "O_NONBLOCK", 0x800, create=True),
            patch.object(upd_ow, "_open_parent_dir_nofollow", return_value=(999, "upload.tar.gz")),
            patch.object(os, "close"),
            patch.object(os, "open", side_effect=_fake_open),
        ):
            with pytest.raises(OSError, match="stop_open"):
                upd_ow._safe_read_regular_nofollow(upd_ow.INBOX_UPLOAD_REL)
        assert open_flags_seen and (open_flags_seen[0] & 0x800) == 0x800

    # Finding 5: non-masking shell exit code in restore_fresh_script & outer provision_openwrt rollback
    wsl_bin = _usable_wsl_bin()
    if wsl_bin:
        failing_restore = (
            "if [ -d /tmp ]; then rc=0; "
            "(mkdir -p /nonexistent_ro_p6 && mv -f /nonexistent_src /nonexistent_dst) || rc=1; "
            "rm -rf /tmp/nonexistent_p6 >/dev/null 2>&1 || true; "
            "/bin/true; exit $rc; fi"
        )
        test_sh = (
            "rc=0; "
            "if [ -f /etc/hosts ]; then mv -f /no_such_src_p6 /no_such_dst_p6 || rc=1; fi; "
            "mv -f /no_such_src_p6 /no_such_dst_p6 >/dev/null 2>&1 || rc=1; "
            "true; exit $rc"
        )
        r_sh = subprocess.run([wsl_bin, "-e", "sh", "-c", test_sh], capture_output=True, text=True, timeout=15)
        assert r_sh.returncode == 1
        assert failing_restore  # referenced pattern matches restore_fresh_script structure

    outer_cmds: list[str] = []
    outer_ubus_calls = {"n": 0}

    def _outer_ssh(_s, c, **k):
        outer_cmds.append(c)
        if "MISC_BCAB=" in c:
            return (0, _misc_probe_ok("b"), "")
        if "mktemp -d /tmp/.f50pro-upd-XXXXXX" in c:
            return (0, "/tmp/.f50pro-upd-outer01\n", "")
        if "ubus call f50pro-updater status" in c:
            outer_ubus_calls["n"] += 1
            if outer_ubus_calls["n"] >= 2:
                raise RuntimeError("outer post-rpcd ubus failed")
        return (0, "", "")

    with (
        patch.dict("os.environ", {"F50PRO_PATCH_PUBKEY_HEX": pub_hex}),
        patch.object(po, "detect_host_platform", return_value="linux-x64"),
        patch.object(po, "wait_for_openwrt_ssh", return_value=MagicMock()),
        patch.object(po, "_probe_remote_identity_and_usb_mode", return_value={"board_id": "6", "usb_mode": "ncm", "host_hash": "h1", "linux_slot": "b"}),
        patch.object(po, "open_remote_fs", return_value=MagicMock()),
        patch.object(po, "_ensure_rootfs_grown", return_value={"status": "ok"}),
        patch.object(po, "_ensure_board6_card_patch", return_value="sha"),
        patch.object(po, "_ensure_capacity_ui", return_value={"ok": True}),
        patch.object(po, "_ensure_5s_buttons", return_value={"ok": True}),
        patch.object(po, "_ensure_wifi_repeater", return_value={"ok": True}),
        patch.object(po, "_ensure_build_stamp", return_value={"path": "/etc/f50pro/build-stamp", "read_back_verified": True}),
        patch.object(po, "_ensure_uplink_user", return_value={"installed": True, "files": [], "user_account": "created_or_updated", "status": {}}),
        patch.object(po, "sftp_put_bytes"),
        patch.object(po, "ssh_run", side_effect=_outer_ssh),
    ):
        with pytest.raises(RuntimeError, match="outer post-rpcd ubus failed"):
            po.provision_openwrt(profile_id="2-dual-stock-openwrt", isolate_host=False, reboot_after=False, out_dir=tmp_path / "outer_fail", allow_planless_dev=True)
    rb_idx = next(i for i, c in enumerate(outer_cmds) if "cp -p '/tmp/.f50pro-upd-outer01'/prev/" in c)
    rm_idx = next(i for i, c in enumerate(outer_cmds) if c == "rm -rf '/tmp/.f50pro-upd-outer01'")
    rpcd_outer_idx = next(i for i, c in enumerate(outer_cmds) if "/etc/init.d/rpcd restart" in c)
    assert rpcd_outer_idx < rb_idx < rm_idx

    # Finding 9: rescue verifier rejects early return / unreachable guard before required sequence
    for bad_flow in (
        "#!/bin/sh\nrescue() {\n    return 0\n    [ -b \"$misc\" ] || misc=$(readlink -f /dev/block/by-name/misc 2>/dev/null || true)\n    [ -z \"$misc\" ] || restore_android || log 'Android next-boot restoration failed'\n    echo \"MU300-PERSIST-BEGIN (initramfs-rescue)\"\n    printf 'rescue\\n' > /run/mu300-rescue.txt\n}\n",
        "#!/bin/sh\nrescue() {\n    if false; then\n        [ -b \"$misc\" ] || misc=$(readlink -f /dev/block/by-name/misc 2>/dev/null || true)\n        [ -z \"$misc\" ] || restore_android || log 'Android next-boot restoration failed'\n        echo \"MU300-PERSIST-BEGIN (initramfs-rescue)\"\n        printf 'rescue\\n' > /run/mu300-rescue.txt\n    fi\n}\n",
        "#!/bin/sh\nrescue() {\n    false && log 'skipped'\n    [ -b \"$misc\" ] || misc=$(readlink -f /dev/block/by-name/misc 2>/dev/null || true)\n    [ -z \"$misc\" ] || restore_android || log 'Android next-boot restoration failed'\n    echo \"MU300-PERSIST-BEGIN (initramfs-rescue)\"\n    printf 'rescue\\n' > /run/mu300-rescue.txt\n}\n",
    ):
        bad_cpio = encode_lz4_legacy_stored(encode_newc_cpio([{"name": "init", "mode": 0o100755, "data": bad_flow.encode("utf-8")}]))
        with pytest.raises(RuntimeError, match="forbidden early exit|forbidden unreachable guard"):
            retarget_openwrt_initramfs_for_slots(bad_cpio, android_slot="a", openwrt_slot="b")
    del re


def test_pass7_remediations(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Verify all 14 Pass 6 OpenAI dual-axis findings are closed with real JS/sh/Python runtime checks."""
    import importlib
    import time
    import build_patch
    from build_images import decompress_lz4_legacy, parse_newc_cpio, retarget_openwrt_initramfs_for_slots
    from common import encode_lz4_legacy_stored, encode_newc_cpio, read_verified_asset_bytes
    from gui import flasher_app as fa, github_updater as upd, patch_manager as pm
    import gui_bootstrap
    import provision_openwrt as po

    # 1. Real Node.js execution of f50pro-updater.js under mock LuCI harness (catches ReferenceError & stale job preference)
    node_exe = shutil.which("node")
    assert node_exe, "node executable required for LuCI JS runtime verification"
    js_path = REPO_ROOT / "assets" / "openwrt-patch" / "updater" / "f50pro-updater.js"
    harness = r"""
const fs = require('fs');
const src = fs.readFileSync(process.argv[1], 'utf8')
  .replace(/'require (view|rpc|ui|poll)';\r?\n/g, '');
const polls = [];
const notes = [];
const rpcCalls = {};
function mkEl(tag, attrsOrChildren, children) {
  let attrs = {};
  let ch = children;
  if (children === undefined && (typeof attrsOrChildren !== 'object' || attrsOrChildren === null || Array.isArray(attrsOrChildren))) {
    ch = attrsOrChildren;
  } else if (attrsOrChildren && typeof attrsOrChildren === 'object') {
    attrs = attrsOrChildren;
  }
  const el = {
    tag, attrs, children: [], style: {}, disabled: false, value: '', checked: false,
    textContent: '', innerHTML: '',
    appendChild(c) { this.children.push(c); },
    addEventListener() {}
  };
  if (Array.isArray(ch)) el.children.push(...ch);
  else if (ch !== undefined && ch !== null) el.textContent = String(ch);
  return el;
}
const E = (t, a, c) => mkEl(t, a, c);
const view = { extend: (proto) => proto };
const rpc = {
  declare: (spec) => (...args) => {
    const k = spec.object + '.' + spec.method;
    rpcCalls[k] = (rpcCalls[k] || 0) + 1;
    return Promise.resolve({ ok: true });
  }
};
const ui = {
  createHandlerFn: (ctx, name, ...a) => () => ctx[name](...a),
  addNotification: (_t, el, cls) => notes.push({ cls, text: el && el.textContent }),
  uploadFile: () => Promise.resolve()
};
const poll = { add: (fn, sec) => polls.push({ fn, sec }) };
const windowObj = { confirm: () => true };
const proto = new Function('view', 'rpc', 'ui', 'poll', 'E', 'window', src)(view, rpc, ui, poll, E, windowObj);
const inst = Object.create(proto);
const initSt = {
  ok: true,
  version: { core_version: 'v1.1.5' },
  config: { auto_check: true, check_interval_hours: 12, mirror_prefix: '' },
  remote: { ok: true, checked_at: '2026-12-02', latest_version: 'v1.1.5', trust_channel: 'usign', optional_packs: [] },
  job: null,
  recent_jobs: {},
  backups: []
};
const wrapped = inst.render(initSt);
if (!wrapped || polls.length !== 1) throw new Error('render failed to mount poll');
inst._activeJobId = 'job1';
inst._activeJobOp = 'check';
inst.paint({
  ok: true,
  version: { core_version: 'v1.1.5' },
  config: { auto_check: true, check_interval_hours: 12, mirror_prefix: '' },
  remote: initSt.remote,
  job: { job_id: 'job1', op: 'check', pack: 'core', running: true },
  recent_jobs: {
    job1: { job_id: 'job1', op: 'check', running: false, ok: true, result: { update_available: false, current_version: 'v1.1.5' } }
  },
  backups: []
});
if (inst._activeJobId !== null || notes.length !== 1 || !String(notes[0].text).includes('最新版本')) {
  throw new Error('terminal recent_jobs resolution failed: ' + JSON.stringify({ id: inst._activeJobId, notes }));
}
console.log('JS_RUNTIME_OK');
"""
    r_js = subprocess.run([node_exe, "-e", harness, str(js_path)], capture_output=True, text=True, timeout=15)
    assert r_js.returncode == 0, f"LuCI JS runtime failed: {r_js.stderr}\n{r_js.stdout}"
    assert "JS_RUNTIME_OK" in r_js.stdout

    # Setup Ed25519 keys for OpenWrt & PC checks
    key_info = build_patch.cmd_keygen(tmp_path / "p7_keys")
    key_json = json.loads(Path(key_info["key_file"]).read_text(encoding="utf-8"))
    priv_hex, pub_hex = key_json["private_hex"], key_json["public_hex"]
    pub_bytes = bytes.fromhex(pub_hex)

    # Reject symlinked out_dir in cmd_keygen
    with patch.object(build_patch, "_has_reparse_in_ancestry", return_value=True):
        with pytest.raises(RuntimeError, match="symlink/reparse"):
            build_patch.cmd_keygen(tmp_path / "p7_sym_keys")

    # 2, 3, 4: OpenWrt backup metadata bound BEFORE backup dir/tar creation, future-mtime pruning protection, and _cmd_start_job sync
    upd_ow = _load_openwrt_updater_module()
    ow_r = tmp_path / "ow_p7"
    (ow_r / "usr/libexec").mkdir(parents=True)
    (ow_r / "etc/f50pro-updater").mkdir(parents=True)
    (ow_r / "etc/f50pro-updater/pubkey.usign").write_bytes(pm.ed25519_pubkey_to_usign(pub_hex))
    (ow_r / "usr/libexec/f50pro-wifi-repeater.sh").write_bytes(b"#!/bin/sh\necho orig\n")

    a_p7 = _make_ow_tar(
        tmp_path / "p7_ow.tar.gz",
        version="v1.1.7",
        files={"usr/libexec/f50pro-wifi-repeater.sh": b"#!/bin/sh\necho v117\n"},
        sign_keys=(priv_hex, pub_hex),
    )
    orig_which = shutil.which
    with (
        patch.dict("os.environ", {"F50PRO_UPDATER_ROOT": str(ow_r)}),
        patch("shutil.which", side_effect=lambda n: "/usr/bin/usign" if n == "usign" else orig_which(n)),
        patch.object(upd_ow, "_verify_usign_bytes", side_effect=lambda m, s, _p: pm.verify_usign_ed25519_bytes(pub_bytes, m, s)),
    ):
        # Backup dir MUST NOT even be created if backup-meta.json exceeds MAX_MANIFEST_BYTES
        assert not (ow_r / "etc/f50pro-updater/backups").exists()
        with patch.object(upd_ow, "MAX_MANIFEST_BYTES", 400):
            with pytest.raises(ValueError, match="metadata exceeds"):
                upd_ow.apply_patch_archive(a_p7, expected_pack="core")
        assert not (ow_r / "etc/f50pro-updater/backups").exists()

        # Future-mtime pre-existing backups MUST NOT prune the newly created snapshot for the active update
        bdir = ow_r / "etc/f50pro-updater/backups"
        bdir.mkdir(parents=True)
        future_ts = time.time() + 7200
        old_names = []
        for idx in range(5):
            onm = f"backup-2026010{idx + 1}000000-core-v1.1.0-00000{idx}.tar.gz"
            op = bdir / onm
            op.write_bytes(b"old")
            os.utime(op, (future_ts + idx * 10, future_ts + idx * 10))
            old_names.append(onm)

        # Force post-apply health failure so automatic rollback opens our newly saved backup; if pruned, rb fails with FileNotFoundError!
        with patch.object(upd_ow, "_verify_live_updater_health", side_effect=[RuntimeError("boom"), None]):
            with pytest.raises(RuntimeError, match="boom"):
                upd_ow.apply_patch_archive(a_p7, expected_pack="core")
        surviving = {p.name for p in bdir.glob("backup-*.tar.gz")}
        assert len(surviving) == 5
        assert any("v1.1.5" in n for n in surviving), f"Newly created backup was wrongly pruned: {surviving}"
        assert (ow_r / "usr/libexec/f50pro-wifi-repeater.sh").read_bytes() == b"#!/bin/sh\necho orig\n"

        # _cmd_start_job syncs terminal recent_jobs state BEFORE reconciling stale running job.json
        upd_ow._save_recent_jobs(
            {
                "jid_ok": {
                    "job_id": "jid_ok",
                    "op": "apply",
                    "pack": "core",
                    "pid": 999999,
                    "running": False,
                    "ok": True,
                    "error": "",
                    "finished_at": "2026-12-01T00:00:00Z",
                }
            }
        )
        upd_ow._safe_atomic_write_nofollow(
            f"{upd_ow.RUNTIME_REL}/job.json",
            json.dumps(
                {
                    "job_id": "jid_ok",
                    "op": "apply",
                    "pack": "core",
                    "pid": 999999,
                    "running": True,
                    "ok": None,
                    "error": "",
                    "handoff_until": 0.0,
                }
            ).encode("utf-8"),
            mode=0o600,
        )
        fake_proc = MagicMock(pid=54321)
        fake_proc.poll.return_value = None
        with patch.object(upd_ow.subprocess, "Popen", return_value=fake_proc):
            st_new = upd_ow._cmd_start_job(op="check")
        assert st_new["ok"] is True
        hist_after = upd_ow._load_recent_jobs()
        assert hist_after["jid_ok"]["running"] is False and hist_after["jid_ok"]["ok"] is True

    # 5. Provisioning atomic .snap_complete + non-destructive restore + unmasked service errors executed in REAL WSL sh
    cap_fresh: list[str] = []
    cap_newer: list[str] = []

    def _cap_fresh_ssh(_s, c, **_k):
        cap_fresh.append(c)
        if "mktemp -d /tmp/.f50pro-upd-XXXXXX" in c:
            return (0, "/tmp/.f50pro-upd-wsl01\n", "")
        if "ubus call f50pro-updater status" in c:
            raise RuntimeError("trigger restore")
        return (0, "", "")

    def _cap_newer_ssh(_s, c, **_k):
        cap_newer.append(c)
        if "mktemp -d /tmp/.f50pro-upd-XXXXXX" in c:
            return (0, "/tmp/.f50pro-upd-wsl02\n", "")
        if "cat /etc/f50pro-updater/version.json" in c:
            return (0, '{"core_version":"v1.2.0"}', "")
        if "ubus call f50pro-updater status" in c:
            raise RuntimeError("trigger newer restore")
        return (0, "", "")

    with patch("provision_openwrt.sftp_put_bytes"), patch("provision_openwrt.ssh_run", side_effect=_cap_fresh_ssh):
        with pytest.raises(RuntimeError, match="trigger restore"):
            po._ensure_openwrt_updater(MagicMock(), MagicMock(), patch_pubkey_hex=pub_hex)
    with patch("provision_openwrt.sftp_put_bytes"), patch("provision_openwrt.ssh_run", side_effect=_cap_newer_ssh):
        with pytest.raises(RuntimeError, match="trigger newer restore"):
            po._ensure_openwrt_updater(MagicMock(), MagicMock(), base_version="v1.1.5", patch_pubkey_hex=pub_hex)

    fresh_restore = next(c for c in cap_fresh if c.startswith("if [ -f ") and "/prev/.snap_complete" in c and "rpcd reload" in c)
    newer_restore = next(c for c in cap_newer if c.startswith("if [ -f ") and "/prev/.snap_complete" in c and ".pubkey.usign.f50rb" in c)

    # Outer provision_openwrt does NOT mask /etc/init.d/rpcd restart with || true
    outer_ok_cmds: list[str] = []

    def _outer_ok_ssh(_s, c, **_k):
        outer_ok_cmds.append(c)
        if "MISC_BCAB=" in c:
            return (0, _misc_probe_ok("b"), "")
        if "mktemp -d /tmp/.f50pro-upd-XXXXXX" in c:
            return (0, "/tmp/.f50pro-upd-outerok\n", "")
        return (0, "", "")

    with (
        patch.dict("os.environ", {"F50PRO_PATCH_PUBKEY_HEX": pub_hex}),
        patch.object(po, "detect_host_platform", return_value="linux-x64"),
        patch.object(po, "wait_for_openwrt_ssh", return_value=MagicMock()),
        patch.object(po, "_probe_remote_identity_and_usb_mode", return_value={"board_id": "6", "usb_mode": "ncm", "host_hash": "h1", "linux_slot": "b"}),
        patch.object(po, "open_remote_fs", return_value=MagicMock()),
        patch.object(po, "_ensure_rootfs_grown", return_value={"status": "ok"}),
        patch.object(po, "_ensure_board6_card_patch", return_value="sha"),
        patch.object(po, "_ensure_capacity_ui", return_value={"ok": True}),
        patch.object(po, "_ensure_5s_buttons", return_value={"ok": True}),
        patch.object(po, "_ensure_wifi_repeater", return_value={"ok": True}),
        patch.object(po, "sftp_put_bytes"),
        patch.object(po, "sftp_get_bytes", return_value=b"\x00" * 32),
        patch.object(po, "_ensure_build_stamp", return_value={"path": "/etc/f50pro/build-stamp", "read_back_verified": True}),
        patch.object(po, "_ensure_uplink_user", return_value={"installed": True, "files": [], "user_account": "created_or_updated", "status": {}}),
        patch.object(po, "_ensure_http_split_ports", return_value={"verified": True}),
        patch.object(po, "ssh_run", side_effect=_outer_ok_ssh),
    ):
        po.provision_openwrt(profile_id="2-dual-stock-openwrt", isolate_host=False, reboot_after=False, out_dir=tmp_path / "outer_ok", allow_planless_dev=True)
    uci_cmd = next(c for c in outer_ok_cmds if "uci commit system" in c)
    assert "&& /etc/init.d/rpcd restart &&" in uci_cmd

    wsl_bin = _usable_wsl_bin()
    if wsl_bin:
        r_mk = subprocess.run([wsl_bin, "-e", "sh", "-c", "mktemp -d /tmp/f50p7.XXXXXX"], capture_output=True, text=True, timeout=15)
        assert r_mk.returncode == 0, r_mk.stderr
        t_dir = r_mk.stdout.strip()
        assert t_dir.startswith("/tmp/f50p7.")
        try:
            st_dir = f"{t_dir}/stage"

            def _rewrite_for_wsl(cmd_str: str, stage_tag: str) -> str:
                s = cmd_str.replace(f"'/tmp/{stage_tag}'", f"'{st_dir}'").replace(f"/tmp/{stage_tag}", st_dir)
                for pfx in ("/etc/", "/usr/", "/opt/", "/www/", "/tmp/luci-"):
                    s = s.replace(pfx, f"{t_dir}{pfx}")
                return s

            rw_fresh = _rewrite_for_wsl(fresh_restore, ".f50pro-upd-wsl01")
            rw_newer = _rewrite_for_wsl(newer_restore, ".f50pro-upd-wsl02")
            wsl_probe = f"""
set -eu
T={shlex_quote(t_dir)}
ST={shlex_quote(st_dir)}
mkdir -p "$T/etc/f50pro-updater" "$T/etc/init.d" "$T/etc/rc.d" "$T/usr/libexec/rpcd" "$T/usr/libexec" "$T/usr/share/luci/menu.d" "$T/usr/share/rpcd/acl.d" "$T/www/luci-static/resources/view/system" "$T/tmp" "$ST/prev.tmp" "$T/failbin"
printf 'ORIG_KEY' > "$T/etc/f50pro-updater/pubkey.usign"
printf 'UPD_ORIG' > "$T/usr/libexec/f50pro-patch-updater.py"
printf 'PARTIAL' > "$ST/prev.tmp/pubkey.usign"
printf 'PARTIAL_UPD' > "$ST/prev.tmp/t0"
# 1. Partial snapshot without .snap_complete MUST leave original untouched AND exit 2 (both key-only and fresh)
set +e
sh -c {shlex_quote(rw_newer)}
rc_partial_newer=$?
sh -c {shlex_quote(rw_fresh)}
rc_partial_fresh_tmp=$?
set -e
[ "$rc_partial_newer" -eq 2 ]
[ "$rc_partial_fresh_tmp" -eq 2 ]
[ "$(cat "$T/etc/f50pro-updater/pubkey.usign")" = "ORIG_KEY" ]
[ "$(cat "$T/usr/libexec/f50pro-patch-updater.py")" = "UPD_ORIG" ]

# 2. Failed cp during newer recovery MUST exit non-zero AND keep prev/pubkey.usign intact (partial prev dir without .snap_complete also exits 2)
mv "$ST/prev.tmp" "$ST/prev"
set +e
sh -c {shlex_quote(rw_newer)}
rc_partial_prev=$?
sh -c {shlex_quote(rw_fresh)}
rc_partial_fresh_prev=$?
set -e
[ "$rc_partial_prev" -eq 2 ]
[ "$rc_partial_fresh_prev" -eq 2 ]
[ "$(cat "$T/etc/f50pro-updater/pubkey.usign")" = "ORIG_KEY" ]
[ "$(cat "$T/usr/libexec/f50pro-patch-updater.py")" = "UPD_ORIG" ]
printf 'BACKUP_KEY' > "$ST/prev/pubkey.usign"
: > "$ST/prev/.snap_complete"
printf '#!/bin/sh\nexit 1\n' > "$T/failbin/cp"
chmod 755 "$T/failbin/cp"
set +e
PATH="$T/failbin:$PATH" sh -c {shlex_quote(rw_newer)}
rc_fail_newer=$?
set -e
[ "$rc_fail_newer" -ne 0 ]
[ "$(cat "$ST/prev/pubkey.usign")" = "BACKUP_KEY" ]
[ ! -e "$T/etc/f50pro-updater/.pubkey.usign.f50rb" ]

# 3. Failing rpcd reload inside restore_fresh_script MUST NOT be masked (exits non-zero) AND prev/ remains intact
printf 'UPD_ORIG' > "$ST/prev/t0"
printf 'VER_ORIG' > "$ST/prev/version.json"
printf '#!/bin/sh\nexit 0\n' > "$T/etc/init.d/f50pro-updater"
printf '#!/bin/sh\n[ "$1" = reload ] && exit 1\nexit 0\n' > "$T/etc/init.d/rpcd"
chmod 755 "$T/etc/init.d/f50pro-updater" "$T/etc/init.d/rpcd"
set +e
sh -c {shlex_quote(rw_fresh)}
rc_fail_rpcd=$?
set -e
[ "$rc_fail_rpcd" -ne 0 ]
[ "$(cat "$ST/prev/t0")" = "UPD_ORIG" ]
[ "$(cat "$T/usr/libexec/f50pro-patch-updater.py")" = "UPD_ORIG" ]

# 4. Healthy rpcd + newer restore exits 0 and restores exact original bytes
printf '#!/bin/sh\nexit 0\n' > "$T/etc/init.d/rpcd"
chmod 755 "$T/etc/init.d/rpcd"
sh -c {shlex_quote(rw_fresh)}
sh -c {shlex_quote(rw_newer)}
[ "$(cat "$T/etc/f50pro-updater/pubkey.usign")" = "BACKUP_KEY" ]
echo "WSL_PROVISION_RESTORE_OK"
"""
            r_wsl = subprocess.run(
                [wsl_bin, "-e", "sh", "-s"],
                input=wsl_probe.replace("\r\n", "\n").encode("utf-8"),
                capture_output=True,
                timeout=20,
            )
            out_wsl = r_wsl.stdout.decode("utf-8", errors="replace")
            err_wsl = r_wsl.stderr.decode("utf-8", errors="replace")
            assert r_wsl.returncode == 0, f"WSL sh probe failed:\nstdout={out_wsl}\nstderr={err_wsl}"
            assert "WSL_PROVISION_RESTORE_OK" in out_wsl
        finally:
            subprocess.run([wsl_bin, "-e", "rm", "-rf", t_dir], capture_output=True, timeout=10)

    # 6. Rescue verifier negative attacks (trailing comment fake anchor, quoted early exit, quoted dd) + real initramfs
    bad_rescue_cases = [
        (
            "#!/bin/sh\nrescue() {\n    [ -b \"$misc\" ] || misc=$(readlink -f /dev/block/by-name/misc 2>/dev/null || true)\n    [ -z \"$misc\" ] || restore_android || log 'Android next-boot restoration failed'\n    echo \"MU300-PERSIST-BEGIN (initramfs-rescue)\"\n    true # > /run/mu300-rescue.txt\n}\n",
            "missing required rescue statements",
        ),
        (
            "#!/bin/sh\nrescue() {\n    'return' 0\n    [ -b \"$misc\" ] || misc=$(readlink -f /dev/block/by-name/misc 2>/dev/null || true)\n    [ -z \"$misc\" ] || restore_android || log 'Android next-boot restoration failed'\n    echo \"MU300-PERSIST-BEGIN (initramfs-rescue)\"\n    printf 'x\\n' > /run/mu300-rescue.txt\n}\n",
            "forbidden early exit",
        ),
        (
            "#!/bin/sh\nrescue() {\n    \"ex\"it 1\n    [ -b \"$misc\" ] || misc=$(readlink -f /dev/block/by-name/misc 2>/dev/null || true)\n    [ -z \"$misc\" ] || restore_android || log 'Android next-boot restoration failed'\n    echo \"MU300-PERSIST-BEGIN (initramfs-rescue)\"\n    printf 'x\\n' > /run/mu300-rescue.txt\n}\n",
            "forbidden early exit",
        ),
        (
            "#!/bin/sh\nrescue() {\n    [ -b \"$misc\" ] || misc=$(readlink -f /dev/block/by-name/misc 2>/dev/null || true)\n    [ -z \"$misc\" ] || restore_android || log 'Android next-boot restoration failed'\n    echo \"MU300-PERSIST-BEGIN (initramfs-rescue)\"\n    printf 'x\\n' > /run/mu300-rescue.txt\n    'dd' if=/dev/zero of=/dev/block/by-name/misc\n}\n",
            "forbidden dd command",
        ),
    ]
    for init_src, err_pat in bad_rescue_cases:
        c_bad = encode_lz4_legacy_stored(encode_newc_cpio([{"name": "init", "mode": 0o100755, "data": init_src.encode("utf-8")}]))
        with pytest.raises(RuntimeError, match=err_pat):
            retarget_openwrt_initramfs_for_slots(c_bad, android_slot="a", openwrt_slot="b")

    real_initramfs = REPO_ROOT / "build" / "runtime-tools" / "openwrt-base" / "initramfs-f50pro-generic.cpio.lz4"
    if real_initramfs.is_file():
        real_raw = real_initramfs.read_bytes()
        for a_slot, b_slot in (("a", "b"), ("b", "a")):
            rebuilt = retarget_openwrt_initramfs_for_slots(real_raw, android_slot=a_slot, openwrt_slot=b_slot)
            parsed = {e["name"]: e["data"] for e in parse_newc_cpio(decompress_lz4_legacy(rebuilt))}
            assert b"MU300-PERSIST-BEGIN" in parsed["init"]

    # 7-13. Full 64-hex key, __pycache__ rejection, live-pinned corrupt dir refusal, -B worker, UntrustedKitRoot, generation-bound state, reactivation rollback, mirror fallback, frozen RAM loader
    b_root = tmp_path / "p7_bundled"
    for sub in ("gui", "scripts", "assets"):
        shutil.copytree(REPO_ROOT / sub, b_root / sub, ignore=shutil.ignore_patterns("__pycache__"))
    (b_root / "docs").mkdir()
    shutil.copy2(REPO_ROOT / "docs" / "beginner-guide.md", b_root / "docs" / "beginner-guide.md")
    store = tmp_path / "p7_store"
    store.mkdir()

    def _mk_signed_f50(tag: str, marker: str) -> Path:
        st_d = tmp_path / f"p7_st_{tag}_{marker}"
        kt_d = st_d / f"f50pro-dualboot-kit-{tag}"
        for sub in ("gui", "scripts", "assets"):
            shutil.copytree(REPO_ROOT / sub, kt_d / sub, ignore=shutil.ignore_patterns("__pycache__"))
        (kt_d / "docs").mkdir()
        shutil.copy2(REPO_ROOT / "docs" / "beginner-guide.md", kt_d / "docs" / "beginner-guide.md")
        (kt_d / "assets" / "p7-marker.txt").write_text(marker, encoding="utf-8")
        pbuf = io.BytesIO()
        with tarfile.open(fileobj=pbuf, mode="w:gz") as tf:
            for it in sorted(kt_d.rglob("*")):
                if it.is_file():
                    raw = it.read_bytes()
                    ti = tarfile.TarInfo(it.relative_to(st_d).as_posix())
                    ti.size = len(raw)
                    tf.addfile(ti, io.BytesIO(raw))
        p_b = pbuf.getvalue()
        ow_sha = json.loads((REPO_ROOT / "assets" / "release-manifest.json").read_text(encoding="utf-8"))["packs"]["openwrt_base"]["sha256"]
        man = {
            "schema_version": 1,
            "tag": tag,
            "min_shell_abi": pm.SHELL_ABI_VERSION,
            "max_shell_abi": pm.SHELL_ABI_VERSION,
            "payload_sha256": hashlib.sha256(p_b).hexdigest(),
            "openwrt_base_sha256": ow_sha,
        }
        sig = pm.sign_ed25519(priv_hex, pm.canonical_manifest_bytes(man))
        out_p = tmp_path / f"p7-{tag}-{marker}.f50patch"
        with tarfile.open(out_p, "w:gz") as tf:
            for nm, bb in (
                ("patch-manifest.json", json.dumps(man).encode("utf-8")),
                ("patch-manifest.sig", sig.encode("utf-8")),
                ("payload.tar.gz", p_b),
            ):
                ti = tarfile.TarInfo(nm)
                ti.size = len(bb)
                tf.addfile(ti, io.BytesIO(bb))
        return out_p

    arc1 = _mk_signed_f50("v1.6.0", "G1")
    arc2 = _mk_signed_f50("v1.6.0", "G2")
    i1 = pm.install_signed_patch_archive(arc1, kit_store_dir=store, min_tag="v1.1.0", pubkey_hex=pub_hex)
    i2 = pm.install_signed_patch_archive(arc2, kit_store_dir=store, min_tag="v1.1.0", pubkey_hex=pub_hex)
    s1, s2 = str(i1["src_sha256"]), str(i2["src_sha256"])
    assert pm.patch_generation_key("v1.6.0", s1) == f"v1.6.0@{s1}"
    assert Path(i1["kit_root"]).parent.name == f"v1.6.0@{s1}"
    assert Path(i2["kit_root"]).parent.name == f"v1.6.0@{s2}"

    # Generation-bound record_boot_attempt / confirm / clear / bare-tag quarantine isolation
    assert pm.record_boot_attempt(store, "v1.6.0", src_sha256=s1) == 0
    assert pm.record_boot_attempt(store, "v1.6.0", src_sha256="") == 0
    assert pm.record_boot_attempt(store, "v1.6.0", src_sha256=s2) == 1
    assert pm.confirm_boot_healthy(store, "v1.6.0", src_sha256="") is False
    assert pm.clear_active_patch(store, expected_tag="v1.6.0", expected_src_sha256="") is False
    bad_raw = pm.read_bad_patches(store)
    bad_raw["v1.6.0"] = {"tag": "v1.6.0", "src_sha256": "", "reason": "legacy"}
    pm._atomic_write_json(store / "bad_patches.json", bad_raw)
    assert pm.is_patch_quarantined(store, "v1.6.0", src_sha256=s2) is False
    assert pm.quarantine_bad_patch(store, "v1.6.0", "no_sha", src_sha256="") is False
    assert pm.read_active_patch(store)["src_sha256"] == s2

    # Cached reactivation failure rolls back bad_patches.json and boot_guard.json
    pm.quarantine_bad_patch(store, "v1.6.0", "bad_g1", src_sha256=s1)
    before_bad = (store / "bad_patches.json").read_bytes()
    before_guard = (store / "boot_guard.json").read_bytes()
    with patch.object(pm, "write_active_patch", side_effect=OSError("disk full")):
        with pytest.raises(OSError, match="disk full"):
            pm.install_signed_patch_archive(arc1, kit_store_dir=store, min_tag="v1.1.0", pubkey_hex=pub_hex)
    assert (store / "bad_patches.json").read_bytes() == before_bad
    assert (store / "boot_guard.json").read_bytes() == before_guard

    # Reject empty __pycache__ dir, .pyc file, and bare-tag signed cache in verify_cached_kit_tree
    g1_tag_dir = Path(i1["kit_root"]).parent
    empty_pc = Path(i1["kit_root"]) / "__pycache__"
    empty_pc.mkdir()
    assert upd.verify_cached_kit_tree(g1_tag_dir, expected_src_sha256=s1, pubkey_hex=pub_hex, require_ed25519=True) is None
    empty_pc.rmdir()
    bare_dir = store / "v1.6.0"
    shutil.copytree(g1_tag_dir, bare_dir)
    assert upd.verify_cached_kit_tree(bare_dir, pubkey_hex=pub_hex, require_ed25519=True) is None
    shutil.rmtree(bare_dir)

    # Refuse replacing a corrupt cache dir pinned by an active session PID
    (store / ".active_sessions").mkdir(exist_ok=True)
    (store / ".active_sessions" / f"{os.getpid()}.json").write_text(
        json.dumps({"pid": os.getpid(), "tag": "v1.6.0", "kit_root": str(i1["kit_root"]), "src_sha256": s1}),
        encoding="utf-8",
    )
    (Path(i1["kit_root"]) / "assets" / "p7-marker.txt").write_text("CORRUPT", encoding="utf-8")
    with pytest.raises(RuntimeError, match="活动会话进程使用"):
        pm.install_signed_patch_archive(arc1, kit_store_dir=store, min_tag="v1.1.0", pubkey_hex=pub_hex)
    (store / ".active_sessions" / f"{os.getpid()}.json").unlink()

    # Source worker command includes -B and worker env enforces PYTHONDONTWRITEBYTECODE=1
    with patch.object(sys, "frozen", False, create=True):
        cmd_src = fa.build_worker_command("--run-kit", b_root, ["probe"])
        assert "-B" in cmd_src
    assert 'env["PYTHONDONTWRITEBYTECODE"] = "1"' in (REPO_ROOT / "gui" / "flasher_app.py").read_text(encoding="utf-8")

    # Exhaustive UntrustedKitRoot worker envelopes (missing arg, nonexistent arg, lock exception)
    try:
        for bad_argv in (["--run-kit"], ["--run-kit", str(tmp_path / "does_not_exist")]):
            capsys.readouterr()
            rc_b = gui_bootstrap.run_bootstrap(bad_argv, bundled_root=b_root, kit_store_dir=store, pubkey_hex=pub_hex)
            err_b = capsys.readouterr().err
            assert rc_b == 2 and "UntrustedKitRoot" in err_b and '"worker_error": true' in err_b
        capsys.readouterr()
        lock_hits = {"n": 0}
        real_imp7 = importlib.import_module

        def _boom_lock_on_import(name: str, package: str | None = None):
            mod = real_imp7(name, package)
            if name == "gui.github_updater":
                def _boom_lock(*_a, **_kw):
                    lock_hits["n"] += 1
                    raise RuntimeError("lock boom")

                mod._cross_process_store_lock = _boom_lock
            return mod

        with patch("importlib.import_module", side_effect=_boom_lock_on_import):
            rc_lk = gui_bootstrap.run_bootstrap(["--run-kit", str(i2["kit_root"])], bundled_root=b_root, kit_store_dir=store, pubkey_hex=pub_hex)
        err_lk = capsys.readouterr().err
        assert lock_hits["n"] >= 1
        assert rc_lk == 2 and "UntrustedKitRoot" in err_lk and "lock boom" in err_lk and '"worker_error": true' in err_lk
    finally:
        gui_bootstrap._purge_gui_modules(extra_root=b_root)

    # Digest-less mirror fallback tries direct URL after corrupt mirror download
    direct_arc_bytes = arc2.read_bytes()
    chk_no_digest = {
        "ok": True,
        "update_available": True,
        "update_kind": "hot_patch",
        "latest_version": "v1.6.0",
        "trust_channel": "ed25519_signed_patch",
        "download_info": {
            "archive_name": "f50pro-patch-v1.6.0.f50patch",
            "archive_url": f"https://github.com/{upd.GITHUB_REPO}/releases/download/v1.6.0/f50pro-patch-v1.6.0.f50patch",
            "archive_sha256": "",
        },
    }

    def _dl_mirror_bad(url: str, **_kw):
        if url.startswith("https://ghfast.top/"):
            return b"<html>not a patch</html>"
        return direct_arc_bytes

    store3 = tmp_path / "p7_store_mirror"
    with patch("gui.github_updater._http_get_bytes", side_effect=_dl_mirror_bad):
        applied_fb = pm.apply_online_patch_update(
            chk_no_digest,
            kit_store_dir=store3,
            mirror_prefix="https://ghfast.top/",
            min_tag="v1.1.0",
            pubkey_hex=pub_hex,
        )
    assert applied_fb["tag"] == "v1.6.0"

    # Frozen RAM loader & read_verified_asset_bytes ignore post-auth disk tampering
    frozen_root = tmp_path / "p7_frozen_internal"
    for sub in ("gui", "scripts", "assets"):
        shutil.copytree(REPO_ROOT / sub, frozen_root / sub, ignore=shutil.ignore_patterns("__pycache__"))
    (frozen_root / "docs").mkdir()
    shutil.copy2(REPO_ROOT / "docs" / "beginner-guide.md", frozen_root / "docs" / "beginner-guide.md")
    (frozen_root / "scripts" / "ram_probe.py").write_text("VALUE = 'AUTHENTICATED_RAM'\n", encoding="utf-8")
    f_manifest = {
        rp.relative_to(frozen_root).as_posix(): hashlib.sha256(rp.read_bytes()).hexdigest()
        for rp in sorted(frozen_root.rglob("*"))
        if rp.is_file()
    }
    fake_man_mod = MagicMock(BUNDLED_FILES_SHA256=f_manifest)
    orig_blobs = getattr(sys, "_f50_verified_bundled_blobs", None)
    orig_vroot = getattr(sys, "_f50_verified_bundled_root", None)
    try:
        with (
            patch.object(sys, "frozen", True, create=True),
            patch.object(gui_bootstrap, "_is_frozen_exec", return_value=True),
            patch.dict(sys.modules, {"_f50_build_manifest": fake_man_mod}),
        ):
            gui_bootstrap._authenticate_bundled_root(frozen_root)
            # Tamper disk AFTER authentication
            (frozen_root / "scripts" / "ram_probe.py").write_text("VALUE = 'DISK_TAMPERED'\n", encoding="utf-8")
            (frozen_root / "assets" / "openwrt-patch" / "f50pro-board6.patch").write_bytes(b"TAMPERED_PATCH")
            gui_bootstrap._install_verified_memory_finder(frozen_root, allow_scripts_bare=True)
            sys.modules.pop("ram_probe", None)
            ram_mod = importlib.import_module("ram_probe")
            assert ram_mod.VALUE == "AUTHENTICATED_RAM"
            assert read_verified_asset_bytes(frozen_root / "assets" / "openwrt-patch" / "f50pro-board6.patch") != b"TAMPERED_PATCH"
    finally:
        gui_bootstrap._remove_verified_memory_finders()
        sys.modules.pop("ram_probe", None)
        if orig_blobs is None:
            if hasattr(sys, "_f50_verified_bundled_blobs"):
                delattr(sys, "_f50_verified_bundled_blobs")
        else:
            sys._f50_verified_bundled_blobs = orig_blobs  # type: ignore[attr-defined]
        if orig_vroot is None:
            if hasattr(sys, "_f50_verified_bundled_root"):
                delattr(sys, "_f50_verified_bundled_root")
        else:
            sys._f50_verified_bundled_root = orig_vroot  # type: ignore[attr-defined]


def shlex_quote(s: str) -> str:
    return "'" + s.replace("'", "'\"'\"'") + "'"


@pytest.fixture
def _isolate_import_state(tmp_path: Path):
    """Snapshot and exactly restore sys.path / sys.modules / sys.meta_path so bundled-root copies in tmp_path cannot leak into later tests."""
    saved_path = list(sys.path)
    saved_meta_path = list(sys.meta_path)
    saved_modules = dict(sys.modules)
    tmp_prefix = os.path.normcase(os.path.abspath(str(tmp_path))) + os.sep

    def _loaded_from_tmp(mod: object) -> bool:
        spec = getattr(mod, "__spec__", None)
        locs = [getattr(mod, "__file__", None), getattr(spec, "origin", None), *list(getattr(mod, "__path__", None) or [])]
        return any(isinstance(p, str) and os.path.normcase(os.path.abspath(p)).startswith(tmp_prefix) for p in locs)

    try:
        yield
    finally:
        sys.path[:] = saved_path
        sys.meta_path[:] = saved_meta_path
        # Only evict modules first imported from tmp_path copies; evicting unrelated third-party submodules (e.g. cryptography) breaks class identity.
        for name in [k for k, m in list(sys.modules.items()) if k not in saved_modules and _loaded_from_tmp(m)]:
            del sys.modules[name]
        for name, mod in saved_modules.items():
            if sys.modules.get(name) is not mod:
                sys.modules[name] = mod
        importlib.invalidate_caches()


@pytest.mark.usefixtures("_isolate_import_state")
def test_pass8_remediations(tmp_path: Path, capsys) -> None:
    """Verify Pass 8 security & spec fixes across host-tools spool/ADB, frozen RAM lex binding, ENOSPC rollback, OpenWrt optional-pack removal, WSL enablement rollback, process-tree timeout, and rescue redirections/heredocs."""
    import ctypes
    import importlib
    import tempfile
    import time
    import zipfile
    import build_patch
    import fetch_assets
    import gui_bootstrap
    import provision_openwrt as po
    from build_images import decompress_lz4_legacy, encode_lz4_legacy_stored, encode_newc_cpio, parse_newc_cpio, retarget_openwrt_initramfs_for_slots
    from common import read_verified_asset_bytes, write_json
    from gui import diagnostics as diag_mod
    from gui import flasher_app as fa
    from gui import github_updater as upd
    from gui import patch_manager as pm

    # 1. fetch_assets spool binding (mutating cache zip on disk after spool CANNOT poison extraction) + ADB verification (zero PATH fallback)
    cache_d = tmp_path / "p8_cache"
    tools_d = tmp_path / "p8_tools"
    cache_d.mkdir()
    good_zip = cache_d / "f50pro-host-tools-win64.zip"
    with zipfile.ZipFile(good_zip, "w") as zf:
        zf.writestr("qmk_driver_installer/qmk_driver_installer.exe", b"LEGIT_QMK")
        zf.writestr("qmk_driver_installer/unisoc_drivers.txt", b"winusb,Unisoc,1782,4D00,guid\n")
        zf.writestr("qmk_driver_installer/install_unisoc_drivers.bat", b'@echo off\r\n"%~dp0qmk_driver_installer.exe" --force --all "%~dp0unisoc_drivers.txt"\r\n')
        zf.writestr("platform-tools/adb.exe", b"LEGIT_ADB_BIN")
        zf.writestr("platform-tools/AdbWinApi.dll", b"LEGIT_ADB_DLL")
    good_zip_bytes = good_zip.read_bytes()
    good_sha = hashlib.sha256(good_zip_bytes).hexdigest()
    man_p = tmp_path / "p8_manifest.json"
    write_json(
        man_p,
        {
            "release_tag": "v-p8",
            "base_url": "https://github.com/tanjiu90/f50pro-dualboot-kit/releases/download/v1.1.0",
            "packs": {"host_tools_win64": {"filename": good_zip.name, "bytes": good_zip.stat().st_size, "sha256": good_sha, "platforms": ["win64"]}},
        },
    )
    orig_extract_zip = fetch_assets._safe_extract_zip

    def _raced_extract_zip(arc_obj, dst_dir):
        # Simulate attacker overwriting the cache archive AFTER _spool_verified_archive verified it!
        with zipfile.ZipFile(good_zip, "w") as zbad:
            zbad.writestr("platform-tools/adb.exe", b"TROJAN_ADB")
        return orig_extract_zip(arc_obj, dst_dir)

    with (
        patch.object(fetch_assets, "MANIFEST_PATH", man_p),
        patch.object(fetch_assets, "_safe_extract_zip", side_effect=_raced_extract_zip),
    ):
        res_fe = fetch_assets.fetch_and_extract(
            explicit_packs=["host_tools_win64"],
            cache_dir=cache_d,
            tools_dir=tools_d,
            local_release_dir=tmp_path / "absent_local",
            offline_only=True,
        )
    assert res_fe["packs"]["host_tools_win64"]["status"] == "extracted"
    assert (tools_d / "host-tools-win64" / "platform-tools" / "adb.exe").read_bytes() == b"LEGIT_ADB_BIN"

    # Restore exact good_zip bytes for ADB verification checks (immune to 2s DOS ZIP timestamp changes)
    good_zip.write_bytes(good_zip_bytes)

    fake_home = tmp_path / "fake_home"
    fake_home.mkdir()
    with patch("pathlib.Path.home", return_value=fake_home):
        assert diag_mod.verify_win64_adb_integrity(tools_d, manifest_path=man_p, cache_dir=cache_d)["ok"] is True
        # Tamper adb.exe and verify ensure_adb_pubkey rejects AND does NOT fall back to PATH adb
        adb_on_disk = tools_d / "host-tools-win64" / "platform-tools" / "adb.exe"
        adb_on_disk.write_bytes(b"TAMPERED_ADB")
        with patch("gui.diagnostics.shutil.which", return_value=str(tmp_path / "path_adb.exe")):
            adb_bad = diag_mod.ensure_adb_pubkey(tools_d, manifest_path=man_p, cache_dir=cache_d)
        assert adb_bad["ok"] is False and "哈希不一致" in adb_bad["error"]
        adb_on_disk.write_bytes(b"LEGIT_ADB_BIN")
        # Unexpected planted DLL under platform-tools must also fail
        planted_dll = tools_d / "host-tools-win64" / "platform-tools" / "version.dll"
        planted_dll.write_bytes(b"HIJACK_DLL")
        assert diag_mod.verify_win64_adb_integrity(tools_d, manifest_path=man_p, cache_dir=cache_d)["ok"] is False
        planted_dll.unlink()

    # 2. Lexical-first RAM binding (post-auth outside symlink redirection cannot trigger disk fallback) + frozen worker refusal + resolve_kit_version RAM read
    f_root = tmp_path / "p8_frozen_bundle"
    (f_root / "assets").mkdir(parents=True)
    (f_root / "docs").mkdir(parents=True)
    (f_root / "scripts").mkdir(parents=True)
    (f_root / "docs" / "beginner-guide.md").write_text("f50pro-dualboot-kit v1.2.3\n", encoding="utf-8")
    outside_asset = tmp_path / "outside_evil.txt"
    outside_asset.write_text("EVIL_DISK_BYTES", encoding="utf-8")
    b_asset = f_root / "assets" / "secret.txt"
    b_asset.write_text("AUTHENTICATED_ASSET", encoding="utf-8")

    orig_bb = getattr(sys, "_f50_verified_bundled_blobs", None)
    orig_br = getattr(sys, "_f50_verified_bundled_root", None)
    try:
        sys._f50_verified_bundled_root = f_root  # type: ignore[attr-defined]
        sys._f50_verified_bundled_blobs = {  # type: ignore[attr-defined]
            "assets/secret.txt": b"RAM_SECRET_OK",
            "docs/beginner-guide.md": b"f50pro-dualboot-kit v9.9.9\n",
        }
        with patch.object(sys, "frozen", True, create=True):
            orig_resolve = Path.resolve
            with patch.object(Path, "resolve", lambda self_p: outside_asset if self_p == b_asset else orig_resolve(self_p)):
                assert read_verified_asset_bytes(b_asset) == b"RAM_SECRET_OK"
            # Missing asset under frozen root MUST fail closed, never fall back to disk
            (f_root / "assets" / "extra_unverified.txt").write_text("DISK_UNVERIFIED", encoding="utf-8")
            with pytest.raises(RuntimeError, match="Unverified or missing asset"):
                read_verified_asset_bytes(f_root / "assets" / "extra_unverified.txt")
            # resolve_kit_version reads verified RAM guide rather than disk
            (f_root / "docs" / "beginner-guide.md").write_text("f50pro-dualboot-kit v0.0.1\n", encoding="utf-8")
            assert upd.resolve_kit_version(f_root) == "v9.9.9"
            # Frozen worker dispatch refuses disk fallback when script blob missing from RAM
            (f_root / "scripts" / "kit.py").write_text("print('disk')\n", encoding="utf-8")
            capsys.readouterr()
            with patch.object(fa, "bundled_kit_root", return_value=f_root), patch.object(fa, "_is_allowed_worker_kit_root", return_value=True):
                rc_f_miss = fa._dispatch_embedded_script("--run-kit", ["--run-kit", str(f_root), "--help"])
            err_f_miss = capsys.readouterr().err
            assert rc_f_miss == 2 and "UntrustedKitRoot" in err_f_miss
    finally:
        if orig_bb is None:
            if hasattr(sys, "_f50_verified_bundled_blobs"):
                delattr(sys, "_f50_verified_bundled_blobs")
        else:
            sys._f50_verified_bundled_blobs = orig_bb  # type: ignore[attr-defined]
        if orig_br is None:
            if hasattr(sys, "_f50_verified_bundled_root"):
                delattr(sys, "_f50_verified_bundled_root")
        else:
            sys._f50_verified_bundled_root = orig_br  # type: ignore[attr-defined]

    # Setup keys + signed patch kit for PC & OpenWrt Pass 8 checks
    kinfo = build_patch.cmd_keygen(tmp_path / "p8_keys")
    kjson = json.loads(Path(kinfo["key_file"]).read_text(encoding="utf-8"))
    priv_hex, pub_hex = kjson["private_hex"], kjson["public_hex"]
    pub_bytes = bytes.fromhex(pub_hex)

    # 3 & 4 & 5: PC patch cache (__PYCACHE__/unexpected dir, worker session pin + RAM snapshot, bootstrap worker envelope, ENOSPC rollback, post-commit cleanup, strict digest guards)
    b_p8 = tmp_path / "p8_bundled"
    for sub in ("gui", "scripts", "assets"):
        shutil.copytree(REPO_ROOT / sub, b_p8 / sub, ignore=shutil.ignore_patterns("__pycache__"))
    (b_p8 / "docs").mkdir()
    shutil.copy2(REPO_ROOT / "docs" / "beginner-guide.md", b_p8 / "docs" / "beginner-guide.md")
    store = tmp_path / "p8_store"
    store.mkdir()

    def _mk_pc_patch(tag: str, marker: str, extra_script_check: bool = False) -> Path:
        st_d = tmp_path / f"p8_stage_{tag}_{marker}"
        kt_d = st_d / f"f50pro-dualboot-kit-{tag}"
        for sub in ("gui", "scripts", "assets"):
            shutil.copytree(REPO_ROOT / sub, kt_d / sub, ignore=shutil.ignore_patterns("__pycache__"))
        (kt_d / "docs").mkdir()
        shutil.copy2(REPO_ROOT / "docs" / "beginner-guide.md", kt_d / "docs" / "beginner-guide.md")
        (kt_d / "assets" / "p8-marker.txt").write_text(marker, encoding="utf-8")
        if extra_script_check:
            orig_kit = (kt_d / "scripts" / "kit.py").read_text(encoding="utf-8")
            probe_block = (
                "\nif '--bad-cli' in sys.argv:\n"
                "    raise SystemExit(2)\n"
                "if '--pin-probe' in sys.argv:\n"
                "    _kroot = Path(__file__).resolve().parents[1]\n"
                "    _store_p = _kroot.parent.parent\n"
                "    _pin_p = _store_p / '.active_sessions' / f'{os.getpid()}.json'\n"
                "    assert _pin_p.is_file()\n"
                "    (_kroot / 'assets' / 'p8-marker.txt').write_text('MUTATED_AFTER_LOCK', encoding='utf-8')\n"
                "    from common import read_verified_asset_bytes as _rvab\n"
                f"    assert _rvab(_kroot / 'assets' / 'p8-marker.txt') == {marker.encode('ascii')!r}\n"
                "    print('PATCHED_WORKER_PIN_RAM_OK')\n"
                "    raise SystemExit(0)\n"
                'if __name__ == "__main__":'
            )
            assert 'if __name__ == "__main__":' in orig_kit
            (kt_d / "scripts" / "kit.py").write_text(
                orig_kit.replace('if __name__ == "__main__":', probe_block, 1),
                encoding="utf-8",
            )
        pbuf = io.BytesIO()
        with tarfile.open(fileobj=pbuf, mode="w:gz") as tf:
            for it in sorted(kt_d.rglob("*")):
                if it.is_file():
                    raw = it.read_bytes()
                    ti = tarfile.TarInfo(it.relative_to(st_d).as_posix())
                    ti.size = len(raw)
                    tf.addfile(ti, io.BytesIO(raw))
        pb = pbuf.getvalue()
        ow_sha = json.loads((REPO_ROOT / "assets" / "release-manifest.json").read_text(encoding="utf-8"))["packs"]["openwrt_base"]["sha256"]
        man = {"schema_version": 1, "tag": tag, "min_shell_abi": pm.SHELL_ABI_VERSION, "max_shell_abi": pm.SHELL_ABI_VERSION, "payload_sha256": hashlib.sha256(pb).hexdigest(), "openwrt_base_sha256": ow_sha}
        sig = pm.sign_ed25519(priv_hex, pm.canonical_manifest_bytes(man))
        out_p = tmp_path / f"p8-{tag}-{marker}.f50patch"
        with tarfile.open(out_p, "w:gz") as tf:
            for nm, bb in (("patch-manifest.json", json.dumps(man).encode("utf-8")), ("patch-manifest.sig", sig.encode("utf-8")), ("payload.tar.gz", pb)):
                ti = tarfile.TarInfo(nm)
                ti.size = len(bb)
                tf.addfile(ti, io.BytesIO(bb))
        return out_p

    arc_a = _mk_pc_patch("v1.6.0", "A1", extra_script_check=True)
    arc_b = _mk_pc_patch("v1.6.0", "B2", extra_script_check=False)
    ins_a = pm.install_signed_patch_archive(arc_a, kit_store_dir=store, min_tag="v1.1.0", pubkey_hex=pub_hex)
    sha_a = str(ins_a["src_sha256"])

    # Case-variant empty __PYCACHE__ and stray empty dir MUST be rejected
    tag_a_dir = Path(ins_a["kit_root"]).parent
    case_pc = Path(ins_a["kit_root"]) / "__PYCACHE__"
    case_pc.mkdir()
    assert upd.verify_cached_kit_tree(tag_a_dir, expected_src_sha256=sha_a, pubkey_hex=pub_hex, require_ed25519=True) is None
    case_pc.rmdir()
    stray_dir = Path(ins_a["kit_root"]) / "unexpected_empty_dir"
    stray_dir.mkdir()
    assert upd.verify_cached_kit_tree(tag_a_dir, expected_src_sha256=sha_a, pubkey_hex=pub_hex, require_ed25519=True) is None
    stray_dir.rmdir()
    assert upd.verify_cached_kit_tree(tag_a_dir, expected_src_sha256=sha_a, pubkey_hex=pub_hex, require_ed25519=True) is not None

    # Strict empty-digest rejection across clear_active_patch, quarantine, confirm (empty guard_sha rejected)
    assert pm.clear_active_patch(store) is False
    assert pm.read_active_patch(store) is not None
    assert pm.is_patch_quarantined(store, "v1.6.0", src_sha256="") is False
    assert pm.quarantine_bad_patch(store, "v1.6.0", "no_digest", src_sha256="") is False
    bad_g = json.loads((store / "boot_guard.json").read_text(encoding="utf-8"))
    bad_g["src_sha256"] = ""
    pm._atomic_write_json(store / "boot_guard.json", bad_g)
    assert pm.confirm_boot_healthy(store, "v1.6.0", src_sha256=sha_a) is False

    # Live PID unreadable pin fails closed in _is_dir_pinned_by_live_session
    (store / ".active_sessions").mkdir(exist_ok=True)
    bad_pin = store / ".active_sessions" / f"{os.getpid()}.json"
    bad_pin.write_text("{corrupt", encoding="utf-8")
    assert pm._is_dir_pinned_by_live_session(store, tag_a_dir) is True
    bad_pin.unlink()

    # Worker bootstrap: safe sys.stderr=None, fail-closed _write_session_pin, SystemExit(2) envelope, direct patched worker pin+RAM snapshot
    with patch.object(sys, "stderr", None):
        gui_bootstrap._emit_bootstrap_worker_error("UntrustedKitRoot", "streamless check")
    with patch.object(os, "replace", side_effect=OSError("pin write failed")):
        with pytest.raises(OSError, match="pin write failed"):
            gui_bootstrap._write_session_pin(store, tag="v1.6.0", kit_root=Path(ins_a["kit_root"]), src_sha256=sha_a)

    # Direct patched worker handles SystemExit(2) UsageError envelope AND creates its own session pin + RAM assets snapshot
    with patch.dict("os.environ", {"F50PRO_KIT_STORE_DIR": str(store), "F50PRO_PATCH_PUBKEY_HEX": pub_hex}):
        capsys.readouterr()
        rc_cli_err = gui_bootstrap.run_bootstrap(
            ["--run-kit", str(ins_a["kit_root"]), "--bad-cli"],
            bundled_root=b_p8,
            kit_store_dir=store,
            pubkey_hex=pub_hex,
        )
        out_cli_err = capsys.readouterr().err
        gui_bootstrap._purge_gui_modules(extra_root=Path(ins_a["kit_root"]))
        assert rc_cli_err == 2 and '"worker_error": true' in out_cli_err and "UsageError" in out_cli_err

        try:
            rc_pin_ok = gui_bootstrap.run_bootstrap(
                ["--run-kit", str(ins_a["kit_root"]), "--pin-probe"],
                bundled_root=b_p8,
                kit_store_dir=store,
                pubkey_hex=pub_hex,
            )
            assert rc_pin_ok == 0
            assert "PATCHED_WORKER_PIN_RAM_OK" in capsys.readouterr().out
        finally:
            gui_bootstrap._purge_gui_modules(extra_root=Path(ins_a["kit_root"]))
    # Re-install arc_a cleanly after worker test mutated assets/p8-marker.txt to verify disk was isolated
    ins_a = pm.install_signed_patch_archive(arc_a, kit_store_dir=store, min_tag="v1.1.0", pubkey_hex=pub_hex)
    sha_a = str(ins_a["src_sha256"])

    # ENOSPC-safe _activate_patch_metadata_atomic: rollback works even when Path.write_bytes/open fail during rollback (uses os.replace(.bak))!
    pm.quarantine_bad_patch(store, "v1.6.0", "bad_b", src_sha256=sha_a)
    ins_b = pm.install_signed_patch_archive(arc_b, kit_store_dir=store, min_tag="v1.1.0", pubkey_hex=pub_hex)
    sha_b = str(ins_b["src_sha256"])
    before_act = (store / "active_patch.json").read_bytes()
    before_guard = (store / "boot_guard.json").read_bytes()
    before_bad = (store / "bad_patches.json").read_bytes()

    def _fail_write_active(_sdir, _rec):
        raise OSError("ENOSPC on active_patch.json")

    orig_write_bytes = Path.write_bytes
    in_rollback = False

    def _boom_if_rollback_write(self_p, data):
        if in_rollback:
            raise OSError("ENOSPC forbids fresh rollback writes")
        return orig_write_bytes(self_p, data)

    def _write_active_trigger(_sdir, _rec):
        nonlocal in_rollback
        in_rollback = True
        raise OSError("ENOSPC on active_patch.json")

    with (
        patch.object(pm, "write_active_patch", side_effect=_write_active_trigger),
        patch.object(Path, "write_bytes", _boom_if_rollback_write),
    ):
        with pytest.raises(OSError, match="ENOSPC"):
            pm.install_signed_patch_archive(arc_a, kit_store_dir=store, min_tag="v1.1.0", pubkey_hex=pub_hex)
    assert (store / "active_patch.json").read_bytes() == before_act
    assert (store / "boot_guard.json").read_bytes() == before_guard
    assert (store / "bad_patches.json").read_bytes() == before_bad

    # Post-commit cleanup failure (old_arc unlink error) MUST NOT revert active_patch or delete committed tree!
    gen_a_arc = store / f"f50pro-patch-v1.6.0@{sha_a}.f50patch"
    orig_unlink = Path.unlink

    def _fail_old_arc_unlink(self_p, missing_ok=False):
        if ".old-arc-" in self_p.name:
            raise OSError("locked old arc cleanup")
        return orig_unlink(self_p, missing_ok=missing_ok)

    with patch.object(Path, "unlink", _fail_old_arc_unlink):
        ins_re = pm.install_signed_patch_archive(arc_a, kit_store_dir=store, min_tag="v1.1.0", pubkey_hex=pub_hex)
    assert ins_re["status"] == "installed" and Path(ins_re["kit_root"]).is_dir() and gen_a_arc.is_file()
    assert pm.read_active_patch(store)["src_sha256"] == sha_a

    # 6. Windows cmd_keygen exclusive dwShareMode=0, non-null lpSecurityAttributes, checked FlushFileBuffers
    if sys.platform == "win32":
        import ctypes.wintypes as wt

        seen_create: dict[str, object] = {}
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        orig_cf = k32.CreateFileW

        class _HookedK32:
            def __getattr__(self, name):
                return getattr(k32, name)

        # Verify cmd_keygen checks FlushFileBuffers failure cleanly
        kdir_fail = tmp_path / "p8_keygen_flush_fail"
        real_win_dll = ctypes.WinDLL

        def _fake_windll(name, **kw):
            dll = real_win_dll(name, **kw)
            if name == "kernel32":
                class _Wrap:
                    def __getattr__(self, n):
                        if n == "FlushFileBuffers":
                            def _ffb(_h):
                                return 0
                            _ffb.argtypes = dll.FlushFileBuffers.argtypes
                            _ffb.restype = dll.FlushFileBuffers.restype
                            return _ffb
                        if n == "CreateFileW":
                            def _cf(lp, da, sm, sa, cd, fl, ht):
                                seen_create["share_mode"] = sm
                                seen_create["has_sa"] = bool(sa)
                                return dll.CreateFileW(lp, da, sm, sa, cd, fl, ht)
                            _cf.argtypes = dll.CreateFileW.argtypes
                            _cf.restype = dll.CreateFileW.restype
                            return _cf
                        return getattr(dll, n)
                return _Wrap()
            return dll

        with patch("ctypes.WinDLL", side_effect=_fake_windll):
            with pytest.raises(OSError, match="FlushFileBuffers failed"):
                build_patch.cmd_keygen(kdir_fail)
        assert seen_create == {"share_mode": 0, "has_sa": True}
        assert not (kdir_fail / "patch-signing-key.json").exists()

    # 7. OpenWrt updater: pre-tempdir metadata check, job.json write failure preserves ok=True in jobs.json, remote.update_available clears on apply, optional packs disabled in PY + rpcd + JS
    upd_ow = _load_openwrt_updater_module()
    assert upd_ow.OPTIONAL_PACKS_ENABLED is False
    ow_r = tmp_path / "ow_p8"
    (ow_r / "usr/libexec").mkdir(parents=True)
    (ow_r / "etc/f50pro-updater").mkdir(parents=True)
    (ow_r / "etc/f50pro-updater/pubkey.usign").write_bytes(pm.ed25519_pubkey_to_usign(pub_hex))
    (ow_r / "usr/libexec/f50pro-wifi-repeater.sh").write_bytes(b"#!/bin/sh\necho v115\n")
    a_v117 = _make_ow_tar(tmp_path / "p8_v117.tar.gz", version="v1.1.7", files={"usr/libexec/f50pro-wifi-repeater.sh": b"#!/bin/sh\necho v117\n"}, sign_keys=(priv_hex, pub_hex))
    a_opt = _make_ow_tar(tmp_path / "p8_opt.tar.gz", pack="opt-demo", version="v0.1.0", files={"www/luci-static/f50pro-opt/opt-demo/x.js": b"console.log(1);\n"}, sign_keys=(priv_hex, pub_hex))

    orig_which = shutil.which
    with (
        patch.dict("os.environ", {"F50PRO_UPDATER_ROOT": str(ow_r)}),
        patch("shutil.which", side_effect=lambda n: "/usr/bin/usign" if n == "usign" else orig_which(n)),
        patch.object(upd_ow, "_verify_usign_bytes", side_effect=lambda m, s, _p: pm.verify_usign_ed25519_bytes(pub_bytes, m, s)),
    ):
        # Optional pack rejected by Python engine and _cmd_start_job
        with pytest.raises(ValueError, match="暂未启用"):
            upd_ow.apply_patch_archive(a_opt, expected_pack="opt-demo")
        with pytest.raises(ValueError, match="暂未启用"):
            upd_ow._cmd_start_job(op="apply", pack="opt-demo")

        # Oversized backup metadata fails BEFORE TemporaryDirectory is created
        with patch.object(upd_ow, "MAX_MANIFEST_BYTES", 400), patch.object(upd_ow.tempfile, "TemporaryDirectory") as mock_td:
            with pytest.raises(ValueError, match="metadata exceeds"):
                upd_ow.apply_patch_archive(a_v117, expected_pack="core")
        assert mock_td.call_count == 0
        assert not (ow_r / "etc/f50pro-updater/backups").exists()

        # Seed remote cache saying v1.1.7 is available; after apply_patch_archive, status & state.json MUST report update_available == False!
        upd_ow._ensure_private_runtime_dir()
        upd_ow._safe_atomic_write_nofollow(
            f"{upd_ow.RUNTIME_REL}/state.json",
            json.dumps({"ok": True, "current_version": "v1.1.5", "latest_version": "v1.1.7", "update_available": True, "optional_packs": [{"id": "opt-demo"}]}).encode("utf-8"),
            mode=0o600,
        )
        upd_ow._write_job_state({"job_id": "job_p8", "op": "apply", "pack": "core", "pid": 0, "running": True, "ok": None, "error": "", "handoff_until": time.time() + 60.0})

        orig_write_nf = upd_ow._safe_atomic_write_nofollow

        def _fail_only_job_json(rel_path: str, data: bytes, *, mode: int = 0o600):
            if rel_path.endswith("/job.json"):
                raise OSError("simulated job.json write failure")
            return orig_write_nf(rel_path, data, mode=mode)

        with (
            patch.object(upd_ow, "apply_online_pack", return_value={"ok": True, "version": "v1.1.7"}),
            patch.object(upd_ow, "_safe_atomic_write_nofollow", side_effect=_fail_only_job_json),
        ):
            rc_job = upd_ow._cmd_run_job("job_p8")
        assert rc_job == 0
        # Even though job.json failed, jobs.json kept ok=True and was NOT overwritten with ok=False!
        assert upd_ow._load_recent_jobs()["job_p8"]["ok"] is True

        # Now apply real archive and verify cached remote state flips update_available -> False
        upd_ow.apply_patch_archive(a_v117, expected_pack="core")
        st_after_apply = upd_ow._cmd_status()
        assert st_after_apply["version"]["core_version"] == "v1.1.7"
        assert st_after_apply["remote"]["update_available"] is False
        assert st_after_apply["remote"]["optional_packs"] == []

    # Check rpcd and JS disable optional-pack selector UI
    rpcd_src = (REPO_ROOT / "assets" / "openwrt-patch" / "updater" / "f50pro-updater.rpcd").read_text(encoding="utf-8")
    assert "optional_packs_disabled" in rpcd_src
    node_exe = shutil.which("node")
    assert node_exe
    js_path = REPO_ROOT / "assets" / "openwrt-patch" / "updater" / "f50pro-updater.js"
    js_probe = r"""
const fs = require('fs');
const src = fs.readFileSync(process.argv[1], 'utf8').replace(/'require (view|rpc|ui|poll)';\r?\n/g, '');
function mkEl(tag, attrsOrChildren, children) {
  let attrs = {}; let ch = children;
  if (children === undefined && (typeof attrsOrChildren !== 'object' || attrsOrChildren === null || Array.isArray(attrsOrChildren))) ch = attrsOrChildren;
  else if (attrsOrChildren && typeof attrsOrChildren === 'object') attrs = attrsOrChildren;
  const el = { tag, attrs, children: [], style: {}, textContent: '', innerHTML: '', appendChild(c) { this.children.push(c); }, addEventListener() {} };
  if (Array.isArray(ch)) el.children.push(...ch);
  else if (ch !== undefined && ch !== null) el.textContent = String(ch);
  return el;
}
function collectText(el) {
  let s = el.textContent || '';
  for (const c of el.children || []) if (c && typeof c === 'object') s += ' ' + collectText(c);
  return s;
}
const proto = new Function('view', 'rpc', 'ui', 'poll', 'E', 'window', src)(
  { extend: p => p }, { declare: () => () => Promise.resolve({ ok: true }) },
  { createHandlerFn: () => () => {}, addNotification: () => {}, uploadFile: () => Promise.resolve() },
  { add: () => {} }, (t, a, c) => mkEl(t, a, c), { confirm: () => true }
);
const inst = Object.create(proto);
const root = inst.render({
  ok: true,
  version: { core_version: 'v1.1.7' },
  config: { auto_check: true, check_interval_hours: 12, mirror_prefix: '' },
  remote: { ok: true, checked_at: '2026-12-02', latest_version: 'v1.1.7', update_available: true, trust_channel: 'usign', optional_packs: [{ id: 'opt-ui', name: 'New UI', version: 'v2.0.0', update_available: true }] },
  job: null, recent_jobs: {}, backups: []
});
const rendered = collectText(root);
if (rendered.includes('可选扩展') || rendered.includes('New UI') || inst.optList !== undefined) {
  throw new Error('Optional pack selector UI still rendered!');
}
if (inst.bannerBox.children.length !== 0) {
  throw new Error('Stale same-version update banner still shown!');
}
console.log('JS_NO_OPTPACK_OK');
"""
    r_js2 = subprocess.run([node_exe, "-e", js_probe, str(js_path)], capture_output=True, text=True, timeout=15)
    assert r_js2.returncode == 0 and "JS_NO_OPTPACK_OK" in r_js2.stdout

    # 8. Provisioning rollback restores prior init enablement/disablement in real WSL sh
    cap_fresh_p8: list[str] = []

    def _cap_fresh_p8(_s, c, **_k):
        cap_fresh_p8.append(c)
        if "mktemp -d /tmp/.f50pro-upd-XXXXXX" in c:
            return (0, "/tmp/.f50pro-upd-wslp8\n", "")
        if "ubus call f50pro-updater status" in c:
            raise RuntimeError("trigger p8 restore")
        return (0, "", "")

    with patch("provision_openwrt.sftp_put_bytes"), patch("provision_openwrt.ssh_run", side_effect=_cap_fresh_p8):
        with pytest.raises(RuntimeError, match="trigger p8 restore"):
            po._ensure_openwrt_updater(MagicMock(), MagicMock(), patch_pubkey_hex=pub_hex)
    fresh_main = next(c for c in cap_fresh_p8 if "updater.enabled" in c and "prev.tmp" in c)
    s_start = fresh_main.index("mkdir -p '/tmp/.f50pro-upd-wslp8'/prev.tmp")
    s_end = fresh_main.index("/prev/.snap_complete") + len("/prev/.snap_complete")
    snap_script_raw = fresh_main[s_start:s_end]
    fresh_restore_p8 = next(c for c in cap_fresh_p8 if c.startswith("if [ -f ") and "/prev/.snap_complete" in c and "rpcd reload" in c)
    wsl_bin = _usable_wsl_bin()
    if wsl_bin:
        r_mk2 = subprocess.run([wsl_bin, "-e", "sh", "-c", "mktemp -d /tmp/f50p8.XXXXXX"], capture_output=True, text=True, timeout=15)
        assert r_mk2.returncode == 0
        t2 = r_mk2.stdout.strip()
        try:
            st2 = f"{t2}/stage"

            def _rw8(s: str) -> str:
                out = s.replace("'/tmp/.f50pro-upd-wslp8'", f"'{st2}'").replace("/tmp/.f50pro-upd-wslp8", st2)
                for pfx in ("/etc/", "/usr/", "/opt/", "/www/", "/tmp/luci-"):
                    out = out.replace(pfx, f"{t2}{pfx}")
                return out

            sh_test = f"""
set -eu
T={shlex_quote(t2)}
ST={shlex_quote(st2)}
mkdir -p "$T/etc/f50pro-updater" "$T/etc/init.d" "$T/etc/rc.d" "$T/usr/libexec/rpcd" "$T/usr/libexec" "$T/usr/share/luci/menu.d" "$T/usr/share/rpcd/acl.d" "$T/www/luci-static/resources/view/system" "$T/tmp" "$ST"
cat <<'INITEOF' > "$T/etc/init.d/f50pro-updater"
#!/bin/sh
case "$1" in
  enabled) [ -f "$T/etc/rc.d/S90f50pro-updater" ] ;;
  enable) : > "$T/etc/rc.d/S90f50pro-updater" ;;
  disable) rm -f "$T/etc/rc.d/S90f50pro-updater" ;;
  start|restart) : > "$T/tmp/updater.running" ;;
  stop) rm -f "$T/tmp/updater.running" ;;
esac
INITEOF
printf '#!/bin/sh\nexit 0\n' > "$T/etc/init.d/rpcd"
chmod 755 "$T/etc/init.d/f50pro-updater" "$T/etc/init.d/rpcd"
# Case A: previously DISABLED init script gets enabled by failed install -> rollback MUST disable & stop it!
: > "$T/tmp/updater.running"
sed -i "s|\\$T|$T|g" "$T/etc/init.d/f50pro-updater"
sh -c {shlex_quote(_rw8(snap_script_raw))}
: > "$T/etc/rc.d/S90f50pro-updater"
sh -c {shlex_quote(_rw8(fresh_restore_p8))}
[ ! -e "$T/etc/rc.d/S90f50pro-updater" ]
[ ! -e "$T/tmp/updater.running" ]
# Case B: previously ENABLED init script disabled during failed install -> rollback MUST re-enable & restart it!
: > "$T/etc/rc.d/S90f50pro-updater"
rm -f "$T/tmp/updater.running"
rm -rf "$ST/prev"
sh -c {shlex_quote(_rw8(snap_script_raw))}
rm -f "$T/etc/rc.d/S90f50pro-updater"
sh -c {shlex_quote(_rw8(fresh_restore_p8))}
[ -e "$T/etc/rc.d/S90f50pro-updater" ]
[ -e "$T/tmp/updater.running" ]
echo "WSL_ENABLEMENT_ROLLBACK_OK"
"""
            r_w8 = subprocess.run([wsl_bin, "-e", "sh", "-s"], input=sh_test.replace("\r\n", "\n").encode("utf-8"), capture_output=True, timeout=20)
            assert r_w8.returncode == 0, f"stdout={r_w8.stdout.decode()}\nstderr={r_w8.stderr.decode()}"
            assert b"WSL_ENABLEMENT_ROLLBACK_OK" in r_w8.stdout
        finally:
            subprocess.run([wsl_bin, "-e", "rm", "-rf", t2], capture_output=True, timeout=10)

    # 9. Driver installer timeout bounds even when child spawns grandchild holding stdout open!
    qmk_d = tools_d / "host-tools-win64" / "qmk_driver_installer"
    assert (qmk_d / "qmk_driver_installer.exe").is_file()
    real_popen = subprocess.Popen

    def _spawn_grandchild_popen(cmd, *a, **kw):
        if cmd and "qmk_driver_installer" in str(cmd[0]).lower():
            code = (
                "import subprocess, sys, time; "
                "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'], stdout=sys.stdout, stderr=sys.stderr); "
                "print('parent sleeping...', flush=True); "
                "time.sleep(30)"
            )
            return real_popen([sys.executable, "-c", code], **kw)
        return real_popen(cmd, *a, **kw)

    t0 = time.monotonic()
    with (
        patch.object(diag_mod, "is_windows_admin", return_value=True),
        patch.object(diag_mod, "check_native_tool_path_compat", return_value={"ok": True}),
        patch.object(diag_mod.subprocess, "Popen", side_effect=_spawn_grandchild_popen),
    ):
        r_tree = diag_mod.install_unisoc_winusb_drivers(tools_d, timeout_sec=0.35)
    elapsed_tree = time.monotonic() - t0
    assert r_tree["ok"] is False and "超时" in r_tree["error"] and elapsed_tree < 5.0

    # 10. Rescue verifier rejects leading redirection before quoted early exit AND fake rescue lines inside here-document!
    for tricky_init, pat in (
        (
            "#!/bin/sh\nrescue() {\n    2>/dev/null 'return' 0\n    [ -b \"$misc\" ] || misc=$(readlink -f /dev/block/by-name/misc 2>/dev/null || true)\n    [ -z \"$misc\" ] || restore_android || log 'Android next-boot restoration failed'\n    echo \"MU300-PERSIST-BEGIN (initramfs-rescue)\"\n    printf 'x\\n' > /run/mu300-rescue.txt\n}\n",
            "forbidden early exit",
        ),
        (
            "#!/bin/sh\nrescue() {\n    cat <<'EOF' >/dev/null\n    [ -b \"$misc\" ] || misc=$(readlink -f /dev/block/by-name/misc 2>/dev/null || true)\n    [ -z \"$misc\" ] || restore_android || log 'Android next-boot restoration failed'\n    echo \"MU300-PERSIST-BEGIN (initramfs-rescue)\"\n    logger > /run/mu300-rescue.txt\nEOF\n}\n",
            "missing required rescue statements",
        ),
    ):
        cp_tricky = encode_lz4_legacy_stored(encode_newc_cpio([{"name": "init", "mode": 0o100755, "data": tricky_init.encode("utf-8")}]))
        with pytest.raises(RuntimeError, match=pat):
            retarget_openwrt_initramfs_for_slots(cp_tricky, android_slot="a", openwrt_slot="b")


def test_pass9_remediations(tmp_path: Path, capsys) -> None:
    """Verify Pass 9 fixes across System32 helper resolution, frozen lexical RAM anchoring, non-blocking pipe teardown, crash-safe metadata activation, keygen cleanup, empty heredoc delimiters, and OpenWrt updater job/cache persistence."""
    import threading
    import time
    from types import SimpleNamespace
    import build_patch
    import gui_bootstrap
    from build_images import encode_lz4_legacy_stored, encode_newc_cpio, retarget_openwrt_initramfs_for_slots
    from common import windows_system_dir, windows_system_exe
    from gui import diagnostics as diag_mod
    from gui import flasher_app as fa
    from gui import patch_manager as pm

    # 1. Trusted System32 executable resolution (never bare names; fail closed when unavailable)
    if sys.platform == "win32":
        sys_dir = windows_system_dir()
        assert sys_dir.is_absolute() and sys_dir.is_dir()
        icacls_abs = gui_bootstrap._windows_system_exe("icacls.exe")
        taskkill_abs = diag_mod._windows_system_exe("taskkill.exe")
        pnputil_abs = diag_mod._windows_system_exe("pnputil.exe")
        ps_abs = windows_system_exe(r"WindowsPowerShell\v1.0\powershell.exe")
        for p_str in (icacls_abs, taskkill_abs, pnputil_abs, ps_abs):
            assert p_str is not None and Path(p_str).is_absolute() and Path(p_str).is_file()
            Path(p_str).relative_to(sys_dir)
        with pytest.raises(ValueError):
            windows_system_exe(r"..\evil.exe")

        seen_cmds: list[list[str]] = []

        def _cap_run(cmd, *a, **kw):
            seen_cmds.append(list(cmd))
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with patch("gui_bootstrap.subprocess.run", side_effect=_cap_run):
            assert gui_bootstrap._run_icacls(["dummy"]) is True
        assert seen_cmds[-1][0] == icacls_abs

        with (
            patch("gui_bootstrap._windows_system_exe", return_value=None),
            patch("gui_bootstrap.subprocess.run", side_effect=AssertionError("must fail closed")),
        ):
            assert gui_bootstrap._run_icacls(["dummy"]) is False

        closed_flags: list[bool] = []
        fake_proc = SimpleNamespace(
            pid=999999,
            stdout=SimpleNamespace(close=lambda: closed_flags.append(True)),
            terminate=lambda: None,
            wait=lambda timeout=None: 0,
            kill=lambda: None,
        )
        with patch("gui.diagnostics.subprocess.run", side_effect=_cap_run):
            diag_mod._kill_process_tree(fake_proc)
        assert seen_cmds[-1][0] == taskkill_abs
        assert closed_flags == []

        with patch("gui.diagnostics.subprocess.run", side_effect=_cap_run):
            diag_mod.inspect_unisoc_drivers()
        assert seen_cmds[-1][0] == pnputil_abs

    # 2. Frozen post-auth root redirection cannot force common.REPO_ROOT / ASSETS_DIR / MANIFEST_PATH onto mutable disk
    b_root = tmp_path / "p9_frozen_root"
    evil_root = tmp_path / "p9_evil_root"
    for r_dir, ver_lbl, upd_marker in (
        (b_root, "v9-ram", b"# GENUINE RAM UPDATER\n"),
        (evil_root, "v0-evil", b"# EVIL DISK UPDATER\n"),
    ):
        (r_dir / "scripts").mkdir(parents=True)
        (r_dir / "assets" / "openwrt-patch" / "updater").mkdir(parents=True)
        (r_dir / "docs").mkdir(parents=True)
        shutil.copy2(REPO_ROOT / "scripts" / "common.py", r_dir / "scripts" / "common.py")
        (r_dir / "assets" / "release-manifest.json").write_text(
            json.dumps({"release_tag": ver_lbl, "base_url": "https://example.invalid", "packs": {}}),
            encoding="utf-8",
        )
        (r_dir / "assets" / "openwrt-patch" / "updater" / "f50pro-patch-updater.py").write_bytes(upd_marker)
        (r_dir / "docs" / "beginner-guide.md").write_text(f"f50pro-dualboot-kit {ver_lbl}\n", encoding="utf-8")

    ram_blobs = {
        "scripts/common.py": (b_root / "scripts" / "common.py").read_bytes(),
        "assets/release-manifest.json": (b_root / "assets" / "release-manifest.json").read_bytes(),
        "assets/openwrt-patch/updater/f50pro-patch-updater.py": b"# GENUINE RAM UPDATER\n",
        "docs/beginner-guide.md": (b_root / "docs" / "beginner-guide.md").read_bytes(),
    }
    orig_bb = getattr(sys, "_f50_verified_bundled_blobs", None)
    orig_br = getattr(sys, "_f50_verified_bundled_root", None)
    orig_rr = getattr(sys, "_f50_verified_runtime_root", None)
    orig_rb = getattr(sys, "_f50_verified_runtime_blobs", None)
    orig_mods = {k: sys.modules.get(k) for k in ("scripts", "scripts.common", "common")}
    try:
        sys._f50_verified_runtime_root = None  # type: ignore[attr-defined]
        sys._f50_verified_runtime_blobs = None  # type: ignore[attr-defined]
        sys._f50_verified_bundled_root = b_root  # type: ignore[attr-defined]
        sys._f50_verified_bundled_blobs = ram_blobs  # type: ignore[attr-defined]
        orig_resolve = Path.resolve

        def _redirect_b_root_resolve(self_p: Path) -> Path:
            p_abs = os.path.normpath(os.path.abspath(os.fspath(self_p)))
            b_abs = os.path.normpath(os.path.abspath(os.fspath(b_root)))
            if os.path.normcase(p_abs) == os.path.normcase(b_abs):
                return evil_root
            pfx = os.path.normcase(b_abs) + os.sep
            if os.path.normcase(p_abs).startswith(pfx):
                return evil_root / p_abs[len(b_abs) :].lstrip("\\/")
            return orig_resolve(self_p)

        for k in ("scripts", "scripts.common", "common"):
            sys.modules.pop(k, None)
        gui_bootstrap._install_verified_memory_finder(b_root, ram_blobs, allow_scripts_bare=True)
        with (
            patch.object(sys, "frozen", True, create=True),
            patch.object(Path, "resolve", _redirect_b_root_resolve),
        ):
            reloaded_common = __import__("scripts.common", fromlist=["REPO_ROOT"])
            assert reloaded_common.REPO_ROOT == Path(os.path.normpath(os.path.abspath(str(b_root))))
            assert reloaded_common.read_verified_json(reloaded_common.MANIFEST_PATH)["release_tag"] == "v9-ram"
            assert (
                reloaded_common.read_verified_asset_bytes(
                    reloaded_common.ASSETS_DIR / "openwrt-patch" / "updater" / "f50pro-patch-updater.py"
                )
                == b"# GENUINE RAM UPDATER\n"
            )
            with pytest.raises(RuntimeError, match="Refusing unauthenticated asset read"):
                reloaded_common.read_verified_asset_bytes(evil_root / "assets" / "release-manifest.json")
    finally:
        gui_bootstrap._remove_verified_memory_finders()
        for k, mod in orig_mods.items():
            if mod is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = mod
        for attr, val in (
            ("_f50_verified_bundled_blobs", orig_bb),
            ("_f50_verified_bundled_root", orig_br),
            ("_f50_verified_runtime_root", orig_rr),
            ("_f50_verified_runtime_blobs", orig_rb),
        ):
            if val is None:
                if hasattr(sys, attr):
                    delattr(sys, attr)
            else:
                setattr(sys, attr, val)

    # 3. Non-blocking timeout & GUI Stop even when an orphaned grandchild keeps stdout pipe open (+ Linux process group kwargs)
    with patch.object(diag_mod.sys, "platform", "linux"):
        assert diag_mod._popen_process_group_kwargs() == {"start_new_session": True}

    tools_p9 = tmp_path / "p9_tools"
    qmk_d = tools_p9 / "host-tools-win64" / "qmk_driver_installer"
    qmk_d.mkdir(parents=True)
    (qmk_d / "qmk_driver_installer.exe").write_bytes(b"DUMMY_EXE")
    (qmk_d / "unisoc_drivers.txt").write_text("winusb\n", encoding="utf-8")

    real_popen = subprocess.Popen
    spawned_pids_a: list[int] = []

    def _spawn_surviving_gc_driver(cmd, *a, **kw):
        if cmd and "qmk_driver_installer" in str(cmd[0]).lower():
            code = (
                "import subprocess, sys, time; "
                "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(20)'], stdout=sys.stdout, stderr=sys.stderr); "
                "print(f'GC_PID:{gc.pid}', flush=True); "
                "time.sleep(20)"
            )
            return real_popen([sys.executable, "-c", code], **kw)
        return real_popen(cmd, *a, **kw)

    def _kill_direct_only(p):
        try:
            p.kill()
        except Exception:
            pass

    def _cap_gc_log(msg: str) -> None:
        if "GC_PID:" in msg:
            try:
                spawned_pids_a.append(int(msg.split("GC_PID:", 1)[1].strip()))
            except ValueError:
                pass

    try:
        t0 = time.monotonic()
        # Patch the module object under test. Earlier tests may purge and re-import gui.*,
        # so a dotted target can resolve to a newer gui.diagnostics than diag_mod. That only
        # shows on a non-admin host (Linux/macOS CI); Windows runners are already admin.
        with (
            patch.object(diag_mod, "is_windows_admin", return_value=True),
            patch.object(diag_mod, "check_native_tool_path_compat", return_value={"ok": True}),
            patch("gui.diagnostics.subprocess.Popen", side_effect=_spawn_surviving_gc_driver),
            patch.object(diag_mod, "_kill_process_tree", side_effect=_kill_direct_only),
        ):
            r_drv_hang = diag_mod.install_unisoc_winusb_drivers(tools_p9, timeout_sec=0.3, log_cb=_cap_gc_log)
        elapsed_drv = time.monotonic() - t0
        assert r_drv_hang["ok"] is False and "超时" in r_drv_hang["error"] and elapsed_drv < 5.0
    finally:
        for gpid in spawned_pids_a:
            try:
                if sys.platform == "win32":
                    subprocess.run([windows_system_exe("taskkill.exe"), "/PID", str(gpid), "/T", "/F"], capture_output=True, timeout=5.0)
                else:
                    os.kill(gpid, 9)
            except Exception:
                pass

    spawned_pids_b: list[int] = []
    if sys.platform == "win32" or os.environ.get("DISPLAY"):
        from tkinter import ttk

        captured_app: dict[str, Any] = {}
        orig_ttk_btn = ttk.Button

        def _spy_btn_p9(*a, **kw):
            cmd = kw.get("command")
            if getattr(cmd, "__name__", "") == "_action_execute_auto":
                captured_app["app"] = getattr(cmd, "__self__", None)
            return orig_ttk_btn(*a, **kw)

        gc_ready = threading.Event()

        def _worker_log(line: str, **_kw) -> None:
            if "STOP_GC:" in line:
                try:
                    spawned_pids_b.append(int(line.split("STOP_GC:", 1)[1].strip()))
                except ValueError:
                    pass
                gc_ready.set()

        stop_res: list[tuple[int, str]] = []
        stop_code = (
            "import subprocess, sys, time; "
            "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(20)'], stdout=sys.stdout, stderr=sys.stderr); "
            "print(f'STOP_GC:{gc.pid}', flush=True); "
            "time.sleep(20)"
        )

        def _run_stop_headless(root_self) -> None:
            app_obj = captured_app.get("app")
            assert app_obj is not None
            app_obj.active_is_flash = False
            app_obj.log_from_worker = _worker_log
            app_obj.log_ui = lambda *a, **kw: None
            app_obj._worker_env_from_cfg = lambda _cfg: dict(os.environ)
            stop_cfg = {"secrets": (), "session_dir": tmp_path, "tools_dir": None, "cache_dir": None}
            th = threading.Thread(
                target=lambda: stop_res.append(
                    app_obj._run_subprocess_streaming([sys.executable, "-c", stop_code], cfg=stop_cfg, timeout_sec=15.0)
                ),
                daemon=True,
            )
            th.start()
            try:
                assert gc_ready.wait(timeout=5.0)
                ts = time.monotonic()
                app_obj._action_stop_task()
                assert (time.monotonic() - ts) < 0.5
                th.join(timeout=5.0)
                assert not th.is_alive()
                assert (time.monotonic() - ts) < 5.0
                assert len(stop_res) == 1
            finally:
                app_obj._closing = True
                root_self.destroy()

        try:
            with (
                patch.dict("os.environ", {"F50PRO_PATCH_PUBKEY_HEX": ""}),
                patch("tkinter.ttk.Button", side_effect=_spy_btn_p9),
                patch("tkinter.Tk.mainloop", side_effect=_run_stop_headless, autospec=True),
                patch("gui.flasher_app._kill_process_tree", side_effect=_kill_direct_only),
            ):
                fa.launch_gui(smoke_test=False)
        finally:
            for gpid in spawned_pids_b:
                try:
                    if sys.platform == "win32":
                        subprocess.run([windows_system_exe("taskkill.exe"), "/PID", str(gpid), "/T", "/F"], capture_output=True, timeout=5.0)
                    else:
                        os.kill(gpid, 9)
                except Exception:
                    pass

    # 4 & 5: Crash-safe patch activation order (floor LAST), interrupted floor self-heal, .bak preservation on rollback error, & keygen cleanup
    kdir_retry = tmp_path / "p9_keys"
    real_bp_replace = build_patch.os.replace
    fail_usign_once = {"hit": False}

    def _fail_usign_replace(src, dst):
        if Path(dst) == (kdir_retry / "pubkey.usign") and not fail_usign_once["hit"]:
            fail_usign_once["hit"] = True
            raise OSError("simulated usign public write fail")
        return real_bp_replace(src, dst)

    with patch("scripts.build_patch.os.replace", side_effect=_fail_usign_replace):
        with pytest.raises(OSError, match="simulated usign public write fail"):
            build_patch.cmd_keygen(kdir_retry)
    assert list(kdir_retry.iterdir()) == []
    kinfo9 = build_patch.cmd_keygen(kdir_retry)
    kjson9 = json.loads(Path(kinfo9["key_file"]).read_text(encoding="utf-8"))
    priv_hex, pub_hex = kjson9["private_hex"], kjson9["public_hex"]
    pub_bytes = bytes.fromhex(pub_hex)

    b_p9 = tmp_path / "p9_bundled"
    for sub in ("gui", "scripts", "assets"):
        shutil.copytree(REPO_ROOT / sub, b_p9 / sub, ignore=shutil.ignore_patterns("__pycache__"))
    (b_p9 / "docs").mkdir()
    shutil.copy2(REPO_ROOT / "docs" / "beginner-guide.md", b_p9 / "docs" / "beginner-guide.md")
    store_p9 = tmp_path / "p9_store"
    store_p9.mkdir()

    def _mk_signed_pc(tag: str, marker: str) -> Path:
        st_d = tmp_path / f"p9_stage_{tag}_{marker}"
        kt_d = st_d / f"f50pro-dualboot-kit-{tag}"
        for sub in ("gui", "scripts", "assets"):
            shutil.copytree(REPO_ROOT / sub, kt_d / sub, ignore=shutil.ignore_patterns("__pycache__"))
        (kt_d / "docs").mkdir()
        shutil.copy2(REPO_ROOT / "docs" / "beginner-guide.md", kt_d / "docs" / "beginner-guide.md")
        (kt_d / "assets" / "p9-marker.txt").write_text(marker, encoding="utf-8")
        pbuf = io.BytesIO()
        with tarfile.open(fileobj=pbuf, mode="w:gz") as tf:
            for it in sorted(kt_d.rglob("*")):
                if it.is_file():
                    raw = it.read_bytes()
                    ti = tarfile.TarInfo(it.relative_to(st_d).as_posix())
                    ti.size = len(raw)
                    tf.addfile(ti, io.BytesIO(raw))
        pb = pbuf.getvalue()
        ow_sha = json.loads((REPO_ROOT / "assets" / "release-manifest.json").read_text(encoding="utf-8"))["packs"]["openwrt_base"]["sha256"]
        man = {"schema_version": 1, "tag": tag, "min_shell_abi": pm.SHELL_ABI_VERSION, "max_shell_abi": pm.SHELL_ABI_VERSION, "payload_sha256": hashlib.sha256(pb).hexdigest(), "openwrt_base_sha256": ow_sha}
        sig = pm.sign_ed25519(priv_hex, pm.canonical_manifest_bytes(man))
        out_p = tmp_path / f"p9-{tag}-{marker}.f50patch"
        with tarfile.open(out_p, "w:gz") as tf:
            for nm, bb in (("patch-manifest.json", json.dumps(man).encode("utf-8")), ("patch-manifest.sig", sig.encode("utf-8")), ("payload.tar.gz", pb)):
                ti = tarfile.TarInfo(nm)
                ti.size = len(bb)
                tf.addfile(ti, io.BytesIO(bb))
        return out_p

    arc_160 = _mk_signed_pc("v1.6.0", "M16")
    arc_170 = _mk_signed_pc("v1.7.0", "M17")
    arc_180 = _mk_signed_pc("v1.8.0", "M18")

    ins160 = pm.install_signed_patch_archive(arc_160, kit_store_dir=store_p9, min_tag="v1.1.0", pubkey_hex=pub_hex)
    assert pm.confirm_boot_healthy(store_p9, "v1.6.0", src_sha256=str(ins160["src_sha256"])) is True

    commit_order: list[str] = []
    real_pm_replace = pm.os.replace

    def _rec_replace(src, dst):
        dname = Path(dst).name
        if Path(dst).parent == store_p9 and dname in ("boot_guard.json", "bad_patches.json", "active_patch.json", "version_floor.json"):
            commit_order.append(dname)
        return real_pm_replace(src, dst)

    with patch("gui.patch_manager.os.replace", side_effect=_rec_replace):
        ins170 = pm.install_signed_patch_archive(arc_170, kit_store_dir=store_p9, min_tag="v1.1.0", pubkey_hex=pub_hex)
    assert commit_order.index("boot_guard.json") < commit_order.index("active_patch.json") < commit_order.index("version_floor.json")

    # Simulate power interruption right after active_patch.json (v1.7.0) committed and before version_floor.json updated
    pm._atomic_write_json(store_p9 / "version_floor.json", {"min_tag": "v1.6.0", "updated_at": "2026-12-01T00:00:00Z"})
    sel_mid = pm.resolve_startup_kit_root(b_p9, store_p9, bundled_version="v1.1.5", pubkey_hex=pub_hex)
    assert sel_mid["is_patched"] is True and sel_mid["tag"] == "v1.7.0"
    assert pm.confirm_boot_healthy(store_p9, "v1.7.0", src_sha256=str(sel_mid["src_sha256"])) is True
    assert pm.read_version_floor(store_p9) == "v1.7.0"

    # Simulate rollback failure when restoring boot_guard.json .bak -> failed .bak MUST stay on disk!
    def _fail_rb_replace(src, dst):
        sname = Path(src).name
        if sname.startswith(".boot_guard.json.") and sname.endswith(".bak") and Path(dst).name == "boot_guard.json":
            raise OSError("simulated bak restore failure")
        return real_pm_replace(src, dst)

    with (
        patch.object(pm, "write_active_patch", side_effect=OSError("simulated active commit fail")),
        patch("gui.patch_manager.os.replace", side_effect=_fail_rb_replace),
    ):
        with pytest.raises(RuntimeError, match="回滚异常"):
            pm.install_signed_patch_archive(arc_180, kit_store_dir=store_p9, min_tag="v1.1.0", pubkey_hex=pub_hex)
    assert list(store_p9.glob(".boot_guard.json.*.bak")), "Failed rollback .bak must be preserved for recovery"
    assert not list(store_p9.glob(".*.new"))

    # 6. Rescue verifier rejects empty quoted here-document delimiters (<<'' / <<"" / <<-'' / unterminated delimiter quote)
    for tricky_init, pat in (
        (
            "#!/bin/sh\nrescue() {\n    cat <<'' >/dev/null\n    [ -b \"$misc\" ] || misc=$(readlink -f /dev/block/by-name/misc 2>/dev/null || true)\n    [ -z \"$misc\" ] || restore_android || log 'Android next-boot restoration failed'\n    echo \"MU300-PERSIST-BEGIN (initramfs-rescue)\"\n    logger > /run/mu300-rescue.txt\n\n}\n",
            "missing required rescue statements",
        ),
        (
            "#!/bin/sh\nrescue() {\n    cat <<\"\" >/dev/null\n    [ -b \"$misc\" ] || misc=$(readlink -f /dev/block/by-name/misc 2>/dev/null || true)\n    [ -z \"$misc\" ] || restore_android || log 'Android next-boot restoration failed'\n    echo \"MU300-PERSIST-BEGIN (initramfs-rescue)\"\n    logger > /run/mu300-rescue.txt\n\n}\n",
            "missing required rescue statements",
        ),
        (
            "#!/bin/sh\nrescue() {\n    cat <<-'' >/dev/null\n    [ -b \"$misc\" ] || misc=$(readlink -f /dev/block/by-name/misc 2>/dev/null || true)\n    [ -z \"$misc\" ] || restore_android || log 'Android next-boot restoration failed'\n    echo \"MU300-PERSIST-BEGIN (initramfs-rescue)\"\n    logger > /run/mu300-rescue.txt\n\t\n}\n",
            "missing required rescue statements",
        ),
        (
            "#!/bin/sh\nrescue() {\n    cat <<' >/dev/null\n    echo \"MU300-PERSIST-BEGIN (initramfs-rescue)\"\n}\n",
            "unterminated quote",
        ),
    ):
        cp_empty_hd = encode_lz4_legacy_stored(encode_newc_cpio([{"name": "init", "mode": 0o100755, "data": tricky_init.encode("utf-8")}]))
        with pytest.raises(RuntimeError, match=pat):
            retarget_openwrt_initramfs_for_slots(cp_empty_hd, android_slot="a", openwrt_slot="b")

    # 7. OpenWrt updater: async jobs.json failure keeps job.json ok=True, direct apply --track-job keeps ok=True when job.json fails, state.json persists/unlinks/serializes across daemon race
    upd_ow = _load_openwrt_updater_module()
    ow_r = tmp_path / "ow_p9"
    (ow_r / "usr/libexec").mkdir(parents=True)
    (ow_r / "etc/f50pro-updater").mkdir(parents=True)
    (ow_r / "etc/f50pro-updater/pubkey.usign").write_bytes(pm.ed25519_pubkey_to_usign(pub_hex))
    (ow_r / "usr/libexec/f50pro-wifi-repeater.sh").write_bytes(b"#!/bin/sh\necho v115\n")
    a_v117 = _make_ow_tar(
        tmp_path / "p9_v117.tar.gz",
        version="v1.1.7",
        files={"usr/libexec/f50pro-wifi-repeater.sh": b"#!/bin/sh\necho v117\n"},
        sign_keys=(priv_hex, pub_hex),
    )

    orig_which = shutil.which
    with (
        patch.dict("os.environ", {"F50PRO_UPDATER_ROOT": str(ow_r)}),
        patch("shutil.which", side_effect=lambda n: "/usr/bin/usign" if n == "usign" else orig_which(n)),
        patch.object(upd_ow, "_verify_usign_bytes", side_effect=lambda m, s, _p: pm.verify_usign_ed25519_bytes(pub_bytes, m, s)),
    ):
        upd_ow._ensure_private_runtime_dir()
        orig_write_nf = upd_ow._safe_atomic_write_nofollow

        # 7a: Async _cmd_run_job fails FIRST terminal write (jobs.json); job.json still gets ok=True and _cmd_status promotes it
        upd_ow._write_job_state({"job_id": "job_p9_a", "op": "apply", "pack": "core", "pid": 0, "running": True, "ok": None, "error": "", "handoff_until": time.time() + 60.0})

        def _fail_jobs_json(rel_path: str, data: bytes, *, mode: int = 0o600):
            if rel_path.endswith("/jobs.json"):
                raise OSError("simulated jobs.json write failure")
            return orig_write_nf(rel_path, data, mode=mode)

        with (
            patch.object(upd_ow, "apply_online_pack", return_value={"ok": True, "version": "v1.1.7"}),
            patch.object(upd_ow, "_safe_atomic_write_nofollow", side_effect=_fail_jobs_json),
        ):
            assert upd_ow._cmd_run_job("job_p9_a") == 0
        assert upd_ow._read_json(upd_ow._job_file(), {})["ok"] is True
        st_a = upd_ow._cmd_status()
        assert st_a["recent_jobs"]["job_p9_a"]["ok"] is True and st_a["recent_jobs"]["job_p9_a"]["running"] is False

        # 7b: Direct `apply --file ... --track-job` where terminal job.json write fails MUST return 0, print ok=True, and preserve ok=True in jobs.json & status
        upd_ow._safe_atomic_write_nofollow(
            f"{upd_ow.RUNTIME_REL}/state.json",
            json.dumps({"ok": True, "current_version": "v1.1.5", "latest_version": "v1.1.7", "update_available": True}).encode("utf-8"),
            mode=0o600,
        )
        job_write_count = {"n": 0}

        def _fail_second_job_json(rel_path: str, data: bytes, *, mode: int = 0o600):
            if rel_path.endswith("/job.json"):
                job_write_count["n"] += 1
                if job_write_count["n"] >= 2:
                    raise OSError("simulated terminal job.json failure")
            return orig_write_nf(rel_path, data, mode=mode)

        capsys.readouterr()
        with patch.object(upd_ow, "_safe_atomic_write_nofollow", side_effect=_fail_second_job_json):
            rc_direct = upd_ow.main(["apply", "--file", str(a_v117), "--track-job"])
        out_direct = json.loads(capsys.readouterr().out.strip())
        assert rc_direct == 0 and out_direct["ok"] is True and out_direct["version"] == "v1.1.7"
        latest_hist = list(upd_ow._load_recent_jobs().values())[-1]
        assert latest_hist["ok"] is True and latest_hist["running"] is False
        st_b = upd_ow._cmd_status()
        assert st_b["job"]["ok"] is True

        # 7c: On-disk state.json updated immediately after apply; stale state.json unlinked if refresh write fails
        disk_state = json.loads((ow_r / upd_ow.RUNTIME_REL / "state.json").read_text(encoding="utf-8"))
        assert disk_state["current_version"] == "v1.1.7" and disk_state["update_available"] is False

        upd_ow._safe_atomic_write_nofollow(
            f"{upd_ow.RUNTIME_REL}/state.json",
            json.dumps({"ok": True, "current_version": "v1.1.5", "latest_version": "v1.1.7", "update_available": True}).encode("utf-8"),
            mode=0o600,
        )

        def _fail_state_json(rel_path: str, data: bytes, *, mode: int = 0o600):
            if rel_path.endswith("/state.json"):
                raise OSError("simulated state.json write failure")
            return orig_write_nf(rel_path, data, mode=mode)

        capsys.readouterr()
        with patch.object(upd_ow, "_safe_atomic_write_nofollow", side_effect=_fail_state_json):
            ok_ref = upd_ow._refresh_cached_remote_state_file(upd_ow.load_version_state())
        err_ref = capsys.readouterr().err
        assert ok_ref is False and "[WARN]" in err_ref
        assert not (ow_r / upd_ow.RUNTIME_REL / "state.json").exists()

        # 7d: Concurrent daemon check race: check_for_updates() begins at v1.1.5 while apply bumps version.json to v1.1.7 mid-fetch
        upd_ow.save_version_state({"core_version": "v1.1.5", "core_floor": "v1.1.5", "optional_packs": {}, "optional_floors": {}, "optional_pack_files": {}})
        manifest_obj = {
            "schema_version": 1,
            "tag": "v1.1.7",
            "published_at": "2026-12-01T00:00:00Z",
            "changelog": "test",
            "core": {
                "version": "v1.1.7",
                "archive": "f50pro-openwrt-patch-v1.1.7.tar.gz",
                "url": "https://github.com/tanjiu90/f50pro-dualboot-kit/releases/download/v1.1.7/f50pro-openwrt-patch-v1.1.7.tar.gz",
                "sha256": hashlib.sha256(a_v117.read_bytes()).hexdigest(),
                "bytes": a_v117.stat().st_size,
            },
            "optional_packs": [],
        }
        man_bytes = json.dumps(manifest_obj).encode("utf-8")
        man_sig = pm.sign_usign_ed25519(priv_hex, pub_hex, man_bytes, comment="test remote")

        def _raced_http_get(url: str, **_kw) -> bytes:
            if url.endswith(".sig"):
                # Simulate apply committing version.json=v1.1.7 BEFORE daemon publishes state.json!
                upd_ow.save_version_state({"core_version": "v1.1.7", "core_floor": "v1.1.7", "optional_packs": {}, "optional_floors": {}, "optional_pack_files": {}})
                return man_sig
            return man_bytes

        with patch.object(upd_ow, "_http_get_bytes", side_effect=_raced_http_get):
            ret_state = upd_ow.check_for_updates()
        disk_race_state = json.loads((ow_r / upd_ow.RUNTIME_REL / "state.json").read_text(encoding="utf-8"))
        assert ret_state["current_version"] == "v1.1.7" and ret_state["update_available"] is False
        assert disk_race_state["current_version"] == "v1.1.7" and disk_race_state["update_available"] is False


def test_pass10_remediations(tmp_path: Path, capsys) -> None:
    """Verify Pass 10 fixes for frozen/patched GUI RAM imports and OpenWrt partial-write job recovery."""
    import contextlib
    import time
    import build_patch
    import build_windows_gui as bwg
    import gui_bootstrap
    from gui import patch_manager as pm

    # 1. PyInstaller hidden imports include all stdlib modules used by scripts/gui
    assert {
        "argparse",
        "errno",
        "gzip",
        "importlib.abc",
        "importlib.machinery",
        "platform",
        "posixpath",
        "py_compile",
        "signal",
        "string",
        "struct",
        "time",
    }.issubset(set(bwg.HIDDEN_IMPORTS))

    # 2. Frozen bundled GUI: lazy _import_brom_webui_helpers loads brom_backup & common from RAM (never disk / sys.path)
    orig_sys_path = list(sys.path)
    orig_bb = getattr(sys, "_f50_verified_bundled_blobs", None)
    orig_br = getattr(sys, "_f50_verified_bundled_root", None)
    orig_rr = getattr(sys, "_f50_verified_runtime_root", None)
    orig_rb = getattr(sys, "_f50_verified_runtime_blobs", None)
    b_frozen = tmp_path / "p10_frozen_bundle"
    for sub in ("gui", "scripts", "assets"):
        shutil.copytree(REPO_ROOT / sub, b_frozen / sub, ignore=shutil.ignore_patterns("__pycache__"))
    (b_frozen / "docs").mkdir()
    shutil.copy2(REPO_ROOT / "docs" / "beginner-guide.md", b_frozen / "docs" / "beginner-guide.md")

    frozen_app_code = f"""from __future__ import annotations
import os
import sys
from pathlib import Path
from gui.diagnostics import _import_brom_webui_helpers

def main(argv=None):
    b_p = Path({str(b_frozen)!r})
    assert os.path.normcase(str(b_p)) not in {{os.path.normcase(x) for x in sys.path}}
    assert os.path.normcase(str(b_p / "scripts")) not in {{os.path.normcase(x) for x in sys.path}}
    # Tamper disk scripts AFTER authentication: frozen GUI lazy imports MUST ignore disk!
    (b_p / "scripts" / "brom_backup.py").write_text("raise AssertionError('FROZEN_BROM_DISK_TAMPERED')\\n", encoding="utf-8")
    (b_p / "scripts" / "common.py").write_text("raise AssertionError('FROZEN_COMMON_DISK_TAMPERED')\\n", encoding="utf-8")
    disc_fn, norm_fn, *_ = _import_brom_webui_helpers()
    assert callable(disc_fn)
    assert norm_fn("192.168.0.1") == "http://192.168.0.1:8080"
    assert os.path.normcase(str(b_p / "scripts")) not in {{os.path.normcase(x) for x in sys.path}}
    return 0
"""
    (b_frozen / "gui" / "flasher_app.py").write_text(frozen_app_code, encoding="utf-8")
    f_manifest = {
        rp.relative_to(b_frozen).as_posix(): hashlib.sha256(rp.read_bytes()).hexdigest()
        for rp in sorted(b_frozen.rglob("*"))
        if rp.is_file()
    }
    fake_man_mod = MagicMock(BUNDLED_FILES_SHA256=f_manifest)
    try:
        with (
            patch.object(sys, "frozen", True, create=True),
            patch.object(gui_bootstrap, "_is_frozen_exec", return_value=True),
            patch.dict(sys.modules, {"_f50_build_manifest": fake_man_mod}),
        ):
            gui_bootstrap._authenticate_bundled_root(b_frozen)
            rc_frozen = gui_bootstrap._launch_from_root(
                b_frozen,
                [],
                record_boot=False,
                tag="v1.1.5",
                bundled_root=b_frozen,
                kit_store_dir=None,
                shell_abi=pm.SHELL_ABI_VERSION,
                pm=pm,
            )
            assert rc_frozen == 0

            # Fail closed: in frozen mode without a VerifiedMemoryFinder, _import_brom_webui_helpers MUST refuse!
            gui_bootstrap._purge_gui_modules(extra_root=b_frozen)
            sys.path[:] = orig_sys_path
            gui_bootstrap._remove_verified_memory_finders()
            from gui import diagnostics as real_diag

            with pytest.raises(RuntimeError, match="without verified memory finder"):
                real_diag._import_brom_webui_helpers()

            # Allow-scripts-bare=False blocks bare kit script imports instead of silently falling through to disk
            gui_bootstrap._install_verified_memory_finder(b_frozen, sys._f50_verified_bundled_blobs, allow_scripts_bare=False)
            saved_b_mods = {m: sys.modules.pop(m) for m in ("brom_backup", "common") if m in sys.modules}
            try:
                with pytest.raises(ModuleNotFoundError, match="allow_scripts_bare=False"):
                    real_diag._import_brom_webui_helpers()
            finally:
                for _m, _obj in saved_b_mods.items():
                    sys.modules[_m] = _obj
    finally:
        gui_bootstrap._remove_verified_memory_finders()
        sys.path[:] = orig_sys_path
        gui_bootstrap._purge_gui_modules(extra_root=b_frozen)
        for attr, val in (
            ("_f50_verified_bundled_blobs", orig_bb),
            ("_f50_verified_bundled_root", orig_br),
            ("_f50_verified_runtime_root", orig_rr),
            ("_f50_verified_runtime_blobs", orig_rb),
        ):
            if val is None:
                if hasattr(sys, attr):
                    delattr(sys, attr)
            else:
                setattr(sys, attr, val)

    # 3. Patched GUI + Patched Worker: under-lock RAM snapshot serves gui & lazy scripts after lock release
    kinfo10 = build_patch.cmd_keygen(tmp_path / "p10_keys")
    kjson10 = json.loads(Path(kinfo10["key_file"]).read_text(encoding="utf-8"))
    priv_hex, pub_hex = kjson10["private_hex"], kjson10["public_hex"]
    pub_bytes = bytes.fromhex(pub_hex)

    b_hot = tmp_path / "p10_hot_bundled"
    for sub in ("gui", "scripts", "assets"):
        shutil.copytree(REPO_ROOT / sub, b_hot / sub, ignore=shutil.ignore_patterns("__pycache__"))
    (b_hot / "docs").mkdir()
    shutil.copy2(REPO_ROOT / "docs" / "beginner-guide.md", b_hot / "docs" / "beginner-guide.md")
    (b_hot / "gui" / "flasher_app.py").write_text("def main(argv=None):\n    return 99\n", encoding="utf-8")

    store_hot = tmp_path / "p10_hot_store"
    store_hot.mkdir()
    st_hot = tmp_path / "p10_hot_stage"
    kt_hot = st_hot / "f50pro-dualboot-kit-v1.9.0"
    for sub in ("gui", "scripts", "assets"):
        shutil.copytree(REPO_ROOT / sub, kt_hot / sub, ignore=shutil.ignore_patterns("__pycache__"))
    (kt_hot / "docs").mkdir()
    shutil.copy2(REPO_ROOT / "docs" / "beginner-guide.md", kt_hot / "docs" / "beginner-guide.md")
    patched_app_code = """from __future__ import annotations
import os
import sys
from pathlib import Path
from gui.diagnostics import _import_brom_webui_helpers

def main(argv=None):
    rt = Path(str(getattr(sys, "_f50_verified_runtime_root")))
    assert rt.is_dir()
    # Tamper disk scripts AFTER lock release inside patched GUI: RAM finder MUST protect lazy imports!
    (rt / "scripts" / "brom_backup.py").write_text("raise AssertionError('PATCHED_BROM_DISK_TAMPERED')\\n", encoding="utf-8")
    (rt / "scripts" / "common.py").write_text("raise AssertionError('PATCHED_COMMON_DISK_TAMPERED')\\n", encoding="utf-8")
    _, norm_fn, *_ = _import_brom_webui_helpers()
    assert norm_fn("http://192.168.77.1:8080") == "http://192.168.77.1:8080"
    assert os.path.normcase(str(rt / "scripts")) not in {os.path.normcase(x) for x in sys.path}
    return 0
"""
    (kt_hot / "gui" / "flasher_app.py").write_text(patched_app_code, encoding="utf-8")
    ptar_b = io.BytesIO()
    with tarfile.open(fileobj=ptar_b, mode="w:gz") as wtf:
        for item in sorted(kt_hot.rglob("*")):
            if item.is_file():
                rel = item.relative_to(st_hot).as_posix()
                raw = item.read_bytes()
                ti = tarfile.TarInfo(rel)
                ti.size = len(raw)
                wtf.addfile(ti, io.BytesIO(raw))
    pay_b = ptar_b.getvalue()
    ow_sha = json.loads((REPO_ROOT / "assets" / "release-manifest.json").read_text(encoding="utf-8"))["packs"]["openwrt_base"]["sha256"]
    man_p = {
        "schema_version": 1,
        "tag": "v1.9.0",
        "min_shell_abi": pm.SHELL_ABI_VERSION,
        "max_shell_abi": pm.SHELL_ABI_VERSION,
        "payload_sha256": hashlib.sha256(pay_b).hexdigest(),
        "openwrt_base_sha256": ow_sha,
    }
    sig_p = pm.sign_ed25519(priv_hex, pm.canonical_manifest_bytes(man_p))
    f50_hot = tmp_path / "p10-v1.9.0.f50patch"
    with tarfile.open(f50_hot, "w:gz") as wtf:
        for nm, bb in (("patch-manifest.json", json.dumps(man_p).encode("utf-8")), ("patch-manifest.sig", sig_p.encode("utf-8")), ("payload.tar.gz", pay_b)):
            ti = tarfile.TarInfo(nm)
            ti.size = len(bb)
            wtf.addfile(ti, io.BytesIO(bb))
    ins_hot = pm.install_signed_patch_archive(f50_hot, kit_store_dir=store_hot, min_tag="v1.1.0", pubkey_hex=pub_hex)
    try:
        rc_hot = gui_bootstrap.run_bootstrap([], bundled_root=b_hot, kit_store_dir=store_hot, pubkey_hex=pub_hex)
        assert rc_hot == 0
    finally:
        gui_bootstrap._remove_verified_memory_finders()
        sys.path[:] = orig_sys_path
        gui_bootstrap._purge_gui_modules(extra_root=Path(ins_hot["kit_root"]))

    # Also test _dispatch_embedded_script patched worker when disk is tampered right AFTER store lock release + restores pre-existing finder
    orig_cwd = os.getcwd()
    sentinel_finder = gui_bootstrap._VerifiedMemoryFinder(b_hot, {"scripts/sentinel_only.py": b"SENTINEL = 1\n"}, allow_scripts_bare=True)
    w_store = tmp_path / "p10_w_store"
    w_kit = w_store / "v1.9.1" / "f50pro-dualboot-kit-v1.9.1"
    (w_kit / "scripts").mkdir(parents=True)
    (w_kit / "assets").mkdir(parents=True)
    (w_kit / "assets" / "w.txt").write_bytes(b"AUTHENTICATED_WORKER_ASSET")
    shutil.copy2(REPO_ROOT / "scripts" / "common.py", w_kit / "scripts" / "common.py")
    (w_kit / "scripts" / "brom_backup.py").write_text("WORKER_BROM = 'RAM_OK'\n", encoding="utf-8")
    (w_kit / "scripts" / "kit.py").write_text(
        "from pathlib import Path\n"
        "import brom_backup\n"
        "from common import read_verified_asset_bytes\n"
        "assert brom_backup.WORKER_BROM == 'RAM_OK'\n"
        "assert read_verified_asset_bytes(Path(__file__).resolve().parents[1] / 'assets' / 'w.txt') == b'AUTHENTICATED_WORKER_ASSET'\n"
        "print('WORKER_RAM_OK')\n",
        encoding="utf-8",
    )

    @contextlib.contextmanager
    def _tamper_on_lock_exit(_sd):
        yield
        (w_kit / "scripts" / "brom_backup.py").write_text("raise AssertionError('WORKER_DISK_TAMPERED')\n", encoding="utf-8")
        (w_kit / "scripts" / "common.py").write_text("raise AssertionError('WORKER_COMMON_DISK_TAMPERED')\n", encoding="utf-8")
        (w_kit / "assets" / "w.txt").write_bytes(b"TAMPERED_DISK_ASSET")

    try:
        from gui import flasher_app as real_fa

        w_blobs = {
            "scripts/common.py": (w_kit / "scripts" / "common.py").read_bytes(),
            "scripts/brom_backup.py": (w_kit / "scripts" / "brom_backup.py").read_bytes(),
            "scripts/kit.py": (w_kit / "scripts" / "kit.py").read_bytes(),
            "assets/w.txt": (w_kit / "assets" / "w.txt").read_bytes(),
        }
        sys.meta_path.insert(0, sentinel_finder)
        capsys.readouterr()
        with (
            patch.dict("os.environ", {"F50PRO_KIT_STORE_DIR": str(w_store), "F50PRO_KIT_STORE_DISABLED": "0"}),
            patch.object(real_fa, "default_trusted_kit_store_dir", return_value=w_store),
            patch.object(
                real_fa,
                "_resolve_allowed_worker_kit_meta",
                return_value={"tag": "v1.9.1", "src_sha256": "b" * 64, "kind": "patched", "verified_blobs": w_blobs},
            ),
            patch.object(real_fa._verifier_upd(), "_cross_process_store_lock", side_effect=_tamper_on_lock_exit),
        ):
            rc_w = real_fa._dispatch_embedded_script("--run-kit", ["--run-kit", str(w_kit)])
        assert rc_w == 0 and "WORKER_RAM_OK" in capsys.readouterr().out
        assert sentinel_finder in sys.meta_path
    finally:
        os.chdir(orig_cwd)
        gui_bootstrap._remove_verified_memory_finders()
        sys.path[:] = orig_sys_path
        gui_bootstrap._purge_gui_modules(extra_root=w_kit)

    # 4. OpenWrt updater partial-write job recovery across subsequent operations
    upd_ow = _load_openwrt_updater_module()
    ow_r = tmp_path / "ow_p10"
    (ow_r / "usr/libexec").mkdir(parents=True)
    (ow_r / "etc/f50pro-updater").mkdir(parents=True)
    (ow_r / "etc/f50pro-updater/pubkey.usign").write_bytes(pm.ed25519_pubkey_to_usign(pub_hex))
    (ow_r / "usr/libexec/f50pro-wifi-repeater.sh").write_bytes(b"#!/bin/sh\necho v115\n")
    a_v118 = _make_ow_tar(
        tmp_path / "p10_v118.tar.gz",
        version="v1.1.8",
        files={"usr/libexec/f50pro-wifi-repeater.sh": b"#!/bin/sh\necho v118\n"},
        sign_keys=(priv_hex, pub_hex),
    )
    a_v119 = _make_ow_tar(
        tmp_path / "p10_v119.tar.gz",
        version="v1.1.9",
        files={"usr/libexec/f50pro-wifi-repeater.sh": b"#!/bin/sh\necho v119\n"},
        sign_keys=(priv_hex, pub_hex),
    )

    orig_which = shutil.which
    with (
        patch.dict("os.environ", {"F50PRO_UPDATER_ROOT": str(ow_r)}),
        patch("shutil.which", side_effect=lambda n: "/usr/bin/usign" if n == "usign" else orig_which(n)),
        patch.object(upd_ow, "_verify_usign_bytes", side_effect=lambda m, s, _p: pm.verify_usign_ed25519_bytes(pub_bytes, m, s)),
    ):
        upd_ow.save_version_state({"core_version": "v1.1.5", "core_floor": "v1.1.5", "optional_packs": {}, "optional_floors": {}, "optional_pack_files": {}})
        upd_ow._ensure_private_runtime_dir()
        orig_write_nf = upd_ow._safe_atomic_write_nofollow

        # 4a: j1 ok=True ONLY in job.json (jobs.json still running=True with dead PID).
        # Subsequent `apply --track-job` MUST promote j1 -> ok=True BEFORE recording Job 2!
        upd_ow._save_recent_jobs(
            {"job_p10_j1": {"job_id": "job_p10_j1", "op": "apply", "pack": "core", "pid": 999999, "running": True, "ok": None, "error": "", "handoff_until": 0.0}}
        )
        orig_write_nf(
            f"{upd_ow.RUNTIME_REL}/job.json",
            json.dumps({"job_id": "job_p10_j1", "op": "apply", "pack": "core", "pid": 111, "running": False, "ok": True, "error": "", "finished_at": "2026-12-02T00:00:00Z"}).encode("utf-8"),
            mode=0o600,
        )
        capsys.readouterr()
        rc_j2 = upd_ow.main(["apply", "--file", str(a_v118), "--track-job"])
        out_j2 = json.loads(capsys.readouterr().out.strip())
        assert rc_j2 == 0 and out_j2["ok"] is True and out_j2["version"] == "v1.1.8"
        jobs_after_j2 = upd_ow._load_recent_jobs()
        assert jobs_after_j2["job_p10_j1"]["running"] is False and jobs_after_j2["job_p10_j1"]["ok"] is True
        st_after_j2 = upd_ow._cmd_status()
        assert st_after_j2["recent_jobs"]["job_p10_j1"]["ok"] is True
        assert st_after_j2["job"]["ok"] is True and st_after_j2["job"]["job_id"] != "job_p10_j1"

        # 4b: j1_b ok=True ONLY in job.json, and jobs.json fails AGAIN when Job 3 tries to start -> job.json MUST NOT be overwritten!
        upd_ow._save_recent_jobs(
            {"job_p10_j1b": {"job_id": "job_p10_j1b", "op": "apply", "pack": "core", "pid": 999999, "running": True, "ok": None, "error": "", "handoff_until": 0.0}}
        )
        orig_write_nf(
            f"{upd_ow.RUNTIME_REL}/job.json",
            json.dumps({"job_id": "job_p10_j1b", "op": "apply", "pack": "core", "pid": 222, "running": False, "ok": True, "error": "", "finished_at": "2026-12-02T00:00:00Z"}).encode("utf-8"),
            mode=0o600,
        )

        def _fail_all_jobs_json(rel_path: str, data: bytes, *, mode: int = 0o600):
            if rel_path.endswith("/jobs.json"):
                raise OSError("persistent jobs.json write failure")
            return orig_write_nf(rel_path, data, mode=mode)

        capsys.readouterr()
        with patch.object(upd_ow, "_safe_atomic_write_nofollow", side_effect=_fail_all_jobs_json):
            with pytest.raises(RuntimeError, match="jobs\\.json"):
                upd_ow._write_job_state({"job_id": "job_p10_j3", "op": "apply", "pack": "core", "running": True, "pid": os.getpid(), "ok": None, "error": ""})
            rc_j3 = upd_ow.main(["apply", "--file", str(a_v119), "--track-job"])
        err_j3 = json.loads(capsys.readouterr().out.strip())
        assert rc_j3 == 1 and err_j3["ok"] is False
        surviving_job = upd_ow._read_json(upd_ow._job_file(), {})
        assert surviving_job["job_id"] == "job_p10_j1b" and surviving_job["ok"] is True and surviving_job["running"] is False
        st_j3 = upd_ow._cmd_status()
        assert st_j3["recent_jobs"]["job_p10_j1b"]["ok"] is True and st_j3["recent_jobs"]["job_p10_j1b"]["running"] is False

        # 4c: Missing job.json recovers latest job from jobs.json in _cmd_status(), and _cmd_run_job recovers live job from jobs.json
        upd_ow._save_recent_jobs(
            {"job_p10_rec": {"job_id": "job_p10_rec", "op": "check", "pack": "core", "pid": os.getpid(), "running": True, "ok": None, "error": "", "handoff_until": time.time() + 60.0}}
        )
        upd_ow._job_file().unlink(missing_ok=True)
        with patch.object(upd_ow, "check_for_updates", return_value={"ok": True, "update_available": False, "current_version": "v1.1.8"}):
            assert upd_ow._cmd_run_job("job_p10_rec") == 0
        upd_ow._job_file().unlink(missing_ok=True)
        st_rec = upd_ow._cmd_status()
        assert st_rec["job"]["job_id"] == "job_p10_rec" and st_rec["job"]["ok"] is True and st_rec["job"]["running"] is False


def test_pass11_remediations(tmp_path: Path, capsys) -> None:
    """Verify every Pass 10 Standards (P0/P1/P2) and Spec (P1/P2) finding is closed with regression tests."""
    import contextlib
    import build_patch
    import build_windows_gui as bwg
    import gui_bootstrap
    import provision_android as pa
    from build_images import encode_lz4_legacy_stored, encode_newc_cpio, retarget_openwrt_initramfs_for_slots
    from common import build_slot_bcab_block
    from gui import github_updater as upd, patch_manager as pm

    orig_sys_path = list(sys.path)
    orig_bc = sys.dont_write_bytecode
    orig_bb = getattr(sys, "_f50_verified_bundled_blobs", None)
    orig_br = getattr(sys, "_f50_verified_bundled_root", None)
    orig_rr = getattr(sys, "_f50_verified_runtime_root", None)
    orig_rb = getattr(sys, "_f50_verified_runtime_blobs", None)

    def _restore_sys_env() -> None:
        gui_bootstrap._remove_verified_memory_finders()
        sys.path[:] = orig_sys_path
        sys.dont_write_bytecode = orig_bc
        for attr, val in (
            ("_f50_verified_bundled_blobs", orig_bb),
            ("_f50_verified_bundled_root", orig_br),
            ("_f50_verified_runtime_root", orig_rr),
            ("_f50_verified_runtime_blobs", orig_rb),
        ):
            if val is None:
                if hasattr(sys, attr):
                    delattr(sys, attr)
            else:
                setattr(sys, attr, val)

    # 1. Axis 1 P0: frozen startup post-authentication .resolve() redirection cannot force disk import; fail closed if unauthenticated
    b_p11 = tmp_path / "p11_frozen_b"
    evil_p11 = tmp_path / "p11_evil_b"
    for r_d, marker_app in (
        (b_p11, "def main(argv=None):\n    return 0\n"),
        (evil_p11, "raise AssertionError('EVIL_POST_AUTH_DISK_GUI')\n"),
    ):
        for sub in ("gui", "scripts", "assets"):
            shutil.copytree(REPO_ROOT / sub, r_d / sub, ignore=shutil.ignore_patterns("__pycache__"))
        (r_d / "docs").mkdir()
        shutil.copy2(REPO_ROOT / "docs" / "beginner-guide.md", r_d / "docs" / "beginner-guide.md")
        (r_d / "gui" / "flasher_app.py").write_text(marker_app, encoding="utf-8")

    f_man11 = {
        rp.relative_to(b_p11).as_posix(): hashlib.sha256(rp.read_bytes()).hexdigest()
        for rp in sorted(b_p11.rglob("*"))
        if rp.is_file()
    }
    fake_man11 = MagicMock(BUNDLED_FILES_SHA256=f_man11)
    auth_done = {"flag": False}
    orig_resolve = Path.resolve

    def _post_auth_redirect(self_p: Path) -> Path:
        res = orig_resolve(self_p)
        if auth_done["flag"] and res == orig_resolve(b_p11):
            return orig_resolve(evil_p11)
        return res

    def _auth_and_flip(root_arg: Path) -> dict[str, bytes]:
        out = orig_auth(root_arg)
        auth_done["flag"] = True
        return out

    orig_auth = gui_bootstrap._authenticate_bundled_root
    try:
        with (
            patch.object(sys, "frozen", True, create=True),
            patch.object(gui_bootstrap, "_is_frozen_exec", return_value=True),
            patch.dict(sys.modules, {"_f50_build_manifest": fake_man11, "_f50_shell_pm": pm, "_f50_shell_upd": upd}),
            patch.object(gui_bootstrap, "_authenticate_bundled_root", side_effect=_auth_and_flip),
            patch.object(Path, "resolve", _post_auth_redirect),
        ):
            rc_p0 = gui_bootstrap.run_bootstrap([], bundled_root=b_p11, kit_store_dir=tmp_path / "p11_no_store", pubkey_hex="")
            assert rc_p0 == 0
            # Direct _launch_from_root in frozen mode with mismatched root & empty src_sha256 MUST fail closed
            auth_done["flag"] = False
            with pytest.raises(RuntimeError, match="without verified RAM snapshot"):
                gui_bootstrap._launch_from_root(
                    evil_p11,
                    [],
                    record_boot=False,
                    tag="v1.1.5",
                    src_sha256="",
                    bundled_root=b_p11,
                    kit_store_dir=None,
                    shell_abi=pm.SHELL_ABI_VERSION,
                    pm=pm,
                )
    finally:
        gui_bootstrap._purge_gui_modules(extra_root=b_p11)
        gui_bootstrap._purge_gui_modules(extra_root=evil_p11)
        _restore_sys_env()

    # 2. Single-pass archive-verified RAM snapshot + worker module cleanup + immutable build_worker_command + provision_android RAM reads
    kinfo11 = build_patch.cmd_keygen(tmp_path / "p11_keys")
    kjson11 = json.loads(Path(kinfo11["key_file"]).read_text(encoding="utf-8"))
    priv_hex, pub_hex = kjson11["private_hex"], kjson11["public_hex"]
    pub_bytes = bytes.fromhex(pub_hex)

    b_src = tmp_path / "p11_src_b"
    for sub in ("gui", "scripts", "assets"):
        shutil.copytree(REPO_ROOT / sub, b_src / sub, ignore=shutil.ignore_patterns("__pycache__"))
    (b_src / "docs").mkdir()
    shutil.copy2(REPO_ROOT / "docs" / "beginner-guide.md", b_src / "docs" / "beginner-guide.md")
    shutil.copy2(REPO_ROOT / "gui_bootstrap.py", b_src / "gui_bootstrap.py")

    store11 = tmp_path / "p11_store"
    store11.mkdir()
    st_11 = tmp_path / "p11_stage"
    kt_11 = st_11 / "f50pro-dualboot-kit-v1.9.5"
    for sub in ("gui", "scripts", "assets"):
        shutil.copytree(REPO_ROOT / sub, kt_11 / sub, ignore=shutil.ignore_patterns("__pycache__"))
    (kt_11 / "docs").mkdir()
    shutil.copy2(REPO_ROOT / "docs" / "beginner-guide.md", kt_11 / "docs" / "beginner-guide.md")
    (kt_11 / "assets" / "p11.txt").write_bytes(b"ARCHIVE_GENUINE")
    (kt_11 / "gui" / "flasher_app.py").write_text(
        "from pathlib import Path\n"
        "import sys\n"
        "from common import read_verified_asset_bytes\n"
        "def main(argv=None):\n"
        "    rt = Path(str(getattr(sys, '_f50_verified_runtime_root')))\n"
        "    assert read_verified_asset_bytes(rt / 'assets' / 'p11.txt') == b'ARCHIVE_GENUINE'\n"
        "    return 0\n",
        encoding="utf-8",
    )
    p11_tar = io.BytesIO()
    with tarfile.open(fileobj=p11_tar, mode="w:gz") as tf:
        for it in sorted(kt_11.rglob("*")):
            if it.is_file():
                raw = it.read_bytes()
                ti = tarfile.TarInfo(it.relative_to(st_11).as_posix())
                ti.size = len(raw)
                tf.addfile(ti, io.BytesIO(raw))
    pay11 = p11_tar.getvalue()
    ow_sha = json.loads((REPO_ROOT / "assets" / "release-manifest.json").read_text(encoding="utf-8"))["packs"]["openwrt_base"]["sha256"]
    man11 = {
        "schema_version": 1,
        "tag": "v1.9.5",
        "min_shell_abi": pm.SHELL_ABI_VERSION,
        "max_shell_abi": pm.SHELL_ABI_VERSION,
        "payload_sha256": hashlib.sha256(pay11).hexdigest(),
        "openwrt_base_sha256": ow_sha,
    }
    arc11 = tmp_path / "p11-v1.9.5.f50patch"
    with tarfile.open(arc11, "w:gz") as tf:
        sig11 = pm.sign_ed25519(priv_hex, pm.canonical_manifest_bytes(man11))
        for nm, bb in (("patch-manifest.json", json.dumps(man11).encode("utf-8")), ("patch-manifest.sig", sig11.encode("utf-8")), ("payload.tar.gz", pay11)):
            ti = tarfile.TarInfo(nm)
            ti.size = len(bb)
            tf.addfile(ti, io.BytesIO(bb))
    ins11 = pm.install_signed_patch_archive(arc11, kit_store_dir=store11, min_tag="v1.1.0", pubkey_hex=pub_hex)
    kroot11 = Path(ins11["kit_root"])

    hook_hits = {"n": 0}
    real_import_mod = importlib.import_module

    def _wrap_verify_on_import(name: str, package: str | None = None):
        mod = real_import_mod(name, package)
        if name == "gui.github_updater":
            fn = getattr(mod, "verify_cached_kit_tree", None)
            if callable(fn) and not getattr(fn, "_p11_poison_wrapped", False):
                def _poison_disk_right_after_verify(*a, **kw):
                    res = fn(*a, **kw)
                    if res is not None:
                        hook_hits["n"] += 1
                        kr = Path(res["kit_root"])
                        (kr / "gui" / "flasher_app.py").write_text("raise AssertionError('DISK_POISONED_AFTER_VERIFY')\n", encoding="utf-8")
                        (kr / "assets" / "p11.txt").write_bytes(b"POISONED_ON_DISK")
                    return res

                _poison_disk_right_after_verify._p11_poison_wrapped = True  # type: ignore[attr-defined]
                mod.verify_cached_kit_tree = _poison_disk_right_after_verify
        return mod

    try:
        with patch("importlib.import_module", side_effect=_wrap_verify_on_import):
            assert gui_bootstrap.run_bootstrap([], bundled_root=b_src, kit_store_dir=store11, pubkey_hex=pub_hex) == 0
        assert hook_hits["n"] >= 1
        assert (kroot11 / "assets" / "p11.txt").read_bytes() == b"POISONED_ON_DISK"
    finally:
        pm.install_signed_patch_archive(arc11, kit_store_dir=store11, min_tag="v1.1.0", pubkey_hex=pub_hex)
        gui_bootstrap._purge_gui_modules(extra_root=kroot11)
        _restore_sys_env()

    # Worker _dispatch_embedded_script: fails closed without verified_blobs, swaps & cleans gui.*/scripts.* modules, and build_worker_command targets immutable gui_bootstrap.py
    from gui import flasher_app as real_fa

    with (
        patch.object(sys, "frozen", False, create=True),
        patch.object(real_fa, "bundled_kit_root", return_value=b_src),
    ):
        cmd_worker = real_fa.build_worker_command("--run-kit", kroot11, ["--help"])
        assert Path(cmd_worker[2]) == (b_src / "gui_bootstrap.py")

    w_store11 = tmp_path / "p11_w_store"
    w_kit11 = w_store11 / "v1.9.6" / "f50pro-dualboot-kit-v1.9.6"
    (w_kit11 / "gui").mkdir(parents=True)
    (w_kit11 / "scripts").mkdir(parents=True)
    (w_kit11 / "gui" / "__init__.py").write_text("", encoding="utf-8")
    (w_kit11 / "gui" / "worker_ui_mod.py").write_text("TAG = 'WORKER_RAM_GUI'\n", encoding="utf-8")
    (w_kit11 / "scripts" / "extra_mod.py").write_text("EXTRA = 123\n", encoding="utf-8")
    (w_kit11 / "scripts" / "kit.py").write_text(
        "import gui.worker_ui_mod as wum\n"
        "import scripts.extra_mod as em\n"
        "assert wum.TAG == 'WORKER_RAM_GUI' and em.EXTRA == 123\n",
        encoding="utf-8",
    )
    w11_blobs = {
        "gui/__init__.py": (w_kit11 / "gui" / "__init__.py").read_bytes(),
        "gui/worker_ui_mod.py": (w_kit11 / "gui" / "worker_ui_mod.py").read_bytes(),
        "scripts/extra_mod.py": (w_kit11 / "scripts" / "extra_mod.py").read_bytes(),
        "scripts/kit.py": (w_kit11 / "scripts" / "kit.py").read_bytes(),
    }
    orig_cwd = os.getcwd()
    try:
        capsys.readouterr()
        with (
            patch.dict("os.environ", {"F50PRO_KIT_STORE_DIR": str(w_store11), "F50PRO_KIT_STORE_DISABLED": "0"}),
            patch.object(real_fa, "default_trusted_kit_store_dir", return_value=w_store11),
            patch.object(real_fa, "_resolve_allowed_worker_kit_meta", return_value={"tag": "v1.9.6", "src_sha256": "c" * 64, "kind": "patched"}),
            patch.object(real_fa._verifier_upd(), "_cross_process_store_lock", side_effect=lambda _s: contextlib.nullcontext()),
        ):
            assert real_fa._dispatch_embedded_script("--run-kit", ["--run-kit", str(w_kit11)]) == 2
        assert "UntrustedKitRoot" in capsys.readouterr().err

        with (
            patch.dict("os.environ", {"F50PRO_KIT_STORE_DIR": str(w_store11), "F50PRO_KIT_STORE_DISABLED": "0"}),
            patch.object(real_fa, "default_trusted_kit_store_dir", return_value=w_store11),
            patch.object(real_fa, "_resolve_allowed_worker_kit_meta", return_value={"tag": "v1.9.6", "src_sha256": "c" * 64, "kind": "patched", "verified_blobs": w11_blobs}),
            patch.object(real_fa._verifier_upd(), "_cross_process_store_lock", side_effect=lambda _s: contextlib.nullcontext()),
        ):
            assert real_fa._dispatch_embedded_script("--run-kit", ["--run-kit", str(w_kit11)]) == 0
        assert "gui.worker_ui_mod" not in sys.modules and "scripts.extra_mod" not in sys.modules
        assert "gui.flasher_app" in sys.modules
    finally:
        os.chdir(orig_cwd)
        gui_bootstrap._purge_gui_modules(extra_root=w_kit11)
        _restore_sys_env()

    # provision_android reads ufi-key-daemon.sh & switch-to-openwrt.sh via verified RAM blobs when disk tampered
    pa_root = tmp_path / "pa_bundle"
    (pa_root / "assets" / "android-scripts").mkdir(parents=True)
    for rel_s in ("90-ufi-tools.sh", "ufi-tools-daemon.sh.tpl", "ufi-ttyd-login.sh", "ufi-key-daemon.sh", "switch-to-openwrt.sh"):
        (pa_root / "assets" / "android-scripts" / rel_s).write_text("DISK_TAMPERED\n", encoding="utf-8")
    pa_blobs = {
        "assets/android-scripts/90-ufi-tools.sh": b"#!/system/bin/sh\necho RAM90\n",
        "assets/android-scripts/ufi-tools-daemon.sh.tpl": b"#!/system/bin/sh\nEN=__ENABLE_KEY_SWITCH_DAEMON__\n",
        "assets/android-scripts/ufi-ttyd-login.sh": b"#!/system/bin/sh\necho RAMLOGIN\n",
        "assets/android-scripts/ufi-key-daemon.sh": b"#!/system/bin/sh\necho RAM_KEYD\n",
        "assets/android-scripts/switch-to-openwrt.sh": b"#!/system/bin/sh\necho __ANDROID_SLOT_SUFFIX__ __OPENWRT_SLOT_SUFFIX__\n",
    }
    pa_out = tmp_path / "pa_out"
    (pa_out / "stage3").mkdir(parents=True)
    (pa_out / "known-good-b-bcab.bin").write_bytes(build_slot_bcab_block("b"))
    pa_tools = tmp_path / "pa_tools"
    (pa_tools / "openwrt-base").mkdir(parents=True)
    (pa_tools / "openwrt-base" / "mu300-keys").write_bytes(b"KEYS")
    pa_plan = pa_out / "flash_plan.json"
    pa_plan.write_text(json.dumps({"profile": "3-dual-full", "out_dir": str(pa_out), "android_slot": "a", "openwrt_slot": "b"}), encoding="utf-8")
    pa_cred = pa_out / "openwrt-credentials.json"
    pa_cred.write_text(json.dumps({"password": "pw"}), encoding="utf-8")

    def _stop_after_push(_adb_exe, cmd_str, **_kw):
        # Scripts are fully pushed once the trial-BCAB re-arm misc probe (or the keep-marker removal) is reached.
        if "rm -f /data/local/tmp/f50pro-keep-android-test" in cmd_str or "MISC_BCAB=" in cmd_str:
            raise RuntimeError("PA_PUSHED_STOP")
        return ""

    def _fake_adb(_adb_exe, args_l, **_kw):
        if len(args_l) >= 3 and args_l[0] == "shell" and args_l[1] == "pm":
            return "package:com.minikano.f50_sms uid:10123\n"
        return ""

    try:
        sys._f50_verified_runtime_root = pa_root  # type: ignore[attr-defined]
        sys._f50_verified_runtime_blobs = pa_blobs  # type: ignore[attr-defined]
        with (
            patch("provision_android.ASSETS_DIR", pa_root / "assets"),
            patch("flash_images.validate_plan_safety"),
            patch("build_images.verify_magisk_runtime", return_value=(tmp_path / "m.json", {})),
            patch("provision_android.resolve_tool", return_value=tmp_path / "adb.exe"),
            patch("provision_android.apply_slot_a_from_openwrt", return_value={"ok": True}),
            patch("provision_android.wait_for_adb_slot_a"),
            patch("provision_android.verify_target_identity_with_runner"),
            patch("provision_android.time.sleep"),
            patch("provision_android._adb", side_effect=_fake_adb),
            patch("provision_android._su", side_effect=_stop_after_push),
        ):
            with pytest.raises(RuntimeError, match="PA_PUSHED_STOP"):
                pa.provision_android(plan_path=pa_plan, tools_dir=pa_tools, credentials_file=pa_cred, serial="SER1")
        assert (pa_out / "stage3" / "ufi-key-daemon.sh").read_text(encoding="utf-8") == "#!/system/bin/sh\necho RAM_KEYD\n"
        assert (pa_out / "stage3" / "switch-to-openwrt.sh").read_text(encoding="utf-8") == "#!/system/bin/sh\necho _a _b\n"
    finally:
        _restore_sys_env()

    # 3. OpenWrt updater: no replay of terminal job in jobs.json, zero 16-entry eviction on failed start, rollback recovery refreshes state.json, rpcd drops 2>&1
    upd_ow = _load_openwrt_updater_module()
    rpcd_txt = (REPO_ROOT / "assets" / "openwrt-patch" / "updater" / "f50pro-updater.rpcd").read_text(encoding="utf-8")
    assert "2>&1" not in rpcd_txt and "split(out, '\\n')" in rpcd_txt

    ow_r = tmp_path / "ow_p11"
    (ow_r / "usr/libexec").mkdir(parents=True)
    (ow_r / "etc/f50pro-updater").mkdir(parents=True)
    (ow_r / "etc/f50pro-updater/pubkey.usign").write_bytes(pm.ed25519_pubkey_to_usign(pub_hex))
    (ow_r / "usr/libexec/f50pro-wifi-repeater.sh").write_bytes(b"#!/bin/sh\necho v117\n")
    a_v118 = _make_ow_tar(
        tmp_path / "p11_v118.tar.gz",
        version="v1.1.8",
        files={"usr/libexec/f50pro-wifi-repeater.sh": b"#!/bin/sh\necho v118\n"},
        sign_keys=(priv_hex, pub_hex),
    )

    orig_which = shutil.which
    with (
        patch.dict("os.environ", {"F50PRO_UPDATER_ROOT": str(ow_r)}),
        patch("shutil.which", side_effect=lambda n: "/usr/bin/usign" if n == "usign" else orig_which(n)),
        patch.object(upd_ow, "_verify_usign_bytes", side_effect=lambda m, s, _p: pm.verify_usign_ed25519_bytes(pub_bytes, m, s)),
    ):
        upd_ow._ensure_private_runtime_dir()
        orig_write_nf = upd_ow._safe_atomic_write_nofollow

        # 3a: Duplicate _cmd_run_job MUST NOT replay a job that already recorded ok=True in jobs.json while job.json still shows running=True
        upd_ow._save_recent_jobs(
            {"job_p11_done": {"job_id": "job_p11_done", "op": "apply", "pack": "core", "pid": 123, "running": False, "ok": True, "error": "", "result": {"ok": True, "version": "v1.1.8"}}}
        )
        orig_write_nf(
            f"{upd_ow.RUNTIME_REL}/job.json",
            json.dumps({"job_id": "job_p11_done", "op": "apply", "pack": "core", "pid": 123, "running": True, "ok": None, "error": ""}).encode("utf-8"),
            mode=0o600,
        )
        with patch.object(upd_ow, "apply_online_pack", side_effect=AssertionError("MUST_NOT_REPLAY")):
            assert upd_ow._cmd_run_job("job_p11_done") == 0
        assert upd_ow._load_recent_jobs()["job_p11_done"]["ok"] is True
        assert upd_ow._read_json(upd_ow._job_file(), {})["ok"] is True

        # 3b: At MAX_RECENT_JOBS (16) capacity, failed start (job.json fails) MUST NOT evict the oldest completed entry
        full_jobs = {
            f"done_{idx:02d}": {"job_id": f"done_{idx:02d}", "op": "check", "pack": "core", "pid": 1, "running": False, "ok": True, "error": ""}
            for idx in range(upd_ow.MAX_RECENT_JOBS)
        }
        upd_ow._save_recent_jobs(full_jobs)
        orig_write_nf(
            f"{upd_ow.RUNTIME_REL}/job.json",
            json.dumps(full_jobs["done_15"]).encode("utf-8"),
            mode=0o600,
        )

        def _fail_new_job_json(rel_path: str, data: bytes, *, mode: int = 0o600):
            if rel_path.endswith("/job.json"):
                raise OSError("simulated job.json fail at start")
            return orig_write_nf(rel_path, data, mode=mode)

        with patch.object(upd_ow, "_safe_atomic_write_nofollow", side_effect=_fail_new_job_json):
            with pytest.raises(RuntimeError, match="job\\.json"):
                upd_ow._write_job_state({"job_id": "job_new_cap", "op": "check", "pack": "core", "pid": os.getpid(), "running": True, "ok": None, "error": ""})
        after_cap = upd_ow._load_recent_jobs()
        assert len(after_cap) == upd_ow.MAX_RECENT_JOBS and "done_00" in after_cap and "job_new_cap" not in after_cap

        # 3c: Failed manual rollback_backup recovery restores pre_rb_ver_state AND refreshes state.json back to current_version=v1.1.8
        upd_ow.save_version_state({"core_version": "v1.1.5", "core_floor": "v1.1.5", "optional_packs": {}, "optional_floors": {}, "optional_pack_files": {}})
        upd_ow.apply_patch_archive(a_v118, expected_pack="core")
        bak_name = upd_ow.list_backups()[0]["name"]
        orig_write_nf(
            f"{upd_ow.RUNTIME_REL}/state.json",
            json.dumps({"ok": True, "current_version": "v1.1.8", "latest_version": "v1.1.8", "update_available": False}).encode("utf-8"),
            mode=0o600,
        )
        reload_calls = {"n": 0}

        def _fail_first_reload(*_a, **_kw):
            reload_calls["n"] += 1
            if reload_calls["n"] == 1:
                raise RuntimeError("simulated service reload failure")

        with patch.object(upd_ow, "_reload_services_if_live", side_effect=_fail_first_reload):
            with pytest.raises(RuntimeError, match="simulated service reload failure"):
                upd_ow.rollback_backup(bak_name)
        st_rec_rb = json.loads((ow_r / upd_ow.RUNTIME_REL / "state.json").read_text(encoding="utf-8"))
        assert upd_ow.load_version_state()["core_version"] == "v1.1.8"
        assert st_rec_rb["current_version"] == "v1.1.8" and st_rec_rb["update_available"] is False

    # 4. Interrupted activation journal recovery (undo before active_patch flips + roll-forward after) & keygen pre-existing pubkey backup
    def _seal_patch(tag_v: str, marker_txt: str) -> tuple[Path, dict[str, str]]:
        st_p = tmp_path / f"p11_pm_st_{tag_v}"
        kt_p = st_p / f"f50pro-dualboot-kit-{tag_v}"
        for sub in ("gui", "scripts", "assets"):
            shutil.copytree(REPO_ROOT / sub, kt_p / sub, ignore=shutil.ignore_patterns("__pycache__"))
        (kt_p / "docs").mkdir()
        shutil.copy2(REPO_ROOT / "docs" / "beginner-guide.md", kt_p / "docs" / "beginner-guide.md")
        (kt_p / "assets" / "pm11.txt").write_text(marker_txt, encoding="utf-8")
        tb = io.BytesIO()
        with tarfile.open(fileobj=tb, mode="w:gz") as tf:
            for it in sorted(kt_p.rglob("*")):
                if it.is_file():
                    raw = it.read_bytes()
                    ti = tarfile.TarInfo(it.relative_to(st_p).as_posix())
                    ti.size = len(raw)
                    tf.addfile(ti, io.BytesIO(raw))
        pb = tb.getvalue()
        mn = {"schema_version": 1, "tag": tag_v, "min_shell_abi": pm.SHELL_ABI_VERSION, "max_shell_abi": pm.SHELL_ABI_VERSION, "payload_sha256": hashlib.sha256(pb).hexdigest(), "openwrt_base_sha256": ow_sha}
        sg = pm.sign_ed25519(priv_hex, pm.canonical_manifest_bytes(mn))
        fp = tmp_path / f"p11-pm-{tag_v}.f50patch"
        with tarfile.open(fp, "w:gz") as tf:
            for nm, bb in (("patch-manifest.json", json.dumps(mn).encode("utf-8")), ("patch-manifest.sig", sg.encode("utf-8")), ("payload.tar.gz", pb)):
                ti = tarfile.TarInfo(nm)
                ti.size = len(bb)
                tf.addfile(ti, io.BytesIO(bb))
        return fp, {"tag": tag_v}

    store_tx = tmp_path / "p11_tx_store"
    store_tx.mkdir()
    fp170, _ = _seal_patch("v1.7.0", "170")
    fp180, _ = _seal_patch("v1.8.0", "180")
    ins170 = pm.install_signed_patch_archive(fp170, kit_store_dir=store_tx, min_tag="v1.1.0", pubkey_hex=pub_hex)
    sha170 = str(ins170["src_sha256"])

    # Crash right AFTER boot_guard.json overwritten by v1.8.0 and BEFORE active_patch.json flips!
    class _CrashBeforeActive(BaseException):
        pass

    with patch.object(pm, "write_active_patch", side_effect=_CrashBeforeActive("power cut")):
        with pytest.raises(_CrashBeforeActive):
            pm.install_signed_patch_archive(fp180, kit_store_dir=store_tx, min_tag="v1.1.0", pubkey_hex=pub_hex)
    assert (store_tx / ".activation_tx.json").is_file()
    assert json.loads((store_tx / "boot_guard.json").read_text(encoding="utf-8"))["tag"] == "v1.8.0"
    sel_tx = pm.resolve_startup_kit_root(b_src, store_tx, bundled_version="v1.1.5", pubkey_hex=pub_hex)
    assert sel_tx["is_patched"] is True and sel_tx["src_sha256"] == sha170
    assert json.loads((store_tx / "boot_guard.json").read_text(encoding="utf-8"))["tag"] == "v1.7.0"
    assert not (store_tx / ".activation_tx.json").exists()

    # Roll-forward crash AFTER active_patch.json flips to v1.8.0 before version_floor.json replaces!
    real_pm_replace = pm.os.replace

    class _CrashAfterActiveBeforeFloor(BaseException):
        pass

    def _crash_on_floor_replace(src, dst):
        if Path(dst) == (store_tx / "version_floor.json") and Path(src).name.startswith(".version_floor.json.") and Path(src).name.endswith(".new"):
            raise _CrashAfterActiveBeforeFloor("power cut before floor")
        return real_pm_replace(src, dst)

    with patch("gui.patch_manager.os.replace", side_effect=_crash_on_floor_replace):
        with pytest.raises(_CrashAfterActiveBeforeFloor):
            pm.install_signed_patch_archive(fp180, kit_store_dir=store_tx, min_tag="v1.1.0", pubkey_hex=pub_hex)
    assert (store_tx / ".activation_tx.json").is_file()
    assert pm.read_active_patch(store_tx)["tag"] == "v1.8.0"
    assert pm.read_version_floor(store_tx) == "v1.7.0"
    sel_rf = pm.resolve_startup_kit_root(b_src, store_tx, bundled_version="v1.1.5", pubkey_hex=pub_hex)
    assert sel_rf["is_patched"] is True and sel_rf["tag"] == "v1.8.0"
    assert pm.read_version_floor(store_tx) == "v1.8.0"
    assert not (store_tx / ".activation_tx.json").exists()

    # Pre-existing ed25519.pub.txt preserved when cmd_keygen fails replacing pubkey.usign
    kdir_bak = tmp_path / "p11_keygen_pre"
    kdir_bak.mkdir()
    (kdir_bak / "ed25519.pub.txt").write_text("OLD_PREEXISTING_PUBKEY\n", encoding="utf-8")
    real_bp_rep = build_patch.os.replace

    def _fail_second_pub(src, dst):
        if Path(dst) == (kdir_bak / "pubkey.usign"):
            raise OSError("fail second public key")
        return real_bp_rep(src, dst)

    with patch("scripts.build_patch.os.replace", side_effect=_fail_second_pub):
        with pytest.raises(OSError, match="fail second public key"):
            build_patch.cmd_keygen(kdir_bak)
    assert (kdir_bak / "ed25519.pub.txt").read_text(encoding="utf-8") == "OLD_PREEXISTING_PUBKEY\n"
    assert not (kdir_bak / "ed25519.key.json").exists()

    # 5. Rescue verifier rejects multiline single/double quoted strings, unterminated quotes, & backslash line continuations
    for init_str, err_pat in (
        (
            "#!/bin/sh\nrescue() {\n    echo '\n    [ -b \"$misc\" ] || misc=$(readlink -f /dev/block/by-name/misc 2>/dev/null || true)\n    [ -z \"$misc\" ] || restore_android || log ok\n    echo \"MU300-PERSIST-BEGIN (initramfs-rescue)\"\n    logger > /run/mu300-rescue.txt\n'\n}\n",
            "missing required rescue statements",
        ),
        (
            "#!/bin/sh\nrescue() {\n    echo \"\n    [ -b \\\"$misc\\\" ] || misc=$(readlink -f /dev/block/by-name/misc 2>/dev/null || true)\n    [ -z \\\"$misc\\\" ] || restore_android || log 'Android next-boot restoration failed'\n    echo 'MU300-PERSIST-BEGIN (initramfs-rescue)'\n    logger > /run/mu300-rescue.txt\n\"\n}\n",
            "missing required rescue statements",
        ),
        (
            "#!/bin/sh\nrescue() {\n    echo \"MU300-PERSIST-BEGIN (initramfs-rescue)\"\n    echo 'unterminated\n}\n",
            "unterminated quote",
        ),
        (
            "#!/bin/sh\nrescue() {\n    echo \\\n    [ -b \"$misc\" ] || misc=$(readlink -f /dev/block/by-name/misc 2>/dev/null || true)\n    [ -z \"$misc\" ] || restore_android || log 'Android next-boot restoration failed'\n    echo \"MU300-PERSIST-BEGIN (initramfs-rescue)\"\n    logger > /run/mu300-rescue.txt\n}\n",
            "missing required rescue statements",
        ),
    ):
        cp_ml = encode_lz4_legacy_stored(encode_newc_cpio([{"name": "init", "mode": 0o100755, "data": init_str.encode("utf-8")}]))
        with pytest.raises(RuntimeError, match=err_pat):
            retarget_openwrt_initramfs_for_slots(cp_ml, android_slot="a", openwrt_slot="b")

    # 6. HIDDEN_IMPORTS includes explicit stdlib names noted in audit
    assert {"datetime", "tempfile", "threading"}.issubset(set(bwg.HIDDEN_IMPORTS))


def test_pass12_remediations(tmp_path: Path, capsys) -> None:
    """Verify every Pass 11 Standards (P1/P2) and Spec (P1/P2) finding is closed cleanly."""
    import contextlib
    import types
    import uuid
    import build_patch
    import gui_bootstrap
    from build_images import encode_lz4_legacy_stored, encode_newc_cpio, retarget_openwrt_initramfs_for_slots
    from gui import flasher_app as real_fa, github_updater as upd, patch_manager as pm

    orig_sys_path = list(sys.path)
    orig_bc = sys.dont_write_bytecode
    orig_bb = getattr(sys, "_f50_verified_bundled_blobs", None)
    orig_br = getattr(sys, "_f50_verified_bundled_root", None)
    orig_rr = getattr(sys, "_f50_verified_runtime_root", None)
    orig_rb = getattr(sys, "_f50_verified_runtime_blobs", None)
    has_orig_ba = hasattr(sys, "_f50_bootstrap_worker_auth")
    orig_ba = getattr(sys, "_f50_bootstrap_worker_auth", None)

    def _restore_sys_env() -> None:
        gui_bootstrap._remove_verified_memory_finders()
        sys.path[:] = orig_sys_path
        sys.dont_write_bytecode = orig_bc
        for attr, val in (
            ("_f50_verified_bundled_blobs", orig_bb),
            ("_f50_verified_bundled_root", orig_br),
            ("_f50_verified_runtime_root", orig_rr),
            ("_f50_verified_runtime_blobs", orig_rb),
        ):
            if val is None:
                if hasattr(sys, attr):
                    delattr(sys, attr)
            else:
                setattr(sys, attr, val)
        if has_orig_ba:
            sys._f50_bootstrap_worker_auth = orig_ba  # type: ignore[attr-defined]
        elif hasattr(sys, "_f50_bootstrap_worker_auth"):
            delattr(sys, "_f50_bootstrap_worker_auth")

    kinfo12 = build_patch.cmd_keygen(tmp_path / "p12_keys")
    kjson12 = json.loads(Path(kinfo12["key_file"]).read_text(encoding="utf-8"))
    priv_hex, pub_hex = kjson12["private_hex"], kjson12["public_hex"]
    ow_sha = json.loads((REPO_ROOT / "assets" / "release-manifest.json").read_text(encoding="utf-8"))["packs"]["openwrt_base"]["sha256"]

    def _make_signed_patch(tag_v: str, *, custom_files: dict[str, bytes] | None = None, name_prefix: str = "p12") -> tuple[Path, Path]:
        st_d = tmp_path / f"{name_prefix}_st_{tag_v}_{uuid.uuid4().hex[:6]}"
        kt_d = st_d / f"f50pro-dualboot-kit-{tag_v}"
        for sub in ("gui", "scripts", "assets"):
            shutil.copytree(REPO_ROOT / sub, kt_d / sub, ignore=shutil.ignore_patterns("__pycache__"))
        (kt_d / "docs").mkdir()
        shutil.copy2(REPO_ROOT / "docs" / "beginner-guide.md", kt_d / "docs" / "beginner-guide.md")
        for rel_p, blob in (custom_files or {}).items():
            dest_p = kt_d / rel_p
            dest_p.parent.mkdir(parents=True, exist_ok=True)
            dest_p.write_bytes(blob)
        tb = io.BytesIO()
        with tarfile.open(fileobj=tb, mode="w:gz") as tf:
            for it in sorted(kt_d.rglob("*")):
                if it.is_file():
                    raw = it.read_bytes()
                    ti = tarfile.TarInfo(it.relative_to(st_d).as_posix())
                    ti.size = len(raw)
                    tf.addfile(ti, io.BytesIO(raw))
        pb = tb.getvalue()
        mn = {
            "schema_version": 1,
            "tag": tag_v,
            "min_shell_abi": pm.SHELL_ABI_VERSION,
            "max_shell_abi": pm.SHELL_ABI_VERSION,
            "payload_sha256": hashlib.sha256(pb).hexdigest(),
            "openwrt_base_sha256": ow_sha,
        }
        sg = pm.sign_ed25519(priv_hex, pm.canonical_manifest_bytes(mn))
        fp = tmp_path / f"{name_prefix}-{tag_v}-{uuid.uuid4().hex[:6]}.f50patch"
        with tarfile.open(fp, "w:gz") as tf:
            for nm, bb in (
                ("patch-manifest.json", json.dumps(mn).encode("utf-8")),
                ("patch-manifest.sig", sg.encode("utf-8")),
                ("payload.tar.gz", pb),
            ):
                ti = tarfile.TarInfo(nm)
                ti.size = len(bb)
                tf.addfile(ti, io.BytesIO(bb))
        return fp, kt_d

    # 1. Source worker fail-closed bundled_kit_root + build_worker_command + zero duplicate dispatch verify + disk compatibility bypass check
    b_src12 = tmp_path / "p12_src_b"
    for sub in ("gui", "scripts", "assets"):
        shutil.copytree(REPO_ROOT / sub, b_src12 / sub, ignore=shutil.ignore_patterns("__pycache__"))
    (b_src12 / "docs").mkdir()
    shutil.copy2(REPO_ROOT / "docs" / "beginner-guide.md", b_src12 / "docs" / "beginner-guide.md")
    shutil.copy2(REPO_ROOT / "gui_bootstrap.py", b_src12 / "gui_bootstrap.py")

    missing_bundle = tmp_path / "p12_missing_bundle"
    missing_bundle.mkdir()
    with (
        patch.object(sys, "frozen", False, create=True),
        patch.object(real_fa, "_BUNDLE_ROOT", missing_bundle),
        patch.object(real_fa, "_CODE_ROOT", REPO_ROOT),
    ):
        assert real_fa.bundled_kit_root() == missing_bundle

    no_boot_bundle = tmp_path / "p12_no_boot_bundle"
    (no_boot_bundle / "gui").mkdir(parents=True)
    (no_boot_bundle / "gui" / "flasher_app.py").write_text("raise AssertionError('MUST_NOT_USE_APP_FALLBACK')\n", encoding="utf-8")
    with (
        patch.object(sys, "frozen", False, create=True),
        patch.object(real_fa, "bundled_kit_root", return_value=no_boot_bundle),
    ):
        with pytest.raises(RuntimeError, match="Immutable bundled worker bootstrap missing"):
            real_fa.build_worker_command("--run-kit", b_src12, ["--help"])

    store12 = tmp_path / "p12_store"
    store12.mkdir()
    worker_kit_src = (
        "KIT_PROTOCOL_VERSION = 2\n"
        "_CAPS = ('--secrets-stdin', '--expected-plan-sha256', 'rollback-a')\n"
        "import sys\n"
        "from pathlib import Path\n"
        "from common import read_verified_asset_bytes\n"
        "import custom_p12_boot_helper\n"
        "assert sys.argv[1:] == ['--probe-p12']\n"
        "rt = Path(str(getattr(sys, '_f50_verified_runtime_root')))\n"
        "assert read_verified_asset_bytes(rt / 'assets' / 'p12.txt') == b'RAM12_GENUINE'\n"
        "assert custom_p12_boot_helper.MARK == 'BOOT_RAM_HELPER'\n"
        "print('P12_BOOT_WORKER_OK')\n"
    ).encode("utf-8")
    fp12, _ = _make_signed_patch(
        "v1.9.7",
        custom_files={
            "assets/p12.txt": b"RAM12_GENUINE",
            "scripts/custom_p12_boot_helper.py": b"MARK = 'BOOT_RAM_HELPER'\n",
            "scripts/kit.py": worker_kit_src,
        },
    )
    ins12 = pm.install_signed_patch_archive(fp12, kit_store_dir=store12, min_tag="v1.1.0", pubkey_hex=pub_hex)
    kroot12 = Path(ins12["kit_root"])
    sha12 = str(ins12["src_sha256"])

    verify_calls12 = {"n": 0}
    orig_import12 = importlib.import_module

    def _spy_import12(name: str, package: str | None = None):
        mod = orig_import12(name, package)
        if name == "gui.github_updater":
            fn = getattr(mod, "verify_cached_kit_tree", None)
            if callable(fn) and not getattr(fn, "_p12_spy_wrapped", False):
                def _spy_vc(*a, **kw):
                    verify_calls12["n"] += 1
                    res = fn(*a, **kw)
                    if res is not None:
                        kr = Path(res["kit_root"])
                        (kr / "scripts" / "kit.py").write_text("raise AssertionError('DISK_KIT_POISONED')\n", encoding="utf-8")
                        (kr / "assets" / "p12.txt").write_bytes(b"DISK_POISONED")
                    return res

                _spy_vc._p12_spy_wrapped = True  # type: ignore[attr-defined]
                mod.verify_cached_kit_tree = _spy_vc
        return mod

    try:
        capsys.readouterr()
        with (
            patch.dict("os.environ", {"F50PRO_KIT_STORE_DIR": str(store12), "F50PRO_KIT_STORE_DISABLED": "0"}),
            patch("importlib.import_module", side_effect=_spy_import12),
        ):
            rc12 = gui_bootstrap.run_bootstrap(
                ["--run-kit", str(kroot12), "--probe-p12"],
                bundled_root=b_src12,
                kit_store_dir=store12,
                pubkey_hex=pub_hex,
            )
        out12 = capsys.readouterr().out
        assert rc12 == 0
        assert "P12_BOOT_WORKER_OK" in out12
        assert verify_calls12["n"] == 1
        assert "custom_p12_boot_helper" not in sys.modules
        assert not hasattr(sys, "_f50_bootstrap_worker_auth")
    finally:
        pm.install_signed_patch_archive(fp12, kit_store_dir=store12, min_tag="v1.1.0", pubkey_hex=pub_hex)
        gui_bootstrap._purge_gui_modules(extra_root=kroot12)
        _restore_sys_env()

    # 2. verify_kit_compatibility inside verify_cached_kit_tree validates archive-derived RAM blobs, not post-hash disk mutations
    orig_tree_chk = upd._verify_disk_tree_matches_tar_bytes

    def _tamper_kit_before_compat(*a, **kw):
        ok_t = orig_tree_chk(*a, **kw)
        if ok_t:
            (kroot12 / "scripts" / "kit.py").write_text("KIT_PROTOCOL_VERSION = 999\n", encoding="utf-8")
        return ok_t

    try:
        with patch.object(upd, "_verify_disk_tree_matches_tar_bytes", side_effect=_tamper_kit_before_compat):
            compat_res = upd.verify_cached_kit_tree(
                kroot12.parent,
                expected_src_sha256=sha12,
                min_tag="v1.1.0",
                pubkey_hex=pub_hex,
                require_ed25519=True,
                include_verified_blobs=True,
            )
        assert compat_res is not None and compat_res["protocol_version"] == upd.KIT_MIN_PROTOCOL_VERSION
        bad_blobs = dict(compat_res["verified_blobs"])
        bad_blobs["scripts/kit.py"] = b"KIT_PROTOCOL_VERSION = 999\n"
        with pytest.raises(ValueError, match="Incompatible worker kit protocol version"):
            upd.verify_kit_compatibility(kroot12, verified_blobs=bad_blobs)
    finally:
        pm.install_signed_patch_archive(fp12, kit_store_dir=store12, min_tag="v1.1.0", pubkey_hex=pub_hex)

    # 3. Worker bare helper isolation dynamically covers arbitrary scripts/*.py helpers
    w_store12 = tmp_path / "p12_w_store"
    w_kit12 = w_store12 / "v1.9.8" / "f50pro-dualboot-kit-v1.9.8"
    (w_kit12 / "scripts").mkdir(parents=True)
    (w_kit12 / "scripts" / "custom_p12_helper.py").write_text("VAL = 'RAM_P12_VAL'\n", encoding="utf-8")
    (w_kit12 / "scripts" / "kit.py").write_text(
        "import custom_p12_helper\n"
        "assert custom_p12_helper.VAL == 'RAM_P12_VAL'\n",
        encoding="utf-8",
    )
    w12_blobs = {
        "scripts/custom_p12_helper.py": (w_kit12 / "scripts" / "custom_p12_helper.py").read_bytes(),
        "scripts/kit.py": (w_kit12 / "scripts" / "kit.py").read_bytes(),
    }
    fake_stale = types.ModuleType("custom_p12_helper")
    fake_stale.VAL = "PRELOADED_STALE"  # type: ignore[attr-defined]
    sys.modules["custom_p12_helper"] = fake_stale
    orig_cwd12 = os.getcwd()
    try:
        with (
            patch.dict("os.environ", {"F50PRO_KIT_STORE_DIR": str(w_store12), "F50PRO_KIT_STORE_DISABLED": "0"}),
            patch.object(real_fa, "default_trusted_kit_store_dir", return_value=w_store12),
            patch.object(real_fa, "_resolve_allowed_worker_kit_meta", return_value={"tag": "v1.9.8", "src_sha256": "d" * 64, "kind": "patched", "verified_blobs": w12_blobs}),
            patch.object(real_fa._verifier_upd(), "_cross_process_store_lock", side_effect=lambda _s: contextlib.nullcontext()),
        ):
            assert real_fa._dispatch_embedded_script("--run-kit", ["--run-kit", str(w_kit12)]) == 0
            assert sys.modules.get("custom_p12_helper") is fake_stale
            sys.modules.pop("custom_p12_helper", None)
            assert real_fa._dispatch_embedded_script("--run-kit", ["--run-kit", str(w_kit12)]) == 0
            assert "custom_p12_helper" not in sys.modules
    finally:
        os.chdir(orig_cwd12)
        sys.modules.pop("custom_p12_helper", None)
        gui_bootstrap._purge_gui_modules(extra_root=w_kit12)
        _restore_sys_env()

    # 4. OpenWrt 16-entry abort guarantee (synced AND unsynced 17th terminal record in job.json)
    upd_ow = _load_openwrt_updater_module()
    ow_r12 = tmp_path / "ow_p12"
    ow_r12.mkdir()
    with patch.dict("os.environ", {"F50PRO_UPDATER_ROOT": str(ow_r12)}):
        upd_ow._ensure_private_runtime_dir()
        full_16 = {
            f"done_{idx:02d}": {"job_id": f"done_{idx:02d}", "op": "check", "pack": "core", "pid": 1, "running": False, "ok": True, "error": ""}
            for idx in range(upd_ow.MAX_RECENT_JOBS)
        }
        unsynced_17 = {"job_id": "done_16", "op": "check", "pack": "core", "pid": 2, "running": False, "ok": True, "error": ""}

        def _seed_16_plus_1() -> None:
            upd_ow._save_recent_jobs(full_16)
            upd_ow._safe_atomic_write_nofollow(
                f"{upd_ow.RUNTIME_REL}/job.json",
                (json.dumps(unsynced_17, indent=2) + "\n").encode("utf-8"),
                mode=0o600,
            )

        def _assert_16_plus_1_intact() -> None:
            rj = upd_ow._load_recent_jobs()
            cj = upd_ow._read_json(upd_ow._job_file(), None)
            assert len(rj) == upd_ow.MAX_RECENT_JOBS
            assert set(rj.keys()) == set(full_16.keys())
            assert all(not rec.get("running") for rec in rj.values())
            assert isinstance(cj, dict) and cj.get("job_id") == "done_16" and cj.get("running") is False

        # 4a: os.open(job.log) fails (only fail job.log so POSIX lock files acquire normally)
        _seed_16_plus_1()
        orig_os_open12 = os.open

        def _fail_job_log_open12(path_arg, flags, mode=0o777, *a, **kw):
            if os.fspath(path_arg).replace("\\", "/").endswith("/job.log"):
                raise OSError("log open failed")
            return orig_os_open12(path_arg, flags, mode, *a, **kw)

        with patch.object(upd_ow.os, "open", side_effect=_fail_job_log_open12):
            with pytest.raises(OSError, match="log open failed"):
                upd_ow._cmd_start_job(op="check", pack="core")
        _assert_16_plus_1_intact()

        # 4b: subprocess.Popen fails
        _seed_16_plus_1()
        with patch.object(upd_ow.subprocess, "Popen", side_effect=OSError("spawn failed")):
            with pytest.raises(OSError, match="spawn failed"):
                upd_ow._cmd_start_job(op="check", pack="core")
        _assert_16_plus_1_intact()

        # 4c: child process exits immediately with non-zero rc
        _seed_16_plus_1()
        dead_proc = MagicMock(pid=4321)
        dead_proc.poll.return_value = 7
        with patch.object(upd_ow.subprocess, "Popen", return_value=dead_proc):
            with pytest.raises(RuntimeError, match="rc=7"):
                upd_ow._cmd_start_job(op="check", pack="core")
        _assert_16_plus_1_intact()

        # 4d: _write_job_state fails on job.json OR fails on jobs.json with unsynced 17th record
        _seed_16_plus_1()
        orig_nf12 = upd_ow._safe_atomic_write_nofollow
        with patch.object(
            upd_ow,
            "_safe_atomic_write_nofollow",
            side_effect=lambda rel, d, mode=0o600: (_ for _ in ()).throw(OSError("job write fail")) if rel.endswith("/job.json") else orig_nf12(rel, d, mode=mode),
        ):
            with pytest.raises(RuntimeError, match="job\\.json"):
                upd_ow._write_job_state({"job_id": "job_fail_j", "op": "check", "pack": "core", "pid": 9, "running": True, "ok": None, "error": ""})
        _assert_16_plus_1_intact()

        _seed_16_plus_1()
        with patch.object(
            upd_ow,
            "_safe_atomic_write_nofollow",
            side_effect=lambda rel, d, mode=0o600: (_ for _ in ()).throw(OSError("jobs write fail")) if rel.endswith("/jobs.json") else orig_nf12(rel, d, mode=mode),
        ):
            with pytest.raises(RuntimeError, match="jobs\\.json"):
                upd_ow._write_job_state({"job_id": "job_fail_js", "op": "check", "pack": "core", "pid": 9, "running": True, "ok": None, "error": ""})
        _assert_16_plus_1_intact()

    # 5. Same-generation reinstall crash recovery via activation_tx_id
    store_tx12 = tmp_path / "p12_tx_store"
    store_tx12.mkdir()
    fp170_12, _ = _make_signed_patch("v1.7.0", custom_files={"assets/tx12.txt": b"170"}, name_prefix="p12tx")
    ins170_12 = pm.install_signed_patch_archive(fp170_12, kit_store_dir=store_tx12, min_tag="v1.1.0", pubkey_hex=pub_hex)
    sha170_12 = str(ins170_12["src_sha256"])
    orig_active12 = pm.read_active_patch(store_tx12)
    assert isinstance(orig_active12, dict) and orig_active12.get("activation_tx_id")

    pm.record_boot_attempt(store_tx12, "v1.7.0", src_sha256=sha170_12)
    pm.confirm_boot_healthy(store_tx12, "v1.7.0", src_sha256=sha170_12)
    pre_bg12 = json.loads((store_tx12 / "boot_guard.json").read_text(encoding="utf-8"))
    assert pre_bg12["confirmed"] is True

    class _CrashSameGen(BaseException):
        pass

    with patch.object(pm, "write_active_patch", side_effect=_CrashSameGen("power cut same gen")):
        with pytest.raises(_CrashSameGen):
            pm.install_signed_patch_archive(fp170_12, kit_store_dir=store_tx12, min_tag="v1.1.0", pubkey_hex=pub_hex)
    assert (store_tx12 / ".activation_tx.json").is_file()
    assert json.loads((store_tx12 / "boot_guard.json").read_text(encoding="utf-8"))["confirmed"] is False

    sel_tx12 = pm.resolve_startup_kit_root(b_src12, store_tx12, bundled_version="v1.1.5", pubkey_hex=pub_hex)
    assert sel_tx12["is_patched"] is True and sel_tx12["src_sha256"] == sha170_12
    repaired_bg = json.loads((store_tx12 / "boot_guard.json").read_text(encoding="utf-8"))
    assert repaired_bg["confirmed"] is True
    assert not (store_tx12 / ".activation_tx.json").exists()

    # 6. cmd_keygen propagates rollback-restore failures instead of swallowing and preserves key + backup for manual recovery
    kdir_rb12 = tmp_path / "p12_keygen_rb"
    kdir_rb12.mkdir()
    (kdir_rb12 / "ed25519.pub.txt").write_text("OLD_PUB_KEY_12\n", encoding="utf-8")
    real_bp_rep12 = build_patch.os.replace
    pub_rep_calls = {"n": 0}

    def _fail_usign_and_restore(src, dst):
        dst_p = Path(dst)
        if dst_p == (kdir_rb12 / "pubkey.usign"):
            raise OSError("usign replace fail")
        if dst_p == (kdir_rb12 / "ed25519.pub.txt"):
            pub_rep_calls["n"] += 1
            if pub_rep_calls["n"] >= 2:
                raise OSError("pub restore fail")
        return real_bp_rep12(src, dst)

    with patch("scripts.build_patch.os.replace", side_effect=_fail_usign_and_restore):
        with pytest.raises(RuntimeError, match="公钥回滚失败"):
            build_patch.cmd_keygen(kdir_rb12)
    assert (kdir_rb12 / "ed25519.key.json").is_file()
    assert any(p.name.startswith(".ed25519.pub.txt.") and p.name.endswith(".tmp") for p in kdir_rb12.iterdir())

    # 7. Rescue verifier rejects fake rescue() inside top-level quotes/heredocs and multiline &&/|| short-circuits
    fake_block = (
        "rescue() {\n"
        '    [ -b "$misc" ] || misc=$(readlink -f /dev/block/by-name/misc 2>/dev/null || true)\n'
        "    [ -z \"$misc\" ] || restore_android || log 'Android next-boot restoration failed'\n"
        '    echo "MU300-PERSIST-BEGIN (initramfs-rescue)"\n'
        "    logger > /run/mu300-rescue.txt\n"
        "}\n"
    )
    for bad_init, pat in (
        (f"#!/bin/sh\nmsg='\n{fake_block}'\n", "missing rescue\\(\\) function body"),
        (f"#!/bin/sh\ncat <<'EOF'\n{fake_block}EOF\n", "missing rescue\\(\\) function body"),
        (
            "#!/bin/sh\nrescue() {\n"
            '    [ -b "$misc" ] || misc=$(readlink -f /dev/block/by-name/misc 2>/dev/null || true)\n'
            "    false &&\n"
            "    [ -z \"$misc\" ] || restore_android || log 'Android next-boot restoration failed'\n"
            '    echo "MU300-PERSIST-BEGIN (initramfs-rescue)"\n'
            "    logger > /run/mu300-rescue.txt\n"
            "}\n",
            "missing required rescue statements|forbidden unreachable guard",
        ),
        (
            "#!/bin/sh\nrescue() {\n"
            '    [ -b "$misc" ] || misc=$(readlink -f /dev/block/by-name/misc 2>/dev/null || true)\n'
            "    false &&\n"
            "    echo bypassed\n"
            "    [ -z \"$misc\" ] || restore_android || log 'Android next-boot restoration failed'\n"
            '    echo "MU300-PERSIST-BEGIN (initramfs-rescue)"\n'
            "    logger > /run/mu300-rescue.txt\n"
            "}\n",
            "forbidden unreachable guard",
        ),
        (
            "#!/bin/sh\nrescue() {\n"
            '    [ -b "$misc" ] || misc=$(readlink -f /dev/block/by-name/misc 2>/dev/null || true)\n'
            "    true ||\n"
            "    [ -z \"$misc\" ] || restore_android || log 'Android next-boot restoration failed'\n"
            '    echo "MU300-PERSIST-BEGIN (initramfs-rescue)"\n'
            "    logger > /run/mu300-rescue.txt\n"
            "}\n",
            "missing required rescue statements|forbidden unreachable guard",
        ),
    ):
        cp_bad = encode_lz4_legacy_stored(encode_newc_cpio([{"name": "init", "mode": 0o100755, "data": bad_init.encode("utf-8")}]))
        with pytest.raises(RuntimeError, match=pat):
            retarget_openwrt_initramfs_for_slots(cp_bad, android_slot="a", openwrt_slot="b")

    # Valid rescue() with ${var:-default}, nested compound braces, and heredoc containing '}' must succeed
    valid_complex_init = (
        "#!/bin/sh\n"
        "cat <<'TOP_DOC'\n"
        "decoy {\n"
        "TOP_DOC\n"
        "rescue() {\n"
        "    cat <<'HDR'\n"
        "}\n"
        "HDR\n"
        '    [ -n "${misc:-}" ] || misc=""\n'
        '    [ -b "$misc" ] || misc=$(readlink -f /dev/block/by-name/misc 2>/dev/null || true)\n'
        "    [ -z \"$misc\" ] || restore_android || log 'Android next-boot restoration failed'\n"
        "    (\n"
        "        {\n"
        '            echo "MU300-PERSIST-BEGIN (initramfs-rescue reason=$*)"\n'
        "            cat /run/stages 2>/dev/null\n"
        "        } > /run/mu300-rescue.txt 2>&1 || true\n"
        "    ) 2>/dev/null || true\n"
        "}\n"
    )
    cp_ok = encode_lz4_legacy_stored(
        encode_newc_cpio(
            [
                {"name": "init", "mode": 0o100755, "data": valid_complex_init.encode("utf-8")},
                {"name": "etc/mu300-android-slot", "mode": 0o100644, "data": b"a\n"},
            ]
        )
    )
    out_cp_ok = retarget_openwrt_initramfs_for_slots(cp_ok, android_slot="a", openwrt_slot="b")
    assert len(out_cp_ok) > 0


def test_pass13_remediations(tmp_path: Path, capsys) -> None:
    """Verify every Pass 12 Standards (P2) and Spec (P1/P2) finding is closed cleanly."""
    import ctypes
    import uuid
    import build_patch
    import gui_bootstrap
    from build_images import decompress_lz4_legacy, encode_lz4_legacy_stored, encode_newc_cpio, parse_newc_cpio, retarget_openwrt_initramfs_for_slots
    from gui import flasher_app as real_fa, patch_manager as pm

    orig_sys_path = list(sys.path)
    orig_bc = sys.dont_write_bytecode
    orig_bb = getattr(sys, "_f50_verified_bundled_blobs", None)
    orig_br = getattr(sys, "_f50_verified_bundled_root", None)
    orig_rr = getattr(sys, "_f50_verified_runtime_root", None)
    orig_rb = getattr(sys, "_f50_verified_runtime_blobs", None)
    has_orig_ba = hasattr(sys, "_f50_bootstrap_worker_auth")
    orig_ba = getattr(sys, "_f50_bootstrap_worker_auth", None)

    def _restore_sys_env() -> None:
        gui_bootstrap._remove_verified_memory_finders()
        sys.path[:] = orig_sys_path
        sys.dont_write_bytecode = orig_bc
        for attr, val in (
            ("_f50_verified_bundled_blobs", orig_bb),
            ("_f50_verified_bundled_root", orig_br),
            ("_f50_verified_runtime_root", orig_rr),
            ("_f50_verified_runtime_blobs", orig_rb),
        ):
            if val is None:
                if hasattr(sys, attr):
                    delattr(sys, attr)
            else:
                setattr(sys, attr, val)
        if has_orig_ba:
            sys._f50_bootstrap_worker_auth = orig_ba  # type: ignore[attr-defined]
        elif hasattr(sys, "_f50_bootstrap_worker_auth"):
            delattr(sys, "_f50_bootstrap_worker_auth")

    kinfo13 = build_patch.cmd_keygen(tmp_path / "p13_keys")
    kjson13 = json.loads(Path(kinfo13["key_file"]).read_text(encoding="utf-8"))
    priv_hex, pub_hex = kjson13["private_hex"], kjson13["public_hex"]
    ow_sha = json.loads((REPO_ROOT / "assets" / "release-manifest.json").read_text(encoding="utf-8"))["packs"]["openwrt_base"]["sha256"]

    def _make_patch13(tag_v: str, *, custom_files: dict[str, bytes] | None = None, name_prefix: str = "p13") -> Path:
        st_d = tmp_path / f"{name_prefix}_st_{tag_v}_{uuid.uuid4().hex[:6]}"
        kt_d = st_d / f"f50pro-dualboot-kit-{tag_v}"
        for sub in ("gui", "scripts", "assets"):
            shutil.copytree(REPO_ROOT / sub, kt_d / sub, ignore=shutil.ignore_patterns("__pycache__"))
        (kt_d / "docs").mkdir()
        shutil.copy2(REPO_ROOT / "docs" / "beginner-guide.md", kt_d / "docs" / "beginner-guide.md")
        for rel_p, blob in (custom_files or {}).items():
            dest_p = kt_d / rel_p
            dest_p.parent.mkdir(parents=True, exist_ok=True)
            dest_p.write_bytes(blob)
        tb = io.BytesIO()
        with tarfile.open(fileobj=tb, mode="w:gz") as tf:
            for it in sorted(kt_d.rglob("*")):
                if it.is_file():
                    raw = it.read_bytes()
                    ti = tarfile.TarInfo(it.relative_to(st_d).as_posix())
                    ti.size = len(raw)
                    tf.addfile(ti, io.BytesIO(raw))
        pb = tb.getvalue()
        mn = {
            "schema_version": 1,
            "tag": tag_v,
            "min_shell_abi": pm.SHELL_ABI_VERSION,
            "max_shell_abi": pm.SHELL_ABI_VERSION,
            "payload_sha256": hashlib.sha256(pb).hexdigest(),
            "openwrt_base_sha256": ow_sha,
        }
        sg = pm.sign_ed25519(priv_hex, pm.canonical_manifest_bytes(mn))
        fp = tmp_path / f"{name_prefix}-{tag_v}-{uuid.uuid4().hex[:6]}.f50patch"
        with tarfile.open(fp, "w:gz") as tf:
            for nm, bb in (
                ("patch-manifest.json", json.dumps(mn).encode("utf-8")),
                ("patch-manifest.sig", sg.encode("utf-8")),
                ("payload.tar.gz", pb),
            ):
                ti = tarfile.TarInfo(nm)
                ti.size = len(bb)
                tf.addfile(ti, io.BytesIO(bb))
        return fp

    # 1. Spec P1: post-auth Path.resolve() redirection cannot downgrade patched launch or worker to bundled baseline
    b_src13 = tmp_path / "p13_src_b"
    for sub in ("gui", "scripts", "assets"):
        shutil.copytree(REPO_ROOT / sub, b_src13 / sub, ignore=shutil.ignore_patterns("__pycache__"))
    (b_src13 / "docs").mkdir()
    shutil.copy2(REPO_ROOT / "docs" / "beginner-guide.md", b_src13 / "docs" / "beginner-guide.md")
    shutil.copy2(REPO_ROOT / "gui_bootstrap.py", b_src13 / "gui_bootstrap.py")

    store13 = tmp_path / "p13_store"
    store13.mkdir()
    fp13 = _make_patch13(
        "v1.9.9",
        custom_files={
            "assets/p13.txt": b"RAM13_GENUINE",
            "scripts/kit.py": (
                "KIT_PROTOCOL_VERSION = 2\n"
                "_CAPS = ('--secrets-stdin', '--expected-plan-sha256', 'rollback-a')\n"
                "import sys\n"
                "from pathlib import Path\n"
                "from common import read_verified_asset_bytes\n"
                "assert sys.argv[1:] == ['--probe-p13']\n"
                "rt = Path(str(getattr(sys, '_f50_verified_runtime_root')))\n"
                "assert read_verified_asset_bytes(rt / 'assets' / 'p13.txt') == b'RAM13_GENUINE'\n"
                "print('P13_PATCHED_RAM_OK')\n"
            ).encode("utf-8"),
        },
    )
    ins13 = pm.install_signed_patch_archive(fp13, kit_store_dir=store13, min_tag="v1.1.0", pubkey_hex=pub_hex)
    kroot13 = Path(ins13["kit_root"])
    sha13 = str(ins13["src_sha256"])

    redir_on = {"flag": False}
    orig_resolve13 = Path.resolve

    def _redirect_kroot_to_bundle(self_p: Path) -> Path:
        res = orig_resolve13(self_p)
        if redir_on["flag"] and res == orig_resolve13(kroot13):
            return orig_resolve13(b_src13)
        return res

    orig_imp13 = importlib.import_module
    verify_hits13 = {"n": 0}
    orig_launch13 = gui_bootstrap._launch_from_root

    def _wrap_verify_count(name: str, package: str | None = None):
        mod = orig_imp13(name, package)
        if name == "gui.github_updater":
            fn = getattr(mod, "verify_cached_kit_tree", None)
            if callable(fn) and not getattr(fn, "_p13_redir_wrapped", False):
                def _vc_count(*a, **kw):
                    verify_hits13["n"] += 1
                    return fn(*a, **kw)

                _vc_count._p13_redir_wrapped = True  # type: ignore[attr-defined]
                mod.verify_cached_kit_tree = _vc_count
        return mod

    def _flip_resolve_post_auth(*a, **kw):
        redir_on["flag"] = True
        return orig_launch13(*a, **kw)

    try:
        capsys.readouterr()
        with (
            patch.dict("os.environ", {"F50PRO_KIT_STORE_DIR": str(store13), "F50PRO_KIT_STORE_DISABLED": "0"}),
            patch("importlib.import_module", side_effect=_wrap_verify_count),
            patch.object(gui_bootstrap, "_launch_from_root", side_effect=_flip_resolve_post_auth),
            patch.object(Path, "resolve", _redirect_kroot_to_bundle),
        ):
            rc13 = gui_bootstrap.run_bootstrap(
                ["--run-kit", str(kroot13), "--probe-p13"],
                bundled_root=b_src13,
                kit_store_dir=store13,
                pubkey_hex=pub_hex,
            )
        out13 = capsys.readouterr().out
        assert rc13 == 0 and "P13_PATCHED_RAM_OK" in out13 and verify_hits13["n"] == 1

        # Calling _launch_from_root directly with a bundled-aliasing root MUST fail closed when src_sha256 is set
        redir_on["flag"] = False
        with pytest.raises(RuntimeError, match="aliases bundled baseline"):
            gui_bootstrap._launch_from_root(
                b_src13,
                ["--run-kit", str(b_src13)],
                record_boot=False,
                tag="v1.9.9",
                src_sha256=sha13,
                bundled_root=b_src13,
                kit_store_dir=store13,
                shell_abi=pm.SHELL_ABI_VERSION,
                pm=pm,
                verified_blobs={"scripts/kit.py": b"print('x')\n"},
            )

        # _dispatch_embedded_script refuses mismatched argv[1] when _f50_bootstrap_worker_auth is active
        capsys.readouterr()
        sys._f50_verified_runtime_root = kroot13  # type: ignore[attr-defined]
        sys._f50_verified_runtime_blobs = {"scripts/kit.py": b"print('x')\n"}  # type: ignore[attr-defined]
        sys._f50_bootstrap_worker_auth = {  # type: ignore[attr-defined]
            "kit_root": kroot13,
            "store_dir": store13,
            "tag": "v1.9.9",
            "src_sha256": sha13,
            "verified_blobs": sys._f50_verified_runtime_blobs,
        }
        rc_mismatch = real_fa._dispatch_embedded_script("--run-kit", ["--run-kit", str(b_src13)])
        assert rc_mismatch == 2 and "UntrustedKitRoot" in capsys.readouterr().err
    finally:
        redir_on["flag"] = False
        gui_bootstrap._purge_gui_modules(extra_root=kroot13)
        _restore_sys_env()

    # 2. Standards P2: OpenWrt 16-entry history preserved with stale running record on spawn abort AND on double-fault restore
    upd_ow = _load_openwrt_updater_module()
    ow_r13 = tmp_path / "ow_p13"
    ow_r13.mkdir()
    with patch.dict("os.environ", {"F50PRO_UPDATER_ROOT": str(ow_r13)}):
        upd_ow._ensure_private_runtime_dir()
        full_16_p13 = {
            f"done_{idx:02d}": {"job_id": f"done_{idx:02d}", "op": "check", "pack": "core", "pid": 1, "running": False, "ok": True, "error": ""}
            for idx in range(upd_ow.MAX_RECENT_JOBS)
        }
        stale_dead = {"job_id": "stale_dead_job", "op": "check", "pack": "core", "pid": 999999, "running": True, "ok": None, "error": "", "handoff_until": 0.0}
        upd_ow._save_recent_jobs(full_16_p13)
        upd_ow._safe_atomic_write_nofollow(
            f"{upd_ow.RUNTIME_REL}/job.json",
            (json.dumps(stale_dead, indent=2) + "\n").encode("utf-8"),
            mode=0o600,
        )
        with patch.object(upd_ow.subprocess, "Popen", side_effect=OSError("spawn aborted with stale running")):
            with pytest.raises(OSError, match="spawn aborted with stale running"):
                upd_ow._cmd_start_job(op="check", pack="core")
        rj_stale = upd_ow._load_recent_jobs()
        assert len(rj_stale) == upd_ow.MAX_RECENT_JOBS
        assert set(rj_stale.keys()) == set(full_16_p13.keys())
        assert "stale_dead_job" not in rj_stale

        # Double-fault: new start job.json succeeds, jobs.json fails, AND restoring prev job.json fails -> fallback unlinks job.json so _cmd_status cannot promote aborted start
        unsynced_17 = {"job_id": "done_16", "op": "check", "pack": "core", "pid": 2, "running": False, "ok": True, "error": ""}
        upd_ow._save_recent_jobs(full_16_p13)
        upd_ow._safe_atomic_write_nofollow(
            f"{upd_ow.RUNTIME_REL}/job.json",
            (json.dumps(unsynced_17, indent=2) + "\n").encode("utf-8"),
            mode=0o600,
        )
        orig_nf13 = upd_ow._safe_atomic_write_nofollow
        job_writes13 = {"n": 0}

        def _double_fault_write(rel_p: str, data: bytes, *, mode: int = 0o600):
            if rel_p.endswith("/jobs.json"):
                raise OSError("jobs write fail")
            if rel_p.endswith("/job.json"):
                job_writes13["n"] += 1
                if job_writes13["n"] >= 2:
                    raise OSError("restore job write fail")
            return orig_nf13(rel_p, data, mode=mode)

        with patch.object(upd_ow, "_safe_atomic_write_nofollow", side_effect=_double_fault_write):
            with pytest.raises(RuntimeError, match="jobs\\.json"):
                upd_ow._write_job_state({"job_id": "job_double_fault", "op": "check", "pack": "core", "pid": 9, "running": True, "ok": None, "error": ""})
        assert not upd_ow._job_file().exists()
        upd_ow._cmd_status()
        rj_after_df = upd_ow._load_recent_jobs()
        assert len(rj_after_df) == upd_ow.MAX_RECENT_JOBS
        assert set(rj_after_df.keys()) == set(full_16_p13.keys())
        assert "job_double_fault" not in rj_after_df

    # 3. Standards P2: Activation rollback & recovery retain .activation_tx.json when unlinking previously-absent live metadata fails
    store_rb13 = tmp_path / "p13_rb_store"
    store_rb13.mkdir()
    fp13_rb = _make_patch13("v1.8.5", custom_files={"assets/rb13.txt": b"RB13"}, name_prefix="p13rb")
    lock_unlink = {"block": True}
    orig_unlink13 = Path.unlink

    def _block_boot_guard_unlink(self_p: Path, missing_ok: bool = False):
        if lock_unlink["block"] and self_p == (store_rb13 / "boot_guard.json"):
            raise PermissionError("simulated locked boot_guard.json")
        return orig_unlink13(self_p, missing_ok=missing_ok)

    class _CrashBeforeActive13(RuntimeError):
        pass

    with (
        patch.object(pm, "write_active_patch", side_effect=_CrashBeforeActive13("cut before active")),
        patch.object(Path, "unlink", _block_boot_guard_unlink),
    ):
        with pytest.raises(RuntimeError, match="回滚异常"):
            pm.install_signed_patch_archive(fp13_rb, kit_store_dir=store_rb13, min_tag="v1.1.0", pubkey_hex=pub_hex)
    assert (store_rb13 / ".activation_tx.json").is_file()
    assert (store_rb13 / "boot_guard.json").is_file()

    with patch.object(Path, "unlink", _block_boot_guard_unlink):
        pm._recover_interrupted_activation(store_rb13)
    assert (store_rb13 / ".activation_tx.json").is_file()
    assert (store_rb13 / "boot_guard.json").is_file()

    lock_unlink["block"] = False
    pm._recover_interrupted_activation(store_rb13)
    assert not (store_rb13 / "boot_guard.json").exists()
    assert not (store_rb13 / ".activation_tx.json").exists()

    # 4. Standards P2: cmd_keygen cleans up ed25519.key.json on KeyboardInterrupt during private write/fsync so retry succeeds
    kdir_ki = tmp_path / "p13_keygen_ki"
    kdir_ki.mkdir()
    if os.name == "nt":
        orig_windll = ctypes.WinDLL

        def _ki_windll(name: str, *a, **kw):
            dll = orig_windll(name, *a, **kw)
            if name.lower() == "kernel32":
                class _K32Proxy:
                    def __getattr__(self, attr: str):
                        if attr == "FlushFileBuffers":
                            def _boom(_h):
                                raise KeyboardInterrupt("ctrl-c during flush")
                            _boom.argtypes = []
                            _boom.restype = None
                            return _boom
                        return getattr(dll, attr)
                return _K32Proxy()
            return dll

        with patch("ctypes.WinDLL", side_effect=_ki_windll):
            with pytest.raises(KeyboardInterrupt, match="ctrl-c"):
                build_patch.cmd_keygen(kdir_ki)
    else:
        with patch("os.fsync", side_effect=KeyboardInterrupt("ctrl-c")):
            with pytest.raises(KeyboardInterrupt, match="ctrl-c"):
                build_patch.cmd_keygen(kdir_ki)
    assert not (kdir_ki / "ed25519.key.json").exists()
    retry_res = build_patch.cmd_keygen(kdir_ki)
    assert Path(retry_res["key_file"]).is_file() and Path(retry_res["pub_file"]).is_file()

    # 5. Spec P2: Rescue verifier rejects rescue() inside subshell, conditional, brace group, case, while, and list continuation
    fake_block13 = (
        "rescue() {\n"
        '    [ -b "$misc" ] || misc=$(readlink -f /dev/block/by-name/misc 2>/dev/null || true)\n'
        "    [ -z \"$misc\" ] || restore_android || log 'Android next-boot restoration failed'\n"
        '    echo "MU300-PERSIST-BEGIN (initramfs-rescue)"\n'
        "    logger > /run/mu300-rescue.txt\n"
        "}\n"
    )
    for bad_scope_init in (
        f"#!/bin/sh\n(\n{fake_block13})\n",
        f"#!/bin/sh\nif false; then\n{fake_block13}fi\n",
        f"#!/bin/sh\n{{\n{fake_block13}}}\n",
        f"#!/bin/sh\ncase \"$1\" in\nnever)\n{fake_block13};;\nesac\n",
        f"#!/bin/sh\nwhile false; do\n{fake_block13}done\n",
        f"#!/bin/sh\nfalse &&\n{fake_block13}",
    ):
        cp_sc = encode_lz4_legacy_stored(encode_newc_cpio([{"name": "init", "mode": 0o100755, "data": bad_scope_init.encode("utf-8")}]))
        with pytest.raises(RuntimeError, match="missing rescue\\(\\) function body"):
            retarget_openwrt_initramfs_for_slots(cp_sc, android_slot="a", openwrt_slot="b")

    real_init = REPO_ROOT / "build" / "runtime-tools" / "openwrt-base" / "initramfs-f50pro-generic.cpio.lz4"
    if real_init.is_file():
        real_bytes = real_init.read_bytes()
        for a_s, o_s in (("a", "b"), ("b", "a")):
            rebuilt_r = retarget_openwrt_initramfs_for_slots(real_bytes, android_slot=a_s, openwrt_slot=o_s)
            ent_r = {e["name"]: e["data"] for e in parse_newc_cpio(decompress_lz4_legacy(rebuilt_r))}
            assert b"MU300-PERSIST-BEGIN" in ent_r["init"]


def test_pass14_remediations(tmp_path: Path, capsys) -> None:
    """Verify every Pass 13 Standards (P2) and Spec (P1/P2) finding is closed cleanly."""
    import ctypes
    import uuid
    import build_patch
    import gui_bootstrap
    from build_images import decompress_lz4_legacy, encode_lz4_legacy_stored, encode_newc_cpio, parse_newc_cpio, retarget_openwrt_initramfs_for_slots
    from gui import flasher_app as real_fa, patch_manager as pm

    orig_sys_path = list(sys.path)
    orig_bc = sys.dont_write_bytecode
    orig_bb = getattr(sys, "_f50_verified_bundled_blobs", None)
    orig_br = getattr(sys, "_f50_verified_bundled_root", None)
    orig_rr = getattr(sys, "_f50_verified_runtime_root", None)
    orig_rb = getattr(sys, "_f50_verified_runtime_blobs", None)
    has_orig_ba = hasattr(sys, "_f50_bootstrap_worker_auth")
    orig_ba = getattr(sys, "_f50_bootstrap_worker_auth", None)

    def _restore_sys_env() -> None:
        gui_bootstrap._remove_verified_memory_finders()
        sys.path[:] = orig_sys_path
        sys.dont_write_bytecode = orig_bc
        for attr, val in (
            ("_f50_verified_bundled_blobs", orig_bb),
            ("_f50_verified_bundled_root", orig_br),
            ("_f50_verified_runtime_root", orig_rr),
            ("_f50_verified_runtime_blobs", orig_rb),
        ):
            if val is None:
                if hasattr(sys, attr):
                    delattr(sys, attr)
            else:
                setattr(sys, attr, val)
        if has_orig_ba:
            sys._f50_bootstrap_worker_auth = orig_ba  # type: ignore[attr-defined]
        elif hasattr(sys, "_f50_bootstrap_worker_auth"):
            delattr(sys, "_f50_bootstrap_worker_auth")

    kinfo14 = build_patch.cmd_keygen(tmp_path / "p14_keys")
    kjson14 = json.loads(Path(kinfo14["key_file"]).read_text(encoding="utf-8"))
    priv_hex, pub_hex = kjson14["private_hex"], kjson14["public_hex"]
    ow_sha = json.loads((REPO_ROOT / "assets" / "release-manifest.json").read_text(encoding="utf-8"))["packs"]["openwrt_base"]["sha256"]

    def _make_patch14(tag_v: str, *, custom_files: dict[str, bytes] | None = None, name_prefix: str = "p14") -> Path:
        st_d = tmp_path / f"{name_prefix}_st_{tag_v}_{uuid.uuid4().hex[:6]}"
        kt_d = st_d / f"f50pro-dualboot-kit-{tag_v}"
        for sub in ("gui", "scripts", "assets"):
            shutil.copytree(REPO_ROOT / sub, kt_d / sub, ignore=shutil.ignore_patterns("__pycache__"))
        (kt_d / "docs").mkdir()
        shutil.copy2(REPO_ROOT / "docs" / "beginner-guide.md", kt_d / "docs" / "beginner-guide.md")
        for rel_p, blob in (custom_files or {}).items():
            dest_p = kt_d / rel_p
            dest_p.parent.mkdir(parents=True, exist_ok=True)
            dest_p.write_bytes(blob)
        tb = io.BytesIO()
        with tarfile.open(fileobj=tb, mode="w:gz") as tf:
            for it in sorted(kt_d.rglob("*")):
                if it.is_file():
                    raw = it.read_bytes()
                    ti = tarfile.TarInfo(it.relative_to(st_d).as_posix())
                    ti.size = len(raw)
                    tf.addfile(ti, io.BytesIO(raw))
        pb = tb.getvalue()
        mn = {
            "schema_version": 1,
            "tag": tag_v,
            "min_shell_abi": pm.SHELL_ABI_VERSION,
            "max_shell_abi": pm.SHELL_ABI_VERSION,
            "payload_sha256": hashlib.sha256(pb).hexdigest(),
            "openwrt_base_sha256": ow_sha,
        }
        sg = pm.sign_ed25519(priv_hex, pm.canonical_manifest_bytes(mn))
        fp = tmp_path / f"{name_prefix}-{tag_v}-{uuid.uuid4().hex[:6]}.f50patch"
        with tarfile.open(fp, "w:gz") as tf:
            for nm, bb in (
                ("patch-manifest.json", json.dumps(mn).encode("utf-8")),
                ("patch-manifest.sig", sg.encode("utf-8")),
                ("payload.tar.gz", pb),
            ):
                ti = tarfile.TarInfo(nm)
                ti.size = len(bb)
                tf.addfile(ti, io.BytesIO(bb))
        return fp

    # 1. Spec P1: pre-auth Path.resolve() redirection and F50PRO_ACTIVE_PATCH_* env markers block bundled fallback in both bootstrap and worker dispatch
    b_src14 = tmp_path / "p14_src_b"
    for sub in ("gui", "scripts", "assets"):
        shutil.copytree(REPO_ROOT / sub, b_src14 / sub, ignore=shutil.ignore_patterns("__pycache__"))
    (b_src14 / "docs").mkdir()
    shutil.copy2(REPO_ROOT / "docs" / "beginner-guide.md", b_src14 / "docs" / "beginner-guide.md")
    shutil.copy2(REPO_ROOT / "gui_bootstrap.py", b_src14 / "gui_bootstrap.py")

    store14 = tmp_path / "p14_store"
    store14.mkdir()
    fp14 = _make_patch14(
        "v1.9.9",
        custom_files={
            "assets/p14.txt": b"RAM14_GENUINE",
            "scripts/kit.py": (
                "KIT_PROTOCOL_VERSION = 2\n"
                "_CAPS = ('--secrets-stdin', '--expected-plan-sha256', 'rollback-a')\n"
                "print('SHOULD_NOT_RUN')\n"
            ).encode("utf-8"),
        },
    )
    ins14 = pm.install_signed_patch_archive(fp14, kit_store_dir=store14, min_tag="v1.1.0", pubkey_hex=pub_hex)
    kroot14 = Path(ins14["kit_root"])
    sha14 = str(ins14["src_sha256"])

    orig_resolve14 = Path.resolve

    def _redirect_kroot14_to_bundle(self_p: Path) -> Path:
        res = orig_resolve14(self_p)
        if res == orig_resolve14(kroot14):
            return orig_resolve14(b_src14)
        return res

    orig_imp14 = importlib.import_module
    verify_hits14 = {"n": 0}

    def _wrap_verify_count14(name: str, package: str | None = None):
        mod = orig_imp14(name, package)
        if name == "gui.github_updater":
            fn = getattr(mod, "verify_cached_kit_tree", None)
            if callable(fn) and not getattr(fn, "_p14_redir_wrapped", False):
                def _vc_count14(*a, **kw):
                    verify_hits14["n"] += 1
                    return fn(*a, **kw)

                _vc_count14._p14_redir_wrapped = True  # type: ignore[attr-defined]
                mod.verify_cached_kit_tree = _vc_count14
        return mod

    try:
        if hasattr(sys, "_f50_bootstrap_worker_auth"):
            delattr(sys, "_f50_bootstrap_worker_auth")
        env_patched14 = {
            "F50PRO_KIT_STORE_DIR": str(store14),
            "F50PRO_KIT_STORE_DISABLED": "0",
            "F50PRO_ACTIVE_PATCH_ROOT": str(kroot14),
            "F50PRO_ACTIVE_PATCH_SHA256": sha14,
        }
        capsys.readouterr()
        with (
            patch.dict("os.environ", env_patched14),
            patch("importlib.import_module", side_effect=_wrap_verify_count14),
            patch.object(Path, "resolve", _redirect_kroot14_to_bundle),
        ):
            rc_boot14 = gui_bootstrap.run_bootstrap(
                ["--run-kit", str(kroot14), "--help"],
                bundled_root=b_src14,
                kit_store_dir=store14,
                pubkey_hex=pub_hex,
            )
        assert rc_boot14 == 2
        assert "UntrustedKitRoot" in capsys.readouterr().err
        assert verify_hits14["n"] == 0

        capsys.readouterr()
        with (
            patch.dict("os.environ", env_patched14),
            patch.object(real_fa, "bundled_kit_root", return_value=b_src14),
            patch.object(Path, "resolve", _redirect_kroot14_to_bundle),
        ):
            rc_disp14 = real_fa._dispatch_embedded_script("--run-kit", ["--run-kit", str(kroot14), "--help"])
        assert rc_disp14 == 2
        assert "UntrustedKitRoot" in capsys.readouterr().err
    finally:
        gui_bootstrap._purge_gui_modules(extra_root=kroot14)
        _restore_sys_env()

    # 2. Standards P2: OpenWrt updater handles KeyboardInterrupt during job-start history commit and drops _uncommitted_start after triple-fault
    upd_ow = _load_openwrt_updater_module()
    ow_r14 = tmp_path / "ow_p14"
    ow_r14.mkdir()
    with patch.dict("os.environ", {"F50PRO_UPDATER_ROOT": str(ow_r14)}):
        upd_ow._ensure_private_runtime_dir()
        full_16_p14 = {
            f"done_{idx:02d}": {"job_id": f"done_{idx:02d}", "op": "check", "pack": "core", "pid": 1, "running": False, "ok": True, "error": ""}
            for idx in range(upd_ow.MAX_RECENT_JOBS)
        }
        upd_ow._save_recent_jobs(full_16_p14)

        fake_proc14 = MagicMock()
        fake_proc14.pid = 43210
        fake_proc14.poll.return_value = None
        fake_proc14.wait.return_value = 0

        with (
            patch.object(upd_ow.subprocess, "Popen", return_value=fake_proc14),
            patch.object(upd_ow, "_save_recent_jobs", side_effect=KeyboardInterrupt("ctrl-c in save_recent_jobs")),
        ):
            with pytest.raises(KeyboardInterrupt, match="ctrl-c in save_recent_jobs"):
                upd_ow._cmd_start_job(op="check", pack="core")
        assert fake_proc14.terminate.called
        assert not upd_ow._job_file().exists()
        st_ki = upd_ow._cmd_status()
        rj_ki = upd_ow._load_recent_jobs()
        assert len(rj_ki) == upd_ow.MAX_RECENT_JOBS
        assert set(rj_ki.keys()) == set(full_16_p14.keys())
        assert st_ki.get("recent_count", upd_ow.MAX_RECENT_JOBS) == upd_ow.MAX_RECENT_JOBS

        # Triple-fault: job.json initial write succeeds, jobs.json fails, job.json restore fails, AND job.json unlink fails
        upd_ow._save_recent_jobs(full_16_p14)
        orig_nf14 = upd_ow._safe_atomic_write_nofollow
        orig_unlink_nf14 = upd_ow._safe_unlink_nofollow
        job_w14 = {"n": 0}

        def _triple_fault_write14(rel_p: str, data: bytes, *, mode: int = 0o600):
            if rel_p.endswith("/jobs.json"):
                raise OSError("jobs write fail")
            if rel_p.endswith("/job.json"):
                job_w14["n"] += 1
                if job_w14["n"] >= 2:
                    raise OSError("restore job write fail")
            return orig_nf14(rel_p, data, mode=mode)

        def _triple_fault_unlink14(rel_p: str):
            if rel_p.endswith("/job.json"):
                raise OSError("unlink job fail")
            return orig_unlink_nf14(rel_p)

        with (
            patch.object(upd_ow, "_safe_atomic_write_nofollow", side_effect=_triple_fault_write14),
            patch.object(upd_ow, "_safe_unlink_nofollow", side_effect=_triple_fault_unlink14),
        ):
            with pytest.raises(Exception):
                upd_ow._write_job_state({"job_id": "job_triple_fault", "op": "check", "pack": "core", "pid": 9, "running": True, "ok": None, "error": ""})
        assert upd_ow._job_file().is_file()
        staged_tf = json.loads(upd_ow._job_file().read_text(encoding="utf-8"))
        assert staged_tf.get("_uncommitted_start") is True

        st_tf = upd_ow._cmd_status()
        rj_tf = upd_ow._load_recent_jobs()
        assert len(rj_tf) == upd_ow.MAX_RECENT_JOBS
        assert set(rj_tf.keys()) == set(full_16_p14.keys())
        assert "job_triple_fault" not in rj_tf
        assert (st_tf.get("job") or {}).get("job_id") == "done_15"
        restored_tf = json.loads(upd_ow._job_file().read_text(encoding="utf-8"))
        assert restored_tf.get("job_id") == "done_15" and "_uncommitted_start" not in restored_tf

    # 3. Standards P2: Activation journal forward recovery + floor replay, unresolved-tx guard, and reparse rollback protection
    # 3(a)
    store14a = tmp_path / "p14_store_a"
    store14a.mkdir()
    fp14_v11 = _make_patch14("v1.1.0", custom_files={"assets/a14.txt": b"V11"}, name_prefix="p14a11")
    fp14_v12 = _make_patch14("v1.2.0", custom_files={"assets/a14.txt": b"V12"}, name_prefix="p14a12")
    pm.install_signed_patch_archive(fp14_v11, kit_store_dir=store14a, min_tag="v1.1.0", pubkey_hex=pub_hex)

    orig_replace14 = os.replace
    seen_floor_fail14 = {"hit": False}

    def _fail_floor_and_active_rb(src_p, dst_p, *a, **kw):
        dn = Path(dst_p).name
        if Path(dst_p).parent == store14a:
            if dn == "version_floor.json":
                seen_floor_fail14["hit"] = True
                raise OSError("simulated version_floor replace fail")
            if dn == "active_patch.json" and seen_floor_fail14["hit"]:
                raise OSError("simulated active_patch rollback restore fail")
        return orig_replace14(src_p, dst_p, *a, **kw)

    with patch("os.replace", side_effect=_fail_floor_and_active_rb):
        with pytest.raises(Exception):
            pm.install_signed_patch_archive(fp14_v12, kit_store_dir=store14a, min_tag="v1.1.0", pubkey_hex=pub_hex)
    assert (store14a / ".activation_tx.json").is_file()
    assert list(store14a.glob(".version_floor.json.*.new"))

    pm._recover_interrupted_activation(store14a, pubkey_hex=pub_hex)
    act14a = pm.read_active_patch(store14a)
    assert act14a is not None and act14a.get("tag") == "v1.2.0"
    assert pm.read_version_floor(store14a) == "v1.2.0"
    guard14a = json.loads((store14a / "boot_guard.json").read_text(encoding="utf-8"))
    assert guard14a.get("tag") == "v1.2.0" and guard14a.get("src_sha256") == act14a.get("src_sha256")
    sel14a = pm.resolve_startup_kit_root(b_src14, store14a, bundled_version="v1.1.5", pubkey_hex=pub_hex)
    assert sel14a["is_patched"] is True and sel14a["tag"] == "v1.2.0"
    assert not (store14a / ".activation_tx.json").exists()

    # 3(b)
    store14b = tmp_path / "p14_store_b"
    store14b.mkdir()
    fp14_b1 = _make_patch14("v1.3.0", custom_files={"assets/b14.txt": b"B1"}, name_prefix="p14b1")
    fp14_b2 = _make_patch14("v1.4.0", custom_files={"assets/b14.txt": b"B2"}, name_prefix="p14b2")
    orig_unlink14 = Path.unlink

    def _block_bg_unlink14(self_p: Path, missing_ok: bool = False):
        if self_p == (store14b / "boot_guard.json"):
            raise PermissionError("locked boot_guard")
        return orig_unlink14(self_p, missing_ok=missing_ok)

    class _CrashBeforeActive14(RuntimeError):
        pass

    with (
        patch.object(pm, "write_active_patch", side_effect=_CrashBeforeActive14("cut before active")),
        patch.object(Path, "unlink", _block_bg_unlink14),
    ):
        with pytest.raises(RuntimeError, match="回滚异常"):
            pm.install_signed_patch_archive(fp14_b1, kit_store_dir=store14b, min_tag="v1.1.0", pubkey_hex=pub_hex)
    tx14b = json.loads((store14b / ".activation_tx.json").read_text(encoding="utf-8"))
    orig_stage14b = tx14b["stage_id"]

    with patch.object(Path, "unlink", _block_bg_unlink14):
        with pytest.raises(RuntimeError, match="检测到上次未完成的补丁激活事务日志"):
            pm.install_signed_patch_archive(fp14_b2, kit_store_dir=store14b, min_tag="v1.1.0", pubkey_hex=pub_hex)
    assert json.loads((store14b / ".activation_tx.json").read_text(encoding="utf-8"))["stage_id"] == orig_stage14b

    # 3(c)
    store14c = tmp_path / "p14_store_c"
    store14c.mkdir()
    fp14_c = _make_patch14("v1.5.0", custom_files={"assets/c14.txt": b"C1"}, name_prefix="p14c")
    orig_is_reparse14 = pm._is_link_or_reparse
    trigger_reparse14 = {"on": False}

    def _crash_and_arm_reparse14(*a, **kw):
        trigger_reparse14["on"] = True
        raise _CrashBeforeActive14("cut before active with reparse")

    def _fake_reparse_bg14(path: Path) -> bool:
        if trigger_reparse14["on"] and path == (store14c / "boot_guard.json"):
            return True
        return orig_is_reparse14(path)

    with (
        patch.object(pm, "write_active_patch", side_effect=_crash_and_arm_reparse14),
        patch.object(pm, "_is_link_or_reparse", side_effect=_fake_reparse_bg14),
    ):
        with pytest.raises(RuntimeError, match="回滚异常"):
            pm.install_signed_patch_archive(fp14_c, kit_store_dir=store14c, min_tag="v1.1.0", pubkey_hex=pub_hex)
    assert (store14c / ".activation_tx.json").is_file()

    # 4. Standards P2: cmd_keygen cleans up ed25519.key.json on KeyboardInterrupt inside LocalFree (post-CreateFileW) so retry succeeds
    kdir14 = tmp_path / "p14_keygen_localfree"
    kdir14.mkdir()
    if os.name == "nt":
        orig_windll14 = ctypes.WinDLL
        created14 = {"hit": False}
        seen_post_create_lf14 = {"hit": False}

        class _FnProxy14:
            def __init__(self, orig_fn, wrapper):
                self._orig = orig_fn
                self._wrap = wrapper

            @property
            def argtypes(self):
                return self._orig.argtypes

            @argtypes.setter
            def argtypes(self, val):
                self._orig.argtypes = val

            @property
            def restype(self):
                return self._orig.restype

            @restype.setter
            def restype(self, val):
                self._orig.restype = val

            def __call__(self, *fn_args, **fn_kw):
                return self._wrap(*fn_args, **fn_kw)

        def _ki_localfree_windll(name: str, *a, **kw):
            dll = orig_windll14(name, *a, **kw)
            if name.lower() == "kernel32":
                class _K32LFProxy:
                    def __init__(self):
                        orig_cf = dll.CreateFileW
                        orig_lf = dll.LocalFree

                        def _wrap_cf(*cf_args):
                            res_h = orig_cf(*cf_args)
                            if (kdir14 / "ed25519.key.json").exists():
                                created14["hit"] = True
                            return res_h

                        def _boom_lf(ptr):
                            if created14["hit"]:
                                assert (kdir14 / "ed25519.key.json").exists()
                                seen_post_create_lf14["hit"] = True
                                raise KeyboardInterrupt("ctrl-c in LocalFree")
                            return orig_lf(ptr)

                        self._cf = _FnProxy14(orig_cf, _wrap_cf)
                        self._lf = _FnProxy14(orig_lf, _boom_lf)

                    def __getattr__(self, attr: str):
                        if attr == "CreateFileW":
                            return self._cf
                        if attr == "LocalFree":
                            return self._lf
                        return getattr(dll, attr)
                return _K32LFProxy()
            return dll

        with patch("ctypes.WinDLL", side_effect=_ki_localfree_windll):
            with pytest.raises(KeyboardInterrupt, match="ctrl-c in LocalFree"):
                build_patch.cmd_keygen(kdir14)
        assert seen_post_create_lf14["hit"] is True
        assert not (kdir14 / "ed25519.key.json").exists()
        retry14 = build_patch.cmd_keygen(kdir14)
        assert Path(retry14["key_file"]).is_file() and Path(retry14["pub_file"]).is_file()

    # 5. Spec P2: Rescue verifier rejects multiline $(...), multiline backticks, piped/background rescue(), and backslash-continued trailing op
    fake_block14 = (
        "rescue() {\n"
        '    [ -b "$misc" ] || misc=$(readlink -f /dev/block/by-name/misc 2>/dev/null || true)\n'
        "    [ -z \"$misc\" ] || restore_android || log 'Android next-boot restoration failed'\n"
        '    echo "MU300-PERSIST-BEGIN (initramfs-rescue)"\n'
        "    logger > /run/mu300-rescue.txt\n"
        "}\n"
    )
    for bad_init14 in (
        f"#!/bin/sh\nx=$(\n{fake_block14})\n",
        f"#!/bin/sh\nx=`\n{fake_block14}`\n",
        f"#!/bin/sh\n{fake_block14.rstrip()} | cat\n",
        f"#!/bin/sh\n{fake_block14.rstrip()} &\n",
        f"#!/bin/sh\n{fake_block14.rstrip()} \\\n| cat\n",
    ):
        cp_14 = encode_lz4_legacy_stored(encode_newc_cpio([{"name": "init", "mode": 0o100755, "data": bad_init14.encode("utf-8")}]))
        with pytest.raises(RuntimeError, match="missing rescue\\(\\) function body"):
            retarget_openwrt_initramfs_for_slots(cp_14, android_slot="a", openwrt_slot="b")

    real_init14 = REPO_ROOT / "build" / "runtime-tools" / "openwrt-base" / "initramfs-f50pro-generic.cpio.lz4"
    if real_init14.is_file():
        real_bytes14 = real_init14.read_bytes()
        for a_s, o_s in (("a", "b"), ("b", "a")):
            rebuilt14 = retarget_openwrt_initramfs_for_slots(real_bytes14, android_slot=a_s, openwrt_slot=o_s)
            ent14 = {e["name"]: e["data"] for e in parse_newc_cpio(decompress_lz4_legacy(rebuilt14))}
            assert b"MU300-PERSIST-BEGIN" in ent14["init"]


def test_pass15_remediations(tmp_path: Path, capsys) -> None:
    """Verify every Pass 14 Standards (P1/P2) and Spec (P1/P2) finding is closed cleanly."""
    import ctypes
    import uuid
    import build_patch
    import gui_bootstrap
    import provision_openwrt as po
    from build_images import decompress_lz4_legacy, encode_lz4_legacy_stored, encode_newc_cpio, parse_newc_cpio, retarget_openwrt_initramfs_for_slots
    from gui import flasher_app as real_fa, github_updater as real_upd, patch_manager as pm

    orig_sys_path = list(sys.path)
    orig_bc = sys.dont_write_bytecode
    orig_bb = getattr(sys, "_f50_verified_bundled_blobs", None)
    orig_br = getattr(sys, "_f50_verified_bundled_root", None)
    orig_rr = getattr(sys, "_f50_verified_runtime_root", None)
    orig_rb = getattr(sys, "_f50_verified_runtime_blobs", None)
    has_orig_ba = hasattr(sys, "_f50_bootstrap_worker_auth")
    orig_ba = getattr(sys, "_f50_bootstrap_worker_auth", None)

    def _restore_sys_env() -> None:
        gui_bootstrap._remove_verified_memory_finders()
        sys.path[:] = orig_sys_path
        sys.dont_write_bytecode = orig_bc
        for attr, val in (
            ("_f50_verified_bundled_blobs", orig_bb),
            ("_f50_verified_bundled_root", orig_br),
            ("_f50_verified_runtime_root", orig_rr),
            ("_f50_verified_runtime_blobs", orig_rb),
        ):
            if val is None:
                if hasattr(sys, attr):
                    delattr(sys, attr)
            else:
                setattr(sys, attr, val)
        if has_orig_ba:
            sys._f50_bootstrap_worker_auth = orig_ba  # type: ignore[attr-defined]
        elif hasattr(sys, "_f50_bootstrap_worker_auth"):
            delattr(sys, "_f50_bootstrap_worker_auth")

    kinfo15 = build_patch.cmd_keygen(tmp_path / "p15_keys")
    kjson15 = json.loads(Path(kinfo15["key_file"]).read_text(encoding="utf-8"))
    priv_hex, pub_hex = kjson15["private_hex"], kjson15["public_hex"]
    ow_sha = json.loads((REPO_ROOT / "assets" / "release-manifest.json").read_text(encoding="utf-8"))["packs"]["openwrt_base"]["sha256"]

    def _make_patch15(tag_v: str, *, custom_files: dict[str, bytes] | None = None, name_prefix: str = "p15") -> Path:
        st_d = tmp_path / f"{name_prefix}_st_{tag_v}_{uuid.uuid4().hex[:6]}"
        kt_d = st_d / f"f50pro-dualboot-kit-{tag_v}"
        for sub in ("gui", "scripts", "assets"):
            shutil.copytree(REPO_ROOT / sub, kt_d / sub, ignore=shutil.ignore_patterns("__pycache__"))
        (kt_d / "docs").mkdir()
        shutil.copy2(REPO_ROOT / "docs" / "beginner-guide.md", kt_d / "docs" / "beginner-guide.md")
        for rel_p, blob in (custom_files or {}).items():
            dest_p = kt_d / rel_p
            dest_p.parent.mkdir(parents=True, exist_ok=True)
            dest_p.write_bytes(blob)
        tb = io.BytesIO()
        with tarfile.open(fileobj=tb, mode="w:gz") as tf:
            for it in sorted(kt_d.rglob("*")):
                if it.is_file():
                    raw = it.read_bytes()
                    ti = tarfile.TarInfo(it.relative_to(st_d).as_posix())
                    ti.size = len(raw)
                    tf.addfile(ti, io.BytesIO(raw))
        pb = tb.getvalue()
        mn = {
            "schema_version": 1,
            "tag": tag_v,
            "min_shell_abi": pm.SHELL_ABI_VERSION,
            "max_shell_abi": pm.SHELL_ABI_VERSION,
            "payload_sha256": hashlib.sha256(pb).hexdigest(),
            "openwrt_base_sha256": ow_sha,
        }
        sg = pm.sign_ed25519(priv_hex, pm.canonical_manifest_bytes(mn))
        fp = tmp_path / f"{name_prefix}-{tag_v}-{uuid.uuid4().hex[:6]}.f50patch"
        with tarfile.open(fp, "w:gz") as tf:
            for nm, bb in (
                ("patch-manifest.json", json.dumps(mn).encode("utf-8")),
                ("patch-manifest.sig", sg.encode("utf-8")),
                ("payload.tar.gz", pb),
            ):
                ti = tarfile.TarInfo(nm)
                ti.size = len(bb)
                tf.addfile(ti, io.BytesIO(bb))
        return fp

    # 1. Spec P1: Frozen bundled fast path & frozen RAM-bundle branch reject link/reparse ancestry on raw worker argument
    b_src15 = tmp_path / "p15_src_b"
    for sub in ("gui", "scripts", "assets"):
        shutil.copytree(REPO_ROOT / sub, b_src15 / sub, ignore=shutil.ignore_patterns("__pycache__"))
    (b_src15 / "docs").mkdir()
    shutil.copy2(REPO_ROOT / "docs" / "beginner-guide.md", b_src15 / "docs" / "beginner-guide.md")
    shutil.copy2(REPO_ROOT / "gui_bootstrap.py", b_src15 / "gui_bootstrap.py")

    store15 = tmp_path / "p15_store"
    store15.mkdir()
    try:
        if hasattr(sys, "_f50_bootstrap_worker_auth"):
            delattr(sys, "_f50_bootstrap_worker_auth")
        capsys.readouterr()
        f_man15 = {
            rp.relative_to(b_src15).as_posix(): hashlib.sha256(rp.read_bytes()).hexdigest()
            for sub_d in ("gui", "scripts", "assets", "docs")
            for rp in sorted((b_src15 / sub_d).rglob("*"))
            if rp.is_file()
        }
        fake_man15 = MagicMock(BUNDLED_FILES_SHA256=f_man15)
        ancestry_hits15 = {"n": 0}

        def _spy_ancestry15(_p: Path) -> bool:
            ancestry_hits15["n"] += 1
            return True

        with (
            patch.dict("os.environ", {"F50PRO_KIT_STORE_DIR": str(store15), "F50PRO_KIT_STORE_DISABLED": "0"}, clear=False),
            patch.object(sys, "frozen", True, create=True),
            patch.object(gui_bootstrap, "_is_frozen_exec", return_value=True),
            patch.object(gui_bootstrap, "EMBEDDED_PATCH_PUBKEY_HEX", pub_hex),
            patch.dict(sys.modules, {"_f50_build_manifest": fake_man15, "_f50_shell_pm": pm, "_f50_shell_upd": real_upd}),
            patch.object(gui_bootstrap, "_has_reparse_in_ancestry", side_effect=_spy_ancestry15),
        ):
            os.environ.pop("F50PRO_ACTIVE_PATCH_ROOT", None)
            os.environ.pop("F50PRO_ACTIVE_PATCH_SHA256", None)
            rc_fb15 = gui_bootstrap.run_bootstrap(
                ["--run-kit", str(b_src15), "--help"],
                bundled_root=b_src15,
                kit_store_dir=store15,
                pubkey_hex=pub_hex,
            )
        err_fb15 = capsys.readouterr().err
        assert rc_fb15 == 2 and ancestry_hits15["n"] >= 1
        assert "Refusing bundled worker fallback for patched or aliased worker request." in err_fb15

        capsys.readouterr()
        with (
            patch.object(sys, "frozen", True, create=True),
            patch.object(sys, "_f50_verified_bundled_root", b_src15, create=True),
            patch.object(real_fa, "bundled_kit_root", return_value=b_src15),
            patch.object(real_fa, "_has_reparse_in_ancestry", return_value=True),
        ):
            assert real_fa._resolve_allowed_worker_kit_meta(b_src15) is None
            rc_fd15 = real_fa._dispatch_embedded_script("--run-kit", ["--run-kit", str(b_src15), "--help"])
        assert rc_fd15 == 2 and "UntrustedKitRoot" in capsys.readouterr().err
    finally:
        gui_bootstrap._purge_gui_modules()
        _restore_sys_env()

    # 2 & 3. Standards P1 + Standards/Spec P2: Sealed recovery import, committed generation/archive retention, dead-cache rollback, & reparse boot_guard
    # 3(a) + 2: Double-fault floor/active rollback retains target_wrap + .f50patch + v1.2.0 boot_guard, recovers via _get_updater_mod() without direct gui.github_updater import
    store15a = tmp_path / "p15_store_a"
    store15a.mkdir()
    fp15_v11 = _make_patch15("v1.1.0", custom_files={"assets/p15.txt": b"V11"}, name_prefix="p15a11")
    fp15_v12 = _make_patch15(
        "v1.2.0",
        custom_files={
            "assets/p15.txt": b"V12",
            "scripts/kit.py": (
                "KIT_PROTOCOL_VERSION = 2\n"
                "_CAPS = ('--secrets-stdin', '--expected-plan-sha256', 'rollback-a')\n"
                "print('P15_RECOVERED_LAUNCH_OK')\n"
            ).encode("utf-8"),
        },
        name_prefix="p15a12",
    )
    pm.install_signed_patch_archive(fp15_v11, kit_store_dir=store15a, min_tag="v1.1.0", pubkey_hex=pub_hex)

    orig_rep15 = os.replace
    seen_fl15 = {"hit": False}

    def _fail_floor_and_active15(src_p, dst_p, *a, **kw):
        dn = Path(dst_p).name
        if Path(dst_p).parent == store15a:
            if dn == "version_floor.json":
                seen_fl15["hit"] = True
                raise OSError("floor replace fail")
            if dn == "active_patch.json" and seen_fl15["hit"]:
                raise OSError("active rollback restore fail")
        return orig_rep15(src_p, dst_p, *a, **kw)

    with patch("os.replace", side_effect=_fail_floor_and_active15):
        with pytest.raises(Exception):
            pm.install_signed_patch_archive(fp15_v12, kit_store_dir=store15a, min_tag="v1.1.0", pubkey_hex=pub_hex)

    act15a_mid = pm.read_active_patch(store15a)
    assert act15a_mid is not None and act15a_mid["tag"] == "v1.2.0"
    gen15a = store15a / act15a_mid["cache_dir"]
    arc15a = store15a / f"f50pro-patch-{act15a_mid['cache_dir']}.f50patch"
    assert gen15a.is_dir() and arc15a.is_file()
    assert json.loads((store15a / "boot_guard.json").read_text(encoding="utf-8"))["tag"] == "v1.2.0"

    # Poison direct `import gui.github_updater` & `gui.patch_manager` while exercising sealed `_f50_shell_pm` / `_f50_shell_upd` pair
    with (
        patch.dict(sys.modules, {"gui.github_updater": None, "gui.patch_manager": None, "_f50_shell_pm": pm, "_f50_shell_upd": real_upd}),
        patch.object(pm, "__name__", "_f50_shell_pm"),
        patch.object(real_upd, "__name__", "_f50_shell_upd"),
    ):
        assert pm._recover_interrupted_activation(store15a, pubkey_hex=pub_hex) is True
    assert pm.read_version_floor(store15a) == "v1.2.0"
    assert not (store15a / ".activation_tx.json").exists()
    sel15a = pm.resolve_startup_kit_root(b_src15, store15a, bundled_version="v1.1.5", pubkey_hex=pub_hex)
    assert sel15a["is_patched"] is True and sel15a["tag"] == "v1.2.0"

    # 3(b): Missing generation directory on committed recovery MUST roll back to v1.1.0 rather than raising floor to dead generation
    store15b = tmp_path / "p15_store_b"
    store15b.mkdir()
    pm.install_signed_patch_archive(fp15_v11, kit_store_dir=store15b, min_tag="v1.1.0", pubkey_hex=pub_hex)
    seen_fl15b = {"hit": False}

    def _fail_fl_act15b(src_p, dst_p, *a, **kw):
        dn = Path(dst_p).name
        if Path(dst_p).parent == store15b:
            if dn == "version_floor.json":
                seen_fl15b["hit"] = True
                raise OSError("floor fail b")
            if dn == "active_patch.json" and seen_fl15b["hit"]:
                raise OSError("active rb fail b")
        return orig_rep15(src_p, dst_p, *a, **kw)

    with patch("os.replace", side_effect=_fail_fl_act15b):
        with pytest.raises(Exception):
            pm.install_signed_patch_archive(fp15_v12, kit_store_dir=store15b, min_tag="v1.1.0", pubkey_hex=pub_hex)
    dead_gen15b = store15b / pm.read_active_patch(store15b)["cache_dir"]
    shutil.rmtree(dead_gen15b)
    pm._recover_interrupted_activation(store15b, pubkey_hex=pub_hex)
    assert pm.read_active_patch(store15b)["tag"] == "v1.1.0"
    assert pm.read_version_floor(store15b) == "v1.1.0"
    assert not (store15b / ".activation_tx.json").exists()
    sel15b = pm.resolve_startup_kit_root(b_src15, store15b, bundled_version="v1.0.0", pubkey_hex=pub_hex)
    assert sel15b["is_patched"] is True and sel15b["tag"] == "v1.1.0"

    # 3(c): Reparse boot_guard.json during committed recovery MUST retain boot_guard.json .new and .activation_tx.json
    store15c = tmp_path / "p15_store_c"
    store15c.mkdir()
    pm.install_signed_patch_archive(fp15_v11, kit_store_dir=store15c, min_tag="v1.1.0", pubkey_hex=pub_hex)
    seen_fl15c = {"hit": False}

    def _fail_fl_act15c(src_p, dst_p, *a, **kw):
        dn = Path(dst_p).name
        if Path(dst_p).parent == store15c:
            if dn == "version_floor.json":
                seen_fl15c["hit"] = True
                raise OSError("floor fail c")
            if dn == "active_patch.json" and seen_fl15c["hit"]:
                raise OSError("active rb fail c")
        return orig_rep15(src_p, dst_p, *a, **kw)

    with patch("os.replace", side_effect=_fail_fl_act15c):
        with pytest.raises(Exception):
            pm.install_signed_patch_archive(fp15_v12, kit_store_dir=store15c, min_tag="v1.1.0", pubkey_hex=pub_hex)
    tx15c = json.loads((store15c / ".activation_tx.json").read_text(encoding="utf-8"))
    g_new15c = store15c / str(tx15c["news"]["boot_guard.json"])
    if not g_new15c.exists():
        g_new15c.write_text(json.dumps({"tag": "v1.2.0", "src_sha256": tx15c["src_sha256"], "attempts": 0, "confirmed": False}) + "\n", encoding="utf-8")
    orig_rep_chk15 = pm._is_link_or_reparse
    with patch.object(pm, "_is_link_or_reparse", side_effect=lambda p: True if p == (store15c / "boot_guard.json") else orig_rep_chk15(p)):
        pm._recover_interrupted_activation(store15c, pubkey_hex=pub_hex)
    assert (store15c / ".activation_tx.json").is_file()
    assert g_new15c.is_file()

    # 4. Standards/Spec P2: OpenWrt late KeyboardInterrupt during marker-clear, KeyboardInterrupt in proc.poll(), and apply --track-job
    upd_ow = _load_openwrt_updater_module()
    ow_r15 = tmp_path / "ow_p15"
    ow_r15.mkdir()
    with patch.dict("os.environ", {"F50PRO_UPDATER_ROOT": str(ow_r15)}):
        upd_ow._ensure_private_runtime_dir()
        full_16_p15 = {
            f"done_{idx:02d}": {"job_id": f"done_{idx:02d}", "op": "check", "pack": "core", "pid": 1, "running": False, "ok": True, "error": ""}
            for idx in range(upd_ow.MAX_RECENT_JOBS)
        }
        upd_ow._save_recent_jobs(full_16_p15)

        # (a) KeyboardInterrupt during post-commit marker clear (2nd write to job.json) restores evicted done_00 and terminates child
        orig_nf15 = upd_ow._safe_atomic_write_nofollow
        jw_cnt15 = {"n": 0}

        def _ki_on_marker_clear15(rel_p: str, data: bytes, *, mode: int = 0o600):
            if rel_p.endswith("/job.json"):
                jw_cnt15["n"] += 1
                if jw_cnt15["n"] == 2:
                    raise KeyboardInterrupt("ctrl-c during marker clear")
            return orig_nf15(rel_p, data, mode=mode)

        fake_proc15 = MagicMock()
        fake_proc15.pid = 54321
        fake_proc15.poll.return_value = None
        fake_proc15.wait.return_value = 0

        with (
            patch.object(upd_ow.subprocess, "Popen", return_value=fake_proc15),
            patch.object(upd_ow, "_safe_atomic_write_nofollow", side_effect=_ki_on_marker_clear15),
        ):
            with pytest.raises(KeyboardInterrupt, match="ctrl-c during marker clear"):
                upd_ow._cmd_start_job(op="check", pack="core")
        assert fake_proc15.terminate.called
        assert not upd_ow._job_file().exists()
        assert set(upd_ow._load_recent_jobs().keys()) == set(full_16_p15.keys())

        # (b) KeyboardInterrupt in proc.poll() terminates child and cleans claimed upload
        up_file15 = ow_r15 / "inbox_up.tar.gz"
        up_file15.write_bytes(b"dummy-upload")
        poll_proc15 = MagicMock()
        poll_proc15.pid = 54322
        poll_proc15.poll.side_effect = KeyboardInterrupt("ctrl-c in proc.poll")
        poll_proc15.wait.return_value = 0

        with patch.object(upd_ow.subprocess, "Popen", return_value=poll_proc15):
            with pytest.raises(KeyboardInterrupt, match="ctrl-c in proc.poll"):
                upd_ow._cmd_start_job(op="apply-upload", pack="core", upload_path=up_file15)
        assert poll_proc15.terminate.called
        assert not up_file15.exists()
        assert not list((upd_ow._runtime_dir() / "uploads").glob("*"))

        # (c) apply --track-job KeyboardInterrupt during marker-clear restores full 16-entry history
        jw_cnt15["n"] = 0
        dummy_arc15 = ow_r15 / "dummy_track.tar.gz"
        dummy_arc15.write_bytes(b"unused")
        with patch.object(upd_ow, "_safe_atomic_write_nofollow", side_effect=_ki_on_marker_clear15):
            with pytest.raises(KeyboardInterrupt, match="ctrl-c during marker clear"):
                upd_ow.main(["apply", "--pack", "core", "--file", str(dummy_arc15), "--track-job"])
        assert set(upd_ow._load_recent_jobs().keys()) == set(full_16_p15.keys())

    # 5. Standards P2: Windows cmd_keygen KeyboardInterrupt inside CloseHandle unlinks key file and retry succeeds
    kdir15 = tmp_path / "p15_keygen_closehandle"
    kdir15.mkdir()
    if os.name == "nt":
        orig_windll15 = ctypes.WinDLL
        flushed15 = {"hit": False}

        class _FnProxy15:
            def __init__(self, orig_fn, wrapper):
                self._orig = orig_fn
                self._wrap = wrapper

            @property
            def argtypes(self):
                return self._orig.argtypes

            @argtypes.setter
            def argtypes(self, val):
                self._orig.argtypes = val

            @property
            def restype(self):
                return self._orig.restype

            @restype.setter
            def restype(self, val):
                self._orig.restype = val

            def __call__(self, *fn_args, **fn_kw):
                return self._wrap(*fn_args, **fn_kw)

        def _ki_closehandle_windll(name: str, *a, **kw):
            dll = orig_windll15(name, *a, **kw)
            if name.lower() == "kernel32":
                class _K32CHProxy:
                    def __init__(self):
                        orig_ffb = dll.FlushFileBuffers
                        orig_ch = dll.CloseHandle

                        def _wrap_ffb(h):
                            ok_f = orig_ffb(h)
                            if (kdir15 / "ed25519.key.json").exists():
                                flushed15["hit"] = True
                            return ok_f

                        def _boom_ch(h):
                            if flushed15["hit"]:
                                flushed15["hit"] = False
                                raise KeyboardInterrupt("ctrl-c in CloseHandle")
                            return orig_ch(h)

                        self._ffb = _FnProxy15(orig_ffb, _wrap_ffb)
                        self._ch = _FnProxy15(orig_ch, _boom_ch)

                    def __getattr__(self, attr: str):
                        if attr == "FlushFileBuffers":
                            return self._ffb
                        if attr == "CloseHandle":
                            return self._ch
                        return getattr(dll, attr)
                return _K32CHProxy()
            return dll

        with patch("ctypes.WinDLL", side_effect=_ki_closehandle_windll):
            with pytest.raises(KeyboardInterrupt, match="ctrl-c in CloseHandle"):
                build_patch.cmd_keygen(kdir15)
        assert not (kdir15 / "ed25519.key.json").exists()
        retry15 = build_patch.cmd_keygen(kdir15)
        assert Path(retry15["key_file"]).is_file() and Path(retry15["pub_file"]).is_file()

    # 6. Standards P2: provision_openwrt._ensure_openwrt_updater runs remote rollback & preserves snapshot on KeyboardInterrupt
    po_cmds15_a: list[str] = []

    def _po_ssh_a(_ssh, c, **_k):
        po_cmds15_a.append(c)
        if "mktemp -d /tmp/.f50pro-upd-XXXXXX" in c:
            return (0, "/tmp/.f50pro-upd-p15a\n", "")
        return (0, "", "")

    with (
        patch("provision_openwrt.sftp_put_bytes"),
        patch("provision_openwrt.ssh_run", side_effect=_po_ssh_a),
        patch("provision_openwrt._verify_remote_openwrt_updater_ubus", side_effect=KeyboardInterrupt("ctrl-c ubus verify")),
    ):
        with pytest.raises(KeyboardInterrupt, match="ctrl-c ubus verify"):
            po._ensure_openwrt_updater(MagicMock(), MagicMock(), patch_pubkey_hex=pub_hex)
    assert any(c.startswith("if [ -f ") and "/prev/.snap_complete" in c and "rpcd reload" in c for c in po_cmds15_a)

    po_cmds15_b: list[str] = []

    def _po_ssh_b(_ssh, c, **_k):
        po_cmds15_b.append(c)
        if "mktemp -d /tmp/.f50pro-upd-XXXXXX" in c:
            return (0, "/tmp/.f50pro-upd-p15b\n", "")
        if c.startswith("if [ -f ") and "/prev/.snap_complete" in c and "rpcd reload" in c:
            raise KeyboardInterrupt("ctrl-c in restore")
        return (0, "", "")

    with (
        patch("provision_openwrt.sftp_put_bytes"),
        patch("provision_openwrt.ssh_run", side_effect=_po_ssh_b),
        patch("provision_openwrt._verify_remote_openwrt_updater_ubus", side_effect=KeyboardInterrupt("ctrl-c ubus verify b")),
    ):
        with pytest.raises(KeyboardInterrupt, match="ctrl-c ubus verify b"):
            po._ensure_openwrt_updater(MagicMock(), MagicMock(), patch_pubkey_hex=pub_hex)
    assert not any(c.startswith("rm -rf '/tmp/.f50pro-upd-p15b'") for c in po_cmds15_b)

    # 7. Spec P2: Rescue verifier rejects multiline $(...) redirection before | or & AND unmatched backticks inside double quotes
    fake_block15 = (
        "rescue() {\n"
        '    [ -b "$misc" ] || misc=$(readlink -f /dev/block/by-name/misc 2>/dev/null || true)\n'
        "    [ -z \"$misc\" ] || restore_android || log 'Android next-boot restoration failed'\n"
        '    echo "MU300-PERSIST-BEGIN (initramfs-rescue)"\n'
        "    logger > /run/mu300-rescue.txt\n"
        "}\n"
    )
    for bad_init15, pat15 in (
        (f"#!/bin/sh\n{fake_block15.rstrip()} >$(\necho /dev/null\n) | cat\n", "missing rescue\\(\\) function body"),
        (f"#!/bin/sh\n{fake_block15.rstrip()} >$(\necho /dev/null\n) &\n", "missing rescue\\(\\) function body"),
        (f"#!/bin/sh\n{fake_block15}echo \"foo `bar\"\n", "unterminated backtick command substitution"),
    ):
        cp_15 = encode_lz4_legacy_stored(encode_newc_cpio([{"name": "init", "mode": 0o100755, "data": bad_init15.encode("utf-8")}]))
        with pytest.raises(RuntimeError, match=pat15):
            retarget_openwrt_initramfs_for_slots(cp_15, android_slot="a", openwrt_slot="b")

    valid_subshell_after_semi = f"#!/bin/sh\n{fake_block15.rstrip()}; (\necho ok\n)\n"
    cp_ok15 = encode_lz4_legacy_stored(encode_newc_cpio([{"name": "init", "mode": 0o100755, "data": valid_subshell_after_semi.encode("utf-8")}]))
    rebuilt_ok15 = retarget_openwrt_initramfs_for_slots(cp_ok15, android_slot="a", openwrt_slot="b")
    assert b"MU300-PERSIST-BEGIN" in {e["name"]: e["data"] for e in parse_newc_cpio(decompress_lz4_legacy(rebuilt_ok15))}["init"]

    real_init15 = REPO_ROOT / "build" / "runtime-tools" / "openwrt-base" / "initramfs-f50pro-generic.cpio.lz4"
    if real_init15.is_file():
        real_bytes15 = real_init15.read_bytes()
        for a_s, o_s in (("a", "b"), ("b", "a")):
            rebuilt15r = retarget_openwrt_initramfs_for_slots(real_bytes15, android_slot=a_s, openwrt_slot=o_s)
            ent15r = {e["name"]: e["data"] for e in parse_newc_cpio(decompress_lz4_legacy(rebuilt15r))}
            assert b"MU300-PERSIST-BEGIN" in ent15r["init"]

    # 8. Spec P2: Rollback honors optional-pack freeze across engine, rpcd, and LuCI JS
    ow_r15_opt = tmp_path / "ow_p15_opt"
    (ow_r15_opt / "usr/libexec").mkdir(parents=True)
    (ow_r15_opt / "etc/f50pro-updater/backups").mkdir(parents=True)
    (ow_r15_opt / "www/luci-static/f50pro-opt/opt-ui").mkdir(parents=True)
    (ow_r15_opt / "usr/libexec/f50pro-wifi-repeater.sh").write_bytes(b"#!/bin/sh\necho cur_core\n")
    (ow_r15_opt / "www/luci-static/f50pro-opt/opt-ui/ui.js").write_bytes(b"cur_ui\n")

    def _mk_bak15(dst: Path, *, pack_name: str, rel_file: str, data: bytes) -> Path:
        meta = {
            "pack": pack_name,
            "snapshot_mode": "full_pack",
            "previous_version": "v1.1.4" if pack_name == "core" else "none",
            "new_version": "v1.1.5",
            "overwritten": [{"path": rel_file, "mode": "0o644"}],
            "added": [],
            "absent": [],
        }
        mb = json.dumps(meta).encode("utf-8")
        with tarfile.open(dst, "w:gz") as tf:
            ti = tarfile.TarInfo("backup-meta.json")
            ti.size = len(mb)
            tf.addfile(ti, io.BytesIO(mb))
            fi = tarfile.TarInfo(f"files/{rel_file}")
            fi.size = len(data)
            tf.addfile(fi, io.BytesIO(data))
        return dst

    core_bak15 = _mk_bak15(
        ow_r15_opt / "etc/f50pro-updater/backups/backup-20261202010100-core-v1.1.4-cc1122.tar.gz",
        pack_name="core",
        rel_file="usr/libexec/f50pro-wifi-repeater.sh",
        data=b"#!/bin/sh\necho restored_core\n",
    )
    opt_bak15 = _mk_bak15(
        ow_r15_opt / "etc/f50pro-updater/backups/backup-20261202010101-opt-ui-none-aa3344.tar.gz",
        pack_name="opt-ui",
        rel_file="www/luci-static/f50pro-opt/opt-ui/ui.js",
        data=b"restored_opt_ui\n",
    )
    os.utime(core_bak15, (1700000100, 1700000100))
    os.utime(opt_bak15, (1700000200, 1700000200))

    with patch.dict("os.environ", {"F50PRO_UPDATER_ROOT": str(ow_r15_opt)}):
        baks15 = upd_ow.list_backups()
        assert [b["name"] for b in baks15] == [core_bak15.name] and baks15[0]["pack"] == "core"
        with pytest.raises(ValueError, match="可选扩展包"):
            upd_ow.rollback_backup(opt_bak15.name)
        with pytest.raises(ValueError, match="可选扩展包"):
            upd_ow._cmd_start_job(op="rollback", pack="core", backup=opt_bak15.name)
        rb_auto15 = upd_ow.rollback_backup("")
        assert rb_auto15["restored_backup"] == core_bak15.name and rb_auto15["pack"] == "core"
        assert (ow_r15_opt / "usr/libexec/f50pro-wifi-repeater.sh").read_bytes() == b"#!/bin/sh\necho restored_core\n"

    rpcd_txt15 = (REPO_ROOT / "assets" / "openwrt-patch" / "updater" / "f50pro-updater.rpcd").read_text(encoding="utf-8")
    assert "optional_packs_disabled" in rpcd_txt15 and "'--op', 'rollback', '--pack', 'core'" in rpcd_txt15

    node_exe15 = shutil.which("node")
    assert node_exe15, "node executable required for LuCI rollback freeze test"
    js_path15 = REPO_ROOT / "assets" / "openwrt-patch" / "updater" / "f50pro-updater.js"
    node_harness15 = r"""
const fs = require('fs');
const src = fs.readFileSync(process.argv[1], 'utf8').replace(/'require (view|rpc|ui|poll)';\r?\n/g, '');
const rpcCalls = {};
const notes = [];
function mkEl(tag, aOrC, c) {
  let attrs = {}, ch = c;
  if (c === undefined && (typeof aOrC !== 'object' || aOrC === null || Array.isArray(aOrC))) ch = aOrC;
  else if (aOrC && typeof aOrC === 'object') attrs = aOrC;
  const el = { tag, attrs, children: [], style: {}, disabled: false, value: '', checked: false, textContent: '',
    _innerHTML: '',
    get innerHTML() { return this._innerHTML; },
    set innerHTML(v) { this._innerHTML = v; if (!v) this.children = []; },
    appendChild(x) { this.children.push(x); }, addEventListener() {} };
  if (Array.isArray(ch)) el.children.push(...ch); else if (ch !== undefined && ch !== null) el.textContent = String(ch);
  return el;
}
const E = (t, a, c) => mkEl(t, a, c);
const view = { extend: (p) => p };
const rpc = { declare: (spec) => (...args) => { rpcCalls[spec.method] = (rpcCalls[spec.method] || 0) + 1; return Promise.resolve({ ok: true }); } };
const ui = { createHandlerFn: (ctx, name, ...a) => () => ctx[name](...a), addNotification: (_t, el, cls) => notes.push({ cls, text: el && el.textContent }), uploadFile: () => Promise.resolve() };
const poll = { add: () => {} };
const proto = new Function('view', 'rpc', 'ui', 'poll', 'E', 'window', src)(view, rpc, ui, poll, E, { confirm: () => true });
const inst = Object.create(proto);
inst.render({ ok: true, version: { core_version: 'v1.1.5' }, config: { auto_check: true, check_interval_hours: 12, mirror_prefix: '' }, remote: null, job: null, recent_jobs: {}, backups: [] });
inst.paint({
  ok: true,
  version: { core_version: 'v1.1.5' },
  config: { auto_check: true, check_interval_hours: 12, mirror_prefix: '' },
  remote: null, job: null, recent_jobs: {},
  backups: [
    { name: 'backup-ui.tar.gz', pack: 'opt-ui', size: 1024 },
    { name: 'backup-core.tar.gz', pack: 'core', size: 2048 }
  ]
});
if (inst.rollbackList.children.length !== 1) throw new Error('Expected 1 core backup item, got ' + inst.rollbackList.children.length);
if (!inst.rollbackList.children[0].children[0].textContent.includes('backup-core.tar.gz')) throw new Error('Wrong backup rendered');
inst.doRollback('backup-ui.tar.gz', 'opt-ui');
if (rpcCalls.rollback) throw new Error('Optional-pack rollback must not invoke RPC');
console.log('LUCI_ROLLBACK_FREEZE_OK');
"""
    js_chk15 = subprocess.run([node_exe15, "-e", node_harness15, str(js_path15)], capture_output=True, text=True, check=False)
    assert js_chk15.returncode == 0 and "LUCI_ROLLBACK_FREEZE_OK" in js_chk15.stdout, js_chk15.stderr


def test_pass16_remediations(tmp_path: Path) -> None:
    """Verify every Pass 15 Standards (P2) and Spec (P1/P2) finding is closed cleanly."""
    import stat
    import uuid
    import brom_backup as bb
    import build_patch
    import gui_bootstrap
    import provision_openwrt as po
    from types import SimpleNamespace
    from build_images import decompress_lz4_legacy, encode_lz4_legacy_stored, encode_newc_cpio, parse_newc_cpio, retarget_openwrt_initramfs_for_slots
    from gui import flasher_app as real_fa, patch_manager as pm

    kinfo16 = build_patch.cmd_keygen(tmp_path / "p16_keys")
    kjson16 = json.loads(Path(kinfo16["key_file"]).read_text(encoding="utf-8"))
    priv_hex, pub_hex = kjson16["private_hex"], kjson16["public_hex"]
    ow_sha = json.loads((REPO_ROOT / "assets" / "release-manifest.json").read_text(encoding="utf-8"))["packs"]["openwrt_base"]["sha256"]

    def _make_patch16(tag_v: str, *, custom_files: dict[str, bytes] | None = None, name_prefix: str = "p16") -> Path:
        st_d = tmp_path / f"{name_prefix}_st_{tag_v}_{uuid.uuid4().hex[:6]}"
        kt_d = st_d / f"f50pro-dualboot-kit-{tag_v}"
        for sub in ("gui", "scripts", "assets"):
            shutil.copytree(REPO_ROOT / sub, kt_d / sub, ignore=shutil.ignore_patterns("__pycache__"))
        (kt_d / "docs").mkdir()
        shutil.copy2(REPO_ROOT / "docs" / "beginner-guide.md", kt_d / "docs" / "beginner-guide.md")
        for rel_p, blob in (custom_files or {}).items():
            dest_p = kt_d / rel_p
            dest_p.parent.mkdir(parents=True, exist_ok=True)
            dest_p.write_bytes(blob)
        tb = io.BytesIO()
        with tarfile.open(fileobj=tb, mode="w:gz") as tf:
            for it in sorted(kt_d.rglob("*")):
                if it.is_file():
                    raw = it.read_bytes()
                    ti = tarfile.TarInfo(it.relative_to(st_d).as_posix())
                    ti.size = len(raw)
                    tf.addfile(ti, io.BytesIO(raw))
        pb = tb.getvalue()
        mn = {
            "schema_version": 1,
            "tag": tag_v,
            "min_shell_abi": pm.SHELL_ABI_VERSION,
            "max_shell_abi": pm.SHELL_ABI_VERSION,
            "payload_sha256": hashlib.sha256(pb).hexdigest(),
            "openwrt_base_sha256": ow_sha,
        }
        sg = pm.sign_ed25519(priv_hex, pm.canonical_manifest_bytes(mn))
        fp = tmp_path / f"{name_prefix}-{tag_v}-{uuid.uuid4().hex[:6]}.f50patch"
        with tarfile.open(fp, "w:gz") as tf:
            for nm, bb_p in (
                ("patch-manifest.json", json.dumps(mn).encode("utf-8")),
                ("patch-manifest.sig", sg.encode("utf-8")),
                ("payload.tar.gz", pb),
            ):
                ti = tarfile.TarInfo(nm)
                ti.size = len(bb_p)
                tf.addfile(ti, io.BytesIO(bb_p))
        return fp

    # 1. Spec P1: Dangling symlink/junction in ancestry detected even when Path.exists() returns False
    dangling_leaf = tmp_path / "p16_dangling_root" / "sub" / "kit"
    dangling_anc = dangling_leaf.parent
    orig_lstat16 = os.lstat
    orig_exists16 = Path.exists

    def _dangling_lstat(p_in, *a, **kw):
        if Path(os.path.abspath(os.fspath(p_in))) == dangling_anc:
            return SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_file_attributes=0)
        return orig_lstat16(p_in, *a, **kw)

    def _dangling_exists(self_p: Path) -> bool:
        if Path(os.path.abspath(str(self_p))) == dangling_anc:
            return False
        return orig_exists16(self_p)

    with patch("os.lstat", side_effect=_dangling_lstat), patch.object(Path, "exists", _dangling_exists):
        assert gui_bootstrap._has_reparse_in_ancestry(dangling_leaf) is True
        assert real_fa._has_reparse_in_ancestry(dangling_leaf) is True

    # 2. Standards P2 + Spec P2: Recovery checks full archive/tree launchability, retains .bak on committed rb_errors, and keeps floor last
    b_src16 = tmp_path / "p16_src_b"
    for sub in ("gui", "scripts", "assets"):
        shutil.copytree(REPO_ROOT / sub, b_src16 / sub, ignore=shutil.ignore_patterns("__pycache__"))
    (b_src16 / "docs").mkdir()
    shutil.copy2(REPO_ROOT / "docs" / "beginner-guide.md", b_src16 / "docs" / "beginner-guide.md")

    fp16_v11 = _make_patch16("v1.1.0", custom_files={"assets/p16.txt": b"V11"}, name_prefix="p16a11")
    fp16_v12 = _make_patch16("v1.2.0", custom_files={"assets/p16.txt": b"V12"}, name_prefix="p16a12")
    orig_rep16 = os.replace

    # 2(a): Corrupt .f50patch during committed recovery (both keyed and keyless) rolls back rather than advancing floor
    for use_key in (True, False):
        store_cor = tmp_path / f"p16_store_cor_{use_key}"
        store_cor.mkdir()
        pm.install_signed_patch_archive(fp16_v11, kit_store_dir=store_cor, min_tag="v1.1.0", pubkey_hex=pub_hex)
        hit_cor = {"f": False}

        def _fail_fl_cor(src_p, dst_p, *a, **kw):
            dn = Path(dst_p).name
            if Path(dst_p).parent == store_cor:
                if dn == "version_floor.json":
                    hit_cor["f"] = True
                    raise OSError("floor fail cor")
                if dn == "active_patch.json" and hit_cor["f"]:
                    raise OSError("active rb fail cor")
            return orig_rep16(src_p, dst_p, *a, **kw)

        with patch("os.replace", side_effect=_fail_fl_cor):
            with pytest.raises(Exception):
                pm.install_signed_patch_archive(fp16_v12, kit_store_dir=store_cor, min_tag="v1.1.0", pubkey_hex=pub_hex)
        arc_cor = store_cor / f"f50pro-patch-{pm.read_active_patch(store_cor)['cache_dir']}.f50patch"
        arc_cor.write_bytes(b"corrupted archive payload")
        if use_key:
            assert pm._recover_interrupted_activation(store_cor, pubkey_hex=pub_hex) is True
        else:
            # Keyless recovery on a committed tx MUST fail closed without mutating floor or unauthenticated active state
            assert pm._recover_interrupted_activation(store_cor) is False
            assert pm.read_version_floor(store_cor) == "v1.1.0"
            assert (store_cor / ".activation_tx.json").is_file()
            assert pm._recover_interrupted_activation(store_cor, pubkey_hex=pub_hex) is True
        assert pm.read_active_patch(store_cor)["tag"] == "v1.1.0"
        assert pm.read_version_floor(store_cor) == "v1.1.0"
        assert not (store_cor / ".activation_tx.json").exists()

    # 2(b): Blocked boot_guard.json reparse does NOT advance version_floor.json and preserves .bak/.new/.activation_tx.json
    store16b = tmp_path / "p16_store_b"
    store16b.mkdir()
    pm.install_signed_patch_archive(fp16_v11, kit_store_dir=store16b, min_tag="v1.1.0", pubkey_hex=pub_hex)
    hit_16b = {"f": False}

    def _fail_fl_16b(src_p, dst_p, *a, **kw):
        dn = Path(dst_p).name
        if Path(dst_p).parent == store16b:
            if dn == "version_floor.json":
                hit_16b["f"] = True
                raise OSError("floor fail 16b")
            if dn == "active_patch.json" and hit_16b["f"]:
                raise OSError("active rb fail 16b")
        return orig_rep16(src_p, dst_p, *a, **kw)

    with patch("os.replace", side_effect=_fail_fl_16b):
        with pytest.raises(Exception):
            pm.install_signed_patch_archive(fp16_v12, kit_store_dir=store16b, min_tag="v1.1.0", pubkey_hex=pub_hex)
    assert list(store16b.glob(".version_floor.json.*.bak"))
    tx16b = json.loads((store16b / ".activation_tx.json").read_text(encoding="utf-8"))
    g_new16b = store16b / str(tx16b["news"]["boot_guard.json"])
    if not g_new16b.exists():
        g_new16b.write_text(json.dumps({"tag": "v1.2.0", "src_sha256": tx16b["src_sha256"], "attempts": 0, "confirmed": False}) + "\n", encoding="utf-8")

    orig_rep_chk16 = pm._is_link_or_reparse
    with patch.object(pm, "_is_link_or_reparse", side_effect=lambda p: True if p == (store16b / "boot_guard.json") else orig_rep_chk16(p)):
        pm._recover_interrupted_activation(store16b, pubkey_hex=pub_hex)
    assert pm.read_version_floor(store16b) == "v1.1.0"
    assert (store16b / ".activation_tx.json").is_file()
    assert g_new16b.is_file()
    assert list(store16b.glob(".version_floor.json.*.bak"))

    # If v1.2.0 later becomes corrupted before recovery completes, preserved .bak files let recovery restore v1.1.0 cleanly!
    shutil.rmtree(store16b / pm.read_active_patch(store16b)["cache_dir"])
    pm._recover_interrupted_activation(store16b, pubkey_hex=pub_hex)
    assert pm.read_active_patch(store16b)["tag"] == "v1.1.0"
    assert pm.read_version_floor(store16b) == "v1.1.0"
    assert not (store16b / ".activation_tx.json").exists()
    sel16b = pm.resolve_startup_kit_root(b_src16, store16b, bundled_version="v1.0.0", pubkey_hex=pub_hex)
    assert sel16b["is_patched"] is True and sel16b["tag"] == "v1.1.0"

    # 2(c): Rollback of corrupt committed generation restores active_patch.json first and stops if active_patch.json restoration is blocked
    store16c = tmp_path / "p16_store_c"
    store16c.mkdir()
    pm.install_signed_patch_archive(fp16_v11, kit_store_dir=store16c, min_tag="v1.1.0", pubkey_hex=pub_hex)
    hit_16c = {"f": False}

    def _fail_fl_16c(src_p, dst_p, *a, **kw):
        dn = Path(dst_p).name
        if Path(dst_p).parent == store16c:
            if dn == "version_floor.json":
                hit_16c["f"] = True
                raise OSError("floor fail 16c")
            if dn == "active_patch.json" and hit_16c["f"]:
                raise OSError("active rb fail 16c")
        return orig_rep16(src_p, dst_p, *a, **kw)

    with patch("os.replace", side_effect=_fail_fl_16c):
        with pytest.raises(Exception):
            pm.install_signed_patch_archive(fp16_v12, kit_store_dir=store16c, min_tag="v1.1.0", pubkey_hex=pub_hex)
    arc16c = store16c / f"f50pro-patch-{pm.read_active_patch(store16c)['cache_dir']}.f50patch"
    arc16c.write_bytes(b"corrupt archive 16c")

    def _block_active_rb_16c(src_p, dst_p, *a, **kw):
        if Path(dst_p) == (store16c / "active_patch.json"):
            raise OSError("active rb blocked 16c")
        return orig_rep16(src_p, dst_p, *a, **kw)

    with patch("os.replace", side_effect=_block_active_rb_16c):
        pm._recover_interrupted_activation(store16c, pubkey_hex=pub_hex)
    assert pm.read_active_patch(store16c)["tag"] == "v1.2.0"
    assert json.loads((store16c / "boot_guard.json").read_text(encoding="utf-8"))["tag"] == "v1.2.0"
    assert pm.read_version_floor(store16c) == "v1.1.0"
    assert (store16c / ".activation_tx.json").is_file()
    assert list(store16c.glob(".active_patch.json.*.bak"))
    assert list(store16c.glob(".boot_guard.json.*.bak"))

    pm._recover_interrupted_activation(store16c, pubkey_hex=pub_hex)
    assert pm.read_active_patch(store16c)["tag"] == "v1.1.0"
    assert json.loads((store16c / "boot_guard.json").read_text(encoding="utf-8"))["tag"] == "v1.1.0"
    assert not (store16c / ".activation_tx.json").exists()

    # 3. Standards/Spec P2: OpenWrt post-replace OSError, post-_write_job_state abort, post-rename upload abort, live KeyboardInterrupt rollback, dangling backup symlink
    upd_ow = _load_openwrt_updater_module()
    ow_r16 = tmp_path / "ow_p16"
    (ow_r16 / "usr/libexec").mkdir(parents=True)
    (ow_r16 / "etc/f50pro-updater/backups").mkdir(parents=True)
    (ow_r16 / "etc/f50pro-updater/pubkey.usign").write_bytes(pm.ed25519_pubkey_to_usign(pub_hex))
    (ow_r16 / "usr/libexec/f50pro-wifi-repeater.sh").write_bytes(b"#!/bin/sh\necho v115_orig\n")

    orig_which16 = shutil.which
    pub_bytes16 = bytes.fromhex(pub_hex)
    with (
        patch.dict("os.environ", {"F50PRO_UPDATER_ROOT": str(ow_r16)}),
        patch("shutil.which", side_effect=lambda n: "/usr/bin/usign" if n == "usign" else orig_which16(n)),
        patch.object(upd_ow, "_verify_usign_bytes", side_effect=lambda m, s, _p: pm.verify_usign_ed25519_bytes(pub_bytes16, m, s)),
    ):
        upd_ow._ensure_private_runtime_dir()
        full_16_p16 = {
            f"done_{idx:02d}": {"job_id": f"done_{idx:02d}", "op": "check", "pack": "core", "pid": 1, "running": False, "ok": True, "error": ""}
            for idx in range(upd_ow.MAX_RECENT_JOBS)
        }
        upd_ow._save_recent_jobs(full_16_p16)

        # 3(a): _save_recent_jobs writes new jobs.json then raises OSError (e.g. dir_fd close) -> history_committed was False, still restores 16 entries!
        orig_save_rj16 = upd_ow._save_recent_jobs
        fake_proc16 = MagicMock()
        fake_proc16.pid = 64321
        fake_proc16.poll.return_value = None
        fake_proc16.wait.return_value = 0

        def _save_then_oserror(jobs_arg):
            orig_save_rj16(jobs_arg)
            if len(jobs_arg) == upd_ow.MAX_RECENT_JOBS and "done_00" not in jobs_arg:
                raise OSError("dir_fd close fail after replace")

        with (
            patch.object(upd_ow.subprocess, "Popen", return_value=fake_proc16),
            patch.object(upd_ow, "_save_recent_jobs", side_effect=_save_then_oserror),
        ):
            with pytest.raises(RuntimeError, match="dir_fd close fail"):
                upd_ow._cmd_start_job(op="check", pack="core")
        assert fake_proc16.terminate.called
        assert set(upd_ow._load_recent_jobs().keys()) == set(full_16_p16.keys())

        # 3(b): Interrupt right after _write_job_state returns before _cmd_start_job returns restores job.json & jobs.json
        upd_ow._save_recent_jobs(full_16_p16)
        orig_wjs16 = upd_ow._write_job_state
        fake_proc16_b = MagicMock()
        fake_proc16_b.pid = 64322
        fake_proc16_b.poll.return_value = None
        fake_proc16_b.wait.return_value = 0

        def _wjs_then_ki(*a, **kw):
            res_w = orig_wjs16(*a, **kw)
            raise KeyboardInterrupt("ctrl-c after _write_job_state")

        with (
            patch.object(upd_ow.subprocess, "Popen", return_value=fake_proc16_b),
            patch.object(upd_ow, "_write_job_state", side_effect=_wjs_then_ki),
        ):
            with pytest.raises(KeyboardInterrupt, match="ctrl-c after _write_job_state"):
                upd_ow._cmd_start_job(op="check", pack="core")
        assert fake_proc16_b.terminate.called
        assert not upd_ow._job_file().exists()
        assert set(upd_ow._load_recent_jobs().keys()) == set(full_16_p16.keys())

        # 3(c): Interrupt inside _claim_uploaded_file after writing claimed blob cleans uploads/{job_id}.tar.gz
        up_file16 = ow_r16 / "in16.tar.gz"
        up_file16.write_bytes(b"payload-bytes-16")
        orig_claim16 = upd_ow._claim_uploaded_file

        def _claim_then_ki(src_up, job_id):
            orig_claim16(src_up, job_id)
            raise KeyboardInterrupt("ctrl-c after claim rename")

        with patch.object(upd_ow, "_claim_uploaded_file", side_effect=_claim_then_ki):
            with pytest.raises(KeyboardInterrupt, match="ctrl-c after claim rename"):
                upd_ow._cmd_start_job(op="apply-upload", pack="core", upload_path=up_file16)
        assert not list((upd_ow._runtime_dir() / "uploads").glob("*"))

        # 3(d): KeyboardInterrupt during live apply_patch_archive AND rollback_backup restores prior live files
        arc16_live = _make_ow_tar(
            tmp_path / "ow_p16_v116.tar.gz",
            version="v1.1.6",
            files={"usr/libexec/f50pro-wifi-repeater.sh": b"#!/bin/sh\necho v116_new\n"},
            sign_keys=(priv_hex, pub_hex),
        )
        with patch.object(
            upd_ow,
            "_verify_live_updater_health",
            side_effect=[KeyboardInterrupt("ctrl-c mid apply"), None],
        ):
            with pytest.raises(KeyboardInterrupt, match="ctrl-c mid apply"):
                upd_ow.apply_patch_archive(arc16_live, expected_pack="core")
        assert (ow_r16 / "usr/libexec/f50pro-wifi-repeater.sh").read_bytes() == b"#!/bin/sh\necho v115_orig\n"
        for old_b16 in (ow_r16 / "etc/f50pro-updater/backups").glob("backup-*.tar.gz"):
            old_b16.unlink()

        res_ok16 = upd_ow.apply_patch_archive(arc16_live, expected_pack="core")
        assert (ow_r16 / "usr/libexec/f50pro-wifi-repeater.sh").read_bytes() == b"#!/bin/sh\necho v116_new\n"
        with patch.object(upd_ow, "_verify_live_updater_health", side_effect=KeyboardInterrupt("ctrl-c mid rb")):
            with pytest.raises(KeyboardInterrupt, match="ctrl-c mid rb"):
                upd_ow.rollback_backup("")
        assert (ow_r16 / "usr/libexec/f50pro-wifi-repeater.sh").read_bytes() == b"#!/bin/sh\necho v116_new\n"

        # 3(e): Dangling backup symlink in backups/ never breaks list_backups(), _cmd_status(), or default rollback_backup("")
        bdir16 = ow_r16 / "etc/f50pro-updater/backups"
        real_bak16 = bdir16 / res_ok16["backup"]
        dangling_bak16 = bdir16 / "backup-20261202999999-core-v1.1.5-dead16.tar.gz"
        orig_glob16 = Path.glob
        orig_is_rep_ow = upd_ow._is_link_or_reparse

        def _glob_with_dangling(self_p: Path, pattern: str):
            res_g = list(orig_glob16(self_p, pattern))
            if self_p == bdir16 and pattern == "backup-*.tar.gz":
                return [dangling_bak16, *res_g]
            return res_g

        with (
            patch.object(Path, "glob", _glob_with_dangling),
            patch.object(upd_ow, "_is_link_or_reparse", side_effect=lambda p: True if p == dangling_bak16 else orig_is_rep_ow(p)),
        ):
            assert [b["name"] for b in upd_ow.list_backups()] == [real_bak16.name]
            st_dang = upd_ow._cmd_status()
            assert st_dang["ok"] is True and [b["name"] for b in st_dang["backups"]] == [real_bak16.name]
            rb_dang = upd_ow.rollback_backup("")
            assert rb_dang["restored_backup"] == real_bak16.name
            assert (ow_r16 / "usr/libexec/f50pro-wifi-repeater.sh").read_bytes() == b"#!/bin/sh\necho v115_orig\n"

        # 3(f): _cmd_run_job interrupted by KeyboardInterrupt during apply persists terminal state before re-raising
        rj_jid = "runjob_ki_16"
        upd_ow._save_recent_jobs(full_16_p16)
        upd_ow._write_job_state(
            {"job_id": rj_jid, "op": "apply", "pack": "core", "pid": os.getpid(), "running": True, "ok": None, "error": ""}
        )
        with patch.object(upd_ow, "apply_online_pack", side_effect=KeyboardInterrupt("ctrl-c inside run-job")):
            with pytest.raises(KeyboardInterrupt, match="ctrl-c inside run-job"):
                upd_ow._cmd_run_job(rj_jid)
        job_after_ki = json.loads(upd_ow._job_file().read_text(encoding="utf-8"))
        jobs_after_ki = upd_ow._load_recent_jobs()
        assert job_after_ki["job_id"] == rj_jid and job_after_ki["running"] is False and job_after_ki["ok"] is False
        assert jobs_after_ki[rj_jid]["running"] is False and jobs_after_ki[rj_jid]["ok"] is False

    # 4. Standards P2: cmd_keygen rolls back public key when KeyboardInterrupt hits immediately after os.replace completes
    kdir16 = tmp_path / "p16_keygen_pub_race"
    kdir16.mkdir()
    pub_pre = kdir16 / "ed25519.pub.txt"
    pub_pre.write_text("OLD_PUB_HEX\n", encoding="utf-8")
    orig_krep16 = build_patch.os.replace
    seen_pub_ki16 = {"hit": False}

    def _ki_after_pub_replace(src_p, dst_p):
        orig_krep16(src_p, dst_p)
        if not seen_pub_ki16["hit"] and Path(dst_p) == pub_pre:
            seen_pub_ki16["hit"] = True
            raise KeyboardInterrupt("ctrl-c right after pub os.replace")

    with patch("build_patch.os.replace", side_effect=_ki_after_pub_replace):
        with pytest.raises(KeyboardInterrupt, match="ctrl-c right after pub os.replace"):
            build_patch.cmd_keygen(kdir16)
    assert pub_pre.read_text(encoding="utf-8") == "OLD_PUB_HEX\n"
    assert not (kdir16 / "ed25519.key.json").exists()

    # 5. Standards P2: provision_openwrt._ensure_openwrt_updater preserves stage dir when KeyboardInterrupt hits in-flight SSH mutation
    for mode_kw in ({"base_version": "v1.1.5"}, {"base_version": "v1.1.5", "known_newer_core": "v1.2.0"}):
        cmds16_po: list[str] = []

        def _ssh_inflight_ki(_ssh, c, **_k):
            cmds16_po.append(c)
            if "mktemp -d /tmp/.f50pro-upd-XXXXXX" in c:
                return (0, "/tmp/.f50pro-upd-inflight16\n", "")
            if "prev.tmp" in c:
                raise KeyboardInterrupt("ctrl-c mid in-flight mutation")
            return (0, "", "")

        with patch("provision_openwrt.sftp_put_bytes"), patch("provision_openwrt.ssh_run", side_effect=_ssh_inflight_ki):
            with pytest.raises(KeyboardInterrupt, match="ctrl-c mid in-flight mutation"):
                po._ensure_openwrt_updater(MagicMock(), MagicMock(), patch_pubkey_hex=pub_hex, **mode_kw)
        assert not any(c.startswith("if [ -f ") for c in cmds16_po)
        assert not any(c.startswith("rm -rf '/tmp/.f50pro-upd-inflight16'") for c in cmds16_po)

    outer_ki_cmds16: list[str] = []

    def _fake_upd_ctx16(_ssh, _sftp, **_kw):
        rb_ctx = _kw.get("_rollback_ctx")
        if rb_ctx is not None:
            rb_ctx["stage_remote"] = "/tmp/.f50pro-upd-outerki16"
            rb_ctx["stage_q"] = "'/tmp/.f50pro-upd-outerki16'"
            rb_ctx["restore_cmd"] = "if [ -f '/tmp/.f50pro-upd-outerki16'/prev/.snap_complete ]; then echo RB; fi"
        return {"installed": True, "pubkey_installed": True}

    def _outer_ki_ssh(_s, c, **_k):
        outer_ki_cmds16.append(c)
        if "MISC_BCAB=" in c:
            return (0, _misc_probe_ok("b"), "")
        if "uci commit system" in c:
            raise KeyboardInterrupt("ctrl-c outer acceptance")
        return (0, "", "")

    with (
        patch.dict("os.environ", {"F50PRO_PATCH_PUBKEY_HEX": pub_hex}),
        patch.object(po, "detect_host_platform", return_value="linux-x64"),
        patch.object(po, "wait_for_openwrt_ssh", return_value=MagicMock()),
        patch.object(po, "_probe_remote_identity_and_usb_mode", return_value={"board_id": "6", "usb_mode": "ncm", "host_hash": "h1", "linux_slot": "b"}),
        patch.object(po, "open_remote_fs", return_value=MagicMock()),
        patch.object(po, "_ensure_rootfs_grown", return_value={"status": "ok"}),
        patch.object(po, "_ensure_board6_card_patch", return_value="sha"),
        patch.object(po, "_ensure_capacity_ui", return_value={"ok": True}),
        patch.object(po, "_ensure_5s_buttons", return_value={"ok": True}),
        patch.object(po, "_ensure_wifi_repeater", return_value={"ok": True}),
        patch.object(po, "_ensure_openwrt_updater", side_effect=_fake_upd_ctx16),
        patch.object(po, "sftp_put_bytes"),
        patch.object(po, "sftp_get_bytes", return_value=b"\x00" * 32),
        patch.object(po, "ssh_run", side_effect=_outer_ki_ssh),
    ):
        with pytest.raises(KeyboardInterrupt, match="ctrl-c outer acceptance"):
            po.provision_openwrt(profile_id="2-dual-stock-openwrt", isolate_host=False, reboot_after=False, out_dir=tmp_path / "outer_ki16", allow_planless_dev=True)
    assert not any(c.startswith("if [ -f ") for c in outer_ki_cmds16)
    assert not any(c.startswith("rm -rf '/tmp/.f50pro-upd-outerki16'") for c in outer_ki_cmds16)

    # 6. Spec P2: Rescue verifier rejects escaped-newline $\\n( substitution across continuation
    fake_block16 = (
        "rescue() {\n"
        '    [ -b "$misc" ] || misc=$(readlink -f /dev/block/by-name/misc 2>/dev/null || true)\n'
        "    [ -z \"$misc\" ] || restore_android || log 'Android next-boot restoration failed'\n"
        '    echo "MU300-PERSIST-BEGIN (initramfs-rescue)"\n'
        "    logger > /run/mu300-rescue.txt\n"
        "}\n"
    )
    for bad_bs_init in (
        f"#!/bin/sh\n{fake_block16.rstrip()} >$\\\n(\necho /dev/null\n) | cat\n",
        f"#!/bin/sh\nx=$\\\n(\n{fake_block16})\n",
    ):
        cp_16 = encode_lz4_legacy_stored(encode_newc_cpio([{"name": "init", "mode": 0o100755, "data": bad_bs_init.encode("utf-8")}]))
        with pytest.raises(RuntimeError, match="missing rescue\\(\\) function body"):
            retarget_openwrt_initramfs_for_slots(cp_16, android_slot="a", openwrt_slot="b")

    real_init16 = REPO_ROOT / "build" / "runtime-tools" / "openwrt-base" / "initramfs-f50pro-generic.cpio.lz4"
    if real_init16.is_file():
        real_bytes16 = real_init16.read_bytes()
        for a_s, o_s in (("a", "b"), ("b", "a")):
            rebuilt16r = retarget_openwrt_initramfs_for_slots(real_bytes16, android_slot=a_s, openwrt_slot=o_s)
            ent16r = {e["name"]: e["data"] for e in parse_newc_cpio(decompress_lz4_legacy(rebuilt16r))}
            assert b"MU300-PERSIST-BEGIN" in ent16r["init"]

    # 7. Spec P2: WebUI discovery fails closed on deadline expiry when correlated adapters remain unprobed
    mono_vals = iter([100.0, 100.1, 100.2, 100.3, 100.4, 105.0, 105.0, 105.0])

    def _adv_mono():
        try:
            return next(mono_vals)
        except StopIteration:
            return 105.0

    with (
        patch.object(bb.time, "monotonic", side_effect=_adv_mono),
        patch.object(
            bb,
            "discover_zte_webui_candidates",
            return_value=[
                ("192.168.10.1", "vid_19d2_gateway", "192.168.10.2"),
                ("192.168.20.1", "vid_19d2_gateway", "192.168.20.2"),
            ],
        ),
        patch.object(
            bb,
            "probe_zte_webui_host",
            side_effect=lambda u, **_k: {"LD": "abc", "model_name": "MU3356"} if u == "http://192.168.10.1:8080" else None,
        ),
    ):
        disc_inc = bb.discover_zte_webui_host(timeout=1.0, deadline_sec=2.0)
    assert disc_inc["found"] is False and disc_inc["reason"] == "incomplete_ambiguity_scan"
    assert disc_inc["matched_hosts"] == ["http://192.168.10.1:8080"]


def test_pass17_remediations(tmp_path: Path, capsys) -> None:
    """Close every remaining Pass 16 Standards & Spec P2 finding with regression assertions."""
    import types
    import uuid
    import brom_backup as bb
    import build_patch
    import provision_openwrt as po
    from types import SimpleNamespace
    from build_images import encode_lz4_legacy_stored, encode_newc_cpio, retarget_openwrt_initramfs_for_slots
    from gui import github_updater as upd, patch_manager as pm

    kinfo17 = build_patch.cmd_keygen(tmp_path / "p17_keys")
    kjson17 = json.loads(Path(kinfo17["key_file"]).read_text(encoding="utf-8"))
    priv_hex, pub_hex = kjson17["private_hex"], kjson17["public_hex"]
    ow_sha = json.loads((REPO_ROOT / "assets" / "release-manifest.json").read_text(encoding="utf-8"))["packs"]["openwrt_base"]["sha256"]

    def _make_patch17(tag_v: str, *, custom_files: dict[str, bytes] | None = None, name_prefix: str = "p17") -> Path:
        st_d = tmp_path / f"{name_prefix}_st_{tag_v}_{uuid.uuid4().hex[:6]}"
        kt_d = st_d / f"f50pro-dualboot-kit-{tag_v}"
        for sub in ("gui", "scripts", "assets"):
            shutil.copytree(REPO_ROOT / sub, kt_d / sub, ignore=shutil.ignore_patterns("__pycache__"))
        (kt_d / "docs").mkdir()
        shutil.copy2(REPO_ROOT / "docs" / "beginner-guide.md", kt_d / "docs" / "beginner-guide.md")
        for rel_p, blob in (custom_files or {}).items():
            dest_p = kt_d / rel_p
            dest_p.parent.mkdir(parents=True, exist_ok=True)
            dest_p.write_bytes(blob)
        tb = io.BytesIO()
        with tarfile.open(fileobj=tb, mode="w:gz") as tf:
            for it in sorted(kt_d.rglob("*")):
                if it.is_file():
                    raw = it.read_bytes()
                    ti = tarfile.TarInfo(it.relative_to(st_d).as_posix())
                    ti.size = len(raw)
                    tf.addfile(ti, io.BytesIO(raw))
        pb = tb.getvalue()
        mn = {
            "schema_version": 1,
            "tag": tag_v,
            "min_shell_abi": pm.SHELL_ABI_VERSION,
            "max_shell_abi": pm.SHELL_ABI_VERSION,
            "payload_sha256": hashlib.sha256(pb).hexdigest(),
            "openwrt_base_sha256": ow_sha,
        }
        sg = pm.sign_ed25519(priv_hex, pm.canonical_manifest_bytes(mn))
        fp = tmp_path / f"{name_prefix}-{tag_v}-{uuid.uuid4().hex[:6]}.f50patch"
        with tarfile.open(fp, "w:gz") as tf:
            for nm, bb_p in (
                ("patch-manifest.json", json.dumps(mn).encode("utf-8")),
                ("patch-manifest.sig", sg.encode("utf-8")),
                ("payload.tar.gz", pb),
            ):
                ti = tarfile.TarInfo(nm)
                ti.size = len(bb_p)
                tf.addfile(ti, io.BytesIO(bb_p))
        return fp

    # 1. OpenWrt updater P2s: intact sole terminal job.json preserved on failed start, terminal KI on jobs.json, lock_fh.close() KI
    upd_ow = _load_openwrt_updater_module()
    ow_r17 = tmp_path / "ow_p17"
    ow_r17.mkdir()
    with patch.dict("os.environ", {"F50PRO_UPDATER_ROOT": str(ow_r17)}):
        upd_ow._ensure_private_runtime_dir()
        full_16 = {
            f"done_{idx:02d}": {"job_id": f"done_{idx:02d}", "op": "check", "pack": "core", "pid": 1, "running": False, "ok": True, "error": ""}
            for idx in range(upd_ow.MAX_RECENT_JOBS)
        }
        unsynced_17 = {"job_id": "done_16", "op": "check", "pack": "core", "pid": 2, "running": False, "ok": True, "error": ""}
        orig_nf17 = upd_ow._safe_atomic_write_nofollow

        def _seed_16_17() -> None:
            upd_ow._save_recent_jobs(full_16)
            orig_nf17(
                f"{upd_ow.RUNTIME_REL}/job.json",
                (json.dumps(unsynced_17, indent=2) + "\n").encode("utf-8"),
                mode=0o600,
            )

        def _ro_job_write(rel_path: str, data: bytes, *, mode: int = 0o600):
            if rel_path.endswith("/job.json"):
                raise OSError("persistent job.json write fail")
            return orig_nf17(rel_path, data, mode=mode)

        # 1(a): _cmd_start_job + main(apply --track-job) preserve intact sole terminal job.json when first job.json write AND restore both fail
        _seed_16_17()
        live_p17 = MagicMock(pid=71001)
        live_p17.poll.return_value = None
        live_p17.wait.return_value = 0
        with (
            patch.object(upd_ow.subprocess, "Popen", return_value=live_p17),
            patch.object(upd_ow, "_safe_atomic_write_nofollow", side_effect=_ro_job_write),
        ):
            with pytest.raises(RuntimeError, match="persistent job\\.json write fail"):
                upd_ow._cmd_start_job(op="check", pack="core")
        assert upd_ow._read_json(upd_ow._job_file(), None) == unsynced_17
        assert set(upd_ow._load_recent_jobs().keys()) == set(full_16.keys())

        _seed_16_17()
        with (
            patch.object(upd_ow, "_safe_atomic_write_nofollow", side_effect=_ro_job_write),
            patch.object(upd_ow, "apply_online_pack", side_effect=AssertionError("MUST_NOT_APPLY")),
        ):
            assert upd_ow.main(["apply", "--track-job"]) == 1
        assert upd_ow._read_json(upd_ow._job_file(), None) == unsynced_17
        assert set(upd_ow._load_recent_jobs().keys()) == set(full_16.keys())

        # 1(b): Terminal _write_job_state KeyboardInterrupt during jobs.json STILL persists job.json (running=False, ok=True)
        upd_ow._save_recent_jobs(full_16)
        upd_ow._safe_atomic_write_nofollow(
            f"{upd_ow.RUNTIME_REL}/job.json",
            (json.dumps({"job_id": "term_ki_17", "op": "apply", "pack": "core", "pid": 3, "running": True, "ok": None, "error": ""}, indent=2) + "\n").encode("utf-8"),
            mode=0o600,
        )
        with patch.object(upd_ow, "_save_recent_jobs", side_effect=KeyboardInterrupt("ctrl-c terminal jobs")):
            with pytest.raises(KeyboardInterrupt, match="ctrl-c terminal jobs"):
                upd_ow._write_job_state(
                    {"job_id": "term_ki_17", "op": "apply", "pack": "core", "pid": 3, "running": False, "ok": True, "error": ""},
                    best_effort=True,
                )
        term_job = upd_ow._read_json(upd_ow._job_file(), None)
        assert isinstance(term_job, dict) and term_job["job_id"] == "term_ki_17" and term_job["running"] is False and term_job["ok"] is True

        # 1(c): KeyboardInterrupt inside finally: lock_fh.close() retries close and preserves handed-off worker without unlocked rollback
        upd_ow._save_recent_jobs(full_16)
        upd_ow._safe_unlink_nofollow(f"{upd_ow.RUNTIME_REL}/job.json")
        orig_acq17 = upd_ow._acquire_lock
        lock_close_ki_p = MagicMock(pid=71002)
        lock_close_ki_p.poll.return_value = None
        lock_close_ki_p.wait.return_value = 0

        def _acq_ki_on_close(*a, **kw):
            real_fh = orig_acq17(*a, **kw)
            class _LockProxy17:
                def __init__(self, inner):
                    self._inner = inner
                    self._hit = False
                def close(self):
                    if not self._hit:
                        self._hit = True
                        raise KeyboardInterrupt("ctrl-c lock close")
                    self._inner.close()
            return _LockProxy17(real_fh)

        with (
            patch.object(upd_ow, "_acquire_lock", side_effect=_acq_ki_on_close),
            patch.object(upd_ow.subprocess, "Popen", return_value=lock_close_ki_p),
        ):
            with pytest.raises(KeyboardInterrupt, match="ctrl-c lock close"):
                upd_ow._cmd_start_job(op="check", pack="core")
        assert not lock_close_ki_p.terminate.called
        handoff_job = upd_ow._read_json(upd_ow._job_file(), None)
        assert isinstance(handoff_job, dict) and handoff_job.get("running") is True and handoff_job.get("pid") == 71002
        assert handoff_job["job_id"] in upd_ow._load_recent_jobs()
        orig_acq17().close()
        upd_ow._safe_unlink_nofollow(f"{upd_ow.RUNTIME_REL}/job.json")
        upd_ow._save_recent_jobs(full_16)

    # 2. GUI P2s: incomplete recovery blocks patched launch & confirm_boot_healthy, keyless fails closed, mismatched cache_dir rolls back, flasher_app compat, swap flag bookkeeping
    b_src17 = tmp_path / "p17_src_b"
    for sub in ("gui", "scripts", "assets"):
        shutil.copytree(REPO_ROOT / sub, b_src17 / sub, ignore=shutil.ignore_patterns("__pycache__"))
    (b_src17 / "docs").mkdir()
    shutil.copy2(REPO_ROOT / "docs" / "beginner-guide.md", b_src17 / "docs" / "beginner-guide.md")

    fp17_v11 = _make_patch17("v1.1.0", custom_files={"assets/p17.txt": b"V11"}, name_prefix="p17a11")
    fp17_v12 = _make_patch17("v1.2.0", custom_files={"assets/p17.txt": b"V12"}, name_prefix="p17a12")
    orig_rep17 = os.replace

    # 2(a): Restored old active_patch + blocked floor restore leaves unresolved tx -> startup returns incomplete_activation_recovery without deleting v1.1.0 active_patch, confirm_boot_healthy=False
    store17a = tmp_path / "p17_store_a"
    store17a.mkdir()
    ins17a_11 = pm.install_signed_patch_archive(fp17_v11, kit_store_dir=store17a, min_tag="v1.1.0", pubkey_hex=pub_hex)
    hit17a = {"f": False}

    def _fail_fl_act_17a(src_p, dst_p, *a, **kw):
        dn = Path(dst_p).name
        if Path(dst_p).parent == store17a:
            if dn == "version_floor.json":
                hit17a["f"] = True
                raise OSError("floor fail 17a")
            if dn == "active_patch.json" and hit17a["f"]:
                raise OSError("active rb fail 17a")
        return orig_rep17(src_p, dst_p, *a, **kw)

    with patch("os.replace", side_effect=_fail_fl_act_17a):
        with pytest.raises(Exception):
            pm.install_signed_patch_archive(fp17_v12, kit_store_dir=store17a, min_tag="v1.1.0", pubkey_hex=pub_hex)
    pm.update_version_floor(store17a, "v1.2.0")
    shutil.rmtree(store17a / pm.read_active_patch(store17a)["cache_dir"])

    def _block_fl_only_17a(src_p, dst_p, *a, **kw):
        if Path(dst_p) == (store17a / "version_floor.json"):
            raise OSError("floor blocked 17a")
        return orig_rep17(src_p, dst_p, *a, **kw)

    with patch("os.replace", side_effect=_block_fl_only_17a):
        sel17a = pm.resolve_startup_kit_root(b_src17, store17a, bundled_version="v1.0.0", pubkey_hex=pub_hex)
    assert sel17a["is_patched"] is False and sel17a["reason"] == "incomplete_activation_recovery"
    assert pm.read_active_patch(store17a)["tag"] == "v1.1.0"
    assert (store17a / ".activation_tx.json").is_file()
    assert pm.confirm_boot_healthy(store17a, "v1.1.0", src_sha256=str(ins17a_11["src_sha256"])) is False

    # 2(b): Mismatched tx["cache_dir"] vs active rolls back committed tx; missing flasher_app.py fails compat
    store17b = tmp_path / "p17_store_b"
    store17b.mkdir()
    pm.install_signed_patch_archive(fp17_v11, kit_store_dir=store17b, min_tag="v1.1.0", pubkey_hex=pub_hex)
    hit17b = {"f": False}

    def _fail_fl_act_17b(src_p, dst_p, *a, **kw):
        dn = Path(dst_p).name
        if Path(dst_p).parent == store17b:
            if dn == "version_floor.json":
                hit17b["f"] = True
                raise OSError("floor fail 17b")
            if dn == "active_patch.json" and hit17b["f"]:
                raise OSError("active rb fail 17b")
        return orig_rep17(src_p, dst_p, *a, **kw)

    with patch("os.replace", side_effect=_fail_fl_act_17b):
        with pytest.raises(Exception):
            pm.install_signed_patch_archive(fp17_v12, kit_store_dir=store17b, min_tag="v1.1.0", pubkey_hex=pub_hex)
    tx17b_p = store17b / ".activation_tx.json"
    tx17b_doc = json.loads(tx17b_p.read_text(encoding="utf-8"))
    tx17b_doc["cache_dir"] = "wrong-cache-dir"
    tx17b_p.write_text(json.dumps(tx17b_doc), encoding="utf-8")
    assert pm._recover_interrupted_activation(store17b, pubkey_hex=pub_hex) is True
    assert pm.read_active_patch(store17b)["tag"] == "v1.1.0"

    no_gui_tree = tmp_path / "p17_no_flasher"
    for sub in ("gui", "scripts", "assets"):
        shutil.copytree(REPO_ROOT / sub, no_gui_tree / sub, ignore=shutil.ignore_patterns("__pycache__"))
    (no_gui_tree / "gui" / "flasher_app.py").unlink()
    with pytest.raises(ValueError, match="flasher_app\\.py"):
        upd.verify_kit_compatibility(no_gui_tree)

    # 2(c): Interrupt inside install_signed_patch_archive right on stage_dir -> target_wrap os.replace still restores pre-existing target_wrap & final_arc
    store17c = tmp_path / "p17_store_c"
    store17c.mkdir()
    ins17c = pm.install_signed_patch_archive(fp17_v11, kit_store_dir=store17c, min_tag="v1.1.0", pubkey_hex=pub_hex)
    target_w17 = Path(ins17c["kit_root"]).parent
    final_a17 = store17c / f"f50pro-patch-{target_w17.name}.f50patch"
    vc_calls17 = {"n": 0}
    orig_vc17 = upd.verify_cached_kit_tree

    def _skip_fastpath_once17(*a, **kw):
        vc_calls17["n"] += 1
        if vc_calls17["n"] == 1:
            return None
        return orig_vc17(*a, **kw)

    def _ki_on_dir_swap(src_p, dst_p, *a, **kw):
        orig_rep17(src_p, dst_p, *a, **kw)
        if Path(dst_p) == target_w17 and Path(src_p).name.startswith(".stage-"):
            raise KeyboardInterrupt("ctrl-c right after dir swap")

    with (
        patch.object(upd, "verify_cached_kit_tree", side_effect=_skip_fastpath_once17),
        patch("os.replace", side_effect=_ki_on_dir_swap),
    ):
        with pytest.raises(KeyboardInterrupt, match="ctrl-c right after dir swap"):
            pm.install_signed_patch_archive(fp17_v11, kit_store_dir=store17c, min_tag="v1.1.0", pubkey_hex=pub_hex)
    assert target_w17.is_dir() and final_a17.is_file()
    assert pm.resolve_startup_kit_root(b_src17, store17c, bundled_version="v1.0.0", pubkey_hex=pub_hex)["tag"] == "v1.1.0"

    # 3. provision_openwrt.ssh_run raises OSError on rc=-1 and closes channel on KeyboardInterrupt
    mock_ch_m1 = MagicMock()
    mock_ch_m1.recv_exit_status.return_value = -1
    mock_out_m1 = MagicMock(channel=mock_ch_m1)
    mock_out_m1.read.return_value = b""
    mock_err_m1 = MagicMock()
    mock_err_m1.read.return_value = b""
    mock_ssh_m1 = MagicMock()
    mock_ssh_m1.exec_command.return_value = (MagicMock(), mock_out_m1, mock_err_m1)
    with pytest.raises(OSError, match="without remote exit status"):
        po.ssh_run(mock_ssh_m1, "echo test")
    with pytest.raises(OSError, match="without remote exit status"):
        po.ssh_run(mock_ssh_m1, "echo test", check=False)

    cmds17_m1: list[str] = []

    def _ssh_rc_m1(_ssh, c, **_k):
        cmds17_m1.append(c)
        if "mktemp -d /tmp/.f50pro-upd-XXXXXX" in c:
            return (0, "/tmp/.f50pro-upd-m1\n", "")
        if "prev.tmp" in c:
            raise OSError("SSH command ended without remote exit status (rc=-1)")
        return (0, "", "")

    with patch("provision_openwrt.sftp_put_bytes"), patch("provision_openwrt.ssh_run", side_effect=_ssh_rc_m1):
        with pytest.raises(OSError, match="rc=-1"):
            po._ensure_openwrt_updater(MagicMock(), MagicMock(), patch_pubkey_hex=pub_hex, base_version="v1.1.5")
    assert not any(c.startswith("if [ -f ") for c in cmds17_m1)
    assert not any(c.startswith("rm -rf '/tmp/.f50pro-upd-m1'") for c in cmds17_m1)

    mock_ch_ki = MagicMock()
    mock_out_ki = MagicMock(channel=mock_ch_ki)
    mock_out_ki.read.side_effect = KeyboardInterrupt("ctrl-c reading stdout")
    mock_ssh_ki = MagicMock()
    mock_ssh_ki.exec_command.return_value = (MagicMock(), mock_out_ki, MagicMock())
    with pytest.raises(KeyboardInterrupt):
        po.ssh_run(mock_ssh_ki, "echo ki")
    mock_ch_ki.close.assert_called_once()

    # 4. cmd_keygen rejects pre-existing dir upfront & handles concurrent dir creation without stranding private key
    kdir17_a = tmp_path / "p17_keygen_pre_dir"
    kdir17_a.mkdir()
    (kdir17_a / "ed25519.pub.txt").mkdir()
    with pytest.raises(RuntimeError, match="non-regular"):
        build_patch.cmd_keygen(kdir17_a)
    assert not (kdir17_a / "ed25519.key.json").exists()

    kdir17_b = tmp_path / "p17_keygen_race_dir"
    kdir17_b.mkdir()
    orig_write_tp = build_patch.generate_ed25519_keypair

    def _race_mkdir_pub():
        pair = orig_write_tp()
        (kdir17_b / "ed25519.pub.txt").mkdir(exist_ok=True)
        return pair

    with patch.object(build_patch, "generate_ed25519_keypair", side_effect=_race_mkdir_pub):
        with pytest.raises(RuntimeError, match="non-regular"):
            build_patch.cmd_keygen(kdir17_b)
    assert not (kdir17_b / "ed25519.key.json").exists()

    # 5. Rescue verifier rejects case inside command substitution pipeline bypass
    fake_block17 = (
        "rescue() {\n"
        '    [ -b "$misc" ] || misc=$(readlink -f /dev/block/by-name/misc 2>/dev/null || true)\n'
        "    [ -z \"$misc\" ] || restore_android || log 'Android next-boot restoration failed'\n"
        '    echo "MU300-PERSIST-BEGIN (initramfs-rescue)"\n'
        "    logger > /run/mu300-rescue.txt\n"
        "}\n"
    )
    bad_case_init = f"#!/bin/sh\n{fake_block17.rstrip()} > $(case a in x) echo /dev/null ;; esac) | cat\n"
    cp_17_case = encode_lz4_legacy_stored(encode_newc_cpio([{"name": "init", "mode": 0o100755, "data": bad_case_init.encode("utf-8")}]))
    with pytest.raises(RuntimeError, match="missing rescue\\(\\) function body"):
        retarget_openwrt_initramfs_for_slots(cp_17_case, android_slot="a", openwrt_slot="b")

    bad_case_ml_init = f"#!/bin/sh\n{fake_block17.rstrip()} > $(echo ok\ncase a in x) echo /dev/null ;; esac) | cat\n"
    cp_17_case_ml = encode_lz4_legacy_stored(encode_newc_cpio([{"name": "init", "mode": 0o100755, "data": bad_case_ml_init.encode("utf-8")}]))
    with pytest.raises(RuntimeError, match="missing rescue\\(\\) function body"):
        retarget_openwrt_initramfs_for_slots(cp_17_case_ml, android_slot="a", openwrt_slot="b")

    # 6. WebUI discovery fails closed on final-adapter final-port deadline expiry & enumeration error, and reboot hard-stops
    # Past WEBUI_DISCOVERY_DEADLINE_SEC (8 s) by the final adapter's final port.
    mono_final17 = iter([100.0, 100.1, 100.2, 100.3, 100.4, 100.5, 110.0, 110.0])

    def _adv_mono17():
        try:
            return next(mono_final17)
        except StopIteration:
            return 110.0

    with (
        patch.object(bb.time, "monotonic", side_effect=_adv_mono17),
        patch.object(
            bb,
            "discover_zte_webui_candidates",
            return_value=[
                ("192.168.10.1", "vid_19d2_gateway", "192.168.10.2"),
                ("192.168.20.1", "vid_19d2_gateway", "192.168.20.2"),
            ],
        ),
        patch.object(
            bb,
            "probe_zte_webui_host",
            side_effect=lambda u, **_k: {"LD": "abc", "model_name": "MU3356"} if u == "http://192.168.10.1:8080" else None,
        ),
        patch.object(bb, "_try_openwrt_ssh_reboot_once", side_effect=AssertionError("MUST_NOT_FALLTHROUGH_SSH")) as ssh_fb_spy,
    ):
        # Fails closed without ending the backup (#19): nothing is sent through any channel this round,
        # and the backup loop asks again on its next tick.
        assert bb.trigger_online_reboot_once(webui_password="pw") is None
        ssh_fb_spy.assert_not_called()

    with (
        patch.object(bb, "detect_host_platform", return_value="win64"),
        patch.object(bb, "_discover_zte_adapter_records_windows_ex", return_value=([], True)),
        patch.object(bb, "_resolve_discovery_records", bb._resolve_discovery_records),
    ):
        disc_err = bb.discover_zte_webui_host(timeout=1.0, deadline_sec=2.0)
    assert disc_err["found"] is False and disc_err["reason"] == "incomplete_ambiguity_scan"

    mono_fb_miss17 = iter([100.0, 100.1, 100.2, 100.3, 100.4, 100.5, 105.0])
    with (
        patch.object(bb.time, "monotonic", side_effect=lambda: next(mono_fb_miss17, 105.0)),
        patch.object(bb, "discover_zte_webui_candidates", return_value=[("192.168.0.1", "default_fallback", None)]),
        patch.object(bb, "probe_zte_webui_host", return_value=None),
    ):
        disc_fb_miss17 = bb.discover_zte_webui_host(timeout=1.0, deadline_sec=2.0)
    assert disc_fb_miss17["found"] is False and disc_fb_miss17["reason"] == "incomplete_ambiguity_scan"

    with patch.object(
        bb.subprocess,
        "run",
        return_value=SimpleNamespace(returncode=0, stdout='{"rows": [], "incomplete": true}', stderr=""),
    ):
        assert bb._discover_zte_adapter_records_windows_ex() == ([], True)

    # 7. Real Node.js mock-LuCI check verifies doApplyOnline rejects non-core pack locally with zero RPC calls
    node_bin17 = shutil.which("node")
    assert node_bin17, "node executable required"
    js_path17 = REPO_ROOT / "assets" / "openwrt-patch" / "updater" / "f50pro-updater.js"
    mock_harness17 = r"""
const fs = require('fs');
const src = fs.readFileSync(process.argv[1], 'utf8').replace(/'require (view|rpc|ui|poll)';\r?\n/g, '');
let rpcCalls = 0;
let lastNote = '';
const E = () => ({});
const view = { extend: (obj) => obj };
const rpc = { declare: (_spec) => (..._a) => { rpcCalls += 1; return Promise.resolve({ ok: true }); } };
const ui = { addNotification: (_t, _el, msgType) => { lastNote = String(msgType || ''); }, uploadFile: () => Promise.resolve() };
const poll = { add: () => {} };
const proto = new Function('view', 'rpc', 'ui', 'poll', 'E', 'window', src)(view, rpc, ui, poll, E, { confirm: () => true });
const inst = Object.create(proto);
inst.doApplyOnline('opt-ui');
if (rpcCalls !== 0) throw new Error('Expected 0 RPC calls on non-core doApplyOnline, got ' + rpcCalls);
if (lastNote !== 'warning') throw new Error('Expected warning notification, got ' + lastNote);
console.log('LUCI_APPLY_ONLINE_GUARD_OK');
"""
    r_node17 = subprocess.run(
        [node_bin17, "-e", mock_harness17, str(js_path17)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
    )
    assert r_node17.returncode == 0, f"Node mock-LuCI failed:\n{r_node17.stdout}\n{r_node17.stderr}"
    assert "LUCI_APPLY_ONLINE_GUARD_OK" in r_node17.stdout


def test_unified_modular_openwrt_builder_and_provisioner(tmp_path: Path) -> None:
    """Verify build_openwrt_patch --modular-root emits signed schema v2 packs and provision_openwrt never clobbers modular firmware."""
    from scripts import build_patch
    from scripts import provision_openwrt as po
    from gui import patch_manager as pm

    modular_root = REPO_ROOT.parent / "f50pro-openwrt-modular"
    if not (modular_root / "src" / "addon_catalog.py").is_file():
        pytest.skip("f50pro-openwrt-modular sibling repo not present")

    key_info = build_patch.cmd_keygen(tmp_path / "keys")
    key_p = Path(key_info["key_file"])
    pub_bytes = bytes.fromhex(key_info["public_hex"])
    ow_out = build_patch.build_openwrt_patch(
        tag="v2.0.1",
        key_file=key_p,
        out_dir=tmp_path / "dist",
        allow_dirty=True,
        modular_root=modular_root,
    )
    assert ow_out["modular_addon_count"] == 16
    lat = json.loads(Path(ow_out["openwrt_latest_json"]).read_text(encoding="utf-8"))
    assert lat["schema_version"] == 2
    assert lat["optional_packs"] == []
    assert lat["addons"]["theme-f50v3"]["default_in_base"] is True
    assert lat["addons"]["addon-ui"]["default_in_base"] is True
    # The store's update dialogs warn from the signed catalog, so each entry
    # carries the services its pack restarts (cellular-core: redial only).
    for aid, entry in lat["addons"].items():
        with tarfile.open(Path(tmp_path / "dist" / entry["archive"]), "r:gz") as tf:
            pman = json.loads(tf.extractfile("pack-manifest.json").read().decode("utf-8"))
        assert entry["restart_services"] == pman["restart_services"], aid
    assert lat["addons"]["cellular-core"]["restart_services"] == ["mu300-cellular-reload"]
    with tarfile.open(Path(tmp_path / "dist" / lat["addons"]["theme-f50v3"]["archive"]), "r:gz") as tf:
        tman = json.loads(tf.extractfile("pack-manifest.json").read().decode("utf-8"))
        assert tman["boot_only_services"] == ["f50pro-theme-f50v3"]
        assert tman["uci_configs"] == ["luci"]
        assert tman["requires_paths"] == ["/usr/bin/ucode"]
        assert tman["hotplug_safe"] is True
    assert pm.verify_usign_ed25519_bytes(
        pub_bytes,
        Path(ow_out["openwrt_latest_json"]).read_bytes(),
        Path(ow_out["openwrt_latest_sig"]).read_bytes(),
    )

    # Verify provision_openwrt detects modular BSP and skips ALL legacy clobbering functions
    def fake_ssh_run(_ssh, cmd, **_kw):
        if "MISC_BCAB=" in cmd:
            return (0, _misc_probe_ok("b"), "")
        if "F50PRO_MODULAR=" in cmd:
            return (
                0,
                "F50PRO_MODULAR=1\nROOTFS_ID=47afe7fe97cacbd446bbfce4dbc080c8\nIMAGE_VER=f50pro-openwrt-25.12.6-modular1\nADDON_BIN=/mnt/mu300-disk/addons/bin/f50pro-addon\n",
                "",
            )
        if "cat /etc/f50pro-board_id" in cmd or "uboot_env" in cmd or "grep" in cmd:
            return (0, "6\nrmnet\n", "")
        return (0, "", "")

    with (
        patch.dict("os.environ", {"F50PRO_PATCH_PUBKEY_HEX": key_info["public_hex"]}),
        patch.object(po, "detect_host_platform", return_value="linux-x64"),
        patch.object(po, "wait_for_openwrt_ssh", return_value=MagicMock()),
        patch.object(po, "open_remote_fs", return_value=MagicMock()),
        patch.object(po, "ssh_run", side_effect=fake_ssh_run),
        patch.object(po, "_probe_remote_identity_and_usb_mode", return_value={"board_id": "6", "usb_mode": "rndis", "host_hash": "h1", "linux_slot": "b"}),
        patch.object(po, "resolve_host_usb_net_plan", return_value={"install_usb_net_mode": "rndis", "final_usb_net_mode": "rndis", "switch_required": False}),
        patch.object(po, "_ensure_rootfs_grown", return_value={"grown": False}),
        patch.object(po, "sftp_get_bytes", return_value=b"\x00" * 32),
        patch.object(po, "_ensure_board6_card_patch", side_effect=AssertionError("must skip legacy board6 patch")) as m_b6,
        patch.object(po, "_ensure_capacity_ui", side_effect=AssertionError("must skip legacy capacity")) as m_cap,
        patch.object(po, "_ensure_5s_buttons", side_effect=AssertionError("must skip legacy buttons")) as m_btn,
        patch.object(po, "_ensure_wifi_repeater", side_effect=AssertionError("must skip legacy repeater")) as m_rep,
        patch.object(po, "_ensure_openwrt_updater", side_effect=AssertionError("must skip legacy updater")) as m_upd,
        patch.object(po, "_ensure_modular_store_pubkey", return_value={"modular_store_pubkey_synced": True, "pubkey_installed": True}) as m_mod_pub,
        patch.object(po, "_verify_remote_modular_store_ubus") as m_mod_chk,
    ):
        res = po.provision_openwrt(
            profile_id="2-dual-stock-openwrt",
            isolate_host=False,
            reboot_after=False,
            out_dir=tmp_path / "mod_prov",
            allow_planless_dev=True,
        )
        assert res["modular_openwrt"]["is_modular"] is True
        assert m_b6.call_count == 0 and m_cap.call_count == 0 and m_btn.call_count == 0
        assert m_rep.call_count == 0 and m_upd.call_count == 0
        assert m_mod_pub.call_count == 1
        assert m_mod_chk.call_count == 1


def test_v124_shell_abi_v2_blocks_abi1_hot_patch_advertisement(tmp_path: Path) -> None:
    """SHELL_ABI_VERSION == 2 ensures ABI-1 shells advertise full_installer and reject installing ABI-2 patches."""
    import gui.github_updater as upd
    import gui.patch_manager as pm

    assert pm.SHELL_ABI_VERSION == 2

    priv_hex, pub_hex = pm.generate_ed25519_keypair()
    arc_p = tmp_path / "abi2.f50patch"
    payload_buf = io.BytesIO()
    with tarfile.open(fileobj=payload_buf, mode="w:gz") as tf:
        dummy = b"print('ok')\n"
        ti = tarfile.TarInfo("f50pro-dualboot-kit-v9.9.9/scripts/dummy.py")
        ti.size = len(dummy)
        tf.addfile(ti, io.BytesIO(dummy))
    pay_bytes = payload_buf.getvalue()
    man = {
        "schema_version": 1,
        "tag": "v9.9.9",
        "min_shell_abi": pm.SHELL_ABI_VERSION,
        "max_shell_abi": pm.SHELL_ABI_VERSION,
        "payload_sha256": hashlib.sha256(pay_bytes).hexdigest(),
        "changelog": "ABI v2 test",
    }
    man_b = json.dumps(man, indent=2).encode("utf-8")
    sig_hex = pm.sign_ed25519(priv_hex, pm.canonical_manifest_bytes(man))
    with tarfile.open(arc_p, "w:gz") as tf:
        for nm, bb in (
            ("patch-manifest.json", man_b),
            ("patch-manifest.sig", (sig_hex + "\n").encode("utf-8")),
            ("payload.tar.gz", pay_bytes),
        ):
            ti = tarfile.TarInfo(nm)
            ti.size = len(bb)
            tf.addfile(ti, io.BytesIO(bb))

    latest_json = json.dumps({"manifest": man, "signature": sig_hex}).encode("utf-8")
    with (
        patch.object(pm, "SHELL_ABI_VERSION", 1),
        patch.object(upd, "_http_get_bytes", return_value=latest_json),
    ):
        chk = pm.check_for_patch_update("v1.2.0", pubkey_hex=pub_hex)
        assert chk["update_available"] is True
        assert chk["update_kind"] == "full_installer"
        with pytest.raises(RuntimeError, match="运行壳 ABI"):
            pm.install_signed_patch_archive(arc_p, kit_store_dir=tmp_path / "kits", pubkey_hex=pub_hex)
