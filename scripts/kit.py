"""Unified CLI and one-click turnkey entrypoint for ZTE F50 Pro (MU3356: B15 / B16 / B28) dual-boot provisioning."""
from __future__ import annotations

import argparse
import importlib
import json
import os
import shutil
import socket
import sys
import traceback
from pathlib import Path
from typing import Any

from brom_backup import run_brom_backup, run_brom_backup_session, verify_backup_dir
from build_images import build_profile
from common import (
    DEFAULT_CACHE_DIR,
    DEFAULT_TOOLS_DIR,
    MANIFEST_PATH,
    PROFILES,
    REPO_ROOT,
    AuthContext,
    detect_host_platform,
    heartbeat_scope,
    read_json,
    read_verified_json,
    resolve_auth_context,
    resolve_tool,
    session_heartbeat,
    write_json,
)
from fetch_assets import (
    PROFILE_PACK_MAP,
    fetch_and_extract,
    interactive_select,
    list_available_packs,
)
from flash_images import execute_flash, execute_rollback_a
from host_network import audit_default_routes
from inspect_backup import inspect_backup_dir
from provision_android import provision_android
from provision_openwrt import (
    VALID_USB_NET_MODES,
    _assert_openwrt_updater_pubkey_ready,
    add_cfgpull_arguments,
    provision_openwrt,
    validate_openwrt_wifi_password,
)
from rescue_tools import RESCUE_MODES, RESCUE_TARGETS, execute_rescue_slot, reconcile_workspace_state
from verify_e2e import verify_environment

# Worker protocol version checked by the Windows GUI updater before activating a downloaded kit.
KIT_PROTOCOL_VERSION = 2

# Filled by main() so that a later failure report names the command and never prints these secrets.
_FAILURE_CONTEXT: dict[str, Any] = {"command": "", "profile": "", "secrets": []}
_SECRET_ARGS = ("webui_password", "wifi_password", "root_password", "user_account_password", "wifi_ssid", "adb_serial")


def _rel(p: Path) -> Path:
    return p if p.is_absolute() else (REPO_ROOT / p)


def run_preflight(
    *,
    tools_dir: Path = DEFAULT_TOOLS_DIR,
    adb_pubkey: Path | None = None,
    operation: str = "all",
    profile: str | None = None,
    expected_active_os: str = "auto",
) -> dict[str, Any]:
    """Verify host Python modules, extracted tools, ADB RSA pubkey, and route hygiene without touching devices."""
    plat = detect_host_platform()
    mods = {}
    for mod in ("paramiko", "serial", "pytest"):
        try:
            importlib.import_module(mod)
            mods[mod] = True
        except ImportError:
            mods[mod] = False

    tools: dict[str, str | None] = {}
    for t in ("spd_dump", "adb"):
        try:
            tools[t] = str(resolve_tool(t, tools_dir, platform_id=plat))
        except FileNotFoundError:
            tools[t] = None
    if plat == "android-arm64":
        try:
            tools["spd_dump_termux_usb"] = str(
                resolve_tool("spd_dump", tools_dir, platform_id=plat, prefer_variant="termux-usb")
            )
        except FileNotFoundError:
            tools["spd_dump_termux_usb"] = None

    need_android = profile is None or PROFILES.get(profile, {}).get("android_root", False)
    need_openwrt = profile is None or PROFILES.get(profile, {}).get("openwrt", False)
    win_serial = ("serial",) if (plat == "win64" and need_openwrt) else ()
    req_mods: tuple[str, ...] = ("paramiko", *win_serial)
    req_tools: tuple[str, ...] = ("spd_dump", "adb") if need_android else ("spd_dump",)
    if operation in ("backup", "flash"):
        req_mods = ()
        req_tools = ("spd_dump",)
    elif operation == "provision-openwrt":
        req_mods = ("paramiko", *win_serial)
        req_tools = ()
    elif operation == "provision-android":
        req_mods = ("paramiko", *win_serial) if profile == "3-dual-full" else ()
        req_tools = ("adb",)
    elif operation in ("verify", "probe"):
        req_mods = ("paramiko",)
        req_tools = ("adb",) if (profile and need_android) else ()
        if operation == "verify":
            requires_adb = expected_active_os == "android" or (
                expected_active_os == "auto" and need_android and not need_openwrt
            )
            req_tools = ("adb",) if requires_adb else ()

    missing_modules = [m for m in req_mods if not mods.get(m)]
    missing_tools = [t for t in req_tools if not tools.get(t)]
    blocking_reasons: list[str] = []
    if missing_modules:
        blocking_reasons.append(f"Missing required Python modules: {missing_modules}")
    if missing_tools:
        blocking_reasons.append(f"Missing required host tools for {operation}: {missing_tools}")

    key_path = adb_pubkey or (Path.home() / ".android" / "adbkey.pub")
    if operation in ("auto", "build") and need_android and not key_path.is_file():
        blocking_reasons.append(
            f"Missing ADB RSA public key required for Android root profile: {key_path} "
            "(run bootstrap script or `adb keygen ~/.android/adbkey`)"
        )
    report: dict[str, Any] = {
        "python": sys.version.split()[0],
        "platform": sys.platform,
        "host_platform": plat,
        "operation": operation,
        "profile": profile,
        "ready": not blocking_reasons,
        "missing_modules": missing_modules,
        "missing_tools": missing_tools,
        "blocking_reasons": blocking_reasons,
        "modules": mods,
        "tools": tools,
        "adb_pubkey_present": key_path.is_file(),
        "adb_pubkey_path": str(key_path),
        "host_routes": audit_default_routes(include_zte_android=True),
        "profiles": list(PROFILES.keys()),
    }
    if plat in ("linux-x64", "linux-arm64"):
        report["linux_udev_rules_installed"] = Path("/etc/udev/rules.d/99-unisoc-f50pro.rules").is_file()
        report["is_root"] = hasattr(os, "geteuid") and os.geteuid() == 0
    elif plat == "macos":
        report["is_root"] = hasattr(os, "geteuid") and os.geteuid() == 0
    elif plat == "android-arm64":
        report["is_root"] = hasattr(os, "geteuid") and os.geteuid() == 0
        report["termux_env"] = {
            "su": shutil.which("su"),
            "termux_usb": shutil.which("termux-usb"),
            "termux_adb": shutil.which("termux-adb"),
        }
    return report


def assert_preflight_ready(
    *,
    operation: str,
    tools_dir: Path = DEFAULT_TOOLS_DIR,
    profile: str | None = None,
    adb_pubkey: Path | None = None,
    expected_active_os: str = "auto",
) -> dict[str, Any]:
    """Fail immediately before live device actions when required host modules or tools are missing."""
    rep = run_preflight(
        tools_dir=tools_dir, adb_pubkey=adb_pubkey, operation=operation,
        profile=profile, expected_active_os=expected_active_os,
    )
    if not rep["ready"]:
        raise RuntimeError(f"Preflight check failed before {operation}: {rep['blocking_reasons']}")
    return rep


def _has_local_build_assets(tools_dir: Path, profile_id: str) -> bool:
    """Return True when build_profile's required asset files are already present locally."""
    need_ow = PROFILES[profile_id]["openwrt"]
    need_and = PROFILES[profile_id]["android_root"]
    if need_ow:
        ow = tools_dir / "openwrt-base"
        for fname in (
            "Image-6.12.94-u30pro-p1.wrapped",
            "initramfs-f50pro-generic.cpio.lz4",
            "openwrt-f50pro-25.12.6-base-rootfs.ext4",
        ):
            if not (ow / fname).is_file():
                return False
    if need_and and not (tools_dir / "android-pkgs" / "Magisk-canary-28103.apk").is_file():
        return False
    return True


def run_offline_plan(args: argparse.Namespace) -> dict[str, Any]:
    """Generate an inspect/build/flash dry-run plan 100% offline with zero device or network mutations."""
    work_dir = _rel(args.work_dir)
    backup_dir = _rel(args.backup_dir) if getattr(args, "backup_dir", None) else (work_dir / "backup")
    out_dir = work_dir / "build"

    report: dict[str, Any] = {
        "mode": "offline_plan_dry_run",
        "profile": args.profile,
        "network_downloads": [],
        "device_read_ops": [],
        "device_mutations": [],
        "device_mutated": False,
        "device_rebooted": False,
        "host_network_mutated": False,
    }

    if not (backup_dir / "partition_list.xml").is_file():
        report["status"] = "BACKUP_REQUIRED"
        report["backup"] = {
            "checks_passed": False,
            "backup_dir": str(backup_dir),
            "reason": "No verified local BROM backup found; offline planning never triggers WebUI REBOOT_DEVICE or spd_dump.",
        }
        report["next_action"] = (
            f"Run `kit.py backup --output-dir {backup_dir} --authorize-device-reboot` first, "
            "or pass `--backup-dir <verified_backup_dir>`."
        )
        write_json(work_dir / "auto_dry_run_report.json", report)
        return report

    tools_dir = _rel(args.tools_dir)
    cache_dir = _rel(args.cache_dir)
    local_rel = _rel(args.local_release_dir) if getattr(args, "local_release_dir", None) else None
    if _has_local_build_assets(tools_dir, args.profile) and local_rel is None:
        report["fetch_assets"] = {
            "status": "local_tools_present",
            "offline_only": True,
            "network_downloads": [],
            "tools_dir": str(tools_dir),
        }
    else:
        try:
            report["fetch_assets"] = fetch_and_extract(
                include_openclash=getattr(args, "openclash", False),
                host_platform=getattr(args, "host_platform", "auto"),
                profile=args.profile,
                cache_dir=cache_dir,
                tools_dir=tools_dir,
                local_release_dir=local_rel,
                offline_only=True,
            )
        except FileNotFoundError as exc:
            report["status"] = "OFFLINE_ASSETS_REQUIRED"
            report["fetch_assets"] = {
                "status": "missing_offline_assets",
                "offline_only": True,
                "network_downloads": [],
                "error": str(exc),
            }
            report["next_action"] = (
                f"Download/extract release assets first (`kit.py fetch-assets --profile {args.profile}`) "
                "or provide cached archives via `--local-release-dir`."
            )
            write_json(work_dir / "auto_dry_run_report.json", report)
            return report

    report["backup"] = verify_backup_dir(backup_dir, require_complete_table=True)
    report["inspect"] = inspect_backup_dir(backup_dir, out_dir / "hardware_facts.json")
    plan = build_profile(
        backup_dir=backup_dir,
        profile_id=args.profile,
        out_dir=out_dir,
        tools_dir=tools_dir,
        adb_pubkey_path=getattr(args, "adb_pubkey", None),
        usb_mode=getattr(args, "usb_mode", None),
    )
    from common import sha256_file as _sha256_plan_file

    plan_file = out_dir / "flash_plan.json"
    a_stage = plan.get("android_a_stage") or {}
    android_slot = str(plan.get("android_slot") or "a")
    openwrt_slot = str(plan.get("openwrt_slot") or ("b" if android_slot == "a" else "a"))
    tos_key = str(a_stage.get("trustos_part") or f"trustos_{android_slot}")
    ib_key = str(a_stage.get("init_boot_part") or f"init_boot_{android_slot}")
    report["build"] = {
        "kit_protocol_version": KIT_PROTOCOL_VERSION,
        "profile": plan["profile"],
        "android_slot": android_slot,
        "openwrt_slot": openwrt_slot,
        "initramfs_retargeted_for_slot_a": bool(plan.get("initramfs_retargeted_for_slot_a", False)),
        "l_agdsp_zeroed_for_openwrt": bool(plan.get("l_agdsp_zeroed_for_openwrt", False)),
        "slot_layout_verification_note": plan.get("slot_layout_verification_note"),
        "total_brom_write_bytes": plan["total_brom_write_bytes"],
        "flash_plan": str(plan_file),
        "plan_sha256": _sha256_plan_file(plan_file),
        "unit_identity_sha256": (plan.get("device_identity") or plan.get("target_identity") or {}).get("unit_identity_sha256"),
        "board_id": (plan.get("device_identity") or {}).get("board_id"),
        "android_a_stage": {
            "apply_from_openwrt": bool(a_stage.get("apply_from_openwrt")),
            "android_slot": android_slot,
            "trustos_part": tos_key,
            "init_boot_part": ib_key,
            f"{tos_key}_bytes": int((a_stage.get(tos_key) or {}).get("size_bytes") or 0),
            f"{ib_key}_bytes": int((a_stage.get(ib_key) or {}).get("size_bytes") or 0),
            "trustos_a_bytes": int((a_stage.get("trustos_a") or a_stage.get(tos_key) or {}).get("size_bytes") or 0),
            "init_boot_a_bytes": int((a_stage.get("init_boot_a") or a_stage.get(ib_key) or {}).get("size_bytes") or 0),
        }
        if a_stage
        else None,
    }
    report["flash"] = execute_flash(
        out_dir / "flash_plan.json",
        tools_dir=tools_dir,
        execute=False,
    )
    report["status"] = "DRY_RUN_READY"
    report["next_action"] = "Review flash_plan.json, then run explicit --execute with authorization to write device flash."
    write_json(work_dir / "auto_dry_run_report.json", report)
    return report


def run_online_probe(args: argparse.Namespace) -> dict[str, Any]:
    """Read-only non-reboot online device/host inspection (SSH, ADB, HTTP LuCI, host route audit)."""
    cred_p = _rel(args.credentials_file) if args.credentials_file else None
    auth_ctx = resolve_auth_context(
        explicit_password=args.root_password,
        credentials_file=cred_p,
        host=args.openwrt_host,
    )
    read_ops = ["host_route_audit", "openwrt_ssh_readonly", "openwrt_luci_http_get", "openwrt_build_stamp",
                "openwrt_uplink_ubus", "openwrt_sim_ubus", "openwrt_uplink_acl", "openwrt_http_split"]
    if args.profile is None or PROFILES[args.profile]["android_root"]:
        read_ops.append("android_adb_readonly")
    backup_check = None
    if args.backup_dir:
        backup_check = verify_backup_dir(_rel(args.backup_dir), require_complete_table=True)
        read_ops.append("local_backup_sha256_verify")

    verify_rep = verify_environment(
        openwrt_host=args.openwrt_host,
        auth_context=auth_ctx,
        credentials_file=cred_p,
        profile_id=args.profile,
        expected_active_os=args.expected_active_os,
        tools_dir=args.tools_dir,
        check_openclash=args.openclash,
        serial=args.adb_serial,
        out_path=_rel(args.out) if args.out else None,
        plan_path=_rel(args.plan) if getattr(args, "plan", None) else None,
    )
    return {
        "mode": "online_readonly_probe",
        "network_downloads": [],
        "device_read_ops": read_ops,
        "device_mutations": [],
        "device_mutated": False,
        "device_rebooted": False,
        "host_network_mutated": False,
        "backup_verify": backup_check,
        "verify": verify_rep,
    }


def run_auto(args: argparse.Namespace) -> dict[str, Any]:
    """Execute offline dry-run plan by default, or authorized live end-to-end provisioning when --execute is set."""
    if not args.execute:
        return run_offline_plan(args)

    work_dir = _rel(args.work_dir)
    backup_dir = _rel(args.backup_dir) if getattr(args, "backup_dir", None) else (work_dir / "backup")
    out_dir = work_dir / "build"
    tools_dir = _rel(args.tools_dir)
    cache_dir = _rel(args.cache_dir)

    if PROFILES[args.profile]["openwrt"]:
        # Bad input must stop the run before the device is rebooted or written, not after flashing.
        validate_openwrt_wifi_password(getattr(args, "wifi_password", None))
    if getattr(args, "expected_plan_sha256", None) and not args.reuse_backup:
        raise ValueError(
            "--expected-plan-sha256 requires --reuse-backup so execution binds to the approved offline dry-run plan."
        )
    if args.reuse_backup:
        if not (backup_dir / "partition_list.xml").is_file() or not (backup_dir / "SHA256SUMS.txt").is_file():
            raise FileNotFoundError(
                f"--reuse-backup requested, but no integrity-anchored backup (partition_list.xml + SHA256SUMS.txt) "
                f"was found in {backup_dir}. Refusing to fall back to live BROM reboot/backup or re-stamp missing checksums."
            )

    fetch_res = fetch_and_extract(
        include_openclash=args.openclash,
        host_platform=args.host_platform,
        profile=args.profile,
        cache_dir=cache_dir,
        tools_dir=tools_dir,
        local_release_dir=_rel(args.local_release_dir) if getattr(args, "local_release_dir", None) else None,
        offline_only=bool(getattr(args, "offline_only", False)),
    )
    # Run strict preflight AFTER fetch_and_extract so fresh checkouts can download spd_dump/adb first.
    assert_preflight_ready(
        operation="auto",
        tools_dir=tools_dir,
        profile=args.profile,
        adb_pubkey=args.adb_pubkey,
    )
    if PROFILES[args.profile]["openwrt"] and not getattr(args, "skip_openwrt_updater", False):
        _assert_openwrt_updater_pubkey_ready()
    steps: dict[str, Any] = {
        "mode": "live_execute",
        "fetch_assets": fetch_res,
        "network_downloads": list(fetch_res.get("network_downloads", [])),
        "device_read_ops": [],
        "device_mutations": [],
        "device_mutated": False,
        "device_rebooted": False,
        "host_network_mutated": False,
    }

    cred_file = out_dir / "openwrt-credentials.json"
    hk_file = out_dir / "openwrt-host-key.json"
    cli_hk_pin = getattr(args, "ssh_host_key_sha256", None)
    if not cli_hk_pin and hk_file.is_file():
        try:
            hk_rec = read_json(hk_file)
            if isinstance(hk_rec, dict) and hk_rec.get("ssh_host_key_sha256"):
                cli_hk_pin = str(hk_rec["ssh_host_key_sha256"])
        except Exception:
            pass
    pre_auth_ctx = resolve_auth_context(
        explicit_password=args.root_password,
        credentials_file=cred_file if cred_file.is_file() else None,
        host=args.openwrt_host,
        ssh_host_key_sha256=cli_hk_pin,
    )
    expected_plan_sha = getattr(args, "expected_plan_sha256", None)

    if args.reuse_backup:
        steps["brom_session_mode"] = "reused_backup"
        steps["backup"] = verify_backup_dir(backup_dir, require_complete_table=True, require_existing_manifest=True)
        steps["inspect"] = inspect_backup_dir(backup_dir, out_dir / "hardware_facts.json")
        plan_path = out_dir / "flash_plan.json"
        approved_rollback_token: str | None = None
        if expected_plan_sha:
            from common import sha256_file as _sha256_plan_pre

            if not plan_path.is_file():
                raise ValueError(
                    f"Approved dry-run flash_plan.json missing ({plan_path}); re-run offline plan preview before executing."
                )
            pre_plan_sha = _sha256_plan_pre(plan_path)
            if pre_plan_sha != expected_plan_sha:
                raise ValueError(
                    f"Approved dry-run flash_plan.json SHA-256 mismatch: {pre_plan_sha} != {expected_plan_sha}. "
                    "Re-run offline plan preview before executing."
                )
            try:
                prev_approved = read_json(plan_path)
                prev_stage = prev_approved.get("android_a_stage") if isinstance(prev_approved, dict) else None
                cand_tok = str(prev_stage.get("rollback_token") or "") if isinstance(prev_stage, dict) else ""
                disarmed_p = out_dir / ".rollback_token_disarmed"
                disarmed_set = (
                    {ln.strip() for ln in disarmed_p.read_text(encoding="utf-8").splitlines() if ln.strip()}
                    if disarmed_p.is_file()
                    else set()
                )
                if cand_tok and cand_tok not in disarmed_set:
                    approved_rollback_token = cand_tok
            except Exception:
                approved_rollback_token = None
        plan = build_profile(
            backup_dir=backup_dir,
            profile_id=args.profile,
            out_dir=out_dir,
            tools_dir=tools_dir,
            adb_pubkey_path=args.adb_pubkey,
            usb_mode=args.usb_mode,
            rollback_token=approved_rollback_token,
        )
        if expected_plan_sha:
            from common import sha256_file as _sha256_plan

            actual_plan_sha = _sha256_plan(plan_path)
            if actual_plan_sha != expected_plan_sha:
                raise ValueError(
                    f"Approved dry-run flash_plan.json SHA-256 mismatch: {actual_plan_sha} != {expected_plan_sha}. "
                    "Re-run offline plan preview before executing."
                )
        steps["build"] = {
            "profile": plan["profile"],
            "total_brom_write_bytes": plan["total_brom_write_bytes"],
            "flash_plan": str(plan_path),
        }
        prev_flash_path = out_dir / "flash-run" / "flash_result.json"
        prev_state_path = out_dir / "flash-run" / "flash_state.json"
        resumed_flash: dict[str, Any] | None = None
        if getattr(args, "resume", False) and prev_flash_path.is_file() and prev_state_path.is_file():
            try:
                prev_res = read_json(prev_flash_path)
                prev_state = read_json(prev_state_path)
                from common import sha256_file as _sha256_file

                cur_plan_sha = _sha256_file(plan_path)
                if (
                    isinstance(prev_res, dict)
                    and isinstance(prev_state, dict)
                    and prev_res.get("status") == "FLASH_AND_READBACK_VERIFIED"
                    and prev_state.get("status") == "FLASH_AND_READBACK_VERIFIED"
                    and prev_res.get("profile") == plan["profile"]
                    and prev_state.get("profile") == plan["profile"]
                    and prev_res.get("backup_sha256sums_sha256") == plan.get("backup_sha256sums_sha256")
                    and prev_state.get("backup_sha256sums_sha256") == plan.get("backup_sha256sums_sha256")
                    and prev_res.get("plan_sha256") == cur_plan_sha
                    and prev_state.get("plan_sha256") == cur_plan_sha
                ):
                    reset_confirmed = prev_res.get("reset_sent") is True and prev_state.get("reset_sent") is True
                    pending_live_booted = False
                    if (
                        not reset_confirmed
                        and prev_res.get("reset_stage") == "pending_reset"
                        and prev_state.get("reset_stage") == "pending_reset"
                        and not prev_res.get("close_warning")
                        and not prev_state.get("close_warning")
                        and PROFILES[args.profile]["openwrt"]
                    ):
                        try:
                            with socket.create_connection((args.openwrt_host, 22), timeout=1.5):
                                pending_live_booted = True
                        except OSError:
                            pending_live_booted = False
                    if reset_confirmed:
                        resumed_flash = {**prev_res, "resumed_from_verified_flash": True}
                    elif pending_live_booted:
                        resumed_flash = {
                            **prev_res,
                            "reset_sent": True,
                            "reset_stage": "confirmed_live_boot",
                            "resumed_from_verified_flash": True,
                        }
            except Exception:
                resumed_flash = None

        if resumed_flash is not None:
            steps["brom_session_mode"] = "resumed_after_verified_flash"
            steps["flash"] = resumed_flash
        else:
            steps["flash"] = execute_flash(
                plan_path,
                tools_dir=tools_dir,
                webui_password=args.webui_password,
                webui_host=args.webui_host,
                openwrt_host=args.openwrt_host,
                auth_context=pre_auth_ctx,
                adb_serial=args.adb_serial,
                execute=True,
                spd_mode=args.spd_mode,
                usb_dev=args.usb_dev,
                allow_dirty_target=bool(getattr(args, "allow_dirty_target", False)),
                expected_plan_sha256=expected_plan_sha,
            )
    else:
        steps["brom_session_mode"] = "single_session_no_mid_reboot"
        backup_rep, brom_sess = run_brom_backup_session(
            backup_dir,
            out_dir / "flash-run",
            tools_dir=tools_dir,
            webui_password=args.webui_password,
            webui_host=args.webui_host,
            openwrt_host=args.openwrt_host,
            auth_context=pre_auth_ctx,
            adb_serial=args.adb_serial,
            spd_mode=args.spd_mode,
            usb_dev=args.usb_dev,
            authorize_device_reboot=bool(args.execute or getattr(args, "authorize_device_reboot", False)),
        )
        steps["backup"] = backup_rep
        steps["device_read_ops"].append("brom_r_all")
        steps["device_rebooted"] = bool(backup_rep.get("device_rebooted", False))
        steps["device_mutations"].extend(backup_rep.get("device_mutations", []))
        entered_flash = False
        try:
            # The FDL2 session stays open across this offline inspect + build: pulse its throttled keepalive.
            with heartbeat_scope(session_heartbeat(brom_sess)):
                steps["inspect"] = inspect_backup_dir(backup_dir, out_dir / "hardware_facts.json")
                plan = build_profile(
                    backup_dir=backup_dir,
                    profile_id=args.profile,
                    out_dir=out_dir,
                    tools_dir=tools_dir,
                    adb_pubkey_path=args.adb_pubkey,
                    usb_mode=args.usb_mode,
                )
            steps["build"] = {
                "profile": plan["profile"],
                "total_brom_write_bytes": plan["total_brom_write_bytes"],
                "flash_plan": str(out_dir / "flash_plan.json"),
            }
            entered_flash = True
            steps["flash"] = execute_flash(
                out_dir / "flash_plan.json",
                tools_dir=tools_dir,
                webui_password=args.webui_password,
                webui_host=args.webui_host,
                openwrt_host=args.openwrt_host,
                auth_context=pre_auth_ctx,
                adb_serial=args.adb_serial,
                execute=True,
                spd_mode=args.spd_mode,
                usb_dev=args.usb_dev,
                active_session=brom_sess,
                allow_dirty_target=bool(getattr(args, "allow_dirty_target", False)),
            )
        except Exception:
            if not entered_flash:
                brom_sess.close(reboot=True)
            else:
                poll_fn = getattr(getattr(brom_sess, "proc", None), "poll", None)
                if callable(poll_fn) and poll_fn() is None:
                    brom_sess.close(reboot=False)
            raise

    steps["device_mutated"] = bool(steps["flash"].get("device_mutated", True))
    reset_sent = bool(steps["flash"].get("reset_sent", True))
    steps["device_rebooted"] = reset_sent
    steps["device_mutations"].append("brom_flash_and_reset" if reset_sent else "brom_flash_without_confirmed_reset")
    if not reset_sent:
        raise RuntimeError(
            "Flash writes and readback succeeded, but BROM reset was not confirmed sent "
            f"(close_warning={steps['flash'].get('close_warning')!r}); power-cycle/reset the device before provisioning."
        )

    profile = PROFILES[args.profile]
    if profile["openwrt"]:
        steps["provision_openwrt"] = provision_openwrt(
            profile_id=args.profile,
            openwrt_host=args.openwrt_host,
            wifi_ssid=args.wifi_ssid,
            wifi_password=args.wifi_password,
            root_password=args.root_password,
            generate_password=args.generate_password,
            zonename=getattr(args, "zonename", "Asia/Shanghai"),
            timezone=getattr(args, "timezone", "CST-8"),
            tools_dir=tools_dir,
            cache_dir=cache_dir,
            include_openclash=args.openclash,
            isolate_host=not args.no_host_isolate,
            out_dir=out_dir,
            usb_net_mode=getattr(args, "usb_net_mode", "auto"),
            usb_net_persist=getattr(args, "usb_net_persist", False),
            target_iface=getattr(args, "target_iface", None),
            auth_context=pre_auth_ctx,
            credentials_file=cred_file,
            plan_path=out_dir / "flash_plan.json",
            skip_openwrt_updater=bool(getattr(args, "skip_openwrt_updater", False)),
            ssh_host_key_sha256=pre_auth_ctx.ssh_host_key_sha256,
            user_page_root=getattr(args, "user_page_root", None),
            admin_http_port=getattr(args, "admin_http_port", None),
            l2tp_pkg_dir=getattr(args, "l2tp_pkg_dir", None),
        )
        steps["device_mutations"].append("provision_openwrt_ssh")
        if not args.no_host_isolate:
            steps["host_network_mutated"] = True
    eff_hk_pin = getattr(args, "ssh_host_key_sha256", None) or pre_auth_ctx.ssh_host_key_sha256
    if not eff_hk_pin and hk_file.is_file():
        try:
            hk_rec2 = read_json(hk_file)
            if isinstance(hk_rec2, dict) and hk_rec2.get("ssh_host_key_sha256"):
                eff_hk_pin = str(hk_rec2["ssh_host_key_sha256"])
        except Exception:
            pass
    auth_ctx: AuthContext = resolve_auth_context(
        explicit_password=args.root_password,
        credentials_file=cred_file if cred_file.is_file() else None,
        host=args.openwrt_host,
        ssh_host_key_sha256=eff_hk_pin,
    )
    steps["auth_context"] = auth_ctx.to_public_metadata()

    if profile["android_root"]:
        steps["provision_android"] = provision_android(
            plan_path=out_dir / "flash_plan.json",
            tools_dir=tools_dir,
            openwrt_host=args.openwrt_host,
            auth_context=auth_ctx,
            credentials_file=cred_file,
            isolate_host=not args.no_host_isolate,
            return_to_openwrt=not args.stay_android,
            serial=args.adb_serial,
            target_iface=getattr(args, "target_iface", None),
            ssh_host_key_sha256=auth_ctx.ssh_host_key_sha256,
            expected_plan_sha256=expected_plan_sha,
            allow_dirty_target=bool(getattr(args, "allow_dirty_target", False)),
        )
        steps["device_mutations"].append("provision_android_adb")
        if not args.no_host_isolate:
            steps["host_network_mutated"] = True

    expected_os = "auto"
    if profile["openwrt"] and (not profile["android_root"] or not args.stay_android):
        expected_os = "openwrt"
    elif profile["android_root"]:
        expected_os = "android"

    steps["device_read_ops"].append("verify_e2e_readonly")
    steps["verify"] = verify_environment(
        openwrt_host=args.openwrt_host,
        auth_context=auth_ctx,
        credentials_file=cred_file,
        profile_id=args.profile,
        expected_active_os=expected_os,
        tools_dir=tools_dir,
        check_openclash=args.openclash,
        serial=args.adb_serial,
        out_path=work_dir / "final_verify_report.json",
        plan_path=out_dir / "flash_plan.json",
    )
    write_json(work_dir / "auto_execution_report.json", steps)
    return steps


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="kit.py", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_pre = sub.add_parser("preflight", help="Check host tools, Python deps, ADB pubkey, and routes")
    p_pre.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    p_pre.add_argument("--adb-pubkey", type=Path)
    p_pre.add_argument("--operation", default="all")
    p_pre.add_argument("--profile", choices=list(PROFILES))
    p_pre.add_argument("--strict", action="store_true", help="Exit non-zero if required modules or tools are missing")

    p_fetch = sub.add_parser("fetch-assets", help="Download and SHA-256 verify selectable Release packs")
    p_fetch.add_argument("--no-openclash", action="store_true")
    p_fetch.add_argument("--host-platform", default="auto", help="auto|win64|linux-x64|linux-arm64|macos|android-arm64|all|none")
    p_fetch.add_argument("--profile", default="all", choices=sorted(PROFILE_PACK_MAP))
    p_fetch.add_argument("--packs", nargs="+", help="Explicit pack keys to fetch")
    p_fetch.add_argument("--list-packs", action="store_true")
    p_fetch.add_argument("--interactive", action="store_true")
    p_fetch.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE_DIR)
    p_fetch.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    p_fetch.add_argument("--local-release-dir", type=Path)
    p_fetch.add_argument("--offline-only", action="store_true")

    p_bak = sub.add_parser("backup", help="Perform read-only full BROM dump and verify SHA-256 + XML")
    p_bak.add_argument("--output-dir", type=Path, required=True)
    p_bak.add_argument("--verify-only", action="store_true")
    p_bak.add_argument("--authorize-device-reboot", action="store_true", help="Explicitly authorize entering SPRD4:AutoD and rebooting the target device")
    p_bak.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    p_bak.add_argument("--webui-password")
    p_bak.add_argument("--webui-host", default="auto")
    p_bak.add_argument("--openwrt-host", default="192.168.77.1")
    p_bak.add_argument("--adb-serial")
    p_bak.add_argument("--spd-mode", default="auto", choices=["auto", "direct", "sudo", "su", "termux-usb"])
    p_bak.add_argument("--usb-dev")
    p_bak.add_argument("--secrets-stdin", action="store_true", help="Read JSON credentials from stdin instead of argv")

    p_pl = sub.add_parser("plan", help="Offline build and dry-run plan (zero device/network mutations)")
    p_pl.add_argument("--profile", required=True, choices=list(PROFILES))
    p_pl.add_argument("--work-dir", type=Path, default=Path("build/device-session"))
    p_pl.add_argument("--backup-dir", type=Path)
    p_pl.add_argument("--host-platform", default="auto")
    p_pl.add_argument("--openclash", action="store_true")
    p_pl.add_argument("--adb-pubkey", type=Path)
    p_pl.add_argument("--usb-mode")
    p_pl.add_argument("--local-release-dir", type=Path)
    p_pl.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    p_pl.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE_DIR)

    p_pr = sub.add_parser("probe", help="Read-only non-reboot live probe of OpenWrt/Android and host routes")
    p_pr.add_argument("--openwrt-host", default="192.168.77.1")
    p_pr.add_argument("--root-password")
    p_pr.add_argument("--credentials-file", type=Path)
    p_pr.add_argument("--profile", choices=list(PROFILES))
    p_pr.add_argument("--expected-active-os", default="auto", choices=["auto", "openwrt", "android"])
    p_pr.add_argument("--openclash", action="store_true")
    p_pr.add_argument("--adb-serial")
    p_pr.add_argument("--plan", type=Path, help="Optional flash_plan.json to bind expected Android/OpenWrt A/B slot layout")
    p_pr.add_argument("--backup-dir", type=Path)
    p_pr.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    p_pr.add_argument("--out", type=Path)
    p_pr.add_argument("--secrets-stdin", action="store_true", help="Read JSON credentials from stdin instead of argv")

    p_ins = sub.add_parser("inspect", help="Inspect verified BROM backup and detect board_id / trustos offset")
    p_ins.add_argument("--backup-dir", type=Path, required=True)
    p_ins.add_argument("--out", type=Path)

    p_bld = sub.add_parser("build", help="Build offline pure-Python images and flash_plan.json")
    p_bld.add_argument("--backup-dir", type=Path, required=True)
    p_bld.add_argument("--profile", required=True, choices=list(PROFILES))
    p_bld.add_argument("--out-dir", type=Path, required=True)
    p_bld.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    p_bld.add_argument("--adb-pubkey", type=Path)
    p_bld.add_argument("--usb-mode")

    p_fl = sub.add_parser("flash", help="Dry-run or execute verified flash_plan.json via BROM")
    p_fl.add_argument("--plan", type=Path, required=True)
    p_fl.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    p_fl.add_argument("--webui-password")
    p_fl.add_argument("--webui-host", default="auto")
    p_fl.add_argument("--openwrt-host", default="192.168.77.1")
    p_fl.add_argument("--adb-serial")
    p_fl.add_argument("--spd-mode", default="auto", choices=["auto", "direct", "sudo", "su", "termux-usb"])
    p_fl.add_argument("--usb-dev")
    p_fl.add_argument("--allow-dirty-target", action="store_true", help="Allow flashing over partitions that differ from backup baseline")
    p_fl.add_argument("--expected-plan-sha256", help="Require flash_plan.json SHA-256 to match an approved dry-run digest")
    p_fl.add_argument("--secrets-stdin", action="store_true", help="Read JSON credentials from stdin instead of argv")
    p_fl.add_argument("--execute", action="store_true")

    p_rb = sub.add_parser("rollback-a", help="Controlled, identity- & readback-verified rollback of misc+2048 to slot _a")
    p_rb.add_argument("--plan", type=Path, required=True)
    p_rb.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    p_rb.add_argument("--webui-password")
    p_rb.add_argument("--webui-host", default="auto")
    p_rb.add_argument("--openwrt-host", default="192.168.77.1")
    p_rb.add_argument("--adb-serial")
    p_rb.add_argument("--spd-mode", default="auto", choices=["auto", "direct", "sudo", "su", "termux-usb"])
    p_rb.add_argument("--usb-dev")
    p_rb.add_argument("--expected-plan-sha256", help="Require flash_plan.json SHA-256 to match preview digest")
    p_rb.add_argument("--expected-rollback-sha256", help="Require misc_rollback_a.bin SHA-256 to match preview digest")
    p_rb.add_argument("--allow-unexpected-misc", action="store_true", help="Explicit override if live misc+2048 is not expected slot _b layout")
    p_rb.add_argument("--secrets-stdin", action="store_true", help="Read JSON credentials from stdin instead of argv")
    p_rb.add_argument("--execute", action="store_true")

    p_rs = sub.add_parser(
        "rescue-slot",
        help="Backup-less boot-slot rescue: read-only live slot triage, then write ONLY 32 bytes at misc+2048",
    )
    p_rs.add_argument("--work-dir", type=Path, required=True, help="Session build directory (rescue-run/ is created inside)")
    p_rs.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    p_rs.add_argument("--target", choices=list(RESCUE_TARGETS), default="auto")
    p_rs.add_argument("--mode", choices=list(RESCUE_MODES), default="auto")
    p_rs.add_argument("--webui-password")
    p_rs.add_argument("--webui-host", default="auto")
    p_rs.add_argument("--openwrt-host", default="192.168.77.1")
    p_rs.add_argument("--root-password")
    p_rs.add_argument(
        "--credentials-file",
        type=Path,
        help="openwrt-credentials.json (defaults to <work-dir>/openwrt-credentials.json or <work-dir>/build/... when present)",
    )
    p_rs.add_argument("--ssh-host-key-sha256", help="Pinned SSH server host key SHA-256 hex digest")
    p_rs.add_argument("--adb-serial")
    p_rs.add_argument("--spd-mode", default="auto", choices=["auto", "direct", "sudo", "su", "termux-usb"])
    p_rs.add_argument("--usb-dev")
    p_rs.add_argument("--expected-preview-sha256", help="Require rescue_preview.json digest from the read-only preview")
    p_rs.add_argument("--expected-bcab-sha256", help="Require the approved 32-byte target BCAB digest from the preview")
    p_rs.add_argument("--no-reset-after-preview", action="store_true", help="Leave the unit in download mode after the read-only preview")
    p_rs.add_argument("--secrets-stdin", action="store_true", help="Read JSON credentials from stdin instead of argv")
    p_rs.add_argument("--execute", action="store_true")

    p_rc = sub.add_parser(
        "reconcile-state",
        help="Inspect (and optionally clear) interrupted flash/rollback/rescue write locks",
    )
    p_rc.add_argument("--session-dir", type=Path, required=True)
    p_rc.add_argument("--clear-locks", action="store_true")
    p_rc.add_argument("--expected-report-sha256", help="Require the report_sha256 from a prior read-only check")
    p_rc.add_argument("--acknowledge-partial-write", action="store_true", help="Explicitly acknowledge a detected partial write")

    p_ow = sub.add_parser("provision-openwrt", help="Provision OpenWrt _b after flashing")
    p_ow.add_argument("--profile", required=True, choices=[k for k, v in PROFILES.items() if v["openwrt"]])
    p_ow.add_argument("--openwrt-host", default="192.168.77.1")
    p_ow.add_argument("--wifi-ssid", default="F50Pro-OpenWrt")
    p_ow.add_argument("--wifi-password")
    p_ow.add_argument("--root-password")
    p_ow.add_argument("--generate-password", action="store_true")
    p_ow.add_argument("--openclash", action="store_true")
    p_ow.add_argument("--no-host-isolate", action="store_true")
    p_ow.add_argument("--no-reboot", action="store_true")
    p_ow.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    p_ow.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE_DIR)
    p_ow.add_argument("--out-dir", type=Path)
    p_ow.add_argument("--plan", type=Path, required=True, help="Verified flash_plan.json to bind backup manifest and target unit identity")
    p_ow.add_argument("--credentials-file", type=Path, help="Optional openwrt-credentials.json for retries after password rotation")
    p_ow.add_argument("--usb-net-mode", default="auto", choices=list(VALID_USB_NET_MODES))
    p_ow.add_argument("--usb-net-persist", action="store_true")
    p_ow.add_argument("--target-iface")
    p_ow.add_argument("--zonename", default="Asia/Shanghai")
    p_ow.add_argument("--timezone", default="CST-8")
    p_ow.set_defaults(user_account_password=None)
    p_ow.add_argument("--secrets-stdin", action="store_true", help="Read JSON credentials including optional user_account_password from stdin")
    p_ow.add_argument("--ssh-host-key-sha256", help="Pinned SSH server host key SHA-256 hex digest")
    p_ow.add_argument("--skip-openwrt-updater", action="store_true", help="Skip installing OpenWrt in-device patch updater")
    p_ow.add_argument("--user-page-root", help="Serve a user-facing page from this docroot on :80 (needs --admin-http-port)")
    p_ow.add_argument("--admin-http-port", type=int, help="Move the admin UI (LuCI) to this port")
    p_ow.add_argument("--l2tp-pkg-dir", type=Path, help="Local dir with xl2tpd/pppol2tp .apk files")

    add_cfgpull_arguments(p_ow)

    p_an = sub.add_parser("provision-android", help="Provision Magisk + UFI-TOOLS on Android _a")
    p_an.add_argument("--plan", type=Path, required=True)
    p_an.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    p_an.add_argument("--openwrt-host", default="192.168.77.1")
    p_an.add_argument("--root-password")
    p_an.add_argument("--credentials-file", type=Path)
    p_an.add_argument("--no-host-isolate", action="store_true")
    p_an.add_argument("--stay-android", action="store_true")
    p_an.add_argument("--adb-serial")
    p_an.add_argument("--ssh-host-key-sha256", help="Pinned SSH server host key SHA-256 hex digest")
    p_an.add_argument("--expected-plan-sha256", help="Require flash_plan.json SHA-256 to match an approved dry-run digest")
    p_an.add_argument("--allow-dirty-target", action="store_true", help="Allow overwriting Android slot partitions that differ from backup baseline after snapshotting live preimage")
    p_an.add_argument("--secrets-stdin", action="store_true", help="Read JSON credentials from stdin instead of argv")

    p_vf = sub.add_parser("verify", help="Verify host route isolation and live device services")
    p_vf.add_argument("--openwrt-host", default="192.168.77.1")
    p_vf.add_argument("--root-password")
    p_vf.add_argument("--credentials-file", type=Path)
    p_vf.add_argument("--ssh-host-key-sha256", help="Pinned SSH server host key SHA-256 hex digest")
    p_vf.add_argument("--profile", choices=list(PROFILES))
    p_vf.add_argument("--expected-active-os", default="auto", choices=["auto", "openwrt", "android"])
    p_vf.add_argument("--expected-openwrt-slot", choices=["a", "b", "_a", "_b"])
    p_vf.add_argument("--expected-android-slot", choices=["a", "b", "_a", "_b"])
    p_vf.add_argument("--openclash", action="store_true")
    p_vf.add_argument("--uplink-split", action="store_true", help="Test standalone split routing locally")
    p_vf.add_argument("--adb-serial")
    p_vf.add_argument("--plan", type=Path, help="Optional flash_plan.json to bind expected Android/OpenWrt A/B slot layout")
    p_vf.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    p_vf.add_argument("--out", type=Path)
    p_vf.add_argument("--secrets-stdin", action="store_true", help="Read JSON credentials from stdin instead of argv")

    p_au = sub.add_parser("auto", help="Full turnkey workflow (safe dry-run unless --execute is passed)")
    p_au.add_argument("--profile", required=True, choices=list(PROFILES))
    p_au.add_argument("--work-dir", type=Path, default=Path("build/device-session"))
    p_au.add_argument("--backup-dir", type=Path)
    p_au.add_argument("--reuse-backup", action="store_true")
    p_au.add_argument("--resume", action="store_true", help="With --reuse-backup, skip BROM flash when flash_result.json already verified this exact plan")
    p_au.add_argument("--allow-dirty-target", action="store_true", help="Allow BROM flashing over partitions that differ from backup baseline")
    p_au.add_argument("--host-platform", default="auto")
    p_au.add_argument("--spd-mode", default="auto", choices=["auto", "direct", "sudo", "su", "termux-usb"])
    p_au.add_argument("--usb-dev")
    p_au.add_argument("--adb-serial")
    p_au.add_argument("--webui-password")
    p_au.add_argument("--webui-host", default="auto")
    p_au.add_argument("--openwrt-host", default="192.168.77.1")
    p_au.add_argument("--wifi-ssid", default="F50Pro-OpenWrt")
    p_au.add_argument("--wifi-password")
    p_au.add_argument("--root-password")
    p_au.add_argument("--generate-password", action="store_true")
    p_au.add_argument("--openclash", action="store_true")
    p_au.add_argument("--adb-pubkey", type=Path)
    p_au.add_argument("--usb-mode")
    p_au.add_argument("--no-host-isolate", action="store_true")
    p_au.add_argument("--stay-android", action="store_true")
    p_au.add_argument("--usb-net-mode", default="auto", choices=list(VALID_USB_NET_MODES))
    p_au.add_argument("--usb-net-persist", action="store_true")
    p_au.add_argument("--target-iface")
    p_au.add_argument("--zonename", default="Asia/Shanghai")
    p_au.add_argument("--timezone", default="CST-8")
    p_au.add_argument("--authorize-device-reboot", action="store_true")
    p_au.add_argument("--local-release-dir", type=Path)
    p_au.add_argument("--offline-only", action="store_true", help="Forbid network downloads when fetching release packs")
    p_au.add_argument("--expected-plan-sha256", help="Require flash_plan.json SHA-256 to match an approved dry-run digest")
    p_au.add_argument("--ssh-host-key-sha256", help="Pinned SSH server host key SHA-256 hex digest")
    p_au.add_argument("--secrets-stdin", action="store_true", help="Read JSON credentials from stdin instead of argv")
    p_au.add_argument("--execute", action="store_true")
    p_au.add_argument("--skip-openwrt-updater", action="store_true", help="Skip installing OpenWrt in-device patch updater")
    p_au.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    p_au.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE_DIR)
    for p_spd in (p_bak, p_fl, p_rb, p_rs, p_au):
        p_spd.add_argument(
            "--confirm-mu3356",
            action="store_true",
            help="The label says MU3356: allow spd_dump when the stock WebUI cannot report the model",
        )
    return parser


def _apply_model_confirmation(args: argparse.Namespace) -> None:
    """--confirm-mu3356: the user read MU3356 on the label, so spd_dump may start when the WebUI cannot tell."""
    if getattr(args, "confirm_mu3356", False):
        from brom_backup import CONFIRMED_MODEL_ENV

        os.environ[CONFIRMED_MODEL_ENV] = "MU3356"


def _merge_stdin_secrets(args: argparse.Namespace) -> None:
    """Load credentials from stdin JSON without exposing secrets in OS process argv."""
    if not getattr(args, "secrets_stdin", False):
        return
    raw = sys.stdin.read()
    if not raw.strip():
        return
    payload = json.loads(raw)
    if not isinstance(payload, dict):
        raise ValueError("--secrets-stdin expects a JSON object")
    for key in ("webui_password", "wifi_password", "root_password", "user_account_password"):
        val = payload.get(key)
        if val is not None and hasattr(args, key):
            setattr(args, key, str(val))


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    _merge_stdin_secrets(args)
    _apply_model_confirmation(args)
    cmd = args.command
    _FAILURE_CONTEXT.update(
        command=cmd,
        profile=getattr(args, "profile", None) or "",
        secrets=[str(v) for v in (getattr(args, name, None) for name in _SECRET_ARGS) if v],
    )
    exit_code = 0
    if hasattr(args, "tools_dir") and args.tools_dir is not None:
        args.tools_dir = _rel(args.tools_dir)
    if hasattr(args, "cache_dir") and args.cache_dir is not None:
        args.cache_dir = _rel(args.cache_dir)
    if cmd == "preflight":
        out = run_preflight(
            tools_dir=args.tools_dir,
            adb_pubkey=args.adb_pubkey,
            operation=args.operation,
            profile=args.profile,
        )
        if args.strict and not out["ready"]:
            exit_code = 1
    elif cmd == "fetch-assets":
        manifest = read_verified_json(MANIFEST_PATH)
        if args.list_packs:
            out = {
                "release_tag": manifest["release_tag"],
                "detected_platform": detect_host_platform(),
                "packs": list_available_packs(manifest),
            }
        else:
            host_plat = args.host_platform
            prof = args.profile
            inc_oc = not args.no_openclash
            if args.interactive:
                host_plat, prof, inc_oc = interactive_select(manifest)
            lrd = _rel(args.local_release_dir) if args.local_release_dir else None
            out = fetch_and_extract(
                include_openclash=inc_oc,
                host_platform=host_plat,
                profile=prof,
                explicit_packs=args.packs,
                cache_dir=args.cache_dir,
                tools_dir=args.tools_dir,
                local_release_dir=lrd,
                offline_only=args.offline_only,
            )
    elif cmd == "backup":
        odir = _rel(args.output_dir)
        if args.verify_only:
            out = verify_backup_dir(odir, require_complete_table=True, require_existing_manifest=True)
        else:
            assert_preflight_ready(operation="backup", tools_dir=args.tools_dir)
            out = run_brom_backup(
                odir,
                tools_dir=args.tools_dir,
                webui_password=args.webui_password,
                webui_host=args.webui_host,
                openwrt_host=args.openwrt_host,
                adb_serial=args.adb_serial,
                spd_mode=args.spd_mode,
                usb_dev=args.usb_dev,
                authorize_device_reboot=args.authorize_device_reboot,
            )
    elif cmd == "plan":
        out = run_offline_plan(args)
    elif cmd == "probe":
        assert_preflight_ready(operation="probe", tools_dir=args.tools_dir, profile=args.profile)
        out = run_online_probe(args)
        if out.get("verify", {}).get("overall_status") != "PASS":
            exit_code = 1
    elif cmd == "inspect":
        out = inspect_backup_dir(_rel(args.backup_dir), _rel(args.out) if args.out else None)
    elif cmd == "build":
        out = build_profile(
            backup_dir=_rel(args.backup_dir),
            profile_id=args.profile,
            out_dir=_rel(args.out_dir),
            tools_dir=args.tools_dir,
            adb_pubkey_path=args.adb_pubkey,
            usb_mode=args.usb_mode,
        )
    elif cmd == "flash":
        plan_p = _rel(args.plan)
        exp_fl_sha = str(getattr(args, "expected_plan_sha256", None) or "").strip()
        if args.execute and not exp_fl_sha:
            raise ValueError(
                "`kit.py flash --execute` requires `--expected-plan-sha256` from an approved offline dry-run preview."
            )
        if exp_fl_sha:
            from common import sha256_file as _sha256_plan

            actual_sha = _sha256_plan(plan_p)
            if actual_sha != exp_fl_sha:
                raise ValueError(
                    f"Approved flash_plan.json SHA-256 mismatch: {actual_sha} != {exp_fl_sha}"
                )
        if args.execute:
            assert_preflight_ready(operation="flash", tools_dir=args.tools_dir)
        out = execute_flash(
            plan_p,
            tools_dir=args.tools_dir,
            webui_password=args.webui_password,
            webui_host=args.webui_host,
            openwrt_host=args.openwrt_host,
            adb_serial=args.adb_serial,
            execute=args.execute,
            spd_mode=args.spd_mode,
            usb_dev=args.usb_dev,
            allow_dirty_target=bool(getattr(args, "allow_dirty_target", False)),
            expected_plan_sha256=exp_fl_sha or None,
        )
        if args.execute and out.get("reset_sent") is not True:
            exit_code = 1
    elif cmd == "rollback-a":
        exp_rb_plan_sha = str(getattr(args, "expected_plan_sha256", None) or "").strip().lower()
        exp_rb_sha = str(getattr(args, "expected_rollback_sha256", None) or "").strip().lower()
        if args.execute:
            if not exp_rb_plan_sha or not exp_rb_sha:
                raise ValueError(
                    "`kit.py rollback-a --execute` requires both `--expected-plan-sha256` and "
                    "`--expected-rollback-sha256` from an approved offline dry-run preview."
                )
            assert_preflight_ready(operation="flash", tools_dir=args.tools_dir)
        out = execute_rollback_a(
            _rel(args.plan),
            tools_dir=args.tools_dir,
            webui_password=args.webui_password,
            webui_host=args.webui_host,
            openwrt_host=args.openwrt_host,
            adb_serial=args.adb_serial,
            execute=args.execute,
            spd_mode=args.spd_mode,
            usb_dev=args.usb_dev,
            allow_unexpected_misc=bool(getattr(args, "allow_unexpected_misc", False)),
            expected_plan_sha256=exp_rb_plan_sha or None,
            expected_rollback_sha256=exp_rb_sha or None,
        )
        if args.execute and (out.get("status") != "ROLLBACK_A_VERIFIED" or out.get("reset_sent") is not True):
            exit_code = 1
    elif cmd == "rescue-slot":
        rs_work = _rel(args.work_dir)
        exp_prev_sha = str(getattr(args, "expected_preview_sha256", None) or "").strip().lower()
        exp_bcab_sha = str(getattr(args, "expected_bcab_sha256", None) or "").strip().lower()
        if args.execute:
            if args.target == "auto":
                raise ValueError("`kit.py rescue-slot --execute` requires an explicit --target (a / b / android / openwrt).")
            if not exp_prev_sha or not exp_bcab_sha:
                raise ValueError(
                    "`kit.py rescue-slot --execute` requires both `--expected-preview-sha256` and "
                    "`--expected-bcab-sha256` from an approved read-only preview."
                )
            assert_preflight_ready(operation="flash", tools_dir=args.tools_dir)
        else:
            # Same host requirements as the read-only backup (spd_dump only; no ADB key needed).
            assert_preflight_ready(operation="backup", tools_dir=args.tools_dir)
        rs_cred = _rel(args.credentials_file) if args.credentials_file else None
        if rs_cred is None:
            for cand in (rs_work / "openwrt-credentials.json", rs_work / "build" / "openwrt-credentials.json"):
                if cand.is_file():
                    rs_cred = cand
                    break
        rs_auth = resolve_auth_context(
            explicit_password=args.root_password,
            credentials_file=rs_cred,
            host=args.openwrt_host,
            ssh_host_key_sha256=getattr(args, "ssh_host_key_sha256", None),
        )
        out = execute_rescue_slot(
            rs_work,
            tools_dir=args.tools_dir,
            target=args.target,
            mode=args.mode,
            webui_password=args.webui_password,
            webui_host=args.webui_host,
            openwrt_host=args.openwrt_host,
            auth_context=rs_auth,
            adb_serial=args.adb_serial,
            spd_mode=args.spd_mode,
            usb_dev=args.usb_dev,
            execute=args.execute,
            expected_preview_sha256=exp_prev_sha or None,
            expected_bcab_sha256=exp_bcab_sha or None,
            reset_after_preview=not args.no_reset_after_preview,
        )
        if args.execute and (out.get("status") != "RESCUE_SLOT_VERIFIED" or out.get("reset_sent") is not True):
            exit_code = 1
    elif cmd == "reconcile-state":
        rc_dir = _rel(args.session_dir)
        exp_rep_sha = str(getattr(args, "expected_report_sha256", None) or "").strip().lower()
        if args.clear_locks and not exp_rep_sha:
            preview_rep = reconcile_workspace_state(rc_dir)
            if preview_rep.get("locks_found") or preview_rep.get("status") != "clean":
                raise ValueError(
                    "`kit.py reconcile-state --clear-locks` requires `--expected-report-sha256` from a prior read-only check "
                    f"(current status={preview_rep.get('status')}, locks={preview_rep.get('locks_found')})."
                )
        out = reconcile_workspace_state(
            rc_dir,
            clear_locks=args.clear_locks,
            expected_report_sha256=exp_rep_sha or None,
            acknowledge_partial_write=args.acknowledge_partial_write,
        )
    elif cmd == "provision-openwrt":
        assert_preflight_ready(operation="provision-openwrt", tools_dir=args.tools_dir, profile=args.profile)
        out = provision_openwrt(
            profile_id=args.profile,
            openwrt_host=args.openwrt_host,
            wifi_ssid=args.wifi_ssid,
            wifi_password=args.wifi_password,
            root_password=args.root_password,
            user_account_password=args.user_account_password,
            generate_password=args.generate_password,
            zonename=getattr(args, "zonename", "Asia/Shanghai"),
            timezone=getattr(args, "timezone", "CST-8"),
            tools_dir=args.tools_dir,
            cache_dir=args.cache_dir,
            include_openclash=args.openclash,
            isolate_host=not args.no_host_isolate,
            out_dir=_rel(args.out_dir) if args.out_dir else None,
            reboot_after=not args.no_reboot,
            usb_net_mode=args.usb_net_mode,
            usb_net_persist=args.usb_net_persist,
            target_iface=args.target_iface,
            plan_path=_rel(args.plan) if getattr(args, "plan", None) else None,
            credentials_file=_rel(args.credentials_file) if getattr(args, "credentials_file", None) else None,
            skip_openwrt_updater=bool(getattr(args, "skip_openwrt_updater", False)),
            user_page_root=getattr(args, "user_page_root", None),
            admin_http_port=getattr(args, "admin_http_port", None),
            device_code=args.device_code,
            cfg_url=args.cfg_url,
            cfg_backup_urls=tuple(args.cfg_backup_url),
            cfg_device_key_file=args.cfg_device_key_file,
            cfg_pubkey_file=args.cfg_pubkey_file,
            cfg_interval=args.cfg_interval,
            standalone_mihomo=args.standalone_mihomo,
            geodata_dir=args.geodata_dir,
            base_whitelist_file=args.base_whitelist_file,
            l2tp_pkg_dir=getattr(args, "l2tp_pkg_dir", None),
            ssh_host_key_sha256=getattr(args, "ssh_host_key_sha256", None),
        )
    elif cmd == "provision-android":
        exp_pa_sha = str(getattr(args, "expected_plan_sha256", None) or "").strip()
        if not exp_pa_sha:
            raise ValueError(
                "`kit.py provision-android` requires `--expected-plan-sha256` from an approved offline dry-run preview."
            )
        plan_path = _rel(args.plan)
        plan_prof = read_json(plan_path).get("profile") if plan_path.is_file() else None
        assert_preflight_ready(operation="provision-android", tools_dir=args.tools_dir, profile=plan_prof)
        cred_p = _rel(args.credentials_file) if args.credentials_file else None
        out = provision_android(
            plan_path=plan_path,
            tools_dir=args.tools_dir,
            openwrt_host=args.openwrt_host,
            root_password=args.root_password,
            credentials_file=cred_p,
            isolate_host=not args.no_host_isolate,
            return_to_openwrt=not args.stay_android,
            serial=args.adb_serial,
            ssh_host_key_sha256=getattr(args, "ssh_host_key_sha256", None),
            expected_plan_sha256=exp_pa_sha,
            allow_dirty_target=bool(getattr(args, "allow_dirty_target", False)),
        )
    elif cmd == "verify":
        assert_preflight_ready(
            operation="verify", tools_dir=args.tools_dir, profile=args.profile,
            expected_active_os=args.expected_active_os,
        )
        cred_p = _rel(args.credentials_file) if args.credentials_file else None
        auth_ctx = resolve_auth_context(
            explicit_password=args.root_password,
            credentials_file=cred_p,
            host=args.openwrt_host,
            ssh_host_key_sha256=getattr(args, "ssh_host_key_sha256", None),
        )
        out = verify_environment(
            openwrt_host=args.openwrt_host,
            auth_context=auth_ctx,
            credentials_file=cred_p,
            profile_id=args.profile,
            expected_active_os=args.expected_active_os,
            tools_dir=args.tools_dir,
            check_openclash=args.openclash,
            check_uplink_split=args.uplink_split,
            serial=args.adb_serial,
            out_path=_rel(args.out) if args.out else None,
            plan_path=_rel(args.plan) if getattr(args, "plan", None) else None,
            expected_openwrt_slot=getattr(args, "expected_openwrt_slot", None),
            expected_android_slot=getattr(args, "expected_android_slot", None),
        )
        if out.get("overall_status") != "PASS":
            exit_code = 1
    elif cmd == "auto":
        out = run_auto(args)
        if "verify" in out and out["verify"].get("overall_status") != "PASS":
            exit_code = 1
    else:
        raise ValueError(f"Unsupported command {cmd}")

    print(json.dumps(out, indent=2, ensure_ascii=False))
    return exit_code


def _print_failure_report(exc: Exception) -> None:
    """Show the scrubbed report a command-line user can submit by hand. Nothing is uploaded."""
    try:
        if str(REPO_ROOT) not in sys.path:
            sys.path.insert(0, str(REPO_ROOT))
        from gui.issue_report import build_issue_report, describe_failure, failure_location, format_cli_hint

        failure = describe_failure(
            step=f"kit.py {_FAILURE_CONTEXT['command']}",
            error_type=type(exc).__name__,
            message=str(exc),
            where=failure_location(exc),
            profile=_FAILURE_CONTEXT["profile"],
            secrets=_FAILURE_CONTEXT["secrets"],
            redact_paths=[REPO_ROOT, Path.cwd()],
        )
        version = str(read_json(MANIFEST_PATH).get("release_tag") or "")
        print(format_cli_hint(build_issue_report(failure, kit_version=version, source="命令行版")), file=sys.stderr)
    except Exception:
        pass  # The original traceback above matters more than this hint.


# Stops the model check makes on purpose (MU3353 / MU5353 brick in download mode), explained like the GUI does.
_MODEL_STOP_CODES = ("MODEL_UNVERIFIED", "UNSUPPORTED_DEVICE_MODEL")


def _print_model_stop(exc: BaseException) -> str:
    """Explain a model-check stop in Chinese. Returns the diagnosis code, or "" for any other failure."""
    try:
        if str(REPO_ROOT) not in sys.path:
            sys.path.insert(0, str(REPO_ROOT))
        from gui.diagnostics import diagnose_failure

        diag = diagnose_failure(str(exc))
    except Exception:
        return ""
    code = str(diag.get("code") or "")
    if code not in _MODEL_STOP_CODES:
        return ""
    steps = "\n".join(f"{i}. {step}" for i, step in enumerate(diag.get("steps") or [], 1))
    print(f"{exc}\n\n===== {diag['title']} =====\n{diag['cause']}\n{steps}", file=sys.stderr)
    return code


def _report_cli_failure(exc: Exception) -> None:
    """After a failed command: explain a model stop, else show the traceback; offer a report unless it is #23's case."""
    code = _print_model_stop(exc)
    if code == "MODEL_UNVERIFIED":
        return  # The kit worked as intended and the user only has to check the label: nothing to report (#23).
    if not code:
        traceback.print_exception(type(exc), exc, exc.__traceback__)
    # A model that answers but is not MU3356 is worth telling the developer about, as the diagnosis asks.
    _print_failure_report(exc)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as cli_exc:
        # The GUI reads the original exception from its worker and offers its own report dialog.
        if os.environ.get("F50PRO_GUI_WORKER") == "1" or getattr(sys, "frozen", False):
            raise
        _report_cli_failure(cli_exc)
        raise SystemExit(1) from None
