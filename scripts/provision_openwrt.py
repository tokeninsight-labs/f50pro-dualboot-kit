"""OpenWrt provisioning over SSH: 2 GiB rootfs grow, board_id=6, capacity UI, LEDs, 5s button, Wi-Fi repeater UI, optional OpenClash."""
from __future__ import annotations

import argparse
import base64
import errno
import gzip
import hashlib
import io
import json
import posixpath
import py_compile
import re
import secrets
import string
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import zlib
from pathlib import Path
from typing import Any

from common import (
    ASSETS_DIR,
    DEFAULT_CACHE_DIR,
    DEFAULT_TOOLS_DIR,
    MANIFEST_PATH,
    PROFILES,
    REPO_ROOT,
    AuthContext,
    android_trial_fallback_bcab_variants,
    build_slot_bcab_block,
    build_trial_bcab,
    compute_unit_identity_digest,
    derive_expected_rollback_bcab,
    detect_host_platform,
    is_link_or_reparse,
    opposite_slot,
    parse_boot_control,
    read_json,
    read_verified_asset_bytes,
    read_verified_json,
    resolve_auth_context,
    sha256_bytes,
    sha256_file,
    shell_hash_identity_partition_cmd,
    win_no_window_kwargs,
    windows_system_exe,
    write_json,
)
from host_network import (
    audit_default_routes,
    bind_inbox_rndis_driver,
    clear_negative_usbflags_rndis,
    isolate_usb_rndis_adapter,
)

BOARD6_BEFORE_SHA256 = "f012519ac05c10e1f5ccdaa3dddb86eafe78c2ae11fc0ddb37a9eb8ae79c5b47"
BOARD6_AFTER_SHA256 = "d283d5a7388d05cae7f2645e6bf9a9f5a7ddee5d09c12a5e69d6f5c56663af47"


def _paramiko():
    import paramiko  # type: ignore

    return paramiko


def _host_key_fingerprint(key) -> tuple[str, str] | None:
    try:
        ktype = str(key.get_name())
        raw = key.asbytes()
    except Exception:
        return None
    if not ktype or not isinstance(raw, (bytes, bytearray)) or not raw:
        return None
    return (ktype, sha256_bytes(bytes(raw)))


class SSHHostKeyError(RuntimeError):
    """Terminal SSH host-key verification or pin-policy error (must never retry or fall back to serial)."""


class _PinnedHostKeyPolicy:
    """Reject SSH connections whose server host key mismatches a pinned SHA-256 or initial handshake key."""

    def __init__(self, expected: str | tuple[str, str] | None = None) -> None:
        self.expected = expected
        self.observed: tuple[str, str] | None = None
        self.rejected: bool = False

    def missing_host_key(self, client, hostname, key) -> None:
        fp = _host_key_fingerprint(key)
        if fp is None:
            self.rejected = True
            raise _paramiko().SSHException(f"Unreadable SSH server host key for {hostname}")
        if self.expected is not None:
            if isinstance(self.expected, tuple):
                ok = fp[0] == self.expected[0] and fp[1] == self.expected[1].lower()
            else:
                ok = fp[1] == str(self.expected).strip().lower()
            if not ok:
                self.rejected = True
                raise _paramiko().SSHException(
                    f"SSH host key mismatch for {hostname}: expected={self.expected!r}, got={fp!r}"
                )
        elif self.observed is None:
            self.observed = fp
        elif fp != self.observed:
            self.rejected = True
            raise _paramiko().SSHException(
                f"SSH host key changed mid-handshake for {hostname}: expected={self.observed!r}, got={fp!r}"
            )
        client._host_keys.add(hostname, key.get_name(), key)


def connect_ssh(
    host: str = "192.168.77.1",
    *,
    username: str = "root",
    passwords: tuple[str, ...] = ("", "root"),
    timeout: float = 8.0,
    pinned_host_key: str | tuple[str, str] | None = None,
    allow_unpinned_password: bool = False,
):
    """Connect to OpenWrt dropbear via Paramiko with host-key pinning across retries."""
    pm = _paramiko()
    last_exc: Exception | None = None
    seen: list[str] = []
    for pw in passwords:
        if pw not in seen:
            seen.append(pw)
    pin_target: str | tuple[str, str] | None = pinned_host_key
    for pw in seen:
        if pw not in ("", "root") and pinned_host_key is None and not allow_unpinned_password:
            raise SSHHostKeyError(
                f"Refusing to send non-default SSH password to {username}@{host} without a trusted pinned_host_key "
                "(supply --ssh-host-key-sha256 or saved credentials host-key pin)."
            )
        client = pm.SSHClient()
        policy = _PinnedHostKeyPolicy(pin_target)
        client.set_missing_host_key_policy(policy)
        try:
            client.connect(
                host,
                port=22,
                username=username,
                password=pw,
                timeout=timeout,
                banner_timeout=timeout,
                auth_timeout=timeout,
                look_for_keys=False,
                allow_agent=False,
            )
            if pin_target is None and policy.observed is not None:
                pin_target = policy.observed
            setattr(client, "_f50pro_auth_password", pw)
            if pin_target is not None:
                setattr(client, "_f50pro_host_key", pin_target[1] if isinstance(pin_target, tuple) else pin_target)
            return client
        except Exception as exc:
            last_exc = exc
            if policy.rejected:
                client.close()
                raise SSHHostKeyError(f"SSH host key verification failed for {username}@{host}: {exc}") from exc
            if pin_target is None and policy.observed is not None:
                pin_target = policy.observed
            if pw == "":
                # Paramiko may need auth_none on Dropbear accounts without a password.
                try:
                    transport = client.get_transport()
                    if not policy.rejected and transport is not None and transport.is_active():
                        if pin_target is not None:
                            fp = _host_key_fingerprint(transport.get_remote_server_key())
                            ok = (
                                fp is not None
                                and (
                                    (isinstance(pin_target, tuple) and fp[0] == pin_target[0] and fp[1] == pin_target[1].lower())
                                    or (not isinstance(pin_target, tuple) and fp[1] == str(pin_target).strip().lower())
                                )
                            )
                            if not ok:
                                policy.rejected = True
                                raise SSHHostKeyError(
                                    f"SSH host key mismatch before auth_none for {host}: expected={pin_target!r}, got={fp!r}"
                                )
                        transport.auth_none(username)
                        setattr(client, "_f50pro_auth_password", pw)
                        if pin_target is not None:
                            setattr(
                                client,
                                "_f50pro_host_key",
                                pin_target[1] if isinstance(pin_target, tuple) else pin_target,
                            )
                        return client
                except Exception as exc2:
                    last_exc = exc2
                    if policy.rejected:
                        client.close()
                        raise SSHHostKeyError(f"SSH host key verification failed for {username}@{host}: {exc2}") from exc2
            client.close()
    raise RuntimeError(f"Unable to connect SSH to {username}@{host}: {last_exc}")


def _redact_text(text: str, secrets_seq: tuple[str, ...] = ()) -> str:
    out = text
    for sec in secrets_seq:
        if sec:
            for variant in (
                _shq(sec),
                sec.replace("'", "'\"'\"'"),
                repr(sec)[1:-1],
                sec,
            ):
                if variant:
                    out = out.replace(variant, "***REDACTED***")
    return out


def ssh_run(
    ssh,
    cmd: str,
    *,
    check: bool = True,
    timeout: float = 60.0,
) -> tuple[int, str, str]:
    """Execute a shell command over SSH and capture (exit_code, stdout, stderr)."""
    if type(ssh).__module__.startswith("paramiko") and hasattr(ssh, "get_transport"):
        transport = ssh.get_transport()
        if transport is not None:
            ch = transport.open_session(timeout=timeout)
            try:
                ch.settimeout(timeout)
                ch.exec_command(cmd)
                with ch.makefile("rb", -1) as f_out, ch.makefile_stderr("rb", -1) as f_err:
                    out = f_out.read().decode("utf-8", "replace")
                    err = f_err.read().decode("utf-8", "replace")
                rc = ch.recv_exit_status()
            finally:
                ch.close()
            if rc < 0:
                raise OSError(f"SSH command ended without remote exit status (rc={rc}): {cmd}\nstdout={out}\nstderr={err}")
            if check and rc != 0:
                raise RuntimeError(f"SSH command failed rc={rc}: {cmd}\nstdout={out}\nstderr={err}")
            return rc, out, err

    _, stdout, stderr = ssh.exec_command(cmd, timeout=timeout)
    try:
        out = stdout.read().decode("utf-8", "replace")
        err = stderr.read().decode("utf-8", "replace")
        rc = stdout.channel.recv_exit_status()
    except BaseException:
        ch = getattr(stdout, "channel", None)
        if ch is not None and hasattr(ch, "close"):
            try:
                ch.close()
            except BaseException:
                pass
        raise
    if rc < 0:
        raise OSError(f"SSH command ended without remote exit status (rc={rc}): {cmd}\nstdout={out}\nstderr={err}")
    if check and rc != 0:
        raise RuntimeError(f"SSH command failed rc={rc}: {cmd}\nstdout={out}\nstderr={err}")
    return rc, out, err


def sftp_put_bytes(sftp, data: bytes, remote_path: str, *, mode: int = 0o644) -> None:
    """Upload raw bytes atomically over SFTP and apply UNIX file mode."""
    parent = posixpath.dirname(remote_path)
    tmp = f"{parent}/.{posixpath.basename(remote_path)}.tmp"
    with sftp.open(tmp, "wb") as f:
        f.write(data)
    sftp.chmod(tmp, mode)
    sftp.posix_rename(tmp, remote_path)


def sftp_get_bytes(sftp, remote_path: str) -> bytes:
    """Download a remote file cleanly over SFTP."""
    with sftp.open(remote_path, "rb") as f:
        return f.read()


class _SshBase64WriteFile:
    """Writable file-like buffer that streams base64 over SSH stdin to BusyBox base64 -d."""

    def __init__(self, ssh, remote_path: str) -> None:
        self._ssh = ssh
        self._remote_path = remote_path
        self._buf = io.BytesIO()
        self.closed = False

    def write(self, data: bytes | bytearray | memoryview) -> int:
        return self._buf.write(data)

    def flush(self) -> None:
        pass

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        raw = self._buf.getvalue()
        parent = posixpath.dirname(self._remote_path) or "/"
        q_parent = _shq(parent)
        q_path = _shq(self._remote_path)
        if not raw:
            ssh_run(self._ssh, f"mkdir -p {q_parent} && : > {q_path}")
            return
        timeout = max(120.0, len(raw) / 50000.0 + 30.0)
        stdin, stdout, stderr = self._ssh.exec_command(
            f"mkdir -p {q_parent} && base64 -d > {q_path}",
            timeout=timeout,
        )
        b64 = base64.b64encode(raw).decode("ascii")
        # Stream wrapped base64 chunks via stdin so multi-MB uploads never hit ARG_MAX or line limits.
        for off in range(0, len(b64), 49152):
            stdin.write(b64[off : off + 49152] + "\n")
        stdin.flush()
        if getattr(stdin, "channel", None) is not None:
            stdin.channel.shutdown_write()
        raw_out = stdout.read()
        raw_err = stderr.read()
        out = raw_out.decode("utf-8", "replace") if isinstance(raw_out, (bytes, bytearray)) else str(raw_out)
        err = raw_err.decode("utf-8", "replace") if isinstance(raw_err, (bytes, bytearray)) else str(raw_err)
        rc = stdout.channel.recv_exit_status()
        if rc != 0:
            raise RuntimeError(
                f"SSH base64 upload failed rc={rc} path={self._remote_path}: stdout={out} stderr={err}"
            )

    def __enter__(self) -> "_SshBase64WriteFile":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if exc_type is None:
            self.close()
        else:
            self.closed = True


class SshBase64FS:
    """Duck-typed SFTP fallback over SSH stdin/stdout base64 when Dropbear lacks sftp-server."""

    def __init__(self, ssh) -> None:
        self._ssh = ssh

    def open(self, remote_path: str, mode: str = "rb"):
        if "w" in mode:
            return _SshBase64WriteFile(self._ssh, remote_path)
        _, stdout, stderr = self._ssh.exec_command(
            f"base64 {_shq(remote_path)}",
            timeout=120.0,
        )
        raw_out = stdout.read()
        raw_err = stderr.read()
        rc = stdout.channel.recv_exit_status()
        if rc != 0:
            err_s = raw_err.decode("utf-8", "replace") if isinstance(raw_err, (bytes, bytearray)) else str(raw_err)
            raise FileNotFoundError(f"Remote read failed rc={rc} ({remote_path}): {err_s.strip()}")
        b64_bytes = raw_out if isinstance(raw_out, (bytes, bytearray)) else str(raw_out).encode("ascii", "ignore")
        return io.BytesIO(base64.b64decode(b64_bytes))

    def chmod(self, remote_path: str, mode: int) -> None:
        ssh_run(self._ssh, f"chmod {mode & 0o777:03o} {_shq(remote_path)}")

    def posix_rename(self, src_path: str, dst_path: str) -> None:
        ssh_run(self._ssh, f"mv -f {_shq(src_path)} {_shq(dst_path)}")

    def close(self) -> None:
        pass


def open_remote_fs(ssh):
    """Return native SFTP client or fall back to SshBase64FS when Dropbear rejects SFTP subsystem."""
    try:
        return ssh.open_sftp()
    except Exception as exc:
        msg = str(exc).lower()
        if (
            isinstance(exc, EOFError)
            or exc.__class__.__name__ in ("SSHException", "ChannelException")
            or any(tok in msg for tok in ("eof", "negotiation", "subsystem", "sftp"))
        ):
            return SshBase64FS(ssh)
        raise


def _shq(val: str) -> str:
    return "'" + val.replace("'", "'\\''") + "'"


class UsbNetModeSwitchTimeoutError(TimeoutError):
    """Raised when an intentional USB gadget mode transition times out re-enumerating (not a flash failure)."""


VALID_USB_NET_MODES = ("auto", "preserve", "ncm", "ecm", "rndis")


def resolve_host_usb_net_plan(
    *,
    host_platform: str,
    current_mode: str,
    requested_mode: str = "auto",
    persist_mode: bool = False,
) -> dict[str, Any]:
    """Host-adapter layer decision for OpenWrt USB network mode.

    Defaults to preserving whichever USB gadget mode (ncm/ecm/rndis) is already working over SSH,
    never forcing permanent RNDIS across macOS/Linux/Android/Windows unless explicitly requested.
    """
    if requested_mode not in VALID_USB_NET_MODES:
        raise ValueError(f"Unsupported USB net mode {requested_mode!r}; expected {VALID_USB_NET_MODES}")
    norm_cur = current_mode.strip().lower() or "unknown"
    if requested_mode in ("auto", "preserve"):
        return {
            "host_platform": host_platform,
            "install_usb_net_mode": norm_cur,
            "final_usb_net_mode": norm_cur,
            "switch_required": False,
            "permanent": False,
            "expected_disconnect": False,
            "reason": f"Preserving already-working USB gadget mode ({norm_cur}) on host '{host_platform}'",
        }
    switch_req = requested_mode != norm_cur
    return {
        "host_platform": host_platform,
        "install_usb_net_mode": norm_cur,
        "final_usb_net_mode": requested_mode,
        "switch_required": switch_req or persist_mode,
        "permanent": bool(persist_mode),
        "expected_disconnect": switch_req,
        "reason": (
            f"Explicit host-requested USB mode transition {norm_cur} -> {requested_mode} (permanent={bool(persist_mode)})"
        ),
    }


def _prepare_host_rndis(
    static_ip: str = "192.168.77.12",
    *,
    target_iface: str | None = None,
    usb_topology: dict[str, Any] | None = None,
    snapshot_path: Path | None = None,
) -> dict[str, Any]:
    res: dict[str, Any] = {}
    res["usbflags_cleared"] = clear_negative_usbflags_rndis()
    try:
        res["driver_bind"] = bind_inbox_rndis_driver(install=True)
    except Exception as exc:
        res["driver_bind_note"] = str(exc)
    res["network_isolation"] = isolate_usb_rndis_adapter(
        static_ip=static_ip,
        target_iface=target_iface,
        usb_topology=usb_topology,
        snapshot_path=snapshot_path,
    )
    return res


def _extract_win_broken_ncm_com_port(
    pnp_devices: list[dict[str, Any]],
    *,
    usb_topology: dict[str, Any] | None = None,
) -> str | None:
    """Detect Windows broken U30PRO CDC NCM + working MI_02 COM port without hijacking healthy NICs."""
    target_devs = [
        d for d in pnp_devices
        if "VID_1D6B&PID_0104" in str(d.get("InstanceId", "")).upper()
    ]
    if not target_devs:
        return None
    if usb_topology and usb_topology.get("serial"):
        tok = str(usb_topology["serial"]).strip().upper()
        filtered = [d for d in target_devs if tok in str(d.get("InstanceId", "")).upper()]
        if filtered:
            target_devs = filtered

    if any(
        str(d.get("Class", "")).lower() == "net" and str(d.get("Status", "")).lower() == "ok"
        for d in target_devs
    ):
        return None

    has_broken_ncm = any(
        str(d.get("Status", "")).lower() != "ok"
        and (
            str(d.get("Class", "")).lower() == "net"
            or "MI_00" in str(d.get("InstanceId", "")).upper()
            or "NCM" in str(d.get("FriendlyName", "")).upper()
        )
        for d in target_devs
    )
    if not has_broken_ncm:
        return None

    for d in target_devs:
        inst = str(d.get("InstanceId", "")).upper()
        cls = str(d.get("Class", "")).lower()
        status = str(d.get("Status", "")).lower()
        name = str(d.get("FriendlyName", ""))
        if status == "ok" and (cls == "ports" or "COM" in name.upper()) and "MI_02" in inst:
            m = re.search(r"\((COM\d+)\)", name, re.IGNORECASE)
            if m:
                return m.group(1).upper()
    return None


def _find_win_broken_ncm_serial_port(*, usb_topology: dict[str, Any] | None = None) -> str | None:
    """Query Windows PnP once for a broken VID_1D6B&PID_0104 CDC NCM interface paired with MI_02 COM port."""
    if detect_host_platform() != "win64":
        return None
    ps_cmd = (
        "@(Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -like 'USB\\VID_1D6B&PID_0104*' } | "
        "Select-Object InstanceId,Status,Class,FriendlyName) | ConvertTo-Json -Compress"
    )
    try:
        ps_exe = windows_system_exe(r"WindowsPowerShell\v1.0\powershell.exe")
        res = subprocess.run(
            [ps_exe, "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            **win_no_window_kwargs(),
        )
        if res.returncode != 0 or not res.stdout.strip():
            return None
        parsed = json.loads(res.stdout.strip())
        devs = [parsed] if isinstance(parsed, dict) else list(parsed)
    except Exception:
        return None
    return _extract_win_broken_ncm_com_port(devs, usb_topology=usb_topology)


def _recover_broken_ncm_via_serial(
    com_port: str,
    *,
    passwords: tuple[str, ...] = ("", "root"),
    expected_plan: dict[str, Any] | None = None,
    confirm_weak_identity: bool = False,
) -> dict[str, Any]:
    """Switch broken Win10 CDC NCM device to RNDIS over MI_02 serial console and commit _b boot."""
    import serial  # type: ignore

    ser = serial.Serial(com_port, baudrate=115200, timeout=0.4, write_timeout=2.0)
    try:
        def _read_for(dur: float) -> str:
            end = time.monotonic() + dur
            chunks: list[str] = []
            while time.monotonic() < end:
                n = ser.in_waiting
                data = ser.read(n if n > 0 else 1)
                if data:
                    chunks.append(data.decode("utf-8", "replace"))
                else:
                    time.sleep(0.05)
            return "".join(chunks)

        ser.reset_input_buffer()
        ser.write(b"\r\n")
        ser.flush()
        banner = _read_for(1.2)
        if "press enter to activate" in banner.lower():
            ser.write(b"\r\n")
            ser.flush()
            banner += _read_for(0.8)
        if "login:" in banner.lower():
            for pw in passwords:
                ser.write(b"root\r\n")
                ser.flush()
                resp = _read_for(0.8)
                if "password:" in resp.lower():
                    ser.write((pw + "\r\n").encode("utf-8"))
                    ser.flush()
                    resp += _read_for(0.8)
                if "#" in resp or "root@" in resp:
                    break

        def _exec(cmd: str, wait_sec: float = 3.0) -> tuple[int | None, str]:
            tag = f"__F50SER_{secrets.token_hex(4)}__"
            ser.reset_input_buffer()
            ser.write(f"echo {tag}_B; {cmd}; echo {tag}_E:$?\r\n".encode("utf-8"))
            ser.flush()
            end = time.monotonic() + wait_sec
            buf = ""
            m_end = None
            while time.monotonic() < end:
                n = ser.in_waiting
                data = ser.read(n if n > 0 else 1)
                if data:
                    buf += data.decode("utf-8", "replace")
                    m_end = re.search(rf"{tag}_E:(\d+)", buf)
                    if m_end:
                        break
                else:
                    time.sleep(0.05)
            rc_val = int(m_end.group(1)) if m_end else None
            m_body = re.search(rf"{tag}_B\s*(.*?)\s*{tag}_E:\d+", buf, re.DOTALL)
            return rc_val, (m_body.group(1) if m_body else buf)

        _, model_out = _exec("cat /etc/mu300/model 2>/dev/null || echo unknown", wait_sec=2.5)
        if not any(ln.strip() == "f50pro" for ln in model_out.splitlines()):
            raise RuntimeError(f"Serial port {com_port} did not identify as f50pro: {model_out!r}")

        if expected_plan is None:
            raise RuntimeError("Refusing serial NCM recovery mutation without a verified flash_plan.json")
        verify_target_identity_with_runner(
            lambda cmd: _exec(cmd, wait_sec=10.0)[1],
            expected_plan,
            confirm_weak_identity=confirm_weak_identity,
            context_label="OpenWrt serial recovery",
        )

        _, slot_probe_out = _exec(
            "printf 'linux_slot=%s\\nandroid_slot=%s\\ncmdline=%s\\nbootargs=%s\\n' "
            "\"$(cat /run/mu300/linux-slot 2>/dev/null || true)\" "
            "\"$(cat /run/mu300/android-slot 2>/dev/null || true)\" "
            "\"$(tr '\\r\\n' '  ' </proc/cmdline 2>/dev/null || true)\" "
            "\"$(tr '\\0\\r\\n' '   ' </proc/device-tree/chosen/bootargs 2>/dev/null || true)\"",
            wait_sec=3.0,
        )
        runtime_slot = ""
        ser_kv: dict[str, str] = {}
        for sln in slot_probe_out.splitlines():
            if "=" in sln:
                sk, sv = sln.split("=", 1)
                ser_kv[sk.strip()] = sv.strip()
        cand_ser_slot = (ser_kv.get("linux_slot") or "").lower()
        cand_and_slot = (ser_kv.get("android_slot") or "").lower()
        ser_sources: list[str] = []
        if cand_ser_slot in ("a", "b"):
            ser_sources.append(cand_ser_slot)
        m_ser_slots = re.findall(
            r"(?:(?:androidboot|sprdboot)\.)?slot_suffix=_([ab])\b",
            f"{ser_kv.get('cmdline', '')} {ser_kv.get('bootargs', '')}",
        )
        ser_sources.extend(s.lower() for s in m_ser_slots)
        if cand_and_slot in ("a", "b"):
            ser_sources.append(opposite_slot(cand_and_slot))
        if len(set(ser_sources)) > 1:
            raise RuntimeError(
                f"Contradictory OpenWrt A/B slot evidence over serial ({ser_kv!r}); refusing mu300-next-boot write."
            )
        if ser_sources:
            runtime_slot = ser_sources[0]
        if runtime_slot not in ("a", "b"):
            raise RuntimeError(
                f"Cannot verify live OpenWrt A/B runtime slot over serial ({slot_probe_out!r}); refusing mu300-next-boot write."
            )
        exp_ow = str(expected_plan.get("openwrt_slot") or "").strip().lower()
        if exp_ow not in ("a", "b") or runtime_slot != exp_ow:
            raise RuntimeError(
                f"Live OpenWrt runtime slot _{runtime_slot} over serial mismatches flash_plan openwrt_slot _{exp_ow}; refusing boot-control write."
            )

        _commit_openwrt_next_boot_verified(
            lambda c, t: _exec(c, wait_sec=t),
            expected_ow_slot=runtime_slot,
            plan_obj=expected_plan,
            context_label="OpenWrt serial recovery",
        )
        rc_usb, usb_out = _exec(
            "/usr/libexec/unisoc-modem/device-usb set-net rndis permanent 1 && "
            "uci set u30pro.usb=usb && uci set u30pro.usb.mode=rndis && uci commit u30pro",
            wait_sec=6.0,
        )
        if rc_usb is None:
            rc_chk, usb_chk = _exec("uci -q get u30pro.usb.mode || true", wait_sec=3.0)
            if rc_chk != 0 or usb_chk.strip() != "rndis":
                raise RuntimeError(
                    f"Timed out persisting RNDIS mode over serial and readback returned {usb_chk!r} (rc={rc_chk})"
                )
        elif rc_usb != 0:
            raise RuntimeError(f"Failed to persist RNDIS mode over serial rc={rc_usb}: {usb_out!r}")
        # Never invoke `u30pro-usb stop` while /dev/ttyGS0 is actively held open by askfirst/this serial shell;
        # doing so deadlocks in kernel gserial_free_port. Persist RNDIS and trigger a clean reboot instead.
        try:
            ser.write(b"setsid sh -c 'sleep 1; sync; reboot' </dev/null >/dev/null 2>&1 &\r\n")
            ser.flush()
        except OSError:
            # Composite USB/ttyGS0 may already be re-enumerating after device-usb set-net.
            pass
        time.sleep(0.5)
        return {"recovered": True, "com_port": com_port, "target_mode": "rndis"}
    finally:
        try:
            ser.close()
        except Exception:
            pass


def wait_for_openwrt_ssh(
    host: str = "192.168.77.1",
    *,
    passwords: tuple[str, ...] = ("", "root"),
    timeout: int = 120,
    isolate_host: bool = True,
    static_ip: str = "192.168.77.12",
    target_iface: str | None = None,
    usb_topology: dict[str, Any] | None = None,
    snapshot_path: Path | None = None,
    auto_recover_broken_ncm_serial: bool = True,
    expected_plan: dict[str, Any] | None = None,
    confirm_weak_identity: bool = False,
    pinned_host_key: str | tuple[str, str] | None = None,
):
    """Poll until target F50 Pro USB interface is isolated and OpenWrt SSH responds cleanly."""
    deadline = time.monotonic() + timeout
    first_poll_at = time.monotonic()
    iso_done = False
    route_audit_ok = not isolate_host
    ncm_serial_attempted = False
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        if isolate_host and not iso_done:
            route_audit_ok = False
            try:
                iso_res = _prepare_host_rndis(
                    static_ip=static_ip,
                    target_iface=target_iface,
                    usb_topology=usb_topology,
                    snapshot_path=snapshot_path,
                )
                net_iso = iso_res.get("network_isolation") if isinstance(iso_res, dict) else None
                net_audit = net_iso.get("audit") if isinstance(net_iso, dict) else None
                if isinstance(net_iso, dict) and net_iso.get("skipped") == "android-host":
                    iso_done = True
                    route_audit_ok = True
                elif isinstance(net_iso, dict) and net_iso.get("status") == "no_target_matched":
                    # Immediately audit default routes BEFORE SSH or Windows serial recovery so a stale
                    # --target-iface or active F50 Pro route leak / broken route query is caught early.
                    no_match_audit = audit_default_routes(target_iface=target_iface, usb_topology=usb_topology)
                    if no_match_audit.get("usb_default_route_leak") or no_match_audit.get("audit_incomplete"):
                        raise RuntimeError(
                            f"Host route isolation incomplete or leaking (no_target_matched): {no_match_audit}"
                        )
                    route_audit_ok = True
                else:
                    if not isinstance(net_audit, dict):
                        net_audit = audit_default_routes(target_iface=target_iface, usb_topology=usb_topology)
                    if net_audit.get("usb_default_route_leak") or net_audit.get("audit_incomplete"):
                        raise RuntimeError(f"Host route isolation incomplete or leaking: {net_audit}")
                    iso_done = True
                    route_audit_ok = True
            except Exception as exc_iso:
                last_err = exc_iso
                route_audit_ok = False
        ssh = None
        if not isolate_host or route_audit_ok:
            try:
                # Never send non-default passwords until host-key pinning is established.
                has_non_default_pw = any(p not in ("", "root") for p in passwords)
                if pinned_host_key is None:
                    default_pws = tuple(p for p in passwords if p in ("", "root"))
                    if not default_pws:
                        raise SSHHostKeyError(
                            f"Refusing to send non-default SSH password to {host} without a trusted pinned_host_key "
                            "(supply --ssh-host-key-sha256 or saved credentials host-key pin)."
                        )
                    probe_pws = default_pws
                else:
                    probe_pws = passwords
                ssh_kw: dict[str, Any] = {"passwords": probe_pws, "timeout": 5.0}
                if pinned_host_key is not None:
                    ssh_kw["pinned_host_key"] = pinned_host_key
                ssh = connect_ssh(host, **ssh_kw)
                rc, out, _ = ssh_run(ssh, "cat /etc/mu300/model 2>/dev/null", check=False, timeout=5.0)
                if rc == 0 and out.strip() == "f50pro":
                    if isolate_host and not iso_done:
                        iso_res2 = _prepare_host_rndis(
                            static_ip=static_ip,
                            target_iface=target_iface,
                            usb_topology=usb_topology,
                            snapshot_path=snapshot_path,
                        )
                        net_iso2 = iso_res2.get("network_isolation") if isinstance(iso_res2, dict) else None
                        net_audit2 = net_iso2.get("audit") if isinstance(net_iso2, dict) else None
                        if isinstance(net_iso2, dict) and net_iso2.get("skipped") == "android-host":
                            iso_done = True
                        elif isinstance(net_iso2, dict) and net_iso2.get("status") == "no_target_matched":
                            audit_res = audit_default_routes(target_iface=target_iface, usb_topology=usb_topology)
                            if audit_res.get("usb_default_route_leak") or audit_res.get("audit_incomplete"):
                                route_audit_ok = False
                                ssh.close()
                                raise RuntimeError(
                                    f"Refusing un-isolated OpenWrt SSH session (leak or incomplete route audit): {audit_res}"
                                )
                        else:
                            if not isinstance(net_audit2, dict):
                                net_audit2 = audit_default_routes(target_iface=target_iface, usb_topology=usb_topology)
                            if net_audit2.get("usb_default_route_leak") or net_audit2.get("audit_incomplete"):
                                route_audit_ok = False
                                ssh.close()
                                raise RuntimeError(
                                    f"Refusing OpenWrt SSH session with incomplete or leaking host route audit: {net_audit2}"
                                )
                            iso_done = True
                    return ssh
                ssh.close()
                ssh = None
            except SSHHostKeyError:
                if ssh is not None:
                    try:
                        ssh.close()
                    except Exception:
                        pass
                raise
            except Exception as exc:
                last_err = exc
                if ssh is not None:
                    try:
                        ssh.close()
                    except Exception:
                        pass
                if (
                    pinned_host_key is None
                    and has_non_default_pw
                    and any(tok in str(exc).lower() for tok in ("authentication", "bad authentication", "permission denied"))
                ):
                    raise SSHHostKeyError(
                        f"OpenWrt SSH on {host} rejected default passwords and refuses non-default password "
                        "without a pinned_host_key (supply --ssh-host-key-sha256 or openwrt-host-key.json)."
                    ) from exc
        if (
            auto_recover_broken_ncm_serial
            and expected_plan is not None
            and (not isolate_host or route_audit_ok)
            and not ncm_serial_attempted
            and detect_host_platform() == "win64"
            and (time.monotonic() - first_poll_at) >= 5.0
        ):
            com_port = _find_win_broken_ncm_serial_port(usb_topology=usb_topology)
            if com_port:
                ncm_serial_attempted = True
                try:
                    _recover_broken_ncm_via_serial(
                        com_port,
                        passwords=passwords,
                        expected_plan=expected_plan,
                        confirm_weak_identity=confirm_weak_identity,
                    )
                    iso_done = False
                    time.sleep(6.0)
                    continue
                except Exception as exc_ser:
                    last_err = exc_ser
        time.sleep(2.5)
    raise TimeoutError(f"Timed out waiting for OpenWrt SSH at {host}: {last_err}")


def _ensure_rootfs_grown(ssh, sftp) -> dict[str, Any]:
    ow_dir = ASSETS_DIR / "openwrt-patch"
    grow_py = read_verified_asset_bytes(ow_dir / "f50pro-rootfs-grow.py").replace(b"\r\n", b"\n")
    grow_init = read_verified_asset_bytes(ow_dir / "f50pro-rootfs-grow-init").replace(b"\r\n", b"\n")
    sftp_put_bytes(sftp, grow_py, "/usr/sbin/f50pro-rootfs-grow.py", mode=0o755)
    sftp_put_bytes(sftp, grow_init, "/etc/init.d/f50pro-rootfs-grow", mode=0o755)
    ssh_run(ssh, "/etc/init.d/f50pro-rootfs-grow enable >/dev/null 2>&1 || true", check=False)
    _, out, _ = ssh_run(ssh, "/usr/bin/python3 /usr/sbin/f50pro-rootfs-grow.py")
    return json.loads(out.strip().splitlines()[-1])


def _ensure_board6_card_patch(ssh, sftp) -> str:
    remote_card = "/opt/mu300/lib/f50pro-card.sh"
    current = sftp_get_bytes(sftp, remote_card)
    cur_sha = sha256_bytes(current)
    if cur_sha == BOARD6_AFTER_SHA256:
        return cur_sha
    if cur_sha != BOARD6_BEFORE_SHA256:
        raise ValueError(f"Unexpected {remote_card} SHA-256: {cur_sha}")
    patch_bytes = read_verified_asset_bytes(ASSETS_DIR / "openwrt-patch" / "f50pro-board6.patch").replace(b"\r\n", b"\n")
    sftp_put_bytes(sftp, patch_bytes, "/tmp/f50pro-board6.patch", mode=0o644)
    ssh_run(ssh, "cd / && patch -p1 -N -i /tmp/f50pro-board6.patch && rm -f /tmp/f50pro-board6.patch")
    new_sha = sha256_bytes(sftp_get_bytes(sftp, remote_card))
    if new_sha != BOARD6_AFTER_SHA256:
        raise RuntimeError(f"board_id=6 patch digest mismatch: {new_sha}")
    return new_sha


def _ensure_capacity_ui(sftp) -> dict[str, str]:
    ow_dir = ASSETS_DIR / "openwrt-patch"
    hashes = read_verified_json(ow_dir / "ui-hashes.json")
    sftp_put_bytes(
        sftp,
        read_verified_asset_bytes(ow_dir / "f50pro-capacity.uc").replace(b"\r\n", b"\n"),
        "/usr/share/ucode/mu300/f50pro-capacity.uc",
        mode=0o644,
    )
    results: dict[str, str] = {}
    for rel, pair in hashes.items():
        rpath = "/" + rel.lstrip("/")
        cur_sha = sha256_bytes(sftp_get_bytes(sftp, rpath))
        if cur_sha == pair["after"]:
            results[rel] = cur_sha
            continue
        if cur_sha != pair["before"]:
            raise ValueError(f"Unexpected revision of {rpath}: {cur_sha}")
        local_name = "dash.uc" if rel.endswith("dash.uc") else "home.js"
        payload = read_verified_asset_bytes(ow_dir / local_name).replace(b"\r\n", b"\n")
        if sha256_bytes(payload) != pair["after"]:
            raise ValueError(f"Bundled UI asset digest mismatch for {local_name}")
        sftp_put_bytes(sftp, payload, rpath, mode=0o644)
        results[rel] = pair["after"]
    return results


def _merge_rc_local_hook(existing_txt: str, hook_script_txt: str) -> bytes:
    """Insert the F50 Pro cache-switch hook into /etc/rc.local without erasing user commands."""
    norm_existing = existing_txt.replace("\r\n", "\n")
    cur_lines = norm_existing.splitlines()
    has_active_hook = "# BEGIN f50pro-switch-linux" in norm_existing or any(
        ".f50pro-switch-linux" in ln and not ln.lstrip().startswith("#") for ln in cur_lines
    )
    if has_active_hook:
        return (norm_existing.rstrip("\n") + "\n").encode("utf-8") if norm_existing else b""
    hook_lines = [
        ln
        for ln in hook_script_txt.replace("\r\n", "\n").splitlines()
        if not ln.startswith("# Put your custom commands")
        and not ln.startswith("# the system init finished")
        and not re.match(r"^\s*exit\s+0(?:\s*(?:#.*)?)?$", ln)
    ]
    hook_body = "\n".join(hook_lines).strip()
    managed_block = f"# BEGIN f50pro-switch-linux\n{hook_body}\n# END f50pro-switch-linux\n"
    if not cur_lines:
        return (managed_block + "\nexit 0\n").encode("utf-8")
    # Insert right before the final `exit 0` (even if followed by an inline comment) if present.
    insert_at = len(cur_lines)
    for idx in range(len(cur_lines) - 1, -1, -1):
        if re.match(r"^\s*exit\s+0(?:\s*(?:#.*)?)?$", cur_lines[idx]):
            insert_at = idx
            break
    merged = cur_lines[:insert_at] + ["", managed_block.rstrip("\n"), ""] + cur_lines[insert_at:]
    if insert_at == len(cur_lines):
        merged.append("exit 0")
    return ("\n".join(merged).rstrip("\n") + "\n").encode("utf-8")


def _ensure_5s_buttons(ssh, sftp, *, tools_dir: Path) -> dict[str, Any]:
    btn_dir = ASSETS_DIR / "openwrt-patch" / "buttons"
    keys_bin = tools_dir / "openwrt-base" / "mu300-keys"
    if not keys_bin.is_file():
        raise FileNotFoundError(f"Missing {keys_bin}; run fetch_assets.py first.")

    # Validate mu300-sysd revision BEFORE mutating any remote files (especially /etc/rc.local).
    meta = read_verified_json(btn_dir / "mu300-sysd-5s-meta.json")
    sysd_path = "/opt/mu300/bin/mu300-sysd"
    sysd_raw = sftp_get_bytes(sftp, sysd_path)
    sysd_txt = sysd_raw.decode("utf-8")
    patched_sysd: bytes | None = None
    if "MU300_KEYS_LONG_MS" in sysd_txt:
        sysd_state = "already_patched"
    else:
        if sha256_bytes(sysd_raw) != meta["orig_sha256"]:
            raise ValueError(f"Unexpected {sysd_path} SHA-256: {sha256_bytes(sysd_raw)}")
        if sysd_txt.count(meta["target"]) != 1:
            raise ValueError("5s timeout hook marker not unique in mu300-sysd")
        patched_sysd = sysd_txt.replace(meta["target"], meta["replacement"]).encode("utf-8")
        sysd_state = "patched"

    sftp_put_bytes(sftp, keys_bin.read_bytes(), "/usr/sbin/mu300-keys", mode=0o755)
    sftp_put_bytes(sftp, read_verified_asset_bytes(btn_dir / "f50pro-key-action").replace(b"\r\n", b"\n"), "/opt/mu300/bin/f50pro-key-action", mode=0o755)
    sftp_put_bytes(sftp, read_verified_asset_bytes(btn_dir / "buttons").replace(b"\r\n", b"\n"), "/usr/libexec/unisoc-modem/buttons", mode=0o755)
    sftp_put_bytes(sftp, read_verified_asset_bytes(btn_dir / "buttons.js").replace(b"\r\n", b"\n"), "/www/luci-static/resources/mu300/buttons.js", mode=0o644)

    try:
        existing_rc = sftp_get_bytes(sftp, "/etc/rc.local").decode("utf-8", errors="replace")
    except FileNotFoundError:
        existing_rc = ""
    except OSError as exc:
        if getattr(exc, "errno", None) == errno.ENOENT:
            existing_rc = ""
        else:
            raise
    hook_txt = read_verified_asset_bytes(btn_dir / "rc.local").decode("utf-8")
    merged_rc = _merge_rc_local_hook(existing_rc, hook_txt)
    if merged_rc != existing_rc.encode("utf-8"):
        sftp_put_bytes(sftp, merged_rc, "/etc/rc.local", mode=0o755)

    if patched_sysd is not None:
        sftp_put_bytes(sftp, patched_sysd, sysd_path, mode=0o755)

    ssh_run(
        ssh,
        "uci set unisoc_modem.main.f50pro_button_long='system-switch' && uci commit unisoc_modem",
    )
    return {"mu300_sysd": sysd_state, "long_action": "system-switch"}


WIFI_REPEATER_FILES: tuple[tuple[str, str, int], ...] = (
    ("f50pro-wifi-repeater.sh", "/usr/libexec/f50pro-wifi-repeater.sh", 0o755),
    ("95-f50pro-wwan-ap", "/etc/hotplug.d/iface/95-f50pro-wwan-ap", 0o755),
    ("f50pro-repeater.init", "/etc/init.d/f50pro-repeater", 0o755),
    ("f50pro-repeater.rpcd", "/usr/libexec/rpcd/f50pro-repeater", 0o755),
    ("luci-app-f50pro-repeater.menu.json", "/usr/share/luci/menu.d/luci-app-f50pro-repeater.json", 0o644),
    ("luci-app-f50pro-repeater.acl.json", "/usr/share/rpcd/acl.d/luci-app-f50pro-repeater.json", 0o644),
    ("wifi-repeater.js", "/www/luci-static/resources/view/network/wifi-repeater.js", 0o644),
)


USER_PAGE_MARKER = "data-f50pro-user-page"
USER_PAGE_PLACEHOLDER = """<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>User page</title></head>
<body data-f50pro-user-page="1" style="font-family:system-ui;padding:2rem;line-height:1.6">
<h1>User page not installed</h1>
<p>The user-facing page for this device has not been deployed yet.</p>
</body></html>
"""


L2TP_DEP_PROBE = (
    "ok=1; "
    "command -v xl2tpd >/dev/null 2>&1 || ok=0; "
    "command -v xl2tpd-control >/dev/null 2>&1 || ok=0; "
    "command -v pppd >/dev/null 2>&1 || ok=0; "
    "ls /usr/lib/pppd/*/pppol2tp.so >/dev/null 2>&1 || ok=0; "
    "echo L2TP_DEPS_OK=$ok"
)


def _l2tp_deps_present(ssh) -> bool:
    _, out, _ = ssh_run(ssh, L2TP_DEP_PROBE, check=False, timeout=20)
    return "L2TP_DEPS_OK=1" in (out or "")


UPSTREAM_FLOW_DEFAULTS = {
    "cfg_interval": 900,
}


def _read_cfgpull_keys(device_key_file: Path | None, pubkey_file: Path | None) -> tuple[str | None, bytes | None]:
    key = device_key_file.read_text(encoding="utf-8").strip() if device_key_file else None
    if key is not None and not re.fullmatch(r"[0-9a-fA-F]{64}", key):
        raise ValueError("device key must be 64 hex chars")
    public = pubkey_file.read_bytes() if pubkey_file else None
    if public is not None:
        lines = public.splitlines()
        if len(lines) != 2 or not lines[0].startswith(b"untrusted comment: "):
            raise ValueError("expected a two-line usign configuration public key")
        raw = base64.b64decode(lines[1], validate=True)
        if len(raw) != 42 or raw[:2] != b"Ed":
            raise ValueError("invalid usign configuration public key")
    return key, public


def cfgpull_conf(device_code: str, url: str, backups: tuple[str, ...] = (), interval: int | None = None) -> bytes:
    """Render the same connection settings for first install and later enrollment."""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", device_code or ""):
        raise ValueError("invalid configuration device ID")
    if len(backups) > 2:
        raise ValueError("at most two backup origins are supported")
    lines = []
    for i, value in enumerate((url, *backups)):
        origin = re.fullmatch(r"https://([a-zA-Z0-9.-]+)(?::([1-9][0-9]{0,4}))?", value or "")
        if (not origin or int(origin[2] or 443) > 65535 or len(origin[1]) > 253 or
                any(not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
                    for label in origin[1].split("."))):
            raise ValueError("expected an HTTPS origin without credentials, path, query or fragment")
        name = "CFGPULL_URL" if i == 0 else f"CFGPULL_BACKUP_URL_{i}"
        lines.append(f"{name}={_shq(value.lower().removesuffix(':443'))}\n")
    lines.extend((f"CFGPULL_DEVICE_ID={_shq(device_code)}\n",
                  f"CFGPULL_INTERVAL={int(interval or UPSTREAM_FLOW_DEFAULTS['cfg_interval'])}\n",
                  "CFGPULL_INSECURE=0\nCFGPULL_ALLOW_UNSIGNED=0\n"))
    return "".join(lines).encode("ascii")


def _ensure_cfgpull_setup(
    ssh,
    sftp,
    *,
    device_code: str | None = None,
    cfg_url: str | None = None,
    cfg_backup_urls: tuple[str, ...] = (),
    device_key_file: Path | None = None,
    pubkey_file: Path | None = None,
    interval: int | None = None,
    geodata_dir: Path | None = None,
    base_whitelist_file: Path | None = None,
) -> dict[str, Any]:
    """给拉取器准备密钥/地址/基线资产（缺什么就跳过并说明，不阻塞配网）。"""
    res: dict[str, Any] = {"installed": False, "skipped": []}

    # 一个参数都没给 → 什么都不做（不碰设备），避免在无关场景里产生副作用
    if not any((device_code, cfg_url, cfg_backup_urls, device_key_file, pubkey_file, geodata_dir, base_whitelist_file)):
        res["skipped"].append("nothing_to_do")
        return res

    def _skip(why: str) -> None:
        res["skipped"].append(why)

    # 1) cfgpull.conf。旧单入口允许待机，启用备用时必须能安全切换和验签。
    raw, public = _read_cfgpull_keys(device_key_file, pubkey_file)
    if not cfg_backup_urls and (not cfg_url or not device_code):
        _skip("no_cfg_url_or_device_code")
    else:
        iv = int(interval or UPSTREAM_FLOW_DEFAULTS["cfg_interval"])
        body = cfgpull_conf(device_code, cfg_url, cfg_backup_urls, iv)
        if cfg_backup_urls:
            ssh_run(ssh, 'for cmd in curl flock usign openssl jsonfilter; do command -v "$cmd" >/dev/null || exit 1; done', timeout=15)
        sftp_put_bytes(sftp, body, "/etc/f50pro/uplink/cfgpull.conf", mode=0o600)
        res["cfg_conf"] = {"url": cfg_url, "backups": list(cfg_backup_urls), "device": device_code, "interval": iv}

    # 2) device.key（HMAC-SHA256(TEAM_SECRET, deviceID) 的 hex）
    if raw is None:
        _skip("no_device_key_file")
    else:
        sftp_put_bytes(sftp, (raw.lower() + "\n").encode("ascii"), "/etc/f50pro/uplink/device.key", mode=0o600)
        res["device_key"] = "installed"

    # 3) pubkey.usign（验签公钥）
    if public is not None:
        sftp_put_bytes(sftp, public, "/etc/f50pro/uplink/pubkey.usign", mode=0o644)
        res["pubkey"] = "from_param"
    else:
        # 配置与固件升级使用独立信任根，未提供时保留设备现有配置公钥。
        res["pubkey"] = "unchanged"
        if res.get("cfg_conf"):
            rc, _, _ = ssh_run(ssh, "usign -F -p /etc/f50pro/uplink/pubkey.usign >/dev/null", check=False, timeout=15)
            if rc != 0:
                _skip("no_config_public_key")

    # 4) 基线 geodata（GeoSite.dat / Country.mmdb）—— 缺失时 mihomo 只是没有 GEOSITE 规则
    if geodata_dir is None:
        _skip("no_geodata_dir")
    else:
        gd = Path(geodata_dir)
        want = [n for n in ("GeoSite.dat", "Country.mmdb") if (gd / n).is_file()]
        if not want:
            _skip("geodata_dir_empty")
        else:
            ssh_run(ssh, "mkdir -p /etc/f50pro/uplink/mihomo", timeout=15)
            for name in want:
                sftp_put_bytes(sftp, (gd / name).read_bytes(), f"/etc/f50pro/uplink/mihomo/{name}", mode=0o644)
            res["geodata"] = want

    # 5) 基线白名单（rule-provider）
    if base_whitelist_file is None or not Path(base_whitelist_file).is_file():
        _skip("no_base_whitelist")
    else:
        ssh_run(ssh, "mkdir -p /etc/f50pro/uplink/mihomo/ruleset", timeout=15)
        # 清掉旧命名的基线文件（f50-oversea / f50-deny 已废弃，设备不再读它们）
        ssh_run(
            ssh,
            "rm -f /etc/f50pro/uplink/mihomo/ruleset/f50-oversea.yaml "
            "/etc/f50pro/uplink/mihomo/ruleset/f50-deny.yaml",
            check=False,
            timeout=15,
        )
        sftp_put_bytes(
            sftp,
            Path(base_whitelist_file).read_bytes(),
            "/etc/f50pro/uplink/mihomo/ruleset/uplink-allow.yaml",
            mode=0o644,
        )
        res["base_whitelist"] = Path(base_whitelist_file).name

    # 6) 版本基线 + 启用服务
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    versions = json.dumps({"config": 0, "assets": {}, "source": "provision-base", "at": stamp})
    rc, _, _ = ssh_run(ssh, "test ! -e /etc/f50pro/uplink/versions.json", check=False)
    if rc == 0:
        sftp_put_bytes(sftp, (versions + "\n").encode("utf-8"), "/etc/f50pro/uplink/versions.json", mode=0o600)
    ssh_run(
        ssh,
        "for s in f50pro-cfgpull f50pro-report; do "
        "[ -x /etc/init.d/$s ] && /etc/init.d/$s enable >/dev/null 2>&1; "
        "[ -x /etc/init.d/$s ] && /etc/init.d/$s restart >/dev/null 2>&1 || true; done; true",
        check=False,
        timeout=40,
    )
    res["installed"] = bool(res.get("cfg_conf") and res.get("device_key") and "no_config_public_key" not in res["skipped"])
    return res


def _ensure_l2tp_deps(ssh, sftp, *, pkg_dir: Path | None = None) -> dict[str, Any]:
    """Install xl2tpd + pppol2tp plugin from local .apk files (no package manager network needed).

    OpenWrt 25.12 ships `apk` (not opkg) and the image has no configured feeds, so the only reliable
    path is `apk extract` from local package files: it installs the payload without dependency
    resolution (the declared kmod-pppol2tp is already built into this kernel: CONFIG_PPPOL2TP=y).
    """
    if _l2tp_deps_present(ssh):
        return {"installed": False, "already_present": True}
    if pkg_dir is None:
        return {"installed": False, "skipped": "no_l2tp_pkg_dir"}
    d = Path(pkg_dir)
    files = sorted(d.glob("xl2tpd-*.apk")) + sorted(d.glob("ppp-mod-pppol2tp-*.apk"))
    if len(files) < 2:
        raise FileNotFoundError(
            f"L2TP packages not found under {d} (need xl2tpd-*.apk and ppp-mod-pppol2tp-*.apk)"
        )
    remote_paths: list[str] = []
    for f in files:
        data = f.read_bytes()
        if not data:
            raise ValueError(f"empty package file: {f}")
        remote = f"/tmp/{f.name}"
        sftp_put_bytes(sftp, data, remote, mode=0o644)
        remote_paths.append(remote)
    ssh_run(
        ssh,
        "cd / && apk extract --allow-untrusted " + " ".join(_shq(p) for p in remote_paths)
        + " >/dev/null && rm -f " + " ".join(_shq(p) for p in remote_paths),
        timeout=120,
    )
    if not _l2tp_deps_present(ssh):
        raise RuntimeError("L2TP dependencies still missing after apk extract (xl2tpd / pppol2tp.so)")
    return {"installed": True, "packages": [f.name for f in files], "source": str(d)}


STRONGSWAN_DEP_PROBE = (
    "ok=1; "
    "command -v swanctl >/dev/null 2>&1 || ok=0; "
    "test -x /etc/init.d/swanctl || ok=0; "
    "test -x /usr/lib/ipsec/charon || ok=0; "
    "echo STRONGSWAN_DEPS_OK=$ok"
)


def _strongswan_deps_present(ssh) -> bool:
    _, out, _ = ssh_run(ssh, STRONGSWAN_DEP_PROBE, check=False, timeout=20)
    return "STRONGSWAN_DEPS_OK=1" in (out or "")


def _ensure_strongswan_deps(ssh, sftp, *, pkg_dir: Path | None = None) -> dict[str, Any]:
    """Install the offline strongSwan bundle when it is available."""
    if _strongswan_deps_present(ssh):
        return {"installed": False, "already_present": True}
    if pkg_dir is None:
        return {"installed": False, "skipped": "no_strongswan_pkg_dir"}
    d = Path(pkg_dir) / "strongswan"
    files = sorted(d.glob("*.apk"))
    if not files:
        return {"installed": False, "skipped": "no_strongswan_pkg_dir"}
    remote_paths: list[str] = []
    for f in files:
        data = f.read_bytes()
        if not data:
            raise ValueError(f"empty package file: {f}")
        remote = f"/tmp/{f.name}"
        sftp_put_bytes(sftp, data, remote, mode=0o644)
        remote_paths.append(remote)
    ssh_run(
        ssh,
        "cd / && apk extract --allow-untrusted " + " ".join(_shq(p) for p in remote_paths)
        + " >/dev/null && rm -f " + " ".join(_shq(p) for p in remote_paths),
        timeout=120,
    )
    if not _strongswan_deps_present(ssh):
        raise RuntimeError("strongSwan dependencies still missing after apk extract (swanctl / charon)")
    return {"installed": True, "packages": [f.name for f in files], "source": str(d)}


def _ensure_http_split_ports(ssh, sftp, *, user_page_root: str, admin_port: int) -> dict[str, Any]:
    """Serve the user page on :80 (root) and the admin UI on its own port, with separate document roots.

    Both the document root and the admin port are supplied by the caller: this module keeps no
    deployment-specific naming or port numbers.

    Why separate roots instead of just dropping the CGI options from :80: with one shared root the
    LuCI assets (`/luci-static/...`) and its index redirect stay reachable from :80, so the split is
    cosmetic. A dedicated root makes :80 unable to reach any admin file at all.

    BSP differences handled here: LuCI on OpenWrt can be wired through `cgi_prefix` (modern) or
    `lua_prefix` (older BSPs, often *both*). Whatever the current instance uses is moved to the admin
    instance and removed from the user-page instance.
    """
    if not user_page_root or not str(user_page_root).startswith("/"):
        raise ValueError(f"user_page_root must be an absolute path, got {user_page_root!r}")
    if not (1 <= int(admin_port) <= 65535) or int(admin_port) == 80:
        raise ValueError(f"admin_port must be 1..65535 and differ from the user page port (80), got {admin_port!r}")
    port = int(admin_port)

    # 0) Discover how this unit exposes the admin UI **today**, looking at BOTH instances:
    #    on a re-run the main instance no longer carries the entry point (we moved it last time),
    #    so probing main alone would move "nothing" and silently leave the admin UI with no CGI at all.
    _, probe_raw, _ = ssh_run(
        ssh,
        "printf 'M_LUA=%s\\nM_CGI=%s\\nM_IDX=%s\\nA_LUA=%s\\nA_CGI=%s\\nA_IDX=%s\\nM_V6=%s\\n' "
        "\"$(uci -q get uhttpd.main.lua_prefix | head -n 1)\" "
        "\"$(uci -q get uhttpd.main.cgi_prefix)\" "
        "\"$(uci -q get uhttpd.main.index_page)\" "
        "\"$(uci -q get uhttpd.admin.lua_prefix | head -n 1)\" "
        "\"$(uci -q get uhttpd.admin.cgi_prefix)\" "
        "\"$(uci -q get uhttpd.admin.index_page)\" "
        "\"$(uci show uhttpd.main.listen_http 2>/dev/null | grep -c '\\[::\\]')\"",
        check=False,
        timeout=20,
    )
    discovered: dict[str, str] = {}
    for line in (probe_raw or "").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            discovered[key.strip()] = value.strip()
    lua_prefix = discovered.get("M_LUA", "") or discovered.get("A_LUA", "")
    cgi_prefix = discovered.get("M_CGI", "") or discovered.get("A_CGI", "")
    if not lua_prefix and not cgi_prefix:
        raise RuntimeError(
            "cannot locate the admin UI entry point (neither cgi_prefix nor lua_prefix on uhttpd.main/admin): "
            "refusing to split ports — it would leave the admin UI unreachable"
        )
    admin_index = "cgi-bin/luci"
    if lua_prefix:
        # lua_prefix looks like '/cgi-bin/luci=/usr/lib/lua/luci/sgi/uhttpd.lua'
        path_part = lua_prefix.split("=", 1)[0].lstrip("/")
        if path_part:
            admin_index = path_part
    elif discovered.get("M_IDX", "").startswith("cgi-") or discovered.get("A_IDX", "").startswith("cgi-"):
        admin_index = (discovered.get("M_IDX") or discovered.get("A_IDX")).lstrip("/")

    # 1) User-page root + placeholder (never overwrite a deployed page).
    ssh_run(ssh, f"mkdir -p {_shq(user_page_root)} && chmod 755 {_shq(user_page_root)}", timeout=15)
    _, has_index, _ = ssh_run(
        ssh, f"[ -f {_shq(user_page_root + '/index.html')} ] && echo HAS_INDEX || echo NO_INDEX", check=False, timeout=15
    )
    placeholder_written = False
    if "HAS_INDEX" not in (has_index or ""):
        sftp_put_bytes(
            sftp,
            USER_PAGE_PLACEHOLDER.encode("utf-8"),
            f"{user_page_root}/index.html",
            mode=0o644,
        )
        placeholder_written = True

    # 2) Snapshot the current uhttpd config (rollback anchor), then apply the split.
    backup = "/etc/config/uhttpd.pre-http-split"
    admin_cmds = [
        "uci -q delete uhttpd.admin || true",
        "uci set uhttpd.admin=uhttpd",
        f"uci set uhttpd.admin.listen_http='0.0.0.0:{port}'",
        "uci set uhttpd.admin.home='/www'",
        f"uci set uhttpd.admin.index_page={_shq(admin_index)}",
        "uci set uhttpd.admin.ubus_prefix='/ubus'",
        # BSP 差异：有的用 rfc1918，有的用 rfc1918_filter，两个都设（谁认哪个都生效）
        "uci set uhttpd.admin.rfc1918='1'",
        "uci set uhttpd.admin.rfc1918_filter='1'",
    ]
    if lua_prefix:
        admin_cmds.append(f"uci add_list uhttpd.admin.lua_prefix={_shq(lua_prefix)}")
    if cgi_prefix:
        admin_cmds.append(f"uci set uhttpd.admin.cgi_prefix={_shq(cgi_prefix)}")
    apply_cmds = " && ".join(
        [
            f"[ -f {backup} ] || cp -p /etc/config/uhttpd {backup}",
            # :80 — user page only: every admin entry point removed (tolerate keys that do not exist)
            "uci set uhttpd.main=uhttpd",
            f"uci set uhttpd.main.home={_shq(user_page_root)}",
            # 保留 stock 的双栈形态：只写 IPv4 会把 [::]:80 丢掉（真机踩过）
            "uci -q delete uhttpd.main.listen_http || true",
            "uci add_list uhttpd.main.listen_http='0.0.0.0:80'",
            *(["uci add_list uhttpd.main.listen_http='[::]:80'"] if discovered.get("M_V6", "0") not in ("", "0") else []),
            "uci set uhttpd.main.index_page='index.html'",
            "uci set uhttpd.main.ubus_prefix='/ubus'",
            "uci -q delete uhttpd.main.cgi_prefix || true",
            "uci -q delete uhttpd.main.lua_prefix || true",
        ]
        + admin_cmds
        + ["uci commit uhttpd", "/etc/init.d/uhttpd restart"]
    )
    ssh_run(ssh, apply_cmds, timeout=60)

    # 3) Verify by property, not by content: config shape + listeners + "the admin entry point is gone
    #    from :80 but alive on its own port". Never assert on page content — the :80 page may be a
    #    placeholder now and a real application later.
    probe_urls = (
        "LAN=$(uci -q get network.lan.ipaddr 2>/dev/null || echo 127.0.0.1); "
        "code(){ if command -v curl >/dev/null 2>&1; then "
        "curl -s -o /dev/null -m 4 -w '%{http_code}' \"$1\" 2>/dev/null || echo 000; "
        "else wget -q -T 4 -O /dev/null \"$1\" >/dev/null 2>&1 && echo 200 || echo 404; fi; }; "
        f"printf 'CODE_ROOT=%s\\nCODE_ADMIN=%s\\nCODE_ADMIN_AT=%s\\n' "
        f"\"$(code http://$LAN/)\" "
        f"\"$(code http://$LAN/cgi-bin/luci)\" "
        f"\"$(code http://$LAN:{port}/cgi-bin/luci)\""
    )
    checks_cmd = (
        f"printf 'HOME=%s\\nCGI=%s\\nLUA=%s\\nADMIN_PORT=%s\\nADMIN_CGI=%s\\nADMIN_LUA=%s\\n"
        f"ADMIN_ENTRY=%s\\nLISTEN_ADMIN=%s\\nLISTEN_80=%s\\n' "
        f"\"$(uci -q get uhttpd.main.home)\" "
        f"\"$(uci -q get uhttpd.main.cgi_prefix)\" "
        f"\"$(uci -q get uhttpd.main.lua_prefix)\" "
        f"\"$(uci -q get uhttpd.admin.listen_http)\" "
        f"\"$(uci -q get uhttpd.admin.cgi_prefix)\" "
        f"\"$(uci -q get uhttpd.admin.lua_prefix | head -n 1)\" "
        f"\"$(uci -q get uhttpd.admin.index_page)\" "
        f"\"$( (ss -lnt 2>/dev/null || netstat -lnt) | grep -c ':{port} ')\" "
        f"\"$( (ss -lnt 2>/dev/null || netstat -lnt) | grep -c ':80 ')\" ; "
        + probe_urls
    )
    _, raw, _ = ssh_run(ssh, checks_cmd, check=False, timeout=40)
    kv: dict[str, str] = {}
    for line in (raw or "").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            kv[key.strip()] = value.strip()
    problems: list[str] = []
    if kv.get("HOME") != user_page_root:
        problems.append(f"uhttpd.main.home={kv.get('HOME')!r} expected {user_page_root!r}")
    if kv.get("CGI"):
        problems.append(f"uhttpd.main.cgi_prefix still set ({kv['CGI']!r}) — admin UI would be reachable on :80")
    if kv.get("LUA"):
        problems.append(f"uhttpd.main.lua_prefix still set ({kv['LUA']!r}) — admin UI would be reachable on :80")
    if str(port) not in str(kv.get("ADMIN_PORT", "")):
        problems.append(f"uhttpd.admin.listen_http={kv.get('ADMIN_PORT')!r} does not carry port {port}")
    if kv.get("LISTEN_ADMIN") in ("", "0"):
        problems.append(f"nothing listening on :{port}")
    if kv.get("LISTEN_80") in ("", "0"):
        problems.append("nothing listening on :80")
    if kv.get("CODE_ROOT") != "200":
        problems.append(f":80 root returned HTTP {kv.get('CODE_ROOT')!r} (expected 200)")
    if kv.get("CODE_ADMIN") not in ("404", "403"):
        problems.append(
            f":80/cgi-bin/luci returned HTTP {kv.get('CODE_ADMIN')!r} (expected 404: admin UI must not be reachable there)"
        )
    if not kv.get("ADMIN_CGI") and not kv.get("ADMIN_LUA"):
        problems.append(
            f"uhttpd.admin has no cgi_prefix/lua_prefix (entry={kv.get('ADMIN_ENTRY')!r}) — admin UI would be unreachable"
        )
    if kv.get("CODE_ADMIN_AT") not in ("200", "302", "401", "403"):
        problems.append(f":{port}/cgi-bin/luci returned HTTP {kv.get('CODE_ADMIN_AT')!r} (admin UI unreachable)")

    if problems:
        # Roll back to the pre-split config so a failed attempt cannot leave the admin UI unreachable.
        ssh_run(
            ssh,
            "uci revert uhttpd; "
            f"[ -f {backup} ] && cp -p {backup} /etc/config/uhttpd; "
            "/etc/init.d/uhttpd restart",
            check=False,
            timeout=40,
        )
        raise RuntimeError("uhttpd port split failed and was rolled back: " + "; ".join(problems))

    return {
        "user_page": {"port": 80, "docroot": user_page_root, "placeholder_written": placeholder_written},
        "admin": {
            "port": port,
            "docroot": "/www",
            "entry": "lua_prefix" if lua_prefix else ("cgi_prefix" if cgi_prefix else "none"),
            "index_page": admin_index,
            "rfc1918": True,
        },
        "config_backup": backup,
        "verified": True,
    }


UPLINK_USER_FILES: tuple[tuple[str, str, int], ...] = (
    # install.sh 会安装这些文件；漏了任何一项，staging 里就找不到，provision 直接失败。
    ("f50pro-sync.sh", "/usr/libexec/f50pro-sync.sh", 0o755),
    ("f50pro-cfgpull.sh", "/usr/libexec/f50pro-cfgpull.sh", 0o755),
    ("f50pro-cfgpull.init", "/etc/init.d/f50pro-cfgpull", 0o755),
    ("f50pro-report.sh", "/usr/libexec/f50pro-report.sh", 0o755),
    ("f50pro-report.init", "/etc/init.d/f50pro-report", 0o755),
    ("f50pro-uplink.rpcd", "/usr/libexec/rpcd/f50pro-uplink", 0o755),
    ("f50pro-wifi.rpcd", "/usr/libexec/rpcd/f50pro-wifi", 0o755),
    ("f50pro-sim.rpcd", "/usr/libexec/rpcd/f50pro-sim", 0o755),
    ("f50pro-uplink.sh", "/usr/libexec/f50pro-uplink.sh", 0o755),
    ("f50pro-uplink-connector.sh", "/usr/libexec/f50pro-uplink-connector.sh", 0o755),
    ("f50pro-uplink.init", "/etc/init.d/f50pro-uplink", 0o755),
    ("f50pro-user.acl.json", "/usr/share/rpcd/acl.d/f50pro-user.json", 0o644),
)
UPLINK_USER_STAGE = "/tmp/f50pro-uplink-user"


def _ensure_uplink_user(
    ssh,
    sftp,
    *,
    user_password: str | None = None,
    user_name: str = "user",
) -> dict[str, Any]:
    """Install the restricted-user services (f50pro-uplink / f50pro-sim + ACL group).

    Services are always installed; the restricted account (`user`, shell /bin/false) is only created
    when a password is available. Without it the user-facing page can load but nobody can log in.
    """
    src = ASSETS_DIR / "openwrt-patch" / "uplink-user"
    uploaded: list[str] = []
    for local_name, remote_path, mode in UPLINK_USER_FILES:
        try:
            data = read_verified_asset_bytes(src / local_name).replace(b"\r\n", b"\n")
        except FileNotFoundError as exc:
            raise FileNotFoundError(f"Missing uplink-user asset {src / local_name}") from exc
        sftp_put_bytes(sftp, data, remote_path, mode=mode)
        uploaded.append(remote_path)

    # These are executed by busybox ash on the device: syntax-check with the same shell family first.
    ssh_run(
        ssh,
        "sh -n /usr/libexec/f50pro-uplink.sh && "
        "sh -n /usr/libexec/f50pro-uplink-connector.sh && "
        "sh -n /usr/libexec/f50pro-sync.sh && sh -n /usr/libexec/f50pro-cfgpull.sh && "
        "sh -n /usr/libexec/f50pro-report.sh && "
        "sh -n /usr/libexec/rpcd/f50pro-uplink && "
        "ucode /usr/libexec/rpcd/f50pro-wifi list >/dev/null && "
        "sh -n /usr/libexec/rpcd/f50pro-sim && "
        "sh -n /etc/init.d/f50pro-uplink",
        timeout=30,
    )

    # Idempotent installer: dirs/permissions, ACL group, rpcd login mapping, service enable+restart.
    ssh_run(ssh, f"rm -rf {UPLINK_USER_STAGE} && mkdir -p {UPLINK_USER_STAGE}", timeout=15)
    stage_files = [name for name, _remote, _mode in UPLINK_USER_FILES] + ["install.sh"]
    for name in stage_files:
        data = read_verified_asset_bytes(src / name).replace(b"\r\n", b"\n")
        sftp_put_bytes(sftp, data, f"{UPLINK_USER_STAGE}/{name}", mode=0o755 if name.endswith((".sh", ".rpcd", ".init")) else 0o644)

    install_cmd = f"cd {UPLINK_USER_STAGE} && sh install.sh"
    if user_password:
        install_cmd += f" --user-password {_shq(user_password)} --user-name {_shq(user_name)}"
    user_account = "skipped_no_password"
    try:
        ssh_run(ssh, install_cmd, timeout=90)
        user_account = "created_or_updated" if user_password else "skipped_no_password"
    finally:
        ssh_run(ssh, f"rm -rf {UPLINK_USER_STAGE}", check=False, timeout=15)

    # rpcd must register all plugins before we can claim the feature is live.
    _, ubus_out, _ = ssh_run(
        ssh,
        'i=0; while [ "$i" -lt 15 ]; do '
        'ubus list f50pro-uplink >/dev/null 2>&1 && ubus list f50pro-sim >/dev/null 2>&1 && ubus list f50pro-wifi >/dev/null 2>&1 && break; '
        'i=$((i+1)); sleep 1; done; '
        'ubus list f50pro-uplink >/dev/null 2>&1 && ubus list f50pro-sim >/dev/null 2>&1 && ubus list f50pro-wifi >/dev/null 2>&1 && echo UPLINK_UBUS_OK || echo UPLINK_UBUS_MISSING',
        check=False,
        timeout=40,
    )
    if "UPLINK_UBUS_OK" not in (ubus_out or ""):
        raise RuntimeError("f50pro-uplink / f50pro-sim / f50pro-wifi did not register with rpcd within 15s after install")

    statuses: dict[str, Any] = {}
    for obj in ("f50pro-uplink", "f50pro-sim"):
        _, raw, _ = ssh_run(ssh, f"ubus call {obj} status 2>/dev/null || true", check=False, timeout=20)
        try:
            parsed = json.loads((raw or "").strip() or "{}")
        except Exception:
            parsed = {"raw": (raw or "").strip()[:200]}
        statuses[obj] = parsed if isinstance(parsed, dict) else {"raw": parsed}

    return {
        "installed": True,
        "files": uploaded,
        "user_account": user_account,
        "user_name": user_name,
        "status": statuses,
    }


BUILD_STAMP_PATH = "/etc/f50pro/build-stamp"
BUILD_STAMP_VERSION = "1"


def _local_kit_build_info() -> dict[str, str]:
    """Identify this kit checkout without failing when git is absent (tarball / frozen GUI build)."""
    info = {"commit": "", "ref": "", "describe": ""}

    def _git(*args: str) -> str:
        try:
            res = subprocess.run(
                # provision 常以 root 运行；不加 safe.directory 时 git 会拒绝读别人的仓库
                # （"detected dubious ownership"），stamp 就会写成 KIT_COMMIT=unknown。
                ["git", "-c", f"safe.directory={REPO_ROOT}", "-C", str(REPO_ROOT), *args],
                capture_output=True,
                text=True,
                timeout=10,
            )
        except Exception:
            return ""
        return (res.stdout or "").strip() if res.returncode == 0 else ""

    info["commit"] = _git("rev-parse", "--short=12", "HEAD")
    info["ref"] = _git("rev-parse", "--abbrev-ref", "HEAD")
    info["describe"] = _git("describe", "--tags", "--always", "--dirty")
    if not info["describe"] and info["commit"]:
        info["describe"] = info["commit"]
    return info


def render_build_stamp(fields: dict[str, str]) -> str:
    """Render the device-side provenance stamp as stable `KEY=value` lines."""
    ordered = [
        "STAMP_VERSION",
        "KIT_COMMIT",
        "KIT_REF",
        "KIT_DESCRIBE",
        "PROFILE",
        "PLAN_SHA256",
        "PROVISIONED_AT",
    ]
    lines: list[str] = []
    for key in ordered:
        if key in fields:
            lines.append(f"{key}={fields[key]}")
    for key in sorted(set(fields) - set(ordered)):
        lines.append(f"{key}={fields[key]}")
    return "\n".join(lines) + "\n"


def _ensure_build_stamp(
    ssh,
    sftp,
    *,
    profile_id: str,
    plan_obj: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Write /etc/f50pro/build-stamp recording which kit produced this device, then read it back.

    Without this stamp a flashed unit has no way to report the kit revision it was provisioned with:
    the image itself only carries upstream pack metadata (/etc/mu300/image-version, /etc/f50pro-rootfs-id).
    """
    plan_sha = ""
    if isinstance(plan_obj, dict):
        try:
            canonical = json.dumps(plan_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
            plan_sha = hashlib.sha256(canonical).hexdigest()
        except Exception:
            plan_sha = ""
    build = _local_kit_build_info()
    fields = {
        "STAMP_VERSION": BUILD_STAMP_VERSION,
        "KIT_COMMIT": build["commit"] or "unknown",
        "KIT_REF": build["ref"] or "unknown",
        "KIT_DESCRIBE": build["describe"] or "unknown",
        "PROFILE": profile_id,
        "PLAN_SHA256": plan_sha or "none",
        "PROVISIONED_AT": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    payload = render_build_stamp(fields).encode("utf-8")
    ssh_run(ssh, "mkdir -p /etc/f50pro && chmod 755 /etc/f50pro", timeout=15)
    sftp_put_bytes(sftp, payload, BUILD_STAMP_PATH, mode=0o644)
    expected = payload.decode("utf-8").strip()
    _, back, _ = ssh_run(ssh, f"cat {BUILD_STAMP_PATH} 2>/dev/null || true", check=False, timeout=15)
    got = (back or "").strip()
    if got != expected:
        # Content mismatch means something rewrote/clobbered the file: never accept it silently.
        if got:
            raise RuntimeError(
                f"Build stamp read-back mismatch at {BUILD_STAMP_PATH}: wrote {expected!r}, read {got!r}"
            )
        # Empty read-back: the upload may still be fine (channel/file-visibility quirk). Report it, do not fail.
        return {
            "path": BUILD_STAMP_PATH,
            "fields": fields,
            "read_back_verified": False,
            "note": "read-back returned empty; stamp written but not confirmed",
        }
    return {"path": BUILD_STAMP_PATH, "fields": fields, "read_back_verified": True}


def _ensure_wifi_repeater(ssh, sftp) -> dict[str, Any]:
    """Install F50 Pro concurrent AP+STA Wi-Fi repeater daemon, hotplug hook, rpcd backend, and mobile-friendly LuCI UI."""
    rep_dir = ASSETS_DIR / "openwrt-patch" / "wifi-repeater"
    uploaded: list[str] = []
    for local_name, remote_path, mode in WIFI_REPEATER_FILES:
        src = rep_dir / local_name
        try:
            data = read_verified_asset_bytes(src).replace(b"\r\n", b"\n")
        except FileNotFoundError as exc:
            raise FileNotFoundError(f"Missing Wi-Fi repeater asset {src}") from exc
        sftp_put_bytes(sftp, data, remote_path, mode=mode)
        uploaded.append(remote_path)

    ssh_run(
        ssh,
        "sh -n /usr/libexec/f50pro-wifi-repeater.sh && "
        "sh -n /etc/hotplug.d/iface/95-f50pro-wwan-ap && "
        "sh -n /etc/init.d/f50pro-repeater && "
        "rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache && "
        "(/etc/init.d/f50pro-repeater enable >/dev/null 2>&1 || true) && "
        "(/etc/init.d/f50pro-repeater restart >/dev/null 2>&1 || true)",
        timeout=30,
    )
    return {
        "installed": True,
        "files": uploaded,
        "luci_path": "admin/network/wifi-repeater",
    }


OPENWRT_UPDATER_FILES: tuple[tuple[str, str, int], ...] = (
    ("f50pro-patch-updater.py", "/usr/libexec/f50pro-patch-updater.py", 0o755),
    ("f50pro-updater.init", "/etc/init.d/f50pro-updater", 0o755),
    ("f50pro-updater.rpcd", "/usr/libexec/rpcd/f50pro-updater", 0o755),
    ("luci-app-f50pro-updater.menu.json", "/usr/share/luci/menu.d/luci-app-f50pro-updater.json", 0o644),
    ("luci-app-f50pro-updater.acl.json", "/usr/share/rpcd/acl.d/luci-app-f50pro-updater.json", 0o644),
    ("f50pro-updater.js", "/www/luci-static/resources/view/system/f50pro-updater.js", 0o644),
)


def _check_remote_newer_core_version(ssh, base_version: str = "v1.1.5") -> str | None:
    """Return remote `core_version` if device already runs a strictly newer OpenWrt patch core than `base_version`."""
    if not any(getattr(f, "_f50_verified_mem_finder", False) for f in sys.meta_path):
        if str(REPO_ROOT) not in sys.path:
            sys.path.insert(0, str(REPO_ROOT))
    upd_mod = sys.modules.get("_f50_shell_upd")
    if upd_mod is None:
        from gui import github_updater as upd_mod  # type: ignore[no-redef]

    res = ssh_run(ssh, "cat /etc/f50pro-updater/version.json 2>/dev/null || true", check=False, timeout=10)
    raw = res[1] if isinstance(res, tuple) and len(res) >= 2 else (res if isinstance(res, str) else "")
    if not raw or not raw.strip():
        return None
    try:
        doc = json.loads(raw)
        if not isinstance(doc, dict):
            return None
        cur_core = str(doc.get("core_version") or "").strip()
        cur_sv = upd_mod.parse_semver(cur_core)
        base_sv = upd_mod.parse_semver(base_version)
        if cur_sv is not None and base_sv is not None and cur_sv > base_sv:
            return cur_core
    except Exception:
        return None
    return None


def _assert_openwrt_updater_pubkey_ready(patch_pubkey_hex: str | None = None) -> bytes:
    """Ensure publisher Ed25519 signing pubkey is available BEFORE mutating target flash or OpenWrt state."""
    if not any(getattr(f, "_f50_verified_mem_finder", False) for f in sys.meta_path):
        if str(REPO_ROOT) not in sys.path:
            sys.path.insert(0, str(REPO_ROOT))
    pm_mod = sys.modules.get("_f50_shell_pm")
    if pm_mod is None:
        from gui import patch_manager as pm_mod  # type: ignore[no-redef]
    pub_bytes = pm_mod.resolve_patch_signing_pubkey(patch_pubkey_hex)
    if pub_bytes is None:
        raise RuntimeError(
            "未配置发布者 Ed25519 公钥（F50PRO_PATCH_PUBKEY_HEX / 内置构建公钥），拒绝安装缺少验签锚点的 OpenWrt 补丁更新器。"
        )
    return pm_mod.ed25519_pubkey_to_usign(pub_bytes.hex())


def _detect_modular_openwrt(ssh) -> dict[str, Any]:
    """Detect hardened modular OpenWrt BSP (f50pro-openwrt-modular) on target without mutating state."""
    probe = (
        "MOD=0; RID=''; IMGVER=''; BIN=''; "
        "[ -f /etc/f50pro-rootfs-id ] && RID=$(cat /etc/f50pro-rootfs-id 2>/dev/null | tr -d '\\r\\n'); "
        "[ -f /etc/mu300/image-version ] && IMGVER=$(cat /etc/mu300/image-version 2>/dev/null | tr -d '\\r\\n'); "
        "[ -x /mnt/mu300-disk/addons/bin/f50pro-addon ] && BIN=/mnt/mu300-disk/addons/bin/f50pro-addon; "
        "if [ -n \"$RID\" ] && [ -n \"$BIN\" ]; then MOD=1; fi; "
        "printf 'F50PRO_MODULAR=%s\\nROOTFS_ID=%s\\nIMAGE_VER=%s\\nADDON_BIN=%s\\n' \"$MOD\" \"$RID\" \"$IMGVER\" \"$BIN\""
    )
    info = {"is_modular": False, "rootfs_id": "", "image_version": "", "addon_bin": ""}
    try:
        res = ssh_run(ssh, probe, check=False, timeout=10)
        raw = res[1] if isinstance(res, tuple) and len(res) >= 2 else (res if isinstance(res, str) else "")
    except Exception:
        return info
    kv: dict[str, str] = {}
    for line in (raw or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip()
    if kv.get("F50PRO_MODULAR") == "1" and kv.get("ROOTFS_ID") and kv.get("ADDON_BIN"):
        info["is_modular"] = True
        info["rootfs_id"] = kv["ROOTFS_ID"]
        info["image_version"] = kv.get("IMAGE_VER", "")
        info["addon_bin"] = kv["ADDON_BIN"]
    return info


def _verify_remote_modular_store_ubus(ssh) -> None:
    """Verify `f50pro-addons store_status` responds cleanly with installed pubkey when unified store is present."""
    ssh_run(
        ssh,
        'if ubus -S list f50pro-addons >/dev/null 2>&1; then '
        "if ubus -v list f50pro-addons | grep -q 'store_status'; then "
        "ubus call f50pro-addons store_status | /usr/bin/python3 -c "
        "'import json,sys; d=json.load(sys.stdin); assert isinstance(d, dict) and d.get(\"ok\") in (1, True) and d.get(\"pubkey_installed\") is True'; "
        "fi; fi",
        timeout=20,
    )


def _ensure_modular_store_pubkey(
    ssh,
    sftp,
    *,
    patch_pubkey_hex: str | None = None,
    _rollback_ctx: dict[str, str] | None = None,
) -> dict[str, Any]:
    """On modular OpenWrt, ONLY provision/verify /etc/f50pro-updater/pubkey.usign (never overwrite hardened L4 addons)."""
    if not any(getattr(f, "_f50_verified_mem_finder", False) for f in sys.meta_path):
        if str(REPO_ROOT) not in sys.path:
            sys.path.insert(0, str(REPO_ROOT))
    pm_mod = sys.modules.get("_f50_shell_pm")
    if pm_mod is None:
        from gui import patch_manager as pm_mod  # type: ignore[no-redef]

    usign_pub_bytes: bytes = _assert_openwrt_updater_pubkey_ready(patch_pubkey_hex)
    priv_test, pub_test = pm_mod.generate_ed25519_keypair()
    selftest_pub_bytes = pm_mod.ed25519_pubkey_to_usign(pub_test, comment="f50pro selftest")
    selftest_msg_bytes = b"f50pro-usign-selftest\n"
    selftest_sig_bytes = pm_mod.sign_usign_ed25519(priv_test, pub_test, selftest_msg_bytes, comment="f50pro selftest")

    mk_res = ssh_run(ssh, "umask 077 && mktemp -d /tmp/.f50pro-modpub-XXXXXX", timeout=10)
    raw_stage = mk_res[1] if isinstance(mk_res, tuple) and len(mk_res) >= 2 else (mk_res if isinstance(mk_res, str) else "")
    stage_remote = raw_stage.strip().splitlines()[-1].strip() if raw_stage and raw_stage.strip() else ""
    if not re.fullmatch(r"/tmp/\.f50pro-modpub-[A-Za-z0-9._-]+", stage_remote):
        raise RuntimeError(f"Unexpected remote staging directory from mktemp: {raw_stage!r}")
    stage_q = _shq(stage_remote)
    preserve_stage = False
    try:
        ssh_run(
            ssh,
            f"chmod 700 {stage_q} && "
            "mkdir -p /etc/f50pro-updater/backups /etc/f50pro-updater/inbox /tmp/run/f50pro-updater/uploads && "
            "chmod 700 /etc/f50pro-updater/inbox /tmp/run/f50pro-updater /tmp/run/f50pro-updater/uploads",
            timeout=10,
        )
        sftp_put_bytes(sftp, usign_pub_bytes, f"{stage_remote}/pubkey.usign", mode=0o644)
        sftp_put_bytes(sftp, selftest_pub_bytes, f"{stage_remote}/selftest.pub", mode=0o644)
        sftp_put_bytes(sftp, selftest_msg_bytes, f"{stage_remote}/selftest.msg", mode=0o644)
        sftp_put_bytes(sftp, selftest_sig_bytes, f"{stage_remote}/selftest.sig", mode=0o644)

        restore_cmd = (
            f"if [ -f {stage_q}/prev/.snap_complete ]; then rc=0; "
            f"if [ -f {stage_q}/prev/pubkey.usign ]; then "
            f"(cp -p {stage_q}/prev/pubkey.usign /etc/f50pro-updater/.pubkey.usign.f50rb && "
            "chmod 644 /etc/f50pro-updater/.pubkey.usign.f50rb && "
            "mv -f /etc/f50pro-updater/.pubkey.usign.f50rb /etc/f50pro-updater/pubkey.usign) || "
            "{ rm -f /etc/f50pro-updater/.pubkey.usign.f50rb >/dev/null 2>&1 || true; rc=1; }; "
            f"elif [ -f {stage_q}/prev/pubkey.usign.absent ]; then "
            "rm -f /etc/f50pro-updater/pubkey.usign || rc=1; fi; "
            f"exit $rc; elif [ -d {stage_q}/prev.tmp ] || [ -d {stage_q}/prev ]; then exit 2; fi"
        )
        mut_done = False
        try:
            ssh_run(
                ssh,
                f"usign -F -p {stage_q}/pubkey.usign >/dev/null && "
                f"usign -V -q -p {stage_q}/selftest.pub -x {stage_q}/selftest.sig -m {stage_q}/selftest.msg && "
                f"mkdir -p {stage_q}/prev.tmp && "
                "if [ -e /etc/f50pro-updater/pubkey.usign ]; then "
                f"cp -p /etc/f50pro-updater/pubkey.usign {stage_q}/prev.tmp/pubkey.usign; "
                f"else : > {stage_q}/prev.tmp/pubkey.usign.absent; fi && "
                f"mv {stage_q}/prev.tmp {stage_q}/prev && "
                f": > {stage_q}/prev/.snap_complete && "
                f"mv -f {stage_q}/pubkey.usign /etc/f50pro-updater/pubkey.usign && "
                "chmod 644 /etc/f50pro-updater/pubkey.usign",
                timeout=15,
            )
            mut_done = True
            _verify_remote_modular_store_ubus(ssh)
        except BaseException as exc:
            if not mut_done and not isinstance(exc, RuntimeError):
                preserve_stage = True
                raise
            try:
                ssh_run(ssh, restore_cmd, timeout=15)
            except BaseException as rec_exc:
                preserve_stage = True
                if isinstance(exc, Exception):
                    raise RuntimeError(f"{exc}; failed restoring /etc/f50pro-updater/pubkey.usign: {rec_exc}") from exc
                raise exc from None
            raise
        if _rollback_ctx is not None:
            _rollback_ctx["stage_remote"] = stage_remote
            _rollback_ctx["stage_q"] = stage_q
            _rollback_ctx["restore_cmd"] = restore_cmd
            preserve_stage = True
        return {
            "installed": False,
            "modular_store_pubkey_synced": True,
            "pubkey_installed": True,
            "usign_selftest": True,
            "luci_path": "admin/system/f50pro-addons",
        }
    finally:
        if not preserve_stage:
            ssh_run(ssh, f"rm -rf {stage_q}", check=False, timeout=10)


def _verify_remote_openwrt_updater_ubus(ssh) -> None:
    """Wait for rpcd registration and verify live `ubus call f50pro-updater status` reports healthy + pubkey_installed."""
    ssh_run(
        ssh,
        'i=0; while [ "$i" -lt 10 ]; do ubus list f50pro-updater >/dev/null 2>&1 && break; i=$((i+1)); sleep 1; done; '
        "ubus list f50pro-updater >/dev/null && "
        "ubus call f50pro-updater status | /usr/bin/python3 -c "
        "'import json,sys; d=json.load(sys.stdin); assert isinstance(d, dict) and d.get(\"ok\") is True and d.get(\"pubkey_installed\") is True'",
        timeout=30,
    )


def _ensure_openwrt_updater(
    ssh,
    sftp,
    *,
    base_version: str = "v1.1.5",
    patch_pubkey_hex: str | None = None,
    force: bool = False,
    known_newer_core: str | None = None,
    _rollback_ctx: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Install F50 Pro OpenWrt in-device GitHub patch updater with staged usign key, native usign self-test, and live ubus check."""
    if not any(getattr(f, "_f50_verified_mem_finder", False) for f in sys.meta_path):
        if str(REPO_ROOT) not in sys.path:
            sys.path.insert(0, str(REPO_ROOT))
    pm_mod = sys.modules.get("_f50_shell_pm")
    if pm_mod is None:
        from gui import patch_manager as pm_mod  # type: ignore[no-redef]

    upd_dir = ASSETS_DIR / "openwrt-patch" / "updater"
    staged_blobs: list[tuple[str, str, int, bytes]] = []
    for local_name, remote_path, mode in OPENWRT_UPDATER_FILES:
        src = upd_dir / local_name
        try:
            data = read_verified_asset_bytes(src).replace(b"\r\n", b"\n")
        except FileNotFoundError as exc:
            raise FileNotFoundError(f"Missing OpenWrt updater asset {src}") from exc
        if local_name.endswith(".py"):
            with tempfile.TemporaryDirectory(prefix="f50prov_pyc_") as td:
                py_p = Path(td) / local_name
                py_p.write_bytes(data)
                py_compile.compile(str(py_p), cfile=str(Path(td) / "chk.pyc"), doraise=True)
        elif local_name.endswith(".json"):
            json.loads(data.decode("utf-8"))
        staged_blobs.append((local_name, remote_path, mode, data))

    usign_pub_bytes: bytes = _assert_openwrt_updater_pubkey_ready(patch_pubkey_hex)

    # Throwaway in-memory keypair strictly to prove device native `usign -V` works before committing pubkey/files.
    priv_test, pub_test = pm_mod.generate_ed25519_keypair()
    selftest_pub_bytes = pm_mod.ed25519_pubkey_to_usign(pub_test, comment="f50pro selftest")
    selftest_msg_bytes = b"f50pro-usign-selftest\n"
    selftest_sig_bytes = pm_mod.sign_usign_ed25519(priv_test, pub_test, selftest_msg_bytes, comment="f50pro selftest")

    mk_res = ssh_run(ssh, "umask 077 && mktemp -d /tmp/.f50pro-upd-XXXXXX", timeout=10)
    raw_stage = mk_res[1] if isinstance(mk_res, tuple) and len(mk_res) >= 2 else (mk_res if isinstance(mk_res, str) else "")
    stage_remote = raw_stage.strip().splitlines()[-1].strip() if raw_stage and raw_stage.strip() else ""
    if not re.fullmatch(r"/tmp/\.f50pro-upd-[A-Za-z0-9._-]+", stage_remote):
        raise RuntimeError(f"Unexpected remote staging directory from mktemp: {raw_stage!r}")
    stage_q = _shq(stage_remote)

    newer_core = None if force else (known_newer_core or _check_remote_newer_core_version(ssh, base_version=base_version))
    preserve_stage = False
    try:
        ssh_run(
            ssh,
            f"chmod 700 {stage_q} && "
            "mkdir -p /etc/f50pro-updater/backups /etc/f50pro-updater/inbox /tmp/run/f50pro-updater/uploads && "
            "chmod 700 /etc/f50pro-updater/inbox /tmp/run/f50pro-updater /tmp/run/f50pro-updater/uploads",
            timeout=10,
        )
        sftp_put_bytes(sftp, usign_pub_bytes, f"{stage_remote}/pubkey.usign", mode=0o644)
        sftp_put_bytes(sftp, selftest_pub_bytes, f"{stage_remote}/selftest.pub", mode=0o644)
        sftp_put_bytes(sftp, selftest_msg_bytes, f"{stage_remote}/selftest.msg", mode=0o644)
        sftp_put_bytes(sftp, selftest_sig_bytes, f"{stage_remote}/selftest.sig", mode=0o644)

        if newer_core:
            restore_newer_cmd = (
                f"if [ -f {stage_q}/prev/.snap_complete ]; then rc=0; "
                f"if [ -f {stage_q}/prev/pubkey.usign ]; then "
                f"(cp -p {stage_q}/prev/pubkey.usign /etc/f50pro-updater/.pubkey.usign.f50rb && "
                "chmod 644 /etc/f50pro-updater/.pubkey.usign.f50rb && "
                "mv -f /etc/f50pro-updater/.pubkey.usign.f50rb /etc/f50pro-updater/pubkey.usign) || "
                "{ rm -f /etc/f50pro-updater/.pubkey.usign.f50rb >/dev/null 2>&1 || true; rc=1; }; "
                f"elif [ -f {stage_q}/prev/pubkey.usign.absent ]; then "
                "rm -f /etc/f50pro-updater/pubkey.usign || rc=1; fi; "
                f"exit $rc; elif [ -d {stage_q}/prev.tmp ] || [ -d {stage_q}/prev ]; then exit 2; fi"
            )
            mutating_cmd_done = False
            try:
                ssh_run(
                    ssh,
                    f"usign -F -p {stage_q}/pubkey.usign >/dev/null && "
                    f"usign -V -q -p {stage_q}/selftest.pub -x {stage_q}/selftest.sig -m {stage_q}/selftest.msg && "
                    f"mkdir -p {stage_q}/prev.tmp && "
                    "if [ -e /etc/f50pro-updater/pubkey.usign ]; then "
                    f"cp -p /etc/f50pro-updater/pubkey.usign {stage_q}/prev.tmp/pubkey.usign; "
                    f"else : > {stage_q}/prev.tmp/pubkey.usign.absent; fi && "
                    f"mv {stage_q}/prev.tmp {stage_q}/prev && "
                    f": > {stage_q}/prev/.snap_complete && "
                    f"mv -f {stage_q}/pubkey.usign /etc/f50pro-updater/pubkey.usign && "
                    "chmod 644 /etc/f50pro-updater/pubkey.usign",
                    timeout=15,
                )
                mutating_cmd_done = True
                _verify_remote_openwrt_updater_ubus(ssh)
            except BaseException as exc:
                if not mutating_cmd_done and not isinstance(exc, RuntimeError):
                    preserve_stage = True
                    raise
                try:
                    ssh_run(ssh, restore_newer_cmd, timeout=15)
                except BaseException as rec_exc:
                    preserve_stage = True
                    if isinstance(exc, Exception):
                        raise RuntimeError(
                            f"{exc}; failed restoring /etc/f50pro-updater/pubkey.usign (preserved backup at {stage_remote}/prev): {rec_exc}"
                        ) from exc
                    raise exc from None
                raise
            if _rollback_ctx is not None:
                _rollback_ctx["stage_remote"] = stage_remote
                _rollback_ctx["stage_q"] = stage_q
                _rollback_ctx["restore_cmd"] = restore_newer_cmd
                preserve_stage = True
            return {
                "installed": False,
                "skipped_newer_version": newer_core,
                "pubkey_installed": True,
                "usign_selftest": True,
                "luci_path": "admin/system/f50pro-updater",
            }

        move_cmds: list[str] = []
        uploaded: list[str] = []
        snap_targets: list[tuple[str, str]] = []
        init_prev_key = ""
        for idx, (local_name, remote_path, mode, data) in enumerate(staged_blobs):
            st_path = f"{stage_remote}/{local_name}"
            sftp_put_bytes(sftp, data, st_path, mode=mode)
            r_dir = posixpath.dirname(remote_path)
            move_cmds.append(f"mkdir -p {_shq(r_dir)} && mv -f {_shq(st_path)} {_shq(remote_path)}")
            key = f"t{idx}"
            if remote_path == "/etc/init.d/f50pro-updater":
                init_prev_key = key
            snap_targets.append((key, remote_path))
            uploaded.append(remote_path)
        snap_targets.extend(
            [
                ("pubkey.usign", "/etc/f50pro-updater/pubkey.usign"),
                ("version.json", "/etc/f50pro-updater/version.json"),
            ]
        )
        snap_cmds = (
            [f"mkdir -p {stage_q}/prev.tmp"]
            + [
                f"if [ -x /etc/init.d/f50pro-updater ] && /etc/init.d/f50pro-updater enabled >/dev/null 2>&1; then "
                f": > {stage_q}/prev.tmp/updater.enabled; else : > {stage_q}/prev.tmp/updater.disabled; fi"
            ]
            + [
                f"if [ -e {_shq(rp)} ]; then cp -p {_shq(rp)} {stage_q}/prev.tmp/{key}; else : > {stage_q}/prev.tmp/{key}.absent; fi"
                for key, rp in snap_targets
            ]
            + [f"mv {stage_q}/prev.tmp {stage_q}/prev", f": > {stage_q}/prev/.snap_complete"]
        )
        stop_absent_init = (
            f"if [ -x /etc/init.d/f50pro-updater ] && [ -f {stage_q}/prev/{init_prev_key}.absent ]; then "
            "/etc/init.d/f50pro-updater stop >/dev/null 2>&1 || rc=1; fi; "
            if init_prev_key
            else ""
        )
        restore_fresh_cmds: list[str] = []
        for key, rp in snap_targets:
            rdir = posixpath.dirname(rp)
            rb_tmp = f"{rdir}/.{posixpath.basename(rp)}.f50rb"
            restore_fresh_cmds.append(
                f"if [ -f {stage_q}/prev/{key} ]; then "
                f"(mkdir -p {_shq(rdir)} && cp -p {stage_q}/prev/{key} {_shq(rb_tmp)} && mv -f {_shq(rb_tmp)} {_shq(rp)}) || "
                f"{{ rm -f {_shq(rb_tmp)} >/dev/null 2>&1 || true; rc=1; }}; "
                f"elif [ -f {stage_q}/prev/{key}.absent ]; then rm -f {_shq(rp)} || rc=1; fi"
            )
        restore_fresh_script = (
            f"if [ -f {stage_q}/prev/.snap_complete ]; then rc=0; "
            + stop_absent_init
            + "; ".join(restore_fresh_cmds)
            + "; rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache >/dev/null 2>&1 || true"
            + f"; if [ -x /etc/init.d/f50pro-updater ]; then "
            + f"if [ -f {stage_q}/prev/updater.enabled ]; then "
            + "/etc/init.d/f50pro-updater enable >/dev/null 2>&1 || rc=1; "
            + "/etc/init.d/f50pro-updater restart >/dev/null 2>&1 || rc=1; "
            + "else "
            + "/etc/init.d/f50pro-updater disable >/dev/null 2>&1 || rc=1; "
            + "/etc/init.d/f50pro-updater stop >/dev/null 2>&1 || rc=1; "
            + "fi; "
            + "else rm -f /etc/rc.d/*f50pro-updater >/dev/null 2>&1 || rc=1; fi"
            + f"; /etc/init.d/rpcd reload >/dev/null 2>&1 || rc=1; exit $rc; elif [ -d {stage_q}/prev.tmp ] || [ -d {stage_q}/prev ]; then exit 2; fi"
        )

        ver_json = json.dumps(
            {
                "core_version": base_version,
                "core_floor": base_version,
                "optional_packs": {},
                "optional_floors": {},
                "optional_pack_files": {},
                "updated_at": "",
            },
            indent=2,
            ensure_ascii=False,
        ) + "\n"
        mutating_cmd_done = False
        try:
            ssh_run(
                ssh,
                f"usign -F -p {stage_q}/pubkey.usign >/dev/null && "
                f"usign -V -q -p {stage_q}/selftest.pub -x {stage_q}/selftest.sig -m {stage_q}/selftest.msg && "
                f"PYTHONPYCACHEPREFIX={stage_q}/.f50pyc /usr/bin/python3 -m py_compile {stage_q}/f50pro-patch-updater.py && "
                f"sh -n {stage_q}/f50pro-updater.init && "
                f"/usr/bin/python3 -m json.tool {stage_q}/luci-app-f50pro-updater.menu.json >/dev/null && "
                f"/usr/bin/python3 -m json.tool {stage_q}/luci-app-f50pro-updater.acl.json >/dev/null && "
                f"command -v ucode >/dev/null 2>&1 && ucode -c -o /dev/null {stage_q}/f50pro-updater.rpcd && "
                + " && ".join(snap_cmds)
                + " && "
                + " && ".join(move_cmds)
                + f" && mv -f {stage_q}/pubkey.usign /etc/f50pro-updater/pubkey.usign"
                + " && chmod 644 /etc/f50pro-updater/pubkey.usign"
                + " && if [ ! -s /etc/f50pro-updater/version.json ]; then "
                + f"printf '%s' {_shq(ver_json)} > /etc/f50pro-updater/version.json; fi"
                + " && rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache"
                + " && /etc/init.d/f50pro-updater enable"
                + " && /etc/init.d/f50pro-updater restart"
                + " && /etc/init.d/rpcd reload",
                timeout=45,
            )
            mutating_cmd_done = True
            _verify_remote_openwrt_updater_ubus(ssh)
        except BaseException as exc:
            if not mutating_cmd_done and not isinstance(exc, RuntimeError):
                preserve_stage = True
                raise
            try:
                ssh_run(ssh, restore_fresh_script, timeout=25)
            except BaseException as rec_exc:
                preserve_stage = True
                if isinstance(exc, Exception):
                    raise RuntimeError(
                        f"{exc}; failed restoring previous remote updater files (preserved backup at {stage_remote}/prev): {rec_exc}"
                    ) from exc
                raise exc from None
            raise
        if _rollback_ctx is not None:
            _rollback_ctx["stage_remote"] = stage_remote
            _rollback_ctx["stage_q"] = stage_q
            _rollback_ctx["restore_cmd"] = restore_fresh_script
            preserve_stage = True
        return {
            "installed": True,
            "files": uploaded,
            "pubkey_installed": True,
            "usign_selftest": True,
            "luci_path": "admin/system/f50pro-updater",
        }
    finally:
        if not preserve_stage:
            ssh_run(ssh, f"rm -rf {stage_q}", check=False, timeout=10)


def _build_builtin_kmods_apk_v2(kver: str, provides: list[str]) -> bytes:
    """Build a deterministic APK v2 (.tar.gz) providing verified built-in kernel modules for apk-tools v3."""
    data_buf = io.BytesIO()
    with gzip.GzipFile(fileobj=data_buf, mode="wb", mtime=0) as gz_data:
        with tarfile.open(fileobj=gz_data, mode="w", format=tarfile.USTAR_FORMAT):
            pass
    data_gz = data_buf.getvalue()
    datahash = hashlib.sha256(data_gz).hexdigest()

    # Alpine apk-tools version parser rejects arbitrary localversion suffixes like '-u30pro-p1';
    # keep the strict numeric upstream kernel version (e.g. '6.12.94-u30pro-p1' -> '6.12.94-r1').
    m_ver = re.match(r"^(\d+(?:\.\d+)*)", kver.strip())
    clean_kver = m_ver.group(1) if m_ver else "6.12.94"
    pkgver = f"{clean_kver}-r1"
    pkginfo_lines = [
        "pkgname = f50pro-builtin-kmods",
        f"pkgver = {pkgver}",
        "pkgdesc = Virtual provides for verified F50 Pro built-in kernel modules",
        "url = https://github.com/tanjiu90/f50pro-dualboot-kit",
        "builddate = 1735689600",
        "packager = f50pro-dualboot-kit",
        "size = 0",
        "arch = noarch",
        "origin = f50pro-builtin-kmods",
        "license = GPL-2.0-only",
        *[f"provides = {p}={pkgver}" for p in provides],
        f"datahash = {datahash}",
    ]
    pkginfo_bytes = ("\n".join(pkginfo_lines) + "\n").encode("utf-8")

    ctrl_buf = io.BytesIO()
    with gzip.GzipFile(fileobj=ctrl_buf, mode="wb", mtime=0) as gz_ctrl:
        with tarfile.open(fileobj=gz_ctrl, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            ti = tarfile.TarInfo(name=".PKGINFO")
            ti.size = len(pkginfo_bytes)
            ti.mode = 0o644
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            ti.mtime = 0
            tf.addfile(ti, io.BytesIO(pkginfo_bytes))
    return ctrl_buf.getvalue() + data_gz


MIHOMO_DIR = "/etc/f50pro/uplink/mihomo"


def read_mihomo_bundle(archive: Path, geodata_dir: Path | None = None) -> dict[str, bytes]:
    """Read only the standalone core and databases from the release archive."""
    meta = read_verified_json(MANIFEST_PATH)["packs"]["openclash_offline"]
    raw = archive.read_bytes()
    if sha256_bytes(raw) != meta["sha256"]:
        raise ValueError("Mihomo offline archive SHA-256 mismatch")
    with tarfile.open(fileobj=io.BytesIO(raw)) as pack:
        cores = [m for m in pack if m.isfile() and re.fullmatch(r"packages/mihomo-linux-arm64[^/]*\.gz", m.name)]
        if len(cores) != 1:
            raise ValueError("Expected one ARM64 Mihomo core")
        files = {"mihomo": gzip.decompress(pack.extractfile(cores[0]).read())}
        for name in ("GeoSite.dat", "Country.mmdb"):
            override = geodata_dir / name if geodata_dir else None
            files[name] = (override.read_bytes() if override and override.is_file()
                           else pack.extractfile("geo/" + name).read())
    if not all(files.values()):
        raise ValueError("Empty Mihomo core or geodata")
    return files


def _install_standalone_mihomo(ssh, sftp, files: dict[str, bytes]) -> dict[str, str]:
    ssh_run(ssh, f"mkdir -p {MIHOMO_DIR} && chmod 700 /etc/f50pro/uplink {MIHOMO_DIR}")
    result = {}
    for name, data in files.items():
        dest = f"{MIHOMO_DIR}/{name}"
        if name != "mihomo":
            # Preserve downloaded databases. Replace legacy symlinks by atomic rename.
            rc, _, _ = ssh_run(ssh, f"test -s {dest} && test ! -L {dest}", check=False)
            if rc == 0:
                result[name] = "preserved"
                continue
        digest = sha256_bytes(data)
        sftp_put_bytes(sftp, data, dest, mode=0o755 if name == "mihomo" else 0o644)
        ssh_run(ssh, f"echo '{digest}  {dest}' | sha256sum -c -")
        result[name] = digest
    ssh_run(ssh, f"{MIHOMO_DIR}/mihomo -v && test -c /dev/net/tun")
    return result


def _install_openclash_offline(
    ssh,
    sftp,
    *,
    cache_dir: Path | None = None,
    tools_dir: Path = DEFAULT_TOOLS_DIR,
) -> dict[str, Any]:
    del cache_dir  # retained in signature for backward compatibility
    oc_dir = tools_dir / "openclash-offline"
    if is_link_or_reparse(oc_dir):
        raise ValueError(f"Refusing symlinked/junction OpenClash offline directory {oc_dir}")
    if not oc_dir.is_dir():
        raise FileNotFoundError(f"Missing OpenClash offline directory {oc_dir}; run fetch_assets.py without --no-openclash.")
    if any(is_link_or_reparse(p) for p in oc_dir.rglob("*")):
        raise ValueError(f"Refusing symlinked/junction entry inside OpenClash offline directory {oc_dir}")
    ipks = sorted(oc_dir.glob("**/*.apk")) or sorted(oc_dir.glob("**/*.ipk"))
    cores = sorted(oc_dir.glob("**/mihomo-linux-arm64*.gz"))
    geosite = next(oc_dir.glob("**/GeoSite.dat"), None)
    mmdb = next(oc_dir.glob("**/Country.mmdb"), None)
    if not cores or not geosite or not mmdb:
        raise FileNotFoundError(f"Incomplete OpenClash offline pack in {oc_dir}")

    ssh_run(ssh, "rm -rf /tmp/oc-pkgs && mkdir -p /tmp/oc-pkgs /etc/openclash/core /etc/openclash/config")
    pkg_paths: list[str] = []
    for p in ipks:
        dst = f"/tmp/oc-pkgs/{p.name}"
        sftp_put_bytes(sftp, p.read_bytes(), dst, mode=0o644)
        pkg_paths.append(_shq(dst))

    synthesized_provides: list[str] = []
    if pkg_paths:
        # Handle either apk (OpenWrt 25.12+) or opkg cleanly.
        # Use exact `apk info | grep -qx` for dnsmasq vs dnsmasq-full because `apk info -e dnsmasq` matches
        # dnsmasq-full's virtual `provides=dnsmasq` and would falsely trigger `apk del dnsmasq` on re-runs.
        _, probe_out, _ = ssh_run(
            ssh,
            "KREL=\"$(uname -r 2>/dev/null || echo 6.12.94)\"; "
            "MB=\"/lib/modules/$KREL/modules.builtin\"; "
            "printf 'has_apk=%s\\nkver=%s\\nhas_dnsmasq=%s\\nhas_dnsmasq_full=%s\\nhas_kmod_tun=%s\\nhas_kmod_ct=%s\\n"
            "builtin_tun=%s\\nbuiltin_ct=%s\\n' "
            "\"$(command -v apk >/dev/null 2>&1 && echo 1 || echo 0)\" "
            "\"$KREL\" "
            "\"$(apk info 2>/dev/null | grep -qx dnsmasq && echo 1 || echo 0)\" "
            "\"$(apk info 2>/dev/null | grep -qx dnsmasq-full && echo 1 || echo 0)\" "
            "\"$(apk info -e kmod-tun >/dev/null 2>&1 && echo 1 || echo 0)\" "
            "\"$(apk info -e kmod-nf-conntrack-netlink >/dev/null 2>&1 && echo 1 || echo 0)\" "
            "\"$(grep -Eq '(^|/)tun\\.ko(\\.|$)' \"$MB\" 2>/dev/null && echo 1 || echo 0)\" "
            "\"$(grep -Eq '(^|/)nf_conntrack_netlink\\.ko(\\.|$)' \"$MB\" 2>/dev/null && echo 1 || echo 0)\"",
            check=False,
        )
        pinfo: dict[str, str] = {}
        for ln in probe_out.splitlines():
            if "=" in ln:
                k, v = ln.split("=", 1)
                pinfo[k.strip()] = v.strip()

        if pinfo.get("has_apk") == "1":
            # Satisfy kmod-tun / kmod-nf-conntrack-netlink ONLY when verified built into kernel modules.builtin.
            # Note: luci-app-openclash depends on kmod-tun; dnsmasq-full -> libnetfilter-conntrack3 depends on kmod-nf-conntrack-netlink.
            required_builtins = [
                ("kmod-tun", "has_kmod_tun", "builtin_tun"),
                ("kmod-nf-conntrack-netlink", "has_kmod_ct", "builtin_ct"),
            ]
            for pkg_name, has_key, builtin_key in required_builtins:
                if pinfo.get(has_key) != "1" and not any(pkg_name in p.name for p in ipks):
                    if pinfo.get(builtin_key) != "1":
                        raise RuntimeError(
                            f"OpenClash offline dependency '{pkg_name}' is neither packaged nor built into kernel {pinfo.get('kver')}"
                        )
                    synthesized_provides.append(pkg_name)

            if synthesized_provides:
                kver = pinfo.get("kver") or "6.12.94"
                m_ver = re.match(r"^(\d+(?:\.\d+)*)", kver.strip())
                safe_ver = m_ver.group(1) if m_ver else "6.12.94"
                virt_bytes = _build_builtin_kmods_apk_v2(kver, synthesized_provides)
                virt_dst = f"/tmp/oc-pkgs/f50pro-builtin-kmods-{safe_ver}-r1.apk"
                sftp_put_bytes(sftp, virt_bytes, virt_dst, mode=0o644)
                pkg_paths.insert(0, _shq(virt_dst))

            # dnsmasq-full provides `dnsmasq`, so bare `!dnsmasq` would exclude dnsmasq-full itself.
            # Before removing stock dnsmasq on the live root, pre-validate the full swap+install against a
            # cloned apk DB (/tmp/oc-sim) with `--simulate --force-non-repository --repositories-file /dev/null`
            # (required by apk-tools 3.0.5 on tmpfs --root), and keep a rollback tarball restoring stock
            # dnsmasq + apk DB + service if live `apk add` fails mid-commit.
            joined_pkgs = " ".join(pkg_paths)
            apk_offline_flags = "--no-network --allow-untrusted --force-non-repository --repositories-file /dev/null"
            if (
                pinfo.get("has_dnsmasq") == "1"
                and pinfo.get("has_dnsmasq_full") != "1"
                and any("dnsmasq-full" in p.name for p in ipks)
            ):
                ssh_run(
                    ssh,
                    "rm -rf /tmp/oc-sim && mkdir -p /tmp/oc-sim/etc /tmp/oc-sim/lib && "
                    "cp -a /etc/apk /tmp/oc-sim/etc/ && cp -a /lib/apk /tmp/oc-sim/lib/ && "
                    "apk --root /tmp/oc-sim --no-network --no-scripts --repositories-file /dev/null del dnsmasq && "
                    f"apk --root /tmp/oc-sim --no-scripts {apk_offline_flags} --simulate add {joined_pkgs}; "
                    "sim_rc=$?; rm -rf /tmp/oc-sim; exit $sim_rc",
                    timeout=120,
                )
                dnsmasq_bak_paths = (
                    "BAK_PATHS=''; for _p in etc/apk lib/apk usr/sbin/dnsmasq etc/init.d/dnsmasq etc/dnsmasq.conf etc/config/dhcp; do "
                    "[ -e \"/$_p\" ] && BAK_PATHS=\"$BAK_PATHS $_p\"; done; "
                    "[ -n \"$BAK_PATHS\" ] && tar -cf /tmp/oc-dnsmasq-bak.tar.tmp -C / $BAK_PATHS"
                )
                ssh_run(
                    ssh,
                    "( ([ -s /tmp/oc-dnsmasq-bak.tar ] && tar -tf /tmp/oc-dnsmasq-bak.tar >/dev/null 2>&1) || "
                    f"(rm -f /tmp/oc-dnsmasq-bak.tar.tmp && {dnsmasq_bak_paths} && "
                    "[ -s /tmp/oc-dnsmasq-bak.tar.tmp ] && tar -tf /tmp/oc-dnsmasq-bak.tar.tmp >/dev/null && "
                    "mv -f /tmp/oc-dnsmasq-bak.tar.tmp /tmp/oc-dnsmasq-bak.tar) ) && "
                    f"( (apk del --no-network --repositories-file /dev/null dnsmasq && apk add {apk_offline_flags} {joined_pkgs} && "
                    "apk info -e luci-app-openclash dnsmasq-full >/dev/null && rm -f /tmp/oc-dnsmasq-bak.tar) || "
                    "{ if tar -xf /tmp/oc-dnsmasq-bak.tar -C / && /etc/init.d/dnsmasq start; then "
                    "rm -f /tmp/oc-dnsmasq-bak.tar; "
                    "else echo 'ERROR: dnsmasq rollback failed; archive preserved at /tmp/oc-dnsmasq-bak.tar' >&2; fi; exit 1; } )",
                    timeout=180,
                )
            else:
                exp_pkgs = "luci-app-openclash dnsmasq-full" if any("dnsmasq-full" in p.name for p in ipks) else "luci-app-openclash"
                ssh_run(
                    ssh,
                    f"apk add {apk_offline_flags} {joined_pkgs} && "
                    f"apk info -e {exp_pkgs} >/dev/null && rm -f /tmp/oc-dnsmasq-bak.tar",
                    timeout=180,
                )
        else:
            ssh_run(
                ssh,
                f"if command -v apk >/dev/null 2>&1; then apk add --no-network --allow-untrusted {' '.join(pkg_paths)}; "
                f"else opkg install {' '.join(pkg_paths)}; fi",
                timeout=180,
            )

    import gzip as _gzip  # alias kept clear; gzip already imported at module level

    core_bin = _gzip.decompress(cores[0].read_bytes())
    sftp_put_bytes(sftp, core_bin, "/etc/openclash/core/clash_meta", mode=0o755)
    sftp_put_bytes(sftp, geosite.read_bytes(), "/etc/openclash/GeoSite.dat", mode=0o644)
    sftp_put_bytes(sftp, mmdb.read_bytes(), "/etc/openclash/Country.mmdb", mode=0o644)

    tpl_dir = ASSETS_DIR / "openwrt-patch" / "openclash-clean"
    sftp_put_bytes(
        sftp,
        read_verified_asset_bytes(tpl_dir / "template.yaml").replace(b"\r\n", b"\n"),
        "/tmp/openclash-template.yaml",
        mode=0o644,
    )
    apply_sh = read_verified_asset_bytes(tpl_dir / "openclash-uci-apply.sh").replace(b"\r\n", b"\n")
    sftp_put_bytes(sftp, apply_sh, "/tmp/openclash-uci-apply.sh", mode=0o755)
    ssh_run(ssh, "/bin/sh /tmp/openclash-uci-apply.sh && rm -rf /tmp/oc-pkgs /tmp/openclash-uci-apply.sh", timeout=120)

    oc_addons_cmd = (
        "if [ -x /mnt/mu300-disk/addons/bin/f50pro-addon ] && [ -d /mnt/mu300-disk/addons/packs ]; then\n"
        "/usr/bin/python3 - <<'__F50_OC_ADDONS_EOF__'\n"
        "import glob, json, os, subprocess\n"
        "en_p = '/mnt/mu300-disk/addons/state/enabled.list'\n"
        "enabled = set(open(en_p, encoding='utf-8').read().split()) if os.path.isfile(en_p) else set()\n"
        "req_bin = '/etc/openclash/core/clash_meta'\n"
        "for mp in sorted(glob.glob('/mnt/mu300-disk/addons/packs/*/manifest.json')):\n"
        "    with open(mp, encoding='utf-8') as fh:\n"
        "        m = json.load(fh)\n"
        "    aid = str(m.get('addon') or os.path.basename(os.path.dirname(mp)))\n"
        "    if aid not in enabled and req_bin in (m.get('requires_paths') or []):\n"
        "        subprocess.run(['/mnt/mu300-disk/addons/bin/f50pro-addon', 'enable', aid], check=True)\n"
        "        print(f'OC_ADDON_ENABLED={aid}')\n"
        "__F50_OC_ADDONS_EOF__\n"
        "fi"
    )
    _, oc_addons_out, _ = ssh_run(ssh, oc_addons_cmd, timeout=120)
    openclash_addons_enabled = [
        ln.split("=", 1)[1].strip()
        for ln in (oc_addons_out or "").splitlines()
        if ln.startswith("OC_ADDON_ENABLED=") and ln.split("=", 1)[1].strip()
    ]
    return {
        "packages": len(pkg_paths),
        "builtin_kmod_provides": synthesized_provides,
        "core_bytes": len(core_bin),
        "template": "/etc/openclash/config/template.yaml",
        "openclash_addons_enabled": openclash_addons_enabled,
    }


def generate_strong_password(length: int = 16) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


def _probe_remote_identity_and_usb_mode(ssh) -> dict[str, str]:
    """Read non-PII hardware board_id, hashed machine marker, live A/B slot markers, and active USB net mode over SSH."""
    _, out, _ = ssh_run(
        ssh,
        "printf 'board_id=%s\\ncmdline=%s\\nbootargs=%s\\nlinux_slot=%s\\nandroid_slot=%s\\nusb_get=%s\\nusb_mode=%s\\nhost_hash=%s\\n' "
        "\"$(cat /proc/driver/board_id 2>/dev/null || echo unknown)\" "
        "\"$(tr '\\r\\n' '  ' </proc/cmdline 2>/dev/null || true)\" "
        "\"$(tr '\\0\\r\\n' '   ' </proc/device-tree/chosen/bootargs 2>/dev/null || true)\" "
        "\"$(cat /run/mu300/linux-slot 2>/dev/null || true)\" "
        "\"$(cat /run/mu300/android-slot 2>/dev/null || true)\" "
        "\"$(/usr/libexec/unisoc-modem/device-usb get 2>/dev/null || true)\" "
        "\"$(m=$(sed -n 's/^mode=//p' /etc/unisoc-modem/usb-boot.conf 2>/dev/null | head -n 1); [ -n \"$m\" ] && printf '%s' \"$m\" || uci -q get u30pro.usb.mode || echo unknown)\" "
        "\"$(sha256sum /etc/dropbear/dropbear_ed25519_host_key 2>/dev/null | cut -d' ' -f1 || cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo unknown)\"",
        check=False,
    )
    res: dict[str, str] = {"board_id": "unknown", "usb_mode": "unknown", "host_hash": "unknown"}
    cmdline = ""
    bootargs = ""
    usb_get_raw = ""
    raw_linux_slot = ""
    raw_android_slot = ""
    for ln in out.splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            key = k.strip()
            val = v.strip()
            if key == "cmdline":
                cmdline = val
            elif key == "bootargs":
                bootargs = val
            elif key == "usb_get":
                usb_get_raw = val
            elif key == "linux_slot" and val.lower() in ("a", "b"):
                raw_linux_slot = val.lower()
            elif key == "android_slot" and val.lower() in ("a", "b"):
                raw_android_slot = val.lower()
            elif key in res and val:
                res[key] = val
    evidence_txt = f"{cmdline} {bootargs}"
    if res["board_id"] == "unknown" and evidence_txt.strip():
        m_bid = re.search(r"\bzteboot\.zte_boardid=(\d+)\b", evidence_txt)
        if m_bid:
            res["board_id"] = m_bid.group(1)
    kernel_slots = (
        [
            s.lower()
            for s in re.findall(r"(?:(?:androidboot|sprdboot)\.)?slot_suffix=_([ab])\b", evidence_txt)
        ]
        if evidence_txt.strip()
        else []
    )
    slot_candidates: list[str] = []
    if raw_linux_slot in ("a", "b"):
        slot_candidates.append(raw_linux_slot)
    slot_candidates.extend(kernel_slots)
    if raw_android_slot in ("a", "b"):
        slot_candidates.append(opposite_slot(raw_android_slot))
    if len(set(slot_candidates)) > 1:
        res["slot_evidence_conflict"] = True
        res["linux_slot"] = "conflict"
        res["android_slot"] = "conflict"
    else:
        resolved_linux = slot_candidates[0] if slot_candidates else ""
        if resolved_linux:
            res["linux_slot"] = resolved_linux
            res["android_slot"] = opposite_slot(resolved_linux)
    if usb_get_raw.startswith("{"):
        try:
            ujson = json.loads(usb_get_raw)
            live_cur = str(ujson.get("net_current") or "").strip().lower()
            if live_cur:
                res["usb_mode"] = live_cur
            else:
                mode_val = str(ujson.get("net_mode") or "").strip().lower()
                if mode_val:
                    res["usb_mode"] = mode_val
        except json.JSONDecodeError:
            pass
    return res


def _is_ssh_transport_drop(exc: BaseException) -> bool:
    if isinstance(exc, (EOFError, OSError)):
        return True
    cls_names = {c.__name__ for c in type(exc).__mro__}
    return "SSHException" in cls_names


def _extract_ssh_host_key(ssh) -> str | None:
    hk = getattr(ssh, "_f50pro_host_key", None)
    if isinstance(hk, str) and re.fullmatch(r"[0-9a-f]{64}", hk.strip().lower()):
        return hk.strip().lower()
    try:
        tr = ssh.get_transport()
        if tr is not None:
            fp = _host_key_fingerprint(tr.get_remote_server_key())
            if fp is not None:
                return fp[1]
    except Exception:
        pass
    return None


def _read_saved_usb_net_policy(ssh) -> dict[str, Any]:
    """Read the USB network mode the firmware will apply at the next boot (`device-usb get` net_next)."""
    _, out, _ = ssh_run(ssh, "/usr/libexec/unisoc-modem/device-usb get 2>/dev/null", check=False, timeout=15)
    for line in reversed((out or "").splitlines()):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            data = json.loads(line)
        except ValueError:
            continue
        if isinstance(data, dict):
            return {
                "net_next": str(data.get("net_next") or "").strip().lower(),
                "net_scope": str(data.get("net_scope") or "").strip().lower(),
                "net_policy_error": str(data.get("net_policy_error") or "0") not in ("0", "false", "False"),
            }
    return {}


def _apply_usb_net_mode_transition(
    ssh,
    *,
    plan: dict[str, Any],
    pre_identity: dict[str, str],
    openwrt_host: str,
    pw_candidates: tuple[str, ...],
    isolate_host: bool,
    target_iface: str | None,
    usb_topology: dict[str, Any] | None,
    out_dir: Path | None,
    snapshot_path: Path | None = None,
    reconnect_timeout: int = 120,
    expected_plan: dict[str, Any] | None = None,
    confirm_weak_identity: bool = False,
    pinned_host_key: str | None = None,
) -> tuple[Any, dict[str, Any]]:
    """Apply an explicit USB gadget mode change cleanly, handling expected disconnect, reboot, and post-mode verification."""
    target_mode = plan["final_usb_net_mode"]
    scope = "permanent" if plan["permanent"] else "once"
    intent = {
        "from_mode": plan["install_usb_net_mode"],
        "to_mode": target_mode,
        "scope": scope,
        "permanent": plan["permanent"],
        "expected_disconnect": plan["expected_disconnect"],
        "pre_board_id": pre_identity["board_id"],
        "pre_host_hash": pre_identity["host_hash"],
        "expected_disconnect_observed": False,
        "reconnected": False,
    }
    if out_dir is not None:
        write_json(out_dir / "usb_net_transition.json", intent)

    # Step 1: Apply device-usb set-net synchronously first; persist u30pro.usb.mode ONLY for permanent changes.
    cfg_cmd = f"/usr/libexec/unisoc-modem/device-usb set-net {_shq(target_mode)} {scope} 1 >/dev/null"
    if plan["permanent"]:
        # Newer images persist the mode in device-usb's own policy store and may omit the legacy UCI section.
        cfg_cmd += (
            " && if uci -q get u30pro.usb.mode >/dev/null 2>&1; then "
            f"uci set u30pro.usb.mode={_shq(target_mode)} && uci commit u30pro; fi"
        )
    try:
        rc_cfg, out_cfg, err_cfg = ssh_run(ssh, cfg_cmd, check=False, timeout=25)
        if rc_cfg == -1:
            # Paramiko returns -1 when the SSH channel closes abruptly during live USB re-enumeration.
            intent["expected_disconnect_observed"] = True
        elif rc_cfg != 0:
            raise RuntimeError(f"USB mode config command failed rc={rc_cfg}: {cfg_cmd}\nstdout={out_cfg}\nstderr={err_cfg}")
    except Exception as exc:
        if _is_ssh_transport_drop(exc):
            intent["expected_disconnect_observed"] = True
        else:
            raise

    if not plan["expected_disconnect"] and not intent["expected_disconnect_observed"]:
        intent["reconnected"] = True
        if out_dir is not None:
            write_json(out_dir / "usb_net_transition.json", intent)
        return ssh, intent

    # Step 2: If transport stayed open for a permanent change, trigger a clean detached reboot
    # instead of calling `u30pro-usb stop` (which deadlocks in kernel gserial_free_port while ttyGS0 is open).
    # For `scope == "once"`, NEVER reboot (that would revert the once-only mode).
    if not intent["expected_disconnect_observed"]:
        if not plan["permanent"]:
            # `device-usb set-net` only saves the policy: initramfs applies the mode at the next boot and consumes a
            # once-only mode after that boot. So a reboot is what applies it; older firmware that switched at once
            # needs none.
            time.sleep(2.0)
            try:
                cur_chk = _probe_remote_identity_and_usb_mode(ssh)
                cur_m = (cur_chk.get("usb_mode") or "unknown").strip().lower()
                if cur_m == target_mode:
                    intent["post_usb_mode"] = cur_m
                    intent["reconnected"] = True
                    if out_dir is not None:
                        write_json(out_dir / "usb_net_transition.json", intent)
                    return ssh, intent
                saved = _read_saved_usb_net_policy(ssh)
                if saved.get("net_next") != target_mode or saved.get("net_policy_error"):
                    raise RuntimeError(
                        f"Once-only USB network mode {target_mode!r} was not saved for the next boot "
                        f"(live mode={cur_m!r}, next boot={saved.get('net_next') or 'unknown'!r}); not rebooting"
                    )
                intent["applied_on_reboot"] = True
            except Exception as exc:
                if _is_ssh_transport_drop(exc):
                    intent["expected_disconnect_observed"] = True
                else:
                    raise
        if not intent["expected_disconnect_observed"]:
            try:
                ssh_run(
                    ssh,
                    "setsid sh -c 'sleep 1; sync; reboot' </dev/null >/dev/null 2>&1 &",
                    check=False,
                    timeout=15,
                )
            except Exception as exc:
                if _is_ssh_transport_drop(exc) or isinstance(exc, RuntimeError):
                    intent["expected_disconnect_observed"] = True
                else:
                    raise

    try:
        ssh.close()
    except Exception:
        pass
    time.sleep(3.0)

    try:
        re_kw: dict[str, Any] = {
            "passwords": pw_candidates,
            "timeout": reconnect_timeout,
            "isolate_host": isolate_host,
            "target_iface": target_iface,
            "usb_topology": usb_topology,
            "snapshot_path": snapshot_path,
            "expected_plan": expected_plan,
            "confirm_weak_identity": confirm_weak_identity,
        }
        if pinned_host_key is not None:
            re_kw["pinned_host_key"] = pinned_host_key
        ssh2 = wait_for_openwrt_ssh(openwrt_host, **re_kw)
    except TimeoutError as exc:
        if out_dir is not None:
            intent["timeout_error"] = str(exc)
            write_json(out_dir / "usb_net_transition.json", intent)
        raise UsbNetModeSwitchTimeoutError(
            f"Timed out waiting for F50 Pro USB re-enumeration after {intent['from_mode']} -> {target_mode} switch: {exc}"
        ) from exc

    if expected_plan is not None:
        try:
            verify_openwrt_target_identity(ssh2, expected_plan, confirm_weak_identity=confirm_weak_identity)
        except Exception:
            ssh2.close()
            raise
    post_identity = _probe_remote_identity_and_usb_mode(ssh2)
    if (
        (pre_identity["board_id"] != "unknown" and post_identity["board_id"] == "unknown")
        or (pre_identity["host_hash"] != "unknown" and post_identity["host_hash"] == "unknown")
        or (
            pre_identity["board_id"] != "unknown"
            and post_identity["board_id"] != "unknown"
            and pre_identity["board_id"] != post_identity["board_id"]
        )
        or (
            pre_identity["host_hash"] != "unknown"
            and post_identity["host_hash"] != "unknown"
            and pre_identity["host_hash"] != post_identity["host_hash"]
        )
    ):
        ssh2.close()
        raise RuntimeError(
            f"Target device swapped or identity unreadable during USB network mode re-enumeration: "
            f"expected board={pre_identity['board_id']}/host={pre_identity['host_hash'][:12]} "
            f"got board={post_identity['board_id']}/host={post_identity['host_hash'][:12]}"
        )

    post_mode = (post_identity.get("usb_mode") or "unknown").strip().lower()
    intent["reconnected"] = True
    intent["post_usb_mode"] = post_mode
    if post_mode != target_mode:
        intent["mode_mismatch"] = True
        if out_dir is not None:
            write_json(out_dir / "usb_net_transition.json", intent)
        ssh2.close()
        raise RuntimeError(
            f"USB network mode transition did not take effect: requested {target_mode!r}, live device reports {post_mode!r}"
        )

    if out_dir is not None:
        write_json(out_dir / "usb_net_transition.json", intent)
    return ssh2, intent


def _set_root_password_ssh(ssh, applied_pw: str) -> None:
    """Set OpenWrt root password reliably with interactive PTY fallback and strict secret redaction."""
    cmd = f"printf '%s\\n%s\\n' {_shq(applied_pw)} {_shq(applied_pw)} | passwd root >/dev/null"
    pipe_err: str | None = None
    try:
        ssh_run(ssh, cmd, check=True, timeout=30.0)
        return
    except Exception as exc:
        pipe_err = _redact_text(str(exc), (applied_pw,))

    # Execute PTY fallback OUTSIDE the `except` block so Python never attaches the unredacted initial
    # exception as `__context__` if PTY setup or I/O raises.
    exec_fn = getattr(ssh, "exec_command", None)
    if not callable(exec_fn):
        raise RuntimeError(pipe_err or "passwd root failed")
    pty_err: str | None = None
    try:
        stdin, stdout, stderr = exec_fn("passwd root", timeout=30.0, get_pty=True)
        stdin.write(f"{applied_pw}\n")
        stdin.flush()
        time.sleep(0.3)
        stdin.write(f"{applied_pw}\n")
        stdin.flush()
        if getattr(stdin, "channel", None) is not None:
            stdin.channel.shutdown_write()
        rc = stdout.channel.recv_exit_status()
        if rc != 0:
            dec_out = _redact_text(stdout.read().decode("utf-8", "replace"), (applied_pw,))
            dec_err = _redact_text(stderr.read().decode("utf-8", "replace"), (applied_pw,))
            pty_err = f"passwd root PTY fallback failed rc={rc}: out={dec_out!r} err={dec_err!r}"
    except Exception as pty_exc:
        pty_err = _redact_text(str(pty_exc), (applied_pw,))
    if pty_err is not None:
        raise RuntimeError(pty_err)


def verify_target_identity_with_runner(
    exec_cmd,
    plan: dict[str, Any],
    *,
    confirm_weak_identity: bool = False,
    context_label: str = "OpenWrt",
) -> dict[str, Any]:
    """Verify live hardware identity against flash_plan.json via a command runner (SSH, serial, or ADB root)."""
    identity = plan.get("device_identity")
    if not identity or not isinstance(identity, dict):
        raise RuntimeError(f"Flash plan missing target device_identity binding; refusing to mutate {context_label} target")

    unit_specs = identity.get("unit_identity_partitions") or {}
    if identity.get("identity_strength") != "strong" or not unit_specs or not identity.get("unit_identity_sha256"):
        legacy = " Legacy manual confirmation cannot replace per-unit evidence." if confirm_weak_identity else ""
        raise RuntimeError(f"Target device identity is weak/insufficient for {context_label}.{legacy}")

    def _extract_hex64(out: str) -> str:
        for ln in reversed(out.splitlines()):
            tok = ln.strip().split()[0].lower() if ln.strip() else ""
            if re.fullmatch(r"[0-9a-f]{64}", tok):
                return tok
        return ""

    if identity.get("board_id"):
        bid_out = str(
            exec_cmd(
                "cat /proc/driver/board_id 2>/dev/null || "
                "sed -n 's/.*zteboot\\.zte_boardid=\\([0-9]*\\).*/\\1/p' /proc/cmdline 2>/dev/null || true"
            )
            or ""
        )
        bid_lines = [ln.strip() for ln in bid_out.splitlines() if re.fullmatch(r"\d+", ln.strip())]
        live_bid = bid_lines[-1] if bid_lines else bid_out.strip()
        if not live_bid or str(live_bid) != str(identity["board_id"]):
            raise RuntimeError(
                f"Target board_id mismatch or unreadable on {context_label}: plan={identity['board_id']} vs live={live_bid!r}"
            )

    live_part_records: dict[str, dict[str, Any]] = {}
    for pname, spec in sorted(unit_specs.items()):
        if not re.fullmatch(r"[A-Za-z0-9_]+", pname):
            raise ValueError(f"Unsafe identity partition name: {pname!r}")
        sz = int(spec["size_bytes"])
        dev = f"/dev/block/by-name/{pname}"
        sha_out = str(exec_cmd(shell_hash_identity_partition_cmd(dev, sz, spec.get("volatile_mask"))) or "")
        digest = _extract_hex64(sha_out)
        if not digest or digest != str(spec["sha256"]).lower():
            raise RuntimeError(
                f"Target device identity mismatch on {context_label} '{pname}': connected unit does NOT match flash_plan.json"
            )
        live_part_records[pname] = {"size_bytes": sz, "sha256": digest}

    if unit_specs:
        live_unit = compute_unit_identity_digest(live_part_records)
        if live_unit["unit_identity_sha256"] != identity["unit_identity_sha256"]:
            raise RuntimeError(f"Target unit_identity_sha256 mismatch on {context_label}")

    fw = identity.get("firmware_build") or {}
    android_slot = str(plan.get("android_slot") or identity.get("android_slot") or fw.get("android_slot") or "a").lower()
    if android_slot not in ("a", "b"):
        raise ValueError(f"Invalid android_slot in plan/identity: {android_slot!r}")
    vb_part = "vendor_boot_a" if android_slot == "a" else "vendor_boot_b"
    expected_vb_sha = fw.get(f"{vb_part}_sha256")
    if not expected_vb_sha:
        raise RuntimeError(
            f"flash_plan.json device_identity.firmware_build is missing required {vb_part}_sha256 digest"
        )
    bdir = plan.get("backup_dir")
    vb_file = (Path(bdir) / vb_part) if bdir else None
    vb_sz = int(fw[f"{vb_part}_size_bytes"]) if fw.get(f"{vb_part}_size_bytes") else (
        vb_file.stat().st_size if (vb_file and vb_file.is_file()) else 0
    )
    if vb_sz <= 0:
        raise RuntimeError(
            f"Unable to verify target {vb_part} firmware build digest: missing {vb_part} size in plan/backup_dir"
        )
    vb_out = str(exec_cmd(f"head -c {vb_sz} /dev/block/by-name/{vb_part} | sha256sum | cut -d' ' -f1") or "")
    if _extract_hex64(vb_out) != str(expected_vb_sha).lower():
        raise RuntimeError(f"Target {vb_part} firmware build digest mismatch on {context_label}")

    return {
        "verified": True,
        "verified_sources": sorted(live_part_records.keys()),
        "unit_identity_sha256": identity.get("unit_identity_sha256"),
    }


def verify_openwrt_target_identity(
    ssh,
    plan: dict[str, Any],
    *,
    confirm_weak_identity: bool = False,
) -> dict[str, Any]:
    """Verify the running OpenWrt device matches flash_plan.json device_identity before mutating the target."""
    return verify_target_identity_with_runner(
        lambda cmd: ssh_run(ssh, cmd, check=False)[1],
        plan,
        confirm_weak_identity=confirm_weak_identity,
        context_label="OpenWrt",
    )


def _read_remote_misc_state(exec_fn, *, context_label: str = "OpenWrt") -> dict[str, Any]:
    """Read pre/post misc size, head SHA-256, 32-byte BCAB hex, tail SHA-256, and exact byte counts."""
    inner = (
        'M=/dev/block/by-name/misc; '
        '[ -e "$M" ] || exit 2; '
        'TD=$(mktemp -d /tmp/.misc_probe.XXXXXX) || exit 3; '
        'trap \'rm -rf "$TD"\' EXIT; '
        'SZ=$(blockdev --getsize64 "$M" 2>/dev/null || '
        '(r=$(readlink -f "$M"); [ -n "$r" ] && [ -r "/sys/class/block/${r##*/}/size" ] && awk \'{print $1*512}\' "/sys/class/block/${r##*/}/size") || '
        'wc -c < "$M"); '
        '[ -n "$SZ" ] || exit 4; '
        'dd if="$M" bs=2048 count=1 of="$TD/head" 2>/dev/null || exit 5; '
        'dd if="$M" bs=1 skip=2048 count=32 of="$TD/bcab" 2>/dev/null || exit 6; '
        'dd if="$M" bs=1 skip=2080 count=2016 of="$TD/tail_lo" 2>/dev/null || exit 7; '
        'dd if="$M" bs=4096 skip=1 of="$TD/tail_hi" 2>/dev/null || exit 8; '
        'HL=$(wc -c < "$TD/head"); '
        'BL=$(wc -c < "$TD/bcab"); '
        'TL=$(cat "$TD/tail_lo" "$TD/tail_hi" | wc -c); '
        'H=$(sha256sum "$TD/head" | awk \'{print $1}\'); '
        'B=$(hexdump -ve \'1/1 "%02x"\' "$TD/bcab" 2>/dev/null || od -An -tx1 -v "$TD/bcab" | tr -d \' \\n\\r\\t\'); '
        'T=$(cat "$TD/tail_lo" "$TD/tail_hi" | sha256sum | awk \'{print $1}\'); '
        'printf \'MISC_SIZE=%s\\nMISC_HEAD_LEN=%s\\nMISC_BCAB_LEN=%s\\nMISC_TAIL_LEN=%s\\nMISC_HEAD=%s\\nMISC_BCAB=%s\\nMISC_TAIL=%s\\n\' '
        '"$SZ" "$HL" "$BL" "$TL" "$H" "$B" "$T"'
    )
    probe_cmd = f"sh -c '{inner.replace(chr(39), chr(39) + chr(34) + chr(39) + chr(34) + chr(39))}'"
    rc, out = exec_fn(probe_cmd, 15.0)
    if rc not in (0, None):
        raise RuntimeError(f"Failed probing misc boot-control partition on {context_label} rc={rc}: {out!r}")
    kv: dict[str, str] = {}
    for ln in out.splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            kv[k.strip().upper()] = v.strip().lower()
    head_sha = kv.get("MISC_HEAD", "")
    bcab_hex = kv.get("MISC_BCAB", "")
    tail_sha = kv.get("MISC_TAIL", "")
    sz_s = kv.get("MISC_SIZE", "")
    hl_s = kv.get("MISC_HEAD_LEN", "")
    bl_s = kv.get("MISC_BCAB_LEN", "")
    tl_s = kv.get("MISC_TAIL_LEN", "")
    if not (
        sz_s.isdigit()
        and hl_s.isdigit()
        and bl_s.isdigit()
        and tl_s.isdigit()
        and re.fullmatch(r"[0-9a-f]{64}", head_sha)
        and re.fullmatch(r"[0-9a-f]{64}", bcab_hex)
        and re.fullmatch(r"[0-9a-f]{64}", tail_sha)
    ):
        raise RuntimeError(
            f"Incomplete or malformed misc boot-control probe on {context_label}: "
            f"size={sz_s!r} head_len={hl_s!r} bcab_len={bl_s!r} tail_len={tl_s!r} "
            f"head={head_sha!r} bcab={bcab_hex!r} tail={tail_sha!r}"
        )
    misc_sz = int(sz_s)
    if misc_sz < 4096 or int(hl_s) != 2048 or int(bl_s) != 32 or int(tl_s) != (misc_sz - 2080):
        raise RuntimeError(
            f"Truncated or inconsistent misc partition read lengths on {context_label}: "
            f"size={misc_sz} head={hl_s} bcab={bl_s} tail={tl_s}"
        )
    return {"size": misc_sz, "head_sha": head_sha, "bcab": bytes.fromhex(bcab_hex), "tail_sha": tail_sha}


def _expected_valid_bcabs(
    target_slot: str,
    other_slot: str,
    *,
    base_bcabs: list[bytes],
    include_canonical_fallback: bool = False,
) -> set[bytes]:
    """Derive exact 32-byte CRC-checked BCAB blocks permitted from verified base block(s)."""
    expected: set[bytes] = set()
    if include_canonical_fallback:
        expected.add(build_slot_bcab_block(target_slot, trial=False))
    # This firmware's /opt/mu300/bin/mu300-next-boot arm_linux() keeps the Linux slot at
    # (prio=15, tries=N+1, successful=0) -- exactly build_slot_bcab_block(trial=True) -- and
    # never sets the 0x80 successful bit, so the canonical trial block is a legitimate live
    # preimage for a freshly booted OpenWrt slot.
    for _canonical_t in range(1, 8):
        expected.add(build_slot_bcab_block(target_slot, trial=True, tries=_canonical_t))
    active_off, other_off = (12, 14) if target_slot == "a" else (14, 12)
    for base in base_bcabs:
        if len(base) != 32 or base[4:8] != b"BCAB":
            continue
        for t in range(1, 8):
            expected.add(build_trial_bcab(base, target_slot, tries=t))
        fb_byte = base[other_off]
        fb_succ = fb_byte & 0x80
        fb_tries = (fb_byte >> 4) & 0x07
        if not (fb_succ or fb_tries):
            continue
        fb_cands = {fb_byte, fb_succ | (fb_tries << 4) | 14, fb_succ | (fb_tries << 4) | 15}
        if fb_succ:
            fb_cands.update(
                {fb_succ | (0 << 4) | 14, fb_succ | (1 << 4) | 14, fb_succ | (0 << 4) | 15, fb_succ | (1 << 4) | 15}
            )
        for fb_val in fb_cands:
            # The OpenWrt slot may still be on trial (successful=0, tries left) when provisioning is resumed
            # after an interruption; only successful=0 with no tries left is unbootable (#14).
            for cur_succ in (0x80, 0x00):
                for cur_tries in range(0, 8):
                    if cur_succ == 0 and cur_tries == 0:
                        continue
                    blk = bytearray(base)
                    blk[:4] = f"_{target_slot}".encode("ascii") + b"\x00\x00"
                    blk[active_off] = 15 | (cur_tries << 4) | cur_succ
                    blk[active_off + 1] &= ~1
                    blk[other_off] = fb_val
                    struct.pack_into("<I", blk, 28, zlib.crc32(blk[:28]) & 0xFFFFFFFF)
                    expected.add(bytes(blk))
    return expected


def _verify_misc_bcab_preimage(
    exec_fn,
    *,
    expected_ow_slot: str,
    plan_obj: dict[str, Any] | None = None,
    context_label: str = "OpenWrt",
) -> dict[str, Any]:
    """Read live misc and require its BCAB preimage to match backup/plan-derived OpenWrt or Android states.

    Also accepts the Android hardware-trial block (Android successful=0, tries 0..3; OpenWrt 0xFE) left behind
    when U-Boot automatically fell back to OpenWrt after a failed Android trial boot.
    """
    if expected_ow_slot not in ("a", "b"):
        raise ValueError(f"Invalid expected OpenWrt slot: {expected_ow_slot!r}")
    expected_ow_suffix = f"_{expected_ow_slot}"
    expected_ow_prefix = expected_ow_suffix.encode("ascii") + b"\x00\x00"
    android_slot = opposite_slot(expected_ow_slot)
    android_suffix = f"_{android_slot}"
    android_prefix = android_suffix.encode("ascii") + b"\x00\x00"

    pre = _read_remote_misc_state(exec_fn, context_label=context_label)
    pre_bcab = pre["bcab"]
    try:
        pre_info = parse_boot_control(b"\x00" * 2048 + pre_bcab)
    except Exception as exc:
        raise RuntimeError(f"Corrupt preimage misc+2048 BCAB on {context_label}: {exc}") from exc
    pre_matches_ow = pre_bcab[:4] == expected_ow_prefix and pre_info.get("suffix") == expected_ow_suffix
    pre_matches_and = pre_bcab[:4] == android_prefix and pre_info.get("suffix") == android_suffix
    if not (pre_matches_ow or pre_matches_and):
        raise RuntimeError(
            f"Unexpected preimage misc+2048 slot on {context_label}: prefix={pre_bcab[:4]!r}, "
            f"suffix={pre_info.get('suffix')!r}, expected={expected_ow_suffix!r}"
        )
    # Android trial (successful=0) with proven OpenWrt fallback (0xFE): OpenWrt itself is the bootable fallback.
    pre_is_android_trial = pre_bcab in android_trial_fallback_bcab_variants(android_slot, expected_ow_slot)
    pre_and = (pre_info.get("slots") or {}).get(android_slot) or {}
    if not (pre_and.get("successful") or pre_and.get("tries_remaining")) and not pre_is_android_trial:
        raise RuntimeError(
            f"Preimage misc+2048 lacks bootable Android fallback slot _{android_slot} on {context_label}"
        )

    bak_bcab: bytes | None = None
    planned_trial_bcab: bytes | None = None
    if plan_obj:
        for op_m in plan_obj.get("operations") or []:
            if op_m.get("partition") == "misc" and op_m.get("op") == "wof":
                mf = Path(str(op_m.get("file") or ""))
                if mf.is_file():
                    m_bytes = mf.read_bytes()
                    if len(m_bytes) == 32:
                        planned_trial_bcab = m_bytes
                break
    if plan_obj and plan_obj.get("backup_dir"):
        bak_misc_p = Path(str(plan_obj["backup_dir"])) / "misc"
        if bak_misc_p.is_file():
            bak_raw = bak_misc_p.read_bytes()
            if len(bak_raw) != pre["size"]:
                raise RuntimeError(
                    f"Preimage misc byte length ({pre['size']}) mismatches backup misc ({len(bak_raw)}) on {context_label}"
                )
            if len(bak_raw) >= 2080:
                bak_bcab = bak_raw[2048:2080]
                if pre_matches_ow:
                    base_cands = [b for b in (bak_bcab, planned_trial_bcab) if b is not None]
                    allowed_pre = _expected_valid_bcabs(
                        expected_ow_slot,
                        android_slot,
                        base_bcabs=base_cands,
                        include_canonical_fallback=False,
                    )
                else:
                    # On fresh first-boot OpenWrt, initramfs resets misc+2048 to the Android safety-net BCAB before mu300-next-boot commits linux.
                    allowed_pre = {
                        build_slot_bcab_block(android_slot, trial=False),
                        derive_expected_rollback_bcab(bak_bcab, android_slot),
                    }
                    if bak_bcab[:4] == android_prefix:
                        allowed_pre.add(bak_bcab)
                if pre_bcab not in allowed_pre and not pre_is_android_trial:
                    raise RuntimeError(
                        f"Preimage misc+2048 BCAB mismatches backup/plan-derived state on {context_label}"
                    )
    return {
        "pre": pre,
        "pre_bcab": pre_bcab,
        "backup_bcab": bak_bcab,
        "planned_trial_bcab": planned_trial_bcab,
        "pre_is_android_trial": pre_is_android_trial,
    }


def _commit_openwrt_next_boot_verified(
    exec_fn,
    *,
    expected_ow_slot: str,
    target: str = "linux",
    plan_obj: dict[str, Any] | None = None,
    context_label: str = "OpenWrt",
) -> bytes:
    """Verify misc preimage, execute mu300-next-boot linux|android, and confirm full size/SHA/BCAB readback."""
    if target not in ("linux", "android"):
        raise ValueError(f"Invalid mu300-next-boot target: {target!r}")
    if expected_ow_slot not in ("a", "b"):
        raise ValueError(f"Invalid expected OpenWrt slot: {expected_ow_slot!r}")
    android_slot = opposite_slot(expected_ow_slot)
    pre_chk = _verify_misc_bcab_preimage(
        exec_fn,
        expected_ow_slot=expected_ow_slot,
        plan_obj=plan_obj,
        context_label=context_label,
    )
    pre = pre_chk["pre"]
    pre_bcab = pre_chk["pre_bcab"]
    bak_bcab = pre_chk["backup_bcab"]
    planned_trial_bcab = pre_chk["planned_trial_bcab"]

    nb_cmd ="/opt/mu300/bin/mu300-next-boot linux" if target == "linux" else "/opt/mu300/bin/mu300-next-boot android && sync"
    rc_boot, boot_out = exec_fn(nb_cmd, 20.0 if target == "android" else 10.0)
    if rc_boot not in (0, None):
        raise RuntimeError(f"mu300-next-boot {target} failed on {context_label} rc={rc_boot}: {boot_out!r}")

    post = _read_remote_misc_state(exec_fn, context_label=context_label)
    if post["size"] != pre["size"] or post["head_sha"] != pre["head_sha"] or post["tail_sha"] != pre["tail_sha"]:
        raise RuntimeError(
            f"misc partition mutated outside BCAB [2048:2080] during mu300-next-boot on {context_label}!"
        )
    post_bcab = post["bcab"]
    try:
        parse_boot_control(b"\x00" * 2048 + post_bcab)
    except Exception as exc:
        raise RuntimeError(f"Corrupt post-write misc+2048 BCAB on {context_label}: {exc}") from exc
    target_slot = expected_ow_slot if target == "linux" else android_slot
    other_slot = opposite_slot(target_slot)
    post_bases = [pre_bcab]
    if bak_bcab is not None:
        post_bases.append(bak_bcab)
    if target == "linux":
        if planned_trial_bcab is not None:
            post_bases.append(planned_trial_bcab)
        post_bases.append(build_slot_bcab_block(expected_ow_slot, trial=True, tries=2))
    allowed_post = _expected_valid_bcabs(
        target_slot,
        other_slot,
        base_bcabs=post_bases,
        include_canonical_fallback=(target == "android"),
    )
    if target == "android" and bak_bcab is not None:
        allowed_post.add(derive_expected_rollback_bcab(bak_bcab, android_slot))
    if post_bcab not in allowed_post:
        raise RuntimeError(
            f"Post-write misc+2048 BCAB failed exact verification for {target} (_{target_slot}) on {context_label}"
        )
    return post_bcab


def validate_openwrt_wifi_password(wifi_password: str | None) -> None:
    """Reject a Wi-Fi key OpenWrt cannot use before anything is written to the device."""
    if wifi_password is None or wifi_password == "":
        return
    if not (8 <= len(wifi_password) <= 63) or any(not (32 <= ord(c) <= 126) for c in wifi_password):
        raise ValueError("OpenWrt Wi-Fi password must be 8..63 printable ASCII characters.")


def provision_openwrt(
    *,
    profile_id: str,
    openwrt_host: str = "192.168.77.1",
    wifi_ssid: str = "F50Pro-OpenWrt",
    wifi_password: str | None = None,
    root_password: str | None = None,
    generate_password: bool = False,
    zonename: str = "Asia/Shanghai",
    timezone: str = "CST-8",
    usb_net_mode: str = "auto",
    usb_net_persist: bool = False,
    target_iface: str | None = None,
    usb_topology: dict[str, Any] | None = None,
    tools_dir: Path = DEFAULT_TOOLS_DIR,
    cache_dir: Path = DEFAULT_CACHE_DIR,
    include_openclash: bool = False,
    standalone_mihomo: bool = False,
    isolate_host: bool = True,
    out_dir: Path | None = None,
    reboot_after: bool = True,
    auth_context: AuthContext | None = None,
    credentials_file: Path | None = None,
    plan_path: Path | None = None,
    expected_plan: dict[str, Any] | None = None,
    confirm_weak_identity: bool = False,
    skip_openwrt_updater: bool = False,
    allow_planless_dev: bool = False,
    ssh_host_key_sha256: str | None = None,
    user_account_password: str | None = None,
    user_page_root: str | None = None,
    admin_http_port: int | None = None,
    l2tp_pkg_dir: Path | None = None,
    device_code: str | None = None,
    cfg_url: str | None = None,
    cfg_backup_urls: tuple[str, ...] = (),
    cfg_device_key_file: Path | None = None,
    cfg_pubkey_file: Path | None = None,
    cfg_interval: int | None = None,
    geodata_dir: Path | None = None,
    base_whitelist_file: Path | None = None,
) -> dict[str, Any]:
    """Configure OpenWrt after flashing, binding target backup/unit identity unless allow_planless_dev=True."""
    if profile_id not in PROFILES or not PROFILES[profile_id]["openwrt"]:
        raise ValueError(f"Profile {profile_id} does not include OpenWrt")
    validate_openwrt_wifi_password(wifi_password)
    _read_cfgpull_keys(cfg_device_key_file, cfg_pubkey_file)
    if cfg_backup_urls or (device_code and cfg_url):
        cfgpull_conf(device_code, cfg_url, cfg_backup_urls, cfg_interval)
    mihomo_files = None
    if standalone_mihomo:
        if include_openclash:
            raise ValueError("Choose either --standalone-mihomo or --openclash")
        meta = read_verified_json(MANIFEST_PATH)["packs"]["openclash_offline"]
        mihomo_files = read_mihomo_bundle(cache_dir / meta["filename"], geodata_dir)
    if generate_password and not root_password and out_dir is None and credentials_file is None:
        raise ValueError(
            "--generate-password requires --out-dir or --credentials-file so the generated OpenWrt root password can be persisted"
        )
    if expected_plan is None and plan_path is None and not allow_planless_dev:
        raise ValueError(
            "provision_openwrt requires a verified flash_plan.json (--plan) to bind backup manifest and target device identity."
        )
    if not skip_openwrt_updater:
        _assert_openwrt_updater_pubkey_ready()

    host_plat = detect_host_platform()
    cred_file = credentials_file or ((out_dir / "openwrt-credentials.json") if out_dir is not None else None)
    saved_pw: str | None = None
    pending_pw: str | None = None
    saved_host_key: str | None = None
    if ssh_host_key_sha256:
        hk_arg = ssh_host_key_sha256.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", hk_arg):
            raise ValueError(f"Invalid --ssh-host-key-sha256 fingerprint: {ssh_host_key_sha256!r}")
        saved_host_key = hk_arg
    elif auth_context is not None and auth_context.ssh_host_key_sha256:
        saved_host_key = auth_context.ssh_host_key_sha256
    if cred_file is not None:
        if cred_file.is_file():
            try:
                saved_rec = read_json(cred_file)
                if isinstance(saved_rec, dict):
                    if isinstance(saved_rec.get("password"), str) and saved_rec["password"]:
                        saved_pw = saved_rec["password"]
                    if not saved_host_key:
                        hk_val = str(saved_rec.get("ssh_host_key_sha256") or "").strip().lower()
                        if re.fullmatch(r"[0-9a-f]{64}", hk_val):
                            saved_host_key = hk_val
            except Exception:
                saved_pw = None
        pend_file = cred_file.with_suffix(".pending.json")
        if pend_file.is_file():
            try:
                pend_rec = read_json(pend_file)
                if isinstance(pend_rec, dict):
                    if isinstance(pend_rec.get("password"), str) and pend_rec["password"]:
                        pending_pw = pend_rec["password"]
                    if not saved_host_key:
                        hk_val = str(pend_rec.get("ssh_host_key_sha256") or "").strip().lower()
                        if re.fullmatch(r"[0-9a-f]{64}", hk_val):
                            saved_host_key = hk_val
            except Exception:
                pending_pw = None
    plan_supplied = expected_plan is not None or plan_path is not None
    plan_obj: dict[str, Any] | None = expected_plan
    if plan_obj is None and plan_path is not None:
        plan_obj = read_json(plan_path)
    cand_hk_dirs = [
        cred_file.parent if cred_file is not None else None,
        out_dir,
        Path(str(plan_obj["out_dir"])) if isinstance(plan_obj, dict) and plan_obj.get("out_dir") else None,
        plan_path.parent if plan_path is not None else None,
    ]
    if not saved_host_key:
        for hk_d in cand_hk_dirs:
            if hk_d is None:
                continue
            hk_file = hk_d / "openwrt-host-key.json"
            if hk_file.is_file():
                try:
                    hk_rec = read_json(hk_file)
                    if isinstance(hk_rec, dict):
                        hk_val = str(hk_rec.get("ssh_host_key_sha256") or "").strip().lower()
                        if re.fullmatch(r"[0-9a-f]{64}", hk_val):
                            saved_host_key = hk_val
                            break
                except Exception:
                    pass

    # Order: explicit root_password -> saved credentials_file password -> staged pending password ->
    #        non-default auth_context passwords -> defaults ("", "root")
    raw_cands: list[str] = []
    if root_password:
        raw_cands.append(root_password)
    if saved_pw:
        raw_cands.append(saved_pw)
    if pending_pw:
        raw_cands.append(pending_pw)
    if auth_context is not None:
        for pw in auth_context.candidate_passwords():
            if pw not in ("", "root"):
                raw_cands.append(pw)
    raw_cands.extend(["", "root"])
    pw_candidates = tuple(dict.fromkeys(raw_cands))

    if plan_supplied:
        if not isinstance(plan_obj, dict):
            raise ValueError("Flash plan must be a JSON object (dict); refusing null/invalid flash_plan.json")
        if plan_obj.get("profile") != profile_id:
            raise ValueError(
                f"Flash plan profile mismatch: plan={plan_obj.get('profile')!r} != requested={profile_id!r}"
            )
        # Enforce full backup manifest integrity whenever provisioning with a flash plan.
        bdir_raw = plan_obj.get("backup_dir")
        exp_sums = plan_obj.get("backup_sha256sums_sha256")
        if not bdir_raw or not exp_sums:
            raise ValueError(
                "Flash plan missing backup_dir or backup_sha256sums_sha256; rebuild flash_plan.json from a verified backup."
            )
        bdir = Path(bdir_raw)
        from brom_backup import verify_backup_dir

        verify_backup_dir(bdir, require_complete_table=True, require_existing_manifest=True)
        if sha256_file(bdir / "SHA256SUMS.txt") != exp_sums:
            raise ValueError("Backup SHA256SUMS.txt digest changed after flash_plan.json was built")

    snap_path = (out_dir / "host_network_snapshot.json") if out_dir is not None else None
    wait_kw: dict[str, Any] = {
        "passwords": pw_candidates,
        "isolate_host": isolate_host,
        "target_iface": target_iface,
        "usb_topology": usb_topology,
        "snapshot_path": snap_path,
        "expected_plan": plan_obj,
        "confirm_weak_identity": confirm_weak_identity,
    }
    if saved_host_key is not None:
        wait_kw["pinned_host_key"] = saved_host_key
    ssh = wait_for_openwrt_ssh(openwrt_host, **wait_kw)
    applied_pw = root_password
    if not applied_pw and generate_password:
        # On retries after a previous password rotation, reuse the persisted generated password idempotently.
        applied_pw = saved_pw or generate_strong_password()

    effective_wifi_pw = wifi_password
    if effective_wifi_pw is not None and effective_wifi_pw != "":
        if not (8 <= len(effective_wifi_pw) <= 63) or any(not (32 <= ord(c) <= 126) for c in effective_wifi_pw):
            raise ValueError("OpenWrt Wi-Fi password must be 8..63 printable ASCII characters.")
    elif out_dir is not None or credentials_file is not None:
        # Never leave the shared public default Wi-Fi key active when provisioning with a credentials/output path.
        existing_wifi_pw = None
        cand_creds = [c for c in (credentials_file, (out_dir / "openwrt-credentials.json") if out_dir is not None else None) if c is not None]
        for cand_cred in cand_creds:
            if cand_cred.is_file():
                try:
                    existing_wifi_pw = read_json(cand_cred).get("wifi_password")
                    if existing_wifi_pw:
                        break
                except Exception:
                    pass
        effective_wifi_pw = str(existing_wifi_pw) if existing_wifi_pw else generate_strong_password(16)

    transition_meta: dict[str, Any] | None = None
    device_identity_verified: dict[str, Any] | None = None
    session_host_key: str | None = saved_host_key
    host_key_dir = (
        out_dir
        or (cred_file.parent if cred_file is not None else None)
        or (Path(str(plan_obj["out_dir"])) if isinstance(plan_obj, dict) and plan_obj.get("out_dir") else None)
        or (plan_path.parent if plan_path is not None else None)
    )
    try:
        remote_pre = _probe_remote_identity_and_usb_mode(ssh)
        if plan_obj is not None:
            device_identity_verified = verify_openwrt_target_identity(
                ssh,
                plan_obj,
                confirm_weak_identity=confirm_weak_identity,
            )
        runtime_ow_slot = str(remote_pre.get("linux_slot") or "unknown").strip().lower()
        if runtime_ow_slot not in ("a", "b"):
            raise RuntimeError(
                f"Cannot verify live OpenWrt A/B runtime slot ({runtime_ow_slot!r}); refusing boot-control write."
            )
        if plan_obj is not None:
            expected_ow_slot = str(plan_obj.get("openwrt_slot") or "").strip().lower()
            if expected_ow_slot not in ("a", "b"):
                raise ValueError(f"Invalid openwrt_slot in flash plan: {expected_ow_slot!r}")
            if runtime_ow_slot != expected_ow_slot:
                raise RuntimeError(
                    f"Live OpenWrt runtime slot _{runtime_ow_slot} mismatches flash_plan openwrt_slot "
                    f"_{expected_ow_slot}; refusing boot-control write."
                )
        else:
            expected_ow_slot = runtime_ow_slot
        session_host_key = _extract_ssh_host_key(ssh) or session_host_key
        if session_host_key is not None and host_key_dir is not None:
            host_key_dir.mkdir(parents=True, exist_ok=True)
            write_json(host_key_dir / "openwrt-host-key.json", {"host": openwrt_host, "ssh_host_key_sha256": session_host_key})
        board_id = remote_pre["board_id"]
        usb_plan = resolve_host_usb_net_plan(
            host_platform=host_plat,
            current_mode=remote_pre["usb_mode"],
            requested_mode=usb_net_mode,
            persist_mode=usb_net_persist,
        )

        # Commit permanent boot to OpenWrt ONLY AFTER per-unit identity, runtime A/B slot, and misc preimage/readback verification.
        _ssh_exec_fn = lambda c, t: ssh_run(ssh, c, check=False, timeout=t)[:2]
        _commit_openwrt_next_boot_verified(
            _ssh_exec_fn,
            expected_ow_slot=expected_ow_slot,
            plan_obj=plan_obj,
            context_label="OpenWrt SSH",
        )

        sftp = open_remote_fs(ssh)
        grow_res = _ensure_rootfs_grown(ssh, sftp)
        modular_info = _detect_modular_openwrt(ssh)
        updater_rb_ctx: dict[str, str] = {}
        if modular_info["is_modular"]:
            board6_sha = f"skipped_modular:{modular_info['rootfs_id']}"
            ui_res = {"skipped_modular": True, "rootfs_id": modular_info["rootfs_id"]}
            btn_res = {"skipped_modular": True, "rootfs_id": modular_info["rootfs_id"]}
            repeater_res = {"skipped_modular": True, "rootfs_id": modular_info["rootfs_id"]}
            updater_res = (
                {"installed": False, "skipped_by_flag": True, "modular": True}
                if skip_openwrt_updater
                else _ensure_modular_store_pubkey(ssh, sftp, _rollback_ctx=updater_rb_ctx)
            )
        else:
            board6_sha = _ensure_board6_card_patch(ssh, sftp)
            newer_core = _check_remote_newer_core_version(ssh, base_version="v1.1.5")
            if newer_core:
                ui_res = {"skipped_newer_version": newer_core}
                btn_res = {"skipped_newer_version": newer_core}
                repeater_res = {"skipped_newer_version": newer_core}
                updater_res = (
                    {"installed": False, "skipped_by_flag": True, "skipped_newer_version": newer_core}
                    if skip_openwrt_updater
                    else _ensure_openwrt_updater(ssh, sftp, known_newer_core=newer_core, _rollback_ctx=updater_rb_ctx)
                )
            else:
                ui_res = _ensure_capacity_ui(sftp)
                btn_res = _ensure_5s_buttons(ssh, sftp, tools_dir=tools_dir)
                repeater_res = _ensure_wifi_repeater(ssh, sftp)
                updater_res = (
                    {"installed": False, "skipped_by_flag": True}
                    if skip_openwrt_updater
                    else _ensure_openwrt_updater(ssh, sftp, _rollback_ctx=updater_rb_ctx)
                )

        cmds = [
            "uci set system.@system[0].hostname='F50Pro'",
            f"uci set system.@system[0].zonename={_shq(zonename)}",
            f"uci set system.@system[0].timezone={_shq(timezone)}",
            "uci set unisoc_modem.main.at_port='/dev/stty_nr2'",
            "uci set unisoc_modem.main.sim_slots='2'",
            "uci set unisoc_modem.main.platform_defaults='u30pro'",
            "uci set unisoc_modem.main.wifi_device='phy0-ap0'",
            "uci set luci.main.lang='zh_cn'",
            (
                "if ! uci -q get luci.main.mediaurlbase >/dev/null 2>&1; then uci set luci.main.mediaurlbase='/luci-static/aurora'; fi"
                if modular_info["is_modular"]
                else "uci set luci.main.mediaurlbase='/luci-static/aurora'"
            ),
            "(uci -q delete network.wan.device || true)",
            "{ WIFI_SEC=default_radio0; uci -q get wireless.default_radio0 >/dev/null || WIFI_SEC=@wifi-iface[0]; }",
            f"uci set wireless.$WIFI_SEC.ssid={_shq(wifi_ssid)}",
            f"if [ -f /etc/mu300/hotspot.conf ]; then (grep -v '^SSID=' /etc/mu300/hotspot.conf; printf 'SSID=%s\\n' {_shq(wifi_ssid)}) > /tmp/hotspot.conf.new && mv /tmp/hotspot.conf.new /etc/mu300/hotspot.conf; fi",
        ]
        if effective_wifi_pw:
            cmds.extend([
                "uci set wireless.$WIFI_SEC.encryption='psk2+ccmp'",
                f"uci set wireless.$WIFI_SEC.key={_shq(effective_wifi_pw)}",
                f"if [ -f /etc/mu300/hotspot.conf ]; then (grep -v '^PSK=' /etc/mu300/hotspot.conf; printf 'PSK=%s\\n' {_shq(effective_wifi_pw)}) > /tmp/hotspot.conf.new && mv /tmp/hotspot.conf.new /etc/mu300/hotspot.conf; fi",
            ])
        cmds.extend([
            "uci commit system",
            "uci commit unisoc_modem",
            "uci commit luci",
            "uci commit network",
            "uci commit wireless",
            "(/etc/init.d/f50pro-leds enable >/dev/null 2>&1 || true)",
            "(/etc/init.d/f50pro-leds restart >/dev/null 2>&1 || true)",
            "/etc/init.d/rpcd restart" if not skip_openwrt_updater else "(/etc/init.d/rpcd restart >/dev/null 2>&1 || true)",
            "(/etc/init.d/uhttpd restart >/dev/null 2>&1 || true)",
            "(wifi reload >/dev/null 2>&1 || true)",
        ])
        rb_preserve = False
        outer_cmd_done = False
        outer_remote_exited = False
        try:
            wifi_err: str | None = None
            try:
                ssh_run(ssh, " && ".join(cmds), timeout=90)
                outer_cmd_done = True
            except Exception as exc:
                outer_remote_exited = isinstance(exc, RuntimeError)
                if effective_wifi_pw:
                    wifi_err = _redact_text(str(exc), (effective_wifi_pw,))
                else:
                    raise
            if wifi_err is not None:
                raise RuntimeError(wifi_err)
            if not skip_openwrt_updater:
                if modular_info["is_modular"]:
                    _verify_remote_modular_store_ubus(ssh)
                else:
                    _verify_remote_openwrt_updater_ubus(ssh)
        except BaseException as outer_exc:
            if not outer_cmd_done and not outer_remote_exited:
                rb_preserve = True
                raise
            if updater_rb_ctx.get("restore_cmd"):
                try:
                    ssh_run(ssh, updater_rb_ctx["restore_cmd"], timeout=25)
                except BaseException as rec_exc:
                    rb_preserve = True
                    if isinstance(outer_exc, Exception):
                        raise RuntimeError(
                            f"{outer_exc}; failed rolling back updater after outer acceptance failure "
                            f"(preserved at {updater_rb_ctx.get('stage_remote')}/prev): {rec_exc}"
                        ) from outer_exc
                    raise outer_exc from None
            raise
        finally:
            if not rb_preserve and updater_rb_ctx.get("stage_q"):
                ssh_run(ssh, f"rm -rf {updater_rb_ctx['stage_q']}", check=False, timeout=10)

        if usb_plan["switch_required"]:
            trans_kw: dict[str, Any] = {
                "plan": usb_plan,
                "pre_identity": remote_pre,
                "openwrt_host": openwrt_host,
                "pw_candidates": pw_candidates,
                "isolate_host": isolate_host,
                "target_iface": target_iface,
                "usb_topology": usb_topology,
                "out_dir": out_dir,
                "snapshot_path": snap_path,
                "expected_plan": plan_obj,
                "confirm_weak_identity": confirm_weak_identity,
            }
            if session_host_key is not None:
                trans_kw["pinned_host_key"] = session_host_key
            ssh, transition_meta = _apply_usb_net_mode_transition(ssh, **trans_kw)
            session_host_key = _extract_ssh_host_key(ssh) or session_host_key
            sftp = open_remote_fs(ssh)

        oc_res = None
        if include_openclash:
            oc_res = _install_openclash_offline(ssh, sftp, cache_dir=cache_dir, tools_dir=tools_dir)

        cred_path: str | None = None
        if applied_pw:
            # Stage new credentials to *.pending.json BEFORE mutating the remote password so:
            #  - if remote passwd fails, the existing working credentials file is NOT overwritten/erased;
            #  - if the link drops right after remote passwd succeeds, *.pending.json still holds the new secret
            #    and retries automatically try both the existing and pending credentials.
            cred_payload: dict[str, Any] = {"host": openwrt_host, "username": "root", "password": applied_pw, "wifi_ssid": wifi_ssid}
            if effective_wifi_pw:
                cred_payload["wifi_password"] = effective_wifi_pw
            if session_host_key is not None:
                cred_payload["ssh_host_key_sha256"] = session_host_key
            cred_targets: list[Path] = []
            if credentials_file is not None:
                cred_targets.append(credentials_file)
            if out_dir is not None:
                default_cfile = out_dir / "openwrt-credentials.json"
                if all(t.resolve() != default_cfile.resolve() for t in cred_targets):
                    cred_targets.append(default_cfile)
            pending_targets: list[Path] = []
            # If this session authenticated using a leftover *.pending.json password from an interrupted prior rotation,
            # promote that verified working password to the primary credentials file(s) BEFORE overwriting *.pending.json.
            authed_pw = getattr(ssh, "_f50pro_auth_password", None)
            if pending_pw and authed_pw == pending_pw:
                promoted_payload = {"host": openwrt_host, "username": "root", "password": pending_pw}
                if session_host_key is not None:
                    promoted_payload["ssh_host_key_sha256"] = session_host_key
                for ct in cred_targets:
                    ct.parent.mkdir(parents=True, exist_ok=True)
                    write_json(ct, promoted_payload)
            for ct in cred_targets:
                ct.parent.mkdir(parents=True, exist_ok=True)
                pt = ct.with_suffix(".pending.json")
                write_json(pt, cred_payload)
                pending_targets.append(pt)
            _set_root_password_ssh(ssh, applied_pw)
            for ct, pt in zip(cred_targets, pending_targets):
                write_json(ct, cred_payload)
                pt.unlink(missing_ok=True)
            if cred_targets:
                cred_path = str(cred_targets[0])
            pw_candidates = (applied_pw,)
        elif effective_wifi_pw and (credentials_file is not None or out_dir is not None):
            # Persist unique Wi-Fi credentials even when root password rotation was not requested.
            wifi_targets: list[Path] = []
            if credentials_file is not None:
                wifi_targets.append(credentials_file)
            if out_dir is not None:
                default_cfile = out_dir / "openwrt-credentials.json"
                if all(t.resolve() != default_cfile.resolve() for t in wifi_targets):
                    wifi_targets.append(default_cfile)
            for ct in wifi_targets:
                existing_rec: dict[str, Any] = {}
                if ct.is_file():
                    try:
                        loaded = read_json(ct)
                        if isinstance(loaded, dict):
                            existing_rec = dict(loaded)
                    except Exception:
                        existing_rec = {}
                existing_rec.setdefault("host", openwrt_host)
                existing_rec.setdefault("username", "root")
                existing_rec["wifi_ssid"] = wifi_ssid
                existing_rec["wifi_password"] = effective_wifi_pw
                if session_host_key is not None:
                    existing_rec["ssh_host_key_sha256"] = session_host_key
                ct.parent.mkdir(parents=True, exist_ok=True)
                write_json(ct, existing_rec)
            if wifi_targets:
                cred_path = str(wifi_targets[0])

        # Confirm permanent boot to OpenWrt (slot _b or _a) with full non-BCAB misc SHA-256 readback check
        bc_bytes = _commit_openwrt_next_boot_verified(
            _ssh_exec_fn,
            expected_ow_slot=expected_ow_slot,
            plan_obj=plan_obj,
            context_label="OpenWrt SSH final",
        )
        bc_info = parse_boot_control(b"\x00" * 2048 + bc_bytes)

        if out_dir is not None:
            out_dir.mkdir(parents=True, exist_ok=True)
            (out_dir / f"known-good-{expected_ow_slot}-bcab.bin").write_bytes(bc_bytes)
            if expected_ow_slot != "b":
                (out_dir / "known-good-openwrt-bcab.bin").write_bytes(bc_bytes)

        if reboot_after:
            ssh_run(ssh, "sync && reboot", check=False, timeout=5)
    finally:
        ssh.close()

    final_live_usb_mode = usb_plan["final_usb_net_mode"]
    if reboot_after:
        time.sleep(10)
        wait_post_kw: dict[str, Any] = {
            "passwords": pw_candidates,
            "timeout": 150,
            "isolate_host": isolate_host,
            "target_iface": target_iface,
            "usb_topology": usb_topology,
            "snapshot_path": snap_path,
            "expected_plan": plan_obj,
            "confirm_weak_identity": confirm_weak_identity,
        }
        if session_host_key is not None:
            wait_post_kw["pinned_host_key"] = session_host_key
        ssh2 = wait_for_openwrt_ssh(openwrt_host, **wait_post_kw)
        try:
            if plan_obj is not None:
                verify_openwrt_target_identity(ssh2, plan_obj, confirm_weak_identity=confirm_weak_identity)
            post_reboot_id = _probe_remote_identity_and_usb_mode(ssh2)
            live_after = (post_reboot_id.get("usb_mode") or "").strip().lower()
            if live_after in ("ncm", "ecm", "rndis"):
                final_live_usb_mode = live_after
        finally:
            ssh2.close()

    # Final steps run under a FRESH connection: the Wi-Fi reload / root-password rotation above routinely
    # drops the original session (hostapd restarts, associated clients re-key), so reusing `ssh` here would
    # fail with a dead channel halfway through the installs.
    uplink_pw = user_account_password or applied_pw
    final_kw: dict[str, Any] = {
        "passwords": pw_candidates,
        "timeout": 150,
        "isolate_host": isolate_host,
        "target_iface": target_iface,
        "usb_topology": usb_topology,
        "snapshot_path": snap_path,
        "expected_plan": plan_obj,
        "confirm_weak_identity": confirm_weak_identity,
    }
    if session_host_key is not None:
        final_kw["pinned_host_key"] = session_host_key
    ssh_final = wait_for_openwrt_ssh(openwrt_host, **final_kw)
    try:
        sftp_final = open_remote_fs(ssh_final)

        mihomo_res = None
        if mihomo_files:
            mihomo_res = _install_standalone_mihomo(ssh_final, sftp_final, mihomo_files)
            geodata_dir = None  # already seeded without overwriting managed databases
            # Do not restore a withdrawn provider on a previously synced device.
            rc, _, _ = ssh_run(ssh_final, "cd /etc/f50pro/uplink && "
                               "(test -e config_version || test -e assets.versions || test -e versions.json)", check=False)
            if rc == 0:
                base_whitelist_file = None

        # Restricted-user services (user-facing backend): install once the admin surface is settled.
        # The restricted account's password defaults to the root password applied in this run (units whose
        # label carries one password use the same value); pass user_account_password to keep them different.
        uplink_res = _ensure_uplink_user(ssh_final, sftp_final, user_password=uplink_pw, user_name="user")
        uplink_res["password_source"] = "explicit" if user_account_password else ("root" if applied_pw else "none")

        # L2TP outer layer needs xl2tpd + pppol2tp.so; install from local .apk when not present.
        l2tp_res = _ensure_l2tp_deps(ssh_final, sftp_final, pkg_dir=l2tp_pkg_dir)
        # IPsec is enabled by the delivered uplink profile, so install its offline bundle too.
        strongswan_res = _ensure_strongswan_deps(ssh_final, sftp_final, pkg_dir=l2tp_pkg_dir)

        cfgpull_res = _ensure_cfgpull_setup(
            ssh_final,
            sftp_final,
            device_code=device_code,
            cfg_url=cfg_url,
            cfg_backup_urls=cfg_backup_urls,
            device_key_file=cfg_device_key_file,
            pubkey_file=cfg_pubkey_file,
            interval=cfg_interval,
            geodata_dir=geodata_dir,
            base_whitelist_file=base_whitelist_file,
        )

        # Split :80 (user page) from the admin UI port only when the caller supplies both knobs.
        if user_page_root and admin_http_port:
            http_res: dict[str, Any] = _ensure_http_split_ports(
                ssh_final, sftp_final, user_page_root=user_page_root, admin_port=int(admin_http_port)
            )
        else:
            http_res = {
                "skipped": "user_page_root/admin_http_port not configured",
                "user_page_root": user_page_root,
                "admin_http_port": admin_http_port,
            }

        # Record provenance LAST: a failed/incomplete provisioning must never leave a stamp behind.
        stamp_res = _ensure_build_stamp(ssh_final, sftp_final, profile_id=profile_id, plan_obj=plan_obj)
    finally:
        ssh_final.close()

    result = {
        "status": "OPENWRT_PROVISIONED",
        "board_id": board_id,
        "device_identity_verified": device_identity_verified,
        "rootfs_grow": grow_res,
        "board6_card_sha256": board6_sha,
        "ui_patches": ui_res,
        "buttons": btn_res,
        "build_stamp": stamp_res,
        "uplink_user": uplink_res,
        "http_split": http_res,
        "l2tp_deps": l2tp_res,
        "strongswan_deps": strongswan_res,
        "cfgpull": cfgpull_res,
        "wifi_repeater": repeater_res,
        "openwrt_updater": updater_res,
        "modular_openwrt": modular_info,
        "wifi_ssid": wifi_ssid,
        "wifi_device": "phy0-ap0",
        "zonename": zonename,
        "timezone": timezone,
        "install_usb_net_mode": usb_plan["install_usb_net_mode"],
        "final_usb_net_mode": final_live_usb_mode,
        "usb_mode": final_live_usb_mode,
        "usb_net_plan": usb_plan,
        "usb_net_transition": transition_meta,
        "openclash": oc_res,
        "standalone_mihomo": mihomo_res,
        "slot_b_bcab": bc_info,
        "password_updated": bool(applied_pw),
        "credentials_file": cred_path,
    }
    if out_dir is not None:
        write_json(out_dir / "openwrt_provision_report.json", result)
    return result


def add_cfgpull_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--device-code", help="设备号（用于 cfgpull 的 CFGPULL_DEVICE_ID）")
    parser.add_argument("--cfg-url", help="配置下发服务基址（如 https://admin.example.com）")
    parser.add_argument("--cfg-backup-url", action="append", default=[], help="备用 HTTPS 根地址，按优先级最多指定两次")
    parser.add_argument("--cfg-device-key-file", type=Path, help="含 64 位 hex 的 HMAC 设备密钥文件")
    parser.add_argument("--cfg-pubkey-file", type=Path, help="配置验签公钥（缺省保留设备原公钥）")
    parser.add_argument("--cfg-interval", type=int, default=None, help="拉取间隔秒（默认 900）")
    parser.add_argument("--standalone-mihomo", action="store_true", help="Install only Mihomo and geodata from the cached offline archive")
    parser.add_argument("--geodata-dir", type=Path, help="基线 GeoSite.dat / Country.mmdb 目录")
    parser.add_argument("--base-whitelist-file", type=Path, help="基线白名单 rule-provider（yaml）")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True, choices=[p for p, v in PROFILES.items() if v["openwrt"]])
    parser.add_argument("--host", default="192.168.77.1")
    parser.add_argument("--wifi-ssid", default="F50Pro-OpenWrt")
    parser.add_argument("--wifi-password")
    parser.add_argument("--root-password")
    parser.add_argument("--generate-password", action="store_true")
    parser.add_argument("--zonename", default="Asia/Shanghai")
    parser.add_argument("--timezone", default="CST-8")
    parser.add_argument("--usb-net-mode", default="auto", choices=list(VALID_USB_NET_MODES))
    parser.add_argument("--usb-net-persist", action="store_true", help="Persist USB net mode switch across reboots")
    parser.add_argument("--target-iface", help="Explicit USB network interface/service name to isolate")
    parser.add_argument("--openclash", action="store_true")
    parser.add_argument("--no-host-isolate", action="store_true")
    parser.add_argument("--no-reboot", action="store_true")
    parser.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    parser.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE_DIR)
    parser.add_argument("--out-dir", type=Path)
    parser.add_argument("--plan", type=Path, required=True, help="Verified flash_plan.json to bind backup manifest and target unit identity")
    parser.add_argument("--credentials-file", type=Path, help="Optional openwrt-credentials.json for retries after password rotation")
    parser.add_argument("--ssh-host-key-sha256", help="Optional pinned SHA-256 host key hex digest for OpenWrt SSH")
    parser.add_argument("--skip-openwrt-updater", action="store_true", help="Skip installing OpenWrt in-device patch updater")
    parser.add_argument(
        "--user-page-root",
        help="Serve the user-facing page from this docroot on :80 (requires --admin-http-port)",
    )
    parser.add_argument(
        "--admin-http-port",
        type=int,
        help="Move the admin UI (LuCI) to this port so :80 serves only the user page",
    )
    parser.add_argument(
        "--l2tp-pkg-dir",
        type=Path,
        help="Directory with local xl2tpd-*.apk and ppp-mod-pppol2tp-*.apk (installed via apk extract)",
    )
    add_cfgpull_arguments(parser)
    parser.add_argument(
        "--user-account-password",
        help="Password for the restricted user account (default: the root password applied in this run)",
    )
    args = parser.parse_args()

    out = None
    if args.out_dir:
        out = args.out_dir if args.out_dir.is_absolute() else (REPO_ROOT / args.out_dir)
    plan_p = None
    if args.plan:
        plan_p = args.plan if args.plan.is_absolute() else (REPO_ROOT / args.plan)
    cred_p = None
    if args.credentials_file:
        cred_p = args.credentials_file if args.credentials_file.is_absolute() else (REPO_ROOT / args.credentials_file)
    res = provision_openwrt(
        profile_id=args.profile,
        openwrt_host=args.host,
        wifi_ssid=args.wifi_ssid,
        wifi_password=args.wifi_password,
        root_password=args.root_password,
        generate_password=args.generate_password,
        zonename=args.zonename,
        timezone=args.timezone,
        usb_net_mode=args.usb_net_mode,
        usb_net_persist=args.usb_net_persist,
        target_iface=args.target_iface,
        tools_dir=args.tools_dir,
        cache_dir=args.cache_dir,
        include_openclash=args.openclash,
        standalone_mihomo=args.standalone_mihomo,
        isolate_host=not args.no_host_isolate,
        out_dir=out,
        reboot_after=not args.no_reboot,
        credentials_file=cred_p,
        plan_path=plan_p,
        skip_openwrt_updater=bool(args.skip_openwrt_updater),
        user_account_password=args.user_account_password,
        l2tp_pkg_dir=args.l2tp_pkg_dir,
        device_code=args.device_code,
        cfg_url=args.cfg_url,
        cfg_backup_urls=tuple(args.cfg_backup_url),
        cfg_device_key_file=args.cfg_device_key_file,
        cfg_pubkey_file=args.cfg_pubkey_file,
        cfg_interval=args.cfg_interval,
        geodata_dir=args.geodata_dir,
        base_whitelist_file=args.base_whitelist_file,
        user_page_root=args.user_page_root,
        admin_http_port=args.admin_http_port,
        ssh_host_key_sha256=args.ssh_host_key_sha256,
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
