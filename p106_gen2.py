#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""p106_gen2.py -- Standalone PCIe Gen2 x16 unlocker for NVIDIA P106-100 (10DE:1C07) on Windows x64.

Combines:
  1) A verified 1-byte patch in nvlddmkm.sys (bifChangeBusSpeed Gen1 -> Gen2 branch)
     + NVIDIA Registry policy keys (RMPcieLinkSpeed=1, RmForceEnableGen2=1, RmEnableGen2=1)
     so the driver keeps PCIe at Gen2 x16 across 3D/CUDA/P8 idle without any background watchdog.
  2) A ~1-second one-shot logon task (using volatile BAR0 MMIO overrides via WinRing0/ThrottleStop)
     that re-latches 0x8872C/0x88610 after cold boot and immediately stops & deletes temp drivers.

Research & educational tool. Use only on hardware you own.
"""
import argparse
import ctypes as C
import ctypes.wintypes as W
import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import time
import winreg

HERE = os.path.dirname(os.path.abspath(__file__))
DRIVERS_DIR = os.path.join(HERE, "drivers")
BACKUP_DIR = os.path.join(HERE, "backup")
BACKUP_SYS = os.path.join(BACKUP_DIR, "nvlddmkm.sys.orig.bak")
PATCHED_TMP = os.path.join(BACKUP_DIR, "nvlddmkm.sys.patched")
CER_PATH = os.path.join(BACKUP_DIR, "P106Gen2Test.cer")
KICK_LOG = os.path.join(HERE, "p106_gen2_kick.log")

TASK_NAME = "P106_Gen2_Once_AtLogon"
CERT_SUBJECT = "CN=P106 Gen2 Local Test"
CLASS_REG_PATH = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"

TARGET_VENDOR = 0x10DE
TARGET_DEVICE = 0x1C07
TARGET_ID = (TARGET_DEVICE << 16) | TARGET_VENDOR  # 0x1C0710DE

SVC_WR = "P106TmpWr"
SVC_TS = "P106TmpTs"

IOCTL_PCI_READ = 0x9C406144
OLS_TYPE = 40000
IOCTL_PCI_WRITE_CANDIDATES = [
    (OLS_TYPE << 16) | (acc << 14) | (0x852 << 2) | 0 for acc in (2, 1, 0, 3)
]
IOCTL_MAP_PHYS = 0x8000645C

WRITE_WHITELIST = {
    0x8872C, 0x2241C, 0x8841C, 0x8C2C0, 0x8C300, 0x8C040, 0x8C1C0, 0x88610,
}

LIVE_GROUP = [
    (0x8872C, 0x0000000F, 0x00000006, "NV_XVE_FUSE_OVERRIDE=6"),
    (0x2241C, 0x00000081, 0x00000081, "NV_PTOP_FS4 bits0,7=1"),
    (0x8841C, 0x00006000, 0x00000000, "NV_XVE_PRIV_MISC_1 GEN2_DIS=0"),
    (0x8C2C0, 0x00000004, 0x00000000, "NV_XP_PL_CYA_0 bit2=0"),
    (0x8C300, 0x00000010, 0x00000000, "NV_XP_PL_CYA_1 bit4=0"),
    (0x8C040, 0x000C0000, 0x00040000, "NV_XP_PL_LINK_CONFIG_0 SPEED=5.0GT/s"),
    (0x8C1C0, 0x000F0000, 0x00020000, "NV_XP_PL_LCTRL_2=5.0GT/s"),
    (0x88610, 0x00001001, 0x00000001, "NV_XVE_VSEC_HIERARCHY bit0=1"),
]

SPD = {0: "?", 1: "2.5GT/s(Gen1)", 2: "5.0GT/s(Gen2)", 3: "8.0GT/s(Gen3)", 4: "16GT/s(Gen4)"}


class DeviceLost(Exception):
    pass


class UnsafeValue(Exception):
    pass


def setup_utf8():
    for st in (sys.stdout, sys.stderr):
        try:
            if st is not None and hasattr(st, "reconfigure") and not st.isatty():
                st.reconfigure(encoding="utf-8")
        except Exception:
            pass


NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def run_ps(script):
    return subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
        capture_output=True, text=True, errors="replace", creationflags=NO_WINDOW
    )


def run_cmd(args):
    return subprocess.run(args, capture_output=True, text=True, errors="replace", creationflags=NO_WINDOW)


def is_admin():
    try:
        return bool(C.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def check_testsigning():
    p = run_cmd(["bcdedit", "/enum", "{current}"])
    if p.returncode != 0:
        return False, p.stdout + p.stderr
    ok = bool(re.search(r"testsigning\s+Yes", p.stdout, re.IGNORECASE))
    return ok, p.stdout


def find_nvlddmkm_path():
    p = run_cmd(["sc.exe", "qc", "nvlddmkm"])
    if p.returncode != 0:
        return None
    m = re.search(r"BINARY_PATH_NAME\s*:\s*(.+)", p.stdout)
    if not m:
        return None
    raw = m.group(1).strip()
    sys_root = os.environ.get("SystemRoot", r"C:\Windows")
    if raw.lower().startswith("\\systemroot\\"):
        raw = os.path.join(sys_root, raw[len("\\systemroot\\"):])
    elif raw.lower().startswith("system32\\"):
        raw = os.path.join(sys_root, raw)
    return os.path.normpath(raw)


def find_p106_pnp_id():
    p = run_ps(
        "Get-PnpDevice -PresentOnly | "
        "Where-Object { $_.InstanceId -like 'PCI\\VEN_10DE&DEV_1C07*' } | "
        "Select-Object -First 1 -ExpandProperty InstanceId"
    )
    val = (p.stdout or "").strip()
    return val if val else None


def get_pnp_status(instance_id):
    p = run_ps(
        "$d = Get-PnpDevice -InstanceId '%s' -ErrorAction SilentlyContinue; "
        "if ($d) { Write-Output ($d.Status + '|' + $d.Problem) }" % instance_id.replace("'", "''")
    )
    out = (p.stdout or "").strip()
    if "|" not in out:
        return None, None
    st, prob = out.split("|", 1)
    return st.strip(), prob.strip()


def find_p106_reg_key():
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, CLASS_REG_PATH) as root:
        idx = 0
        while True:
            try:
                sub = winreg.EnumKey(root, idx)
                idx += 1
            except OSError:
                break
            if not re.match(r"^\d{4}$", sub):
                continue
            full_sub = CLASS_REG_PATH + "\\" + sub
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, full_sub) as k:
                    mid, _ = winreg.QueryValueEx(k, "MatchingDeviceId")
                    if isinstance(mid, str) and "ven_10de&dev_1c07" in mid.lower():
                        return full_sub
            except OSError:
                continue
    return None


def read_policy_keys(reg_subkey):
    vals = {}
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, reg_subkey) as k:
        for name in ("RMPcieLinkSpeed", "RmForceEnableGen2", "RmEnableGen2"):
            try:
                v, _ = winreg.QueryValueEx(k, name)
                vals[name] = v
            except OSError:
                vals[name] = None
    return vals


def write_policy_keys(reg_subkey):
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, reg_subkey, 0, winreg.KEY_SET_VALUE) as k:
        for name in ("RMPcieLinkSpeed", "RmForceEnableGen2", "RmEnableGen2"):
            winreg.SetValueEx(k, name, 0, winreg.REG_DWORD, 1)


def delete_policy_keys(reg_subkey):
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, reg_subkey, 0, winreg.KEY_SET_VALUE) as k:
        for name in ("RMPcieLinkSpeed", "RmForceEnableGen2", "RmEnableGen2"):
            try:
                winreg.DeleteValue(k, name)
            except OSError:
                pass


# ------------------------------------------------------ PE / Pattern Patch --
def parse_pe_exec_sections(data):
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        raise RuntimeError("Invalid PE header")
    _, num_sec, _, _, _, opt_sz, _ = struct.unpack_from("<HHIIIHH", data, e_lfanew + 4)
    opt_off = e_lfanew + 24
    if struct.unpack_from("<H", data, opt_off)[0] != 0x20B:
        raise RuntimeError("Expected 64-bit PE32+ driver")
    sec_off = opt_off + opt_sz
    exec_secs = []
    for i in range(num_sec):
        off = sec_off + i * 40
        name = data[off:off + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        vsize, va, rsize, rptr, _, _, _, _, chars = struct.unpack_from("<IIIIIIHHI", data, off + 8)
        if chars & 0x20000000:
            exec_secs.append((name, va, rptr, rsize))
    return e_lfanew, exec_secs


def find_patch_site(data):
    """Locate the unique bifChangeBusSpeed Gen1->Gen2 dispatch site inside nvlddmkm.sys."""
    e_lfanew, exec_secs = parse_pe_exec_sections(data)
    reg_pat = struct.pack("<I", 0x0008C040)

    matches = []
    seen_offsets = set()
    for sec_name, va, rptr, rsize in exec_secs:
        end = rptr + rsize
        pos = rptr
        while True:
            hit = data.find(reg_pat, pos, end)
            if hit < 0:
                break
            pos = hit + 1
            win_end = min(end, hit + 0x100)
            for idx in range(hit, win_end - 15):
                if data[idx] != 0x83 or data[idx + 2] != 0x01 or data[idx + 3] != 0x74:
                    continue
                sub_rm = data[idx + 1]
                if not (0xE8 <= sub_rm <= 0xEF):
                    continue
                cmp_rm = sub_rm + 0x10
                if not (data[idx + 5] == 0x83 and data[idx + 6] == sub_rm and data[idx + 7] == 0x01 and data[idx + 8] == 0x74 and
                        data[idx + 10] == 0x83 and data[idx + 11] == cmp_rm and data[idx + 12] == 0x01 and data[idx + 13] == 0x74):
                    continue
                d1, d2, d3 = data[idx + 4], data[idx + 9], data[idx + 14]
                if d1 >= 0x80 or d2 >= 0x80 or d3 >= 0x80:
                    continue
                if not (d1 > d2 > d3):
                    continue
                if b"\xa8\x1f" not in data[max(rptr, idx - 32):idx]:
                    continue
                t1 = idx + 5 + d1
                t2 = idx + 10 + d2
                t3 = idx + 15 + d3
                b2 = data[t2:t2 + 24]
                b3 = data[t3:t3 + 24]
                has_gen2 = any((bytes([0x0F, 0xBA, 0xF0 + r, 0x13]) in b2 and bytes([0x0F, 0xBA, 0xE8 + r, 0x12]) in b2) for r in range(8))
                has_gen3 = struct.pack("<I", 0xFFF3FFFF) in b3
                if not (has_gen2 and has_gen3):
                    continue
                patched_d1 = d2 + 5
                if d1 == patched_d1:
                    state = "ALREADY_PATCHED"
                    orig_byte = d1
                else:
                    b1 = data[t1:t1 + 24]
                    has_gen1 = any((bytes([0x0F, 0xBA, 0xF0 + r, 0x12]) in b1 and bytes([0x0F, 0xBA, 0xE8 + r, 0x13]) in b1) for r in range(8))
                    if not has_gen1:
                        continue
                    state = "ORIGINAL_SUPPORTED"
                    orig_byte = d1
                patch_raw = idx + 4
                if patch_raw in seen_offsets:
                    continue
                seen_offsets.add(patch_raw)
                matches.append({
                    "state": state,
                    "section": sec_name,
                    "patch_raw": patch_raw,
                    "patch_rva": va + (patch_raw - rptr),
                    "orig_byte": orig_byte,
                    "patch_byte": patched_d1,
                    "context_hex": data[idx:idx + 15].hex(),
                    "e_lfanew": e_lfanew,
                })

    if len(matches) == 0:
        return {"state": "UNSUPPORTED", "matches": []}
    if len(matches) > 1:
        return {"state": "AMBIGUOUS", "matches": matches}
    res = dict(matches[0])
    res["matches"] = matches
    return res


def recalc_pe_checksum(path):
    img = C.WinDLL("imagehlp.dll")
    img.MapFileAndCheckSumW.argtypes = [W.LPCWSTR, C.POINTER(W.DWORD), C.POINTER(W.DWORD)]
    img.MapFileAndCheckSumW.restype = W.DWORD
    hsum = W.DWORD()
    csum = W.DWORD()
    rc = img.MapFileAndCheckSumW(path, C.byref(hsum), C.byref(csum))
    if rc != 0:
        raise RuntimeError("MapFileAndCheckSumW failed rc=%d" % rc)
    with open(path, "r+b") as f:
        data = bytearray(f.read())
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        struct.pack_into("<I", data, e_lfanew + 24 + 64, csum.value)
        f.seek(0)
        f.write(data)
    return hsum.value, csum.value


def sign_driver(path):
    os.makedirs(BACKUP_DIR, exist_ok=True)
    ps = (
        "$cert = Get-ChildItem Cert:\\LocalMachine\\My | "
        "Where-Object { $_.Subject -eq '%s' } | Select-Object -First 1; "
        "if (-not $cert) { "
        "  $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject '%s' "
        "    -CertStoreLocation 'Cert:\\LocalMachine\\My' -KeyAlgorithm RSA -KeyLength 2048 "
        "    -HashAlgorithm SHA256 -NotAfter (Get-Date).AddYears(10) "
        "}; "
        "Export-Certificate -Cert $cert -FilePath '%s' -Force | Out-Null; "
        "Import-Certificate -FilePath '%s' -CertStoreLocation 'Cert:\\LocalMachine\\Root' | Out-Null; "
        "Import-Certificate -FilePath '%s' -CertStoreLocation 'Cert:\\LocalMachine\\TrustedPublisher' | Out-Null; "
        "$sig = Set-AuthenticodeSignature -FilePath '%s' -Certificate $cert -HashAlgorithm SHA256; "
        "$ver = Get-AuthenticodeSignature '%s'; "
        "Write-Output ($ver.Status.ToString() + '|' + $ver.StatusMessage)"
    ) % (
        CERT_SUBJECT, CERT_SUBJECT,
        CER_PATH.replace("'", "''"),
        CER_PATH.replace("'", "''"),
        CER_PATH.replace("'", "''"),
        path.replace("'", "''"),
        path.replace("'", "''"),
    )
    p = run_ps(ps)
    out = (p.stdout or "").strip()
    if p.returncode != 0 or not out.startswith("Valid|"):
        raise RuntimeError("Signing failed: %s %s" % (out, p.stderr.strip()))
    return out


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().upper()


def reload_p106_device(pnp_id):
    p1 = run_ps("Disable-PnpDevice -InstanceId '%s' -Confirm:$false" % pnp_id.replace("'", "''"))
    if p1.returncode != 0:
        raise RuntimeError("Disable-PnpDevice failed: %s" % p1.stderr.strip())
    for _ in range(12):
        time.sleep(0.5)
        q = run_cmd(["sc.exe", "query", "nvlddmkm"])
        if "STOPPED" in q.stdout:
            break
    p2 = run_ps("Enable-PnpDevice -InstanceId '%s' -Confirm:$false" % pnp_id.replace("'", "''"))
    if p2.returncode != 0:
        raise RuntimeError("Enable-PnpDevice failed: %s" % p2.stderr.strip())
    time.sleep(5.0)
    return get_pnp_status(pnp_id)


def overwrite_driver_file(src_path, dst_path):
    run_cmd(["takeown", "/f", dst_path])
    run_cmd(["icacls", dst_path, "/grant", "Administrators:F"])
    shutil.copyfile(src_path, dst_path)
    if sha256_file(src_path) != sha256_file(dst_path):
        raise RuntimeError("Hash mismatch after copying driver file")


def replace_driver_and_reload(pnp_id, src_path, dst_path):
    esc_id = pnp_id.replace("'", "''")
    p1 = run_ps("Disable-PnpDevice -InstanceId '%s' -Confirm:$false" % esc_id)
    if p1.returncode != 0:
        raise RuntimeError("Disable-PnpDevice failed: %s" % p1.stderr.strip())
    try:
        for _ in range(12):
            time.sleep(0.5)
            q = run_cmd(["sc.exe", "query", "nvlddmkm"])
            if "STOPPED" in q.stdout:
                break
        overwrite_driver_file(src_path, dst_path)
    finally:
        p2 = run_ps("Enable-PnpDevice -InstanceId '%s' -Confirm:$false" % esc_id)
        if p2.returncode != 0:
            raise RuntimeError("Enable-PnpDevice failed: %s" % p2.stderr.strip())
    time.sleep(5.0)
    return get_pnp_status(pnp_id)


# ------------------------------------------------------- BYOVD Hardware I/O --
class ByovdSession(object):
    def __init__(self):
        self.hw = None
        self.ht = None
        self.k = C.WinDLL("kernel32", use_last_error=True)
        self.k.CreateFileW.restype = C.c_void_p
        self.k.CreateFileW.argtypes = [W.LPCWSTR, W.DWORD, W.DWORD, C.c_void_p,
                                       W.DWORD, W.DWORD, C.c_void_p]
        self.k.DeviceIoControl.restype = W.BOOL
        self.k.DeviceIoControl.argtypes = [C.c_void_p, W.DWORD, C.c_void_p, W.DWORD,
                                           C.c_void_p, W.DWORD, C.POINTER(W.DWORD), C.c_void_p]
        self.k.CloseHandle.argtypes = [C.c_void_p]
        self.pages = {}
        self.loc = None
        self.bar = None
        self.cap = None
        self.root = None
        self.root_cap = None
        self.write_ioctl = None

    def _stage(self, svc, path):
        run_cmd(["sc.exe", "stop", svc])
        run_cmd(["sc.exe", "delete", svc])
        run_cmd(["sc.exe", "create", svc, "type=", "kernel", "start=", "demand", "binPath=", path])
        run_cmd(["sc.exe", "start", svc])

    def open(self, need_write=False):
        wr = os.path.join(DRIVERS_DIR, "WinRing0x64.sys")
        ts = os.path.join(DRIVERS_DIR, "ThrottleStop.sys")
        if not os.path.isfile(wr) or not os.path.isfile(ts):
            return False
        self._stage(SVC_WR, wr)
        self.hw = self.k.CreateFileW(r"\\.\WinRing0_1_2_0", 0xC0000000, 0, None, 3, 0, None)
        self._stage(SVC_TS, ts)
        self.ht = self.k.CreateFileW(r"\\.\\" + SVC_TS, 0xC0000000, 0, None, 3, 0, None)
        bad = (None, C.c_void_p(-1).value)
        if self.hw in bad or self.ht in bad:
            return False
        if not self._find_gpu():
            return False
        if need_write:
            b, d, f = self.loc
            for cand in IOCTL_PCI_WRITE_CANDIDATES:
                if self._raw_write(cand, b, d, f, 0x00, TARGET_ID):
                    self.write_ioctl = cand
                    break
            if self.write_ioctl is None:
                return False
        return True

    def close(self):
        bad = (None, C.c_void_p(-1).value)
        for h in (self.hw, self.ht):
            if h not in bad:
                try:
                    self.k.CloseHandle(h)
                except Exception:
                    pass
        self.hw = self.ht = None
        self.pages.clear()
        cleanup_temp_services()

    def prd(self, bus, dev, fun, reg):
        ib = struct.pack("<II", (bus << 8) | (dev << 3) | fun, reg)
        o = C.create_string_buffer(4)
        n = W.DWORD(0)
        if self.k.DeviceIoControl(self.hw, IOCTL_PCI_READ, ib, 8, o, 4, C.byref(n), None):
            return struct.unpack("<I", o.raw[:4])[0]
        return None

    def _raw_write(self, ioctl, bus, dev, fun, reg, val):
        ib = struct.pack("<III", (bus << 8) | (dev << 3) | fun, reg, val & 0xFFFFFFFF)
        o = C.create_string_buffer(4)
        n = W.DWORD(0)
        return bool(self.k.DeviceIoControl(self.hw, ioctl, ib, 12, o, 4, C.byref(n), None))

    def pwr(self, bus, dev, fun, reg, val):
        return self._raw_write(self.write_ioctl, bus, dev, fun, reg, val)

    def _page(self, off):
        key = self.bar + (off & ~0xFFF)
        if key not in self.pages:
            ib = struct.pack("<QI", key, 0x1000)
            o = C.create_string_buffer(8)
            n = W.DWORD(0)
            va = 0
            if self.k.DeviceIoControl(self.ht, IOCTL_MAP_PHYS, ib, 12, o, 8, C.byref(n), None):
                va = struct.unpack("<Q", o.raw[:8])[0]
            if va:
                self.pages[key] = va
            return va
        return self.pages[key]

    def rd(self, off):
        va = self._page(off)
        if not va:
            return None
        return C.c_uint32.from_address(va + (off & 0xFFF)).value

    def wr(self, off, val):
        va = self._page(off)
        if not va:
            return False
        C.c_uint32.from_address(va + (off & 0xFFF)).value = val & 0xFFFFFFFF
        return True

    def pcie_cap(self, b, d, f):
        ptr = (self.prd(b, d, f, 0x34) or 0) & 0xFC
        seen = set()
        while ptr and ptr < 0x100 and ptr not in seen:
            seen.add(ptr)
            hd = self.prd(b, d, f, ptr)
            if hd is None:
                return None
            if (hd & 0xFF) == 0x10:
                return ptr
            ptr = (hd >> 8) & 0xFC
        return None

    def _find_root_port(self, b):
        best = None
        for bb in range(64):
            for dd in range(32):
                for ff in range(8):
                    v = self.prd(bb, dd, ff, 0x00)
                    if v in (None, 0xFFFFFFFF) or (v & 0xFFFF) == 0xFFFF:
                        continue
                    if ((self.prd(bb, dd, ff, 0x08) or 0) >> 8) != 0x060400:
                        continue
                    sec = (self.prd(bb, dd, ff, 0x19) or 0) & 0xFF
                    sub = (self.prd(bb, dd, ff, 0x1A) or 0) & 0xFF
                    if sec <= b <= sub and (best is None or sec > best[3]):
                        best = (bb, dd, ff, sec)
        return best[:3] if best else None

    def _find_gpu(self):
        for b in range(64):
            for d in range(32):
                v0 = self.prd(b, d, 0, 0x00)
                if v0 in (None, 0xFFFFFFFF) or (v0 & 0xFFFF) == 0xFFFF:
                    continue
                fns = list(range(8)) if ((self.prd(b, d, 0, 0x0C) or 0) & (1 << 23)) else [0]
                for fn in fns:
                    if self.prd(b, d, fn, 0x00) == TARGET_ID:
                        self.loc = (b, d, fn)
                        self.bar = (self.prd(b, d, fn, 0x10) or 0) & 0xFFFFFFF0
                        self.cap = self.pcie_cap(b, d, fn)
                        self.root = self._find_root_port(b)
                        self.root_cap = self.pcie_cap(*self.root) if self.root else None
                        return bool(self.bar and self.cap and self.root and self.root_cap)
        return False


def cleanup_temp_services():
    for svc in (SVC_TS, SVC_WR):
        run_cmd(["sc.exe", "stop", svc])
        run_cmd(["sc.exe", "delete", svc])


def alive3(s):
    b, d, f = s.loc
    for _ in range(3):
        if s.prd(b, d, f, 0x00) == TARGET_ID:
            return True
        time.sleep(0.1)
    return False


def require_alive(s, where):
    if not alive3(s):
        raise DeviceLost("GPU 10DE:1C07 lost on PCIe bus at: %s" % where)


def rd_bar0_safe(s, off):
    require_alive(s, "read BAR0 0x%06X" % off)
    v = s.rd(off)
    if v in (None, 0xFFFFFFFF):
        raise DeviceLost("BAR0 0x%06X returned %s" % (off, v))
    return v


def rd_cfg_safe(s, ep, reg):
    v = s.prd(ep[0], ep[1], ep[2], reg)
    if v in (None, 0xFFFFFFFF):
        raise DeviceLost("Config %02X:%02X.%d reg 0x%02X failed" % (ep[0], ep[1], ep[2], reg))
    return v


def wr_bar0_safe(s, off, new_val, old_val):
    if off not in WRITE_WHITELIST:
        raise UnsafeValue("Offset 0x%06X not in whitelist" % off)
    new_val &= 0xFFFFFFFF
    if off == 0x8C040:
        if bool(new_val & 0x80000000) == bool(new_val & 0x20000000):
            raise UnsafeValue("Refusing illegal 0x8C040 value 0x%08X" % new_val)
        if (new_val & 0xFFF3FFFF) != (old_val & 0xFFF3FFFF):
            raise UnsafeValue("Refusing 0x8C040 change outside SPEED bits")
    require_alive(s, "write BAR0 0x%06X" % off)
    if not s.wr(off, new_val):
        raise DeviceLost("BAR0 write failed at 0x%06X" % off)
    time.sleep(0.02)
    return rd_bar0_safe(s, off)


# ------------------------------------------------------------------ CUDA --
class CudaBench(object):
    def __init__(self):
        self.cu = C.WinDLL("nvcuda.dll")
        self.cu.cuInit.argtypes = [C.c_uint]
        self.cu.cuInit.restype = C.c_int
        self.cu.cuDeviceGetCount.argtypes = [C.POINTER(C.c_int)]
        self.cu.cuDeviceGetCount.restype = C.c_int
        self.cu.cuDeviceGet.argtypes = [C.POINTER(C.c_int), C.c_int]
        self.cu.cuDeviceGet.restype = C.c_int
        self.cu.cuDeviceGetName.argtypes = [C.c_char_p, C.c_int, C.c_int]
        self.cu.cuDeviceGetName.restype = C.c_int
        self.cu.cuCtxCreate_v2.argtypes = [C.POINTER(C.c_void_p), C.c_uint, C.c_int]
        self.cu.cuCtxCreate_v2.restype = C.c_int
        self.cu.cuCtxDestroy_v2.argtypes = [C.c_void_p]
        self.cu.cuCtxDestroy_v2.restype = C.c_int
        self.cu.cuCtxSynchronize.argtypes = []
        self.cu.cuCtxSynchronize.restype = C.c_int
        self.cu.cuMemAlloc_v2.argtypes = [C.POINTER(C.c_uint64), C.c_size_t]
        self.cu.cuMemAlloc_v2.restype = C.c_int
        self.cu.cuMemFree_v2.argtypes = [C.c_uint64]
        self.cu.cuMemFree_v2.restype = C.c_int
        self.cu.cuMemAllocHost_v2.argtypes = [C.POINTER(C.c_void_p), C.c_size_t]
        self.cu.cuMemAllocHost_v2.restype = C.c_int
        self.cu.cuMemFreeHost.argtypes = [C.c_void_p]
        self.cu.cuMemFreeHost.restype = C.c_int
        self.cu.cuMemcpyHtoD_v2.argtypes = [C.c_uint64, C.c_void_p, C.c_size_t]
        self.cu.cuMemcpyHtoD_v2.restype = C.c_int
        self.cu.cuMemcpyDtoH_v2.argtypes = [C.c_void_p, C.c_uint64, C.c_size_t]
        self.cu.cuMemcpyDtoH_v2.restype = C.c_int

    def find_p106(self):
        if self.cu.cuInit(0) != 0:
            raise RuntimeError("cuInit failed")
        cnt = C.c_int(0)
        if self.cu.cuDeviceGetCount(C.byref(cnt)) != 0 or cnt.value <= 0:
            raise RuntimeError("No CUDA devices")
        for i in range(cnt.value):
            dev = C.c_int(0)
            if self.cu.cuDeviceGet(C.byref(dev), i) != 0:
                continue
            buf = C.create_string_buffer(128)
            if self.cu.cuDeviceGetName(buf, 128, dev) == 0:
                name = buf.value.decode("utf-8", errors="replace")
                if "P106" in name.upper():
                    return dev.value, name
        raise RuntimeError("P106 CUDA device not found")

    def open_wake_ctx(self):
        dev, name = self.find_p106()
        ctx = C.c_void_p()
        if self.cu.cuCtxCreate_v2(C.byref(ctx), 0, dev) != 0:
            raise RuntimeError("cuCtxCreate_v2 failed")
        return ctx, dev, name

    def close_ctx(self, ctx, dptr=None, host=None):
        if host and host.value:
            self.cu.cuMemFreeHost(host)
        if dptr and dptr.value:
            self.cu.cuMemFree_v2(dptr)
        if ctx and ctx.value:
            self.cu.cuCtxDestroy_v2(ctx)

    def benchmark_64mb(self):
        ctx, dev, name = self.open_wake_ctx()
        size = 64 * 1024 * 1024
        dptr = C.c_uint64(0)
        host = C.c_void_p()
        try:
            if self.cu.cuMemAlloc_v2(C.byref(dptr), size) != 0:
                raise RuntimeError("cuMemAlloc_v2 failed")
            if self.cu.cuMemAllocHost_v2(C.byref(host), size) != 0:
                raise RuntimeError("cuMemAllocHost_v2 failed")
            C.memset(host, 0x5A, size)
            for _ in range(2):
                self.cu.cuMemcpyHtoD_v2(dptr, host, size)
                self.cu.cuMemcpyDtoH_v2(host, dptr, size)
            self.cu.cuCtxSynchronize()
            reps = 10
            t0 = time.perf_counter()
            for _ in range(reps):
                self.cu.cuMemcpyHtoD_v2(dptr, host, size)
            self.cu.cuCtxSynchronize()
            t_h2d = time.perf_counter() - t0
            t0 = time.perf_counter()
            for _ in range(reps):
                self.cu.cuMemcpyDtoH_v2(host, dptr, size)
            self.cu.cuCtxSynchronize()
            t_d2h = time.perf_counter() - t0
            total = float(size) * reps
            return round(total / t_h2d / 1e9, 3), round(total / t_d2h / 1e9, 3)
        finally:
            self.close_ctx(ctx, dptr, host)


# --------------------------------------------------------------- Subcommands --
def cmd_check_binary(path):
    with open(path, "rb") as f:
        data = f.read()
    res = find_patch_site(data)
    print("File       : %s (%d bytes)" % (path, len(data)))
    print("State      : %s" % res["state"])
    print("Matches    : %d" % len(res["matches"]))
    if res["matches"]:
        m = res["matches"][0]
        print("Section    : %s" % m["section"])
        print("Patch Raw  : 0x%X" % m["patch_raw"])
        print("Patch RVA  : 0x%X" % m["patch_rva"])
        if "orig_byte" in m and "patch_byte" in m:
            print("Patch Byte : 0x%02X -> 0x%02X" % (m["orig_byte"], m["patch_byte"]))
        print("Context    : %s" % m["context_hex"])
    return 0 if res["state"] in ("ORIGINAL_SUPPORTED", "ALREADY_PATCHED") else 1


def cmd_status(run_bw=False):
    admin = is_admin()
    ts_ok, _ = check_testsigning()
    pnp_id = find_p106_pnp_id()
    reg_key = find_p106_reg_key()
    sys_path = find_nvlddmkm_path()
    task_q = run_cmd(["schtasks", "/query", "/tn", TASK_NAME])

    print("=== P106-100 Gen2 x16 Status ===")
    print("Admin            : %s" % admin)
    print("Test Signing     : %s" % ("Yes" if ts_ok else "No"))
    print("PnP InstanceId   : %s" % (pnp_id or "Not found"))
    if pnp_id:
        st, prob = get_pnp_status(pnp_id)
        print("PnP Status       : %s (%s)" % (st, prob))
    print("Registry Key     : %s" % (reg_key or "Not found"))
    if reg_key:
        print("Policy Keys      : %s" % read_policy_keys(reg_key))
    print("nvlddmkm.sys     : %s" % (sys_path or "Not found"))
    if sys_path and os.path.isfile(sys_path):
        with open(sys_path, "rb") as f:
            psite = find_patch_site(f.read())
        extra = (" @ raw 0x%X" % psite["patch_raw"]) if "patch_raw" in psite else ""
        print("Driver Patch     : %s%s" % (psite["state"], extra))
    print("Backup Exists    : %s" % os.path.isfile(BACKUP_SYS))
    print("Logon Task       : %s" % ("Installed" if task_q.returncode == 0 else "Not installed"))

    smi = run_cmd(["nvidia-smi", "--query-gpu=name,driver_version,pstate,power.draw,pcie.link.gen.current,pcie.link.gen.max,pcie.link.width.current", "--format=csv,noheader"])
    if smi.returncode == 0:
        print("nvidia-smi       : %s" % smi.stdout.strip())

    if admin:
        s = ByovdSession()
        try:
            if s.open(need_write=False):
                lc = rd_cfg_safe(s, s.loc, s.cap + 0x0C)
                ls = rd_cfg_safe(s, s.loc, s.cap + 0x12)
                l2 = rd_cfg_safe(s, s.loc, s.cap + 0x2C)
                cfg0 = rd_bar0_safe(s, 0x8C040)
                print("Hardware Link    : LNKCAP=0x%08X LNKCAP2=0x%08X LNKSTA=0x%08X (%s x%d) 0x8C040=0x%08X" % (
                    lc, l2, ls, SPD.get(ls & 0xF, "?"), (ls >> 4) & 0x3F, cfg0
                ))
        finally:
            s.close()
    else:
        print("Hardware Link    : (run as Administrator to read BAR0/LNKSTA)")

    if run_bw:
        try:
            h2d, d2h = CudaBench().benchmark_64mb()
            print("CUDA 64MB Pinned : H2D=%.3f GB/s | D2H=%.3f GB/s" % (h2d, d2h))
        except Exception as e:
            print("CUDA 64MB Pinned : failed (%s)" % e)
    return 0


def cmd_kick():
    if not is_admin():
        print("ERROR: Administrator privileges required.")
        return 1
    logs = []

    def log(m):
        line = "[%s] %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), m)
        logs.append(line)
        print(line, flush=True)

    log("=== P106-100 Gen2 x16 one-shot kick ===")
    cuda = CudaBench()
    ctx = None
    s = ByovdSession()
    rc = 0
    try:
        for attempt in range(1, 4):
            try:
                ctx, dev, name = cuda.open_wake_ctx()
                log("CUDA wake context on #%d (%s) [attempt %d/3]" % (dev, name, attempt))
                break
            except Exception as e:
                log("CUDA wake attempt %d/3 failed: %s" % (attempt, e))
                if attempt < 3:
                    time.sleep(2.0)

        if not s.open(need_write=True):
            log("ERROR: Cannot open WinRing0/ThrottleStop or locate 10DE:1C07.")
            return 2

        l2 = rd_cfg_safe(s, s.loc, s.cap + 0x2C)
        ls = rd_cfg_safe(s, s.loc, s.cap + 0x12)
        cfg0 = rd_bar0_safe(s, 0x8C040)
        log("Initial: LNKCAP2=0x%08X LNKSTA=0x%08X (Gen%d x%d) 0x8C040=0x%08X" % (
            l2, ls, ls & 0xF, (ls >> 4) & 0x3F, cfg0
        ))
        if (l2 & 0x6) == 0x6 and (ls & 0xF) >= 2 and ((cfg0 >> 18) & 3) == 1:
            log("SUCCESS: Already at Gen2 x16.")
            return 0

        for off, mask, val, note in LIVE_GROUP:
            old = rd_bar0_safe(s, off)
            nv = ((old & ~mask) | (val & mask)) & 0xFFFFFFFF
            if nv != old:
                rb = wr_bar0_safe(s, off, nv, old)
                log("  BAR0 0x%06X: 0x%08X -> 0x%08X (rb=0x%08X) [%s]" % (off, old, nv, rb, note))

        l2 = rd_cfg_safe(s, s.loc, s.cap + 0x2C)
        if (l2 & 0x6) != 0x6:
            log("Re-latching 0x2241C and 0x8841C after 0x8872C=6...")
            for off, mask, val in ((0x2241C, 0x81, 0x81), (0x8841C, 0x6000, 0x0)):
                old = rd_bar0_safe(s, off)
                nv = ((old & ~mask) | (val & mask)) & 0xFFFFFFFF
                wr_bar0_safe(s, off, nv, old)

        declared = False
        t0 = time.time()
        while time.time() - t0 < 2.0:
            l2 = rd_cfg_safe(s, s.loc, s.cap + 0x2C)
            if (l2 & 0x6) == 0x6:
                declared = True
                break
            time.sleep(0.1)
        if not declared:
            log("ERROR: LNKCAP2 stayed 0x%08X (Gen2 declaration failed)." % l2)
            return 1

        gen2_ok = False
        for rnd in (1, 2):
            if rnd > 1:
                time.sleep(2.5)
                require_alive(s, "before retrain #2")
            for ep, cap in ((s.loc, s.cap), (s.root, s.root_cap)):
                cur = rd_cfg_safe(s, ep, cap + 0x30)
                if (cur & 0xF) != 2:
                    s.pwr(ep[0], ep[1], ep[2], cap + 0x30, (cur & ~0xF) | 2)
            for ep, cap in ((s.root, s.root_cap), (s.loc, s.cap)):
                cur = rd_cfg_safe(s, ep, cap + 0x10)
                s.pwr(ep[0], ep[1], ep[2], cap + 0x10, cur | (1 << 5))
            time.sleep(0.15)
            t0 = time.time()
            while time.time() - t0 < 3.0:
                g_ls = rd_cfg_safe(s, s.loc, s.cap + 0x12)
                r_ls = rd_cfg_safe(s, s.root, s.root_cap + 0x12)
                training = bool((g_ls & (1 << 11)) or (r_ls & (1 << 11)))
                if not training and (g_ls & 0xF) >= 2:
                    gen2_ok = True
                    break
                if not training and (time.time() - t0) >= 0.4:
                    break
                time.sleep(0.1)
            log("Retrain #%d: ok=%s GPU_LNKSTA=0x%08X (Gen%d x%d)" % (
                rnd, gen2_ok, g_ls, g_ls & 0xF, (g_ls >> 4) & 0x3F
            ))
            if gen2_ok:
                break

        if gen2_ok:
            cfg0_after = rd_bar0_safe(s, 0x8C040)
            log("SUCCESS: Locked Gen%d x%d (0x8C040=0x%08X)" % (
                g_ls & 0xF, (g_ls >> 4) & 0x3F, cfg0_after
            ))
            rc = 0
        else:
            log("ERROR: Failed to negotiate Gen2.")
            rc = 1
    except (DeviceLost, UnsafeValue) as e:
        log("ABORTED: %s" % e)
        rc = 3
    except Exception as e:
        log("ERROR: %s: %s" % (type(e).__name__, e))
        rc = 1
    finally:
        s.close()
        if ctx is not None:
            cuda.close_ctx(ctx)
        log("Cleaned up temporary services (%s, %s)." % (SVC_TS, SVC_WR))
        try:
            with open(KICK_LOG, "w", encoding="utf-8") as f:
                f.write("\n".join(logs) + "\n")
        except Exception:
            pass
    return rc


def cmd_install():
    if not is_admin():
        print("ERROR: Run as Administrator.")
        return 1
    ts_ok, _ = check_testsigning()
    if not ts_ok:
        print("ERROR: Windows Test Signing is OFF. Turn off Secure Boot and run:")
        print("  bcdedit /set testsigning on")
        print("Then reboot and run install again.")
        return 1

    pnp_id = find_p106_pnp_id()
    reg_key = find_p106_reg_key()
    sys_path = find_nvlddmkm_path()
    if not pnp_id or not reg_key or not sys_path or not os.path.isfile(sys_path):
        print("ERROR: Could not detect P106-100 (10DE:1C07) or nvlddmkm.sys.")
        return 1

    print("Detected PnP ID : %s" % pnp_id)
    print("Detected RegKey : %s" % reg_key)
    print("Detected Driver : %s" % sys_path)

    with open(sys_path, "rb") as f:
        data = bytearray(f.read())
    psite = find_patch_site(data)
    print("Binary Pattern  : %s" % psite["state"])
    if psite["state"] not in ("ORIGINAL_SUPPORTED", "ALREADY_PATCHED"):
        print("ERROR: Driver binary pattern not supported or ambiguous; refusing to patch.")
        return 1

    os.makedirs(BACKUP_DIR, exist_ok=True)
    if psite["state"] == "ORIGINAL_SUPPORTED":
        if not os.path.isfile(BACKUP_SYS):
            shutil.copyfile(sys_path, BACKUP_SYS)
            print("Saved pristine backup: %s" % BACKUP_SYS)
        data[psite["patch_raw"]] = psite["patch_byte"]
        with open(PATCHED_TMP, "wb") as f:
            f.write(data)
        recalc_pe_checksum(PATCHED_TMP)
        sig = sign_driver(PATCHED_TMP)
        print("Patched 1 byte at 0x%X (0x%02X -> 0x%02X) and signed: %s" % (
            psite["patch_raw"], psite["orig_byte"], psite["patch_byte"], sig
        ))

        write_policy_keys(reg_key)
        print("Wrote Registry policy keys (RMPcieLinkSpeed=1, RmForceEnableGen2=1, RmEnableGen2=1).")

        st, prob = replace_driver_and_reload(pnp_id, PATCHED_TMP, sys_path)
        print("Reloaded P106-100 -> Status=%s Problem=%s" % (st, prob))
        if st != "OK" or prob != "CM_PROB_NONE":
            print("!! Driver failed to load (%s / %s) -> rolling back automatically!" % (st, prob))
            delete_policy_keys(reg_key)
            st2, prob2 = replace_driver_and_reload(pnp_id, BACKUP_SYS, sys_path)
            print("Rollback complete -> Status=%s Problem=%s" % (st2, prob2))
            return 1
    else:
        print("nvlddmkm.sys is already patched; ensuring Registry policy keys...")
        write_policy_keys(reg_key)

    pyw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
    if not os.path.isfile(pyw):
        pyw = sys.executable
    script_path = os.path.abspath(__file__)
    ps = (
        "$act = New-ScheduledTaskAction -Execute '%s' -Argument '\"%s\" kick' -WorkingDirectory '%s'; "
        "$trg = New-ScheduledTaskTrigger -AtLogOn -User \"$env:USERDOMAIN\\$env:USERNAME\"; "
        "$trg.Delay = 'PT5S'; "
        "$pri = New-ScheduledTaskPrincipal -UserId \"$env:USERDOMAIN\\$env:USERNAME\" -LogonType Interactive -RunLevel Highest; "
        "$set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 1); "
        "Register-ScheduledTask -TaskName '%s' -Action $act -Trigger $trg -Principal $pri -Settings $set -Force | Out-Null"
    ) % (
        pyw.replace("'", "''"),
        script_path.replace("'", "''"),
        HERE.replace("'", "''"),
        TASK_NAME,
    )
    p = run_ps(ps)
    if p.returncode != 0:
        print("ERROR: Failed to register logon task: %s" % p.stderr.strip())
        return 1
    print("Registered silent logon task: %s" % TASK_NAME)

    rc = cmd_kick()
    if rc != 0:
        return rc
    return cmd_status(run_bw=True)


def cmd_uninstall():
    if not is_admin():
        print("ERROR: Run as Administrator.")
        return 1
    run_cmd(["schtasks", "/delete", "/tn", TASK_NAME, "/f"])
    print("Removed Scheduled Task (if present): %s" % TASK_NAME)

    reg_key = find_p106_reg_key()
    if reg_key:
        delete_policy_keys(reg_key)
        print("Removed Registry policy keys from %s" % reg_key)

    pnp_id = find_p106_pnp_id()
    sys_path = find_nvlddmkm_path()
    if os.path.isfile(BACKUP_SYS) and sys_path and pnp_id:
        st, prob = replace_driver_and_reload(pnp_id, BACKUP_SYS, sys_path)
        print("Restored original nvlddmkm.sys -> Status=%s Problem=%s" % (st, prob))
    else:
        print("Backup not found or driver path missing; skipped nvlddmkm.sys restore.")
    cleanup_temp_services()
    return 0


def main():
    setup_utf8()
    ap = argparse.ArgumentParser(description="NVIDIA P106-100 PCIe Gen2 x16 Unlocker")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_st = sub.add_parser("status", help="Read-only diagnostics (optional --bw)")
    p_st.add_argument("--bw", action="store_true", help="Run 64MB CUDA pinned bandwidth test")
    sub.add_parser("kick", help="One-shot post-boot Gen2 x16 lock + temp driver cleanup")
    sub.add_parser("install", help="Backup, patch 1 byte + sign nvlddmkm.sys, set policy keys, register logon task")
    sub.add_parser("uninstall", help="Remove logon task, policy keys, and restore original nvlddmkm.sys")
    p_cb = sub.add_parser("check-binary", help="Read-only check of nvlddmkm.sys patch pattern")
    p_cb.add_argument("path", help="Path to nvlddmkm.sys")
    a = ap.parse_args()

    if a.cmd == "status":
        return cmd_status(run_bw=a.bw)
    if a.cmd == "kick":
        return cmd_kick()
    if a.cmd == "install":
        return cmd_install()
    if a.cmd == "uninstall":
        return cmd_uninstall()
    if a.cmd == "check-binary":
        return cmd_check_binary(a.path)
    return 1


if __name__ == "__main__":
    sys.exit(main())
