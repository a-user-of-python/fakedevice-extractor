#!/usr/bin/env python3
"""Firmware/filesystem analysis tools for FakeDevice Extractor v2.5.

Scoped to the DFU-on-plug issue: USB/Tristar/charging drivers, boot
sequence, firmware components, and where they live. Pure-python parsers
(IMG4 ASN.1, IPSW zip + BuildManifest, Mach-O kernelcache __PRELINK_INFO)
so nothing needs installing. Analysis/extraction only: this module never
patches or flashes firmware.
"""
import hashlib, io, plistlib, re, struct, zipfile
from pathlib import Path

# ------------------------------------------------------------------- IMG4 ---
def _der_read(data, off):
    """Read one DER TLV at off -> (tag, content_start, content_len, next_off).
    Handles constructed/context tags as single-byte (enough for IMG4)."""
    if off >= len(data):
        raise ValueError("DER: truncated tag")
    tag = data[off]; off += 1
    if off >= len(data):
        raise ValueError("DER: truncated length")
    first = data[off]; off += 1
    if first & 0x80:
        n = first & 0x7f
        if n == 0 or n > 4 or off + n > len(data):
            raise ValueError("DER: bad long length")
        length = int.from_bytes(data[off:off + n], "big"); off += n
    else:
        length = first
    if off + length > len(data):
        raise ValueError("DER: content overruns buffer")
    return tag, off, length, off + length

def _der_children(data, start, length):
    out, off, end = [], start, start + length
    while off < end:
        tag, cs, cl, nxt = _der_read(data, off)
        out.append((tag, cs, cl))
        off = nxt
    return out

def parse_img4(data):
    """Parse an IMG4 container -> dict or None if not IMG4.
    Returns {type:'IMG4', payload_type:'krnl'/'dtre'/..., description,
    payload_offset, payload_size, has_kbag, manifest_tags:[...]}."""
    try:
        tag, cs, cl, _ = _der_read(data, 0)
        if tag != 0x30:
            return None
        kids = _der_children(data, cs, cl)
        if not kids or data[kids[0][1]:kids[0][1] + kids[0][2]] != b"IMG4":
            return None
        info = {"type": "IMG4", "payload_type": None, "description": "",
                "payload_offset": None, "payload_size": None,
                "has_kbag": False, "manifest_tags": []}
        for tag, s, l in kids[1:]:
            if tag != 0x30:
                continue
            sub = _der_children(data, s, l)
            if not sub:
                continue
            name = data[sub[0][1]:sub[0][1] + sub[0][2]].decode("ascii", "replace")
            if name == "IM4P" and len(sub) >= 4:
                info["payload_type"] = data[sub[1][1]:sub[1][1] + sub[1][2]].decode("ascii", "replace")
                info["description"] = data[sub[2][1]:sub[2][1] + sub[2][2]].decode("ascii", "replace")
                # payload is the OCTET STRING (tag 0x04)
                for t2, s2, l2 in sub[3:]:
                    if t2 == 0x04:
                        info["payload_offset"], info["payload_size"] = s2, l2
                    elif t2 == 0x30:
                        info["has_kbag"] = True
            elif name == "IM4M":
                info["manifest_tags"] = _img4m_tags(data, sub)
            elif name == "IM4R":
                info["has_restore_info"] = True
        return info
    except (ValueError, IndexError):
        return None

def _img4m_tags(data, sub):
    """Best-effort: collect 4-char IA5 strings inside the IM4M manifest
    (MANB/MANP/CHIP/BORD/ECID/SEPO/... property tags)."""
    tags = []
    def walk(start, length, depth=0):
        if depth > 6:
            return
        try:
            for tag, s, l in _der_children(data, start, length):
                if tag == 0x16 and l == 4:  # IA5String
                    t = data[s:s + 4].decode("ascii", "replace")
                    if t.isupper() or t in ("MANB", "MANP"):
                        tags.append(t)
                elif tag & 0x20:  # constructed
                    walk(s, l, depth + 1)
        except ValueError:
            pass
    for tag, s, l in sub[1:]:
        if tag & 0x20:
            walk(s, l)
    return tags

def img4_payload(data):
    info = parse_img4(data)
    if not info or info["payload_offset"] is None:
        return None, info
    o, n = info["payload_offset"], info["payload_size"]
    return data[o:o + n], info

# ------------------------------------------------------------- Mach-O / KC ---
MH_MAGIC_64 = 0xfeedfacf
LC_SEGMENT_64 = 0x19

def parse_macho64(data):
    """Minimal Mach-O 64 header + segment/section map. None if not Mach-O."""
    if len(data) < 32 or struct.unpack_from("<I", data, 0)[0] != MH_MAGIC_64:
        return None
    (magic, cputype, cpusub, filetype, ncmds, sizeofcmds, flags,
     reserved) = struct.unpack_from("<IiiIIIII", data, 0)
    segments, sections = [], []
    off = 32
    for _ in range(ncmds):
        if off + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmdsize < 8:
            break
        if cmd == LC_SEGMENT_64 and off + 72 <= len(data):
            segname = data[off + 8:off + 24].split(b"\0")[0].decode("ascii", "replace")
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", data, off + 24)
            nsects = struct.unpack_from("<I", data, off + 64)[0]
            segments.append({"name": segname, "vmaddr": vmaddr, "vmsize": vmsize,
                             "fileoff": fileoff, "filesize": filesize})
            soff = off + 72
            for _ in range(nsects):
                if soff + 80 > len(data):
                    break
                sectname = data[soff:soff + 16].split(b"\0")[0].decode("ascii", "replace")
                seg = data[soff + 16:soff + 32].split(b"\0")[0].decode("ascii", "replace")
                addr, size = struct.unpack_from("<QQ", data, soff + 32)
                offset = struct.unpack_from("<I", data, soff + 48)[0]
                sections.append({"sectname": sectname, "segname": seg,
                                 "addr": addr, "size": size, "offset": offset})
                soff += 80
        off += cmdsize
    return {"cputype": cputype, "filetype": filetype, "ncmds": ncmds,
            "segments": segments, "sections": sections}

def vmaddr_to_offset(macho, addr):
    for seg in macho["segments"]:
        if seg["vmaddr"] <= addr < seg["vmaddr"] + seg["filesize"]:
            return seg["fileoff"] + (addr - seg["vmaddr"])
    return None

BUNDLE_RE = re.compile(rb"com\.apple\.(?:driver|iokit|kernel|security|"
                       rb"Apple[A-Za-z]+)[A-Za-z0-9_.\-]*")

def kernelcache_kexts(data):
    """List kexts in a kernelcache payload.
    Preferred: __PRELINK_INFO plist (_PrelinkInfoDictionary) with bundle id,
    version, load address and size. Fallback: bundle-id string scan.
    Returns [{bundle_id, version, addr, size, source}]."""
    macho = parse_macho64(data)
    kexts = []
    if macho:
        for sec in macho["sections"]:
            if sec["sectname"] == "__info" and sec["segname"] == "__PRELINK_INFO":
                raw = data[sec["offset"]:sec["offset"] + sec["size"]].rstrip(b"\0")
                try:
                    plist = plistlib.loads(raw)
                except Exception:
                    plist = None
                entries = []
                if isinstance(plist, dict):
                    entries = plist.get("_PrelinkInfoDictionary", []) or []
                for e in entries:
                    if not isinstance(e, dict):
                        continue
                    bid = e.get("CFBundleIdentifier", "")
                    if not bid:
                        continue
                    kexts.append({
                        "bundle_id": bid,
                        "version": e.get("CFBundleVersion", ""),
                        "addr": e.get("_PrelinkExecutableLoadAddr"),
                        "size": e.get("_PrelinkExecutableSize"),
                        "source": "prelink-info"})
                if kexts:
                    return sorted(kexts, key=lambda k: k["bundle_id"])
    seen = {}
    for m in BUNDLE_RE.finditer(data):
        bid = m.group(0).decode("ascii", "replace").rstrip(".")
        seen.setdefault(bid, {"bundle_id": bid, "version": "", "addr": None,
                              "size": None, "source": "string-scan"})
    return sorted(seen.values(), key=lambda k: k["bundle_id"])

def extract_kext(data, bundle_id):
    """Extract one kext's executable bytes from a kernelcache via its
    prelink load address/size. None if not locatable (string-scan only)."""
    macho = parse_macho64(data)
    if not macho:
        return None
    for k in kernelcache_kexts(data):
        if k["bundle_id"] == bundle_id and k["addr"] and k["size"]:
            off = vmaddr_to_offset(macho, k["addr"])
            if off is not None:
                return data[off:off + k["size"]]
    return None

USB_DRIVER_HINTS = ("usb", "tristar", "accessory", "lightning", "charging",
                    "dock", "hid", "iohid", "appleusb", "usbmux", "tigris",
                    "battery", "power", "smc", "aop")

def usb_relevant(bundle_id):
    b = bundle_id.lower()
    return any(h in b for h in USB_DRIVER_HINTS)

def parse_kextstat(text):
    """Parse `kextstat` / `kmutil showloaded` style output lines."""
    out = []
    for line in (text or "").splitlines():
        m = re.search(r"(com\.apple\.[A-Za-z0-9_.\-]+)\s*\(([^)]*)\)", line)
        if m:
            out.append({"bundle_id": m.group(1), "version": m.group(2).strip()})
            continue
        m = re.search(r"(com\.apple\.[A-Za-z0-9_.\-]+)", line)
        if m:
            out.append({"bundle_id": m.group(1), "version": ""})
    # de-dupe keep first (with version if any)
    seen = {}
    for k in out:
        if k["bundle_id"] not in seen or (k["version"] and not seen[k["bundle_id"]]["version"]):
            seen[k["bundle_id"]] = k
    return sorted(seen.values(), key=lambda k: k["bundle_id"])

def compare_kexts(device, ipsw):
    """Diff device-loaded vs IPSW kernelcache kexts. Pure."""
    d = {k["bundle_id"]: k for k in device}
    i = {k["bundle_id"]: k for k in ipsw}
    return {
        "only_device": sorted(set(d) - set(i)),
        "only_ipsw": sorted(set(i) - set(d)),
        "version_mismatch": sorted(
            b for b in set(d) & set(i)
            if d[b].get("version") and i[b].get("version")
            and d[b]["version"] != i[b]["version"]),
        "usb_relevant_device": sorted(b for b in d if usb_relevant(b)),
        "usb_relevant_missing_on_device": sorted(
            b for b in i if usb_relevant(b) and b not in d),
    }

# ------------------------------------------------------------------- IPSW ---
COMPONENT_RULES = [
    ("kernelcache", re.compile(r"kernelcache", re.I)),
    ("devicetree", re.compile(r"DeviceTree.*\.im4p$", re.I)),
    ("iboot", re.compile(r"(iBoot|iBEC|iBSS).*\.im4p$", re.I)),
    ("llb", re.compile(r"LLB.*\.im4p$", re.I)),
    ("sep", re.compile(r"sep-firmware.*\.im4p$", re.I)),
    ("baseband", re.compile(r"\.bbfw$|baseband", re.I)),
    ("ramdisk", re.compile(r"(RestoreRamDisk|UpdateRamDisk|ramdisk).*\.dmg$", re.I)),
    ("trustcache", re.compile(r"trustcache.*\.im4p$", re.I)),
    ("apfs-volume", re.compile(r"\.dmg$", re.I)),
    ("buildmanifest", re.compile(r"BuildManifest\.plist$", re.I)),
    ("restore-plist", re.compile(r"Restore\.plist$", re.I)),
]

def classify_component(name):
    base = name.rsplit("/", 1)[-1]
    for kind, rx in COMPONENT_RULES:
        if rx.search(base):
            return kind
    return "other"

def ipsw_inventory(path):
    """Inventory an IPSW zip: entries classified + BuildManifest facts.
    Returns {entries:[{name,kind,size}], manifest:{...}}."""
    entries, manifest = [], {}
    with zipfile.ZipFile(path) as z:
        for info in z.infolist():
            if info.is_dir():
                continue
            entries.append({"name": info.filename,
                            "kind": classify_component(info.filename),
                            "size": info.file_size})
            if info.filename.endswith("BuildManifest.plist"):
                try:
                    if info.file_size > 10 * 1024 * 1024 or _zip_is_symlink(info):
                        raise ValueError("BuildManifest too large / symlink")
                    bm = plistlib.loads(z.read(info.filename))
                    manifest = {
                        "product_version": bm.get("ProductVersion", ""),
                        "product_build": bm.get("ProductBuildVersion", ""),
                        "supported_product_types": bm.get("SupportedProductTypes", []),
                        "build_identities": len(bm.get("BuildIdentities", [])),
                    }
                    # component paths from first identity for this device
                    comps = {}
                    for ident in bm.get("BuildIdentities", []):
                        for cname, c in (ident.get("Manifest", {}) or {}).items():
                            p = ((c.get("Info", {}) or {}).get("Path", "")
                                 if isinstance(c, dict) else "")
                            if p:
                                comps.setdefault(cname, p)
                    manifest["manifest_components"] = comps
                except Exception as e:
                    manifest = {"error": f"BuildManifest parse failed: {e}"}
    return {"entries": sorted(entries, key=lambda e: e["name"]),
            "manifest": manifest}

MAX_EXTRACT_BYTES = 1024 * 1024 * 1024  # per extracted component

def _zip_is_symlink(info):
    mode = (info.external_attr >> 16) & 0o170000
    return mode == 0o120000

def ipsw_extract(path, names, dest_dir, max_bytes=MAX_EXTRACT_BYTES):
    """Extract named entries, return [{name,path,size,sha256,img4}].

    Hardened: per-file size cap (streamed, partial deleted on breach),
    zip symlink entries refused, symlinked destination dir/file never
    followed, duplicate basenames disambiguated (x.im4p, x-2.im4p)
    instead of silently overwriting."""
    dest = Path(dest_dir)
    if dest.is_symlink():
        return [{"name": n, "error": "destination is a symlink; refusing"}
                for n in names]
    dest.mkdir(parents=True, exist_ok=True)
    out, used = [], set()
    with zipfile.ZipFile(path) as z:
        by_name = {}
        for info in z.infolist():
            by_name.setdefault(info.filename, []).append(info)
        for name in names:
            infos = by_name.get(name)
            if not infos:
                out.append({"name": name, "error": "not in IPSW"})
                continue
            for info in infos:
                if info.is_dir():
                    out.append({"name": name, "error": "directory entry"})
                    continue
                if _zip_is_symlink(info):
                    out.append({"name": name,
                                "error": "symlink entry refused"})
                    continue
                if info.file_size > max_bytes:
                    out.append({"name": name,
                                "error": f"entry is {info.file_size} bytes, "
                                         f"over {max_bytes}-byte cap"})
                    continue
                base = Path(name.replace("\\", "/")).name or "component"
                stem, suffix = Path(base).stem, Path(base).suffix
                target, n = dest / base, 1
                while (str(target) in used or target.is_symlink()
                       or target.exists()):
                    n += 1
                    target = dest / f"{stem}-{n}{suffix}"
                used.add(str(target))
                h, size, head = hashlib.sha256(), 0, b""
                try:
                    with z.open(info) as src, open(target, "xb") as fh:
                        while True:
                            chunk = src.read(1 << 16)
                            if not chunk:
                                break
                            size += len(chunk)
                            if size > max_bytes:
                                raise ValueError(
                                    f"entry exceeds {max_bytes}-byte cap")
                            if len(head) < (1 << 20):
                                head += chunk[: (1 << 20) - len(head)]
                            h.update(chunk)
                            fh.write(chunk)
                except Exception as e:
                    target.unlink(missing_ok=True)
                    out.append({"name": name, "error": str(e)})
                    continue
                out.append({"name": name, "path": str(target),
                            "size": size, "sha256": h.hexdigest(),
                            "img4": parse_img4(head) if name.endswith(
                                (".im4p", ".img4"))
                            or "kernelcache" in name else None})
    return out

def kernelcache_from_ipsw(path):
    """Return (entry_name, payload_bytes, img4_info) for the kernelcache.
    Payload is unwrapped from IMG4 if wrapped. Note: payload may still be
    compressed (lzss/bvx2) on some builds - caller checks Mach-O magic."""
    inv = ipsw_inventory(path)
    names = [e["name"] for e in inv["entries"] if e["kind"] == "kernelcache"]
    if not names:
        return None, None, None
    with zipfile.ZipFile(path) as z:
        info = z.getinfo(names[0])
        if _zip_is_symlink(info) or info.file_size > MAX_EXTRACT_BYTES:
            return names[0], None, None
        raw = z.read(names[0])
    payload, info = img4_payload(raw)
    return names[0], (payload if payload is not None else raw), info

# ---------------------------------------------------------------- bootmon ---
BOOT_STAGES = [
    ("iboot", re.compile(r"\biboot\b|bootrom|secure boot", re.I)),
    ("kernel-start", re.compile(r"kernel.*(start|boot)|darwin kernel|mach bootstrap", re.I)),
    ("kext-load", re.compile(r"kext|prelink|driver.*load", re.I)),
    ("usb-init", re.compile(r"appleusb|usb.*(init|controller|phy)|dwc|synopsys", re.I)),
    ("tristar-accessory", re.compile(r"tristar|accessory|lightning|mfi|dock", re.I)),
    ("charging", re.compile(r"charging|tigris|battery.*(charge|present)", re.I)),
    ("sep", re.compile(r"\bsep\b|secure enclave", re.I)),
    ("baseband", re.compile(r"baseband|modem.*(boot|ready)", re.I)),
    ("launchd", re.compile(r"launchd|system.*boot.*complete|boot.*complete", re.I)),
    ("springboard", re.compile(r"springboard|backboardd", re.I)),
    ("panic", re.compile(r"panic|watchdog.*(timeout|reset)|kernel trap", re.I)),
    ("dfu-recovery", re.compile(r"\bdfu\b|recovery mode|restore mode", re.I)),
]
FAIL_RE = re.compile(r"fail|error|fault|timeout|not present|no such|"
                     r"unable|denied|reset|disconnect", re.I)
TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?|"
                   r"\[\s*\d+\.\d+\]|\d{2}:\d{2}:\d{2}(?:\.\d+)?)")

def boot_timeline(text):
    """Parse boot log text into stage events with ok/fail flags. Pure."""
    events = []
    for line in (text or "").splitlines():
        for stage, rx in BOOT_STAGES:
            if rx.search(line):
                ts = TS_RE.search(line.strip())
                events.append({"stage": stage,
                               "time": ts.group(1) if ts else "",
                               "failed": bool(FAIL_RE.search(line)),
                               "line": line.strip()[:300]})
                break
    return events

def boot_timeline_summary(events):
    stages = {}
    for e in events:
        s = stages.setdefault(e["stage"], {"count": 0, "failures": 0,
                                           "first_time": e["time"]})
        s["count"] += 1
        s["failures"] += 1 if e["failed"] else 0
    notes = []
    for stage in ("usb-init", "tristar-accessory", "charging"):
        s = stages.get(stage)
        if s is None:
            notes.append(f"{stage}: NO log lines - driver may not have "
                         "initialized (or logging was off)")
        elif s["failures"]:
            notes.append(f"{stage}: {s['failures']} failure line(s) - "
                         "inspect timeline; points at Lightning path")
        else:
            notes.append(f"{stage}: initialized, no failure lines")
    if stages.get("panic"):
        notes.append("panic/watchdog lines present - read them first")
    if stages.get("dfu-recovery"):
        notes.append("DFU/recovery mentioned in log - note what preceded it")
    return {"stages": stages, "notes": notes}

def compare_boot_logs(a_text, b_text):
    a = boot_timeline_summary(boot_timeline(a_text))
    b = boot_timeline_summary(boot_timeline(b_text))
    stages = sorted(set(a["stages"]) | set(b["stages"]))
    rows = []
    for s in stages:
        rows.append({"stage": s,
                     "a_failures": a["stages"].get(s, {}).get("failures", 0),
                     "b_failures": b["stages"].get(s, {}).get("failures", 0),
                     "a_present": s in a["stages"], "b_present": s in b["stages"]})
    return rows

# ---------------------------------------------------------- firmware paths ---
# Where the DFU-on-plug-relevant pieces live. Device paths are checked
# read-only over SSH; IPSW hints say where the stock copy comes from.
FIRMWARE_PATHS = [
    {"what": "USB/Tristar/accessory drivers (in kernelcache prelink)",
     "device": "(kernelcache - see drivers mode)",
     "ipsw": "kernelcache.release.iphone9.* (IMG4 'krnl')"},
    {"what": "DeviceTree (hardware description incl. USB/Tristar nodes)",
     "device": "(firmware - see firmware-extract)",
     "ipsw": "Firmware/all_flash/DeviceTree.*.im4p (IMG4 'dtre')"},
    {"what": "iBoot (decides DFU/recovery vs normal boot)",
     "device": "(firmware; version in NVRAM/ioreg)",
     "ipsw": "Firmware/all_flash/iBoot.*.im4p"},
    {"what": "SEP firmware", "device": "(firmware)",
     "ipsw": "Firmware/all_flash/sep-firmware.*.im4p"},
    {"what": "Baseband firmware", "device": "(firmware)",
     "ipsw": "Firmware/*.bbfw"},
    {"what": "Accessory/charging daemons + plists",
     "device": "/System/Library/LaunchDaemons",
     "ipsw": "inside APFS system volume .dmg"},
    {"what": "IOKit driver personalities (system)",
     "device": "/System/Library/Extensions",
     "ipsw": "inside APFS system volume .dmg"},
    {"what": "Dopamine bootstrap (ACTIVE - protected, read-only checks)",
     "device": "/var/jb", "ipsw": "not in IPSW - jailbreak"},
    {"what": "Dopamine preboot bootstrap (protected)",
     "device": "/private/preboot", "ipsw": "not in IPSW - jailbreak"},
    {"what": "Panic/crash logs", "device": "/private/var/mobile/Library/Logs/CrashReporter",
     "ipsw": "n/a - generated on device"},
    {"what": "System log archive", "device": "/private/var/db/diagnostics",
     "ipsw": "n/a - generated on device"},
    {"what": "NVRAM (auto-boot/boot-args - the prime software suspect)",
     "device": "nvram -p (see nvram mode)", "ipsw": "n/a - per-device"},
    {"what": "Trust cache", "device": "(firmware)",
     "ipsw": "Firmware/*.trustcache.im4p / in kernelcache"},
]

def path_check_command():
    """One read-only SSH command reporting exists/perms/size/hash per path."""
    parts = []
    for p in FIRMWARE_PATHS:
        d = p["device"]
        if d.startswith("/"):
            parts.append(
                f"echo \"== {d}\"; ls -ld {d} 2>&1; "
                f"if [ -f {d} ]; then shasum -a 256 {d} 2>/dev/null || "
                f"sha256sum {d} 2>/dev/null; fi; "
                f"if [ -d {d} ]; then ls {d} 2>/dev/null | head -20; fi")
    return "; ".join(parts)

def parse_path_checks(text):
    """Parse path_check_command output into {path: {exists, perms, sha256}}."""
    out, current = {}, None
    for line in (text or "").splitlines():
        line = line.rstrip()
        if line.startswith("== "):
            current = line[3:].strip()
            out[current] = {"exists": False, "perms": "", "sha256": ""}
            continue
        if current is None:
            continue
        if "No such file" in line:
            out[current]["exists"] = False
        elif re.match(r"^[dl\-][rwx\-]{9}", line):
            out[current]["exists"] = True
            out[current]["perms"] = line.split()[0]
        m = re.match(r"^([0-9a-f]{64})\s", line)
        if m:
            out[current]["sha256"] = m.group(1)
            out[current]["exists"] = True
    return out

# --------------------------------------------------------- patch analysis ---
PATCH_MARKERS = [
    ("palera1n marker file", "/.installed_palera1n"),
    ("Dopamine marker", "/var/jb/.installed_dopamine"),
    ("ElleKit (Dopamine tweak injection)", "/var/jb/usr/lib/ellekit.dylib"),
]

def patch_analysis(nvram, jb_listing, kernelcache_strings=""):
    """Known-safe patch PLAN only. Pure. Never proposes flashing patched
    firmware: hand-patched kernelcache/iBoot images are how phones brick,
    and checkm8/palera1n already apply their kernel patches at boot."""
    plan = []
    ab = (nvram or {}).get("auto-boot", "").lower()
    ba = (nvram or {}).get("boot-args", "")
    if ab == "false":
        plan.append({"patch": "NVRAM auto-boot=false -> true",
                     "why": "prime suspect for DFU-on-plug; iBoot waits for host",
                     "risk": "low - standard variable, reversible",
                     "how": "nvram mode --write (typed confirmation, read-back)"})
    if ba:
        plan.append({"patch": f"NVRAM boot-args clear ({ba!r})",
                     "why": "stray boot-args can break normal boot/USB init",
                     "risk": "low - reversible, value logged first",
                     "how": "nvram mode --write"})
    if not plan:
        plan.append({"patch": "no NVRAM patch needed",
                     "why": "auto-boot/boot-args already clean",
                     "risk": "none", "how": "n/a"})
    for name, path in PATCH_MARKERS:
        present = path.split("/")[-1] in (jb_listing or "")
        plan.append({"patch": f"state check: {name}",
                     "why": f"{path} {'present' if present else 'absent'} - "
                            "tells us which jailbreak patched the kernel",
                     "risk": "none - read-only",
                     "how": "diagnose jb-state section"})
    if kernelcache_strings:
        for marker in ("palera1n", "checkra1n", "PongoOS"):
            if marker.lower() in kernelcache_strings.lower():
                plan.append({"patch": f"kernelcache contains '{marker}' string",
                             "why": "unexpected in a stock IPSW kernelcache - "
                                    "verify IPSW source",
                             "risk": "none - analysis only", "how": "drivers mode"})
    plan.append({"patch": "REFUSED: hand-patched kernelcache/iBoot flashing",
                 "why": "untested images risk bricking; IMG4 signatures + "
                        "SEP/baseband pairing make DIY firmware unsafe, and "
                        "palera1n/checkm8 already patch the kernel in memory "
                        "at boot - nothing on NAND needs patching for this issue",
                 "risk": "brick", "how": "not offered by this tool"})
    plan.append({"patch": "REFUSED: Tristar register/firmware writes",
                 "why": "610A3B is fixed-function, no flashable firmware, "
                        "undocumented I2C map",
                 "risk": "mux/charging misconfiguration, zero repair value",
                 "how": "not offered - see tristar mode"})
    return plan
