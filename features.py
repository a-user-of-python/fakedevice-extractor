#!/usr/bin/env python3
"""FakeDevice Extractor v2.5 extra features. Read-only first; every write
is confirmation-gated in the caller and passes safety.guard() via dfu_fix.run.
Pure parsers/plans are unit-tested; execution uses injected runner."""
import json, re, zipfile
from pathlib import Path

# ------------------------------------------------------------ pure helpers
def parse_battery(text):
    """AppleSmartBattery ioreg text -> dict of interesting fields."""
    out = {}
    for key in ("CycleCount", "DesignCapacity", "MaxCapacity",
                "CurrentCapacity", "Voltage", "InstantAmperage",
                "Temperature", "IsCharging", "FullyCharged",
                "AppleRawMaxCapacity", "AppleRawCurrentCapacity"):
        m = re.search(rf'"{key}"\s*=\s*(-?\d+|Yes|No)', text or "")
        if m:
            out[key] = m.group(1)
    try:
        design = int(out.get("DesignCapacity", 0))
        raw_max = int(out.get("AppleRawMaxCapacity", out.get("MaxCapacity", 0)))
        if design and raw_max:
            out["HealthPercent"] = round(100.0 * raw_max / design, 1)
    except (TypeError, ValueError):
        pass
    if "Temperature" in out:
        try:
            out["TemperatureC"] = round(int(out["Temperature"]) / 100.0, 1)
        except ValueError:
            pass
    return out

def parse_storage(text):
    """df -h output -> list of {filesystem,size,used,avail,capacity,mount}."""
    rows = []
    for line in (text or "").splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 6 and parts[4].endswith("%"):
            rows.append({"filesystem": parts[0], "size": parts[1],
                         "used": parts[2], "avail": parts[3],
                         "capacity": parts[4], "mount": " ".join(parts[5:])})
    return rows

def parse_packages(text):
    """dpkg -l output -> [{name,version,description}] (installed only)."""
    pkgs = []
    for line in (text or "").splitlines():
        m = re.match(r"^ii\s+(\S+)\s+(\S+)\s+\S+\s+(.*)$", line)
        if m:
            pkgs.append({"name": m.group(1), "version": m.group(2),
                         "description": m.group(3).strip()})
    return pkgs

def tweak_conflicts(tweak_names, package_names=()):
    """Heuristic conflict checker: known-bad combos + duplicate injectors."""
    names = [t.lower() for t in tweak_names]
    issues = []
    injectors = [n for n in names if any(k in n for k in
                 ("ellekit", "substrate", "substitute", "libhooker"))]
    if len(injectors) > 1:
        issues.append(f"Multiple tweak injectors present: {injectors} - "
                      "keep only the one your jailbreak ships (Dopamine: ElleKit).")
    for a, b, why in [
        ("springtomize", "snowboard", "both theme SpringBoard heavily"),
        (" Cylinder".strip().lower(), "barrel", "both animate icon pages"),
        ("callbar", "calldismiss", "both replace the call UI"),
    ]:
        if any(a in n for n in names) and any(b in n for n in names):
            issues.append(f"{a} + {b}: {why} - disable one and retest.")
    seen = {}
    for n in names:
        base = re.sub(r"[^a-z0-9]", "", n)
        if base in seen and seen[base] != n:
            issues.append(f"Possible duplicate tweak: {seen[base]} / {n}")
        seen[base] = n
    if not issues:
        issues.append("No known conflicts found (heuristic only - a tweak "
                      "can still misbehave; safe mode is the real test).")
    return issues

def parse_ipsw_me(data, identifier=""):
    """ipsw.me API JSON (device endpoint) -> signed firmwares list."""
    out = []
    firmwares = []
    if isinstance(data, dict):
        firmwares = data.get("firmwares") or []
    for fw in firmwares:
        if not isinstance(fw, dict):
            continue
        out.append({"version": fw.get("version"), "build": fw.get("buildid"),
                    "signed": bool(fw.get("signed")),
                    "url": fw.get("url"), "size": fw.get("filesize"),
                    "sha1": fw.get("sha1sum")})
    return {"identifier": identifier,
            "signed": [f for f in out if f["signed"]],
            "all": out}

def shsh_guidance(identifier="this device"):
    return [
        f"SHSH blobs for {identifier}: checkm8 devices can always restore "
        "signed firmware, and palera1n jailbreaks any iOS 15+ - blobs matter "
        "mainly for downgrading to unsigned versions with futurerestore.",
        "Save blobs while a version is signed: use blobsaver (Mac app) or "
        "tsschecker with your ECID (Finder: click the serial number until "
        "ECID shows, or ideviceinfo; palera1n -I only applies to checkm8 "
        "A8-A11, never A12/A13). Save for every signed version, keep the "
        ".shsh2 files backed up in two places. On A12/A13 blobs do not "
        "enable an unsigned downgrade (no BootROM exploit, SEP/Cryptex).",
        "This tool does not fake or generate blobs - only Apple TSS can "
        "issue them, and only while the version is signed.",
    ]

def dashboard(info, battery, storage, jb_state):
    lines = ["=== DEVICE DASHBOARD ==="]
    for k in ("ProductType", "ProductVersion", "BuildVersion", "Model"):
        if info.get(k):
            lines.append(f"{k}: {info[k]}")
    lines.append(f"Jailbreak: {jb_state}")
    if battery:
        lines.append(f"Battery: health {battery.get('HealthPercent','?')}%  "
                     f"cycles {battery.get('CycleCount','?')}  "
                     f"charge {battery.get('CurrentCapacity','?')}%  "
                     f"temp {battery.get('TemperatureC','?')}C  "
                     f"charging {battery.get('IsCharging','?')}")
    for row in storage:
        if row["mount"] in ("/", "/private/var", "/var"):
            lines.append(f"Storage {row['mount']}: {row['used']}/{row['size']} "
                         f"({row['capacity']}), {row['avail']} free")
    return lines

# ------------------------------------------------------------- SSH feature
# command sets (read-only). Execution happens in fakedevice_extractor via
# dfu_fix.ssh_cmd so every command is safety-guarded + logged.
SSH_FEATURES = {
    "battery": "ioreg -r -c AppleSmartBattery 2>/dev/null",
    "storage": "df -h; echo ---; du -sh /private/var/mobile/* 2>/dev/null | sort -h | tail -20",
    "packages": "dpkg -l 2>/dev/null || /var/jb/usr/bin/dpkg -l 2>/dev/null",
    "tweaks": "ls /var/jb/Library/MobileSubstrate/DynamicLibraries/ 2>/dev/null; "
              "ls /var/jb/Library/LaunchDaemons/ 2>/dev/null",
    "backup-list": "ls /private/var/mobile/Library/Preferences/ 2>/dev/null | head -100; "
                   "ls /var/jb/Library/Preferences/ 2>/dev/null | head -100",
}
BACKUP_PATHS = ["/private/var/mobile/Library/Preferences",
                "/var/jb/Library/Preferences"]  # read-only copies FROM device

def export_report_zip(report_dir, dest_zip):
    """Zip a report folder locally. Returns file count. Symlink-safe:
    symlinked files/dirs are never followed (a link inside a report
    must not pull outside files into the export), and the destination
    zip itself is excluded if it lives inside the report dir."""
    report_dir, dest_zip = Path(report_dir), Path(dest_zip)
    if report_dir.is_symlink() or not report_dir.is_dir():
        raise ValueError(f"report dir is not a real directory: {report_dir}")
    root = report_dir.resolve()
    dest_resolved = dest_zip.resolve() if dest_zip.parent.exists() else None
    count = 0
    with zipfile.ZipFile(dest_zip, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(report_dir.rglob("*")):
            if p.is_symlink() or not p.is_file():
                continue
            # Any symlinked path component between root and file: skip.
            rel = p.relative_to(report_dir)
            if any((report_dir / Path(*rel.parts[:i])).is_symlink()
                   for i in range(1, len(rel.parts))):
                continue
            try:
                if not p.resolve().is_relative_to(root):
                    continue
            except (OSError, RuntimeError):
                continue
            if dest_resolved is not None and p.resolve() == dest_resolved:
                continue
            z.write(p, Path(report_dir.name) / rel)
            count += 1
    return count

def fs_list_command(path):
    """Read-only remote listing; path is single-quote escaped."""
    safe = "'" + str(path).replace("'", "'\\''") + "'"
    return f"ls -la {safe} 2>&1 | head -200"

def fs_download_plan(remote_path, local_dir):
    return ["scp FROM device (read-only): "
            f"root@127.0.0.1:{remote_path} -> {local_dir}",
            "protected paths may be READ (backup) but never written"]
