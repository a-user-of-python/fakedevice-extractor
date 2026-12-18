#!/usr/bin/env python3
"""APFS / GPT partition manager for a jailbroken iOS/iPadOS device.

PLANS ONLY. Nothing in this module runs a command except
execute_plan(), and that only through an injected runner, only for a
plan marked executable, only after the owner-code gate + exact typed
confirmation + backup acknowledgement + battery/plugged check, and
only if every command passes the injected guard (safety.guard by
default). Dry-run is the default everywhere: building a plan performs
zero writes and zero device contact.

What actually exists on a jailbroken iOS device (researched
2026-12-18, honest limits - do not "fix" these into fake commands):

- There is NO diskutil on stock iOS/iPadOS. diskutil (incl.
  `diskutil apfs list/deleteVolume/resizeContainer`) is a macOS
  tool. Some SSH ramdisks bundle extra tools, so inventory probes
  for it, but a plan may only use it if inventory proved it present
  in that environment.
- /System/Library/Filesystems/apfs.fs/apfs.util exists on iOS but
  is an extremely limited internal utility; it is not a supported
  volume/container manager and no plan here uses it to mutate.
- mount_apfs / mount / df / ls /dev/disk* / nvram / ioreg are the
  reliable read-only inventory sources over SSH.
- GPT editing tools (sgdisk/gdisk from gptfdisk) are NOT part of
  stock iOS and were not confirmed as a Procursus package; dual-boot
  guides use a modified gptfdisk inside an SSH ramdisk, editing the
  LwVM-published table. Writing the partition table from booted iOS
  while the kernel/LwVM owns the disk is not a safe operation, so
  partition deletion is a GUIDED RAMDISK route unless inventory was
  taken in a ramdisk that proved sgdisk present.
- Growing the booted APFS container into freed space needs BOTH a
  GPT partition grow AND an APFS container resize. iOS has no
  resizeContainer; there is no safe on-device command for this.
  resize_plan() therefore always returns a guided plan (Legacy iOS
  Kit / SSH ramdisk / restore route) with exact size math and NO
  invented device command.
- Deleting a non-system APFS volume on iOS has no stock CLI either
  (private APFSVolumeDelete API; third-party tools exist but are
  not shipped here). It is executable only where inventory proved
  diskutil present (ramdisk/macOS-side); otherwise guided.

Hard refusals (no code, no confirmation overrides these):
iOS system/data/preboot/recovery/VM/hardware/xART/SEP/firmware
partitions or volumes, any volume of the booted container that is
critical or mounted, the booted APFS container itself, ambiguous
or unknown identity, missing backup acknowledgement, low battery
while unplugged, and any target not positively identified as
foreign (Linux/Android/other) for partition deletion.

Integration notes for the coordinator:
- Reuses fswrite.UnlockGate (salted verifier only, no plaintext
  code anywhere in this module). verify_code() is the entry point.
- safety.py currently classifies `ssh ... sgdisk -d N ...` as a
  READ (sgdisk/gdisk/diskutil-apfs verbs are not in its mutating
  patterns and sgdisk is not in ALLOWED_BINARIES). Before wiring
  execute_plan() to a real runner, safety.py needs those verbs
  classified write + allowlisted in the explicit apfs context.
  execute_plan() fails closed if the guard refuses any step.
"""
import os, re

try:
    import fswrite
except Exception:  # pragma: no cover - package layout guard
    fswrite = None

# ---------------------------------------------------------------- roles
ROLE_IOS_SYSTEM = "ios-system"
ROLE_IOS_DATA = "ios-data"
ROLE_IOS_PREBOOT = "ios-preboot"
ROLE_IOS_RECOVERY = "ios-recovery"
ROLE_IOS_VM = "ios-vm"
ROLE_IOS_HARDWARE = "ios-hardware"
ROLE_IOS_SEP = "ios-sep"
ROLE_IOS_FIRMWARE = "ios-firmware"
ROLE_IOS_CONTAINER = "ios-container"          # booted APFS container
ROLE_APFS_CONTAINER = "apfs-container"        # container, owner unknown
ROLE_APFS_VOLUME = "apfs-volume"              # non-critical volume
ROLE_FOREIGN_LINUX = "foreign-linux"
ROLE_FOREIGN_ANDROID = "foreign-android"
ROLE_FOREIGN_OTHER = "foreign-other"
ROLE_UNKNOWN = "unknown"
ROLE_AMBIGUOUS = "ambiguous"

PROTECTED_ROLES = frozenset({
    ROLE_IOS_SYSTEM, ROLE_IOS_DATA, ROLE_IOS_PREBOOT, ROLE_IOS_RECOVERY,
    ROLE_IOS_VM, ROLE_IOS_HARDWARE, ROLE_IOS_SEP, ROLE_IOS_FIRMWARE,
    ROLE_IOS_CONTAINER, ROLE_UNKNOWN, ROLE_AMBIGUOUS,
})
FOREIGN_ROLES = frozenset({ROLE_FOREIGN_LINUX, ROLE_FOREIGN_ANDROID,
                           ROLE_FOREIGN_OTHER})
# APFS volume roles (diskutil "Role:") that are always critical.
CRITICAL_VOLUME_ROLES = frozenset({
    "system", "data", "preboot", "recovery", "vm", "hardware",
    "xart", "sep", "firmware", "update", "installer", "baseband",
})
MIN_BATTERY_PERCENT = 50
DEFAULT_SECTOR_SIZE = 4096          # iOS logical block size (modern)
GPT_RESERVE_BYTES = 1024 * 1024     # head+tail GPT/alignment reserve

_SSH = ["ssh", "-p", "2222", "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=" + ("NUL" if os.name == "nt" else "/dev/null"), "-o", "BatchMode=yes",
        "root@127.0.0.1"]

def _ssh(remote):
    return _SSH + [remote]

# ------------------------------------------------------------- size math
_SIZE_UNITS = {
    "b": 1, "byte": 1, "bytes": 1,
    "k": 1000, "kb": 1000, "kib": 1024,
    "m": 1000 ** 2, "mb": 1000 ** 2, "mib": 1024 ** 2,
    "g": 1000 ** 3, "gb": 1000 ** 3, "gib": 1024 ** 3,
    "t": 1000 ** 4, "tb": 1000 ** 4, "tib": 1024 ** 4,
}

def parse_size(value):
    """'10.5 GB' / '512MiB' / '1073741824' / int -> bytes (int) or None.
    Decimal units are powers of 1000 (diskutil style), i-units 1024."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return int(value) if value >= 0 else None
    m = re.fullmatch(r"\s*([0-9]+(?:\.[0-9]+)?)\s*([A-Za-z]{0,5})\s*",
                     str(value))
    if not m:
        return None
    unit = m.group(2).lower()
    if unit == "":
        mult = 1
    elif unit in _SIZE_UNITS:
        mult = _SIZE_UNITS[unit]
    else:
        return None
    return int(round(float(m.group(1)) * mult))

def format_bytes(n):
    if n is None:
        return "unknown"
    n = int(n)
    for unit, mult in (("TB", 1000 ** 4), ("GB", 1000 ** 3),
                       ("MB", 1000 ** 2), ("KB", 1000)):
        if abs(n) >= mult:
            return f"{n / mult:.2f} {unit} ({n} bytes)"
    return f"{n} bytes"

def sectors_to_bytes(sectors, sector_size=DEFAULT_SECTOR_SIZE):
    return int(sectors) * int(sector_size)

def bytes_to_sectors(nbytes, sector_size=DEFAULT_SECTOR_SIZE):
    return -(-int(nbytes) // int(sector_size))   # ceil

def align_up(nbytes, alignment=DEFAULT_SECTOR_SIZE):
    a = int(alignment)
    return -(-int(nbytes) // a) * a

def align_down(nbytes, alignment=DEFAULT_SECTOR_SIZE):
    a = int(alignment)
    return (int(nbytes) // a) * a

def partition_size_bytes(entry, sector_size=DEFAULT_SECTOR_SIZE):
    """Size from explicit size_bytes, else inclusive sector span."""
    if not entry:
        return None
    if entry.get("size_bytes"):
        return int(entry["size_bytes"])
    start, end = entry.get("start_sector"), entry.get("end_sector")
    if start is not None and end is not None and end >= start:
        return sectors_to_bytes(end - start + 1, sector_size)
    return None

def growth_math(current_bytes, freed_bytes,
                alignment=DEFAULT_SECTOR_SIZE,
                reserve_bytes=GPT_RESERVE_BYTES):
    """Before/after math for growing a container into freed space.
    Usable growth is the freed span aligned DOWN, minus reserve;
    never negative, never more than the freed span."""
    current = int(current_bytes or 0)
    freed = max(0, int(freed_bytes or 0))
    usable = max(0, align_down(freed, alignment) - int(reserve_bytes))
    usable = align_down(usable, alignment)
    return {
        "current_bytes": current,
        "freed_bytes": freed,
        "reserve_bytes": int(reserve_bytes),
        "alignment": int(alignment),
        "usable_growth_bytes": usable,
        "new_size_bytes": current + usable,
        "leftover_bytes": freed - usable,
        "current_human": format_bytes(current),
        "freed_human": format_bytes(freed),
        "usable_growth_human": format_bytes(usable),
        "new_size_human": format_bytes(current + usable),
    }

def volume_delete_math(container_free_bytes, volume_used_bytes):
    """Deleting an APFS volume returns its used space to the shared
    container pool; the container size itself does not change."""
    free = int(container_free_bytes or 0)
    used = max(0, int(volume_used_bytes or 0))
    return {"container_free_before_bytes": free,
            "volume_used_bytes": used,
            "container_free_after_bytes": free + used,
            "container_free_before_human": format_bytes(free),
            "container_free_after_human": format_bytes(free + used)}

# --------------------------------------------------------------- code gate
def make_gate(**kw):
    """Fresh fswrite.UnlockGate (fixture verifier injectable in tests)."""
    if fswrite is None:
        raise RuntimeError("fswrite module unavailable; code gate cannot "
                           "be constructed - refusing to proceed ungated")
    return fswrite.UnlockGate(**kw)

def verify_code(code, gate=None):
    """Verify the fixed owner code via fswrite's salted verifier.
    Returns (ok, gate). One unlock = one action; caller must pass the
    same gate to execute_plan(), which re-locks it. The code itself is
    never stored or logged here."""
    gate = gate if gate is not None else make_gate()
    return bool(gate.verify(code)), gate

# ------------------------------------------------------------ inventory
def inventory_plan(environment="booted-ios"):
    """Read-only inventory steps. Each remote command echoes a
    ===FDE:<section>=== marker so parse_inventory() can section the
    combined output; every probe is `|| true`-guarded so a missing
    tool (diskutil/sgdisk on stock iOS) is data, not a failure."""
    sections = [
        ("devices", "ls -l /dev/disk* /dev/rdisk* 2>/dev/null"),
        ("mount", "mount"),
        ("df", "df -k"),
        ("nvram", "nvram -p 2>/dev/null | grep -i -E "
                  "'boot-partition|boot-args|auto-boot'"),
        ("battery", "ioreg -r -c AppleSmartBattery 2>/dev/null | "
                    "grep -i -E 'CurrentCapacity|ExternalConnected|"
                    "IsCharging|FullyCharged'"),
        ("tools", "for t in diskutil sgdisk gdisk apfs.util newfs_apfs "
                  "mount_apfs fsck_apfs; do p=$(command -v $t "
                  "2>/dev/null); echo \"FDE_TOOL $t=${p:-absent}\"; "
                  "done; ls /System/Library/Filesystems/apfs.fs/ "
                  "2>/dev/null"),
        ("gpt", "if command -v sgdisk >/dev/null 2>&1; then "
                "sgdisk -p /dev/disk0 2>&1; elif command -v gdisk "
                ">/dev/null 2>&1; then gdisk -l /dev/disk0 2>&1; "
                "else echo FDE_GPT_TOOL=absent; fi"),
        ("diskutil", "if command -v diskutil >/dev/null 2>&1; then "
                     "diskutil list 2>&1; diskutil apfs list 2>&1; "
                     "else echo FDE_DISKUTIL=absent; fi"),
    ]
    steps = [{"kind": "check", "section": name,
              "cmd": _ssh(f"echo ===FDE:{name}===; {cmd}; true"),
              "note": f"read-only inventory: {name}"}
             for name, cmd in sections]
    return {"ok": True, "executable": True, "route": "ssh-read-only",
            "action": "inventory", "environment": environment,
            "steps": steps,
            "note": "read-only; safe in booted iOS or an SSH ramdisk. "
                    "Feed the combined stdout to parse_inventory()."}

_DEV_RE = re.compile(r"^/dev/(r?disk\d+(?:s\d+)*)$")

def _norm_device(dev):
    dev = str(dev or "").strip()
    if dev and not dev.startswith("/dev/"):
        dev = "/dev/" + dev
    dev = dev.replace("/dev/rdisk", "/dev/disk")
    return dev if _DEV_RE.match(dev) else None

def _entry(device, kind="unknown", **kw):
    e = {"device": device, "kind": kind, "name": None, "type_code": None,
         "fs": None, "size_bytes": None, "start_sector": None,
         "end_sector": None, "mount_point": None, "volume_role": None,
         "container_device": None, "uuid": None, "evidence": []}
    e.update(kw)
    return e

def parse_inventory(text):
    """Parse combined inventory output (marked sections or raw) into
    {partitions, containers, volumes, mounts, tools, nvram, battery,
    sector_size, booted_container, warnings}. Pure; never raises on
    garbage - unrecognised lines become warnings, not guesses."""
    inv = {"partitions": [], "containers": [], "volumes": [],
           "mounts": {}, "tools": {}, "nvram": {}, "battery": {},
           "sector_size": DEFAULT_SECTOR_SIZE, "booted_container": None,
           "warnings": []}
    by_device = {}

    def get(device, kind="unknown"):
        device = _norm_device(device)
        if not device:
            return None
        if device not in by_device:
            by_device[device] = _entry(device, kind)
        elif kind != "unknown" and by_device[device]["kind"] == "unknown":
            by_device[device]["kind"] = kind
        return by_device[device]

    lines = str(text or "").splitlines()
    i = 0
    current_container = None
    while i < len(lines):
        line = lines[i].rstrip()
        s = line.strip()
        i += 1
        if not s or s.startswith("===FDE:"):
            continue
        # --- tool probes
        m = re.match(r"FDE_TOOL\s+([\w.]+)=(\S+)", s)
        if m:
            inv["tools"][m.group(1)] = (None if m.group(2) == "absent"
                                        else m.group(2))
            continue
        if s in ("FDE_GPT_TOOL=absent", "FDE_DISKUTIL=absent"):
            inv["tools"].setdefault(
                "sgdisk" if "GPT" in s else "diskutil", None)
            continue
        # --- ls /dev/disk*
        m = re.search(r"(/dev/r?disk\d+(?:s\d+)*)\s*$", s)
        if m and (s[0] in "bc" or "disk" in s.split()[0]):
            get(m.group(1))
            continue
        # --- mount: /dev/disk0s1s1 on / (apfs, sealed, ...)
        m = re.match(r"(/dev/\S+)\s+on\s+(\S+)\s+\(([^)]*)\)", s)
        if m:
            dev, mp, opts = _norm_device(m.group(1)), m.group(2), m.group(3)
            if dev:
                inv["mounts"][mp] = dev
                e = get(dev, "volume")
                e["mount_point"] = mp
                e["fs"] = opts.split(",")[0].strip() or e["fs"]
                e["evidence"].append(f"mounted at {mp}")
            continue
        # --- df -k / df -h: /dev/disk0s1s5 1024-blocks used avail % mp
        m = re.match(r"(/dev/disk\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+"
                     r"(\d+)%\s+(\S+)$", s)
        if m:
            dev = _norm_device(m.group(1))
            if dev:
                e = get(dev, "volume")
                # df -k: bare integers are KiB blocks; df -h: suffixed
                def _df_bytes(tok):
                    v = parse_size(tok)
                    if v is None:
                        return None
                    return v * 1024 if tok.isdigit() else v
                e["size_bytes"] = e["size_bytes"] or _df_bytes(m.group(2))
                e["used_bytes"] = _df_bytes(m.group(3))
                e["mount_point"] = e["mount_point"] or m.group(6)
                inv["mounts"].setdefault(m.group(6), dev)
            continue
        # --- nvram
        m = re.match(r"(boot-partition|boot-args|auto-boot)[\t =]+(.+)$", s)
        if m:
            inv["nvram"][m.group(1)] = m.group(2).strip()
            continue
        # --- battery (ioreg)
        m = re.match(r'"?(CurrentCapacity|ExternalConnected|IsCharging|'
                     r'FullyCharged)"?\s*=\s*(.+)$', s)
        if m:
            val = m.group(2).strip().strip('"')
            inv["battery"][m.group(1)] = (
                int(val) if val.isdigit() else
                val.lower() in ("yes", "true", "1"))
            continue
        # --- sgdisk/gdisk header + rows
        m = re.search(r"Logical sector size:\s*(\d+)", s)
        if m:
            inv["sector_size"] = int(m.group(1))
            continue
        m = re.match(r"(\d+)\s+(\d+)\s+(\d+)\s+([\d.]+\s*[KMGT]i?B)\s+"
                     r"([0-9A-Fa-f]{4})\s*(.*)$", s)
        if m:
            num = int(m.group(1))
            e = get(f"/dev/disk0s{num}", "partition")
            e["index"] = num
            e["start_sector"] = int(m.group(2))
            e["end_sector"] = int(m.group(3))
            e["size_bytes"] = parse_size(m.group(4))
            e["type_code"] = m.group(5).upper()
            e["name"] = m.group(6).strip() or None
            e["evidence"].append("GPT row (sgdisk/gdisk)")
            continue
        # --- diskutil list rows (fixed columns; type prefixes known)
        m = re.match(r"(\d+):\s+(.+?)\s+(\*?\+?[\d.]+\s*[KMGT]B)\s+"
                     r"(disk\d+(?:s\d+)*)$", s)
        if m:
            rest = m.group(2).strip()
            typ, name = rest, ""
            for prefix in ("APFS Container Scheme", "Apple_APFS_ISC",
                           "Apple_APFS_Recovery", "Apple_APFS",
                           "APFS Volume", "APFS Snapshot", "Apple_HFS",
                           "GUID_partition_scheme", "Linux Filesystem",
                           "Microsoft Basic Data", "EFI"):
                if rest == prefix or rest.startswith(prefix + " "):
                    typ, name = prefix, rest[len(prefix):].strip()
                    break
            dev = _norm_device(m.group(4))
            if typ == "GUID_partition_scheme":
                kind = "disk"
            elif typ.startswith("Apple_APFS") or \
                    typ == "APFS Container Scheme":
                kind = "container"
            elif typ.startswith("APFS Volume"):
                kind = "volume"
            else:
                kind = "partition"
            e = get(dev, kind)
            e["name"] = None if name in ("", "-") else name
            e["fs"] = typ
            e["size_bytes"] = parse_size(m.group(3).lstrip("*+"))
            e["evidence"].append("diskutil list")
            if kind == "container":
                # "Apple_APFS Container disk1" names the synthesized
                # container; the scheme row IS that container.
                cm = re.search(r"Container\s+(disk\d+)$", name)
                current_container = _norm_device(cm.group(1)) if cm \
                    else dev
                if cm:
                    c = get(current_container, "container")
                    c["physical_store"] = dev
                    e["evidence"].append(
                        f"physical store of {current_container}")
            elif kind == "volume" and current_container:
                e["container_device"] = current_container
            continue
        m = re.search(r"Physical Store\s+(disk\d+s\d+)", s)
        if m and current_container:
            store = _norm_device(m.group(1))
            e = get(store, "partition")
            e["evidence"].append(f"physical store of {current_container}")
            c = get(current_container, "container")
            c["physical_store"] = store
            continue
        # --- diskutil apfs list detail blocks
        m = re.match(r"\+->\s+Volume\s+(disk\d+(?:s\d+)+)\s+"
                     r"([0-9A-Fa-f-]{36})", s)
        if m:
            e = get(m.group(1), "volume")
            e["uuid"] = m.group(2)
            e["container_device"] = current_container
            continue
        m = re.match(r"APFS Container Reference:\s+(disk\d+)", s)
        if m:
            current_container = _norm_device(m.group(1))
            get(current_container, "container")
            continue
        m = re.match(r"(Name|Role|Mount Point|Capacity Consumed|"
                     r"FileVault):\s+(.+)$", s)
        if m and by_device:
            # attach to most recently seen volume/container
            target = list(by_device.values())[-1]
            key, val = m.group(1), m.group(2).strip()
            if key == "Name":
                target["name"] = val.split(" (")[0]
            elif key == "Role":
                target["volume_role"] = val.split()[0].lower()
            elif key == "Mount Point" and val != "Not Mounted":
                target["mount_point"] = val
                inv["mounts"][val] = target["device"]
            elif key == "Capacity Consumed":
                target["used_bytes"] = parse_size(
                    val.split("(")[0]) or target.get("used_bytes")
            continue
        m = re.match(r"Size \(Capacity Ceiling\):\s+([\d.]+\s*[KMGT]B)", s)
        if m and current_container:
            c = get(current_container, "container")
            c["size_bytes"] = parse_size(m.group(1))
            continue
    # ---- assemble + infer container membership from device naming
    # iOS 15 style: /dev/disk0s1sN volumes live in container disk0s1.
    # iOS 16+ style: /dev/disk1sN volumes, container is synthesized
    # disk1 whose physical store is a disk0sN partition (diskutil
    # tells us; without it membership stays unknown, never guessed).
    for dev, e in by_device.items():
        m = re.fullmatch(r"/dev/disk0s(\d+)s(\d+)", dev)
        if m:
            e["kind"] = "volume" if e["kind"] == "unknown" else e["kind"]
            e["container_device"] = e["container_device"] or \
                f"/dev/disk0s{m.group(1)}"
            get(e["container_device"], "container")
    root = inv["mounts"].get("/")
    if root:
        e = by_device.get(root)
        if e and e.get("container_device"):
            inv["booted_container"] = e["container_device"]
    for e in by_device.values():
        e["role"] = classify_partition(e, inv)
        bucket = {"partition": "partitions", "container": "containers",
                  "volume": "volumes"}.get(e["kind"])
        if bucket:
            inv[bucket].append(e)
        elif e["kind"] != "disk":
            inv["warnings"].append(
                f"{e['device']}: kind unknown, left unclassified")
    for bucket in ("partitions", "containers", "volumes"):
        inv[bucket].sort(key=lambda e: e["device"])
    if not by_device:
        inv["warnings"].append("no disk devices recognised in output")
    return inv

# ---------------------------------------------------------- classification
_IOS_NAME_ROLES = {
    "system": ROLE_IOS_SYSTEM, "data": ROLE_IOS_DATA,
    "preboot": ROLE_IOS_PREBOOT, "recovery": ROLE_IOS_RECOVERY,
    "vm": ROLE_IOS_VM, "hardware": ROLE_IOS_HARDWARE,
    "xart": ROLE_IOS_HARDWARE, "sep": ROLE_IOS_SEP,
    "baseband": ROLE_IOS_FIRMWARE, "firmware": ROLE_IOS_FIRMWARE,
    "iboot": ROLE_IOS_FIRMWARE, "llb": ROLE_IOS_FIRMWARE,
    "container": ROLE_IOS_CONTAINER,
}
_MOUNT_ROLES = {"/": ROLE_IOS_SYSTEM, "/private/var": ROLE_IOS_DATA,
                "/private/preboot": ROLE_IOS_PREBOOT,
                "/private/xarts": ROLE_IOS_HARDWARE,
                "/private/hardware": ROLE_IOS_HARDWARE}
# GPT type codes (sgdisk): 8300 Linux fs, 8302 /home, 8304 root x86-64,
# 8305 ARM64 root, 0700 MS basic data, EF00 EFI system, AF00 Apple HFS+,
# AF0A Apple APFS? (sgdisk uses AF00 for Apple; APFS GUID type shows as
# AF00 in older gptfdisk, "Apple_APFS" in diskutil).
_LINUX_TYPE_CODES = {"8300", "8301", "8302", "8303", "8304", "8305",
                     "8200", "8E00"}
_ANDROID_NAMES = ("android", "userdata", "vendor", "super", "boot_a",
                  "boot_b", "dtbo", "vbmeta", "product", "odm",
                  "metadata", "cache")
_LINUX_NAMES = ("linux", "ubuntu", "debian", "rootfs", "ext4", "f2fs",
                "sandcastle", "postmarketos", "pmos")

def classify_partition(entry, inventory=None):
    """Role for one partition/container/volume entry. Positive
    evidence only: mount point and diskutil role are strong; a bare
    name is weak and, outside the booted container, yields
    'ambiguous' rather than a guess. Foreign requires a Linux/
    Android type code or an unmistakably foreign name AND no iOS
    mount/role evidence."""
    if not entry:
        return ROLE_UNKNOWN
    mp = entry.get("mount_point")
    if mp in _MOUNT_ROLES:
        return _MOUNT_ROLES[mp]
    role = (entry.get("volume_role") or "").lower()
    if role in CRITICAL_VOLUME_ROLES:
        return _IOS_NAME_ROLES.get(role, ROLE_IOS_FIRMWARE)
    name = (entry.get("name") or "").strip().lower()
    type_code = (entry.get("type_code") or "").upper()
    fs = (entry.get("fs") or "").lower()
    kind = entry.get("kind")
    booted = bool(inventory and inventory.get("booted_container") and
                  entry.get("container_device") ==
                  inventory["booted_container"])
    # container holding the booted system, or named Container on disk0
    if kind == "container":
        if inventory and entry.get("device") == \
                inventory.get("booted_container"):
            return ROLE_IOS_CONTAINER
        if name == "container":
            return ROLE_IOS_CONTAINER
        return ROLE_APFS_CONTAINER
    if type_code == "AF00" or fs.startswith("apple_apfs") or \
            fs.startswith("apple_hfs"):
        # Apple partition: container physical store or legacy HFS.
        # Without volume evidence we cannot call it foreign, ever.
        return ROLE_IOS_CONTAINER if name in ("container", "") \
            else ROLE_AMBIGUOUS
    foreign_name = any(k in name for k in _ANDROID_NAMES + _LINUX_NAMES)
    if mp or role:
        # Mounted / roled but not an iOS role we recognise: ambiguous,
        # never foreign-by-default.
        return ROLE_AMBIGUOUS
    if type_code in _LINUX_TYPE_CODES or fs in ("ext4", "f2fs",
                                                "linux filesystem"):
        if any(k in name for k in _ANDROID_NAMES):
            return ROLE_FOREIGN_ANDROID
        return ROLE_FOREIGN_LINUX
    if foreign_name and kind == "partition":
        return ROLE_FOREIGN_ANDROID if any(
            k in name for k in _ANDROID_NAMES) else ROLE_FOREIGN_LINUX
    if name in _IOS_NAME_ROLES:
        # 'System'/'Data'/... as an APFS volume in the booted
        # container is iOS; the same name elsewhere (a second OS,
        # a foreign container) is ambiguous and protected.
        if kind == "volume" and (booted or
                                 entry.get("container_device")):
            return _IOS_NAME_ROLES[name]
        return ROLE_AMBIGUOUS
    if kind == "volume" and name:
        return ROLE_APFS_VOLUME
    return ROLE_UNKNOWN

def _find(inventory, device):
    device = _norm_device(device)
    for bucket in ("partitions", "containers", "volumes"):
        for e in (inventory or {}).get(bucket, []):
            if e["device"] == device:
                return e
    return None

def _resolve(entry, inventory):
    """Accept an entry dict or a device string; always re-derive the
    role from current evidence (never trust a caller-supplied role)."""
    if isinstance(entry, str):
        entry = _find(inventory, entry)
        if entry is None:
            return None
    if not isinstance(entry, dict) or not _norm_device(
            entry.get("device")):
        return None
    if inventory and any(inventory.get(b) for b in
                         ("partitions", "containers", "volumes")):
        found = _find(inventory, entry["device"])
        if found is None:
            return None   # fabricated/stale entry: not in inventory
        entry = found     # inventory evidence wins over caller copy
    e = dict(entry)
    e["device"] = _norm_device(e["device"])
    e["role"] = classify_partition(e, inventory)
    return e

# ------------------------------------------------------------------ plans
def _refused(action, reason, target=None):
    return {"ok": False, "executable": False, "route": "refused",
            "action": action, "target": target, "reason": reason,
            "steps": [], "confirm_phrase": None, "size_math": None,
            "preconditions": [], "warnings": []}

def _gate_checks(action, target, code_ok, backup_ack, inventory):
    """Shared hard gates. Returns a refused plan or None."""
    if not code_ok:
        return _refused(action, "REFUSED: owner code not verified. "
                        "Enter the fixed 6-digit code first "
                        "(verify_code); no preview, no commands.",
                        target)
    if not backup_ack:
        return _refused(action, "REFUSED: no backup acknowledgement. "
                        "Partition/volume deletion is irreversible; "
                        "confirm a current backup exists first.",
                        target)
    batt = (inventory or {}).get("battery") or {}
    cap, plugged = batt.get("CurrentCapacity"), \
        batt.get("ExternalConnected")
    if cap is not None and plugged is False and \
            isinstance(cap, int) and cap < MIN_BATTERY_PERCENT:
        return _refused(action, f"REFUSED: battery {cap}% and not "
                        f"plugged in (need >={MIN_BATTERY_PERCENT}% "
                        "or external power). A power loss mid-write "
                        "can brick the device.", target)
    return None

def _preconditions(inventory):
    batt = (inventory or {}).get("battery") or {}
    known = batt.get("ExternalConnected") is True or (
        isinstance(batt.get("CurrentCapacity"), int) and
        batt["CurrentCapacity"] >= MIN_BATTERY_PERCENT)
    return [
        {"id": "backup", "text": "current backup exists and is "
         "verified restorable", "satisfied_by": "backup_ack"},
        {"id": "power", "text": f"plugged in, or battery "
         f">={MIN_BATTERY_PERCENT}%",
         "satisfied_by": "inventory" if known else "battery_ok"},
        {"id": "inventory-fresh", "text": "inventory re-read "
         "immediately before executing; abort if layout changed",
         "satisfied_by": "check-step"},
    ]

def _power_check_step():
    return {"kind": "check", "cmd": _ssh(
        "ioreg -r -c AppleSmartBattery 2>/dev/null | grep -i -E "
        "'CurrentCapacity|ExternalConnected|IsCharging'; true"),
        "note": f"power check: abort unless plugged in or battery "
                f">={MIN_BATTERY_PERCENT}%"}

def _container_foreign_proven(entry, inventory):
    """A non-booted APFS container is deletable only if inventory
    shows its volumes and every one is positively foreign-named,
    none iOS/unknown/mounted."""
    vols = [v for v in (inventory or {}).get("volumes", [])
            if v.get("container_device") == entry.get("device")]
    if not vols:
        return False
    for v in vols:
        name = (v.get("name") or "").lower()
        if v.get("mount_point") or v.get("volume_role"):
            return False
        if not any(k in name for k in _ANDROID_NAMES + _LINUX_NAMES):
            return False
    return True

def delete_plan(entry, inventory, code_ok=False, backup_ack=False,
                environment="booted-ios"):
    """Delete a NON-iOS GPT partition (or foreign APFS container's
    physical-store partition). Foreign identity must be positively
    proven. Executable only in a ramdisk where inventory proved
    sgdisk present; from booted iOS this is a guided ramdisk plan
    with the exact commands to run there - never executed here."""
    e = _resolve(entry, inventory)
    if e is None:
        return _refused("delete-partition",
                        "REFUSED: target not found in inventory / "
                        "not a /dev/diskN device. Re-run inventory.")
    target = e["device"]
    gate = _gate_checks("delete-partition", target, code_ok,
                        backup_ack, inventory)
    if gate:
        return gate
    if e["role"] in PROTECTED_ROLES:
        return _refused("delete-partition",
                        f"REFUSED: {target} is {e['role']} - iOS/"
                        "unknown/ambiguous partitions are never "
                        "deleted. Only positively-identified foreign "
                        "(Linux/Android/other) partitions qualify.",
                        target)
    if e["role"] == ROLE_APFS_CONTAINER and not \
            _container_foreign_proven(e, inventory):
        return _refused("delete-partition",
                        f"REFUSED: {target} is an APFS container "
                        "whose owner is not proven foreign (could "
                        "be a second iOS install); refusing.",
                        target)
    if e["role"] not in FOREIGN_ROLES and \
            e["role"] != ROLE_APFS_CONTAINER:
        return _refused("delete-partition",
                        f"REFUSED: {target} role {e['role']} is not "
                        "positively foreign.", target)
    if e["kind"] == "volume":
        return _refused("delete-partition",
                        f"REFUSED: {target} is an APFS volume, not "
                        "a GPT partition; use delete_volume_plan().",
                        target)
    if e.get("mount_point"):
        return _refused("delete-partition",
                        f"REFUSED: {target} is mounted at "
                        f"{e['mount_point']}; unmount/identify it "
                        "first - mounted means in use.", target)
    m = re.fullmatch(r"/dev/disk0s(\d+)", target)
    if not m:
        return _refused("delete-partition",
                        f"REFUSED: {target} is not a disk0 GPT "
                        "partition (disk0sN); refusing to guess.",
                        target)
    index = int(m.group(1))
    sector = (inventory or {}).get("sector_size",
                                   DEFAULT_SECTOR_SIZE)
    size = partition_size_bytes(e, sector)
    tools = (inventory or {}).get("tools") or {}
    executable = environment == "ramdisk" and bool(tools.get("sgdisk"))
    steps = [
        _power_check_step(),
        {"kind": "check", "cmd": _ssh("sgdisk -p /dev/disk0"),
         "note": "re-read GPT; abort if layout differs from the "
                 "previewed inventory"},
        {"kind": "backup", "cmd": _ssh(
            "sgdisk --backup=/tmp/fde-gpt-backup.bin /dev/disk0 && "
            "ls -l /tmp/fde-gpt-backup.bin"),
         "note": "save GPT backup in ramdisk; copy it off-device "
                 "before proceeding (undo = sgdisk "
                 "--load-backup=... in the same ramdisk)"},
        {"kind": "write", "cmd": _ssh(f"sgdisk -d {index} /dev/disk0"),
         "note": f"delete GPT partition {index} ({target}, "
                 f"{e['role']}, {format_bytes(size)}); data on it "
                 "is destroyed, space becomes unallocated"},
        {"kind": "verify", "cmd": _ssh("sgdisk -p /dev/disk0; "
                                       "ls /dev/disk0s* 2>/dev/null; "
                                       "mount"),
         "note": f"verify: partition {index} gone, iOS container "
                 "and mounts unchanged; then reboot into iOS and "
                 "re-run inventory before any resize"},
    ]
    return {"ok": True, "executable": executable,
            "route": "ramdisk" if executable else "guided-ramdisk",
            "action": "delete-partition", "target": target,
            "role": e["role"],
            "reason": ("ramdisk + sgdisk proven present" if executable
                       else "GUIDED ONLY: partition-table writes are "
                       "not done from booted iOS (kernel/LwVM owns "
                       "the disk; stock iOS has no sgdisk). Boot an "
                       "SSH ramdisk (Legacy iOS Kit / SSHRD on "
                       "checkm8 devices) that provides sgdisk, "
                       "re-run inventory there, then run these "
                       "exact commands."),
            "steps": steps,
            "confirm_phrase": f"DELETE {target}",
            "size_math": {"partition_bytes": size,
                          "partition_human": format_bytes(size),
                          "freed_bytes": size,
                          "freed_human": format_bytes(size),
                          "note": "freed space is unallocated until "
                                  "the container is grown "
                                  "(resize_plan, guided)"},
            "preconditions": _preconditions(inventory),
            "warnings": ["Deleting the wrong partition bricks the "
                         "install; identity was proven foreign "
                         f"({e['role']}) from inventory evidence: "
                         + "; ".join(e.get("evidence") or ["name/type"]) ]}

def delete_volume_plan(entry, inventory, code_ok=False,
                       backup_ack=False, environment="booted-ios"):
    """Delete a non-system APFS volume. Critical/booted-container
    system volumes and anything mounted are hard refusals. Stock
    iOS has no CLI for this, so executable only where inventory
    proved diskutil present; otherwise guided."""
    e = _resolve(entry, inventory)
    if e is None:
        return _refused("delete-volume",
                        "REFUSED: target not found in inventory.")
    target = e["device"]
    gate = _gate_checks("delete-volume", target, code_ok, backup_ack,
                        inventory)
    if gate:
        return gate
    if e["kind"] != "volume":
        return _refused("delete-volume",
                        f"REFUSED: {target} is a {e['kind']}, not "
                        "an APFS volume; use delete_plan() for GPT "
                        "partitions.", target)
    if e["role"] in PROTECTED_ROLES or e["role"] in FOREIGN_ROLES:
        return _refused("delete-volume",
                        f"REFUSED: {target} is {e['role']} - system/"
                        "data/preboot/hardware/SEP/unknown volumes "
                        "are never deleted.", target)
    if e.get("mount_point"):
        return _refused("delete-volume",
                        f"REFUSED: {target} is mounted at "
                        f"{e['mount_point']}; in-use volumes are "
                        "never deleted.", target)
    if (e.get("volume_role") or "").lower() in CRITICAL_VOLUME_ROLES:
        return _refused("delete-volume",
                        f"REFUSED: {target} has critical APFS role "
                        f"{e['volume_role']}.", target)
    tools = (inventory or {}).get("tools") or {}
    executable = bool(tools.get("diskutil"))
    container = None
    if e.get("container_device"):
        container = _find(inventory, e["container_device"])
    free = (container or {}).get("free_bytes")
    steps = [
        _power_check_step(),
        {"kind": "check", "cmd": _ssh("diskutil apfs list"),
         "note": "re-read APFS layout; abort if it differs from "
                 "the previewed inventory"},
        {"kind": "write",
         "cmd": _ssh(f"diskutil apfs deleteVolume {target}"),
         "note": f"delete APFS volume {target} "
                 f"({e.get('name') or 'unnamed'}); its data is "
                 "destroyed, space returns to the container pool"},
        {"kind": "verify", "cmd": _ssh("diskutil apfs list; mount; "
                                       "df -k"),
         "note": f"verify: {target} gone, system/data/preboot "
                 "volumes and mounts unchanged"},
    ]
    return {"ok": True, "executable": executable,
            "route": "diskutil" if executable else "guided",
            "action": "delete-volume", "target": target,
            "role": e["role"],
            "reason": ("diskutil proven present in this environment"
                       if executable else
                       "GUIDED ONLY: stock iOS has no diskutil and "
                       "no supported CLI to delete an APFS volume "
                       "(private APFSVolumeDelete API only). Do "
                       "this from an environment that provides "
                       "diskutil (SSH ramdisk that bundles it, or "
                       "macOS with the disk attached), re-running "
                       "inventory there first. No command is faked "
                       "for booted iOS."),
            "steps": steps,
            "confirm_phrase": f"DELETE VOLUME {target}",
            "size_math": volume_delete_math(free, e.get("used_bytes")),
            "preconditions": _preconditions(inventory),
            "warnings": ["Volume deletion is irreversible; only "
                         "non-critical, unmounted volumes qualify."]}

def resize_plan(inventory, freed_bytes=None, code_ok=False,
                backup_ack=False, container_device=None,
                environment="booted-ios"):
    """Grow the booted APFS container into freed space. ALWAYS
    guided: iOS has no resizeContainer and the booted container
    cannot be grown from inside itself. Returns exact before/after
    math and the honest route; steps carry notes, no fake device
    command."""
    gate = _gate_checks("resize-container", container_device,
                        code_ok, backup_ack, inventory)
    if gate:
        return gate
    inv = inventory or {}
    container_device = _norm_device(
        container_device or inv.get("booted_container") or "")
    container = _find(inv, container_device) if container_device \
        else None
    if container is None:
        return _refused("resize-container",
                        "REFUSED: booted APFS container not "
                        "identified in inventory; re-run inventory "
                        "from booted iOS so / mount is visible.")
    current = container.get("size_bytes")
    if not current:
        # fall back to its physical-store partition size
        store = container.get("physical_store") or container_device
        part = _find(inv, store)
        current = partition_size_bytes(part, inv.get(
            "sector_size", DEFAULT_SECTOR_SIZE)) if part else None
    if not current:
        return _refused("resize-container",
                        "REFUSED: container size unknown in "
                        "inventory; size math would be a guess.")
    if freed_bytes is None:
        return _refused("resize-container",
                        "REFUSED: freed_bytes not given. Delete "
                        "the foreign partition first (guided "
                        "ramdisk), re-inventory, then pass the "
                        "measured freed span.")
    math = growth_math(current, freed_bytes,
                       alignment=inv.get("sector_size",
                                         DEFAULT_SECTOR_SIZE))
    if math["usable_growth_bytes"] <= 0:
        return _refused("resize-container",
                        "REFUSED: freed space "
                        f"({format_bytes(freed_bytes)}) leaves no "
                        "usable growth after alignment/reserve.")
    steps = [
        {"kind": "check", "note": "GUIDED (Legacy iOS Kit / SSH "
         "ramdisk route): full backup verified, device plugged in, "
         "GPT backup saved off-device (sgdisk --backup) in the "
         "ramdisk, layout re-read and matched to this preview."},
        {"kind": "write", "note": "GUIDED: in the ramdisk, grow the "
         f"container's GPT partition ({container_device} physical "
         f"store) by {format_bytes(math['usable_growth_bytes'])} "
         "into the adjacent freed span ONLY if it is immediately "
         "adjacent; if the freed space is not adjacent, stop - "
         "moving partitions is a restore, not a resize."},
        {"kind": "write", "note": "GUIDED: grow the APFS container "
         "itself to match. There is NO iOS command for this (no "
         "diskutil resizeContainer on iOS; apfs.util is not a "
         "container manager). Use a ramdisk/macOS environment "
         "whose diskutil is proven present, or restore via Legacy "
         "iOS Kit / iTunes-Finder and let the restore lay out the "
         "full disk. Do not improvise raw APFS superblock edits."},
        {"kind": "verify", "cmd": _ssh("mount; df -k; "
                                       "ls /dev/disk0s* 2>/dev/null"),
         "note": "verify after reboot into iOS: / and /private/var "
                 "mount, df total grew by ~"
                 f"{format_bytes(math['usable_growth_bytes'])}, "
                 "re-run full inventory and compare."},
    ]
    return {"ok": True, "executable": False, "route": "guided-ramdisk",
            "action": "resize-container", "target": container_device,
            "role": ROLE_IOS_CONTAINER,
            "reason": "GUIDED ONLY: growing the booted APFS "
                      "container is not safely possible from "
                      "booted iOS (no resizeContainer on iOS). "
                      "Route: Legacy iOS Kit / SSH ramdisk, or a "
                      "full restore that re-lays-out the disk.",
            "steps": steps,
            "confirm_phrase": f"GROW {container_device}",
            "size_math": math,
            "preconditions": _preconditions(inv),
            "warnings": ["Adjacency is mandatory: freed space must "
                         "directly follow the container partition.",
                         "A failed container grow can make the "
                         "install unbootable; GPT backup + full "
                         "backup are not optional."]}

# --------------------------------------------------------------- execution
def execute_plan(plan, runner, confirm_text, backup_ack=False,
                 battery_ok=False, guard=None, log=None, gate=None):
    """Run an executable plan through the injected runner(cmd)->
    (rc, out). Refuses guided/refused plans, wrong typed
    confirmation, missing acknowledgements, plans without a verify
    step, and any command the guard refuses. Re-locks `gate` in a
    finally block (one unlock = one action)."""
    log = log or (lambda msg: None)
    try:
        if not plan or not plan.get("ok"):
            log("BLOCKED: plan is refused/invalid; nothing run.")
            return False
        if not plan.get("executable"):
            log(f"BLOCKED: plan is {plan.get('route')} (guided); "
                "it is never executed by this tool.")
            return False
        if confirm_text != plan.get("confirm_phrase"):
            log("BLOCKED: typed confirmation does not match "
                f"{plan.get('confirm_phrase')!r} exactly.")
            return False
        if not backup_ack:
            log("BLOCKED: backup acknowledgement missing.")
            return False
        power = [p for p in plan.get("preconditions", [])
                 if p.get("id") == "power"]
        if power and power[0].get("satisfied_by") == "battery_ok" \
                and not battery_ok:
            log("BLOCKED: battery/plugged check not satisfied "
                "(inventory did not prove power; pass battery_ok "
                "only after checking).")
            return False
        steps = [s for s in plan.get("steps", []) if s.get("cmd")]
        if not any(s["kind"] == "verify" for s in steps):
            log("BLOCKED: plan has no verify step; refusing.")
            return False
        if guard is None:
            try:
                import safety
                guard = safety.guard
            except Exception:
                log("BLOCKED: no guard available (safety.py "
                    "missing); refusing to run unguarded.")
                return False
        for step in steps:
            allowed, reason, _kind = guard(step["cmd"])
            if not allowed:
                log(f"BLOCKED by guard ({reason}): "
                    f"{' '.join(step['cmd'])}")
                return False
            log(f"  [{step['kind']}] {' '.join(step['cmd'])}")
            rc, out = runner(step["cmd"])
            if out and str(out).strip():
                log(str(out).rstrip())
            if rc != 0:
                log(f"Step [{step['kind']}] FAILED rc={rc}; "
                    "stopping. Check device state / GPT backup "
                    "before retrying anything.")
                return False
        log("Done + verify step passed.")
        return True
    finally:
        if gate is not None:
            gate.lock()
