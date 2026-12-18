#!/usr/bin/env python3
"""FakeDevice Extractor v2.2 additions: palera1n native options, presets,
.deb installer, SSH/file tools, tweak backup/restore, rescue ramdisk,
blob saving, downgrade checker, boot-loop fixer, tethered older-iOS boot.

Pure plan/feasibility functions first (unit-tested); flows in the front
end execute only after preview + typed confirmation (+ fixed write code
for destructive tethered steps). Official sources only for downloads.
"""
import re
import devices

# Pinned upstream commits. Clones are always followed by a detached
# checkout of the exact pin (submodules, if updated, then come from
# the pinned tree's recorded commits) -- never a floating HEAD and
# never `git clone --recursive` of an unpinned tree.
LEGACY_IOS_KIT_URL = "https://github.com/LukeZGD/Legacy-iOS-Kit"
LEGACY_IOS_KIT_COMMIT = "63179c3b4fe9d070bb0026f76feff8e763d1f37d"
SSHRD_URL = "https://github.com/verygenericname/SSHRD_Script"
SSHRD_COMMIT = "d99ec4a19172b87d80fd9dea25eabf39291425a0"

def _pinned_clone(url, dest, commit):
    return [["git", "clone", url, dest],
            ["git", "-C", dest, "checkout", "--detach", commit],
            ["git", "-C", dest, "submodule", "update", "--init",
             "--recursive"]]

# Strict Debian-style package name (also the safety-layer charset).
_PACKAGE_OK = re.compile(r"[A-Za-z0-9][A-Za-z0-9+.-]*")
def _valid_package(name):
    n = str(name or "")
    return bool(_PACKAGE_OK.fullmatch(n)) and ".." not in n \
        and not n.endswith((".", "-")) and len(n) <= 128

# Packages whose removal breaks the jailbreak/bootstrap itself.
# The boot-loop fixer refuses these outright (use the jailbreak's
# own remove flow / Sileo for anything bootstrap-level).
ESSENTIAL_PACKAGES = {
    "dpkg", "apt", "apt-get", "bash", "sh", "coreutils", "base",
    "firmware", "darwin", "ldid", "openssh", "ellekit",
    "mobilesubstrate", "preferenceloader", "rocketbootstrap",
    "org.coolstar.sileo", "xyz.willy.zebra", "com.opa334.dopamine",
    "com.opa334.trollstorelite", "org.coolstar.libhooker",
    "libhooker", "substitute", "procursus-keyring",
}
def _is_essential_package(name):
    n = str(name or "").lower()
    return n in ESSENTIAL_PACKAGES or n.startswith(
        ("com.opa334.dopamine", "org.coolstar.sileo", "ellekit"))

def _q(path):
    return "'" + str(path).replace("'", "'\\''") + "'"

def _local_operand(path):
    s = str(path)
    return "./" + s if s.startswith("-") else s

# ---------------------------------------------------------- palera1n native
# Flags verified against official palera1n help (v2.4):
# -V verbose boot, -s safe mode, -p pongo shell, -P pongo full,
# -e boot-args, -d demote, -D dfuhelper, -E enter recovery,
# -n exit recovery, -R reboot, -I device info, -l rootless, -f rootful,
# --force-revert.
PALERA1N_ACTIONS = {
    "verbose-boot": (["-V", "-l"], "Verbose boot (rootless): kernel boot "
                     "log on screen. Semi-tethered jailbreak boot."),
    "safe-mode": (["-s", "-l"], "Safe-mode jailbreak boot: tweaks "
                  "disabled - classic bad-tweak / boot-loop fix."),
    "pongo-shell": (["-p"], "PongoOS shell: pre-boot environment. "
                    "Advanced; type 'help' there, reboot to exit. "
                    "Nothing is written unless you run commands."),
    "pongo-full": (["-P"], "PongoOS shell with default images uploaded."),
    "demote": (["-d"], "Demote: sets the demotion register so the "
               "device accepts unsigned images in DFU (checkm8). "
               "Temporary until reboot; used by restore tools."),
    "dfu-helper": (["-D"], "DFU helper: walks you into DFU, exits."),
    "enter-recovery": (["-E"], "Enter recovery mode."),
    "exit-recovery": (["-n"], "Exit recovery mode (normal boot)."),
    "reboot-device": (["-R"], "Reboot connected device (normal mode)."),
    "device-info": (["-I"], "Print connected device info (read-only)."),
}
# Boot-arg allowlist: known-safe diagnostic args only. Anything else is
# refused - arbitrary boot-args can break SEP/keybag assumptions.
ALLOWED_BOOT_ARGS = {
    "-v": "verbose boot text",
    "serial=3": "serial console output",
    "debug=0x14e": "kernel debug flags",
    "keepsyms=1": "keep kernel symbols (panic logs)",
    "wdt=-1": "disable watchdog (diagnosis only)",
    "cs_enforcement_disable=1": "disable code-signing enforcement "
                                "(jailbreak diagnosis)",
    "amfi_get_out_of_my_way=1": "AMFI bypass flag (jailbreak diagnosis)",
}
def validate_boot_args(text):
    toks = str(text or "").split()
    if not toks:
        return False, "no boot-args given", []
    bad = [t for t in toks if t not in ALLOWED_BOOT_ARGS]
    if bad:
        return False, (f"REFUSED boot-arg(s) {bad}: not on the allowlist "
                       f"{sorted(ALLOWED_BOOT_ARGS)}. Arbitrary boot-args "
                       "are refused."), []
    return True, "; ".join(f"{t} ({ALLOWED_BOOT_ARGS[t]})" for t in toks), toks

def palera1n_plan(action, pale="palera1n", boot_args="", rootful=False):
    if action == "boot-args":
        ok, why, toks = validate_boot_args(boot_args)
        if not ok:
            return False, why, []
        return True, why, [[pale, "-e", " ".join(toks),
                            "-f" if rootful else "-l"]]
    if action not in PALERA1N_ACTIONS:
        return False, f"unknown palera1n action {action}", []
    flags, desc = PALERA1N_ACTIONS[action]
    flags = [("-f" if (rootful and f == "-l") else f) for f in flags]
    return True, desc, [[pale] + flags]

# ------------------------------------------------------------------ presets
PRESETS = {
    "essentials": ["openssh", "ldid", "com.opa334.trollstorelite"],
    "dev": ["openssh", "ldid", "git", "curl", "wget", "vim", "nano",
            "python3", "file", "unzip"],
    "minimal": ["openssh"],
}
def preset_plan(name, layout="rootless", ios_version=""):
    pkgs = PRESETS.get(name)
    if not pkgs:
        return False, f"unknown preset {name} (have {sorted(PRESETS)})", []
    if layout not in ("rootless", "rootful"):
        return False, f"unknown layout {layout!r} (rootless/rootful)", []
    note = ""
    if "com.opa334.trollstorelite" in pkgs:
        # TrollStore Lite requires iOS 14.0+ (Havoc listing; see
        # trollstorelite.MIN_IOS). Gate it here too: the preset must
        # not silently queue it onto an older jailbreak.
        ver = devices.parse_version(ios_version) if ios_version else ()
        if ver and ver < (14, 0):
            return False, (f"REFUSED: preset '{name}' includes TrollStore "
                           f"Lite, which requires iOS 14.0+; device is on "
                           f"iOS {ios_version}. Use the 'minimal'/'dev' "
                           "preset instead."), []
        note = (" NOTE: TrollStore Lite in this preset requires "
                "iOS 14.0+ and a jailbreak; "
                + (f"device iOS {ios_version} satisfies that. "
                   if ver else
                   "device iOS version was not supplied, so verify "
                   "iOS 14+ before running - dpkg/apt will refuse it "
                   "on older iOS, nothing is forced. "))
    apt = "/var/jb/usr/bin/apt" if layout == "rootless" else "apt"
    return True, (f"Preset '{name}': Sileo is installed by the jailbreak "
                  f"itself (palera1n loader / Dopamine); this installs "
                  f"packages via apt: {', '.join(pkgs)}. Package "
                  "availability depends on your repos - apt will report "
                  "any it cannot find, nothing is forced." + note), [
        ["ssh", "-p", "2222", "root@127.0.0.1", f"{apt} update"],
        ["ssh", "-p", "2222", "root@127.0.0.1",
         f"{apt} install -y " + " ".join(pkgs)]]

# --------------------------------------------------------------- .deb install
def parse_deb_filename(name):
    """Strict <package>_<version>_<arch>.deb. Anything else (shell
    metacharacters, spaces, extra underscores, unknown arch, leading
    dot/dash) returns None and the caller refuses."""
    m = re.fullmatch(
        r"([A-Za-z0-9][A-Za-z0-9+.-]*)_"
        r"([0-9][A-Za-z0-9.+~:-]*)_"
        r"(iphoneos-arm64|iphoneos-arm|all)\.deb", str(name or ""))
    if not m or ".." in str(name) or len(str(name)) > 200:
        return None
    if not _valid_package(m.group(1)):
        return None
    return {"package": m.group(1), "version": m.group(2), "arch": m.group(3)}

def deb_plan(local_path, layout="rootless", control_text=""):
    """Arch check + dependency preview. control_text = `dpkg-deb -f` output
    if available. Unknown/unparseable architecture REFUSES: guessing
    the arch is how bootstraps get broken."""
    from pathlib import Path
    if layout not in ("rootless", "rootful"):
        return False, f"unknown layout {layout!r} (rootless/rootful)", []
    name = Path(str(local_path)).name
    info = parse_deb_filename(name)
    if info is None:
        return False, (f"REFUSED: .deb filename {name!r} is not a strict "
                       "<package>_<version>_<arch>.deb with arch "
                       "iphoneos-arm64/iphoneos-arm/all. Architecture "
                       "unknown - refusing to guess."), []
    arch = info["arch"]
    m = re.search(r"^Architecture:\s*(\S+)", control_text or "", re.M)
    if m:
        if m.group(1) not in ("iphoneos-arm64", "iphoneos-arm", "all"):
            return False, (f"REFUSED: .deb control Architecture "
                           f"{m.group(1)!r} is not a known iOS arch."), []
        arch = m.group(1)
    m = re.search(r"^Package:\s*(\S+)", control_text or "", re.M)
    if m and m.group(1) != info["package"]:
        return False, (f"REFUSED: .deb control Package {m.group(1)!r} "
                       f"does not match filename package "
                       f"{info['package']!r}."), []
    want = "iphoneos-arm64" if layout == "rootless" else "iphoneos-arm"
    if arch not in (want, "all"):
        return False, (f"REFUSED: .deb architecture {arch} does not match "
                       f"{layout} jailbreak ({want}). Installing it "
                       "would break the bootstrap."), []
    deps = ""
    m = re.search(r"^Depends:\s*(.+)$", control_text or "", re.M)
    if m:
        deps = m.group(1).strip()
    dpkg = "/var/jb/usr/bin/dpkg" if layout == "rootless" else "dpkg"
    remote = f"/tmp/fde-{name}"
    return True, (f"Package {info['package']} arch {arch}"
                  + (f"; Depends: {deps} (must already be installed or "
                     "in your repos)" if deps else
                     "; no Depends info - dpkg will refuse if unmet")), [
        ["scp", "-P", "2222", _local_operand(local_path),
         f"root@127.0.0.1:{_q(remote)}"],
        ["ssh", "-p", "2222", "root@127.0.0.1", f"{dpkg} -i {_q(remote)}"],
        ["ssh", "-p", "2222", "root@127.0.0.1", "uicache -a"]]

# ------------------------------------------------------- tweak backup/restore
BACKUP_CMD = ("dpkg -l; echo ---PREFS---; ls -1 /var/mobile/Library/"
              "Preferences 2>/dev/null; ls -1 /var/jb/var/mobile/Library/"
              "Preferences 2>/dev/null")
def parse_dpkg_list(text):
    pkgs = []
    for line in str(text or "").splitlines():
        m = re.match(r"^ii\s+(\S+)\s+(\S+)\s+(\S+)", line)
        if m:
            pkgs.append({"name": m.group(1), "version": m.group(2),
                         "arch": m.group(3)})
    return pkgs

def restore_plan(packages, layout="rootless"):
    if layout not in ("rootless", "rootful"):
        return False, f"unknown layout {layout!r} (rootless/rootful)", []
    names, invalid = [], []
    for p in packages or []:
        raw = str(p.get("name", "") if isinstance(p, dict) else p)
        if raw.startswith(("gsc.", "cy+")):
            continue
        # dpkg -l sometimes prints name:arch; strip a known arch.
        name = re.sub(r":(iphoneos-arm64|iphoneos-arm|all)$", "", raw)
        if not _valid_package(name):
            invalid.append(raw)
        elif name not in names:
            names.append(name)
    if invalid:
        return False, (f"REFUSED: invalid package name(s) in backup: "
                       f"{invalid[:5]}. Names are interpolated into an "
                       "apt command, so anything outside "
                       "[A-Za-z0-9+.-] refuses the whole restore."), []
    if not names:
        return False, "no packages in backup to restore", []
    if len(names) > 500:
        return False, f"REFUSED: {len(names)} packages is implausible " \
                      "for a tweak backup; refusing.", []
    apt = "/var/jb/usr/bin/apt" if layout == "rootless" else "apt"
    return True, (f"Restore {len(names)} packages via apt. Versions are "
                  "whatever your repos currently serve (exact old "
                  "versions may be gone); failures are reported, "
                  "nothing is forced with --force."), [
        ["ssh", "-p", "2222", "root@127.0.0.1", f"{apt} update"],
        ["ssh", "-p", "2222", "root@127.0.0.1",
         f"{apt} install -y " + " ".join(names)]]

# ------------------------------------------------------------ boot-loop fixer
def parse_dpkg_log(text):
    """dpkg.log lines: 'YYYY-MM-DD HH:MM:SS install pkg:arch <old> <new>'"""
    events = []
    for line in str(text or "").splitlines():
        m = re.match(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) "
                     r"(install|upgrade|remove) (\S+)", line)
        if m:
            events.append({"time": m.group(1), "action": m.group(2),
                           "package": m.group(3).split(":")[0]})
    return sorted(events, key=lambda e: e["time"], reverse=True)

def bootloop_plan(package, layout="rootless"):
    if layout not in ("rootless", "rootful"):
        return False, f"unknown layout {layout!r} (rootless/rootful)", []
    if not _valid_package(package):
        return False, "invalid package name", []
    if _is_essential_package(package):
        return False, (f"REFUSED: {package} is an essential/bootstrap "
                       "package; removing it breaks the jailbreak "
                       "itself, not just a tweak. Use the jailbreak's "
                       "own remove flow if that is really the goal."), []
    dpkg = "/var/jb/usr/bin/dpkg" if layout == "rootless" else "dpkg"
    return True, (f"Remove {package} (the suspected boot-loop tweak). "
                  "Boot with tweaks off first (checkm8: palera1n -s "
                  "safe mode; A12/A13 Dopamine: stock reboot, then "
                  "re-jailbreak with tweak injection disabled / safe "
                  "mode if offered) while you remove it."), [
        ["ssh", "-p", "2222", "root@127.0.0.1", f"{dpkg} -r {package}"],
        ["ssh", "-p", "2222", "root@127.0.0.1", "uicache -a"]]

# ------------------------------------------------------------- rescue ramdisk
def rescue_plan(ios_version, product_type=""):
    chip = devices.chip_of(product_type) if product_type else ""
    if product_type and chip not in devices.CHECKM8_CHIPS and chip != "A7":
        return False, (f"REFUSED: {product_type} ({chip}) is not checkm8 - "
                       "SSHRD ramdisk cannot boot on it."), []
    if not re.fullmatch(r"\d+\.\d+(\.\d+)?", str(ios_version or "")):
        return False, "need ramdisk iOS version close to device version", []
    return True, (
        "SSHRD_Script (verygenericname, official GitHub, pinned at "
        f"commit {SSHRD_COMMIT}) builds+boots an "
        "SSH ramdisk on checkm8 A7-A11 from DFU. HONEST LIMITS: the data "
        "volume is encrypted - on passcode devices most user files stay "
        "unreadable until the passcode unlocks SEP keys in a normal "
        "boot; ramdisk rescue works best for system/preboot files, "
        "activation records, onboard blobs, and devices with no "
        "passcode. Mount READ-ONLY first; this tool never mounts the "
        "data volume read-write in rescue mode."), \
        _pinned_clone(SSHRD_URL, "tools/SSHRD_Script", SSHRD_COMMIT) + [
        ["tools/SSHRD_Script/sshrd.sh", str(ios_version)],
        ["tools/SSHRD_Script/sshrd.sh", "boot"],
        ["tools/SSHRD_Script/sshrd.sh", "ssh"],
        # read-only mount assertion: explicit ro, never rw
        ["ssh", "-p", "2222", "root@127.0.0.1",
         "mount_apfs -o ro /dev/disk0s1s2 /mnt2"],
        ["scp", "-P", "2222", "-r",
         "root@127.0.0.1:" + _q("/mnt2/mobile/Media/DCIM"), "rescue/"]]

# --------------------------------------------------------------- blob saving
def blob_plan(product_type, ecid, ios_version="", board=""):
    if not re.fullmatch(r"(0x)?[0-9A-Fa-f]+", str(ecid or "")):
        return False, ("ECID must be hex/dec digits (Finder: click serial "
                      "number until ECID shows, or ideviceinfo)"), []
    if not re.fullmatch(r"[A-Za-z]+\d+,\d+", str(product_type or "")):
        return False, "need ProductType e.g. iPhone9,3", []
    if board and not re.fullmatch(r"[A-Za-z0-9]+", str(board)):
        return False, "invalid board config (e.g. d101ap)", []
    if ios_version and not re.fullmatch(r"\d+\.\d+(\.\d+)?",
                                         str(ios_version)):
        return False, "invalid iOS version", []
    cmd = ["tsschecker", "-d", product_type, "-e", str(ecid), "-s",
           "--save-path", f"blobs/{product_type}"]
    if board:
        cmd += ["-B", board]
    if ios_version:
        cmd += ["-i", str(ios_version)]
    else:
        cmd += ["-l"]
    return True, ("tsschecker (tihmstar lineage) saves SHSH2 blobs for "
                  "currently-signed versions only - blobs cannot be "
                  "created after Apple stops signing. Saved under "
                  f"blobs/{product_type}/; keep them backed up, they "
                  "are device+version specific."), [cmd]

# ------------------------------------------- downgrade / tethered feasibility
def _v(s):
    return devices.parse_version(s)

def downgrade_feasibility(product_type, current, target, has_blobs=False,
                          target_signed=False, tethered_ok=False):
    """Return (ok, method, explanation). Refuses impossible combos."""
    chip = devices.chip_of(product_type)
    name = devices.MODELS.get(product_type, ("unknown", ""))[0]
    if not chip:
        return False, "none", f"Unknown model {product_type}; refusing."
    if _v(target) >= _v(current):
        return False, "none", (f"Target iOS {target} is not older than "
                               f"current {current} - not a downgrade.")
    if target_signed:
        return True, "signed-restore", (f"iOS {target} is still signed "
                "for this device: normal Finder/Legacy iOS Kit restore, "
                "no blobs/exploit needed. Data wipe unless update-restore.")
    checkm8 = chip in devices.CHECKM8_CHIPS or chip == "A7"
    if not checkm8:
        return False, "none", (f"REFUSED: {name} ({chip}) has no BootROM "
                "exploit - unsigned downgrade/tethered boot is impossible "
                "regardless of blobs (A12+ SEP/Cryptex). Signed versions "
                "only.")
    # A11 SEP wall
    if chip == "A11" and _v(target) < _v("14.3"):
        return False, "none", ("REFUSED: A11 (iPhone 8/X) to iOS <14.3 - "
                "iOS 16 SEP/baseband is fully incompatible; activation/"
                "Touch ID/cellular break beyond usable. Not attempting.")
    if chip == "A11" and _v(current) >= _v("16.0") and _v(target) <= _v("15.8"):
        if not has_blobs and not tethered_ok:
            return False, "none", ("REFUSED: A11 16->14.3-15 untethered "
                    "needs saved SHSH blobs. No blobs = tethered-only "
                    "(accept tethered explicitly).")
        if not has_blobs:
            return True, "tethered-guide", (
                "A11 tethered downgrade (Semaphorin-class): computer at "
                "every boot, full wipe, SEP features (passcode/Face ID/"
                "Touch ID/Apple Pay) broken while on the old version, "
                "activation may fail. Guided flow only.")
        return True, "futurerestore-advanced", (
            "A11 iOS16->14.3-15 with blobs via Legacy iOS Kit/"
            "futurerestore: ADVANCED, SEP partially incompatible - "
            "expect broken SMS/iMessage/VPN/Touch ID resets, sideloading "
            "issues. Full wipe. Tethered re-boot not required if "
            "restore completes, but activation is the hard part.")
    if has_blobs:
        return True, "futurerestore", (
            f"{name} ({chip}) to iOS {target} with saved SHSH blobs via "
            "futurerestore/Legacy iOS Kit, latest compatible SEP/"
            "baseband. Full wipe. Check SEP/BB compatibility chart "
            "before starting; escape hatch = restore signed version.")
    # No blobs: tethered paths
    if chip in ("A9", "A9X", "A10", "A10X"):
        if not tethered_ok:
            return False, "turdus-merula-tethered", (
                "No blobs: only TETHERED downgrade (turdus merula SEP "
                "exploit, A9-A10X) - computer required at every boot, "
                "full wipe, passcode/Touch ID may break. Re-run "
                "accepting tethered to proceed.")
        return True, "turdus-merula-tethered", (
            f"{name} ({chip}) tethered downgrade to iOS {target} without "
            "blobs via turdus merula (sep.lol) / Legacy iOS Kit. "
            "TETHERED: every reboot needs the computer boot step. Full "
            "wipe. Passcode/Touch ID/SEP features may break. Escape "
            "hatch = restore currently-signed iOS in Finder.")
    if chip in ("A8", "A8X", "A11"):
        if not tethered_ok:
            return False, "tethered-guide", (
                "No blobs: only tethered downgrade/dualboot tools "
                "(Semaphorin/downr1n class) may apply - computer at "
                "every boot, full wipe, many broken features. Accept "
                "tethered explicitly to see the guided flow.")
        return True, "tethered-guide", (
            f"{name} ({chip}) tethered downgrade to iOS {target}: guided "
            "flow via Legacy iOS Kit / Semaphorin-class tools, custom "
            "firmware created locally by those tools from YOUR IPSW - "
            "this tool never ships a prebuilt flashable image. Every "
            "boot needs the computer. Full wipe.")
    return False, "none", f"No known downgrade path for {chip}."

TETHERED_WARNINGS = [
    "TETHERED: the phone will NOT boot alone - every reboot needs the "
    "computer boot step (DFU + tool). Dead battery away from computer = "
    "dead phone until you get home.",
    "FULL WIPE: all data erased. Back up first (Finder + tweak backup).",
    "SEP/baseband mismatch can break: passcode, Touch ID/Face ID, "
    "cellular, SMS/iMessage, VPN, sideloading, activation.",
    "Custom firmware is created LOCALLY by established tools "
    "(Legacy iOS Kit / futurerestore / turdus merula) from your own "
    "IPSW/blobs. This tool never provides a prebuilt flashable image.",
    "Escape hatch: restore the currently-signed iOS in Finder "
    "(recovery mode) - always available on checkm8 hardware.",
    "Abort any time before the restore starts; once flashing starts, "
    "do not unplug.",
]
def tethered_plan(product_type, current, target, has_blobs=False,
                  target_signed=False, blob_path="", ipsw_path="",
                  prompt=None):
    """Plan a tethered/futurerestore downgrade.

    futurerestore steps need the user's real blob + IPSW paths:
    pass blob_path/ipsw_path, or a prompt(label)->path callable to
    fill them in. With neither, the plan REFUSES rather than
    emitting <placeholder> arguments that would be run verbatim."""
    ok, method, why = downgrade_feasibility(
        product_type, current, target, has_blobs, target_signed,
        tethered_ok=True)
    if not ok:
        return False, method, why, []
    steps = _pinned_clone(LEGACY_IOS_KIT_URL, "tools/Legacy-iOS-Kit",
                          LEGACY_IOS_KIT_COMMIT)
    why += (f" Legacy-iOS-Kit is pinned at commit "
            f"{LEGACY_IOS_KIT_COMMIT}.")
    if method.startswith("futurerestore"):
        blob = str(blob_path or "")
        ipsw = str(ipsw_path or "")
        if prompt is not None:
            if not blob:
                blob = str(prompt("Path to your saved .shsh2 blob: ")
                           or "").strip()
            if not ipsw:
                ipsw = str(prompt(f"Path to your iOS {target} "
                                  "Restore IPSW: ") or "").strip()
        if not blob or not ipsw:
            return False, method, (why + " REFUSED: futurerestore needs "
                "your real blob (.shsh2) and IPSW paths; none were "
                "supplied and no prompt was available to fill them. "
                "Placeholder arguments are never emitted."), []
        for label, path, suffixes in (
                ("blob", blob, (".shsh2", ".shsh")),
                ("IPSW", ipsw, (".ipsw",))):
            if path.startswith("-") or "<" in path or ">" in path \
                    or any(c in path for c in ";|&`$\n\r") \
                    or not path.lower().endswith(suffixes):
                return False, method, (why + f" REFUSED: {label} path "
                    f"{path!r} is not a plain {'/'.join(suffixes)} "
                    "file path."), []
        steps.append(["futurerestore", "-t", _local_operand(blob),
                      "--latest-sep", "--latest-baseband",
                      _local_operand(ipsw)])
    return True, method, why, steps
