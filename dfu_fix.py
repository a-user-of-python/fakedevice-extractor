#!/usr/bin/env python3
"""FakeDevice Extractor - multi-device DFU diagnose/repair/extraction tool
(macOS Intel/Apple Silicon, Windows x86_64; no Homebrew/pip deps).

Diagnose first, safe repairs only, dry-run by default for every write.
Uses official palera1n v2.4 (downloaded + SHA-256 verified) and, if present,
libimobiledevice tools (irecovery / iproxy / ideviceinfo). Nothing is flashed,
no custom images, no syscfg/NAND writes, no raw Tristar I2C writes.
"""
import argparse, hashlib, html, json, os, platform, re, shutil, socket, subprocess, sys, time
from pathlib import Path
import devices as device_matrix
import host_platform
import fwtools
import safety
import detection

VERSION = "2.8"
HERE = Path(__file__).resolve().parent
TOOLS = HERE / "tools"
REPORTS = HERE / "reports"

# Official palera1n v2.4 release assets (github.com/palera1n/palera1n).
# Flags verified against the v2.4 binary's embedded help:
#   -l/--rootless (default)  -f/--fakefs (rootful)  -c/--setup-fakefs
#   --force-revert  -I/--device-info  -E/--enter-recovery  -n/--exit-recovery
#   -R/--reboot-device  -D/--dfuhelper  -p/-P pongo shell
PALERA1N = {
    "x86_64": ("palera1n-macos-x86_64",
               "a1a798c4b9d9f0c74794f7d8c3bd3a4c01eee1c874b4980096d26e9403293047"),
    "arm64": ("palera1n-macos-arm64",
              "950c357b6ae5df36128f6e42a3c6d371e55aeb69a5afcde276f096276210d0c9"),
}
PALERA1N_URL = "https://github.com/palera1n/palera1n/releases/download/v2.4/{name}"

LOG = []
def log(msg=""):
    print(msg)
    LOG.append(str(msg))

# --- Active-jailbreak protection (v1.1) -------------------------------------
# Dopamine (rootless) is INSTALLED AND IN USE on this phone. Its bootstrap
# lives in a randomized /private/preboot/<hash>/jb directory exposed through
# the /var/jb symlink (Procursus userland, ElleKit, Sileo, LaunchDaemons).
# /var/jb is therefore NEVER "stale leftovers": deleting/modifying it, or
# running palera1n --force-revert (which removes the /var/jb bootstrap),
# would destroy the working Dopamine install. Every write path in this tool
# is checked against PROTECTED_PATHS, and repair refuses those steps when
# Dopamine markers are detected.
PROTECTED_PATHS = ("/var/jb", "/private/preboot", "/var/mobile/Library/Dopamine",
                   "/var/mobile/Library/Preferences/com.opa334.Dopamine.plist")
DOPAMINE_MARKERS = ("/var/jb/.installed_dopamine", "/var/jb/basebins",
                    "/var/jb/usr/lib/ellekit.dylib", "/var/jb/Applications/Sileo.app")

def touches_protected(command):
    return safety.touches_protected(command)

def repair_plan(dopamine_present=False, disk_full=False, perms_damaged=False):
    """Pure: ordered repair steps this tool will offer. Never includes
    /var/jb deletion; force-revert excluded when Dopamine is present."""
    steps = ["nvram-repair (auto-boot=true, clear boot-args)"]
    if disk_full:
        steps.append("clear crash reports older than 7 days (disk full)")
    if perms_damaged:
        steps.append("chown /private/var/mobile top levels to mobile:mobile")
    if dopamine_present:
        steps.append("SKIP palera1n --force-revert: Dopamine bootstrap lives "
                     "in /var/jb and force-revert would remove it")
    else:
        steps.append("palera1n --force-revert (no Dopamine detected)")
    steps.append("NEVER: delete/modify /var/jb or /private/preboot "
                 "(active Dopamine rootless bootstrap)")
    return steps

def detect_dopamine(listing_text):
    """Pure: decide Dopamine presence from a marker-probe listing."""
    hits = [m for m in DOPAMINE_MARKERS if m.split("/")[-1] in listing_text
            or m in listing_text]
    return bool(hits), hits

def detect_palera1n(listing_text):
    return ".installed_palera1n" in (listing_text or "")

def remove_jailbreak_plan(dopamine_present=True, palera1n_present=False,
                          verified=True):
    """Pure: explicit remove-jailbreak flow. Dopamine removal is in-app
    (supported path); scripted bootstrap deletion is never offered."""
    if not verified:
        return ["ASSUME Dopamine present (state unverified - safe default)",
                "back up installed-package list over SSH if reachable",
                "reboot normally into NON-jailbroken state",
                "Dopamine app > Settings > Remove Jailbreak (see guide)",
                "verify markers gone + NVRAM auto-boot=true, then reboot",
                "NEVER scripted rm -rf of /var/jb or /private/preboot bootstrap"]
    if dopamine_present:
        return ["back up installed-package list (dpkg -l) to report folder",
                "warn: tweaks, Sileo packages and jailbreak settings are lost; "
                "regular apps/files/data are kept by Dopamine removal",
                "reboot normally into NON-jailbroken state (semi-untethered: "
                "reboot deactivates Dopamine, bootstrap stays until removed)",
                "TrollStore install: Dopamine > Settings > Actions > "
                "Remove Jailbreak > Continue, leave app open until done",
                "Sideloaded install: Dopamine > Settings > enable Remove "
                "Jailbreak switch > Continue, back to main screen, tap "
                "Remove Jailbreak, let exploit+removal finish",
                "Dopamine deletes its bootstrap (/private/preboot/<hash>/jb) "
                "and the /var/jb symlink itself - the supported mechanism",
                "verify: /var/jb gone, NVRAM auto-boot=true, normal reboot, "
                "plug-in stays in iOS",
                "NEVER scripted rm -rf of /var/jb while jailbroken (half-"
                "removed state / panic risk)"]
    if palera1n_present:
        return ["back up installed-package list (dpkg -l) to report folder",
                "warn: palera1n tweaks/packages lost on force-revert",
                "palera1n --force-revert (typed confirmation REMOVE-PALERA1N)",
                "verify: stock boot, NVRAM auto-boot=true, plug-in stays in iOS"]
    return ["no Dopamine or palera1n markers detected - nothing to remove",
            "if a jailbreak is actually present, run diagnose to verify state"]

def install_palera1n_plan(dopamine_present=True, rootful=False,
                          dopamine_removed=False):
    """Pure: install plan or refusal. Dopamine must be removed first."""
    if dopamine_present and not dopamine_removed:
        return ["REFUSE: Dopamine detected/assumed present",
                "palera1n rootless uses the same /var/jb bootstrap location; "
                "installing over Dopamine conflicts and can corrupt both",
                "run remove-jailbreak first (in-app Dopamine removal), "
                "reboot stock, then re-run install-palera1n "
                "--dopamine-removed"]
    kind = ("rootful fakefs (-c setup, then -f boot): creates a fake "
            "root filesystem, needs free space, long setup, higher "
            "data-loss risk if interrupted" if rootful else
            "rootless (-l, default): /var/jb bootstrap, recommended")
    return [f"download + SHA-256 verify official palera1n v2.4",
            "model guard: checkm8 A8-A11 devices only; refuse anything else",
            f"mode: {kind}",
            "DFU instructions for this checkm8 device (USB-A cable; button combo per model)",
            "typed confirmation INSTALL-PALERA1N before running palera1n",
            "run palera1n with logging; follow its DFU prompts",
            "post-boot: SSH-over-USB check (iproxy 2222 44), open palera1n "
            "loader app, install Sileo if prompted, set root password",
            "semi-tethered: every reboot returns to stock iOS until "
            "palera1n is run again from DFU",
            "auto-boot: after a normal reboot the device must boot stock "
            "unplugged and stay in iOS when plugged in; instant DFU on "
            "plug-in after removal = NVRAM/hardware, not palera1n",
            "undo: remove-jailbreak mode / palera1n --force-revert"]

def confirmation_ok(word, answer):
    return (answer or "").strip() == word

def run(cmd, timeout=60, check=False, input_text=None, quiet=False):
    """Run a command, log it, return (rc, combined_output).
    Every command passes safety.guard() first: protected jailbreak paths,
    NVRAM allowlist, binary allowlist, write gating."""
    allowed, reason, kind = safety.guard(cmd)
    log(f"$ {' '.join(str(c) for c in cmd)}  [{kind}]")
    if not allowed:
        log(f"  BLOCKED by safety layer: {reason}. Nothing was run.")
        return 126, ""
    try:
        env = None
        if (TOOLS / "lib").is_dir():
            env = dict(os.environ)
            env["LD_LIBRARY_PATH"] = str(TOOLS / "lib") + (
                os.pathsep + env["LD_LIBRARY_PATH"]
                if env.get("LD_LIBRARY_PATH") else "")
        kw = {"env": env} if env is not None else {}
        p = subprocess.run([str(c) for c in cmd], capture_output=True, text=True,
                           timeout=timeout, input=input_text, **kw)
        out = (p.stdout or "") + (p.stderr or "")
        if out.strip() and not quiet:
            log(out.rstrip())
        if check and p.returncode != 0:
            raise SystemExit(f"command failed ({p.returncode}): {cmd[0]}")
        return p.returncode, out
    except FileNotFoundError:
        log(f"  (not found: {cmd[0]})")
        return 127, ""
    except subprocess.TimeoutExpired:
        log(f"  (timed out after {timeout}s)")
        return 124, ""

def confirm_typed(word, prompt):
    log(prompt)
    try:
        ans = input(f"Type {word} to proceed, anything else aborts: ").strip()
    except (EOFError, KeyboardInterrupt):
        ans = ""
    if ans != word:
        log("Aborted (no confirmation). Nothing was written.")
        return False
    safety.set_context(confirmed=True)
    return True

# ---------------------------------------------------------------- parsing ---
APPLE_VID = "0x05ac"
def parse_usb_profiler(text):
    """Apple USB devices from system_profiler output (both the
    macOS 26+ SPUSBHostDataType and legacy SPUSBDataType formats)."""
    return detection.parse_system_profiler(text)

def mode_for_pid(pid):
    return detection.mode_for_pid(pid)

def parse_nvram(text):
    """Parse `nvram -p` (tab separated) or irecovery getenv/printenv output."""
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        m = re.match(r"^([A-Za-z0-9._-]+)\t(.*)$", line) or \
            re.match(r"^([A-Za-z0-9._-]*[-.][A-Za-z0-9._-]*)\s*[=:]\s*(.*)$", line)
        if m:  # v1.1: keep the full NVRAM dump, not just boot keys
            out[m.group(1)] = m.group(2).strip().strip('"')
        # irecovery getenv prints just the value sometimes; caller handles that
    return out

def parse_palera1n_info(text):
    info = {}
    for key in ("ProductType", "ProductVersion", "BuildVersion", "CPUID",
                "Model", "iOS", "Version"):
        m = re.search(rf"{key}\s*[:=]\s*([^\s;]+)", text)
        if m:
            info[key] = m.group(1)
    m = re.search(r"((?:iPhone|iPad|iPod)\d+,\d+)", text or "")
    if m:
        info.setdefault("ProductType", m.group(1))
    pp = device_matrix.parse_password_protected(text or "")
    if pp is not None:
        info["PasswordProtected"] = "true" if pp else "false"
    return info

def parse_ideviceinfo(text):
    """ideviceinfo 'Key: Value' output -> dict (ProductType/Version/...)."""
    info = {}
    for line in str(text or "").splitlines():
        m = re.match(r"^([A-Za-z][A-Za-z0-9]*):\s*(.+)$", line.strip())
        if m:
            info[m.group(1)] = m.group(2).strip()
    return info

def verdict(nvram, usb_fault_lines=0, instant_dfu_anywhere=None, disk_full=False,
            dopamine_present=False, tweak_usb_correlation=False):
    """Return (headline, [reasons/next steps]). Pure function, unit-tested."""
    ab = (nvram or {}).get("auto-boot", "").lower()
    ba = (nvram or {}).get("boot-args", "")
    if ab == "false":
        return ("LIKELY SOFTWARE: auto-boot=false",
                ["iBoot was told not to auto-boot, so plugging in lands in "
                 "recovery/DFU instead of iOS. This is a leftover from "
                 "checkm8/palera1n/Linux tethered-boot workflows.",
                 "Fix: run `nvram` mode repair (sets auto-boot=true), then "
                 "unplug, boot normally, and plug in again to test."])
    steps = []
    if dopamine_present:
        steps.append("Dopamine rootless jailbreak detected in /var/jb - that "
                     "is normal/in-use, NOT a fault and NOT leftovers. "
                     "This tool never deletes or modifies /var/jb.")
    if tweak_usb_correlation:
        steps.append("A tweak/daemon name appears in USB/accessory log lines "
                     "- try Dopamine safe mode / disable recent tweaks and "
                     "retest plug-in before blaming hardware.")
    if ba:
        steps.append(f"Stray boot-args present ({ba!r}) - clear them in nvram "
                     "repair mode; they can break normal boot.")
    if disk_full:
        steps.append("Data volume is (nearly) full - clear crash-log/cache "
                     "bloat in repair mode; a full disk can break boot/services.")
    if usb_fault_lines > 0:
        steps.append(f"{usb_fault_lines} USB/accessory/Tristar fault lines in "
                     "logs - points at the Lightning path, not the filesystem.")
    if instant_dfu_anywhere:
        steps.append("Instant DFU on any computer/cable + clean NVRAM = "
                     "hardware. A filesystem tool cannot fix a failed "
                     "Tristar (NXP 610A3B, U4001) or dock flex.")
        steps += hardware_steps()
        return ("LIKELY HARDWARE: Tristar/dock/cable", steps)
    if steps:
        return ("POSSIBLE SOFTWARE CAUSES FOUND", steps)
    return ("NVRAM CLEAN - TEST THE HARDWARE PATH",
            ["auto-boot/boot-args look normal. If it still drops to DFU the "
             "instant it is plugged in (any cable/computer), it is hardware."]
            + hardware_steps())

def hardware_steps():
    return [
        "1. Different known-good Lightning cable (USB-A end preferred for palera1n).",
        "2. Different USB port / different computer; no hub.",
        "3. Wall-charger test: does it charge/boot normally on a wall adapter?",
        "4. Inspect/clean the Lightning port; try a replacement dock flex if you have one.",
        "5. Still instant-DFU: Tristar 610A3B (U4001) replacement - microsoldering. "
        "checkm8 cannot read/write Tristar firmware; it is a fixed-function "
        "mux/auth chip with no user-flashable image (see README).",
    ]

# ------------------------------------------------------------------ tools ---
def ensure_palera1n(download=False):
    """Verified tools/palera1n only. No PATH fallback (an unverified
    binary on PATH is never run), and no download unless the caller
    explicitly passes download=True (check/preview paths must not
    fetch). Partial downloads go to .part and are deleted on failure."""
    host = host_platform.detect()
    if host["is_windows"]:
        log(host_platform.checkm8_refusal("install-palera1n", host))
        return None
    arch = host["arch"]
    if arch not in PALERA1N:
        log(f"No palera1n build for host arch {arch!r}; refusing.")
        return None
    name, sha = PALERA1N[arch]
    dest = TOOLS / "palera1n"
    if dest.is_symlink():
        log("tools/palera1n is a symlink - refusing to follow it.")
        dest.unlink()
    elif dest.exists():
        if dest.is_file() and hashlib.sha256(dest.read_bytes()).hexdigest() == sha:
            if os.name != "nt" and not os.access(dest, os.X_OK):
                dest.chmod(0o755)
            return dest
        log("Existing tools/palera1n checksum mismatch - deleting it "
            "(unverified binaries are never run).")
        dest.unlink()
    if not download:
        return None
    TOOLS.mkdir(exist_ok=True)
    part = TOOLS / "palera1n.part"
    part.unlink(missing_ok=True)
    url = PALERA1N_URL.format(name=name)
    log(f"Downloading official palera1n v2.4 ({name}) ...")
    rc, _ = run(["curl", "-fL", "--proto", "=https",
                 "--proto-redir", "=https", "--progress-bar",
                 "-o", part, url], timeout=300)
    if rc != 0 or not part.exists():
        part.unlink(missing_ok=True)
        if dest.exists() and hashlib.sha256(dest.read_bytes()).hexdigest() != sha:
            dest.unlink()
        log("Download failed (partial file deleted). Get palera1n "
            "manually from https://palera.in, verify its SHA-256, and "
            "put the binary at tools/palera1n.")
        return None
    h = hashlib.sha256(part.read_bytes()).hexdigest()
    if h != sha:
        log(f"CHECKSUM MISMATCH! expected {sha}, got {h}. Refusing + "
            "deleting partial download.")
        part.unlink(missing_ok=True)
        if dest.exists() and hashlib.sha256(dest.read_bytes()).hexdigest() != sha:
            dest.unlink()
        return None
    part.replace(dest)
    if os.name != "nt":
        dest.chmod(0o755)
    if platform.system() == "Darwin":
        run(["xattr", "-dr", "com.apple.quarantine", dest])
    log("palera1n v2.4 checksum OK.")
    return dest

def find_tool(name):
    """tools/<name> or PATH, but only if it exists AND is executable
    (a non-executable file is not a tool). Symlinks in tools/ are not
    followed."""
    for cand in host_platform.tool_candidates(name):
        p = TOOLS / cand
        # Windows has no exec bit; .exe presence is the signal.
        if p.is_file() and not p.is_symlink() and \
                (os.name == "nt" or os.access(p, os.X_OK)):
            return p
        w = shutil.which(cand)
        if w and Path(w).is_file() and \
                (os.name == "nt" or os.access(w, os.X_OK)):
            return Path(w)
    return None

def missing_libimobile_note():
    present = {t: find_tool(t) for t in ("irecovery", "ideviceinfo",
                                         "iproxy", "idevice_id")}
    for line in detection.missing_tools_note(present):
        log(line)

DFU_INSTRUCTIONS = """
DFU mode (for palera1n/checkm8; combo depends on the model):
  iPhone 7 / 8 / X: plug in (USB-A Lightning cable preferred), hold
  Side + Volume Down 8s, release Side, keep holding Volume Down 5s.
  iPhone 6s / SE (1st gen) / iPads with Home button: Home + Side/Top
  8s, release Side/Top, keep holding Home 5s.
  Screen stays black = DFU. Apple logo / recovery screen = too long.
Exit DFU/recovery without restoring: hold the same combo ~10s to logo.
"""

# ------------------------------------------------------------------ modes ---
def mode_check(args):
    log("=== CHECK (read-only) ===")
    host = host_platform.detect()
    log(f"Host: {host['label']}")
    for note in host["notes"]:
        log("NOTE: " + note)
    # Layered stdlib detection (v2.6): ioreg/SPUSBHostDataType/
    # usbmuxd on macOS - SPUSBDataType alone returns EMPTY on
    # macOS 26 (renamed), which hid Finder-visible DFU/recovery
    # devices. No libimobiledevice required for detection.
    devices, layer_notes = detection.detect_devices(
        lambda cmd: run(cmd, timeout=30, quiet=True), host)
    for note in layer_notes:
        log("detect: " + note)
    if devices:
        for line in detection.describe(devices):
            log(line)
        top = devices[0]
        if top["mode"] in ("DFU", "recovery"):
            log(f"Device IS present in {top['mode']} mode "
                f"(PID {top['pid']}) - Finder/usbmuxd may show it "
                "differently; the USB PID is the truth. palera1n "
                "DFU helper / jailbreak flows can use it directly, "
                "no libimobiledevice needed.")
    else:
        log("No Apple USB device seen on any layer (ioreg/USB/"
            "usbmuxd). Cable/port problem, or phone is off/in a "
            "state USB does not enumerate. Try USB-A cable, direct "
            "port. If Finder shows it, replug and re-run Check - "
            "and paste this output.")
    mux_dev = next((d for d in devices if d.get("source") == "usbmuxd"),
                   None)
    # Check is read-only: cached verified palera1n only, never a
    # download during a check.
    pale = ensure_palera1n(download=False)
    info = {}
    if pale:
        rc, out = run([pale, "-I"], timeout=30)
        info = parse_palera1n_info(out)
        if info:
            log(f"palera1n -I: {info}")
    else:
        log("No verified cached palera1n in tools/ - check continues "
            "without it (nothing downloaded during a check).")
    idev = find_tool("ideviceinfo")
    if idev:
        rc, out = run([idev], timeout=30)
        parsed = parse_ideviceinfo(out)
        for k in ("ProductType", "ProductVersion", "BuildVersion",
                  "PasswordProtected", "DeviceName", "ModelNumber"):
            if parsed.get(k):
                info[k] = parsed[k]
        if parsed:
            log(f"ideviceinfo: ProductType={info.get('ProductType','?')} "
                f"ProductVersion={info.get('ProductVersion','?')} "
                f"Build={info.get('BuildVersion','?')}")
    else:
        missing_libimobile_note()
    if mux_dev and not info.get("ProductType"):
        lock_info, lock_err = detection.lockdown_get_values(
            mux_dev.get("device_id"), host=host)
        for k, v in lock_info.items():
            info.setdefault(k, v)
        if lock_info:
            log(f"lockdown (usbmuxd, no libimobiledevice): {lock_info}")
        elif lock_err:
            log("lockdown query: " + lock_err +
                " (normal if device not trusted/paired yet)")
    pt = info.get("ProductType", "")
    if pt:
        r = device_matrix.route(pt, info.get("ProductVersion", ""))
        log(f"Device: {r['name']} ({pt}, {r['chip'] or '?'}) "
            f"iOS {info.get('ProductVersion') or '?'} -> "
            f"{r['exploit']} [{r['level']}]")
        if not device_matrix.is_checkm8_model(pt):
            log(f"WARNING: {pt} is not a checkm8 (A8-A11) device; "
                "palera1n write modes will refuse it.")
    log(DFU_INSTRUCTIONS)
    log("Next: `nvram` mode (most likely software cause), then `diagnose`.")
    return devices, info

def parse_irecovery_query(text):
    """Parse `irecovery -q` KEY: value lines (MODE/PRODUCT/CPID/ECID...)."""
    out = {}
    for line in (text or "").splitlines():
        m = re.match(r"^([A-Z][A-Z0-9_]*):\s*(.+)$", line.strip())
        if m:
            out[m.group(1)] = m.group(2).strip()
    return out

def parse_getenv(text, var):
    """Value from `irecovery -c 'getenv <var>'` output, or '' if unset.
    iBoot prints just the value; errors/unset print nothing useful."""
    lines = [l.strip() for l in (text or "").splitlines() if l.strip()]
    for line in lines:
        if "error" in line.lower() or "not found" in line.lower():
            return ""
    if not lines:
        return ""
    v = lines[-1]
    if v.lower().startswith(var.lower()):
        v = v[len(var):].lstrip("=:\t ").strip()
    return v if len(v) < 200 else ""

def recovery_diagnostics(irec=None):
    """Read-only recovery diagnostics: irecovery -q + getenv reads.
    Captures a log under reports/. Returns (query_dict, nvram_dict)."""
    irec = irec or find_tool("irecovery")
    if not irec:
        return None, None
    log("irecovery present. Reading recovery info + NVRAM (read-only;")
    log("device must be in recovery mode for getenv to answer).")
    rc, out = run([irec, "-q"], timeout=30)
    query = parse_irecovery_query(out)
    if query:
        log(f"Recovery query: MODE={query.get('MODE','?')} "
            f"PRODUCT={query.get('PRODUCT','?')} "
            f"CPID={query.get('CPID','?')} ECID={query.get('ECID','?')}")
    vals = {}
    for var in ("auto-boot", "boot-args"):
        rc, out = run([irec, "-c", f"getenv {var}"], timeout=30)
        v = parse_getenv(out, var)
        if v:
            vals[var] = v
    try:
        REPORTS.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        (REPORTS / f"recovery-diagnostics-{stamp}.log").write_text(
            "\n".join(LOG[-40:]) + "\n")
        log(f"Recovery log captured: reports/recovery-diagnostics-{stamp}.log")
    except OSError:
        pass
    return query, vals

def read_nvram_via_irecovery():
    _q, vals = recovery_diagnostics()
    return vals

def ensure_irecovery(args):
    """Download the verified libimobiledevice bundle if irecovery is
    missing. Downloading is not a device write, but still confirmed;
    dry-run never downloads."""
    irec = find_tool("irecovery")
    if irec:
        return irec
    if getattr(args, "dry_run", True) or getattr(args, "no_download", False):
        log("[dry-run] Would download irecovery/ideviceinfo/iproxy "
            "(Legacy iOS Kit builds, pinned commit, SHA-256 verified) "
            "into tools/. Re-run with --write to fetch.")
        return None
    import downloader
    def _confirm(key):
        try:
            ans = input("Download irecovery bundle (Legacy iOS Kit, "
                        "hash-verified)? [y/N]: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            ans = ""
        return ans == "y"
    downloader.ensure_tool("libimobiledevice", confirm=_confirm, log=log)
    return find_tool("irecovery")

def mode_nvram(args):
    safety.set_context(write_allowed=bool(getattr(args, "write", False)))
    """Returns 0 on success/preview, nonzero on refusal/failure.
    Dry-run is honoured in EVERY branch: no download, no confirmation
    prompt, no palera1n -n, no setenv."""
    log("=== NVRAM (auto-boot / boot-args) ===")
    log("Why this first: palera1n/checkm8 and tethered-Linux workflows set")
    log("auto-boot=false so the device waits in recovery/DFU for the host to")
    log("send a boot chain. If that was left behind, plugging in = instant")
    log("DFU/recovery even though iOS itself is fine. A restore does not")
    log("always clear it.")
    vals = read_nvram_via_irecovery()
    if vals is None:
        ensure_irecovery(args)
        vals = read_nvram_via_irecovery()
    if vals is None:
        log("No irecovery. Options:")
        log(" a) `diagnose` mode (write) jailbreaks rootless and reads "
            "`nvram -p` over SSH; already-jailbroken diagnose is read-only.")
        log(" b) Exit-recovery: with phone in recovery, `palera1n -n`")
        log("    sets auto-boot and reboots - that IS the repair, blind but")
        log("    standard/safe. Only after typed confirmation, write mode.")
        if args.dry_run:
            log("[dry-run] Would run palera1n -n (exit recovery) after "
                "confirmation. Nothing downloaded or run. Re-run with "
                "--write.")
            return 0
        pale = ensure_palera1n(download=not args.no_download)
        if not pale:
            log("No verified palera1n available - nothing run.")
            return 1
        if not model_guard_ok(pale):
            return 1
        if not confirm_typed("EXIT-RECOVERY",
                "Run palera1n -n (exit recovery: set auto-boot, reboot)?"):
            return 1
        rc, _ = run([pale, "-n"], timeout=60)
        if rc != 0:
            log(f"palera1n -n FAILED rc={rc} - not claiming repair.")
            return rc or 1
        log("Now unplug, boot normally, plug in again. Still instant DFU "
            "=> run diagnose / hardware verdict.")
        return 0
    log(f"Current NVRAM: {vals}")
    head, steps = verdict(vals)
    log(head)
    for s_ in steps:
        log(" - " + s_)
    if vals.get("auto-boot", "").lower() == "false" or vals.get("boot-args"):
        if args.dry_run:
            log("[dry-run] Would run: irecovery -c 'setenv auto-boot true', "
                "'setenv boot-args', 'saveenv', 'reboot'. Re-run with --write.")
            return 0
        if not confirm_typed("WRITE-NVRAM",
                "Set auto-boot=true and clear boot-args, then reboot?"):
            return 1
        irec = find_tool("irecovery")
        if not irec:
            log("irecovery disappeared - nothing written.")
            return 1
        for cmd in ("setenv auto-boot true", "setenv boot-args", "saveenv"):
            rc, _ = run([irec, "-c", cmd], timeout=30)
            if rc != 0:
                log(f"NVRAM write FAILED rc={rc} at {cmd!r} - stopping, "
                    "no reboot, repair NOT claimed.")
                return rc or 1
        after = read_nvram_via_irecovery()
        log(f"After: {after}")
        rc, _ = run([irec, "-c", "reboot"], timeout=30)
        if rc != 0:
            log(f"NVRAM written but reboot FAILED rc={rc}.")
            return rc or 1
        log("Test: boot unplugged, then plug in. Fixed = stays in iOS.")
    elif not args.dry_run:
        log("NVRAM looks clean. If it still recovery-loops, exit "
            "recovery via irecovery -n (reboot, no NVRAM change):")
        if confirm_typed("EXIT-RECOVERY", "Run irecovery -n (reboot)?"):
            irec = find_tool("irecovery")
            rc, _ = run([irec, "-n"], timeout=30)
            if rc != 0:
                log(f"irecovery -n FAILED rc={rc}.")
                return rc or 1
            log("Reboot sent. Falls back to recovery again = boot "
                "chain/hardware, not auto-boot.")
    return 0

SSH_READONLY = [
    # --- system ---
    ("ios", "sw_vers 2>/dev/null; uname -a; sysctl -n hw.machine kern.osversion "
            "kern.boottime 2>/dev/null; uptime"),
    ("system-state", "sysctl -n vm.loadavg vm.swapusage 2>/dev/null; "
                     "memory_pressure 2>/dev/null | head -20; "
                     "ls -lt /private/var/mobile/Library/Logs/CrashReporter/ 2>/dev/null | grep -i jetsam | head"),
    ("thermal", "ioreg -r -c AppleSmartBattery 2>/dev/null | grep -i -E 'temperature|thermal' | head; "
                "log show --last 6h --predicate 'eventMessage CONTAINS[c] \"thermal\"' 2>/dev/null | tail -20"),
    ("baseband-wifi-bt", "ioreg -l 2>/dev/null | grep -i -E 'baseband|modem|wifi|bluetooth|firmware-version' | head -40; "
                         "nvram -p 2>/dev/null | grep -i -E 'baseband|wifi|bluetooth'"),
    # --- boot chain ---
    ("nvram-full", "nvram -p 2>/dev/null"),
    ("boot-info", "sysctl -n kern.bootargs 2>/dev/null; ls -la /private/preboot/ 2>/dev/null | head -20; "
                  "cat /private/var/mobile/Library/Logs/CrashReporter/*.panic 2>/dev/null | head -5; "
                  "ls -lt /private/var/mobile/Library/Logs/CrashReporter/ 2>/dev/null | grep -i -E 'panic|reset|watchdog' | head"),
    ("panics", "ls -lt /private/var/mobile/Library/Logs/CrashReporter/ 2>/dev/null | head -30"),
    # --- jailbreak state (read-only; /var/jb is ACTIVE Dopamine) ---
    ("jb-state", "ls -la /var/jb 2>&1 | head -5; readlink /var/jb 2>/dev/null; "
                 "ls -la /var/jb/.installed_dopamine /var/jb/basebins /var/jb/usr/lib/ellekit.dylib "
                 "/var/jb/Applications/Sileo.app /.installed_palera1n 2>&1 | head -20; "
                 "du -sh /var/jb 2>/dev/null; "
                 "cat /var/jb/.installed_dopamine 2>/dev/null; "
                 "ls /var/jb/Library/LaunchDaemons/ 2>/dev/null; "
                 "ls /var/jb/Library/MobileSubstrate/DynamicLibraries/ 2>/dev/null | head -40; "
                 "ps aux 2>/dev/null | grep -i -E 'ellekit|substrate|jbserver|dopamine' | grep -v grep | head"),
    # --- filesystem health ---
    ("disk", "df -h; df -i / /private/var 2>/dev/null"),
    ("apfs", "mount; ls /private/var/ 2>/dev/null | head -50; "
             "diskutil apfs list 2>/dev/null | head -40; "
             "ls /private/var/mobile/Library/Preferences/ 2>/dev/null | wc -l"),
    ("plist-scan", "for f in /private/var/mobile/Library/Preferences/com.apple.springboard.plist "
                   "/private/var/preferences/SystemConfiguration/preferences.plist; do "
                   "plutil -lint $f 2>&1; done; ls -ld /private/var/mobile /private/var/mobile/Library"),
    ("crashlogs", "ls -lt /private/var/mobile/Library/Logs/CrashReporter/ 2>/dev/null | head -30; "
                  "du -sh /private/var/mobile/Library/Logs/CrashReporter 2>/dev/null"),
    # --- USB / Tristar / charging ---
    ("battery", "ioreg -r -c AppleSmartBattery 2>/dev/null | head -80"),
    ("usb-timeline", "log show --last 24h --predicate 'eventMessage CONTAINS[c] \"tristar\" OR "
                     "eventMessage CONTAINS[c] \"accessory\" OR eventMessage CONTAINS[c] \"lightning\" OR "
                     "eventMessage CONTAINS[c] \"usb\" OR eventMessage CONTAINS[c] \"charging\" OR "
                     "eventMessage CONTAINS[c] \"mfi\" OR eventMessage CONTAINS[c] \"dock\"' "
                     "2>/dev/null | tail -150"),
    ("usb-log", "log show --last 2h --predicate 'eventMessage CONTAINS[c] \"tristar\" OR "
                "eventMessage CONTAINS[c] \"accessory\" OR eventMessage CONTAINS[c] \"usb\"' "
                "2>/dev/null | tail -80"),
    ("tristar-ioreg", "ioreg -l 2>/dev/null | grep -i -E 'tristar|610a|accessory|lightning|AppleUSB|dock' | head -60"),
    ("dmesg-usb", "dmesg 2>/dev/null | grep -i -E 'tristar|accessory|usb|lightning|charging|mfi' | tail -60"),
]

def ssh_cmd(remote, timeout=60):
    # BatchMode: never hang on a password/host-key prompt.
    return run(["ssh", "-p", "2222", "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=" +
                ("NUL" if os.name == "nt" else "/dev/null"),
                "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
                "-o", "ServerAliveInterval=15",
                "-o", "ServerAliveCountMax=2",
                "root@127.0.0.1", remote],
               timeout=timeout)

def start_iproxy(port=2222, wait_seconds=5.0):
    """Start iproxy and verify the child is alive AND the local port
    accepts connections before returning it. A dead/blocked iproxy
    returns None instead of a corpse every SSH call then hangs on."""
    iproxy = find_tool("iproxy")
    if not iproxy:
        log("iproxy not found - cannot SSH over USB. Install libimobiledevice "
            "any way you like, or read the report commands in README and run "
            "them in a terminal app on the device.")
        return None
    log(f"$ iproxy {port} 44  (background; palera1n/Dopamine dropbear "
        "SSH is device port 44)")
    try:
        p = subprocess.Popen([str(iproxy), str(port), "44"],
                             stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
    except OSError as e:
        log(f"iproxy failed to start ({e}).")
        return None
    deadline = time.time() + wait_seconds
    while time.time() < deadline:
        if p.poll() is not None:
            log(f"iproxy exited immediately rc={p.returncode} "
                f"(port {port} busy?). SSH unavailable.")
            return None
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return p
        except OSError:
            time.sleep(0.2)
    if p.poll() is not None:
        log(f"iproxy exited rc={p.returncode}. SSH unavailable.")
        return None
    log(f"iproxy is running but port {port} never accepted a "
        "connection - terminating it, SSH unavailable.")
    try:
        p.terminate()
    except Exception:
        pass
    return None

_LAST_DEVICE_INFO = {}

def _a11_passcode_gate(info):
    """A11: refuse jailbreak with a passcode set; unknown state needs
    an explicit typed attestation. iOS 16 ever-passcode = reset."""
    pt = (info or {}).get("ProductType", "")
    if not device_matrix.is_a11(pt):
        return True
    ver = (info or {}).get("ProductVersion", "")
    pp_raw = (info or {}).get("PasswordProtected", "")
    pp = True if str(pp_raw).lower() == "true" else \
        False if str(pp_raw).lower() == "false" else None
    for w in device_matrix.a11_warnings(pt, ver, pp):
        log("A11 WARNING: " + w)
    if pp is True:
        log("REFUSE: A11 device with passcode ON. palera1n on A11 "
            "requires NO passcode while jailbroken"
            + ("; on iOS 16, if a passcode was EVER set since restore, "
               "the device must be reset first (official docs)."
               if ver and device_matrix.parse_version(ver) >= (16, 0, 0)
               else ". Disable it first."))
        return False
    if pp is None:
        return confirm_typed(
            "A11-NO-PASSCODE",
            "Passcode state could not be detected. Type the word only "
            "if this A11 device has NO passcode set"
            + (" and none was ever set on iOS 16 since restore"
               if ver and device_matrix.parse_version(ver) >= (16, 0, 0)
               else "") + ":")
    return True

def _jailbreak_guard(pale, args, what="jailbreak"):
    """Model + iOS + A11-passcode + Dopamine guard before any
    palera1n jailbreak boot (diagnose/bootmon/install)."""
    if not pale:
        log("No verified palera1n available - nothing run.")
        return False
    if not model_guard_ok(pale):
        return False
    info = _LAST_DEVICE_INFO
    ver = info.get("ProductVersion", "")
    if ver and device_matrix.parse_version(ver) < (15, 0, 0):
        log(f"REFUSE: iOS {ver} is below palera1n's iOS 15.0 minimum. "
            "For iOS 12.0-14.8.1 checkm8 devices use checkra1n "
            "(see device-matrix / download-tools).")
        return False
    if not _a11_passcode_gate(info):
        return False
    if not getattr(args, "already_jailbroken", False) \
            and not getattr(args, "dopamine_removed", False):
        dopamine, _palera, verified, _out = probe_jb_state()
        if verified and dopamine:
            log(f"REFUSE {what}: Dopamine detected in /var/jb. "
                "palera1n over Dopamine conflicts; remove Dopamine "
                "in-app first (remove-jailbreak), reboot stock, retry.")
            return False
        if not verified:
            log("Dopamine state unverified (SSH unreachable - normal in "
                "DFU/stock). If Dopamine is installed on this device, "
                "STOP: remove it in-app before palera1n.")
    return True

def mode_diagnose(args, tristar_only=False):
    safety.set_context(write_allowed=bool(getattr(args, "write", False)))
    """Dry-run: preview only unless already jailbroken (then the
    report itself is read-only). Never jailbreaks in preview."""
    log("=== DIAGNOSE (read-only report) ===")
    if tristar_only and not args.already_jailbroken:
        log("REFUSED: tristar evidence is read-only over SSH and only "
            "runs when already jailbroken. This tool will not jailbreak "
            "a device just to read Tristar logs.")
        return 1
    if not args.already_jailbroken:
        if args.dry_run:
            log("[dry-run] Preview: would (1) download+verify palera1n "
                "if needed, (2) model/Dopamine/A11 guards, (3) typed "
                "JAILBREAK confirmation, (4) palera1n "
                + ("-c then -f (rootful fakefs)" if args.rootful
                   else "-l (rootless)")
                + ", (5) read-only SSH report. Nothing downloaded, "
                "booted, or written. Re-run with --write, or "
                "--already-jailbroken for a read-only report.")
            return 0
        pale = ensure_palera1n(download=not args.no_download)
        if not _jailbreak_guard(pale, args, "diagnose jailbreak"):
            return 1
        if args.rootful:
            log("ROOTFUL requested: palera1n -c creates a fakefs (needs "
                "free space, can take a long time, data-loss risk if "
                "interrupted), then -f boots it.")
            if not confirm_typed("ROOTFUL",
                                 "Proceed with rootful fakefs setup+boot?"):
                return 1
            rc, _ = run([pale, "-c"], timeout=1800)
            if rc != 0:
                log(f"palera1n -c FAILED rc={rc} - not booting rootful, "
                    "no report claimed.")
                return rc or 1
            rc, _ = run([pale, "-f"], timeout=600)
            if rc != 0:
                log(f"palera1n -f FAILED rc={rc}.")
                return rc or 1
        else:
            log("Booting palera1n rootless (default, -l). Follow its DFU prompts.")
            log(DFU_INSTRUCTIONS)
            if not confirm_typed("JAILBREAK", "Run palera1n -l now?"):
                return 1
            rc, _ = run([pale, "-l"], timeout=600)
            if rc != 0:
                log(f"palera1n -l FAILED rc={rc} - jailbreak not "
                    "claimed, no SSH report.")
                return rc or 1
    proxy = start_iproxy()
    stamp = time.strftime("%Y%m%d-%H%M%S")
    report_dir = REPORTS / stamp
    report_dir.mkdir(parents=True, exist_ok=True)
    log("SSH: root@127.0.0.1:2222, default password is 'alpine' if unchanged.")
    nvram_vals, usb_faults, disk_full = {}, 0, False
    dopamine_present, tweak_corr, sections = False, False, {}
    cmds = [c for c in SSH_READONLY
            if not tristar_only or c[0] in ("usb-log", "usb-timeline",
                                            "tristar-ioreg", "dmesg-usb",
                                            "battery", "nvram-full", "jb-state")]
    for name, remote in cmds:
        rc, out = ssh_cmd(remote)
        (report_dir / f"{name}.txt").write_text(out)
        sections[name] = out
        if name == "nvram-full":
            nvram_vals = parse_nvram(out)
        if name == "jb-state":
            dopamine_present, hits = detect_dopamine(out)
            if dopamine_present:
                log(f"Dopamine detected ({hits}) - /var/jb is ACTIVE, protected.")
        if name in ("usb-timeline", "usb-log") and re.search(
                r"ellekit|substrate|tweak|\.dylib", out, re.I):
            tweak_corr = True
        if name in ("usb-log", "dmesg-usb"):
            usb_faults += len(re.findall(r"fail|error|fault|timeout", out, re.I))
        if name == "disk" and re.search(r"\b(9[5-9]|100)%", out):
            disk_full = True
    head, steps = verdict(nvram_vals, usb_faults, disk_full=disk_full,
                          dopamine_present=dopamine_present,
                          tweak_usb_correlation=tweak_corr)
    summary = [f"Verdict: {head}"] + [" - " + s for s in steps]
    (report_dir / "VERDICT.txt").write_text("\n".join(summary) + "\n")
    (report_dir / "summary.html").write_text(
        render_summary_html(head, steps, sections, dopamine_present,
                            usb_faults, disk_full))
    (report_dir / "session.log").write_text("\n".join(LOG))
    log("\n".join(summary))
    log(f"Report saved locally: {report_dir} (never uploaded anywhere).")
    if proxy:
        proxy.terminate()
    return 0

def render_summary_html(head, steps, sections, dopamine_present,
                        usb_faults, disk_full):
    def light(bad, warn=False):
        return "#c0392b" if bad else ("#e67e22" if warn else "#27ae60")
    rows = [
        ("Verdict", light("HARDWARE" in head, "POSSIBLE" in head), head),
        ("Dopamine /var/jb", light(False), "ACTIVE - protected, never modified"
         if dopamine_present else "not detected"),
        ("USB/Tristar faults", light(usb_faults > 5, usb_faults > 0),
         f"{usb_faults} fault lines"),
        ("Disk", light(disk_full), "nearly full" if disk_full else "ok"),
    ]
    trs = "".join(f'<tr><td><span style="color:{c}">\u25cf</span> {html.escape(n)}</td>'
                  f"<td>{html.escape(v)}</td></tr>" for n, c, v in rows)
    lis = "".join(f"<li>{html.escape(s)}</li>" for s in steps)
    secs = "".join(f"<h2>{html.escape(k)}</h2><pre>{html.escape(v[:6000])}</pre>"
                   for k, v in sections.items())
    return ("<!doctype html><meta charset=utf-8><title>FakeDevice Extractor diagnosis</title>"
            "<body style='font-family:system-ui;max-width:900px;margin:2em auto'>"
            f"<h1>FakeDevice Extractor - device diagnosis</h1><table>{trs}</table><ul>{lis}</ul>"
            f"{secs}</body>")

def mode_tristar(args):
    log("=== TRISTAR (read-only) ===")
    log("Tristar (e.g. iPhone 7: NXP 610A3B, U4001) is a fixed-function Lightning/USB")
    log("mux + accessory-auth controller. There is NO user-flashable firmware")
    log("image to read or write. checkm8 runs code on the AP; the AP")
    log("talks to Tristar over I2C registers + interrupt lines, and that")
    log("register map is not publicly documented. This tool will NOT attempt")
    log("raw I2C writes: undocumented, could misconfigure mux/charging, and")
    log("zero repair value if the chip is electrically damaged.")
    log("What we CAN do: read kernel/accessory/USB logs + IORegistry + charging")
    log("state over jailbroken SSH and look for fault evidence.")
    rc = mode_diagnose(args, tristar_only=True)
    log("If logs show accessory/USB faults, or NVRAM is clean and DFU entry is")
    log("instant on every cable/computer: Tristar/dock replacement "
        "(microsoldering) is the fix, not software.")
    return rc

def mode_repair(args):
    safety.set_context(write_allowed=bool(getattr(args, "write", False)))
    log("=== REPAIR (each step separately confirmed; dry-run default) ===")
    log("PROTECTED: /var/jb + /private/preboot hold the ACTIVE Dopamine")
    log("rootless bootstrap. This tool never deletes/modifies them, and")
    log("refuses palera1n --force-revert when Dopamine is detected.")
    if args.dry_run:
        log("[dry-run] Repair plan (Dopamine assumed present until proven "
            "otherwise - safe default):")
        for s in repair_plan(dopamine_present=True):
            log(" - " + s)
        log("Re-run with --write to be prompted step by step.")
        return 0
    failures = []
    pale = ensure_palera1n(download=False)  # download only if needed below
    proxy = start_iproxy()
    stamp = time.strftime("%Y%m%d-%H%M%S")
    backup_dir = REPORTS / f"repair-{stamp}"
    backup_dir.mkdir(parents=True, exist_ok=True)
    # Detect Dopamine first (read-only). Default to present if SSH fails:
    # when in doubt, protect /var/jb.
    rc, jb_out = ssh_cmd("ls -la /var/jb/.installed_dopamine /var/jb/basebins "
                         "/var/jb/usr/lib/ellekit.dylib "
                         "/var/jb/Applications/Sileo.app 2>&1")
    dopamine_present, hits = detect_dopamine(jb_out)
    if rc != 0 or not jb_out.strip():
        dopamine_present = True
        log("Could not verify jailbreak state over SSH - assuming Dopamine "
            "present and protecting /var/jb.")
    (backup_dir / "jb-state.txt").write_text(jb_out)
    log(f"Dopamine present: {dopamine_present} {hits if hits else ''}")
    for s in repair_plan(dopamine_present=dopamine_present):
        log(" plan: " + s)
    # Disk bloat (crash logs only, never /var/jb)
    rc, out = ssh_cmd("df -h /private/var; du -sh /private/var/mobile/Library/Logs/CrashReporter 2>/dev/null")
    if re.search(r"\b(9[5-9]|100)%", out) and confirm_typed(
            "CLEAR-LOGS", "Disk nearly full. Delete crash reports older than 7 days?"):
        cmd = ("find /private/var/mobile/Library/Logs/CrashReporter "
               "-mtime +7 -delete; df -h /private/var")
        assert not touches_protected(cmd)
        rc, _ = ssh_cmd(cmd)
        if rc != 0:
            failures.append(f"clear-logs rc={rc}")
            log(f"Clear-logs FAILED rc={rc} - not claimed as repaired.")
    # Permissions (report + top-level chown only, never /var/jb)
    rc, out = ssh_cmd("ls -ld /private/var/mobile /private/var/mobile/Library")
    if "root" in out and confirm_typed(
            "FIX-PERMS", "/var/mobile looks root-owned. chown mobile:mobile (top levels)?"):
        cmd = ("chown mobile:mobile /private/var/mobile "
               "/private/var/mobile/Library; ls -ld /private/var/mobile")
        assert not touches_protected(cmd)
        rc, _ = ssh_cmd(cmd)
        if rc != 0:
            failures.append(f"fix-perms rc={rc}")
            log(f"Fix-perms FAILED rc={rc} - not claimed as repaired.")
    if proxy:
        proxy.terminate()
    # Force-revert: REFUSED when Dopamine present (it removes /var/jb).
    if dopamine_present:
        log("SKIPPING palera1n --force-revert: Dopamine is installed and its")
        log("bootstrap lives in /var/jb; force-revert would destroy it. If you")
        log("ever want stock iOS, use remove-jailbreak mode (guided in-app).")
    elif not dopamine_present:
        if not pale:
            pale = ensure_palera1n(download=not args.no_download)
        if not pale or not model_guard_ok(pale):
            log("Force-revert skipped: no verified palera1n or model "
                "guard refused (non-checkm8 devices never force-revert).")
            failures.append("force-revert guard")
        elif confirm_typed(
                "FORCE-REVERT",
                "No Dopamine detected. Run palera1n --force-revert "
                "(removes palera1n jailbreak; reboot into stock iOS)?"):
            cmd = [pale, "--force-revert"] + (["-f"] if args.rootful else [])
            rc, _ = run(cmd, timeout=900)
            if rc != 0:
                failures.append(f"force-revert rc={rc}")
                log(f"Force-revert FAILED rc={rc} - jailbreak removal "
                    "NOT claimed.")
    (backup_dir / "session.log").write_text("\n".join(LOG))
    log(f"Repair log/backups: {backup_dir}")
    if failures:
        log(f"Repair finished WITH FAILURES: {failures}")
        return 1
    return 0

def probe_jb_state():
    """SSH probe (read-only). Returns (dopamine, palera1n, verified, out).
    Unverified => dopamine assumed present (safe default)."""
    proxy = start_iproxy()
    if not proxy:
        return True, False, False, ""
    try:
        rc, out = ssh_cmd("ls -la /var/jb/.installed_dopamine /var/jb/basebins "
                          "/var/jb/usr/lib/ellekit.dylib "
                          "/var/jb/Applications/Sileo.app "
                          "/.installed_palera1n 2>&1")
    finally:
        proxy.terminate()
    if rc != 0 or not out.strip():
        return True, False, False, out
    dopamine, _ = detect_dopamine(out)
    return dopamine, detect_palera1n(out), True, out

def backup_package_list(report_dir):
    proxy = start_iproxy()
    if not proxy:
        log("No iproxy - cannot back up package list over SSH. Screenshot "
            "Sileo > Installed before removing, or note your tweaks.")
        return False
    try:
        rc, out = ssh_cmd("dpkg -l 2>/dev/null || /var/jb/usr/bin/dpkg -l 2>/dev/null; "
                          "ls /var/jb/Library/MobileSubstrate/DynamicLibraries/ 2>/dev/null")
    finally:
        proxy.terminate()
    if out.strip():
        (report_dir / "packages-before-removal.txt").write_text(out)
        log(f"Package list saved: {report_dir/'packages-before-removal.txt'}")
        return True
    log("Package list backup empty (SSH unreachable?) - note tweaks manually.")
    return False

def device_info(pale=None):
    """Merge palera1n -I + ideviceinfo (ProductType/Version/Build/
    PasswordProtected). Read-only; either source may be absent."""
    info = {}
    if pale:
        _rc, out = run([pale, "-I"], timeout=30)
        info.update(parse_palera1n_info(out))
    idev = find_tool("ideviceinfo")
    if idev:
        _rc, out = run([idev], timeout=30)
        for k, v in parse_ideviceinfo(out).items():
            if k in ("ProductType", "ProductVersion", "BuildVersion",
                     "PasswordProtected") and v:
                info[k] = v
    return info

def model_guard_ok(pale):
    """Refuse known non-checkm8. Unknown (DFU/no info) is allowed with
    warning because palera1n -I may not report ProductType in DFU;
    palera1n itself refuses unsupported hardware."""
    global _LAST_DEVICE_INFO
    if not pale:
        return False
    info = device_info(pale)
    _LAST_DEVICE_INFO = info
    pt = info.get("ProductType", "")
    if pt and not device_matrix.is_checkm8_model(pt):
        log(f"REFUSE: ProductType {pt} is not a checkm8 (A8-A11) device; "
            "palera1n cannot work on it. See device-matrix.")
        return False
    if pt:
        log(f"Model guard OK: {pt} iOS {info.get('ProductVersion') or '?'}")
    else:
        log("Model guard: ProductType not reported (DFU?) - palera1n will "
            "refuse unsupported devices itself; only proceed with a "
            "checkm8 (A8-A11) device plugged in.")
    return True

def mode_remove_jailbreak(args):
    safety.set_context(write_allowed=bool(getattr(args, "write", False)))
    log("=== REMOVE JAILBREAK ===")
    log("Dopamine removal is done by Dopamine itself - that is the only "
        "supported mechanism. This tool guides it, backs up your package "
        "list, and verifies after. It will NOT rm -rf the bootstrap.")
    stamp = time.strftime("%Y%m%d-%H%M%S")
    report_dir = REPORTS / f"remove-jailbreak-{stamp}"
    report_dir.mkdir(parents=True, exist_ok=True)
    dopamine, palera, verified, out = (True, False, False, "")
    if args.already_jailbroken:
        dopamine, palera, verified, out = probe_jb_state()
        (report_dir / "jb-state.txt").write_text(out)
    log(f"State: Dopamine={dopamine} palera1n={palera} verified={verified}")
    plan = remove_jailbreak_plan(dopamine, palera, verified)
    for step in plan:
        log(" - " + step)
    (report_dir / "plan.txt").write_text("\n".join(plan) + "\n")
    if args.dry_run:
        log("[dry-run] Preview only. Re-run with --write for guided removal.")
        return 0
    if dopamine or not verified:
        backup_package_list(report_dir)
        log("""
GUIDED DOPAMINE REMOVAL (do this on the device):
  1. Back up anything important. Tweaks/packages/jailbreak settings WILL
     be deleted; regular apps, files and data are kept.
  2. Reboot the device NORMALLY (not jailbroken state). Semi-untethered:
     reboot deactivates Dopamine. Do NOT remove while jailbroken - it can
     leave a half-removed install or panic.
  3a. Dopamine installed via TrollStore: open Dopamine > Settings >
      Actions > Remove Jailbreak > Continue. Leave the app open.
  3b. Dopamine sideloaded: open Dopamine > Settings > enable the
      Remove Jailbreak switch > Continue, go back to the main screen
      (button now says Remove Jailbreak), tap it, let it finish.
  4. Reboot normally when done.
""")
        if not confirm_typed("REMOVED-DOPAMINE",
                "Type it only AFTER Dopamine removal finished on the device:"):
            log("Removal not confirmed. Nothing changed by this tool.")
            return 1
        log("Verify: phone boots stock unplugged; plug into computer - it "
            "must stay in iOS (not DFU). Then run `check` and `nvram` "
            "modes; auto-boot must be true. /var/jb should be gone - "
            "confirm in Files/Sileo absence; SSH will no longer answer "
            "in stock state, which is expected.")
        (report_dir / "session.log").write_text("\n".join(LOG))
        return 0
    if palera:
        backup_package_list(report_dir)
        pale = ensure_palera1n(download=not args.no_download)
        if not pale or not model_guard_ok(pale):
            return 1
        if not confirm_typed("REMOVE-PALERA1N",
                "Run palera1n --force-revert? Tweaks/packages will be lost."):
            return 1
        rc, _ = run([pale, "--force-revert"]
                    + (["-f"] if args.rootful else []), timeout=900)
        if rc != 0:
            log(f"Force-revert FAILED rc={rc} - removal NOT claimed.")
            (report_dir / "session.log").write_text("\n".join(LOG))
            return rc or 1
        log("Verify stock boot + plug-in stays in iOS; check NVRAM auto-boot.")
    else:
        log("Nothing to remove.")
    (report_dir / "session.log").write_text("\n".join(LOG))
    return 0

def mode_install_palera1n(args):
    safety.set_context(write_allowed=bool(getattr(args, "write", False)))
    log("=== INSTALL PALERA1N ===")
    dopamine, palera, verified, out = (True, False, False, "")
    if args.already_jailbroken:
        dopamine, palera, verified, out = probe_jb_state()
    if args.dopamine_removed:
        dopamine = False
        log("You asserted Dopamine was removed (--dopamine-removed).")
    plan = install_palera1n_plan(dopamine, rootful=args.rootful,
                                 dopamine_removed=args.dopamine_removed)
    for step in plan:
        log(" - " + step)
    if plan and plan[0].startswith("REFUSE"):
        log("Remove Dopamine first: python3 fakedevice_extractor.py remove-jailbreak --write")
        return 1
    if args.dry_run:
        log("[dry-run] Preview only. Re-run with --write to install.")
        return 0
    if args.rootful:
        log("ROOTFUL WARNING: fakefs setup needs free space, takes a long "
            "time, and interruption risks data loss. Rootless is default "
            "and recommended, especially while diagnosing DFU-on-plug.")
    pale = ensure_palera1n(download=not args.no_download)
    # Model + iOS>=15 + A11 passcode + Dopamine guards, all before boot.
    if not _jailbreak_guard(pale, args, "install-palera1n"):
        return 1
    log(DFU_INSTRUCTIONS)
    if not confirm_typed("INSTALL-PALERA1N",
            "Install palera1n (" + ("rootful fakefs" if args.rootful
            else "rootless") + ") on this checkm8 device now?"):
        return 1
    if args.rootful:
        rc, _ = run([pale, "-c"], timeout=1800)
        if rc != 0:
            log(f"Fakefs setup FAILED rc={rc} - not booting rootful, "
                "install NOT claimed.")
            return rc or 1
        rc, _ = run([pale, "-f"], timeout=900)
    else:
        rc, _ = run([pale, "-l"], timeout=900)
    if rc != 0:
        log(f"palera1n FAILED rc={rc} - install NOT claimed. Check DFU "
            "timing/cable and the output above, then retry.")
        return rc or 1
    log("""
POST-BOOT:
  1. Device should boot to iOS with the palera1n loader app. Open it,
     install Sileo if prompted, set a root password.
  2. SSH check: iproxy 2222 44, then ssh root@127.0.0.1 -p 2222
     (password 'alpine' until you change it). `diagnose
     --already-jailbroken` runs the full report.
  3. Semi-tethered: reboot = stock iOS until palera1n is run again
     from DFU. That is normal, not a fault.
  4. Plug-in test in stock state: must stay in iOS. Instant DFU with
     clean NVRAM = hardware (Tristar/dock), jailbreak or not.
  5. Undo: remove-jailbreak mode (palera1n --force-revert).
""")
    return 0

# ------------------------------------------------------- v1.3 fw tools ---
def _report_dir(tag):
    d = REPORTS / f"{tag}-{time.strftime('%Y%m%d-%H%M%S')}"
    d.mkdir(parents=True, exist_ok=True)
    return d

def _ssh_report(commands):
    """Run read-only SSH commands, return {name: output}. {} if no iproxy."""
    proxy = start_iproxy()
    if not proxy:
        return {}
    try:
        return {name: ssh_cmd(cmd)[1] for name, cmd in commands}
    finally:
        proxy.terminate()

DRIVER_SSH = [
    ("kextstat", "kextstat 2>/dev/null || kmutil showloaded 2>/dev/null; "
                 "ioreg -l 2>/dev/null | grep -i -E 'IOAccessoryManager|AppleUSB|tristar|lightning|charging|dock' | head -80"),
    ("personalities", "ls /System/Library/Extensions 2>/dev/null | head -60; "
                      "ls /System/Library/LaunchDaemons 2>/dev/null | grep -i -E 'accessory|usb|charging|power' | head -30"),
]

def mode_drivers(args):
    log("=== DRIVERS (USB/Tristar/charging; read-only) ===")
    report = _report_dir("drivers")
    device_kexts = []
    if args.already_jailbroken:
        out = _ssh_report(DRIVER_SSH)
        for name, text in out.items():
            (report / f"{name}.txt").write_text(text)
        device_kexts = fwtools.parse_kextstat(out.get("kextstat", ""))
        usb = [k for k in device_kexts if fwtools.usb_relevant(k["bundle_id"])]
        log(f"Device loaded kexts parsed: {len(device_kexts)} "
            f"({len(usb)} USB/Tristar/charging-relevant)")
        for k in usb:
            log(f"  {k['bundle_id']} ({k['version'] or '?'})")
        if not device_kexts:
            log("No kext list over SSH (kextstat may be absent rootless). "
                "IORegistry evidence saved in report.")
    else:
        log("Tip: --already-jailbroken reads loaded drivers over SSH "
            "(Dopamine state is fine - read-only).")
    if args.ipsw:
        name, payload, info = fwtools.kernelcache_from_ipsw(args.ipsw)
        if payload is None:
            log("No kernelcache found in that IPSW.")
        else:
            log(f"IPSW kernelcache: {name} img4={info}")
            kexts = fwtools.kernelcache_kexts(payload)
            (report / "ipsw-kexts.txt").write_text(
                "\n".join(f"{k['bundle_id']} {k['version']} [{k['source']}]"
                          for k in kexts))
            log(f"IPSW kernelcache kexts: {len(kexts)} "
                f"({sum(1 for k in kexts if fwtools.usb_relevant(k['bundle_id']))} USB-relevant)")
            if not fwtools.parse_macho64(payload):
                log("NOTE: kernelcache payload is compressed (not raw Mach-O) "
                    "- list came from string scan; versions/sizes unavailable. "
                    "That is normal for many IPSWs.")
            if device_kexts:
                diff = fwtools.compare_kexts(device_kexts, kexts)
                (report / "kext-diff.txt").write_text(
                    "\n".join(f"{k}: {v}" for k, v in diff.items()))
                log(f"USB drivers in IPSW but NOT loaded on device: "
                    f"{diff['usb_relevant_missing_on_device'] or 'none'}")
                log(f"Version mismatches: {diff['version_mismatch'] or 'none'}")
            if args.extract:
                data = fwtools.extract_kext(payload, args.extract)
                if data:
                    target = report / (args.extract + ".kext-bin")
                    target.write_bytes(data)
                    log(f"Extracted {args.extract}: {len(data)} bytes -> {target} "
                        f"sha256={hashlib.sha256(data).hexdigest()}")
                else:
                    log(f"Could not extract {args.extract} (needs prelink "
                        "addresses in an uncompressed kernelcache).")
    log(f"Report: {report}")
    return 0

def mode_bootmon(args):
    safety.set_context(write_allowed=bool(getattr(args, "write", False)))
    log("=== BOOT MONITORING ===")
    log("Verbose boot: palera1n -V shows the boot sequence on screen; "
        "this mode captures/analyses the log so USB/Tristar init is visible.")
    report = _report_dir("bootmon")
    text = ""
    if args.log:
        text = Path(args.log).read_text(errors="replace")
        log(f"Analysing log file: {args.log}")
    elif args.already_jailbroken:
        out = _ssh_report([("bootlog",
            "log show --last boot 2>/dev/null | grep -i -E 'usb|tristar|accessory|charging|kernel' | head -400; "
            "dmesg 2>/dev/null | head -200")])
        text = out.get("bootlog", "")
        (report / "bootlog.txt").write_text(text)
    else:
        log("To capture a verbose boot: put the device in DFU, then this "
            "runs palera1n -V -l (rootless verbose). Watch/photograph "
            "where it stalls or drops to DFU; then re-run bootmon "
            "--already-jailbroken to pull the log, or --log <file>.")
        if not args.write:
            log("[dry-run] Preview only - nothing downloaded or booted. "
                "Re-run with --write to verbose-boot, or "
                "--already-jailbroken / --log to analyse an existing log.")
            return 0
        pale = ensure_palera1n(download=not args.no_download)
        if not _jailbreak_guard(pale, args, "verbose boot"):
            return 1
        if not confirm_typed("VERBOSE-BOOT",
                             "Run palera1n -V -l verbose boot now?"):
            return 1
        rc, _ = run([pale, "-V", "-l"], timeout=900)
        if rc != 0:
            log(f"Verbose boot FAILED rc={rc}.")
            return rc or 1
        return 0
    events = fwtools.boot_timeline(text)
    summary = fwtools.boot_timeline_summary(events)
    lines = [f"{e['time']} [{e['stage']}] {'FAIL ' if e['failed'] else ''}{e['line']}"
             for e in events]
    (report / "timeline.txt").write_text("\n".join(lines))
    log(f"Boot events: {len(events)}")
    for note in summary["notes"]:
        log(" - " + note)
    if args.compare:
        other = Path(args.compare).read_text(errors="replace")
        rows = fwtools.compare_boot_logs(text, other)
        (report / "compare.txt").write_text(
            "\n".join(f"{r['stage']}: A present={r['a_present']} fails={r['a_failures']} | "
                      f"B present={r['b_present']} fails={r['b_failures']}" for r in rows))
        for r in rows:
            if r["a_present"] != r["b_present"] or r["a_failures"] != r["b_failures"]:
                log(f" DIFF {r['stage']}: A present={r['a_present']} fails={r['a_failures']} "
                    f"| B present={r['b_present']} fails={r['b_failures']}")
    log(f"Report: {report}")
    return 0

FW_DEVICE_SSH = [("firmware-versions",
    "nvram -p 2>/dev/null | grep -i -E 'boot|sep|baseband|firmware'; "
    "ioreg -l 2>/dev/null | grep -i -E 'firmware-version|iboot|sep|baseband|modem|wifi|bluetooth|touch' | head -60; "
    "sysctl -n hw.machine kern.osversion 2>/dev/null; sw_vers 2>/dev/null")]

def mode_firmware_extract(args):
    log("=== FIRMWARE EXTRACT / INVENTORY (read-only) ===")
    report = _report_dir("firmware")
    if args.ipsw:
        inv = fwtools.ipsw_inventory(args.ipsw)
        man = inv["manifest"]
        log(f"IPSW: iOS {man.get('product_version')} build {man.get('product_build')} "
            f"devices={man.get('supported_product_types')}")
        supported = man.get("supported_product_types") or []
        if supported and not any(device_matrix.is_checkm8_model(t)
                                 for t in supported):
            log(f"WARNING: this IPSW lists {supported} - no checkm8 "
                "(A8-A11) model among them. Inventory only; do not "
                "restore a checkm8 device with it.")
        kinds = {}
        for e in inv["entries"]:
            kinds.setdefault(e["kind"], []).append(e)
        for kind in sorted(kinds):
            for e in kinds[kind]:
                log(f"  [{kind}] {e['name']} ({e['size']} bytes)")
        (report / "ipsw-inventory.txt").write_text(
            "\n".join(f"[{e['kind']}] {e['name']} {e['size']}" for e in inv["entries"]))
        wanted = [e["name"] for e in inv["entries"] if e["kind"] in
                  ("kernelcache", "devicetree", "iboot", "llb", "sep",
                   "baseband", "trustcache", "buildmanifest")]
        extracted = fwtools.ipsw_extract(args.ipsw, wanted, report / "extracted")
        for x in extracted:
            if "error" in x:
                log(f"  extract {x['name']}: {x['error']}")
            else:
                log(f"  extracted {x['name']} sha256={x['sha256'][:16]}... "
                    f"img4={x['img4']}")
        (report / "extracted.json").write_text(json.dumps(extracted, indent=1, default=str))
    else:
        log("Tip: --ipsw <file.ipsw> inventories + extracts kernelcache/"
            "DeviceTree/iBoot/SEP/baseband/trustcache with hashes.")
    if args.already_jailbroken:
        out = _ssh_report(FW_DEVICE_SSH)
        for name, text in out.items():
            (report / f"device-{name}.txt").write_text(text)
            log(text[:2000])
        log("Compare device iBoot/SEP/baseband versions above against the "
            "IPSW build: a mismatch (e.g. baseband/SEP from another restore) "
            "can cause weird boot/USB behaviour.")
    log(f"Report: {report}")
    return 0

def mode_firmware_patch(args):
    log("=== FIRMWARE PATCH ANALYSIS (plan only - nothing flashed) ===")
    log("Hand-patched kernelcache/iBoot flashing is REFUSED by design: "
        "untested images brick phones, and palera1n/checkm8 already patch "
        "the kernel in memory at boot. Safe patching for this issue = "
        "NVRAM variables + jailbreak state, with confirmations/backups.")
    nvram_vals, jb_listing, kc_strings = {}, "", ""
    if args.already_jailbroken:
        out = _ssh_report([("nvram", "nvram -p 2>/dev/null"),
                           ("jb", "ls -la /.installed_palera1n /var/jb/.installed_dopamine "
                                  "/var/jb/usr/lib/ellekit.dylib 2>&1")])
        nvram_vals = parse_nvram(out.get("nvram", ""))
        jb_listing = out.get("jb", "")
    if args.ipsw:
        _, payload, _ = fwtools.kernelcache_from_ipsw(args.ipsw)
        if payload:
            kc_strings = payload[:1 << 20].decode("latin1", "replace")
    plan = fwtools.patch_analysis(nvram_vals, jb_listing, kc_strings)
    report = _report_dir("patch-plan")
    lines = []
    for item in plan:
        lines.append(f"PATCH: {item['patch']}\n  why: {item['why']}\n"
                     f"  risk: {item['risk']}\n  how: {item['how']}")
        log(lines[-1])
    (report / "patch-plan.txt").write_text("\n\n".join(lines))
    log(f"Report: {report}")
    return 0

def mode_firmware_paths(args):
    log("=== FIRMWARE PATHS (where the relevant pieces live) ===")
    for p in fwtools.FIRMWARE_PATHS:
        log(f"- {p['what']}\n    device: {p['device']}\n    ipsw:   {p['ipsw']}")
    if args.already_jailbroken:
        out = _ssh_report([("paths", fwtools.path_check_command())])
        text = out.get("paths", "")
        report = _report_dir("paths")
        (report / "path-checks.txt").write_text(text)
        checks = fwtools.parse_path_checks(text)
        for path, c in checks.items():
            flag = "OK " if c["exists"] else "MISSING"
            log(f"[{flag}] {path} {c['perms']} {c['sha256'][:16]}")
            if not c["exists"] and path not in ("/var/jb",):
                log("   ^ missing on device - compare with IPSW/stock layout")
        log(f"Report: {report}")
    else:
        log("Tip: --already-jailbroken checks each device path exists/"
            "permissions/hash over SSH (read-only, /var/jb protected).")
    return 0


def mode_menu(args):
    log("FakeDevice Extractor menu - run one of:")
    for line in [
        "  python3 fakedevice_extractor.py check",
        "  python3 fakedevice_extractor.py nvram [--write]",
        "  python3 fakedevice_extractor.py diagnose [--already-jailbroken]",
        "  python3 fakedevice_extractor.py tristar",
        "  python3 fakedevice_extractor.py repair [--write]",
        "  python3 fakedevice_extractor.py remove-jailbreak [--write]   # Dopamine in-app / palera1n force-revert",
        "  python3 fakedevice_extractor.py install-palera1n [--write] [--rootful] [--dopamine-removed]",
        "  python3 fakedevice_extractor.py verdict --auto-boot false",
        "  python3 fakedevice_extractor.py drivers [--already-jailbroken] [--ipsw file.ipsw] [--extract com.apple.driver.X]",
        "  python3 fakedevice_extractor.py bootmon [--already-jailbroken | --log file] [--compare file] [--write]",
        "  python3 fakedevice_extractor.py firmware-extract [--ipsw file.ipsw] [--already-jailbroken]",
        "  python3 fakedevice_extractor.py firmware-patch [--ipsw file.ipsw] [--already-jailbroken]",
        "  python3 fakedevice_extractor.py firmware-paths [--already-jailbroken]",
    ]:
        log(line)

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("mode", choices=["check", "nvram", "diagnose", "tristar", "repair",
                                     "remove-jailbreak", "install-palera1n",
                                     "drivers", "bootmon", "firmware-extract",
                                     "firmware-patch", "firmware-paths",
                                     "menu", "verdict"])
    ap.add_argument("--write", action="store_true",
                    help="allow writes (still typed-confirmation per step); "
                         "default is dry-run")
    ap.add_argument("--rootful", action="store_true",
                    help="rootful fakefs instead of rootless (explicit opt-in)")
    ap.add_argument("--already-jailbroken", action="store_true",
                    help="skip palera1n boot in diagnose/tristar")
    ap.add_argument("--no-download", action="store_true",
                    help="do not download palera1n; use PATH/tools only")
    ap.add_argument("--dopamine-removed", action="store_true",
                    help="install-palera1n: assert Dopamine was removed "
                         "in-app and phone rebooted stock")
    ap.add_argument("--auto-boot", default="", help="verdict mode: true/false")
    ap.add_argument("--boot-args", default="", help="verdict mode: boot-args")
    ap.add_argument("--instant-dfu-anywhere", action="store_true")
    ap.add_argument("--ipsw", default="", help="path to a user-provided IPSW "
                    "for drivers/firmware modes (matching the device)")
    ap.add_argument("--log", default="", help="bootmon: analyse this log file")
    ap.add_argument("--compare", default="", help="bootmon: second log to "
                    "compare (e.g. stock vs jailbroken boot)")
    ap.add_argument("--extract", default="", help="drivers: bundle id of "
                    "kext to extract from IPSW kernelcache")
    args = ap.parse_args(argv)
    print("DEPRECATED: dfu_fix.py direct CLI - use the main tool instead: "
          "python3 fakedevice_extractor.py "
          f"{args.mode} {'--write' if args.write else ''}".rstrip()
          + "  (continuing for compatibility)", file=sys.stderr)
    args.dry_run = not args.write
    safety.set_context(write_allowed=args.write)
    log(f"FakeDevice Extractor v{VERSION}  mode={args.mode}  "
        f"{'DRY-RUN' if args.dry_run else 'WRITE (confirmations on)'}")
    fn = {"check": None, "nvram": mode_nvram, "diagnose": mode_diagnose,
          "tristar": mode_tristar, "repair": mode_repair,
          "remove-jailbreak": mode_remove_jailbreak,
          "install-palera1n": mode_install_palera1n,
          "drivers": mode_drivers, "bootmon": mode_bootmon,
          "firmware-extract": mode_firmware_extract,
          "firmware-patch": mode_firmware_patch,
          "firmware-paths": mode_firmware_paths}.get(args.mode)
    if args.mode == "check":
        mode_check(args)
        return 0
    if fn is not None:
        return fn(args) or 0
    if args.mode == "menu":
        mode_menu(args)
    elif args.mode == "verdict":
        nv = {}
        if args.auto_boot:
            nv["auto-boot"] = args.auto_boot
        if args.boot_args:
            nv["boot-args"] = args.boot_args
        head, steps = verdict(nv, instant_dfu_anywhere=args.instant_dfu_anywhere)
        log(head)
        for s_ in steps:
            log(" - " + s_)
    return 0

if __name__ == "__main__":
    sys.exit(main())
