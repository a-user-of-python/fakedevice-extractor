#!/usr/bin/env python3
"""FakeDevice Extractor v2.8 - streamlined Legacy-iOS-Kit-style front end.

One command:  python3 fakedevice_extractor.py
Numbered menu, auto-detects device state, only shows actions valid for
that state. All the diagnose/repair/extraction modes from v1.3 are here,
plus dashboard/backup/log-export/IPSW/blobs/filesystem/packages/battery/
storage. Dry-run default; every write needs a typed confirmation and
passes the safety layer (safety.py). Dopamine /var/jb is protected.
"""
import argparse, json, re, sys, time, urllib.parse, urllib.request
from pathlib import Path

import devices
import dfu_fix as d
import downloader
import features
import fswrite
import safety
import apfs_manager
import trollstorelite as tsl
import v22
import a12a13
import host_platform
import netssl
detection = d.detection

VERSION = "2.8"
C = {"reset": "\033[0m", "bold": "\033[1m", "cyan": "\033[96m",
     "green": "\033[92m", "yellow": "\033[93m", "red": "\033[91m"}
def paint(text, color):
    return f"{C[color]}{text}{C['reset']}" \
        if host_platform.enable_ansi() else text

# ---------------------------------------------------------- state machine
# state: no-device | normal | jailbroken | recovery | DFU | wrong-model
ACTIONS = [
    # key, label, valid states, write?
    ("check",          "Check device (read-only)",            {"no-device","normal","jailbroken","recovery","DFU","unsupported"}, False),
    ("dashboard",      "Device dashboard",                    {"normal","jailbroken","recovery","DFU"}, False),
    ("nvram",          "NVRAM auto-boot check / repair",      {"recovery","jailbroken","normal"}, True),
    ("diagnose",       "Full diagnosis report",               {"DFU","jailbroken","normal"}, True),
    ("tristar",        "Tristar / USB evidence (read-only)",  {"jailbroken","DFU"}, False),
    ("drivers",        "Driver extraction / comparison",      {"jailbroken","normal","DFU","recovery"}, False),
    ("bootmon",        "Boot sequence monitoring",            {"jailbroken","DFU","normal"}, True),
    ("firmware-extract","Firmware extraction / inventory",    {"jailbroken","normal","DFU","recovery","no-device"}, False),
    ("firmware-patch", "Firmware patch analysis (plan only)", {"jailbroken","normal","no-device"}, False),
    ("firmware-paths", "Firmware path map / check",           {"jailbroken","normal","no-device"}, False),
    ("backup",         "Backup packages + tweak prefs",       {"jailbroken"}, False),
    ("export-logs",    "Export latest report as zip",         {"no-device","normal","jailbroken","recovery","DFU"}, False),
    ("ipsw",           "Signed IPSW check / download helper", {"no-device","normal","jailbroken","recovery","DFU"}, False),
    ("blobs",          "SHSH blob saving guidance",           {"no-device","normal","jailbroken","recovery","DFU"}, False),
    ("fs",             "Filesystem browser (read-only)",      {"jailbroken"}, False),
    ("fs-write",       "Filesystem write (unlock required)",  {"jailbroken"}, True),
    ("apfs-manager",   "APFS / partition manager (inventory + edit)", {"jailbroken"}, True),
    ("packages",       "Installed packages + tweak conflicts",{"jailbroken"}, False),
    ("battery",        "Battery health detail",               {"jailbroken"}, False),
    ("storage",        "Storage breakdown",                   {"jailbroken"}, False),
    ("screenshot",     "Screenshot (if tooling available)",   {"jailbroken","normal"}, False),
    ("enter-recovery", "Enter recovery mode",                 {"normal","jailbroken"}, True),
    ("exit-recovery",  "Exit recovery mode",                  {"recovery"}, True),
    ("reboot",         "Reboot device (SSH)",                  {"jailbroken"}, True),
    ("shutdown",       "Shut down device (SSH)",               {"jailbroken"}, True),
    ("repair",         "Safe repairs (step-by-step)",         {"jailbroken","normal"}, True),
    ("remove-jailbreak","Remove jailbreak (guided)",          {"jailbroken","normal"}, True),
    ("install-palera1n","Install palera1n (checkm8 A8-A11)",   {"DFU","normal","recovery"}, True),
    ("install-dopamine","Install Dopamine (guide + official IPA)", {"no-device","normal","jailbroken","unsupported"}, True),
    ("install-trollstorelite","Install TrollStore Lite (jailbroken only)", {"jailbroken"}, True),
    ("uninstall-trollstorelite","Uninstall TrollStore Lite", {"jailbroken"}, True),
    ("device-matrix",  "Device / exploit matrix + route",     {"no-device","normal","jailbroken","recovery","DFU","unsupported"}, False),
    ("download-tools", "Download exploit tools (official, verified)", {"no-device","normal","jailbroken","recovery","DFU","unsupported"}, False),
    ("exploit-guide",  "Exploit guide for this device",       {"normal","jailbroken","recovery","DFU","unsupported"}, False),
    ("palera1n-native","palera1n native (verbose/safe/pongo/boot-args/demote)", {"DFU","recovery","normal","jailbroken"}, True),
    ("presets",        "One-click preset packages",           {"jailbroken"}, True),
    ("deb-install",    "Install .deb package",                {"jailbroken"}, True),
    ("ssh-terminal",   "SSH terminal + file download",        {"jailbroken"}, False),
    ("tweak-backup",   "Tweak backup / restore",              {"jailbroken"}, True),
    ("rescue-ramdisk", "Rescue SSH ramdisk (checkm8, read-only mount)", {"DFU","recovery"}, True),
    ("save-blobs",     "Save SHSH blobs (tsschecker)",        {"normal","jailbroken","recovery","DFU","no-device"}, False),
    ("downgrade-check","Downgrade feasibility checker",       {"normal","jailbroken","recovery","DFU","no-device"}, False),
    ("bootloop-fixer", "Boot-loop fixer (safe mode + remove tweak)", {"jailbroken","DFU"}, True),
    ("tethered-older-ios","Tethered boot older iOS (checkm8, guided)", {"DFU","recovery","normal","jailbroken"}, True),
    ("a12a13-matrix",  "A12/A13 tool matrix (works/guide/refused)", {"no-device","normal","jailbroken","recovery","DFU","unsupported"}, False),
    ("dopamine-update","Dopamine update checker",            {"no-device","normal","jailbroken","unsupported"}, True),
    ("rootless-paths", "Rootless path helper (/var/jb)",      {"no-device","normal","jailbroken","unsupported"}, False),
    ("ellekit-check",  "ElleKit / injector check",           {"jailbroken"}, False),
    ("jailbreak-hide", "Jailbreak-hide guidance (Choicy/Shadow)", {"jailbroken","normal"}, True),
    ("sileo-procursus","Sileo / Procursus package management", {"jailbroken"}, True),
    ("host-matrix",    "Host platform matrix (macOS/Windows)", {"no-device","normal","jailbroken","recovery","DFU","unsupported"}, False),
]

def actions_for_state(state):
    return [a for a in ACTIONS if state in a[2]]

def detect_state(devices_list, info, jb_verified=False, dopamine=False):
    pt = (info or {}).get("ProductType", "")
    if pt and devices.route(pt, (info or {}).get("ProductVersion", ""))["level"] in ("readonly", "unknown") \
            and not jb_verified and not dopamine:
        # Still allow DFU/recovery read-only handling below via mode.
        if not devices_list or devices_list[0].get("mode", "normal") == "normal":
            return "unsupported"
    if not devices_list:
        return "no-device"
    mode = devices_list[0].get("mode", "normal")
    if mode == "DFU":
        return "DFU"
    if mode == "recovery":
        return "recovery"
    if jb_verified or dopamine:
        return "jailbroken"
    return "normal"

_LAST_INFO = {}

def probe_jailbroken():
    """SSH marker probe when possible. Returns (jailbroken, dopamine,
    verified). Unverified (no iproxy/SSH) is NOT proof of stock."""
    proxy = d.start_iproxy()
    if not proxy:
        return False, False, False
    try:
        rc, out = d.ssh_cmd(
            "ls -la /var/jb/.installed_dopamine /var/jb/basebins "
            "/var/jb/usr/lib/ellekit.dylib /var/jb/Applications/Sileo.app "
            "/.installed_palera1n 2>&1; ls -ld /var/jb 2>&1")
    finally:
        proxy.terminate()
    if rc != 0 or not out.strip():
        return False, False, False
    dopamine, _hits = d.detect_dopamine(out)
    palera = d.detect_palera1n(out)
    varjb = "/var/jb" in out and "No such file" not in out.split("/var/jb")[-1][:40]
    return bool(dopamine or palera or varjb), dopamine, True

def _detect_current(probe=True):
    """Lightweight state refresh: layered stdlib detection (ioreg/
    SPUSBHostDataType/usbmuxd on macOS - SPUSBDataType is empty on
    macOS 26; pnputil/usbmuxd on Windows; lsusb/usbmuxd on Linux),
    lockdown/ideviceinfo details in normal mode, SSH marker probe.
    No libimobiledevice required to see DFU/recovery. Updates
    _LAST_INFO."""
    global _LAST_INFO
    host = host_platform.detect()
    devices_list, _notes = detection.detect_devices(
        lambda cmd: d.run(cmd, timeout=30, quiet=True), host)
    if not devices_list:
        irec = d.find_tool("irecovery")
        if irec:
            _rc, out = d.run([irec, "-q"], timeout=30, quiet=True)
            if "MODE:" in out or "ECID:" in out:
                devices_list = [{"name": "Apple device (irecovery)",
                                 "pid": "?", "source": "irecovery",
                                 "mode": "recovery" if "Recovery" in out
                                 else "DFU"}]
    info = {}
    mode = devices_list[0].get("mode") if devices_list else None
    mux_dev = next((x for x in devices_list
                    if x.get("source") == "usbmuxd"), None)
    if mode == "normal" and mux_dev:
        lock_info, _err = detection.lockdown_get_values(
            mux_dev.get("device_id"), host=host)
        info.update(lock_info)
    idev = d.find_tool("ideviceinfo")
    if idev and mode == "normal":
        _rc, out = d.run([idev], timeout=30, quiet=True)
        parsed = d.parse_ideviceinfo(out)
        for k in ("ProductType", "ProductVersion", "BuildVersion",
                  "PasswordProtected"):
            if parsed.get(k):
                info[k] = parsed[k]
    if info:
        _LAST_INFO = info
    jb = dopamine = False
    if probe and mode == "normal":
        jb, dopamine, _verified = probe_jailbroken()
    return detect_state(devices_list, info or _LAST_INFO,
                        jb_verified=jb, dopamine=dopamine), info

def render_menu(state):
    lines = ["", paint("=" * 62, "cyan"),
             paint(f"  FakeDevice Extractor v{VERSION}", "bold"),
             paint(f"  Device state: {state}", "yellow"),
             paint(f"  Host: {host_platform.detect()['label']}", "yellow"),
             paint("=" * 62, "cyan")]
    for i, (key, label, _states, write) in enumerate(actions_for_state(state), 1):
        tag = paint(" [write: confirmation]", "red") if write else ""
        lines.append(f"  {i:2d}. {label}{tag}")
    lines.append("   0. Exit")
    lines.append(paint("  Dry-run is default. Writes need typed confirmation. "
                       "/var/jb (Dopamine) is protected.", "green"))
    return lines

# --------------------------------------------------------------- execution
def make_args(**kw):
    base = dict(write=False, dry_run=True, rootful=False,
                already_jailbroken=False, no_download=False,
                dopamine_removed=False, auto_boot="", boot_args="",
                instant_dfu_anywhere=False, ipsw="", log="", compare="",
                extract="")
    base.update(kw)
    base["dry_run"] = not base["write"]
    return argparse.Namespace(**base)

def _ssh_feature(name):
    proxy = d.start_iproxy()
    if not proxy:
        return ""
    try:
        return d.ssh_cmd(features.SSH_FEATURES[name])[1]
    finally:
        proxy.terminate()

def run_action(key, state="normal", ask=input):
    """Dispatch one menu/CLI action with state validation. Returns an
    exit code: 0 ok/preview/cancel, nonzero refusal/failure.
    EOF/KeyboardInterrupt in any flow = clean cancellation."""
    valid = {a[0]: a[2] for a in ACTIONS}
    if key not in valid:
        d.log(f"Unknown action: {key}")
        return 2
    if state not in valid[key]:
        d.log(f"REFUSED: '{key}' is not valid in state '{state}' "
              f"(valid: {sorted(valid[key])}). Re-check the device; "
              "the menu only offers actions for the detected state.")
        return 2
    refusal = host_platform.checkm8_refusal(key)
    if refusal:
        d.log(refusal)
        return 2
    try:
        return _run_action(key, state=state, ask=ask)
    except (EOFError, KeyboardInterrupt):
        d.log("Cancelled (EOF/interrupt). Nothing further ran.")
        safety.set_context()
        return 130

def _run_action(key, state="normal", ask=input):
    safety.set_context(confirmed=False)
    if key == "host-matrix":
        for line in host_platform.render_matrix():
            d.log(line)
        return 0
    if key == "install-dopamine":
        return _dopamine_flow(state=state, ask=ask)
    if key == "install-palera1n":
        return _install_palera1n_menu(state=state, ask=ask)
    if key == "fs-write":
        return _fs_write_flow(ask)
    if key == "apfs-manager":
        return _apfs_flow(ask)
    if key in ("palera1n-native","presets","deb-install","ssh-terminal",
               "tweak-backup","rescue-ramdisk","save-blobs",
               "downgrade-check","bootloop-fixer","tethered-older-ios"):
        return _v22_flow(key, state=state, ask=ask)
    if key in ("install-trollstorelite", "uninstall-trollstorelite"):
        return _trollstorelite_flow(key, state=state, ask=ask)
    if key in ("a12a13-matrix", "dopamine-update", "rootless-paths",
               "ellekit-check", "jailbreak-hide", "sileo-procursus"):
        return _a12a13_flow(key, state=state, ask=ask)
    # A12/A13 audit gate: diagnose/bootmon must never palera1n-boot
    # this hardware. Jailbroken SSH report/log analysis still works.
    _pt = (_LAST_INFO or {}).get("ProductType", "")
    if a12a13.is_a12_a13(_pt) and state != "jailbroken" \
            and key in ("diagnose", "bootmon"):
        entry = a12a13.check_tool(
            key, _pt, (_LAST_INFO or {}).get("ProductVersion", ""))
        d.log("REFUSED (palera1n route): " + entry["reason"])
        d.log("Jailbreak with Dopamine first (install-dopamine), "
              "then re-run in jailbroken state; check/device-matrix "
              "work right now.")
        return 1
    write = dict((a[0], a[3]) for a in ACTIONS).get(key, False)
    args = make_args(already_jailbroken=(state == "jailbroken"))
    if write:
        ans = ask(f"'{key}' can write/boot the device. Preview (dry-run) first? "
                  "[y]=preview [w]=write mode (typed confirmations still apply) "
                  "[n]=cancel: ").strip().lower()
        if ans == "n":
            d.log("Cancelled. Nothing ran.")
            return 0
        args = make_args(write=(ans == "w"),
                         already_jailbroken=(state == "jailbroken"))
        safety.set_context(write_allowed=args.write)
    if key in ("device-matrix", "download-tools", "exploit-guide"):
        result = _device_tools_flow(key, ask)
        if key == "download-tools" and isinstance(result, dict) \
                and result and not any(result.values()):
            return 1
        return 0
    elif key == "check":
        _devs, info = d.mode_check(args)
        if info:
            globals()["_LAST_INFO"] = info
    elif key == "dashboard":
        devices_list, info = d.mode_check(args)
        battery = storage = {}
        rows = []
        if state == "jailbroken":
            battery = features.parse_battery(_ssh_feature("battery"))
            rows = features.parse_storage(_ssh_feature("storage"))
        for line in features.dashboard(info, battery, rows, state):
            d.log(line)
    elif key == "nvram":
        return d.mode_nvram(args) or 0
    elif key == "diagnose":
        return d.mode_diagnose(args) or 0
    elif key == "tristar":
        return d.mode_tristar(args) or 0
    elif key == "drivers":
        return d.mode_drivers(args) or 0
    elif key == "bootmon":
        return d.mode_bootmon(args) or 0
    elif key == "firmware-extract":
        return d.mode_firmware_extract(args) or 0
    elif key == "firmware-patch":
        return d.mode_firmware_patch(args) or 0
    elif key == "firmware-paths":
        return d.mode_firmware_paths(args) or 0
    elif key == "repair":
        return d.mode_repair(args) or 0
    elif key == "remove-jailbreak":
        return d.mode_remove_jailbreak(args) or 0
    elif key == "install-palera1n":
        d.mode_install_palera1n(args)
    elif key == "backup":
        report = d._report_dir("backup")
        backed = d.backup_package_list(report)
        (report / "backup-list.txt").write_text(_ssh_feature("backup-list"))
        d.log("Backup = package list + preference listings (read-only copies).")
        d.log(f"Saved: {report}")
        d.log("For a full backup use Finder > Back Up Now (stock) - this "
              "tool never copies /var/jb out for redistribution.")
        return 0 if backed else 1
    elif key == "export-logs":
        # Directories only: zip/png files in reports/ are not reports.
        reports = sorted(
            (p for p in d.REPORTS.glob("*")
             if p.is_dir() and not p.is_symlink()),
            key=lambda p: p.stat().st_mtime) if d.REPORTS.exists() else []
        if not reports:
            d.log("No report directories yet - run diagnose first.")
            return 1
        dest = d.REPORTS / f"{reports[-1].name}.zip"
        n = features.export_report_zip(reports[-1], dest)
        d.log(f"Exported {n} files -> {dest}")
    elif key == "ipsw":
        return 0 if _ipsw_helper(ask) is not None else 1
    elif key == "blobs":
        for line in features.shsh_guidance(
                _LAST_INFO.get("ProductType") or "this device"):
            d.log(line)
    elif key == "fs":
        path = ask("Remote path to list (read-only) [/]: ").strip() or "/"
        proxy = d.start_iproxy()
        if not proxy:
            return 1
        try:
            rc, _out = d.ssh_cmd(features.fs_list_command(path))
        finally:
            proxy.terminate()
        d.log("Download a file: scp -P 2222 root@127.0.0.1:<path> . "
              "(read-only; protected paths may be read, never written)")
        return rc or 0
    elif key == "packages":
        raw = _ssh_feature("packages")
        if not raw.strip():
            d.log("No package data over SSH - jailbreak/iproxy down?")
            return 1
        pkgs = features.parse_packages(raw)
        d.log(f"Installed packages: {len(pkgs)}")
        for p in pkgs[:80]:
            d.log(f"  {p['name']} {p['version']}")
        tweaks = _ssh_feature("tweaks").split()
        for issue in features.tweak_conflicts(tweaks):
            d.log(" - " + issue)
    elif key == "battery":
        batt = features.parse_battery(_ssh_feature("battery"))
        if not batt:
            d.log("No battery data over SSH - jailbreak/iproxy down?")
            return 1
        for k, v in batt.items():
            d.log(f"{k}: {v}")
    elif key == "storage":
        text = _ssh_feature("storage")
        if not text.strip():
            d.log("No storage data over SSH - jailbreak/iproxy down?")
            return 1
        for row in features.parse_storage(text):
            d.log(f"{row['mount']}: {row['used']}/{row['size']} "
                  f"({row['capacity']}), {row['avail']} free")
        d.log(text.split("---")[-1][:1500])
    elif key == "screenshot":
        tool = d.find_tool("idevicescreenshot")
        if tool:
            dest = d.REPORTS / f"screenshot-{time.strftime('%Y%m%d-%H%M%S')}.png"
            d.REPORTS.mkdir(exist_ok=True)
            rc, _ = d.run([tool, dest], timeout=30)
            if rc != 0 or not dest.exists():
                d.log(f"Screenshot FAILED rc={rc}.")
                return rc or 1
            d.log(f"Screenshot: {dest}")
        else:
            d.log("idevicescreenshot not installed (libimobiledevice). "
                  "No Homebrew-free binary ships; use the device's own "
                  "screenshot buttons, or install libimobiledevice any "
                  "way you like and re-run.")
            return 1
    elif key in ("enter-recovery", "exit-recovery") \
            and a12a13.is_a12_a13((_LAST_INFO or {}).get("ProductType", "")):
        # A12/A13: never palera1n. Enter via ideviceenterrecovery
        # (if libimobiledevice is installed) or buttons; exit via
        # irecovery auto-boot repair or buttons.
        if key == "enter-recovery":
            tool = d.find_tool("ideviceenterrecovery")
            if not args.write:
                d.log("[dry-run] Would enter recovery via "
                      + (f"{tool} (libimobiledevice)" if tool else
                         "button combo: Vol Up, Vol Down, hold Side "
                         "to the recovery screen")
                      + ". palera1n is checkm8-only and is not used "
                        "on A12/A13. Nothing ran.")
                return 0
            if not tool:
                d.log("ideviceenterrecovery not installed. Button "
                      "combo: press Vol Up, press Vol Down, hold "
                      "Side until the recovery screen. Nothing ran.")
                return 1
            if not d.confirm_typed("ENTER-RECOVERY",
                                   "Enter recovery mode?"):
                return 1
            safety.set_context(confirmed=True)
            rc, _ = d.run([tool], timeout=60)
            return rc or 0
        irec = d.find_tool("irecovery")
        if not args.write:
            d.log("[dry-run] Would exit recovery via "
                  + ("irecovery setenv auto-boot true / saveenv / "
                     "reboot" if irec else
                     "holding Side+Vol Down to the Apple logo")
                  + ". palera1n is checkm8-only and is not used on "
                    "A12/A13. Nothing ran.")
            return 0
        if not irec:
            d.log("irecovery not installed. Hold Side + Volume Down "
                  "until the Apple logo to exit recovery. Nothing ran.")
            return 1
        if not d.confirm_typed("EXIT-RECOVERY",
                               "Exit recovery (auto-boot=true, reboot)?"):
            return 1
        safety.set_context(write_allowed=True, confirmations=3)
        for cmd in ("setenv auto-boot true", "saveenv", "reboot"):
            rc, _ = d.run([irec, "-c", cmd], timeout=30)
            if rc != 0:
                d.log(f"irecovery {cmd!r} FAILED rc={rc} - iBoot may "
                      "reject setenv on A12+; use the button combo. "
                      "Exit not claimed.")
                return rc or 1
        return 0
    elif key in ("enter-recovery", "exit-recovery"):
        flag = "-E" if key == "enter-recovery" else "-n"
        if not args.write:
            d.log(f"[dry-run] Would run palera1n {flag} "
                  f"({'enter' if flag=='-E' else 'exit'} recovery). "
                  "Nothing downloaded or run.")
            return 0
        pale = d.ensure_palera1n(download=not args.no_download)
        if not pale or not d.model_guard_ok(pale):
            return 1
        if not d.confirm_typed(key.upper(), f"Run palera1n {flag}?"):
            return 1
        safety.set_context(confirmed=True)
        rc, _ = d.run([pale, flag], timeout=60)
        return rc or 0
    elif key in ("reboot", "shutdown"):
        if not args.write:
            d.log(f"[dry-run] Would SSH '{'reboot' if key=='reboot' else 'halt'}'.")
            return 0
        if not d.confirm_typed(key.upper(), f"{key} the device via SSH?"):
            return 1
        proxy = d.start_iproxy()
        if not proxy:
            return 1
        try:
            rc, _ = d.ssh_cmd("reboot" if key == "reboot" else "halt")
        finally:
            proxy.terminate()
        return rc or 0
    else:
        d.log(f"Unknown action: {key}")
        return 2
    return 0


def _preview_or_write(ask, label):
    ans = ask(f"'{label}': [y]=preview [w]=write [n]=cancel: ").strip().lower()
    return None if ans == "n" else ans == "w"

def _run_plan(plan, write, word, ask, ctx=None, runner=None,
              needs_iproxy=None):
    """Preview or run a command plan. SSH/SCP plans start iproxy
    first (verified alive+port by dfu_fix.start_iproxy) and stop it
    after. Failure/declined confirmation = nonzero."""
    for cmd in plan:
        d.log("  $ " + " ".join(str(c) for c in cmd))
    if needs_iproxy is None:
        needs_iproxy = any(cmd and str(cmd[0]).rsplit("/", 1)[-1]
                           in ("ssh", "scp") for cmd in plan)
    if not write:
        if needs_iproxy:
            d.log("  (iproxy 2222 44 would be started first)")
        d.log("[dry-run] Nothing ran.")
        return 0
    if not d.confirm_typed(word, "Run exactly the commands above?"):
        return 1
    proxy = None
    if needs_iproxy and runner is None:
        proxy = d.start_iproxy()
        if not proxy:
            d.log("No iproxy - SSH plan not run.")
            return 1
    safety.set_context(write_allowed=True, confirmed=True, **(ctx or {}))
    run = runner or (lambda c: d.run(c, timeout=900))
    try:
        for cmd in plan:
            rc, _ = run(cmd)
            if rc != 0:
                d.log(f"Failed rc={rc}: {' '.join(map(str,cmd))} - stopping.")
                return rc or 1
    finally:
        safety.set_context()
        if proxy:
            proxy.terminate()
    d.log("Done.")
    return 0

def _code_gate(ask):
    gate = fswrite.UnlockGate()
    for attempt in range(fswrite.MAX_ATTEMPTS):
        if gate.verify(ask("Owner 6-digit code: ")):
            return True
        d.log("Wrong code.")
    d.log("Code gate failed - destructive step refused.")
    return False

def _v22_flow(key, state="normal", ask=input, info=None, runner=None):
    if info is None:
        try:
            _devs, info = d.mode_check(make_args())
        except Exception:
            info = {}
    pt = (info or {}).get("ProductType", "")
    ver = (info or {}).get("ProductVersion", "")
    for w in devices.a11_warnings(pt, ver):
        d.log("A11: " + w)
    if key == "palera1n-native" and a12a13.is_a12_a13(pt):
        entry = a12a13.check_tool("palera1n-native", pt, ver)
        d.log("REFUSED: " + entry["reason"])
        d.log("Alternatives here: bootloop-fixer (Dopamine safe "
              "mode route), enter/exit-recovery (irecovery/buttons), "
              "nvram (read + auto-boot repair), a12a13-matrix for "
              "the full works/guide/refused table.")
        return 1
    if key == "palera1n-native":
        d.log("Actions: " + ", ".join(sorted(v22.PALERA1N_ACTIONS) + ["boot-args"]))
        act = ask("palera1n action: ").strip()
        ba = ask("Boot-args (allowlist only): ").strip() if act == "boot-args" else ""
        pale = d.ensure_palera1n(download=False) or "palera1n"
        ok, why, plan = v22.palera1n_plan(act, pale=str(pale), boot_args=ba)
        d.log(why)
        if act == "dfu-helper":
            d.log("palera1n -D detects DFU itself over USB - no "
                  "libimobiledevice (irecovery/ideviceinfo/iproxy) "
                  "needed. If Check already shows mode=DFU "
                  "(PID 0x1227), you are already there.")
        if not ok:
            return 1
        write = _preview_or_write(ask, act)
        if write is None:
            return 0
        if write and str(pale) == "palera1n" and runner is None:
            pale = d.ensure_palera1n(download=True)
            if not pale:
                return 1
            ok, why, plan = v22.palera1n_plan(act, pale=str(pale),
                                              boot_args=ba)
        return _run_plan(plan, write, "PALERA1N-"+act.upper(), ask, runner=runner)
    if key == "presets":
        name = ask(f"Preset {sorted(v22.PRESETS)}: ").strip() or "essentials"
        ok, why, plan = v22.preset_plan(name, ios_version=ver)
        d.log(why)
        if not ok: return 1
        write = _preview_or_write(ask, key)
        return 0 if write is None else _run_plan(plan, write, "PRESET", ask, ctx={"preset": True}, runner=runner)
    if key == "deb-install":
        local = ask("Local .deb path: ").strip()
        if a12a13.is_a12_a13(pt):
            layout = "rootless"
            d.log("A12/A13 Dopamine is rootless: layout forced to "
                  "rootless (iphoneos-arm64 .deb required; rootful "
                  "iphoneos-arm is refused).")
        else:
            layout = ask("Layout [rootless/rootful]: ").strip() or "rootless"
        ok, why, plan = v22.deb_plan(local, layout)
        d.log(why)
        if not ok: return 1
        write = _preview_or_write(ask, key)
        return 0 if write is None else _run_plan(plan, write, "DEB-INSTALL", ask, ctx={"deb_install": True}, runner=runner)
    if key == "ssh-terminal":
        d.log("SSH: iproxy 2222 44 (Dopamine/palera1n USB) then "
              "ssh root@127.0.0.1 -p 2222. File download (read-only): "
              "scp -P 2222 root@127.0.0.1:<path> .  Uploads go through "
              "code-gated Filesystem write.")
        remote = ask("File to download (blank = just terminal info): ").strip()
        if remote:
            write = _preview_or_write(ask, "download")
            if write is None: return 0
            return _run_plan([["scp","-P","2222",f"root@127.0.0.1:{remote}","."]],
                             write, "DOWNLOAD", ask, runner=runner)
        return 0
    if key == "tweak-backup":
        mode = ask("[backup/restore]: ").strip().lower() or "backup"
        if mode == "backup":
            report = d._report_dir("tweak-backup")
            d.backup_package_list(report)
            (report / "dpkg-and-prefs.txt").write_text(_ssh_feature("backup-list"))
            d.log(f"Saved tweak backup: {report}")
            return 0
        text = ask("Paste dpkg -l output file path: ").strip()
        try:
            pkgs = v22.parse_dpkg_list(open(text).read())
        except Exception as e:
            d.log(f"Cannot read backup: {e}"); return 1
        ok, why, plan = v22.restore_plan(pkgs)
        d.log(why)
        if not ok: return 1
        write = _preview_or_write(ask, key)
        return 0 if write is None else _run_plan(plan, write, "TWEAK-RESTORE", ask, ctx={"preset": True}, runner=runner)
    if key == "rescue-ramdisk":
        if not pt:
            pt = ask("ProductType (e.g. iPhone9,3 / iPhone12,1): ").strip()
        ios = ask("Ramdisk iOS version (close to device): ").strip()
        ok, why, plan = v22.rescue_plan(ios, pt)
        d.log(why)
        if not ok: return 1
        write = _preview_or_write(ask, key)
        return 0 if write is None else _run_plan(plan, write, "RESCUE-RAMDISK", ask, runner=runner, needs_iproxy=False)
    if key == "save-blobs":
        pt2 = pt or ask("ProductType: ").strip()
        ecid = ask("ECID (hex/dec): ").strip()
        ios = ask("iOS version (blank = latest signed): ").strip()
        ok, why, plan = v22.blob_plan(pt2, ecid, ios)
        d.log(why)
        if not ok: return 1
        # tsschecker has no verified download (no releases/no digest):
        # ensure_tool explains and returns None; use PATH copy if any.
        tool = downloader.ensure_tool("tsschecker", log=d.log,
            confirm=lambda k: False)
        if tool:
            plan[0][0] = str(tool)
        elif not d.find_tool("tsschecker"):
            d.log("No tsschecker on PATH either - preview shows the "
                  "command; install tsschecker yourself to run it.")
        write = _preview_or_write(ask, key)
        return 0 if write is None else _run_plan(plan, write, "SAVE-BLOBS", ask, runner=runner)
    if key in ("downgrade-check", "tethered-older-ios"):
        pt2 = pt or ask("ProductType: ").strip()
        cur = ver or ask("Current iOS: ").strip()
        tgt = ask("Target older iOS: ").strip()
        blobs = ask("Saved SHSH blobs for target? [y/N]: ").strip().lower() == "y"
        signed = ask("Target still signed? [y/N]: ").strip().lower() == "y"
        ok, method, why = v22.downgrade_feasibility(pt2, cur, tgt, blobs, signed,
                                                     tethered_ok=(key=="tethered-older-ios"))
        for w in devices.a11_warnings(pt2, cur):
            d.log("A11: " + w)
        d.log(f"Feasible: {ok}  Method: {method}")
        d.log(why)
        if key == "downgrade-check" or not ok:
            return 0
        for w in v22.TETHERED_WARNINGS:
            d.log("WARNING: " + w)
        ok2, method, why, plan = v22.tethered_plan(pt2, cur, tgt, blobs, signed)
        write = _preview_or_write(ask, key)
        if write is None:
            return 0
        if write and not _code_gate(ask):
            return 1
        return _run_plan(plan, write, "TETHERED-DOWNGRADE", ask, runner=runner)
    if key == "bootloop-fixer":
        for line in a12a13.bootloop_guidance(pt):
            d.log(line)
        d.log("Step 2: recent installs from dpkg.log over SSH:")
        proxy = d.start_iproxy()
        events = []
        if proxy:
            try:
                _rc, out = d.ssh_cmd("cat /var/jb/var/log/dpkg.log 2>/dev/null || cat /var/log/dpkg.log 2>/dev/null")
                events = v22.parse_dpkg_log(out)
            finally:
                proxy.terminate()
        for e in events[:15]:
            d.log(f"  {e['time']} {e['action']} {e['package']}")
        pkg = ask("Package to remove (blank = stop after listing): ").strip()
        if not pkg:
            return 0
        ok, why, plan = v22.bootloop_plan(pkg)
        d.log(why)
        if not ok: return 1
        write = _preview_or_write(ask, key)
        return 0 if write is None else _run_plan(plan, write, "BOOTLOOP-FIX", ask, ctx={"bootloop_fix": True}, runner=runner)
    return 0



def _install_palera1n_menu(state="normal", ask=input):
    """Menu install-palera1n: Dopamine probe/ask BEFORE anything.
    Dopamine present = refuse (remove in-app first)."""
    pt = (_LAST_INFO or {}).get("ProductType", "")
    if a12a13.is_a12_a13(pt):
        entry = a12a13.check_tool(
            "install-palera1n", pt,
            (_LAST_INFO or {}).get("ProductVersion", ""))
        d.log("REFUSED: " + entry["reason"])
        d.log("Use install-dopamine (guide + official IPA) or "
              "a12a13-matrix instead. checkra1n is refused for the "
              "same reason.")
        return 1
    ans = ask("'install-palera1n' can write/boot the device. Preview "
              "(dry-run) first? [y]=preview [w]=write mode (typed "
              "confirmations still apply) [n]=cancel: ").strip().lower()
    if ans == "n":
        d.log("Cancelled. Nothing ran.")
        return 0
    write = ans == "w"
    dopamine_removed = False
    if state == "jailbroken":
        jb, dopamine, verified = probe_jailbroken()
        if verified and dopamine:
            d.log("REFUSED: Dopamine detected in /var/jb. palera1n over "
                  "Dopamine conflicts. Run remove-jailbreak (in-app "
                  "Dopamine removal), reboot stock, then retry.")
            return 1
        if verified and jb:
            d.log("Jailbreak probe: palera1n markers, no Dopamine.")
            dopamine_removed = True
    if not dopamine_removed:
        q = ask("Is Dopamine installed on this device? [y]=yes, still "
                "installed [r]=removed in-app + rebooted stock "
                "[n]=never installed: ").strip().lower()
        if q == "y":
            d.log("REFUSED: remove Dopamine first (remove-jailbreak "
                  "mode guides the in-app removal), reboot stock, "
                  "then re-run install-palera1n.")
            return 1
        if q in ("r", "n"):
            dopamine_removed = True
            d.log("You asserted Dopamine is "
                  + ("removed." if q == "r" else "not installed."))
        else:
            d.log("Unclear answer - assuming Dopamine may be present; "
                  "install will refuse. Answer r/n only if certain.")
    args = make_args(write=write,
                     already_jailbroken=(state == "jailbroken"),
                     dopamine_removed=dopamine_removed)
    safety.set_context(write_allowed=write)
    return d.mode_install_palera1n(args) or 0

def _dopamine_flow(state="normal", ask=input, info=None, fetch_tool=None):
    """Install Dopamine guide (A12/A13 and every Dopamine-eligible
    combo): route check via devices.dopamine_plan, download the
    official IPA (SHA-256 verified) on write, sideload/TrollStore
    steps per method, refuse unsupported combos. Preview downloads
    nothing."""
    d.log("=== INSTALL DOPAMINE (guide) ===")
    if info is None:
        info = dict(_LAST_INFO)
        if not info.get("ProductType"):
            _devs, detected = d.mode_check(make_args())
            info = detected or info
    pt = (info or {}).get("ProductType", "")
    ver = (info or {}).get("ProductVersion", "")
    build = (info or {}).get("BuildVersion", "")
    if not pt:
        pt = ask("ProductType (e.g. iPhone11,8 / iPhone12,1 / "
                 "iPhone13,2): ").strip()
        ver = ask("iOS/iPadOS version (e.g. 15.8.3 / 17.3.1 / "
                  "18.7.1): ").strip()
        build = ask("Build (optional, e.g. 20H18 for 16.7 RC): ").strip()
    plan_fn = getattr(devices, "dopamine_plan", None)
    if plan_fn is None:
        d.log("REFUSED: devices.dopamine_plan unavailable - cannot "
              "verify Dopamine eligibility, refusing to guess.")
        return 1
    plan = plan_fn(pt, ver, build=build)
    d.log(f"Device: {plan.get('name')} ({pt}, {plan.get('chip') or '?'}) "
          f"iOS {ver or '?'} build {build or '?'}")
    if not plan.get("eligible"):
        for r in plan.get("refusals") or [plan.get("explanation", "")]:
            d.log("REFUSED: " + str(r))
        d.log("No IPA downloaded. See device-matrix for what (if "
              "anything) applies to this combo.")
        return 1
    method = plan.get("install_method") or "sideload"
    d.log(f"Eligible. Install method: "
          f"{plan.get('install_method_label') or method}")
    d.log(plan.get("explanation", ""))
    for i, step in enumerate(plan.get("steps") or [], 1):
        d.log(f"  {i}. {step}")
    ans = ask("Preview (dry-run) first? [y]=preview [w]=download "
              "official IPA [n]=cancel: ").strip().lower()
    if ans == "n":
        d.log("Cancelled. Nothing downloaded.")
        return 0
    if ans != "w":
        d.log("[dry-run] Would download the official Dopamine IPA "
              "(opa334/Dopamine GitHub release, SHA-256 verified) "
              "and walk the steps above. Nothing downloaded.")
        return 0
    if fetch_tool is not None:
        ipa = fetch_tool()
    else:
        ipa = downloader.ensure_tool(
            "dopamine", log=d.log,
            confirm=lambda k: ask(
                "Download official Dopamine IPA from opa334/Dopamine "
                "GitHub (SHA-256 verified)? [y/N]: ").strip().lower() == "y")
    if not ipa:
        d.log("No verified Dopamine IPA - nothing installed.")
        return 1
    d.log(f"Verified IPA: {ipa}")
    if method == "trollstore":
        d.log("TrollStore route: install TrollStore first (official "
              "guide for your iOS), open it, tap + / Install IPA, "
              "choose this Dopamine IPA - permanent, no 7-day expiry. "
              "Then open Dopamine and tap Jailbreak.")
    else:
        d.log("Sideload route: sign/install this IPA with your "
              "sideloading tool (free Apple ID = re-sign every 7 "
              "days; the jailbreak itself survives expiry until "
              "reboot, then re-sideload to re-jailbreak). Open "
              "Dopamine, tap Jailbreak, follow its prompts.")
    d.log("After jailbreaking: reboot = stock until you re-run "
          "Dopamine (semi-untethered). SSH filesystem features here "
          "work while jailbroken. Undo: Dopamine > Settings > "
          "Remove Jailbreak (in-app, supported path).")
    return 0

def _selected_info(ask, info=None):
    """Detected info, else ask for a ProductType/iOS/build selection.
    Returns (pt, ver, build)."""
    info = info if info is not None else dict(_LAST_INFO)
    pt = (info or {}).get("ProductType", "")
    ver = (info or {}).get("ProductVersion", "")
    build = (info or {}).get("BuildVersion", "")
    if not pt:
        pt = ask("ProductType (e.g. iPhone11,8 XR / iPhone12,1 11): ").strip()
        ver = ask("iOS/iPadOS version (e.g. 17.3.1 / 18.7.1 / 26.0.1): ").strip()
        build = ask("Build (optional, e.g. 20H18 for 16.7 RC): ").strip()
    return pt, ver, build

def _ssh_probe(remote):
    proxy = d.start_iproxy()
    if not proxy:
        return ""
    try:
        return d.ssh_cmd(remote)[1]
    finally:
        proxy.terminate()

def _a12a13_flow(key, state="normal", ask=input, info=None,
                 probe_text=None, fetch_json=None, runner=None,
                 fetch_tool=None):
    """v2.4 A12/A13 actions. Guidance/preview first; the only writes
    are the preset-style apt plans and the digest-verified Dopamine
    IPA download, both behind preview + typed confirmation."""
    if key == "a12a13-matrix":
        pt, ver, build = _selected_info(ask, info)
        jb = True if state == "jailbroken" else None
        for line in a12a13.format_matrix(pt, ver, build, jailbroken=jb):
            d.log(line)
        return 0
    if key == "rootless-paths":
        for line in a12a13.rootless_explanation():
            d.log(line)
        d.log("Common paths (rootful -> rootless):")
        for a, b in a12a13.common_paths():
            d.log(f"  {a} -> {b}")
        path = ask("Path to translate (blank = skip): ").strip()
        if path:
            ok, translated, note = a12a13.translate_path(path)
            d.log((f"{path} -> {translated}" if ok else note))
            if ok:
                d.log("  " + note)
                _ok, back, _n = a12a13.rootful_path(translated)
                d.log(f"  rootful equivalent: {back}")
        if state == "jailbroken" or probe_text is not None:
            text = probe_text if probe_text is not None else \
                _ssh_probe(a12a13.ROOTLESS_PROBE_CMD)
            for line in a12a13.symlink_report(
                    a12a13.parse_symlink_probe(text)):
                d.log(line)
        else:
            d.log("Symlink check needs jailbroken SSH; translation "
                  "above works offline.")
        return 0
    if key == "ellekit-check":
        if state != "jailbroken" and probe_text is None:
            d.log("REFUSED: ElleKit check needs jailbroken SSH "
                  "(Dopamine state). Jailbreak/re-jailbreak first.")
            return 1
        text = probe_text if probe_text is not None else \
            _ssh_probe(a12a13.ELLEKIT_PROBE_CMD)
        info_e = a12a13.parse_ellekit(text)
        for line in a12a13.ellekit_report(info_e):
            d.log(line)
        return 0 if info_e["status"] in ("ok", "conflict") else 1
    if key == "dopamine-update":
        installed = ""
        if probe_text is not None:
            installed = a12a13.parse_installed_dopamine(probe_text)
        elif state == "jailbroken":
            installed = a12a13.parse_installed_dopamine(
                _ssh_probe(a12a13.DOPAMINE_PROBE_CMD))
        else:
            d.log("Not in jailbroken state: installed version "
                  "cannot be probed over SSH (app presence alone "
                  "does not prove a version).")
        result = a12a13.check_dopamine_update(
            installed, fetch_json=fetch_json)
        d.log(f"Dopamine update: installed={result['installed'] or 'unknown'} "
              f"status={result['status']}")
        for line in result["guidance"]:
            d.log(line)
        if not result["download_offered"]:
            return 0
        ans = ask("Download the official Dopamine IPA now "
                  "(SHA-256 verified)? [y]=preview [w]=download "
                  "[n]=cancel: ").strip().lower()
        if ans != "w":
            d.log("[dry-run] Nothing downloaded.")
            return 0
        if fetch_tool is not None:
            ipa = fetch_tool()
        else:
            ipa = downloader.ensure_tool(
                "dopamine", log=d.log,
                confirm=lambda k: ask(
                    "Download official Dopamine IPA from "
                    "opa334/Dopamine GitHub (SHA-256 verified)? "
                    "[y/N]: ").strip().lower() == "y")
        if not ipa:
            d.log("No verified Dopamine IPA - nothing installed.")
            return 1
        d.log(f"Verified IPA: {ipa}")
        d.log("Install it the same way Dopamine was installed "
              "(TrollStore permanent / sideload 7-day), then open "
              "Dopamine and re-jailbreak. This tool does not "
              "install IPAs itself.")
        return 0
    if key == "jailbreak-hide":
        for line in a12a13.hide_guidance():
            d.log(line)
        if state != "jailbroken" and runner is None:
            d.log("Install option needs jailbroken SSH; guidance "
                  "above stands. Nothing installed.")
            return 0
        name = ask("Install a hide tool? [choicy/shadow/blank=no]: ").strip().lower()
        if not name:
            d.log("Nothing installed (guidance only).")
            return 0
        ok, why, plan = a12a13.hide_plan(name)
        d.log(why)
        if not ok:
            return 1
        write = _preview_or_write(ask, "jailbreak-hide")
        return 0 if write is None else _run_plan(
            plan, write, "PRESET", ask, ctx={"preset": True},
            runner=runner)
    if key == "sileo-procursus":
        for line in a12a13.procursus_guidance():
            d.log(line)
        act = ask("Action [update/outdated/upgrade]: ").strip().lower() or "outdated"
        ok, why, plan = a12a13.procursus_plan(act)
        d.log(why)
        if not ok:
            return 1
        write = _preview_or_write(ask, "sileo-procursus")
        return 0 if write is None else _run_plan(
            plan, write, "PRESET", ask, ctx={"preset": True},
            runner=runner)
    d.log(f"Unknown A12/A13 action: {key}")
    return 2

def _device_tools_flow(key, ask=input, info=None, confirm=None):
    if info is None:
        _devs, info = d.mode_check(make_args())
    pt = (info or {}).get("ProductType", "")
    ver = (info or {}).get("ProductVersion", "")
    if not pt:
        pt = ask("ProductType (e.g. iPhone9,3 / iPhone12,1 / iPhone16,2): ").strip()
        ver = ask("iOS version (e.g. 15.8.3 / 17.3.1 / 27.0.1): ").strip()
    r = devices.route(pt, ver)
    for line in devices.matrix_lines():
        d.log(line)
    d.log(f"This device: {r['name']} ({pt}, {r['chip'] or '?'}) iOS {ver or '?'}")
    d.log(f"Route: {r['exploit']} [{r['level']}] - {r['explanation']}")
    for w in devices.a11_warnings(pt, ver):
        d.log("A11: " + w)
    if r["trollstore"]:
        d.log("TrollStore: supported on this iOS (permanent IPA install, "
              "not a jailbreak). Official: github.com/opa334/TrollStore")
    if key == "device-matrix":
        return r
    if key == "exploit-guide":
        guides = {
            "palera1n (checkm8)": "Download tools, put device in DFU, run "
                "Install palera1n. Semi-tethered: re-run after reboot.",
            "checkra1n (checkm8)": "Download tools, open checkra1n app/CLI, "
                "follow DFU prompts. Legacy; A11 iOS14 passcode caveat.",
            "Dopamine": "Download tools (official IPA), sideload or "
                "TrollStore-install Dopamine, open it on-device, tap "
                "Jailbreak. Re-run app after reboot. Then SSH filesystem "
                "features here work.",
            "none": "No public jailbreak for this combo. Read-only "
                "diagnosis only. Do not pay for / download 'jailbreak' "
                "tools claiming otherwise.",
        }
        d.log(guides.get(r["exploit"], r["explanation"]))
        return r
    # download-tools
    def _confirm(tool_key):
        if confirm is not None:
            return confirm(tool_key)
        return ask(f"Download {tool_key} from its official source? "
                   "[y/N]: ").strip().lower() == "y"
    results = downloader.ensure_for_route(
        r, confirm=_confirm, log=d.log)
    for k, path in results.items():
        d.log(f"  {k}: {path or 'not downloaded (see above)'}")
    return results


def _trollstorelite_flow(key, state="jailbroken", ask=input, probe_text=None,
                         runner=None, confirm=None, fetch_tool=None):
    """Install/uninstall TrollStore Lite. Jailbroken + SSH only."""
    uninstall = key == "uninstall-trollstorelite"
    d.log("=== TrollStore Lite " + ("UNINSTALL" if uninstall else "INSTALL") + " ===")
    d.log("TrollStore Lite (opa334) is a jailbreak-dependent IPA installer:")
    d.log("it uses the jailbreak's codesign bypass, not a CoreTrust bug,")
    d.log("so apps it installs only work while jailbroken. Official")
    d.log("package com.opa334.trollstorelite via Havoc; depends on ldid.")
    if state != "jailbroken":
        d.log("REFUSED: device state is not 'jailbroken'. TrollStore Lite")
        d.log("requires an active jailbreak (Dopamine/palera1n) + SSH.")
        return 0
    proxy = None
    if probe_text is None:
        proxy = d.start_iproxy()
        if not proxy:
            d.log("No iproxy - cannot reach SSH. Nothing done.")
            return 0
        try:
            _rc, probe_text = d.ssh_cmd(tsl.PROBE_CMD)
        finally:
            pass  # keep proxy for install; terminated below
    st = tsl.parse_probe(probe_text)
    d.log(f"Probe: iOS {st['ios'] or '?'} arch {st['arch'] or '?'} "
          f"layout {st['layout'] or '?'} ldid={st['ldid']} "
          f"already_installed={st['installed']}")
    ok, reason = tsl.compatibility(st, jailbroken=True)
    if uninstall:
        # ldid not needed to remove; layout+ssh still required
        ok = bool(st["ssh_reachable"] and st["layout"])
        reason = reason if ok else "SSH/layout unverified; refusing uninstall."
    d.log(("Compatible: " if ok else "REFUSED: ") + reason)
    if not ok:
        if proxy: proxy.terminate()
        return 0
    if not uninstall and st["installed"] and st["app_present"]:
        d.log("TrollStore Lite already installed - reinstall/upgrade will")
        d.log("run dpkg -i over it (same package, safe).")
    ans = ask("Preview (dry-run) first? [y]=preview [w]=write "
              "[n]=cancel: ").strip().lower()
    if ans == "n":
        if proxy: proxy.terminate()
        d.log("Cancelled. Nothing ran.")
        return 0
    write = ans == "w"
    deb = None
    if not uninstall:
        if fetch_tool is not None:
            deb = fetch_tool(st["layout"])
        elif write:
            deb = downloader.ensure_tool(
                "trollstorelite", arch=st["layout"], log=d.log,
                confirm=lambda k: ask(
                    "Download official TrollStore Lite .deb from Havoc "
                    "(SHA-256 verified)? [y/N]: ").strip().lower() == "y")
            if not deb:
                if proxy: proxy.terminate()
                d.log("No verified .deb - nothing installed.")
                return 0
        else:
            deb = downloader.TOOLS / tsl.DEBS[st["layout"]][0]
    plan = tsl.uninstall_plan(st) if uninstall else tsl.install_plan(st, deb)
    d.log("Exact commands:")
    for cmd in plan:
        d.log("  $ " + " ".join(str(c) for c in cmd))
    if not write:
        if proxy: proxy.terminate()
        d.log("[dry-run] Nothing downloaded, copied, or installed.")
        d.log("Re-run and choose [w] to install for real.")
        return 0
    word = "UNINSTALL-TROLLSTORE-LITE" if uninstall else "INSTALL-TROLLSTORE-LITE"
    confirmed = confirm(word) if confirm is not None else \
        d.confirm_typed(word, f"{'Uninstall' if uninstall else 'Install'} "
                        "TrollStore Lite via dpkg over SSH?")
    if not confirmed:
        if proxy: proxy.terminate()
        return 0
    safety.set_context(write_allowed=True, confirmed=True,
                       trollstore_lite=True)
    run = runner or (lambda cmd: d.run(cmd, timeout=180))
    try:
        for cmd in plan:
            rc, _out = run(cmd)
            if rc != 0:
                d.log(f"Command failed rc={rc}: {' '.join(map(str,cmd))}")
                d.log("Stopping. Package state may be partial - check "
                      "Sileo > Installed, or re-run preview.")
                return 0
        # verify
        if runner is None:
            _rc, out = d.ssh_cmd(tsl.verify_cmd(st))
            d.log("Verify: " + (out.strip() or "(no output)"))
        d.log("Done. " + ("TrollStore Lite removed; uicache refreshed. "
              "Apps it installed may need re-registration/removal in "
              "Sileo if they linger." if uninstall else
              "Open TrollStore Lite from the Home Screen. If the icon "
              "is missing, respring (or uicache -a in a terminal), then "
              "check Settings tab. Persistence helper is inside the app."))
    finally:
        safety.set_context()
        if proxy: proxy.terminate()
    return 0

def _apfs_flow(ask=input):
    """APFS/partition manager: read-only inventory, then gated edits."""
    proxy = d.start_iproxy()
    if not proxy:
        d.log("SSH/iproxy unavailable - APFS inventory needs a jailbroken "
              "device with SSH over USB. Nothing ran.")
        return 1
    try:
        plan = apfs_manager.inventory_plan()
        chunks = []
        for step in plan["steps"]:
            rc, out = d.run(step["cmd"], timeout=60)
            chunks.append(out or "")
        inv = apfs_manager.parse_inventory("\n".join(chunks))
        entries = (inv.get("partitions", []) + inv.get("containers", [])
                   + inv.get("volumes", []))
        for e in entries:
            role = apfs_manager.classify_partition(e, inv)
            size = apfs_manager.format_bytes(e.get("size_bytes") or 0)
            d.log(f"  {e.get('device')}  {e.get('name') or ''}  {size}  [{role}]")
        if not entries:
            d.log("No partitions/volumes parsed - raw inventory saved in "
                  "report; edit operations refused on ambiguous data.")
            return 1
        d.log("Edit options: delete-partition / delete-volume / resize "
              "(guided) / none. iOS system/data/preboot/SEP/hardware "
              "are always refused.")
        choice = ask("Action [none]: ").strip().lower() or "none"
        if choice == "none":
            return 0
        target = ask("Target device (e.g. /dev/disk0s3): ").strip()
        entry = next((e for e in entries
                      if e.get("device") == target), None)
        if entry is None:
            d.log(f"REFUSED: {target} not in inventory.")
            return 1
        gate = apfs_manager.make_gate()
        code = ask("Owner 6-digit code: ").strip()
        if not apfs_manager.verify_code(code, gate):
            d.log("LOCKED: wrong code. Nothing ran.")
            return 1
        backup = ask("Type BACKED-UP to acknowledge a full backup exists: ").strip()
        backup_ack = backup == "BACKED-UP"
        if choice == "delete-partition":
            plan = apfs_manager.delete_plan(entry, inv, code_ok=True,
                                            backup_ack=backup_ack)
        elif choice == "delete-volume":
            plan = apfs_manager.delete_volume_plan(entry, inv, code_ok=True,
                                                   backup_ack=backup_ack)
        elif choice == "resize":
            plan = apfs_manager.resize_plan(inv, code_ok=True,
                                            backup_ack=backup_ack)
        else:
            d.log(f"Unknown action {choice!r}. Nothing ran.")
            return 1
        for line in plan.get("lines", []) or [plan.get("note", "")]:
            if line:
                d.log(str(line))
        for step in plan.get("steps", []):
            if step.get("cmd"):
                d.log(f"  [{step['kind']}] {' '.join(step['cmd'])}")
        if not plan.get("ok"):
            d.log(f"REFUSED: {plan.get('reason', 'see above')}")
            return 1
        if not plan.get("executable"):
            d.log("Guided route only - this tool will not execute it. "
                  "Follow the steps above in a ramdisk/Legacy iOS Kit.")
            return 0
        confirm = ask(f"Type exactly {plan.get('confirm_phrase')!r} to run: ").strip()
        safety.set_context(write_allowed=True, confirmed=True,
                           confirmations=20)
        ok = apfs_manager.execute_plan(
            plan, runner=lambda cmd: d.run(cmd, timeout=300),
            confirm_text=confirm, backup_ack=backup_ack,
            battery_ok=bool((inv.get("battery") or {}).get("ExternalConnected")), log=d.log, gate=gate)
        return 0 if ok else 1
    finally:
        proxy.terminate()
        safety.set_context()


def _fs_write_flow(ask=input, gate=None, runner=None):
    """6-digit code unlock, then ONE filesystem write action."""
    gate = gate or fswrite.UnlockGate()
    print(paint("=" * 62, "red"))
    print(paint("  FILESYSTEM WRITE - OWNER CODE REQUIRED", "bold"))
    print("  Enter the fixed 6-digit code the tool owner gave you.")
    print("  It is not shown here and not stored in this package.")
    print("  Max 3 attempts, then cooldown. Unlocks ONE action.")
    print("  /var/jb, /private/preboot and system paths stay read-only")
    print("  even unlocked. Originals are backed up before any write.")
    print(paint("=" * 62, "red"))
    unlocked = False
    for attempt in range(fswrite.MAX_ATTEMPTS):
        typed = ask(f"Code (attempt {attempt+1}/{fswrite.MAX_ATTEMPTS}): ")
        if gate.verify(typed):
            unlocked = True
            break
        print("Wrong code." + (" Cooldown - wait a minute." if gate.in_cooldown() else ""))
    for entry in gate.audit:
        d.log(f"fs-unlock audit: {entry['event']} at {entry['time']} "
              f"(attempts={entry['attempts']})")  # code never logged
    if not unlocked:
        d.log("Filesystem write stays LOCKED. Back to menu.")
        return 0
    d.log("Unlocked for one action.")
    action = ask("Action [upload/delete/chmod/chown/mkdir]: ").strip().lower()
    remote = ask("Device path (e.g. /private/var/mobile/Documents/file.txt): ").strip()
    local = mode = owner = None
    if action == "upload":
        local = ask("Local file to upload: ").strip()
    elif action == "chmod":
        mode = ask("Octal mode (e.g. 644): ").strip()
    elif action == "chown":
        owner = ask("Owner[:group] (e.g. mobile:mobile): ").strip()
    proxy = None
    if runner is None:
        proxy = d.start_iproxy()
        if not proxy:
            gate.lock()
            return 1
        runner = lambda cmd: d.run(cmd, timeout=120)
    try:
        report = d._report_dir("fs-write")
        fswrite.execute(action, remote, gate, runner,
                        confirm=lambda word, prompt: d.confirm_typed(word, prompt),
                        log=d.log, local_path=local, mode=mode, owner=owner,
                        backup_dir=report)
        (report / "session.log").write_text("\n".join(d.LOG))
    finally:
        if proxy:
            proxy.terminate()
    return 0

def _ipsw_helper(ask=input, fetch=None, info=None):
    """Signed-IPSW check for the detected (or manually entered)
    model - never a hardcoded one."""
    info = info if info is not None else dict(_LAST_INFO)
    pt = (info or {}).get("ProductType", "")
    if not pt:
        pt = ask("ProductType for IPSW check (e.g. iPhone9,3 / "
                 "iPhone12,1): ").strip()
    if not re.fullmatch(r"[A-Za-z]+\d+,\d+", pt or ""):
        d.log(f"REFUSED: {pt!r} is not a ProductType - no IPSW check.")
        return None
    url = ("https://api.ipsw.me/v4/device/"
           + urllib.parse.quote(pt, safe=",") + "?type=ipsw")
    d.log(f"Checking signed firmware for {pt}: {url}")
    try:
        if fetch is not None:
            data = fetch(url)
        else:
            req = urllib.request.Request(
                url, headers={"User-Agent": "FakeDevice-Extractor"})
            with netssl.urlopen(req, timeout=20) as r:
                if not r.geturl().startswith("https://api.ipsw.me/"):
                    raise ValueError(f"unexpected redirect {r.geturl()}")
                data = json.loads(r.read(5 * 1024 * 1024).decode())
    except Exception as e:
        d.log(f"Could not reach ipsw.me "
              f"({netssl.describe_error(e)}). Check manually: "
              f"https://ipsw.me/{pt}")
        return None
    parsed = features.parse_ipsw_me(data, identifier=pt)
    if not parsed["signed"]:
        d.log(f"No signed IPSW listed for {pt} right now.")
    for fw in parsed["signed"]:
        d.log(f"SIGNED iOS {fw['version']} ({fw['build']}) "
              f"{(fw['size'] or 0)//1000000} MB  {fw['url']}")
    d.log("Download with your browser/curl, verify SHA-1 from ipsw.me, "
          "then use firmware-extract --ipsw <file>. This tool does not "
          "restore/flash firmware.")
    return parsed

def interactive(ask=input, state=None, refresh=None):
    """Menu loop. Auto mode refreshes device state (USB + ideviceinfo
    + SSH jailbreak probe) before every menu; a forced --state stays
    forced. EOF/Ctrl-C at the prompt exits; in a flow it cancels back
    to the menu."""
    auto = state is None
    if auto:
        devices_list, info = d.mode_check(make_args())
        if info:
            globals()["_LAST_INFO"] = info
        jb = dopamine = False
        if devices_list and devices_list[0].get("mode") == "normal":
            jb, dopamine, _v = probe_jailbroken()
        state = detect_state(devices_list, info, jb_verified=jb,
                             dopamine=dopamine)
    first = True
    while True:
        if auto and not first:
            try:
                state, _info = refresh() if refresh else _detect_current()
            except (EOFError, KeyboardInterrupt):
                print("Bye.")
                return 0
        first = False
        for line in render_menu(state):
            print(line)
        try:
            choice = ask("Select: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("Bye.")
            return 0
        if choice in ("0", "q", "exit", ""):
            print("Bye.")
            return 0
        acts = actions_for_state(state)
        if not choice.isdigit() or not (1 <= int(choice) <= len(acts)):
            print("Invalid selection.")
            continue
        rc = run_action(acts[int(choice) - 1][0], state=state, ask=ask)
        if rc == 130:
            print("(cancelled - back to menu)")

def main(argv=None):
    ap = argparse.ArgumentParser(
        description="FakeDevice Extractor v2.8 - multi-device diagnose/repair/"
                    "extraction. No arguments = interactive menu.")
    ap.add_argument("action", nargs="?", default="menu",
                    choices=["menu"] + [a[0] for a in ACTIONS] +
                            ["verdict"])
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--rootful", action="store_true")
    ap.add_argument("--already-jailbroken", action="store_true")
    ap.add_argument("--no-download", action="store_true")
    ap.add_argument("--dopamine-removed", action="store_true")
    ap.add_argument("--ipsw", default="")
    ap.add_argument("--log", default="")
    ap.add_argument("--compare", default="")
    ap.add_argument("--extract", default="")
    ap.add_argument("--auto-boot", default="")
    ap.add_argument("--product-type", default="",
                    help="selected device for matrix/update flows "
                         "(e.g. iPhone11,8 / iPhone12,1)")
    ap.add_argument("--ios-version", default="",
                    help="selected iOS version (e.g. 17.3.1 / 26.0.1)")
    ap.add_argument("--build", default="",
                    help="selected build (e.g. 20H18 for 16.7 RC)")
    ap.add_argument("--state", default="",
                    choices=["", "no-device", "normal", "jailbroken",
                             "recovery", "DFU", "unsupported"])
    args = ap.parse_args(argv)
    if args.product_type:
        globals()["_LAST_INFO"] = {
            "ProductType": args.product_type,
            "ProductVersion": args.ios_version,
            "BuildVersion": args.build}
    print(paint(f"FakeDevice Extractor v{VERSION}", "bold"))
    if args.action == "menu":
        return interactive(state=args.state or None)
    if args.action == "verdict":
        nv = {"auto-boot": args.auto_boot} if args.auto_boot else {}
        head, steps = d.verdict(nv)
        d.log(head)
        for s in steps:
            d.log(" - " + s)
        return 0
    # CLI direct: reuse dfu_fix modes with full flags where relevant
    state = args.state or ("jailbroken" if args.already_jailbroken else "normal")
    if args.action in ("check", "nvram", "diagnose", "tristar", "repair",
                       "remove-jailbreak", "install-palera1n", "drivers",
                       "bootmon", "firmware-extract", "firmware-patch",
                       "firmware-paths"):
        sub = make_args(write=args.write, rootful=args.rootful,
                        already_jailbroken=args.already_jailbroken,
                        no_download=args.no_download,
                        dopamine_removed=args.dopamine_removed,
                        ipsw=args.ipsw, log=args.log, compare=args.compare,
                        extract=args.extract)
        safety.set_context(write_allowed=args.write)
        mode_fn = {"check": d.mode_check, "nvram": d.mode_nvram,
                   "diagnose": d.mode_diagnose, "tristar": d.mode_tristar,
                   "repair": d.mode_repair,
                   "remove-jailbreak": d.mode_remove_jailbreak,
                   "install-palera1n": d.mode_install_palera1n,
                   "drivers": d.mode_drivers, "bootmon": d.mode_bootmon,
                   "firmware-extract": d.mode_firmware_extract,
                   "firmware-patch": d.mode_firmware_patch,
                   "firmware-paths": d.mode_firmware_paths}[args.action]
        refusal = host_platform.checkm8_refusal(args.action)
        if refusal:
            d.log(refusal)
            return 2
        try:
            rc = mode_fn(sub)
            return rc if isinstance(rc, int) else 0
        except (EOFError, KeyboardInterrupt):
            d.log("Cancelled (EOF/interrupt).")
            return 130
    # CLI direct actions ask real questions (no auto-yes): preview /
    # write / confirmations are typed by the user.
    return run_action(args.action, state=state, ask=input)

if __name__ == "__main__":
    sys.exit(main())
