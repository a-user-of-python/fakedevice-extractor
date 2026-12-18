#!/usr/bin/env python3
"""FakeDevice Extractor v2.6: A12/A13 (Dopamine rootless) audit layer.

Every tool in the front end is classified for an A12/A12X/A12Z/A13
device + iOS combo as exactly one of:

  works    - the tool functions on this combo (it may still require
             the jailbroken/SSH state; that is stated in `requires`)
  guide    - guided/manual steps (official app, Sileo, buttons,
             irecovery); this tool explains and verifies, it does
             not drive the step itself
  refused  - cannot work on this combo, with the reason shown to the
             user. Nothing is silently hidden: checkm8-only tools
             (palera1n/checkra1n/PongoOS/verbose boot/demote/DFU
             exploit helper/custom boot-args/tethered boot/rescue
             ramdisk/force-revert) are listed as refused because
             A12/A13 have no BootROM (checkm8) exploit.

Pure functions first (unit-tested with fixtures); the front end does
SSH/network I/O and passes text/JSON in. Offline or unprobeable state
is reported as unknown - never invented. /var/jb protection, dry-run
and typed confirmations live in safety.py / the front end and are not
weakened here: every plan this module emits is a preview until the
caller confirms it.
"""
import json
import re
import urllib.request

import devices
import netssl

A12_A13_CHIPS = {"A12", "A12X", "A12Z", "A13"}
CHECKM8_REASON = (
    "checkm8-only: A12/A13 have no BootROM exploit (checkm8 stops at "
    "A11), so no host tool can boot unsigned code / a ramdisk / "
    "PongoOS on this hardware. Dopamine (semi-untethered, rootless "
    "/var/jb) is the jailbreak path here.")
NO_DOPAMINE_REASON = (
    "no Dopamine for this iOS combo, so there is no jailbroken SSH "
    "state for this tool to run in. Read-only diagnosis, signed-IPSW, "
    "blob and downgrade-check tools still work.")

def is_a12_a13(product_type):
    return devices.chip_of(product_type) in A12_A13_CHIPS

def _entry(key, label, status, reason, requires=""):
    return {"key": key, "label": label, "status": status,
            "reason": reason, "requires": requires}

# Catalog: (key, label, kind, reason, requires)
# kind: works | guide | jb-works | jb-guide | checkm8 | special keys
# handled in tool_matrix(). Every front-end ACTIONS key must appear
# here (a test enforces coverage) plus the named sub-tools.
_CATALOG = [
    ("check", "Check device (read-only)", "works",
     "USB/ideviceinfo identification; palera1n -I is not used as proof "
     "on A12/A13.", ""),
    ("dashboard", "Device dashboard", "works",
     "Info always; battery/storage rows over SSH when jailbroken.", ""),
    ("device-matrix", "Device / exploit matrix + route", "works",
     "Routes A12/A13 to Dopamine/TrollStore/read-only honestly.", ""),
    ("host-matrix", "Host platform matrix (macOS/Windows)", "works",
     "Per-host tool availability; checkm8 tools refuse on Windows "
     "(no official build), SSH tools work.", ""),
    ("a12a13-matrix", "A12/A13 tool matrix (works/guide/refused)",
     "works", "This view: every tool classified for this combo.", ""),
    ("download-tools", "Download exploit tools (official, verified)",
     "works", "Route-filtered: Dopamine IPA (+TrollStore where iOS "
     "supports it); palera1n/checkra1n are never fetched for A12/A13.",
     ""),
    ("exploit-guide", "Exploit guide for this device", "works",
     "Dopamine/TrollStore guidance or an honest no-jailbreak verdict.",
     ""),
    ("firmware-extract", "Firmware extraction / inventory", "works",
     "Local IPSW inventory/extraction + SSH firmware versions when "
     "jailbroken. Inventory only - nothing is flashed.", ""),
    ("firmware-patch", "Firmware patch analysis (plan only)", "guide",
     "Plan only by design: hand-patched kernelcache/iBoot flashing "
     "is refused on every chip.", ""),
    ("firmware-paths", "Firmware path map / check", "works",
     "Path map always; on-device existence/hash check over SSH when "
     "jailbroken.", ""),
    ("export-logs", "Export latest report as zip", "works",
     "Local report zip; symlink-safe.", ""),
    ("ipsw", "Signed IPSW check / download helper", "works",
     "ipsw.me signed list for the exact ProductType.", ""),
    ("blobs", "SHSH blob saving guidance", "guide",
     "Signed versions only; ECID from Finder/ideviceinfo (palera1n "
     "-I does not apply on A12/A13).", ""),
    ("save-blobs", "Save SHSH blobs (tsschecker)", "guide",
     "tsschecker works for any chip while Apple signs the version; "
     "blobs do NOT enable an unsigned downgrade on A12/A13.", ""),
    ("downgrade-check", "Downgrade feasibility checker", "works",
     "Signed restore = feasible; unsigned/tethered = refused with "
     "the SEP/Cryptex reason.", ""),
    ("rootless-paths", "Rootless path helper (/var/jb)", "works",
     "Translate rootful<->rootless paths offline; symlink check "
     "over SSH when jailbroken.", ""),
    ("dopamine-update", "Dopamine update checker", "guide",
     "Installed version probed over SSH/app presence vs latest "
     "official opa334/Dopamine GitHub release; digest-verified IPA "
     "download offered, install stays guided. Offline = unknown.",
     "network for the release check"),
    ("install-dopamine", "Install Dopamine (guide + official IPA)",
     "special-dopamine", "", ""),
    ("trollstore", "TrollStore (permanent IPA install)",
     "special-trollstore", "", ""),
    ("remove-jailbreak", "Remove jailbreak / Dopamine (guided)",
     "guide", "In-app Dopamine removal is the only supported "
     "mechanism; scripted /var/jb deletion is never offered.", ""),
    ("dopamine-remove", "Dopamine remove (in-app)", "guide",
     "Same guided in-app removal as remove-jailbreak.", ""),
    ("nvram", "NVRAM read / auto-boot repair", "guide",
     "Read: nvram -p over SSH when jailbroken, irecovery getenv in "
     "recovery. Write: only auto-boot=true / clearing stray "
     "boot-args via irecovery, typed confirmation; iBoot on A12+ "
     "may reject setenv - a rejection is reported, never claimed "
     "as repaired. Setting custom boot-args is refused (no boot "
     "chain patch exists to honour them).", ""),
    ("enter-recovery", "Enter recovery mode", "guide",
     "ideviceenterrecovery (libimobiledevice, if installed) or the "
     "button combo - never palera1n on A12/A13.", ""),
    ("exit-recovery", "Exit recovery mode", "guide",
     "irecovery setenv auto-boot true + saveenv + reboot, or hold "
     "the buttons to the Apple logo - never palera1n on A12/A13.",
     ""),
    ("reboot", "Reboot device", "special-reboot", "", ""),
    ("shutdown", "Shut down device", "special-reboot", "", ""),
    ("diagnose", "Full diagnosis report", "guide",
     "Read-only SSH report when jailbroken with Dopamine. This tool "
     "will not palera1n-boot an A12/A13 device to diagnose it; "
     "jailbreak with Dopamine first, or use check.", ""),
    ("tristar", "Tristar / USB evidence (read-only)", "guide",
     "Kernel/USB log evidence over jailbroken SSH only; Tristar has "
     "no flashable firmware on any chip.", "jailbroken SSH"),
    ("drivers", "Driver extraction / comparison", "guide",
     "SSH IORegistry/kext evidence when jailbroken + local IPSW "
     "kernelcache comparison. Read-only.", ""),
    ("bootmon", "Boot sequence monitoring", "guide",
     "SSH boot-log analysis / --log file analysis. Verbose boot "
     "itself is checkm8-only and refused (see verbose-boot).", ""),
    ("repair", "Safe repairs (step-by-step)", "guide",
     "SSH log/permissions steps when jailbroken; the palera1n "
     "--force-revert step is refused on A12/A13 (see force-revert).",
     ""),
    ("screenshot", "Screenshot (if tooling available)", "guide",
     "idevicescreenshot if installed; otherwise the device buttons.",
     ""),
    ("fs", "Filesystem browser (read-only)", "jb-works",
     "SSH listing/download; /var/jb may be read, never written.",
     "jailbroken SSH"),
    ("fs-write", "Filesystem write (owner-code gated)", "jb-works",
     "Owner 6-digit code, one action, backups first; /var/jb, "
     "/private/preboot and system paths stay read-only even "
     "unlocked.", "jailbroken SSH + owner code"),
    ("apfs-manager", "APFS / partition manager", "jb-guide",
     "Read-only GPT/APFS inventory over SSH works; edits are "
     "code-gated plans and guided/refused - iOS system/data/"
     "preboot/SEP/hardware partitions are hard-refused, and there "
     "is no checkm8 ramdisk route on A12/A13.", "jailbroken SSH"),
    ("packages", "Installed packages + tweak conflicts", "jb-works",
     "dpkg -l via /var/jb (rootless) + heuristic conflict check.",
     "jailbroken SSH"),
    ("tweak-conflicts", "Tweak conflict checker", "jb-works",
     "Heuristic known-bad combos / duplicate injectors; ElleKit is "
     "the Dopamine injector (see ellekit-check).", "jailbroken SSH"),
    ("sileo-procursus", "Sileo / Procursus package management",
     "jb-works", "Rootless Procursus under /var/jb: apt update / "
     "outdated list here; upgrades guided in Sileo where "
     "dependencies are visible. iphoneos-arm64 packages only.",
     "jailbroken SSH"),
    ("battery", "Battery health detail", "jb-works",
     "AppleSmartBattery ioreg over SSH.", "jailbroken SSH"),
    ("storage", "Storage breakdown", "jb-works",
     "df/du over SSH.", "jailbroken SSH"),
    ("backup", "Backup packages + tweak prefs", "jb-works",
     "Read-only package/prefs listing; full backup stays Finder's "
     "job.", "jailbroken SSH"),
    ("tweak-backup", "Tweak backup / restore", "jb-works",
     "dpkg list backup; restore via rootless apt (repo versions, "
     "nothing forced).", "jailbroken SSH"),
    ("presets", "One-click preset packages", "jb-works",
     "Rootless apt presets (iphoneos-arm64); preview + typed "
     "confirmation, TrollStore Lite preset gated to iOS 14+.",
     "jailbroken SSH"),
    ("deb-install", "Install .deb package", "jb-works",
     "Arch-checked: iphoneos-arm64 (or all) only on Dopamine "
     "rootless; iphoneos-arm rootful .debs are refused.",
     "jailbroken SSH"),
    ("ssh-terminal", "SSH terminal + file download", "jb-works",
     "iproxy 2222 44 + ssh/scp; uploads go through code-gated "
     "fs-write.", "jailbroken SSH"),
    ("install-trollstorelite", "Install TrollStore Lite", "jb-works",
     "Jailbreak-dependent IPA installer (rootless "
     "iphoneos-arm64 .deb, ldid required); apps it installs work "
     "only while jailbroken.", "jailbroken SSH"),
    ("uninstall-trollstorelite", "Uninstall TrollStore Lite",
     "jb-works", "dpkg -r + uicache over SSH.", "jailbroken SSH"),
    ("ellekit-check", "ElleKit / injector check", "jb-works",
     "Probes ellekit/substrate packages, ellekit.dylib and "
     "DynamicLibraries over SSH and reports.", "jailbroken SSH"),
    ("jailbreak-hide", "Jailbreak-hide guidance (Choicy/Shadow)",
     "jb-guide", "Guidance only by default: what Choicy/Shadow do, "
     "official sources, and the honest limit that detection can "
     "never be guaranteed. Install only via the preset-style "
     "preview + typed confirmation.", "jailbroken SSH"),
    ("bootloop-fixer", "Boot-loop fixer", "jb-guide",
     "Dopamine route: reboot stock (tweaks off), re-jailbreak with "
     "tweak injection disabled / safe mode if your Dopamine "
     "version offers it, remove the suspect tweak in Sileo or via "
     "SSH dpkg -r here (essential packages refused). palera1n -s "
     "safe mode does not exist on A12/A13.", "jailbroken SSH"),
    # --- checkm8-only: refused with reason, never hidden -------------
    ("install-palera1n", "Install palera1n", "checkm8", "", ""),
    ("checkra1n-install", "Install checkra1n", "checkm8", "", ""),
    ("palera1n-native", "palera1n native menu", "checkm8", "", ""),
    ("verbose-boot", "Verbose boot (palera1n -V)", "checkm8", "", ""),
    ("palera1n-safe-mode", "palera1n safe mode (-s)", "checkm8",
     "Use the Dopamine boot-loop route instead (bootloop-fixer).",
     ""),
    ("pongo-shell", "PongoOS shell (-p/-P)", "checkm8", "", ""),
    ("pongo-full", "PongoOS full (-P)", "checkm8", "", ""),
    ("demote", "Demote (-d)", "checkm8", "", ""),
    ("dfu-helper", "DFU exploit helper (-D)", "checkm8",
     "DFU button combos still work for a Finder restore; there is "
     "no exploit to helper into.", ""),
    ("custom-boot-args", "Custom boot-args (palera1n -e)", "checkm8",
     "Clearing stray boot-args via NVRAM repair is separate and "
     "guided (see nvram).", ""),
    ("rescue-ramdisk", "Rescue SSH ramdisk (SSHRD)", "checkm8", "", ""),
    ("tethered-older-ios", "Tethered boot older iOS", "checkm8",
     "Signed-version restore is the only downgrade (see "
     "downgrade-check).", ""),
    ("force-revert", "palera1n --force-revert", "checkm8",
     "Dopamine removal is in-app (see remove-jailbreak); "
     "force-revert would target a palera1n bootstrap that cannot "
     "exist here and must never touch /var/jb.", ""),
]

CATALOG_KEYS = [c[0] for c in _CATALOG]

def tool_matrix(product_type, ios_version="", build="",
                jailbroken=None):
    """Classify every tool for this device+iOS. Returns list of
    {key,label,status,reason,requires} in catalog order.

    jailbroken: True/False/None (unknown). A combo with no Dopamine
    and no verified jailbreak gets jailbreak-state tools refused;
    a verified jailbreak (however obtained) re-enables the SSH
    tools with a note, because SSH is SSH."""
    name, chip = devices.MODELS.get(product_type,
                                     ("unknown device", ""))
    plan = devices.dopamine_plan(product_type, ios_version,
                                 build=build)
    eligible = bool(plan["eligible"])
    jb_possible = eligible or jailbroken is True
    out = []
    for key, label, kind, reason, requires in _CATALOG:
        if chip not in A12_A13_CHIPS:
            out.append(_entry(
                key, label, "refused",
                f"{name} ({chip or 'unknown chip'}) is not A12/A13 - "
                "this matrix does not apply. Use device-matrix for "
                "the route that fits this hardware."))
            continue
        if kind == "checkm8":
            extra = (" " + reason) if reason else ""
            out.append(_entry(key, label, "refused",
                              CHECKM8_REASON + extra))
        elif kind in ("works", "guide"):
            out.append(_entry(key, label, kind, reason, requires))
        elif kind in ("jb-works", "jb-guide"):
            if jb_possible:
                note = reason
                if not eligible and jailbroken is True:
                    note += (" (No Dopamine for this iOS, but a "
                             "jailbreak was verified, so SSH tools "
                             "apply.)")
                out.append(_entry(key, label,
                                  "works" if kind == "jb-works"
                                  else "guide", note, requires))
            else:
                out.append(_entry(key, label, "refused",
                                  NO_DOPAMINE_REASON + " "
                                  + (plan["refusals"][0]
                                     if plan["refusals"] else "")))
        elif kind == "special-dopamine":
            if eligible:
                out.append(_entry(
                    key, label, "guide",
                    plan["explanation"] + " Official IPA is "
                    "downloaded digest-verified; install/jailbreak "
                    "happens on-device."))
            else:
                out.append(_entry(
                    key, label, "refused",
                    "Dopamine-unsupported combo: "
                    + (plan["refusals"][0] if plan["refusals"]
                       else plan["explanation"])))
        elif kind == "special-trollstore":
            if devices.trollstore_possible(product_type, ios_version,
                                           build):
                out.append(_entry(
                    key, label, "guide",
                    "TrollStore window (15.0-16.6.1 / 16.7 RC build "
                    "20H18 / 17.0): permanent IPA install via the "
                    "official guide - not a jailbreak by itself; "
                    "it can permanently install Dopamine."))
            else:
                out.append(_entry(
                    key, label, "refused",
                    f"TrollStore needs 15.0-16.6.1, 16.7 RC (build "
                    f"20H18) or 17.0; iOS {ios_version or '?'} is "
                    "outside that CoreTrust-bug window. TrollStore "
                    "Lite (jailbroken only) is the separate tool."))
        elif kind == "special-reboot":
            verb = "Reboot" if key == "reboot" else "Shut down"
            if jb_possible:
                out.append(_entry(
                    key, label, "works",
                    f"{verb} over SSH when jailbroken (typed "
                    "confirmation); stock state uses the buttons. "
                    "Reboot returns to stock until Dopamine is "
                    "re-run (semi-untethered).", "jailbroken SSH"))
            else:
                out.append(_entry(
                    key, label, "guide",
                    f"No jailbreak SSH on this combo: {verb.lower()} "
                    "with the device buttons / Settings."))
        else:  # pragma: no cover - catalog typo guard
            out.append(_entry(key, label, "refused",
                              f"internal: unknown kind {kind}"))
    return out

def check_tool(key, product_type, ios_version="", build="",
               jailbroken=None):
    """One matrix entry by key, or None if the key is not catalogued."""
    for e in tool_matrix(product_type, ios_version, build, jailbroken):
        if e["key"] == key:
            return e
    return None

def format_matrix(product_type, ios_version="", build="",
                  jailbroken=None):
    name, chip = devices.MODELS.get(product_type,
                                     ("unknown device", ""))
    entries = tool_matrix(product_type, ios_version, build, jailbroken)
    lines = [f"=== A12/A13 TOOL MATRIX: {name} ({product_type}, "
             f"{chip or '?'}) iOS {ios_version or '?'}"
             + (f" build {build}" if build else "") + " ===",
             "works = functions on this combo (state requirement "
             "noted) | guide = guided/manual steps | refused = "
             "cannot work here, reason shown. Nothing is hidden."]
    for status, title in (("works", "WORKS"), ("guide", "GUIDE"),
                          ("refused", "REFUSED")):
        group = [e for e in entries if e["status"] == status]
        lines.append(f"-- {title} ({len(group)}) --")
        for e in group:
            req = f" [needs: {e['requires']}]" if e["requires"] else ""
            lines.append(f"  {e['key']}: {e['label']}{req}")
            lines.append(f"      {e['reason']}")
    return lines

# ------------------------------------------------------ rootless paths
# Rootful package paths that move under /var/jb on rootless
# (Dopamine/Procursus). Stock system paths do NOT move.
_ROOTLESS_MOVED = ("/usr", "/Library", "/Applications", "/bin",
                   "/sbin", "/etc", "/opt")
_STOCK_ONLY = ("/System", "/private/preboot", "/dev", "/cores",
               "/private/var/mobile", "/var/containers",
               "/private/var/containers")
_PATH_OK = re.compile(r"/[A-Za-z0-9._+@%:=,/-]*")

def _clean_path(path):
    p = str(path or "").strip()
    if not p.startswith("/") or not _PATH_OK.fullmatch(p) \
            or ".." in p.split("/") or "//" in p:
        return None
    return p.rstrip("/") or "/"

def translate_path(path):
    """Rootful -> rootless. Returns (ok, translated, note)."""
    p = _clean_path(path)
    if p is None:
        return False, "", (f"REFUSED: {path!r} is not a plain "
                           "absolute device path.")
    if p == "/var/jb" or p.startswith("/var/jb/"):
        return True, p, ("Already rootless. /var/jb is the active "
                         "Dopamine bootstrap: read it freely, never "
                         "write/delete it outside the package "
                         "manager.")
    if p == "/var/mobile/Library/Preferences" or p.startswith(
            "/var/mobile/Library/Preferences/"):
        return True, "/var/jb" + p, (
            "Tweak preferences on rootless live under "
            "/var/jb/var/mobile/Library/Preferences; regular app "
            "preferences stay in /var/mobile/Library/Preferences. "
            "Check both - this translation is the tweak location.")
    if p == "/var/mobile" or p.startswith("/var/mobile/") \
            or p.startswith(_STOCK_ONLY):
        return True, p, ("Stock/user path: unchanged on rootless. "
                         "Only jailbreak-package paths move under "
                         "/var/jb.")
    for prefix in _ROOTLESS_MOVED:
        if p == prefix or p.startswith(prefix + "/"):
            note = (f"Rootful {prefix} is the sealed stock system; "
                    f"rootless packages use /var/jb{prefix}.")
            if prefix == "/etc":
                note += (" Stock /etc is a symlink to /private/etc "
                         "and is not where rootless packages put "
                         "config.")
            return True, "/var/jb" + p, note
    return True, p, ("No known rootless move for this path; treated "
                     "as a stock path. Package files should be "
                     "under /var/jb - verify with the package's "
                     "dpkg -L output.")

def rootful_path(path):
    """Rootless -> rootful equivalent. Returns (ok, translated, note)."""
    p = _clean_path(path)
    if p is None:
        return False, "", (f"REFUSED: {path!r} is not a plain "
                           "absolute device path.")
    if p == "/var/jb":
        return True, "/", ("The bootstrap root maps to / on a "
                           "rootful jailbreak.")
    if p.startswith("/var/jb/"):
        return True, p[len("/var/jb"):], (
            "Rootful equivalent (only meaningful on a rootful "
            "jailbreak; on Dopamine keep the /var/jb form).")
    return True, p, "Not a /var/jb path; unchanged."

def common_paths():
    return [
        ("/usr/bin/dpkg", "/var/jb/usr/bin/dpkg"),
        ("/usr/bin/apt", "/var/jb/usr/bin/apt"),
        ("/Library/MobileSubstrate/DynamicLibraries",
         "/var/jb/Library/MobileSubstrate/DynamicLibraries"),
        ("/Library/LaunchDaemons", "/var/jb/Library/LaunchDaemons"),
        ("/Applications/Sileo.app", "/var/jb/Applications/Sileo.app"),
        ("/etc/apt/sources.list.d",
         "/var/jb/etc/apt/sources.list.d"),
        ("/var/mobile/Library/Preferences (tweaks)",
         "/var/jb/var/mobile/Library/Preferences"),
        ("/var/mobile (user data)", "/var/mobile (unchanged)"),
        ("/System/Library (stock)", "/System/Library (unchanged, "
         "sealed)"),
    ]

def rootless_explanation():
    return [
        "Rootless (Dopamine) vs rootful, plainly:",
        "  Rootful jailbreaks write into the sealed system volume "
        "(/usr, /Library, /Applications). Modern iOS seals that "
        "volume (SSV), so Dopamine does not touch it.",
        "  Rootless: the whole Procursus bootstrap (dpkg/apt, "
        "ElleKit, Sileo, tweaks) lives in a preboot directory "
        "exposed as the /var/jb symlink. Packages are "
        "iphoneos-arm64 and their files land under /var/jb/...",
        "  User data (/var/mobile) and stock system files "
        "(/System) keep their normal paths. A rootful "
        "(iphoneos-arm) .deb expects /usr etc. and is refused "
        "here - installing it would break the bootstrap.",
        "  Removing Dopamine in-app deletes that bootstrap; "
        "nothing in this tool writes or deletes /var/jb directly.",
    ]

ROOTLESS_PROBE_CMD = (
    "echo FDE_VARJB_TARGET=$(readlink /var/jb 2>/dev/null); "
    "ls -ld /var/jb /var/jb/usr/bin/dpkg "
    "/var/jb/Applications/Sileo.app 2>&1; true")

def parse_symlink_probe(text):
    """Parse ROOTLESS_PROBE_CMD output (or an ls -la listing)."""
    text = str(text or "")
    target = ""
    m = re.search(r"FDE_VARJB_TARGET=(\S*)", text)
    if m:
        target = m.group(1)
    if not target:
        m = re.search(r"/var/jb\s*->\s*(\S+)", text)
        if m:
            target = m.group(1)
    present = bool(target) or bool(
        re.search(r"^[dl-][rwx-]{9}.*\s/var/jb\s*$", text, re.M))
    if "No such file" in text and not target:
        present = False
    return {
        "var_jb_present": present,
        "var_jb_target": target,
        "is_symlink": bool(target),
        "target_in_preboot": "/private/preboot/" in target,
        "dpkg_present": "/var/jb/usr/bin/dpkg" in text
                        and "No such file" not in
                        text.split("/var/jb/usr/bin/dpkg")[-1][:40],
        "sileo_present": "Sileo.app" in text,
    }

def symlink_report(probe):
    if not probe["var_jb_present"]:
        return ["No /var/jb seen: not currently jailbroken with "
                "Dopamine (reboot = stock until Dopamine is "
                "re-run), or SSH is not reaching the jailbreak."]
    lines = [f"/var/jb present"
             + (f" -> {probe['var_jb_target']}"
                if probe["var_jb_target"] else " (target unread)")]
    if probe["var_jb_target"] and not probe["target_in_preboot"]:
        lines.append("NOTE: target is not under /private/preboot - "
                     "unusual for Dopamine; do not modify it, "
                     "verify in the Dopamine app.")
    lines.append(f"dpkg: {'present' if probe['dpkg_present'] else 'not seen'}"
                 f" | Sileo: {'present' if probe['sileo_present'] else 'not seen'}")
    return lines

# ----------------------------------------------------------- ElleKit
ELLEKIT_PROBE_CMD = (
    "echo FDE_DPKG_BEGIN; /var/jb/usr/bin/dpkg -l 2>/dev/null | "
    "grep -i -E 'ellekit|substrate|substitute|libhooker'; "
    "echo FDE_FILES_BEGIN; ls -la /var/jb/usr/lib/ellekit.dylib "
    "/var/jb/usr/lib/libsubstrate.dylib "
    "/var/jb/Library/MobileSubstrate/DynamicLibraries/ 2>&1 | "
    "head -60; echo FDE_PS_BEGIN; ps aux 2>/dev/null | "
    "grep -i -E 'ellekit|jbserver' | grep -v grep | head; true")

def parse_ellekit(text):
    """Parse ELLEKIT_PROBE_CMD output / dpkg -l + ls text."""
    text = str(text or "")
    pkgs = {}
    for line in text.splitlines():
        m = re.match(r"^ii\s+(\S+)\s+(\S+)\s+", line)
        if m and any(k in m.group(1).lower() for k in
                     ("ellekit", "substrate", "substitute",
                      "libhooker")):
            pkgs[m.group(1)] = m.group(2)
    dylibs = sorted(set(re.findall(
        r"([A-Za-z0-9._+-]+\.dylib)\b", text)))
    # DynamicLibraries listing entries (tweak dylibs, not ellekit).
    tweak_dylibs = [d for d in dylibs
                    if d.lower() not in ("ellekit.dylib",
                                         "libsubstrate.dylib",
                                         "substrate.dylib")]
    ellekit_pkg = next((v for k, v in pkgs.items()
                        if "ellekit" in k.lower()), "")
    conflicts = [k for k in pkgs
                 if any(c in k.lower()
                        for c in ("substitute", "libhooker"))]
    ellekit_file = "ellekit.dylib" in text and \
        "No such file" not in text.split("ellekit.dylib")[-1][:40]
    if not text.strip():
        status = "unknown"
    elif conflicts and (ellekit_pkg or ellekit_file):
        status = "conflict"
    elif ellekit_pkg or ellekit_file:
        status = "ok"
    else:
        status = "missing"
    return {"status": status, "packages": pkgs,
            "ellekit_version": ellekit_pkg,
            "ellekit_dylib": bool(ellekit_file),
            "substrate_compat": any("substrate" in k.lower()
                                    for k in pkgs)
                                or "libsubstrate.dylib" in text,
            "conflicting_injectors": conflicts,
            "tweak_dylibs": tweak_dylibs,
            "jbserver_seen": "jbserver" in text.lower()}

def ellekit_report(info):
    lines = [f"ElleKit status: {info['status']}"]
    if info["ellekit_version"]:
        lines.append(f"  ellekit package: {info['ellekit_version']}")
    lines.append(f"  /var/jb/usr/lib/ellekit.dylib: "
                 f"{'present' if info['ellekit_dylib'] else 'not seen'}")
    if info["substrate_compat"]:
        lines.append("  substrate compatibility present (ElleKit "
                     "provides it on Dopamine; that alone is not a "
                     "second injector).")
    if info["conflicting_injectors"]:
        lines.append(f"  CONFLICT: other injector package(s) "
                     f"{info['conflicting_injectors']} alongside "
                     "ElleKit - remove the non-Dopamine injector "
                     "in Sileo, respring, re-check.")
    if info["status"] == "missing":
        lines.append("  No ElleKit seen: tweaks cannot inject. "
                     "Re-jailbreak with Dopamine; if it persists, "
                     "check Sileo for a broken ellekit package - do "
                     "not install a random substrate build.")
    if info["status"] == "unknown":
        lines.append("  No probe data (SSH unreachable?) - status "
                     "unknown, not guessed.")
    lines.append(f"  tweak dylibs seen: "
                 f"{len(info['tweak_dylibs'])}"
                 + (f" ({', '.join(info['tweak_dylibs'][:10])})"
                    if info["tweak_dylibs"] else ""))
    return lines

# --------------------------------------------------- Dopamine updates
DOPAMINE_RELEASES_API = ("https://api.github.com/repos/opa334/"
                         "Dopamine/releases/latest")
DOPAMINE_PROBE_CMD = (
    "echo FDE_DOPAMINE_PKG=$(/var/jb/usr/bin/dpkg-query -W "
    "-f='${Version}' com.opa334.dopamine 2>/dev/null); "
    "ls -ld /var/jb/.installed_dopamine /var/jb/basebins 2>&1; "
    "echo FDE_DOPAMINE_APP=$(ls -d "
    "/var/containers/Bundle/Application/*/Dopamine.app "
    "/var/jb/Applications/Dopamine.app 2>/dev/null | head -1); "
    "true")
_VERSION_RE = re.compile(r"v?(\d+(?:\.\d+){1,3})")

def parse_installed_dopamine(text):
    """Installed Dopamine version from probe/dpkg/labelled text, or
    '' when it cannot be determined (never guessed)."""
    text = str(text or "")
    for pattern in (r"FDE_DOPAMINE_PKG=v?(\d+(?:\.\d+){1,3})",
                    r"^ii\s+com\.opa334\.dopamine\s+v?(\d+(?:\.\d+){1,3})",
                    r"(?i)dopamine\s+version[:\s]+v?(\d+(?:\.\d+){1,3})",
                    r"CFBundleShortVersionString\D{0,20}?"
                    r"(\d+(?:\.\d+){1,3})"):
        m = re.search(pattern, text, re.M)
        if m:
            return m.group(1)
    return ""

def dopamine_app_present(text):
    text = str(text or "")
    m = re.search(r"FDE_DOPAMINE_APP=(\S+)", text)
    return bool(m and m.group(1)) or "Dopamine.app" in text

def _version_tuple(v):
    m = _VERSION_RE.search(str(v or ""))
    if not m:
        return ()
    return tuple(int(p) for p in m.group(1).split("."))

def compare_versions(installed, latest):
    """'update-available' | 'up-to-date' | 'installed-newer' |
    'unknown' (either side unparseable)."""
    a, b = _version_tuple(installed), _version_tuple(latest)
    if not a or not b:
        return "unknown"
    n = max(len(a), len(b))
    a += (0,) * (n - len(a))
    b += (0,) * (n - len(b))
    if a < b:
        return "update-available"
    if a > b:
        return "installed-newer"
    return "up-to-date"

def parse_github_release(data):
    """opa334/Dopamine latest-release JSON -> {version, tag, asset,
    url, sha256, published_at} or None if unusable. Only an .ipa
    asset on github.com counts; digest only from the API's
    published sha256 digest field."""
    if not isinstance(data, dict):
        return None
    tag = str(data.get("tag_name") or "")
    m = _VERSION_RE.search(tag)
    if not m:
        return None
    asset = url = sha = ""
    for a in data.get("assets") or []:
        if not isinstance(a, dict):
            continue
        name = str(a.get("name") or "")
        dl = str(a.get("browser_download_url") or "")
        if name.lower().endswith(".ipa") and \
                dl.startswith("https://github.com/opa334/Dopamine/"):
            asset, url = name, dl
            digest = str(a.get("digest") or "")
            dm = re.fullmatch(r"sha256:([0-9a-f]{64})", digest)
            sha = dm.group(1) if dm else ""
            break
    return {"version": m.group(1), "tag": tag, "asset": asset,
            "url": url, "sha256": sha,
            "published_at": str(data.get("published_at") or "")}

def fetch_latest_release(fetch_json=None, timeout=20):
    """Latest official release dict, or None offline/unusable.
    fetch_json(url)->dict is injectable for tests; the default is a
    capped HTTPS GET to api.github.com only."""
    try:
        if fetch_json is not None:
            data = fetch_json(DOPAMINE_RELEASES_API)
        else:
            req = urllib.request.Request(
                DOPAMINE_RELEASES_API,
                headers={"User-Agent": "FakeDevice-Extractor",
                         "Accept": "application/vnd.github+json"})
            with netssl.urlopen(req, timeout=timeout) as r:
                if not r.geturl().startswith(
                        "https://api.github.com/"):
                    return None
                data = json.loads(
                    r.read(5 * 1024 * 1024).decode())
    except Exception:
        return None
    return parse_github_release(data)

def check_dopamine_update(installed_version="", fetch_json=None,
                          latest=None):
    """Compare installed vs latest. Offline/unparseable latest =
    status 'unknown' with guidance - never a faked verdict.
    Download is offered only when an update exists AND the release
    publishes a SHA-256 digest (the downloader re-verifies it)."""
    if latest is None:
        latest = fetch_latest_release(fetch_json=fetch_json)
    installed = ""
    m = _VERSION_RE.search(str(installed_version or ""))
    if m:
        installed = m.group(1)
    result = {"installed": installed, "latest": latest,
              "status": "unknown", "download_offered": False,
              "guidance": []}
    if not latest:
        result["guidance"] = [
            "Latest Dopamine version UNKNOWN: the official "
            "opa334/Dopamine GitHub release could not be read "
            "(offline, rate-limited, or unusable response). No "
            "update verdict is claimed.",
            "Check manually when online: github.com/opa334/Dopamine"
            "/releases - compare with the version in the Dopamine "
            "app / Sileo (com.opa334.dopamine)."]
        return result
    result["guidance"].append(
        f"Latest official Dopamine: {latest['version']} "
        f"({latest['tag']}"
        + (f", published {latest['published_at']}"
           if latest["published_at"] else "") + ").")
    if not installed:
        result["status"] = "installed-unknown"
        result["guidance"].append(
            "Installed Dopamine version could not be probed (not "
            "jailbroken/SSH unreachable, or app not found) - "
            "unknown, not assumed old or current. Open Dopamine "
            "on-device to read its version.")
        return result
    status = compare_versions(installed, latest["version"])
    result["status"] = status
    if status == "update-available":
        result["download_offered"] = bool(latest["sha256"]
                                          and latest["url"])
        result["guidance"] += [
            f"Update available: {installed} -> {latest['version']}.",
            "Back up first (tweak backup here + Finder backup).",
            "Update the same way Dopamine was installed: "
            "TrollStore installs stay permanent; sideloaded "
            "installs re-sign (7-day cycle on a free Apple ID). "
            "Install the new IPA over the old app, then re-run "
            "Dopamine to re-jailbreak.",
            ("Digest-verified download of the official IPA is "
             "offered below (SHA-256 checked before use)."
             if result["download_offered"] else
             "No SHA-256 digest is published for this release "
             "asset, so this tool will not download it - get the "
             "IPA from the official release page yourself."),
            "Never delete /var/jb by hand to 'update'; in-app "
            "removal is the only bootstrap-removal path."]
    elif status == "up-to-date":
        result["guidance"].append(
            f"Installed {installed} matches the latest official "
            "release. Nothing to do.")
    elif status == "installed-newer":
        result["guidance"].append(
            f"Installed {installed} is NEWER than the latest "
            f"official release {latest['version']} (beta/dev "
            "build?). No downgrade is offered; verify the source "
            "you installed from was official.")
    return result

# ---------------------------------------------- jailbreak-hide + apt
HIDE_TOOLS = {
    "choicy": {
        "package": "com.opa334.choicy",
        "what": "Choicy (opa334): per-app tweak-injection control - "
                "disable tweak injection (and tweak settings) for "
                "apps that detect the jailbreak, instead of hiding "
                "everything everywhere.",
        "source": "Official package via Havoc (opa334). Verify the "
                  "package id in Sileo before installing.",
    },
    "shadow": {
        "package": "me.jjolano.shadow",
        "what": "Shadow (jjolano): jailbreak-detection bypass "
                "library - hooks common file/path checks apps use "
                "to spot /var/jb, Sileo, tweaks and similar traces.",
        "source": "Official project: github.com/jjolano/shadow - "
                  "add its official repo from there. Verify the "
                  "package id in Sileo before installing.",
    },
}

def hide_guidance():
    lines = ["Jailbreak-hide guidance (guidance only - nothing is "
             "installed without the preset-style preview + typed "
             "confirmation):"]
    for info in HIDE_TOOLS.values():
        lines.append(f"  {info['what']}")
        lines.append(f"    {info['source']}")
    lines += [
        "  Limits, honestly: detection CANNOT be guaranteed "
        "beaten. Apps can check kernel state, code signing, "
        "environment, or server-side signals no tweak hooks; "
        "banking/payment apps update detection regularly and may "
        "still refuse, crash, or flag the account. Hiding tweaks "
        "from an app (Choicy) is safer than lying to it (Shadow); "
        "try Choicy first.",
        "  A stock reboot is the strongest hide: Dopamine is "
        "semi-untethered, so rebooted = not jailbroken until you "
        "re-run Dopamine (the bootstrap files remain on disk, "
        "which determined checks can still find).",
        "  Only install from the official sources above. "
        "'Bypass' tweaks from random repos are a common malware "
        "and boot-loop source."]
    return lines

def hide_plan(name):
    """Preset-style apt plan for a hide tool. Caller must preview +
    typed-confirm (same flow as presets); never auto-installed."""
    info = HIDE_TOOLS.get(str(name or "").strip().lower())
    if not info:
        return False, (f"unknown hide tool {name!r} "
                       f"(have {sorted(HIDE_TOOLS)})"), []
    apt = "/var/jb/usr/bin/apt"
    return True, (f"Install {info['package']} via rootless apt. "
                  f"{info['source']} If apt cannot find it, the "
                  "official repo is not added in Sileo - add it "
                  "there first; nothing is forced."), [
        ["ssh", "-p", "2222", "root@127.0.0.1", f"{apt} update"],
        ["ssh", "-p", "2222", "root@127.0.0.1",
         f"{apt} install -y {info['package']}"]]

def procursus_guidance():
    return [
        "Sileo / Procursus (rootless, /var/jb): Sileo is the "
        "package manager Dopamine installs; Procursus is the "
        "bootstrap (dpkg/apt/coreutils) under /var/jb.",
        "  Packages must be iphoneos-arm64. Repo list: "
        "/var/jb/etc/apt/sources.list.d - manage repos in Sileo.",
        "  apt update / outdated-list run here over SSH; "
        "upgrades are guided in Sileo so dependency changes are "
        "visible before anything is replaced. Essential/bootstrap "
        "packages (ellekit, dpkg, apt, Sileo, Dopamine itself) "
        "must never be removed by hand.",
    ]

def procursus_plan(action):
    """Read-only / update plans. 'upgrade' is refused as an
    executed plan by design (Sileo-guided instead)."""
    apt = "/var/jb/usr/bin/apt"
    if action == "update":
        return True, "Refresh rootless apt package lists.", [
            ["ssh", "-p", "2222", "root@127.0.0.1",
             f"{apt} update"]]
    if action == "outdated":
        return True, "List upgradable rootless packages (read-only).", [
            ["ssh", "-p", "2222", "root@127.0.0.1",
             f"{apt} list --upgradable 2>/dev/null"]]
    if action == "upgrade":
        return False, ("REFUSED as a blind executed plan: run "
                       "upgrades in Sileo where dependency "
                       "removals/replacements are shown first. "
                       "Use 'outdated' here to preview."), []
    return False, f"unknown procursus action {action!r}", []

def bootloop_guidance(product_type):
    """Boot-loop steps worded for the actual jailbreak."""
    if is_a12_a13(product_type):
        return [
            "Boot-loop fixer (Dopamine / A12-A13):",
            " 1. Reboot stock first: Dopamine is semi-untethered, "
            "so a reboot turns tweaks OFF. If it still loops "
            "stock, it is not a tweak - use recovery/Finder "
            "restore guidance, not this tool.",
            " 2. Re-jailbreak with tweak injection disabled / "
            "safe mode if your Dopamine version offers that "
            "option; otherwise jailbreak normally and remove "
            "the suspect tweak immediately in Sileo.",
            " 3. Recent installs are listed from dpkg.log below; "
            "removing one package over SSH (dpkg -r, essential "
            "packages refused) is offered with preview + typed "
            "confirmation.",
            " 4. Respring/re-jailbreak normally and verify. "
            "palera1n -s safe mode does not exist on A12/A13 "
            "(no checkm8)."]
    return [
        "Boot-loop fixer (checkm8): safe-mode boot (palera1n -s "
        "-l) so tweaks are off, then remove the suspect tweak."]
