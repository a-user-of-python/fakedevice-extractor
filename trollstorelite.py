#!/usr/bin/env python3
"""TrollStore Lite install for jailbroken devices only.

Official package: com.opa334.trollstorelite 2.1.1 by opa334, distributed
via the Havoc repository (the documented install route is Sileo/Zebra
from https://havoc.app). TrollStore Lite is a jailbreak-dependent IPA
installer frontend: it uses the jailbreak's codesign bypass, not a
CoreTrust bug, so apps it installs only work while jailbroken. It
supports iOS 14.0+ jailbroken (Havoc listing). Depends: ldid.

This module installs the official .deb over SSH with dpkg - the same
package a package manager would install - after hash verification.
"""
import os, re

PACKAGE = "com.opa334.trollstorelite"
VERSION = "2.1.1"
MIN_IOS = (14, 0)
# Procursus convention: iphoneos-arm64 = rootless (/var/jb),
# iphoneos-arm = rootful (/). Pinned from Havoc Packages index.
DEBS = {
    "rootless": ("com.opa334.trollstorelite_2.1.1_iphoneos-arm64.deb",
                 "https://havoc.app/api/download/package/"
                 "69cd95cc6779df9c5f279ab6/"
                 "com.opa334.trollstorelite_2.1.1_iphoneos-arm64.deb",
                 "61ffce0715de3043abaf995c303a5975ecae87a406eff9219b15d7d0bba17b33"),
    "rootful": ("com.opa334.trollstorelite_2.1.1_iphoneos-arm.deb",
                "https://havoc.app/api/download/package/"
                "69cd95cc6779df9c5f279ab6/"
                "com.opa334.trollstorelite_2.1.1_iphoneos-arm.deb",
                "15901a97f599bf38f4e919ec782f63b66d0a3d87cccecf04184c62ea70578aba"),
}
APP_PATHS = {"rootless": "/var/jb/Applications/TrollStoreLite.app",
             "rootful": "/Applications/TrollStoreLite.app"}

PROBE_CMD = (
    "echo IOS=$(sw_vers -productVersion 2>/dev/null); "
    "echo ARCH=$(dpkg --print-architecture 2>/dev/null || "
    "/var/jb/usr/bin/dpkg --print-architecture 2>/dev/null); "
    "test -d /var/jb && echo VARJB=yes || echo VARJB=no; "
    "readlink /var/jb 2>/dev/null; "
    "command -v dpkg ldid uicache 2>/dev/null; "
    "ls -d /var/jb/usr/bin/dpkg /var/jb/usr/bin/ldid "
    "/var/jb/usr/bin/uicache 2>/dev/null; "
    "dpkg -s com.opa334.trollstorelite 2>/dev/null | grep -E '^(Package|Version|Status):'; "
    "/var/jb/usr/bin/dpkg -s com.opa334.trollstorelite 2>/dev/null | "
    "grep -E '^(Package|Version|Status):'; "
    "ls -d /var/jb/Applications/TrollStoreLite.app "
    "/Applications/TrollStoreLite.app 2>/dev/null"
)

def parse_version(text):
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", text or "")
    return tuple(int(x or 0) for x in m.groups()) if m else ()

def parse_probe(text):
    """Parse PROBE_CMD output into a state dict."""
    text = text or ""
    ios = ""
    m = re.search(r"IOS=([0-9.]+)", text)
    if m:
        ios = m.group(1)
    arch = ""
    m = re.search(r"ARCH=(\S+)", text)
    if m:
        arch = m.group(1)
    varjb = "VARJB=yes" in text
    layout = ""
    if arch == "iphoneos-arm64":
        layout = "rootless"
    elif arch == "iphoneos-arm":
        layout = "rootful"
    elif varjb:
        layout = "rootless"
    installed = bool(re.search(r"Package:\s*com\.opa334\.trollstorelite", text))
    return {"ios": ios, "arch": arch, "varjb": varjb, "layout": layout,
            "ldid": bool(re.search(r"(^|/)ldid\b", text, re.M)),
            "dpkg": bool(re.search(r"(^|/)dpkg\b", text, re.M)) or bool(arch),
            "installed": installed,
            "app_present": "TrollStoreLite.app" in text,
            "ssh_reachable": bool(ios or arch or varjb)}

def compatibility(state, jailbroken=True):
    """Return (ok, reason). Jailbroken + SSH + iOS 14+ + known layout."""
    state = state or {}
    if not jailbroken:
        return False, ("TrollStore Lite requires an active jailbreak - "
                       "it is not a jailbreak and does nothing on stock iOS. "
                       "Jailbreak first (palera1n/Dopamine), then re-run.")
    if not state.get("ssh_reachable"):
        return False, ("SSH not reachable / probe empty - cannot verify "
                       "jailbreak state. Check iproxy + SSH (port 44) "
                       "and that the jailbreak is active.")
    ver = parse_version(state.get("ios", ""))
    if not ver:
        return False, "Could not read iOS version from device; refusing."
    if ver < MIN_IOS:
        return False, (f"iOS {state['ios']} is below TrollStore Lite's "
                       "minimum iOS 14.0 (Havoc listing).")
    if state.get("layout") not in ("rootless", "rootful"):
        return False, ("Could not determine rootless vs rootful layout "
                       f"(arch={state.get('arch') or '?'}, "
                       f"/var/jb={'yes' if state.get('varjb') else 'no'}). "
                       "Refusing to guess the .deb architecture.")
    if not state.get("dpkg"):
        return False, "dpkg not found on device - bootstrap incomplete?"
    if not state.get("ldid"):
        return False, ("Dependency 'ldid' not found. Install ldid first "
                       "via Sileo/Zebra (Havoc/Procursus), then re-run. "
                       "dpkg -i would fail without it.")
    return True, (f"iOS {state['ios']}, {state['layout']} jailbreak, "
                  "ldid present - compatible.")

def install_plan(state, local_deb):
    """Exact commands for install. local_deb = verified .deb path on Mac.
    Unknown/None layout -> [] (refuse, never crash or guess arch)."""
    layout = (state or {}).get("layout")
    if layout not in DEBS or not local_deb:
        return []
    deb_name = DEBS[layout][0]
    remote = f"/tmp/{deb_name}"
    dpkg = "/var/jb/usr/bin/dpkg" if layout == "rootless" else "dpkg"
    uicache = "/var/jb/usr/bin/uicache" if layout == "rootless" else "uicache"
    return [
        ["scp", "-P", "2222", "-o", "StrictHostKeyChecking=no",
         "-o", "UserKnownHostsFile=" + ("NUL" if os.name == "nt" else "/dev/null"), "-o", "BatchMode=yes",
         "-o", "ConnectTimeout=10", str(local_deb), f"root@127.0.0.1:{remote}"],
        ["ssh", "-p", "2222", "-o", "StrictHostKeyChecking=no",
         "-o", "UserKnownHostsFile=" + ("NUL" if os.name == "nt" else "/dev/null"), "-o", "BatchMode=yes",
         "-o", "ConnectTimeout=10", "root@127.0.0.1", f"{dpkg} -i {remote}"],
        ["ssh", "-p", "2222", "-o", "StrictHostKeyChecking=no",
         "-o", "UserKnownHostsFile=" + ("NUL" if os.name == "nt" else "/dev/null"), "-o", "BatchMode=yes",
         "-o", "ConnectTimeout=10", "root@127.0.0.1", f"{uicache} -p {APP_PATHS[layout]}"],
    ]

def uninstall_plan(state):
    layout = (state or {}).get("layout")
    if layout not in DEBS:
        return []  # unknown arch/layout: refuse rather than guess
    dpkg = "/var/jb/usr/bin/dpkg" if layout == "rootless" else "dpkg"
    uicache = "/var/jb/usr/bin/uicache" if layout == "rootless" else "uicache"
    return [
        ["ssh", "-p", "2222", "-o", "StrictHostKeyChecking=no",
         "-o", "UserKnownHostsFile=" + ("NUL" if os.name == "nt" else "/dev/null"), "-o", "BatchMode=yes",
         "-o", "ConnectTimeout=10", "root@127.0.0.1", f"{dpkg} -r {PACKAGE}"],
        ["ssh", "-p", "2222", "-o", "StrictHostKeyChecking=no",
         "-o", "UserKnownHostsFile=" + ("NUL" if os.name == "nt" else "/dev/null"), "-o", "BatchMode=yes",
         "-o", "ConnectTimeout=10", "root@127.0.0.1", f"{uicache} -a"],
    ]

def verify_cmd(state):
    state = state or {}
    dpkg = "/var/jb/usr/bin/dpkg" if state.get("layout") == "rootless" else "dpkg"
    return (f"{dpkg} -s {PACKAGE} 2>/dev/null | grep -E '^(Version|Status):'; "
            f"ls -d {APP_PATHS.get(state.get('layout'), APP_PATHS['rootless'])} "
            "2>/dev/null; command -v ldid /var/jb/usr/bin/ldid 2>/dev/null; "
            "ls /var/jb/usr/bin/ldid 2>/dev/null")
