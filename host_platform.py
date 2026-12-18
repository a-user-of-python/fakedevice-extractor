#!/usr/bin/env python3
"""Host platform abstraction: macOS Intel/Apple Silicon, Windows
x86_64 (and honest 32-bit x86 limits), Linux where it already works.

Pure stdlib. Everything here is testable with mocked system/machine
values; nothing shells out except enable_ansi() on Windows, which
flips the console VT flag via ctypes (best effort, never fatal).
"""
import os
import platform
import struct
import sys

# Actions that fundamentally need a checkm8 host tool (palera1n /
# checkra1n / SSHRD / Legacy iOS Kit tethered flow). Neither palera1n
# nor checkra1n ships an official Windows build, so on Windows these
# refuse with the live-USB/macOS alternative instead of failing
# mid-flow. SSH-based tools are NOT in this set: they work on Windows
# once the device is jailbroken and libimobiledevice + OpenSSH exist.
CHECKM8_ONLY_ACTIONS = {
    "install-palera1n", "palera1n-native", "rescue-ramdisk",
    "tethered-older-ios",
}
# Downloader keys with no official Windows build.
NO_WINDOWS_DOWNLOAD = {"palera1n", "checkra1n"}

_ARCH_ALIASES = {
    "amd64": "x86_64", "x64": "x86_64", "x86_64": "x86_64",
    "arm64": "arm64", "aarch64": "arm64",
    "x86": "x86", "i386": "x86", "i686": "x86",
}


def normalize_arch(machine):
    return _ARCH_ALIASES.get(str(machine or "").strip().lower(),
                             str(machine or "").strip().lower())


def detect(system=None, machine=None):
    """-> dict(system, arch, label, is_windows, is_macos, is_linux,
    exe_suffix, python_bits, supported, notes[list])"""
    system = system if system is not None else platform.system()
    machine = machine if machine is not None else platform.machine()
    arch = normalize_arch(machine)
    is_windows = system == "Windows"
    is_macos = system == "Darwin"
    is_linux = system == "Linux"
    bits = struct.calcsize("P") * 8
    notes = []
    if is_macos and arch == "arm64":
        label = "macOS (Apple Silicon, arm64)"
    elif is_macos and arch == "x86_64":
        label = "macOS (Intel, x86_64)"
    elif is_windows and arch == "x86_64":
        label = "Windows (x86_64)"
    elif is_windows and arch == "x86":
        label = "Windows (32-bit x86)"
        notes.append(
            "32-bit Windows: the Python tool itself runs, but modern "
            "libimobiledevice/OpenSSH/AltServer builds are x86_64-only "
            "in practice, so USB/SSH/sideload features will mostly be "
            "unavailable. Use 64-bit Windows 10/11 for real work.")
    elif is_windows and arch == "arm64":
        label = "Windows (ARM64)"
        notes.append(
            "Windows on ARM64: x86_64 helper tools may run under "
            "emulation; checkm8 tools still have no Windows build.")
    elif is_linux:
        label = f"Linux ({arch or '?'})"
    else:
        label = f"{system or 'unknown'} ({arch or '?'})"
    if is_windows:
        notes.append(
            "palera1n/checkra1n have NO official Windows build: "
            "checkm8 jailbreak, verbose/Pongo, rescue ramdisk and "
            "tethered flows refuse here. Alternatives: boot the "
            "official palen1x live-Linux USB, use native Linux, or "
            "use a Mac. WSL/VMs do not work for checkm8 USB.")
    if is_macos and arch == "arm64":
        notes.append(
            "checkra1n is an Intel binary; on Apple Silicon it runs "
            "under Rosetta 2 (install Rosetta if macOS prompts). "
            "palera1n has a native arm64 build.")
    return {
        "system": system, "arch": arch, "label": label,
        "is_windows": is_windows, "is_macos": is_macos,
        "is_linux": is_linux,
        "exe_suffix": ".exe" if is_windows else "",
        "python_bits": bits,
        "supported": bool(is_macos or is_windows or is_linux),
        "notes": notes,
    }


def tool_candidates(name, host=None):
    """Local filenames to try for a helper tool on this host."""
    host = host or detect()
    if host["is_windows"] and not name.lower().endswith(".exe"):
        return [name + ".exe", name]
    return [name]


def checkm8_refusal(action, host=None):
    """Refusal text if `action` cannot run on this host, else None."""
    host = host or detect()
    if host["is_windows"] and action in CHECKM8_ONLY_ACTIONS:
        return (
            f"REFUSED on Windows: '{action}' needs palera1n/checkra1n "
            "(checkm8), and neither ships an official Windows build. "
            "Do not download lookalike 'palera1n.exe' files - they are "
            "not official. Alternatives: boot the official palen1x "
            "live-Linux USB on this PC, use native Linux, or use a "
            "Mac (Intel or Apple Silicon). WSL and VMs do not work "
            "for checkm8 USB. Everything SSH-based in this tool "
            "still works on Windows once the device is jailbroken.")
    return None


def download_refusal(key, host=None):
    host = host or detect()
    if host["is_windows"] and key in NO_WINDOWS_DOWNLOAD:
        return (f"{key} has no official Windows build - nothing "
                "downloaded. Use macOS, native Linux, or the official "
                "palen1x live-Linux USB. Beware lookalike .exe sites.")
    return None


def libimobiledevice_guidance(host=None):
    host = host or detect()
    if host["is_windows"]:
        return (
            "libimobiledevice on Windows: the project publishes no "
            "official prebuilt Windows binaries (official route is "
            "building with MSYS2), so this tool never downloads one "
            "for you. If you build/obtain iproxy.exe, ideviceinfo.exe "
            "and irecovery.exe from a source you trust, put them in "
            "tools/ or on PATH and they will be used. You also need "
            "Apple's USB driver (Apple Devices app / iTunes from "
            "Apple) and the built-in Windows OpenSSH client "
            "(Settings > Apps > Optional features > OpenSSH Client) "
            "for ssh/scp.")
    if host["is_macos"]:
        return (
            "libimobiledevice on macOS: the project publishes no "
            "prebuilt binaries, so Download tools fetches "
            "irecovery/ideviceinfo/iproxy from Legacy iOS Kit "
            "(LukeZGD), pinned to one commit, SHA-256 verified per "
            "file, into tools/ - no Homebrew needed. Detection does "
            "not need it (ioreg + usbmuxd); irecovery adds recovery "
            "NVRAM read/write, ideviceinfo detail, iproxy SSH.")
    return ("libimobiledevice on Linux: Download tools fetches "
            "irecovery/ideviceinfo/iproxy from Legacy iOS Kit "
            "(LukeZGD), pinned + SHA-256 verified, or install your "
            "distro's package and it will be used.")


def sideload_guidance(host=None):
    host = host or detect()
    if host["is_windows"]:
        return (
            "Sideloading on Windows: install AltServer from the "
            "official altstore.io (Windows 10+; Apple's own iTunes/"
            "iCloud installers, not the Microsoft Store versions, "
            "per AltStore docs), then Shift-click the AltServer tray "
            "icon > 'Sideload .ipa...' and pick the Dopamine IPA "
            "this tool downloaded. SideStore is the on-device "
            "alternative (official SideStore/SideStore GitHub). "
            "Free Apple ID = 7-day re-signing; TrollStore install "
            "avoids that where iOS supports it.")
    return (
        "Sideloading: AltStore/AltServer (official altstore.io) or "
        "SideStore; free Apple ID = 7-day re-signing. TrollStore "
        "install avoids that where iOS supports it.")


def matrix(host=None):
    """Per-host tool availability rows: (tool, status, note).
    status: works | guide | refused"""
    host = host or detect()
    win = host["is_windows"]
    mac_arm = host["is_macos"] and host["arch"] == "arm64"
    rows = [
        ("menu / check / dashboard / matrices", "works",
         "pure Python 3 stdlib, no pip deps"),
        ("device detection (DFU/recovery/normal)", "works",
         "stdlib only, no libimobiledevice: "
         + ("pnputil USB PIDs + usbmuxd TCP 27015" if win else
            "ioreg IOUSB + SPUSBHostDataType + usbmuxd socket"
            if host["is_macos"] else "lsusb + usbmuxd socket")),
        ("palera1n jailbreak (checkm8 A8-A11)",
         "refused" if win else "works",
         "no official Windows build; palen1x live USB / Linux / Mac"
         if win else ("native arm64 build, hash-verified" if mac_arm
                      else "native x86_64 build, hash-verified")),
        ("checkra1n (iOS 12-14.8.1)",
         "refused" if win else "works",
         "no official Windows build" if win else
         ("Intel dmg under Rosetta 2" if mac_arm else "Intel dmg")),
        ("verbose / safe-mode / Pongo / boot-args",
         "refused" if win else "works",
         "palera1n host tool required" if win else "via palera1n"),
        ("rescue SSH ramdisk / tethered older iOS",
         "refused" if win else "guide",
         "checkm8 host tooling required" if win else
         "guided Legacy iOS Kit / SSHRD flow"),
        ("Dopamine install (A12+)",
         "guide", "official IPA download here; sideload via "
         + ("AltServer/SideStore on Windows" if win else
            "AltStore/SideStore/TrollStore")),
        ("TrollStore / TrollStore Lite", "guide" if not win else "works",
         "Lite installs over SSH once jailbroken (works on Windows); "
         "full TrollStore install is guided"),
        ("SSH tools (fs browser/write, .deb, presets, backup, "
         "packages, APFS inventory)", "works",
         "iproxy + OpenSSH client"
         + (" (Windows built-in OpenSSH)" if win else "")),
        ("firmware extract / IPSW check / blobs guidance", "works",
         "local files + official downloads, hash-verified"),
        ("enter/exit recovery", "guide",
         "irecovery if present, else button combo"
         + ("; never palera1n on Windows" if win else "")),
    ]
    return rows


def render_matrix(host=None):
    host = host or detect()
    lines = [f"Host platform: {host['label']} "
             f"(Python {host['python_bits']}-bit)"]
    for note in host["notes"]:
        lines.append("NOTE: " + note)
    lines.append("")
    lines.append(f"{'Tool':52s} {'Status':8s} Note")
    for tool, status, note in matrix(host):
        lines.append(f"{tool:52s} {status:8s} {note}")
    lines.append("")
    lines.append(libimobiledevice_guidance(host))
    lines.append(sideload_guidance(host))
    return lines


_ANSI_OK = None


def enable_ansi(stream=None):
    """True if ANSI colors should be emitted. Honors NO_COLOR and
    TERM=dumb; on Windows enables VT processing best-effort."""
    global _ANSI_OK
    if _ANSI_OK is not None:
        return _ANSI_OK
    stream = stream or sys.stdout
    ok = bool(getattr(stream, "isatty", lambda: False)())
    if os.environ.get("NO_COLOR") is not None:
        ok = False
    if os.environ.get("TERM", "") == "dumb":
        ok = False
    if ok and sys.platform.startswith("win"):
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
            mode = ctypes.c_ulong()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                # ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
                ok = bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
            else:
                ok = False
        except Exception:
            ok = False
    _ANSI_OK = ok
    return ok
