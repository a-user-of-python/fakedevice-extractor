#!/usr/bin/env python3
"""Device / exploit matrix (checked Dec 2026, official project docs).

Support levels are honest: "full" = this tool drives it, "guide" = detect
+ explain + download official tool, user runs the on-device app,
"readonly" = no public jailbreak for that combo (or the combo cannot
exist / the version is unknown), info/diagnosis only,
"unknown" = product type not in the model table.

Sources:
- palera1n: github.com/palera1n/palera1n - A8-A11 (+T2), iOS/iPadOS/
  tvOS 15.0+. A7 is checkm8 hardware but palera1n does NOT support it.
- checkra1n: checkra.in - A7-A11, iOS/iPadOS/tvOS 12.0-14.8.1
  (legacy, unmaintained). This tool flags 14.6+ as untested here and
  A11 carries the BPR/passcode caveat (no SEP exploit).
- Dopamine: github.com/opa334/Dopamine - arm64 (A8-A11) 15.0-18.7.1,
  A12/A13 (incl. A12X/A12Z) 15.0-18.7.1 + 26.0-26.0.1 + specific
  26.1 beta builds, other arm64e (A14-A17 Pro/M1/M2) 15.0-17.3.1.
  No Dopamine for tvOS, A7, A18/A18 Pro, M3 or M4.
- TrollStore: github.com/opa334/TrollStore - 14.0b2-16.6.1, 16.7 RC
  (build 20H18 only), 17.0.0. Not a jailbreak; permanent IPA install
  only. Not available on tvOS.

Version ceilings (max_ios) are the last OS major/minor Apple shipped
for the hardware, e.g. A7/A8 iPhones stop at 12.5.x and A12 iPhones
at 18.7.x while A12 iPads and A13 devices reach 26.x. "26.x" means
any 26.y.z is plausible and 27+ is not. None means no known ceiling
yet (still supported as of Dec 2026) or unknown product - never a
promise that a future version exists. Apple TV ceilings are marked
approx: tvOS support windows are less firmly documented, so the
ceiling is stated as approximate wherever it is used.
"""
import re

# ProductType -> (marketing name, chip)
MODELS = {
    # A7
    "iPhone6,1": ("iPhone 5s", "A7"), "iPhone6,2": ("iPhone 5s", "A7"),
    "iPad4,1": ("iPad Air (1st gen)", "A7"),
    "iPad4,2": ("iPad Air (1st gen)", "A7"),
    "iPad4,3": ("iPad Air (1st gen)", "A7"),
    "iPad4,4": ("iPad mini 2", "A7"), "iPad4,5": ("iPad mini 2", "A7"),
    "iPad4,6": ("iPad mini 2", "A7"),
    "iPad4,7": ("iPad mini 3", "A7"), "iPad4,8": ("iPad mini 3", "A7"),
    "iPad4,9": ("iPad mini 3", "A7"),
    # A8 / A8X
    "iPhone7,2": ("iPhone 6", "A8"), "iPhone7,1": ("iPhone 6 Plus", "A8"),
    "iPad5,1": ("iPad mini 4", "A8"), "iPad5,2": ("iPad mini 4", "A8"),
    "iPod7,1": ("iPod touch (6th gen)", "A8"),
    "AppleTV5,3": ("Apple TV HD", "A8"),
    "iPad5,3": ("iPad Air 2", "A8X"), "iPad5,4": ("iPad Air 2", "A8X"),
    # A9 / A9X
    "iPhone8,1": ("iPhone 6s", "A9"), "iPhone8,2": ("iPhone 6s Plus", "A9"),
    "iPhone8,4": ("iPhone SE (1st gen)", "A9"),
    "iPad6,11": ("iPad (5th gen)", "A9"), "iPad6,12": ("iPad (5th gen)", "A9"),
    "iPad6,3": ("iPad Pro 9.7 (1st gen)", "A9X"),
    "iPad6,4": ("iPad Pro 9.7 (1st gen)", "A9X"),
    "iPad6,7": ("iPad Pro 12.9 (1st gen)", "A9X"),
    "iPad6,8": ("iPad Pro 12.9 (1st gen)", "A9X"),
    # A10 / A10X
    "iPhone9,1": ("iPhone 7", "A10"), "iPhone9,3": ("iPhone 7", "A10"),
    "iPhone9,2": ("iPhone 7 Plus", "A10"), "iPhone9,4": ("iPhone 7 Plus", "A10"),
    "iPad7,5": ("iPad (6th gen)", "A10"), "iPad7,6": ("iPad (6th gen)", "A10"),
    "iPad7,11": ("iPad (7th gen)", "A10"), "iPad7,12": ("iPad (7th gen)", "A10"),
    "iPod9,1": ("iPod touch (7th gen)", "A10"),
    "iPad7,3": ("iPad Pro 10.5", "A10X"), "iPad7,4": ("iPad Pro 10.5", "A10X"),
    "iPad7,1": ("iPad Pro 12.9 (2nd gen)", "A10X"),
    "iPad7,2": ("iPad Pro 12.9 (2nd gen)", "A10X"),
    "AppleTV6,2": ("Apple TV 4K (1st gen)", "A10X"),
    # A11 (iPhone only; no A11 iPad/iPod/Apple TV exists)
    "iPhone10,1": ("iPhone 8", "A11"), "iPhone10,4": ("iPhone 8", "A11"),
    "iPhone10,2": ("iPhone 8 Plus", "A11"), "iPhone10,5": ("iPhone 8 Plus", "A11"),
    "iPhone10,3": ("iPhone X", "A11"), "iPhone10,6": ("iPhone X", "A11"),
    # A12 / A12X / A12Z
    "iPhone11,2": ("iPhone XS", "A12"), "iPhone11,4": ("iPhone XS Max", "A12"),
    "iPhone11,6": ("iPhone XS Max", "A12"), "iPhone11,8": ("iPhone XR", "A12"),
    "iPad11,3": ("iPad Air (3rd gen)", "A12"),
    "iPad11,4": ("iPad Air (3rd gen)", "A12"),
    "iPad11,1": ("iPad mini (5th gen)", "A12"),
    "iPad11,2": ("iPad mini (5th gen)", "A12"),
    "iPad11,6": ("iPad (8th gen)", "A12"), "iPad11,7": ("iPad (8th gen)", "A12"),
    "AppleTV11,1": ("Apple TV 4K (2nd gen)", "A12"),
    "iPad8,1": ("iPad Pro 11 (1st gen)", "A12X"),
    "iPad8,2": ("iPad Pro 11 (1st gen)", "A12X"),
    "iPad8,3": ("iPad Pro 11 (1st gen)", "A12X"),
    "iPad8,4": ("iPad Pro 11 (1st gen)", "A12X"),
    "iPad8,5": ("iPad Pro 12.9 (3rd gen)", "A12X"),
    "iPad8,6": ("iPad Pro 12.9 (3rd gen)", "A12X"),
    "iPad8,7": ("iPad Pro 12.9 (3rd gen)", "A12X"),
    "iPad8,8": ("iPad Pro 12.9 (3rd gen)", "A12X"),
    "iPad8,9": ("iPad Pro 11 (2nd gen)", "A12Z"),
    "iPad8,10": ("iPad Pro 11 (2nd gen)", "A12Z"),
    "iPad8,11": ("iPad Pro 12.9 (4th gen)", "A12Z"),
    "iPad8,12": ("iPad Pro 12.9 (4th gen)", "A12Z"),
    # A13
    "iPhone12,1": ("iPhone 11", "A13"), "iPhone12,3": ("iPhone 11 Pro", "A13"),
    "iPhone12,5": ("iPhone 11 Pro Max", "A13"),
    "iPhone12,8": ("iPhone SE (2nd gen)", "A13"),
    "iPad12,1": ("iPad (9th gen)", "A13"), "iPad12,2": ("iPad (9th gen)", "A13"),
    # A14
    "iPhone13,1": ("iPhone 12 mini", "A14"), "iPhone13,2": ("iPhone 12", "A14"),
    "iPhone13,3": ("iPhone 12 Pro", "A14"),
    "iPhone13,4": ("iPhone 12 Pro Max", "A14"),
    "iPad13,1": ("iPad Air (4th gen)", "A14"),
    "iPad13,2": ("iPad Air (4th gen)", "A14"),
    "iPad13,18": ("iPad (10th gen)", "A14"),
    "iPad13,19": ("iPad (10th gen)", "A14"),
    # A15
    "iPhone14,4": ("iPhone 13 mini", "A15"), "iPhone14,5": ("iPhone 13", "A15"),
    "iPhone14,2": ("iPhone 13 Pro", "A15"),
    "iPhone14,3": ("iPhone 13 Pro Max", "A15"),
    "iPhone14,6": ("iPhone SE (3rd gen)", "A15"),
    "iPhone14,7": ("iPhone 14", "A15"), "iPhone14,8": ("iPhone 14 Plus", "A15"),
    "iPad14,1": ("iPad mini (6th gen)", "A15"),
    "iPad14,2": ("iPad mini (6th gen)", "A15"),
    "AppleTV14,1": ("Apple TV 4K (3rd gen)", "A15"),
    # A16
    "iPhone15,2": ("iPhone 14 Pro", "A16"),
    "iPhone15,3": ("iPhone 14 Pro Max", "A16"),
    "iPhone15,4": ("iPhone 15", "A16"), "iPhone15,5": ("iPhone 15 Plus", "A16"),
    "iPad15,7": ("iPad (A16)", "A16"), "iPad15,8": ("iPad (A16)", "A16"),
    # A17 Pro (chip label is "A17 Pro", not plain "A17")
    "iPhone16,1": ("iPhone 15 Pro", "A17 Pro"),
    "iPhone16,2": ("iPhone 15 Pro Max", "A17 Pro"),
    "iPad16,1": ("iPad mini (A17 Pro)", "A17 Pro"),
    "iPad16,2": ("iPad mini (A17 Pro)", "A17 Pro"),
    # A18 / A18 Pro (16/16 Plus/16e are A18; 16 Pro models are A18 Pro)
    "iPhone17,3": ("iPhone 16", "A18"), "iPhone17,4": ("iPhone 16 Plus", "A18"),
    "iPhone17,5": ("iPhone 16e", "A18"),
    "iPhone17,1": ("iPhone 16 Pro", "A18 Pro"),
    "iPhone17,2": ("iPhone 16 Pro Max", "A18 Pro"),
    # M1
    "iPad13,16": ("iPad Air (5th gen)", "M1"),
    "iPad13,17": ("iPad Air (5th gen)", "M1"),
    "iPad13,4": ("iPad Pro 11 (3rd gen)", "M1"),
    "iPad13,5": ("iPad Pro 11 (3rd gen)", "M1"),
    "iPad13,6": ("iPad Pro 11 (3rd gen)", "M1"),
    "iPad13,7": ("iPad Pro 11 (3rd gen)", "M1"),
    "iPad13,8": ("iPad Pro 12.9 (5th gen)", "M1"),
    "iPad13,9": ("iPad Pro 12.9 (5th gen)", "M1"),
    "iPad13,10": ("iPad Pro 12.9 (5th gen)", "M1"),
    "iPad13,11": ("iPad Pro 12.9 (5th gen)", "M1"),
    # M2
    "iPad14,8": ("iPad Air 11 (M2)", "M2"), "iPad14,9": ("iPad Air 11 (M2)", "M2"),
    "iPad14,10": ("iPad Air 13 (M2)", "M2"),
    "iPad14,11": ("iPad Air 13 (M2)", "M2"),
    "iPad14,3": ("iPad Pro 11 (4th gen)", "M2"),
    "iPad14,4": ("iPad Pro 11 (4th gen)", "M2"),
    "iPad14,5": ("iPad Pro 12.9 (6th gen)", "M2"),
    "iPad14,6": ("iPad Pro 12.9 (6th gen)", "M2"),
    # M3
    "iPad15,3": ("iPad Air 11 (M3)", "M3"), "iPad15,4": ("iPad Air 11 (M3)", "M3"),
    "iPad15,5": ("iPad Air 13 (M3)", "M3"), "iPad15,6": ("iPad Air 13 (M3)", "M3"),
    # M4
    "iPad16,3": ("iPad Pro 11 (M4)", "M4"), "iPad16,4": ("iPad Pro 11 (M4)", "M4"),
    "iPad16,5": ("iPad Pro 13 (M4)", "M4"), "iPad16,6": ("iPad Pro 13 (M4)", "M4"),
    "iPad16,8": ("iPad Air 11 (M4)", "M4"), "iPad16,9": ("iPad Air 11 (M4)", "M4"),
    "iPad16,10": ("iPad Air 13 (M4)", "M4"),
    "iPad16,11": ("iPad Air 13 (M4)", "M4"),
}
# A11 = iPhone 8 (10,1/10,4), 8 Plus (10,2/10,5), X (10,3/10,6).
# NOTE iPhone8,1/8,2/8,4 are iPhone 6s/6s Plus/SE1 (A9), NOT A11.
# iPad 7 is A10. No A11 iPad exists.
A11_MODELS = {"iPhone10,1", "iPhone10,4", "iPhone10,2", "iPhone10,5",
              "iPhone10,3", "iPhone10,6"}
def is_a11(product_type):
    return product_type in A11_MODELS

def a11_warnings(product_type, ios_version="", passcode_protected=None):
    """Official palera1n A11 caveats. passcode_protected: True/False/None
    (ideviceinfo PasswordProtected if detectable)."""
    if not is_a11(product_type):
        return []
    name = MODELS[product_type][0]
    w = [f"A11 DEVICE ({name}): no SEP exploit exists for A11.",
         "Passcode MUST stay disabled while jailbroken; Face ID/Touch ID "
         "and Apple Pay (SEP features) do not work in the jailbroken "
         "state - they return when booted stock.",
         "Semi-tethered: reboot = stock iOS, re-run palera1n from DFU "
         "to re-jailbreak."]
    if ios_version and parse_version(ios_version) >= (16,0,0):
        w.append("iOS 16+: official palera1n docs - if a passcode was "
                 "EVER set on iOS 16, the device must be RESET (Erase "
                 "All Content and Settings / restore) before "
                 "jailbreaking. Turning the passcode off now is not a "
                 "substitute. Back up first; set up with NO passcode.")
    if passcode_protected is True:
        w.append("DETECTED: PasswordProtected=true - passcode is ON. "
                 "Do not jailbreak until the above is satisfied.")
    elif passcode_protected is False:
        w.append("Detected: no passcode currently set. On iOS 16 that "
                 "does not prove none was ever set since restore.")
    else:
        w.append("Passcode state not detectable from here - verify on "
                 "device: Settings > Face ID/Touch ID & Passcode.")
    return w

def parse_password_protected(ideviceinfo_text):
    m = re.search(r"PasswordProtected:\s*(true|false)", str(ideviceinfo_text or ""), re.I)
    return None if not m else m.group(1).lower() == "true"

KNOWN_CHIPS = {"A7", "A8", "A8X", "A9", "A9X", "A10", "A10X", "A11",
               "A12", "A12X", "A12Z", "A13", "A14", "A15", "A16",
               "A17 Pro", "A18", "A18 Pro", "M1", "M2", "M3", "M4"}
# checkm8 BootROM hardware (A7-A11). palera1n covers only A8-A11;
# checkra1n covers A7-A11 on 12.0-14.8.1.
CHECKM8_CHIPS = {"A7", "A8", "A8X", "A9", "A9X", "A10", "A10X", "A11"}
PALERA1N_CHIPS = CHECKM8_CHIPS - {"A7"}
CHECKRA1N_CHIPS = set(CHECKM8_CHIPS)
ARM64_CHIPS = set(CHECKM8_CHIPS)
ARM64E_CHIPS = {"A12", "A12X", "A12Z", "A13", "A14", "A15", "A16",
                "A17 Pro", "A18", "A18 Pro", "M1", "M2", "M3", "M4"}
# Dopamine windows by chip group (see dopamine_plan for the full logic).
DOPAMINE_ARM64_CHIPS = set(PALERA1N_CHIPS)          # 15.0-18.7.1
DOPAMINE_LONG_CHIPS = {"A12", "A12X", "A12Z", "A13"}  # +26.0-26.0.1/betas
DOPAMINE_ARM64E_CHIPS = {"A14", "A15", "A16", "A17 Pro", "M1", "M2"}

def parse_version(v):
    parts = re.findall(r"\d+", str(v or ""))
    return tuple(int(p) for p in parts[:3]) + (0,) * (3 - len(parts[:3]))

def _between(v, lo, hi):
    return parse_version(lo) <= parse_version(v) <= parse_version(hi)

def _version_known(v):
    return bool(v) and parse_version(v) != (0, 0, 0)

def chip_of(product_type):
    return MODELS.get(product_type, ("unknown device", ""))[1]

def family_of(product_type):
    """'iPhone' | 'iPad' | 'iPod' | 'AppleTV' | '' (unknown)."""
    for fam in ("iPhone", "iPad", "iPod", "AppleTV"):
        if str(product_type or "").startswith(fam):
            return fam
    return ""

def is_checkm8_model(product_type):
    return chip_of(product_type) in CHECKM8_CHIPS

# --- OS ceilings -------------------------------------------------------
# (display, inclusive ceiling tuple, approx?) keyed by product type for
# exceptions, else by (family, chip). A ceiling of (26, 999, 999) is
# displayed "26.x": any 26.y.z may exist, 27+ cannot on that hardware.
def _ceil(display, approx=False):
    parts = [int(p) for p in re.findall(r"\d+", display)]
    while len(parts) < 3:
        parts.append(999)
    return (display, tuple(parts[:3]), approx)

_MAX_BY_PRODUCT = {
    # iPad 6 (A10) stops at 17.7.x, iPad 7 (A10) at 18.7.x.
    "iPad7,5": _ceil("17.7"), "iPad7,6": _ceil("17.7"),
    "iPad7,11": _ceil("18.7"), "iPad7,12": _ceil("18.7"),
}
_MAX_BY_FAMILY_CHIP = {
    ("iPhone", "A7"): _ceil("12.5"), ("iPhone", "A8"): _ceil("12.5"),
    ("iPhone", "A9"): _ceil("15.8"), ("iPhone", "A10"): _ceil("15.8"),
    ("iPhone", "A11"): _ceil("16.7"), ("iPhone", "A12"): _ceil("18.7"),
    ("iPhone", "A13"): _ceil("26.x"),
    ("iPad", "A7"): _ceil("12.5"),
    ("iPad", "A8"): _ceil("15.8"),   # iPad mini 4 (unlike A8 iPhones)
    ("iPad", "A8X"): _ceil("15.8"),
    ("iPad", "A9"): _ceil("16.7"), ("iPad", "A9X"): _ceil("16.7"),
    ("iPad", "A10X"): _ceil("17.7"),
    ("iPad", "A12"): _ceil("26.x"), ("iPad", "A12X"): _ceil("26.x"),
    ("iPad", "A12Z"): _ceil("26.x"), ("iPad", "A13"): _ceil("26.x"),
    ("iPod", "A8"): _ceil("12.5"), ("iPod", "A10"): _ceil("15.8"),
    # tvOS ceilings are approximate (see module docstring).
    ("AppleTV", "A8"): _ceil("26.x", approx=True),
    ("AppleTV", "A10X"): _ceil("26.x", approx=True),
    ("AppleTV", "A12"): _ceil("26.x", approx=True),
    # A14+/A15 Apple TV/M-series: no known ceiling yet -> None.
}

def _max_info(product_type):
    if product_type not in MODELS:
        return None
    if product_type in _MAX_BY_PRODUCT:
        return _MAX_BY_PRODUCT[product_type]
    return _MAX_BY_FAMILY_CHIP.get(
        (family_of(product_type), chip_of(product_type)))

def max_ios(product_type):
    """Last OS version this hardware can run, as a display string
    ("12.5", "15.8", "16.7", "18.7", "26.x", ...), or None if the
    product is unknown or still supported with no known ceiling.
    Apple TV values are approximate tvOS ceilings."""
    info = _max_info(product_type)
    return info[0] if info else None

def _above_max(product_type, version):
    info = _max_info(product_type)
    return bool(info) and parse_version(version) > info[1]

# --- TrollStore / Dopamine eligibility --------------------------------
def trollstore_possible(product_type, ios_version="", build=""):
    """CoreTrust-bug TrollStore window: 14.0b2-16.6.1, 16.7 RC
    (build 20H18 only - a plain 16.7 release does NOT qualify),
    and 17.0.0. Never on tvOS, never above the hardware ceiling."""
    if product_type not in MODELS or family_of(product_type) == "AppleTV":
        return False
    if not _version_known(ios_version) or _above_max(product_type, ios_version):
        return False
    v = parse_version(ios_version)
    if (14, 0, 0) <= v <= (16, 6, 1):
        return True
    if v[:2] == (16, 7) and str(build or "").strip().upper() == "20H18":
        return True
    return v == (17, 0, 0)

def _is_beta_build(build):
    """A build string the caller identifies as a beta build. We do not
    invent a list of 26.1 beta build numbers: eligibility for 26.1
    requires the caller to pass a beta-marked build (e.g. containing
    'beta'), and the exact build must still be checked against the
    official Dopamine docs before acting."""
    return "beta" in str(build or "").lower()

def _dopamine_window(chip, version, build=""):
    """(eligible_by_version, refusal_or_None) for a known, possible
    version on non-Apple-TV hardware."""
    v = parse_version(version)
    if chip in DOPAMINE_ARM64_CHIPS:
        if (15, 0, 0) <= v <= (18, 7, 1):
            return True, None
        return False, ("Dopamine (arm64) needs iOS/iPadOS 15.0-18.7.1; "
                       f"{version} is outside that window.")
    if chip in DOPAMINE_LONG_CHIPS:
        if (15, 0, 0) <= v <= (18, 7, 1) or (26, 0, 0) <= v <= (26, 0, 1):
            return True, None
        if v[:2] == (26, 1) and _is_beta_build(build):
            return True, None
        if v[:2] == (26, 1):
            return False, ("Dopamine on 26.1 covers only specific 26.1 "
                           "beta builds; pass the exact beta build "
                           "(build=...) and verify it against the "
                           "official Dopamine docs. A 26.1 release "
                           "build is not supported.")
        return False, ("Dopamine for A12/A13 needs 15.0-18.7.1 or "
                       f"26.0-26.0.1 (or a supported 26.1 beta); "
                       f"{version} is outside those windows.")
    if chip in DOPAMINE_ARM64E_CHIPS:
        if (15, 0, 0) <= v <= (17, 3, 1):
            return True, None
        return False, ("Dopamine for A14-A17 Pro/M1/M2 needs "
                       f"15.0-17.3.1; {version} is outside that window.")
    return False, None  # chip has no Dopamine at all; caller words it

def dopamine_plan(product_type, ios_version="", build=""):
    """Pure Dopamine eligibility/install plan. No I/O, no downloads.

    Returns dict: eligible, install_method ("trollstore" | "sideload"
    | None), install_method_label, steps [], refusals [], trollstore,
    name, chip, ios, build, explanation. TrollStore install is only
    offered on 15.0-16.6.1 / 16.7 RC (20H18) / 17.0.0; every other
    eligible combo is a sideload with a 7-day resign cycle."""
    name, chip = MODELS.get(product_type, ("unknown device", ""))
    v = ios_version or ""
    plan = {"product_type": product_type, "name": name, "chip": chip,
            "ios": v, "build": build or "", "eligible": False,
            "install_method": None, "install_method_label": "",
            "steps": [], "refusals": [], "trollstore": False,
            "explanation": ""}
    def refuse(reason):
        plan["refusals"] = [reason]
        plan["explanation"] = reason
        return plan
    if not chip:
        return refuse(f"{product_type or 'No device'} is not in the "
                      "known model table; identify the device first - "
                      "no Dopamine plan for an unidentified device.")
    if not _version_known(v):
        return refuse("OS version unknown; identify it first (Settings "
                      "> General > About, or ideviceinfo "
                      "ProductVersion/BuildVersion) - Dopamine "
                      "eligibility depends on the exact version/build.")
    if _above_max(product_type, v):
        info = _max_info(product_type)
        return refuse(f"Impossible combo: {name} ({chip}) cannot run "
                      f"version {v}; its ceiling is {info[0]}"
                      + (" (approx tvOS ceiling)" if info[2] else "")
                      + ". Re-check the identified device/version.")
    if family_of(product_type) == "AppleTV":
        return refuse("No Dopamine for tvOS: Dopamine is an iOS/iPadOS "
                      "jailbreak and does not support Apple TV.")
    if chip == "A7":
        return refuse("No Dopamine for A7: arm64 Dopamine starts at "
                      "A8, and A7 hardware stops at 12.5.x (below "
                      "Dopamine's 15.0 floor).")
    if chip not in (DOPAMINE_ARM64_CHIPS | DOPAMINE_LONG_CHIPS
                    | DOPAMINE_ARM64E_CHIPS):
        return refuse(f"No Dopamine for {chip}: Dopamine covers "
                      "A8-A17 Pro/M1/M2 in its version windows; "
                      "A18/A18 Pro/M3/M4 have no public jailbreak "
                      "as of Dec 2026.")
    ok, why = _dopamine_window(chip, v, build)
    if not ok:
        return refuse(why)
    plan["eligible"] = True
    plan["trollstore"] = trollstore_possible(product_type, v, build)
    # TrollStore install only inside its own window (which, within
    # Dopamine's >=15.0 floor, is 15.0-16.6.1 / 16.7RC / 17.0.0).
    if plan["trollstore"]:
        plan["install_method"] = "trollstore"
        plan["install_method_label"] = (
            "TrollStore (permanent install, no 7-day expiry)")
        steps = [
            "Back up the device first.",
            "Install TrollStore using the official TrollStore guide "
            "for this exact version/build"
            + (" (16.7 RC, build 20H18)" if parse_version(v)[:2] == (16, 7)
               else "") + ".",
            "Download the official Dopamine IPA from the Dopamine "
            "project releases (verify its published digest).",
            "Install the Dopamine IPA through TrollStore - it is "
            "permanently signed, so there is no 7-day resign cycle.",
            "Open Dopamine and tap Jailbreak; after a reboot, re-run "
            "Dopamine from the home screen to re-jailbreak "
            "(semi-untethered).",
        ]
    else:
        plan["install_method"] = "sideload"
        plan["install_method_label"] = (
            "Sideload (7-day resign with a free Apple ID)")
        steps = [
            "Back up the device first.",
            "Download the official Dopamine IPA from the Dopamine "
            "project releases (verify its published digest).",
            "Sideload it with your own Apple ID (e.g. AltStore or "
            "Sideloadly) and trust the developer profile in Settings.",
            "Open Dopamine and tap Jailbreak; after a reboot, re-run "
            "Dopamine to re-jailbreak (semi-untethered).",
            "Re-sign/reinstall Dopamine before the 7-day sideload "
            "expiry (free Apple ID) or it will stop launching; "
            "TrollStore install is not possible on this version.",
        ]
    if chip == "A11":
        steps.append("A11 caveat: no SEP exploit - keep the passcode "
                     "disabled while jailbroken; Face ID/Touch ID and "
                     "Apple Pay do not work in the jailbroken state.")
    if parse_version(v)[:2] == (26, 1):
        steps.append("26.1 beta: only specific beta builds are "
                     "supported - verify this exact build against "
                     "the official Dopamine docs before proceeding.")
    plan["steps"] = steps
    plan["explanation"] = (
        f"Dopamine supports {name} ({chip}) on {v}"
        + (f" build {build}" if build else "")
        + f". Install via {plan['install_method_label']}.")
    return plan

# --- Routing -----------------------------------------------------------
_TV_CAVEATS = (" Apple TV caveats: no touchscreen (nothing to tap on "
               "the device - drive it over the network/SSH), SSH and "
               "DFU handling differ from iPhone/iPad, and some "
               "iOS-only packages/tweaks do not exist for tvOS.")

def route(product_type, ios_version="", build=""):
    """Return dict: name, chip, level (full|guide|readonly|unknown),
    exploit, tools [downloader keys], explanation, plus trollstore,
    max_ios, max_ios_approx, impossible, untested, warnings, build."""
    name, chip = MODELS.get(product_type, ("unknown device", ""))
    v = ios_version or ""
    fam = family_of(product_type)
    info = _max_info(product_type)
    base = {"product_type": product_type, "name": name, "chip": chip,
            "ios": v, "build": build or "", "tools": [],
            "trollstore": False,
            "max_ios": info[0] if info else None,
            "max_ios_approx": bool(info and info[2]),
            "impossible": False, "untested": False, "warnings": []}
    if not chip:
        return {**base, "level": "unknown", "exploit": "none",
                "explanation": f"{product_type or 'No device'} is not in the "
                "known model table. Read-only info only; no exploit path "
                "will be attempted on an unidentified device."}
    if not _version_known(v):
        return {**base, "level": "readonly", "exploit": "none",
                "tools": ["libimobiledevice"],
                "explanation": f"OS version unknown for {name} ({chip}): "
                "identify it first (Settings > General > About, or "
                "ideviceinfo ProductVersion/BuildVersion). Read-only "
                "until then - the correct exploit depends on the exact "
                "version, so none will be attempted blind."}
    if _above_max(product_type, v):
        return {**base, "level": "readonly", "exploit": "none",
                "tools": ["libimobiledevice"], "impossible": True,
                "explanation": f"Impossible combo: {name} ({chip}) "
                f"cannot run version {v}; its ceiling is {info[0]}"
                + (" (approx tvOS ceiling)" if info[2] else "")
                + ". The device or version was probably misidentified "
                "- re-check both. Read-only; no exploit attempted."}
    base["trollstore"] = trollstore_possible(product_type, v, build)
    ts_tools = ["trollstore"] if base["trollstore"] else []
    ts_note = (" TrollStore IS possible on this version"
               + (" (16.7 RC build 20H18)" if parse_version(v)[:2] == (16, 7)
                  else "")
               + " (permanent IPA install, not a jailbreak)."
               if base["trollstore"] else "")
    ver = parse_version(v)
    if chip in CHECKM8_CHIPS:
        if ver < (12, 0, 0):
            return {**base, "level": "readonly", "exploit": "none",
                    "tools": ["libimobiledevice"],
                    "explanation": f"{name} ({chip}) is checkm8 hardware, "
                    f"but version {v} is below 12.0: checkra1n needs "
                    "12.0-14.8.1 and palera1n needs 15.0+, so this "
                    "tool is read-only here and will not claim a "
                    "legacy path it does not drive."}
        if ver <= (14, 8, 1):
            warnings = []
            untested = ver >= (14, 6, 0)
            if untested:
                warnings.append("14.6+ flagged untested by this tool "
                                "(checkra1n is legacy/unmaintained).")
            if chip == "A11":
                warnings.append("A11 BPR/passcode caveat: no SEP "
                                "exploit - passcode must be disabled "
                                "while jailbroken; Face ID/Touch ID "
                                "and Apple Pay unavailable jailbroken.")
            level = "guide" if fam == "AppleTV" else "full"
            return {**base, "level": level,
                    "exploit": "checkra1n (checkm8)",
                    "tools": ["checkra1n", "libimobiledevice"] + ts_tools,
                    "untested": untested, "warnings": warnings,
                    "explanation": "checkm8 BootROM device on "
                    "12.0-14.8.1: checkra1n is the tool (legacy, "
                    "unmaintained)."
                    + (" 14.6+ is flagged untested by this tool."
                       if untested else "")
                    + (" A11 BPR/passcode caveat applies (see "
                       "warnings)." if chip == "A11" else "")
                    + (_TV_CAVEATS if fam == "AppleTV" else "")
                    + ts_note}
        if ver < (15, 0, 0):
            return {**base, "level": "readonly", "exploit": "none",
                    "tools": ["libimobiledevice"] + ts_tools,
                    "explanation": f"No path for {name} ({chip}) on "
                    f"{v}: checkra1n stops at 14.8.1 and palera1n "
                    "starts at 15.0. Read-only." + ts_note}
        # >= 15.0: palera1n A8-A11 only. (A7 cannot reach here - its
        # 12.5 ceiling already refused above - but guard anyway.)
        if chip == "A7":
            return {**base, "level": "readonly", "exploit": "none",
                    "tools": ["libimobiledevice"],
                    "explanation": "A7 is checkm8 hardware but palera1n "
                    "supports A8-A11 only, and A7 stops at 12.5.x. "
                    "Read-only."}
        level = "guide" if fam == "AppleTV" else "full"
        dopamine_note = ""
        if fam != "AppleTV":
            dopamine_note = (" Dopamine (arm64, 15.0-18.7.1) is an "
                             "alternative semi-untethered jailbreak "
                             "for this hardware; palera1n is this "
                             "tool's driven path.")
        return {**base, "level": level, "exploit": "palera1n (checkm8)",
                "tools": ["palera1n", "libimobiledevice"] + ts_tools,
                "explanation": "checkm8 BootROM device on 15.0+: "
                "palera1n (A8-A11) support."
                + (" A11: passcode must be OFF while jailbroken, "
                   "Face/Touch ID+Apple Pay unavailable jailbroken, "
                   "iOS16 ever-passcode = reset required (official "
                   "palera1n docs)." if chip == "A11" else "")
                + dopamine_note
                + (_TV_CAVEATS if fam == "AppleTV" else "")
                + ts_note}
    # Non-checkm8: Dopamine or read-only. Apple TV never gets Dopamine.
    if fam == "AppleTV":
        return {**base, "level": "readonly", "exploit": "none",
                "tools": ["libimobiledevice"],
                "explanation": f"No public jailbreak for {name} "
                f"({chip}) on tvOS {v} as of Dec 2026: no Dopamine "
                "for tvOS, and TrollStore does not support tvOS either. "
                "Read-only "
                "info/diagnosis only." + _TV_CAVEATS}
    plan = dopamine_plan(product_type, v, build)
    if plan["eligible"]:
        return {**base, "level": "guide", "exploit": "Dopamine",
                "tools": ["dopamine", "libimobiledevice"] + ts_tools,
                "explanation": plan["explanation"] + " This tool "
                "downloads the official IPA and guides install; "
                "filesystem access via SSH once jailbroken."}
    return {**base, "level": "readonly", "exploit": "none",
            "tools": ["libimobiledevice"] + ts_tools,
            "explanation": f"No public jailbreak for {name} ({chip}) "
            f"on version {v} as of Dec 2026. "
            + (" ".join(plan["refusals"]) + " " if plan["refusals"] else "")
            + "Read-only info/diagnosis only - this tool will not fake "
            "support or attempt an exploit that does not exist."
            + ts_note}

def matrix_lines():
    return [
        "Device / exploit matrix (Dec 2026, official project docs):",
        "  A8-A11 iPhone/iPad/iPod, 15.0+              palera1n (checkm8)  FULL",
        "  A8/A10X Apple TV, tvOS 15.0+                palera1n (checkm8)  GUIDE",
        "  A7-A11 iPhone/iPad/iPod, 12.0-14.8.1        checkra1n (checkm8) FULL (legacy)",
        "  A8/A10X Apple TV, tvOS 12.0-14.8.1          checkra1n (checkm8) GUIDE (legacy)",
        "  checkm8 below 12.0, or 14.8.2-14.x gap      none driven         READ-ONLY",
        "  A8-A11 (arm64) 15.0-18.7.1                  Dopamine (alt.)     GUIDE",
        "  A12/A12X/A12Z/A13 15-18.7.1, 26.0-26.0.1,   Dopamine            GUIDE",
        "    specific 26.1 beta builds only",
        "  A14-A17 Pro/M1/M2 15.0-17.3.1               Dopamine            GUIDE",
        "  14.0b2-16.6.1, 16.7 RC (20H18), 17.0.0      TrollStore          GUIDE (not a JB)",
        "  A12/A15 Apple TV (no Dopamine/TrollStore    none public         READ-ONLY",
        "    for tvOS), A18/A18 Pro/M3/M4, newer iOS",
        "  Unknown version, or version above the       identify first /    READ-ONLY",
        "    hardware ceiling (e.g. A7/A8 iPhone 12.5, impossible combo",
        "    A9/A10 iPhone+iPod 15.8, A11 16.7,",
        "    A12 iPhone 18.7, A12 iPad/A13 26.x;",
        "    Apple TV ceilings approx)",
        "FULL = tool drives it. GUIDE = official download + guided install,",
        "SSH filesystem once jailbroken. READ-ONLY = info/diagnosis only.",
        "Apple TV: no touchscreen, SSH/DFU differ from iPhone/iPad.",
    ]
