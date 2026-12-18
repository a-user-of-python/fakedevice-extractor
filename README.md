# FakeDevice Extractor v2.8

Multi-device diagnose / repair / extraction tool, Legacy-iOS-Kit style:
one command, numbered menu, auto-detected device state, only valid
actions shown. Originally built for an iPhone 7 DFU-on-plug fault;
now routes many devices to the correct public exploit path.

## Run it (Python 3, stdlib only - no Homebrew, no pip deps)

### Latest (v2.8) from the zip

macOS (Intel or Apple Silicon):

```bash
cd ~/Downloads && rm -rf FakeDevice-Extractor-v2.8 && unzip -o FakeDevice-Extractor-v2.8.zip && cd FakeDevice-Extractor-v2.8 && python3 fakedevice_extractor.py
# or, once unzipped and inside the folder: ./run.sh
```

Windows 10/11 x86_64: unzip `FakeDevice-Extractor-v2.8.zip`, then
double-click `run.bat`, or in PowerShell:

```powershell
.
un.ps1
# if script execution is blocked:
powershell -ExecutionPolicy Bypass -File .
un.ps1
# fallback:
py -3 fakedevice_extractor.py
```

Install Python 3 from python.org with "Add python.exe to PATH"
ticked. Note: checkm8 flows (palera1n/checkra1n) are refused on
Windows - there is no official Windows build of either; use a
palen1x live-Linux USB, native Linux, or a Mac for those. 32-bit
Windows runs the menu, but modern helper tools
(libimobiledevice/OpenSSH/AltServer) are x86_64-only in practice -
use 64-bit Windows for real work.

Linux (x86_64/arm64):

```bash
cd ~/Downloads && rm -rf FakeDevice-Extractor-v2.8 && unzip -o FakeDevice-Extractor-v2.8.zip && cd FakeDevice-Extractor-v2.8 && python3 fakedevice_extractor.py
# or, once unzipped and inside the folder: ./run.sh
```

### Latest from this repo (clone)

The script lives at the repo root, so a clone runs directly:

```bash
git clone https://github.com/a-user-of-python/fakedevice-extractor.git && cd fakedevice-extractor && python3 fakedevice_extractor.py
```

On Windows, clone then use `run.bat`, `.
un.ps1`, or
`py -3 fakedevice_extractor.py` as above.

### First run

Plug the device in, start the tool, and from the menu run
**Check**, then **NVRAM**, before any write action. Read-only
diagnosis first; write actions preview exactly what they will do
and ask for confirmation.

### Older versions

This repo carries the latest source (v2.8), which supersedes all
older versions; there are no GitHub releases, so older zips are
not downloadable here. If you already have an older zip, it runs
the same way - substitute the version number:

| Version | macOS / Linux | Windows |
|---|---|---|
| v2.8 (latest) | `cd ~/Downloads && rm -rf FakeDevice-Extractor-v2.8 && unzip -o FakeDevice-Extractor-v2.8.zip && cd FakeDevice-Extractor-v2.8 && python3 fakedevice_extractor.py` | unzip, then `run.bat` / `.\run.ps1` / `py -3 fakedevice_extractor.py` |
| v2.7 | `cd ~/Downloads && rm -rf FakeDevice-Extractor-v2.7 && unzip -o FakeDevice-Extractor-v2.7.zip && cd FakeDevice-Extractor-v2.7 && python3 fakedevice_extractor.py` | unzip, then `run.bat` / `.\run.ps1` / `py -3 fakedevice_extractor.py` |
| v2.6 | `cd ~/Downloads && rm -rf FakeDevice-Extractor-v2.6 && unzip -o FakeDevice-Extractor-v2.6.zip && cd FakeDevice-Extractor-v2.6 && python3 fakedevice_extractor.py` | unzip, then `run.bat` / `.
un.ps1` / `py -3 fakedevice_extractor.py` |
| v2.5 | `cd ~/Downloads && rm -rf FakeDevice-Extractor-v2.5 && unzip -o FakeDevice-Extractor-v2.5.zip && cd FakeDevice-Extractor-v2.5 && python3 fakedevice_extractor.py` | unzip, then `run.bat` / `.\run.ps1` / `py -3 fakedevice_extractor.py` |
| v2.4 | `cd ~/Downloads && rm -rf FakeDevice-Extractor-v2.4 && unzip -o FakeDevice-Extractor-v2.4.zip && cd FakeDevice-Extractor-v2.4 && python3 fakedevice_extractor.py` | unzip, then `py -3 fakedevice_extractor.py` |
| v2.3 | `cd ~/Downloads && rm -rf FakeDevice-Extractor-v2.3 && unzip -o FakeDevice-Extractor-v2.3.zip && cd FakeDevice-Extractor-v2.3 && python3 fakedevice_extractor.py` | unzip, then `py -3 fakedevice_extractor.py` |
| v2.2 | `cd ~/Downloads && rm -rf FakeDevice-Extractor-v2.2 && unzip -o FakeDevice-Extractor-v2.2.zip && cd FakeDevice-Extractor-v2.2 && python3 fakedevice_extractor.py` | unzip, then `py -3 fakedevice_extractor.py` |
| v2.1 | `cd ~/Downloads && rm -rf FakeDevice-Extractor-v2.1 && unzip -o FakeDevice-Extractor-v2.1.zip && cd FakeDevice-Extractor-v2.1 && python3 fakedevice_extractor.py` | unzip, then `py -3 fakedevice_extractor.py` |
| v2.0 | `cd ~/Downloads && rm -rf FakeDevice-Extractor-v2.0 && unzip -o FakeDevice-Extractor-v2.0.zip && cd FakeDevice-Extractor-v2.0 && python3 fakedevice_extractor.py` | unzip, then `py -3 fakedevice_extractor.py` |

Prefer v2.8: older versions lack the downloader SSL fix,
 the later safety-audit fixes,
A12/A13 tool matrix, APFS manager, and Windows/macOS-ARM64 host
support. Windows launchers (`run.bat`/`run.ps1`) exist only in
v2.5+; older versions on Windows use the `py -3` fallback (and
checkm8 flows need macOS/Linux in every version).

## Recovery diagnostics + irecovery (v2.8)

**Download exploit tools** now also fetches `irecovery`,
`ideviceinfo` and `iproxy` (plus their libraries) into `tools/`.
Honest source note: the libimobiledevice project publishes source
tarballs only - no prebuilt macOS/Linux binaries. These are
[Legacy iOS Kit](https://github.com/LukeZGD/Legacy-iOS-Kit) (LukeZGD)
builds, pinned to commit `63179c3`, every file SHA-256 verified
before use; a mismatch is refused and deleted. Windows gets no
bundle (build with MSYS2 or supply `tools/` yourself).

With irecovery present, **NVRAM** mode reads before it writes:
`irecovery -q` (mode/product/ECID) and `getenv auto-boot` /
`getenv boot-args`, captures a log in `reports/`, and only then
offers the confirmed repair (`setenv auto-boot true`, clear
boot-args, `saveenv`, read-back, `reboot`) or `irecovery -n`
exit-recovery. No DFU buttons needed for any of this.

## Host platforms (v2.8)

| Host | checkm8 (palera1n/checkra1n) | Dopamine/TrollStore | SSH tools once jailbroken |
|---|---|---|---|
| macOS Apple Silicon (arm64) | palera1n native arm64; checkra1n Intel dmg via Rosetta 2 | guide + official IPA | works (iproxy if installed) |
| macOS Intel (x86_64) | palera1n/checkra1n native | guide + official IPA | works (iproxy if installed) |
| Windows x86_64 | REFUSED - no official Windows build; use palen1x live-Linux USB / native Linux / a Mac (WSL/VMs do not work for checkm8 USB) | guide: AltServer (official altstore.io) Shift-click "Sideload .ipa...", or SideStore; 7-day re-signing on free Apple ID | works with iproxy.exe/ideviceinfo.exe you supply + Apple USB driver (Apple Devices/iTunes from Apple) + built-in Windows OpenSSH client |
| Windows 32-bit x86 | refused (as above) | mostly unavailable (64-bit helpers) | mostly unavailable |

libimobiledevice publishes no official prebuilt binaries; on
macOS/Linux this tool downloads Legacy iOS Kit builds pinned +
hash-verified (see above), on Windows put tools you trust in
`tools/` or on PATH
(`.exe` names are found automatically on Windows). Beware lookalike
"palera1n.exe" sites: there is no official one. Menu/CLI:
**Host platform matrix** (`host-matrix`) shows per-OS availability
for your machine.

## Device / exploit matrix (Dec 2026, official project docs)

| Devices | iOS | Exploit | Support |
|---|---|---|---|
| A8-A11 (iPhone 6s-X, iPad 5-7) | 15.0+ | palera1n (checkm8) | FULL |
| A7-A11 | 12.0-14.8.1 | checkra1n (checkm8) | FULL (legacy) |
| A12/A13 (XR/XS/11) | 15.0-18.7.1, 26.0-26.0.1 | Dopamine | GUIDE |
| A14-A17 / M1 / M2 | 15.0-17.3.1 | Dopamine | GUIDE |
| any | 14.0b2-16.6.1, 16.7 RC, 17.0 | TrollStore | GUIDE (not a jailbreak) |
| A16+ on 17.4+/18/26/27, A18/M4, newer | - | none public | READ-ONLY |

FULL = this tool drives it. GUIDE = official download + guided install;
filesystem features work over SSH once jailbroken. READ-ONLY = info and
diagnosis only; the tool refuses to fake support. Menu items:
Device/exploit matrix, Download exploit tools, Exploit guide.

## Exploit/tool downloader

Downloads only what the detected device's route needs, from OFFICIAL
sources only (palera1n/checkra1n/Dopamine/TrollStore project releases),
explains each download and asks first, shows progress, caches in
`tools/`, SHA-256 verifies against pinned hashes or the digest
published by the GitHub releases API, and refuses + deletes on
mismatch. No published digest = no download. Offline mode uses the
verified cache. libimobiledevice has no official prebuilt binaries; the
irecovery/ideviceinfo/iproxy bundle comes from Legacy iOS Kit
(LukeZGD), pinned to one commit and hash-verified per file (v2.8).

## Filesystem write code

Write mode needs a FIXED 6-digit code chosen by the tool owner and
given to you out-of-band. It is not generated by the software, not
shown on screen, and not stored in plaintext in this package (only a
salted SHA-256 verifier). Max 3 attempts, then cooldown; unlocks ONE
action, then re-locks. Honest limit: 6 digits stops random people
clicking through; it is not real security against someone holding
this file (offline brute force is trivial).

## Safety summary (tested)

- Dry-run default; every write needs typed confirmation.
- Safety layer classifies/allowlists/logs every external command.
- Dopamine protection: `/var/jb` + `/private/preboot` never written or
  deleted, even with the code; force-revert/palera1n-install refused
  while Dopamine is present/assumed.
- NVRAM writes only touch `auto-boot` / `boot-args`.
- No custom firmware flashing, no Tristar/coprocessor writes.

316 tests: `python3 -m unittest discover -s tests` - simulated-device
harness, zero-write invariants, code-gate attempts/cooldown (fixture
code in tests), device-matrix routing, downloader hash/cache/refusal.

Untested on a real device. First run: menu, Check, Device matrix,
Host platform matrix.

## License

Free to use for anything but profit: this work is licensed under
the Creative Commons Attribution-NonCommercial 4.0 International
License (CC BY-NC 4.0) - use, share, and adapt it for any
noncommercial purpose with attribution. Commercial / for-profit use
requires prior written permission. See `LICENSE` for the full text.
Third-party tools this program downloads or invokes (palera1n,
checkra1n, Dopamine, TrollStore, libimobiledevice, etc.) keep their
own licenses and are not covered by CC BY-NC.

## TrollStore Lite (jailbroken only)

Menu: **Install TrollStore Lite** / **Uninstall TrollStore Lite** - only
shown when the device is detected jailbroken. TrollStore Lite
(com.opa334.trollstorelite 2.1.1, opa334, official Havoc repository) is
a jailbreak-dependent IPA installer frontend: it uses the jailbreak's
codesign bypass instead of a CoreTrust bug, so apps it installs only
work while jailbroken. Requires iOS 14.0+ jailbroken, SSH reachable,
and the `ldid` dependency installed (via Sileo/Zebra). The tool probes
rootless (iphoneos-arm64, /var/jb - Dopamine/palera1n rootless) vs
rootful (iphoneos-arm), downloads the matching official .deb from
Havoc with pinned SHA-256 verification, shows exact commands, needs
typed `INSTALL-TROLLSTORE-LITE` confirmation, installs via
`dpkg -i` over SSH (same package Sileo would install), refreshes
uicache, and verifies package + app presence. Uninstall is
`dpkg -r com.opa334.trollstorelite` + uicache. Dry-run preview default.
The safety layer allowlists only these specific package commands;
general /var/jb writes stay blocked even with the write code.

## v2.2 additions

- palera1n native menu: verbose boot (-V), safe mode (-s), PongoOS
  shell (-p/-P), custom boot-args (-e, allowlist only), demote (-d),
  DFU helper (-D), enter/exit recovery, reboot, device info.
- One-click presets, .deb installer (arch-checked), SSH terminal +
  file download, tweak backup/restore, boot-loop fixer (safe mode +
  last-installed tweaks + remove).
- Rescue SSH ramdisk (SSHRD_Script, official clone): read-only mount
  first. Data volume is encrypted - passcode devices keep most user
  files unreadable in ramdisk; best for system/preboot/blobs/no-passcode.
- Blob saving (tsschecker, official download + hash verify; signed
  versions only) and downgrade feasibility checker (signed / blobs /
  SEP-baseband / tethered matrix, impossible combos refused).
- Tethered boot older iOS (checkm8): guided Legacy iOS Kit /
  futurerestore / turdus merula (A9-A10X) flow. Tethered = computer
  at every boot, full wipe, SEP features may break, fixed owner code
  + typed confirmation for destructive steps, custom firmware created
  locally by those tools from your IPSW/blobs - never a prebuilt
  image from this tool. Escape hatch: Finder restore of signed iOS.
- A11 (iPhone 8/8 Plus/X = iPhone10,x; iPhone8,x is 6s/SE1 A9, iPad 7
  is A10): full palera1n flow with official caveats - no SEP exploit,
  passcode must stay OFF while jailbroken, Face ID/Touch ID/Apple Pay
  unavailable jailbroken, iOS 16 ever-had-passcode = reset required
  before jailbreaking. Passcode state checked when detectable
  (PasswordProtected). A11 tethered feasibility included (iOS <14.3
  refused: SEP fully incompatible).


## v2.3 additions

- A12/A13 Dopamine install action: route check, official IPA download
  with hash verification, TrollStore install only where iOS supports it
  (15.0-16.6.1 / 16.7 RC / 17.0), sideload guidance elsewhere, refusal
  with explanation on unsupported iOS. Dopamine ranges: A12/A13
  iOS 15.0-18.7.1 + 26.0-26.0.1 (XR/XS capped at iOS 18; iPhone 11
  family runs 26.0.1).
- Device matrix expanded to 140 ProductTypes: iPads A7-M4, iPod touch
  6th/7th, Apple TV HD/4K (tvOS caveats; A12/A15 Apple TV read-only).
  Max-iOS ceilings per device; impossible combos refused.
- APFS/partition manager (jailbroken only): read-only inventory of GPT
  partitions + APFS containers/volumes; code-gated edit plans with
  size math. iOS has no on-device resizeContainer, so partition
  deletion / container growth are guided ramdisk routes, never faked.
  iOS system/data/preboot/SEP/hardware partitions are hard-refused.
- Full audit fixes: dry-run authoritative (guard blocks write/boot when
  write mode off), anchored safety allowlist, state-gated menus and
  CLI, A11 passcode refusal gate, downloader pinning/revalidation,
  command-injection validation, identifier/routing corrections.

## v2.4 additions - A12/A13 all-tools audit

Every existing menu/CLI tool was audited for A12/A12X/A12Z/A13
(Dopamine rootless, /var/jb). Each tool now either works, is guided,
or refuses with the reason shown - nothing checkm8-only is silently
hidden. New menu/CLI view: **A12/A13 tool matrix**
(`a12a13-matrix --product-type iPhone12,1 --ios-version 26.0.1`, or
detected device) lists all 62 tools/sub-tools as works / guide /
refused+reason for the selected device+iOS.

- Works on Dopamine-eligible A12/A13 (15.0-18.7.1, 26.0-26.0.1,
  specific 26.1 betas): check/dashboard, filesystem browser,
  code-gated filesystem write (/var/jb still protected),
  .deb installer (rootless forced, iphoneos-arm64 only), presets
  (iOS version now passed so the TrollStore Lite iOS 14+ gate
  applies), tweak backup/restore, SSH terminal/file download,
  TrollStore Lite install/uninstall, packages + tweak conflicts,
  Sileo/Procursus apt update/outdated (upgrades guided in Sileo),
  battery/storage, firmware extraction/inventory/paths, signed-IPSW
  check, downgrade checker, log/report export, reboot/shutdown
  over SSH, ElleKit check, rootless path helper.
- Guide: Dopamine install/remove (in-app removal only) and update
  checker (installed version probed over SSH vs latest official
  opa334/Dopamine GitHub release; digest-verified IPA download
  offered only when a digest is published; offline = unknown,
  never faked), TrollStore only on 15.0-16.6.1 / 16.7 RC (20H18) /
  17.0, APFS read-only inventory with guided/refused edits,
  boot-loop fixer via Dopamine stock-reboot/safe-mode route +
  SSH package removal, jailbreak-hide guidance (Choicy via Havoc,
  Shadow via its official project; detection can never be
  guaranteed; install only via preset-style preview + typed
  confirmation), NVRAM read + auto-boot repair (custom boot-args
  refused; iBoot may reject setenv on A12+, reported honestly),
  enter/exit recovery via ideviceenterrecovery/irecovery/buttons
  (never palera1n), diagnose/drivers/bootmon as SSH/log analysis
  (never a palera1n boot), blob saving (signed only; blobs do not
  enable unsigned downgrades here).
- Refused with explanation (checkm8-only, no BootROM exploit on
  A12/A13): palera1n/checkra1n install, palera1n native menu,
  verbose boot, palera1n safe mode, PongoOS, demote, DFU exploit
  helper, custom boot-args via palera1n, rescue ramdisk exploit
  boot, tethered older-iOS boot, force-revert. Dopamine-unsupported
  iOS combos also refuse the jailbreak-state tools while read-only
  tools keep working.
- New A12/A13 specifics: Dopamine update checker, rootless path
  helper (translate /usr, /Library, /Applications, tweak prefs etc.
  to /var/jb forms, symlink check, rootless-vs-rootful explainer),
  ElleKit check (packages + ellekit.dylib + DynamicLibraries +
  conflicting-injector report), jailbreak-hide guidance, Sileo/
  Procursus management, and the tool matrix itself.
- Safety unchanged: dry-run default, typed confirmations, owner
  code gate, /var/jb + /private/preboot protection, anchored
  safety allowlist. No v2.3 audit fix was weakened.

## v2.8 additions

Downloader SSL fix: on the python.org macOS build (no CA bundle
wired into OpenSSL until "Install Certificates.command" is run),
every download/API call failed with CERTIFICATE_VERIFY_FAILED
"unable to get local issuer certificate". All urllib calls now
build a verified TLS context from the first available CA bundle
($SSL_CERT_FILE, certifi if installed, macOS /etc/ssl/cert.pem,
common Linux bundles, platform default). Verification is never
disabled; if it still fails, the error message prints the
workaround (Install Certificates.command, SSL_CERT_FILE=..., or
install certifi).

## v2.6 additions

Device detection no longer depends on `SPUSBDataType` or
libimobiledevice. macOS 26 renamed that data type to
`SPUSBHostDataType` and answers the old name with empty output
(exit 0), so v2.5 could not see a Finder-visible device in
recovery/DFU. v2.6 detects in layers, stdlib only: `ioreg` IOUSB
registry (Apple VID 0x05ac; DFU PID 0x1227, recovery
0x1280-0x1283, normal 0x12a8/0x12aa/0x12ab/0x1290-0x12af) ->
`SPUSBHostDataType` -> legacy `SPUSBDataType` -> usbmuxd socket
(`/var/run/usbmuxd`, the Finder layer; normal mode only) with
best-effort lockdown ProductType/iOS. Windows: `pnputil` USB PIDs +
usbmuxd TCP 27015. Linux: `lsusb` + usbmuxd. Check reports every
layer, the exact PID/mode, and precisely which libimobiledevice
tools are missing and what each would add - palera1n's DFU helper
needs none of them. No Homebrew required.

## v2.5 additions

- macOS ARM64 (Apple Silicon) first-class: native palera1n arm64
  download (hash-verified), checkra1n via Rosetta 2 noted, `run.sh`
  launcher, host shown in menu.
- Windows x86_64 support: `run.bat` + `run.ps1` launchers, `.exe`
  tool discovery in `tools/`/PATH, Windows OpenSSH (`NUL` known-hosts),
  ANSI console handling (NO_COLOR honored), safety layer understands
  `C:\path\tool.exe` command forms. checkm8 actions (palera1n/
  checkra1n install, verbose/Pongo, rescue ramdisk, tethered) refuse
  with the palen1x/Linux/Mac alternative - neither tool has an
  official Windows build. Dopamine/TrollStore sideload guidance for
  AltServer/SideStore on Windows; libimobiledevice guidance (no
  official prebuilt binaries; MSYS2 build or supply your own .exe).
- Host platform matrix menu/CLI (`host-matrix`): per-OS tool
  availability (works/guide/refused) for the detected machine.
- License: CC BY-NC 4.0 (free for any noncommercial use with
  attribution; commercial use needs permission). Third-party tools
  keep their own licenses.
