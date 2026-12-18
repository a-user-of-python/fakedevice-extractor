#!/usr/bin/env python3
"""Stdlib-only Apple device detection (v2.6).

Why this exists: v2.5 detected macOS devices only via
`system_profiler SPUSBDataType` (+ optional libimobiledevice).
macOS 26 renamed that data type to SPUSBHostDataType and answers the
old name with EMPTY output and exit code 0, so a device that Finder
could see looked like "no device" to the tool. Detection must not
depend on libimobiledevice either (no official prebuilt macOS/Windows
binaries, and no Homebrew assumption).

Layers, in order (first decisive USB mode wins; usbmuxd enriches):
  macOS:   ioreg IOUSB registry -> SPUSBHostDataType -> SPUSBDataType
           (legacy) -> usbmuxd socket (/var/run/usbmuxd)
  Linux:   lsusb -> usbmuxd socket
  Windows: pnputil /enum-devices -> usbmuxd TCP 127.0.0.1:27015

USB PID table (Apple VID 0x05ac), verified against public USB ID
references / recovery tooling:
  0x1227        DFU
  0x1222        WTF/diagnostics (DFU-class; reported as DFU)
  0x1280-0x1283 recovery (iBoot/iBEC)
  0x12a8, 0x12aa, 0x12ab, 0x1290-0x12af  normal (booted iOS/tvOS)
Anything else Apple = "apple-other(0x....)" and is never treated as a
jailbreakable state.

usbmuxd only ever lists NORMAL-mode devices (that is what Finder
talks to); DFU/recovery devices are found by the USB layers above.
Lockdown GetValue is best-effort: ProductType is usually readable
without pairing, other keys may be refused until the device is
trusted/paired - a refusal is reported, never faked.
"""
import os
import plistlib
import re
import socket
import struct

APPLE_VID = 0x05AC
_MUX_HEADER = struct.Struct("<IIII")  # length, version, message, tag
_MUX_PLIST = 8
LOCKDOWN_PORT = 62078


def mode_for_pid(pid):
    """int PID (or hex string) -> mode string."""
    if isinstance(pid, str):
        pid = int(pid, 16)
    if pid in (0x1227, 0x1222):
        return "DFU"
    if 0x1280 <= pid <= 0x1283:
        return "recovery"
    if pid in (0x12A8, 0x12AA, 0x12AB) or 0x1290 <= pid <= 0x12AF:
        return "normal"
    return "apple-other(0x%04x)" % pid


def _device(name, pid, source, serial=""):
    return {"name": name or "Apple device", "pid": "0x%04x" % pid,
            "mode": mode_for_pid(pid), "source": source,
            "serial": serial or ""}


# ------------------------------------------------------------- ioreg ----
def _ioreg_int(block, key):
    m = re.search(r'"%s"\s*=\s*(0x[0-9a-fA-F]+|\d+)' % re.escape(key), block)
    return int(m.group(1), 0) if m else None


def _ioreg_str(block, key):
    m = re.search(r'"%s"\s*=\s*"([^"]*)"' % re.escape(key), block)
    return m.group(1) if m else ""


def parse_ioreg_usb(text):
    """Parse `ioreg -p IOUSB -l -w 0` (or -r -c IOUSBDevice) output.

    Each device node starts with '+-o Name@...'; properties follow in
    a {...} block. Only Apple VID 0x05ac nodes are returned.
    """
    devices = []
    # Split keeping the node header with its property block.
    chunks = re.split(r"(?m)^(?=[\s|]*\+-o )", str(text or ""))
    for chunk in chunks:
        vid = _ioreg_int(chunk, "idVendor")
        pid = _ioreg_int(chunk, "idProduct")
        if vid != APPLE_VID or pid is None:
            continue
        name = (_ioreg_str(chunk, "USB Product Name")
                or _ioreg_str(chunk, "Product Name")
                or _ioreg_str(chunk, "kUSBProductString"))
        if not name:
            m = re.search(r"\+\-o\s+([^@\n<]+)", chunk)
            name = m.group(1).strip() if m else "Apple device"
        serial = (_ioreg_str(chunk, "USB Serial Number")
                  or _ioreg_str(chunk, "Serial Number")
                  or _ioreg_str(chunk, "kUSBSerialNumberString"))
        devices.append(_device(name, pid, "ioreg", serial))
    return devices


# --------------------------------------------------- system_profiler ----
def parse_system_profiler(text):
    """Parse SPUSBHostDataType (macOS 26+) and legacy SPUSBDataType.

    Handles 'Product ID: 0x1227' / 'Vendor ID: 0x05ac' and the newer
    'USB Product ID: 0x1227' / 'USB Vendor ID: 0x05ac' spellings.
    """
    devices = []
    lines = str(text or "").splitlines()
    name = "Apple device"
    for i, line in enumerate(lines):
        s = line.strip()
        if s.endswith(":") and "ID" not in s and len(s) > 2:
            name = s[:-1]
        m = re.match(r"(?:USB )?Product ID:\s*(0x[0-9a-fA-F]+)", s)
        if not m:
            continue
        pid = int(m.group(1), 16)
        vid = None
        serial = ""
        for j in range(max(0, i - 3), min(i + 6, len(lines))):
            vm = re.search(r"(?:USB )?Vendor ID:\s*(0x[0-9a-fA-F]+)",
                           lines[j])
            if vm:
                vid = int(vm.group(1), 16)
            sm = re.search(r"Serial Number:\s*(\S+)", lines[j])
            if sm:
                serial = sm.group(1)
        if vid == APPLE_VID:
            devices.append(_device(name, pid, "system_profiler", serial))
    return devices


# -------------------------------------------------------- lsusb/pnp -----
def parse_lsusb(text):
    devices = []
    for line in str(text or "").splitlines():
        m = re.search(r"ID\s+([0-9a-fA-F]{4}):([0-9a-fA-F]{4})\s*(.*)$",
                      line)
        if m and int(m.group(1), 16) == APPLE_VID:
            devices.append(_device(m.group(3).strip() or "Apple device",
                                   int(m.group(2), 16), "lsusb"))
    return devices


def parse_windows_pnp(text):
    """Parse `pnputil /enum-devices /connected` (or PnP instance IDs)."""
    devices = []
    seen = set()
    for line in str(text or "").splitlines():
        m = re.search(r"VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})", line)
        if not m or int(m.group(1), 16) != APPLE_VID:
            continue
        pid = int(m.group(2), 16)
        if pid in seen:
            continue
        seen.add(pid)
        devices.append(_device("Apple device (Windows PnP)", pid, "pnputil"))
    return devices


# ------------------------------------------------------------ usbmuxd ---
def mux_encode(payload, tag=1):
    body = plistlib.dumps(payload, fmt=plistlib.FMT_XML)
    return _MUX_HEADER.pack(_MUX_HEADER.size + len(body), 1,
                            _MUX_PLIST, tag) + body


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("usbmuxd closed the connection")
        buf += chunk
    return buf


def mux_decode(sock):
    length, _ver, _msg, _tag = _MUX_HEADER.unpack(
        _recv_exact(sock, _MUX_HEADER.size))
    if length < _MUX_HEADER.size or length > 16 * 1024 * 1024:
        raise ConnectionError("implausible usbmuxd frame length %d" % length)
    return plistlib.loads(_recv_exact(sock, length - _MUX_HEADER.size))


def parse_usbmux_devices(response):
    """ListDevices plist dict -> normal-mode device dicts."""
    devices = []
    for entry in (response or {}).get("DeviceList") or []:
        if not isinstance(entry, dict):
            continue
        props = entry.get("Properties") or {}
        udid = props.get("SerialNumber") or entry.get("SerialNumber") or ""
        devices.append({
            "name": "Apple device (usbmuxd/Finder)",
            "pid": "?", "mode": "normal", "source": "usbmuxd",
            "serial": udid, "udid": udid,
            "device_id": entry.get("DeviceID"),
            "connection": props.get("ConnectionType", ""),
        })
    return devices


def _mux_connect(host, timeout=5):
    if host and host.get("is_windows"):
        return socket.create_connection(("127.0.0.1", 27015), timeout)
    path = os.environ.get("USBMUXD_SOCKET_ADDRESS", "/var/run/usbmuxd")
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    sock.connect(path)
    return sock


def usbmux_list_devices(host=None, connect=None, timeout=5):
    """-> (devices, error). Pure stdlib; no libimobiledevice needed."""
    try:
        sock = connect() if connect else _mux_connect(host, timeout)
    except Exception as e:
        return [], "usbmuxd unreachable (%s)" % e
    try:
        sock.sendall(mux_encode({
            "MessageType": "ListDevices",
            "ClientVersionString": "FakeDevice Extractor",
            "ProgName": "FakeDevice Extractor",
            "kLibUSBMuxVersion": 3,
        }))
        return parse_usbmux_devices(mux_decode(sock)), ""
    except Exception as e:
        return [], "usbmuxd ListDevices failed (%s)" % e
    finally:
        try:
            sock.close()
        except Exception:
            pass


def lockdown_encode(payload):
    body = plistlib.dumps(payload, fmt=plistlib.FMT_XML)
    return struct.pack(">I", len(body)) + body


def lockdown_decode(sock):
    (length,) = struct.unpack(">I", _recv_exact(sock, 4))
    if length > 16 * 1024 * 1024:
        raise ConnectionError("implausible lockdown frame length %d" % length)
    return plistlib.loads(_recv_exact(sock, length))


def parse_lockdown_value(response):
    """GetValue response -> value or None (refusals return None)."""
    if not isinstance(response, dict) or response.get("Error"):
        return None
    return response.get("Value")


def lockdown_get_values(device_id, keys=("ProductType", "ProductVersion",
                                          "BuildVersion",
                                          "PasswordProtected"),
                        host=None, connect=None, timeout=5):
    """Best-effort lockdown GetValue via usbmuxd Connect (port 62078).

    Returns (info_dict, error). Unpaired/refused keys are simply
    absent from info - never invented.
    """
    info = {}
    if device_id is None:
        return info, "no usbmuxd DeviceID"
    try:
        sock = connect() if connect else _mux_connect(host, timeout)
    except Exception as e:
        return info, "usbmuxd unreachable (%s)" % e
    try:
        sock.sendall(mux_encode({
            "MessageType": "Connect", "DeviceID": int(device_id),
            # PortNumber goes in network byte order inside the plist.
            "PortNumber": socket.htons(LOCKDOWN_PORT),
            "ClientVersionString": "FakeDevice Extractor",
            "ProgName": "FakeDevice Extractor",
            "kLibUSBMuxVersion": 3,
        }))
        result = mux_decode(sock)
        if isinstance(result, dict) and result.get("Number", 0) != 0:
            return info, "usbmuxd Connect refused (%s)" % result
        for key in keys:
            sock.sendall(lockdown_encode({
                "Request": "GetValue", "Key": key,
                "Label": "FakeDevice Extractor"}))
            value = parse_lockdown_value(lockdown_decode(sock))
            if value is not None:
                info[key] = ("true" if value is True else
                             "false" if value is False else str(value))
        return info, ""
    except Exception as e:
        return info, "lockdown query failed (%s)" % e
    finally:
        try:
            sock.close()
        except Exception:
            pass


# ------------------------------------------------------------ merging ---
_MODE_RANK = {"DFU": 0, "recovery": 1, "normal": 2}


def merge_devices(*lists):
    """Decisive modes first: DFU/recovery (USB layers) outrank a
    normal-mode usbmuxd entry for the same physical device, which
    Finder may still be showing from before it dropped to DFU."""
    merged = []
    for lst in lists:
        for dev in lst or []:
            merged.append(dev)
    merged.sort(key=lambda d: _MODE_RANK.get(d.get("mode"), 3))
    return merged


def detect_devices(runner, host, mux=None):
    """Run the layered detection. runner(cmd)->(rc,out) is injected
    (dfu_fix.run in production, fixtures in tests).
    Returns (devices, layer_notes[list[str]])."""
    notes = []
    usb_devices = []
    if host.get("is_macos"):
        _rc, out = runner(["ioreg", "-p", "IOUSB", "-l", "-w", "0"])
        usb_devices = parse_ioreg_usb(out)
        notes.append("ioreg IOUSB: %d Apple device(s)" % len(usb_devices))
        if not usb_devices:
            _rc, out = runner(["system_profiler", "SPUSBHostDataType"])
            usb_devices = parse_system_profiler(out)
            notes.append("SPUSBHostDataType: %d Apple device(s)"
                         % len(usb_devices))
        if not usb_devices:
            # Legacy name: empty on macOS 26+, correct on older macOS.
            _rc, out = runner(["system_profiler", "SPUSBDataType"])
            usb_devices = parse_system_profiler(out)
            notes.append("SPUSBDataType (legacy): %d Apple device(s)"
                         % len(usb_devices))
    elif host.get("is_windows"):
        _rc, out = runner(["pnputil", "/enum-devices", "/connected"])
        usb_devices = parse_windows_pnp(out)
        notes.append("pnputil: %d Apple device(s)" % len(usb_devices))
    elif host.get("is_linux"):
        _rc, out = runner(["lsusb"])
        usb_devices = parse_lsusb(out)
        notes.append("lsusb: %d Apple device(s)" % len(usb_devices))
    if mux is None:
        mux_devices, mux_err = usbmux_list_devices(host)
    else:
        mux_devices, mux_err = mux
    if mux_err:
        notes.append(mux_err)
    else:
        notes.append("usbmuxd (Finder layer): %d normal-mode device(s)"
                     % len(mux_devices))
    return merge_devices(usb_devices, mux_devices), notes


def describe(devices):
    lines = []
    for d in devices:
        extra = ""
        if d.get("udid"):
            extra = " UDID %s" % d["udid"]
        elif d.get("serial"):
            extra = " serial %s" % d["serial"]
        lines.append("USB: %s  PID %s  mode=%s  via %s%s"
                     % (d["name"], d["pid"], d["mode"],
                        d.get("source", "?"), extra))
    return lines


def missing_tools_note(present):
    """present: {tool: path-or-None}. Exact, honest messaging."""
    lines = []
    missing = [t for t, p in present.items() if not p]
    if not missing:
        return lines
    lines.append("libimobiledevice missing: %s not found."
                 % ", ".join(missing))
    lines.append(
        "Detection does NOT need it (ioreg/usbmuxd layers above). "
        "What each missing tool would add: irecovery = read/write "
        "iBoot NVRAM (auto-boot) in recovery; ideviceinfo = model/iOS "
        "details in normal mode; iproxy = SSH-over-USB forwarding "
        "for jailbroken devices. palera1n (Download exploit tools) "
        "detects DFU itself and needs none of them.")
    lines.append(
        "Download tools fetches a hash-verified irecovery bundle (Legacy iOS Kit builds) for macOS/Linux; no official prebuilt libimobiledevice exists for macOS/"
        "Windows; the bundle is pinned + hash-verified. "
        "No Homebrew needed for detection/diagnosis; if you build or "
        "obtain the tools from a source you trust, put them in "
        "tools/ or on PATH and they will be used automatically.")
    return lines
