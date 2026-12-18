import io, plistlib, struct, sys, tempfile, unittest, zipfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import fwtools

def der(tag, content):
    n = len(content)
    if n < 128:
        return bytes([tag, n]) + content
    lb = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(lb)]) + lb + content

def ia5(s):
    return der(0x16, s.encode())

def make_img4(payload, ptype="krnl", desc="kernelcache"):
    im4p = der(0x30, ia5("IM4P") + ia5(ptype) + ia5(desc) + der(0x04, payload))
    manb = der(0x30, ia5("MANB") + der(0x30, ia5("CHIP") + der(0x02, b"\x80\x10")))
    im4m = der(0x30, ia5("IM4M") + der(0x30, manb))
    return der(0x30, ia5("IMG4") + im4p + im4m)

def make_kernelcache():
    # Mach-O 64 with __PRELINK_INFO,__info section holding a plist, and a
    # __PRELINK_TEXT segment containing fake kext bytes at a known vmaddr.
    kext_bytes = b"\xcf\xfa\xed\xfe" + b"KEXTDATA" * 8
    vm_base = 0xFFFFFFF007004000
    entries = [
        {"CFBundleIdentifier": "com.apple.driver.AppleUSBHost",
         "CFBundleVersion": "1.2", "_PrelinkExecutableLoadAddr": vm_base + 0x1000,
         "_PrelinkExecutableSize": len(kext_bytes)},
        {"CFBundleIdentifier": "com.apple.driver.AppleTristar",
         "CFBundleVersion": "3.0", "_PrelinkExecutableLoadAddr": vm_base + 0x2000,
         "_PrelinkExecutableSize": 16},
        {"CFBundleIdentifier": "com.apple.iokit.IOHIDFamily",
         "CFBundleVersion": "2.0"},
    ]
    plist = plistlib.dumps({"_PrelinkInfoDictionary": entries})
    header = struct.pack("<IiiIIIII", 0xfeedfacf, 0x0100000C, 0, 2, 2, 72 * 2 + 80, 0, 0)
    # segment 1: __PRELINK_INFO with __info section at fileoff 0x400
    seg1 = (b"__PRELINK_INFO\0\0" + struct.pack("<QQQQ", vm_base, 0x1000, 0x400, len(plist))
            + struct.pack("<IIII", 7, 5, 1, 0))
    sect = (b"__info\0" + b"\0" * 9 + b"__PRELINK_INFO\0\0"
            + struct.pack("<QQ", vm_base, len(plist))
            + struct.pack("<IIIIIIII", 0x400, 0, 0, 0, 0, 0, 0, 0))
    # segment 2: __PRELINK_TEXT fileoff 0x1000 vmaddr vm_base+0x1000
    seg2 = (b"__PRELINK_TEXT\0\0" + struct.pack("<QQQQ", vm_base + 0x1000, 0x3000, 0x1000, 0x3000)
            + struct.pack("<IIII", 7, 5, 0, 0))
    data = bytearray(0x4000)
    data[0:len(header)] = header
    off = len(header)
    data[off:off + 8] = struct.pack("<II", 0x19, 72 + 80)
    data[off + 8:off + 8 + len(seg1)] = seg1
    data[off + 72:off + 72 + len(sect)] = sect
    off += 72 + 80
    data[off:off + 8] = struct.pack("<II", 0x19, 72)
    data[off + 8:off + 8 + len(seg2)] = seg2
    data[0x400:0x400 + len(plist)] = plist
    data[0x1000:0x1000 + len(kext_bytes)] = kext_bytes
    return bytes(data), kext_bytes

class TestIMG4(unittest.TestCase):
    def test_parse(self):
        payload, _ = make_kernelcache()
        img = make_img4(payload)
        info = fwtools.parse_img4(img)
        self.assertEqual(info["payload_type"], "krnl")
        self.assertEqual(info["payload_size"], len(payload))
        self.assertIn("CHIP", info["manifest_tags"])
        got, _ = fwtools.img4_payload(img)
        self.assertEqual(got, payload)
    def test_not_img4(self):
        self.assertIsNone(fwtools.parse_img4(b"\x00\x01\x02\x03"))
        self.assertIsNone(fwtools.parse_img4(b""))

class TestKernelcache(unittest.TestCase):
    def test_prelink_kexts(self):
        kc, kext_bytes = make_kernelcache()
        kexts = fwtools.kernelcache_kexts(kc)
        ids = [k["bundle_id"] for k in kexts]
        self.assertIn("com.apple.driver.AppleUSBHost", ids)
        self.assertIn("com.apple.driver.AppleTristar", ids)
        self.assertTrue(all(k["source"] == "prelink-info" for k in kexts))
        usb = [k for k in kexts if k["bundle_id"].endswith("AppleUSBHost")][0]
        self.assertEqual(usb["version"], "1.2")
        self.assertEqual(fwtools.extract_kext(kc, "com.apple.driver.AppleUSBHost"),
                         kext_bytes)
        self.assertIsNone(fwtools.extract_kext(kc, "com.apple.driver.Nope"))
    def test_string_scan_fallback(self):
        data = b"junk com.apple.driver.AppleUSBHost more com.apple.iokit.IOUSBHostFamily end"
        ids = [k["bundle_id"] for k in fwtools.kernelcache_kexts(data)]
        self.assertIn("com.apple.driver.AppleUSBHost", ids)
    def test_usb_relevant(self):
        self.assertTrue(fwtools.usb_relevant("com.apple.driver.AppleTristar"))
        self.assertFalse(fwtools.usb_relevant("com.apple.driver.AppleGPU"))

class TestKextstatCompare(unittest.TestCase):
    def test_parse_and_diff(self):
        text = ("  12    0 0xffffff 0x1000 com.apple.driver.AppleUSBHost (1.1)\n"
                "  13    0 0xffffff 0x1000 com.apple.iokit.IOHIDFamily (2.0)\n")
        device = fwtools.parse_kextstat(text)
        kc, _ = make_kernelcache()
        diff = fwtools.compare_kexts(device, fwtools.kernelcache_kexts(kc))
        self.assertEqual(diff["usb_relevant_missing_on_device"],
                         ["com.apple.driver.AppleTristar"])
        self.assertIn("com.apple.driver.AppleUSBHost", diff["version_mismatch"])

class TestIPSW(unittest.TestCase):
    def test_inventory_extract(self):
        kc, _ = make_kernelcache()
        bm = plistlib.dumps({
            "ProductVersion": "15.8", "ProductBuildVersion": "19H370",
            "SupportedProductTypes": ["iPhone9,3"],
            "BuildIdentities": [{"Manifest": {
                "KernelCache": {"Info": {"Path": "kernelcache.release.iphone9"}}}}]})
        with tempfile.TemporaryDirectory() as td:
            ipsw = Path(td) / "test.ipsw"
            with zipfile.ZipFile(ipsw, "w") as z:
                z.writestr("BuildManifest.plist", bm)
                z.writestr("kernelcache.release.iphone9", make_img4(kc))
                z.writestr("Firmware/all_flash/DeviceTree.d101ap.im4p",
                           make_img4(b"DT", "dtre", "devicetree"))
                z.writestr("Firmware/all_flash/sep-firmware.d101.RELEASE.im4p",
                           make_img4(b"SEP", "sepi", "sep"))
                z.writestr("Firmware/Mav10-1.0.bbfw", b"BB")
            inv = fwtools.ipsw_inventory(ipsw)
            self.assertEqual(inv["manifest"]["product_version"], "15.8")
            kinds = {e["kind"] for e in inv["entries"]}
            self.assertTrue({"kernelcache", "devicetree", "sep", "baseband"} <= kinds)
            name, payload, info = fwtools.kernelcache_from_ipsw(ipsw)
            self.assertEqual(payload, kc)
            out = fwtools.ipsw_extract(ipsw, ["Firmware/Mav10-1.0.bbfw"], td)
            self.assertEqual(out[0]["size"], 2)
            self.assertEqual(len(out[0]["sha256"]), 64)

class TestBootmon(unittest.TestCase):
    LOG = ("2026-12-18 10:00:01 iBoot start\n"
           "2026-12-18 10:00:02 Darwin Kernel Version 21.6\n"
           "2026-12-18 10:00:03 AppleUSBHost init ok\n"
           "2026-12-18 10:00:04 tristar accessory detect failed timeout\n"
           "2026-12-18 10:00:05 charging started\n"
           "2026-12-18 10:00:09 launchd boot complete\n")
    def test_timeline(self):
        events = fwtools.boot_timeline(self.LOG)
        stages = [e["stage"] for e in events]
        self.assertIn("usb-init", stages)
        self.assertIn("tristar-accessory", stages)
        summary = fwtools.boot_timeline_summary(events)
        self.assertTrue(any("tristar" in n and "failure" in n
                            for n in summary["notes"]))
    def test_compare(self):
        rows = fwtools.compare_boot_logs(self.LOG, "launchd boot complete\n")
        tri = [r for r in rows if r["stage"] == "tristar-accessory"][0]
        self.assertTrue(tri["a_present"]); self.assertFalse(tri["b_present"])

class TestPathsPatch(unittest.TestCase):
    def test_path_map_and_parse(self):
        self.assertTrue(any(p["device"] == "/var/jb" for p in fwtools.FIRMWARE_PATHS))
        cmd = fwtools.path_check_command()
        self.assertNotIn("rm ", cmd)
        text = ("== /var/jb\nlrwxr-xr-x 1 root wheel 20 Dec 18 /var/jb\n"
                "== /System/Library/Extensions\n"
                "ls: /System/Library/Extensions: No such file or directory\n")
        checks = fwtools.parse_path_checks(text)
        self.assertTrue(checks["/var/jb"]["exists"])
        self.assertFalse(checks["/System/Library/Extensions"]["exists"])
    def test_patch_plan_refuses_flashing(self):
        plan = fwtools.patch_analysis({"auto-boot": "false"}, ".installed_dopamine")
        text = " ".join(p["patch"] for p in plan)
        self.assertIn("auto-boot", text)
        self.assertIn("REFUSED: hand-patched", text)
        self.assertIn("REFUSED: Tristar", text)

if __name__ == "__main__":
    unittest.main()
