import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import dfu_fix as d

USB_DFU = """
USB:

    USB 3.1 Bus:

      Host Controller Driver: AppleUSBXHCITR

        Apple Mobile Device (DFU Mode):

          Product ID: 0x1227
          Vendor ID: 0x05ac (Apple Inc.)
          Version: 8.01
          Serial Number: CPID:8010 CPRV:11 CPFM:03 SCEP:01 BDID:0C ECID:0000123456789ABC IBFL:3C SRTG:[iBoot-3406.0.0.1.16]
"""
USB_NORMAL = """
        iPhone:

          Product ID: 0x12a8
          Vendor ID: 0x05ac (Apple Inc.)
"""
USB_RECOVERY = USB_NORMAL.replace("0x12a8", "0x1281")
USB_OTHER = USB_NORMAL.replace("0x05ac", "0x1234")

class TestUSB(unittest.TestCase):
    def test_dfu(self):
        devs = d.parse_usb_profiler(USB_DFU)
        self.assertEqual(len(devs), 1)
        self.assertEqual(devs[0]["mode"], "DFU")
    def test_normal(self):
        self.assertEqual(d.parse_usb_profiler(USB_NORMAL)[0]["mode"], "normal")
    def test_recovery(self):
        self.assertEqual(d.parse_usb_profiler(USB_RECOVERY)[0]["mode"], "recovery")
    def test_non_apple_ignored(self):
        self.assertEqual(d.parse_usb_profiler(USB_OTHER), [])
    def test_empty(self):
        self.assertEqual(d.parse_usb_profiler(""), [])

class TestNVRAM(unittest.TestCase):
    def test_nvram_p(self):
        t = "auto-boot\tfalse\nboot-args\t-v debug=0x14e\nbacklight-level\t1200\n"
        v = d.parse_nvram(t)
        self.assertEqual(v["auto-boot"], "false")
        self.assertEqual(v["boot-args"], "-v debug=0x14e")
    def test_clean(self):
        v = d.parse_nvram("auto-boot\ttrue\n")
        self.assertEqual(v, {"auto-boot": "true"})
    def test_garbage(self):
        self.assertEqual(d.parse_nvram("hello world\nfoo bar"), {})

class TestInfo(unittest.TestCase):
    def test_product_type(self):
        info = d.parse_palera1n_info("ProductType: iPhone9,3\nProductVersion: 15.8.3")
        self.assertEqual(info["ProductType"], "iPhone9,3")
        self.assertEqual(info["ProductVersion"], "15.8.3")

class TestVerdict(unittest.TestCase):
    def test_auto_boot_false(self):
        head, steps = d.verdict({"auto-boot": "false"})
        self.assertIn("auto-boot=false", head)
    def test_hardware(self):
        head, steps = d.verdict({"auto-boot": "true"}, instant_dfu_anywhere=True)
        self.assertIn("HARDWARE", head)
        self.assertTrue(any("610A3B" in s for s in steps))
    def test_boot_args(self):
        head, steps = d.verdict({"auto-boot": "true", "boot-args": "-v"})
        self.assertIn("SOFTWARE", head)
    def test_clean(self):
        head, steps = d.verdict({"auto-boot": "true"})
        self.assertIn("CLEAN", head)
    def test_disk_full(self):
        head, steps = d.verdict({"auto-boot": "true"}, disk_full=True)
        self.assertTrue(any("full" in s for s in steps))

if __name__ == "__main__":
    unittest.main()

class TestDopamineGuard(unittest.TestCase):
    def test_repair_plan_never_deletes_jb(self):
        for dop in (True, False):
            plan = " ".join(d.repair_plan(dopamine_present=dop,
                                          disk_full=True, perms_damaged=True))
            self.assertNotIn("rm -rf /var/jb", plan)
            self.assertIn("NEVER", plan)
    def test_force_revert_skipped_with_dopamine(self):
        plan = " ".join(d.repair_plan(dopamine_present=True))
        self.assertIn("SKIP palera1n --force-revert", plan)
    def test_touches_protected(self):
        self.assertTrue(d.touches_protected("rm -rf /var/jb"))
        self.assertTrue(d.touches_protected("chmod -R 777 /private/preboot/x"))
        self.assertTrue(d.touches_protected("echo x > /var/jb/foo"))
        self.assertFalse(d.touches_protected("ls -la /var/jb"))
        self.assertFalse(d.touches_protected("du -sh /var/jb; readlink /var/jb"))
        self.assertFalse(d.touches_protected(
            "find /private/var/mobile/Library/Logs/CrashReporter -delete"))
    def test_detect_dopamine(self):
        present, hits = d.detect_dopamine(
            "-rw-r--r-- .installed_dopamine\nellekit.dylib\nSileo.app")
        self.assertTrue(present)
        present, _ = d.detect_dopamine("ls: /var/jb: No such file")
        self.assertFalse(present)
    def test_verdict_dopamine_normal(self):
        head, steps = d.verdict({"auto-boot": "true"}, dopamine_present=True)
        self.assertTrue(any("NOT a fault" in s for s in steps))
    def test_nvram_full_dump_kept(self):
        v = d.parse_nvram("auto-boot\ttrue\ncom.apple.System.boot-nonce\t0x1234\n")
        self.assertEqual(v["com.apple.System.boot-nonce"], "0x1234")
    def test_summary_html(self):
        h = d.render_summary_html("X", ["step"], {"jb-state": "<b>"}, True, 0, False)
        self.assertIn("ACTIVE - protected", h)
        self.assertIn("&lt;b&gt;", h)

class TestRemoveInstall(unittest.TestCase):
    def test_remove_dopamine_in_app_only(self):
        plan = " ".join(d.remove_jailbreak_plan(True, False, True))
        self.assertIn("Settings", plan)
        self.assertIn("NON-jailbroken", plan)
        self.assertIn("NEVER scripted rm -rf", plan)
        self.assertNotIn("rm -rf /var/jb\n", plan)
    def test_remove_unverified_assumes_dopamine(self):
        plan = " ".join(d.remove_jailbreak_plan(False, False, False))
        self.assertIn("ASSUME Dopamine", plan)
    def test_remove_palera1n_force_revert(self):
        plan = " ".join(d.remove_jailbreak_plan(False, True, True))
        self.assertIn("--force-revert", plan)
        self.assertIn("REMOVE-PALERA1N", plan)
    def test_remove_nothing(self):
        plan = " ".join(d.remove_jailbreak_plan(False, False, True))
        self.assertIn("nothing to remove", plan)
    def test_install_refuses_dopamine_conflict(self):
        plan = d.install_palera1n_plan(True, rootful=False)
        self.assertTrue(plan[0].startswith("REFUSE"))
        plan = d.install_palera1n_plan(True, dopamine_removed=True)
        self.assertFalse(plan[0].startswith("REFUSE"))
    def test_install_rootless_vs_rootful(self):
        self.assertIn("rootless", " ".join(d.install_palera1n_plan(False)))
        self.assertIn("fakefs", " ".join(
            d.install_palera1n_plan(False, rootful=True)))
    def test_install_plan_semi_tethered_and_undo(self):
        plan = " ".join(d.install_palera1n_plan(False))
        self.assertIn("semi-tethered", plan)
        self.assertIn("force-revert", plan)
        self.assertIn("checkm8 A8-A11", plan)
    def test_confirmation_gating(self):
        self.assertTrue(d.confirmation_ok("INSTALL-PALERA1N",
                                          "INSTALL-PALERA1N"))
        self.assertFalse(d.confirmation_ok("INSTALL-PALERA1N", "yes"))
        self.assertFalse(d.confirmation_ok("REMOVE-PALERA1N", ""))
    def test_detect_palera1n(self):
        self.assertTrue(d.detect_palera1n("-rw .installed_palera1n"))
        self.assertFalse(d.detect_palera1n("nothing here"))
