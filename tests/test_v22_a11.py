import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import devices, safety, v22
import fakedevice_extractor as fx

class TestPalera1nNative(unittest.TestCase):
    def test_flags(self):
        for act, flag in [("verbose-boot","-V"),("safe-mode","-s"),
                          ("pongo-shell","-p"),("pongo-full","-P"),
                          ("demote","-d"),("dfu-helper","-D"),
                          ("enter-recovery","-E"),("exit-recovery","-n"),
                          ("reboot-device","-R"),("device-info","-I")]:
            ok, why, plan = v22.palera1n_plan(act, pale="palera1n")
            self.assertTrue(ok, act); self.assertIn(flag, plan[0])
    def test_boot_args_allowlist(self):
        ok, _, plan = v22.palera1n_plan("boot-args", boot_args="-v keepsyms=1")
        self.assertTrue(ok); self.assertIn("-e", plan[0])
        ok, why, plan = v22.palera1n_plan("boot-args", boot_args="evil=1; rm -rf /")
        self.assertFalse(ok); self.assertEqual(plan, [])

class TestPlans(unittest.TestCase):
    def test_preset(self):
        ok, why, plan = v22.preset_plan("essentials")
        self.assertTrue(ok); self.assertIn("openssh", plan[1][-1])
        self.assertFalse(v22.preset_plan("nope")[0])
    def test_deb_arch(self):
        ok, _, _ = v22.deb_plan("x_1.0_iphoneos-arm64.deb", "rootless")
        self.assertTrue(ok)
        ok, why, plan = v22.deb_plan("x_1.0_iphoneos-arm.deb", "rootless")
        self.assertFalse(ok); self.assertEqual(plan, [])
        ok, why, _ = v22.deb_plan("x_1.0_iphoneos-arm64.deb", "rootless",
                                  "Architecture: iphoneos-arm64\nDepends: ldid")
        self.assertTrue(ok); self.assertIn("ldid", why)
    def test_backup_restore(self):
        pkgs = v22.parse_dpkg_list("ii openssh 1.0 iphoneos-arm64 x\nii ldid 2.0 iphoneos-arm64 y\n")
        self.assertEqual(len(pkgs), 2)
        ok, why, plan = v22.restore_plan(pkgs)
        self.assertTrue(ok); self.assertIn("openssh", plan[1][-1])
    def test_bootloop(self):
        ev = v22.parse_dpkg_log("2026-12-01 10:00:00 install a.b:iphoneos-arm64 <none> 1.0\n"
                                "2026-12-02 10:00:00 install c.d:iphoneos-arm64 <none> 1.0\n")
        self.assertEqual(ev[0]["package"], "c.d")
        self.assertTrue(v22.bootloop_plan("c.d")[0])
        self.assertFalse(v22.bootloop_plan("c.d; rm")[0])
    def test_rescue_readonly(self):
        ok, why, plan = v22.rescue_plan("15.8.3", "iPhone9,3")
        self.assertTrue(ok)
        text = " ".join(" ".join(c) for c in plan)
        self.assertIn("mount_apfs -o ro", text)
        self.assertNotIn("mount_filesystems", text)
        self.assertIn("encrypted", why)
        self.assertFalse(v22.rescue_plan("17.0", "iPhone15,2")[0])
    def test_blob_plan(self):
        ok, _, plan = v22.blob_plan("iPhone9,3", "0x1234ABCD", "15.8.3")
        self.assertTrue(ok); self.assertIn("-s", plan[0])
        self.assertFalse(v22.blob_plan("iPhone9,3", "not-ecid!")[0])

class TestDowngrade(unittest.TestCase):
    def test_matrix(self):
        cases = [
            # pt, cur, tgt, blobs, signed, tethered_ok, expect_ok
            ("iPhone9,3","15.8.3","14.8",True,False,False,True),    # futurerestore
            ("iPhone9,3","15.8.3","14.8",False,False,False,False),  # tethered not accepted
            ("iPhone9,3","15.8.3","14.8",False,False,True,True),    # turdus tethered
            ("iPhone10,3","16.7.10","15.8",True,False,False,True),  # A11 advanced
            ("iPhone10,3","16.7.10","15.8",False,False,True,True),  # A11 tethered guide... see below
            ("iPhone10,3","16.7.10","14.2",True,False,True,False),  # A11 SEP wall
            ("iPhone12,1","18.0","17.0",True,False,True,False),     # A13 no bootrom
            ("iPhone9,3","15.8.3","15.8.3",False,False,True,False), # not older
            ("iPhone9,3","15.8.3","15.7",False,True,False,True),    # signed
            ("iPhone99,9","15.0","14.0",True,False,True,False),     # unknown
        ]
        for pt,cur,tgt,blobs,signed,teth,exp in cases:
            ok, method, why = v22.downgrade_feasibility(pt,cur,tgt,blobs,signed,teth)
            self.assertEqual(ok, exp, (pt,cur,tgt,blobs,method,why))
    def test_tethered_warnings(self):
        ok, method, why, plan = v22.tethered_plan("iPhone9,3","15.8.3","14.8")
        self.assertTrue(ok)
        self.assertTrue(any("TETHERED" in w for w in v22.TETHERED_WARNINGS))
        self.assertTrue(any("never provides a prebuilt" in w for w in v22.TETHERED_WARNINGS))

class TestA11(unittest.TestCase):
    def test_models_correct(self):
        for pt in ("iPhone10,1","iPhone10,4","iPhone10,2","iPhone10,5",
                   "iPhone10,3","iPhone10,6"):
            self.assertTrue(devices.is_a11(pt), pt)
            r = devices.route(pt, "16.7.10")
            self.assertEqual(r["chip"], "A11"); self.assertEqual(r["level"], "full")
            self.assertIn("palera1n", r["tools"])
        # iPhone8,x are 6s/SE1 A9, iPad7 A10 - not A11
        for pt in ("iPhone8,1","iPhone8,2","iPhone8,4","iPad7,11"):
            self.assertFalse(devices.is_a11(pt), pt)
    def test_warnings(self):
        w = " ".join(devices.a11_warnings("iPhone10,3","16.7.10",True))
        for needle in ("passcode","Face ID","Apple Pay","RESET","PasswordProtected"):
            self.assertIn(needle, w)
        w15 = " ".join(devices.a11_warnings("iPhone10,1","15.8",False))
        self.assertNotIn("EVER set on iOS 16", w15)
        self.assertEqual(devices.a11_warnings("iPhone9,3","15.8"), [])
    def test_passcode_parse(self):
        self.assertTrue(devices.parse_password_protected("PasswordProtected: true"))
        self.assertFalse(devices.parse_password_protected("PasswordProtected: false"))
        self.assertIsNone(devices.parse_password_protected("nothing"))
    def test_a11_tethered(self):
        ok, method, why = v22.downgrade_feasibility(
            "iPhone10,6","16.7.10","14.2",True,False,True)
        self.assertFalse(ok); self.assertIn("SEP", why)

class TestSafetyV22(unittest.TestCase):
    def test_guard_contexts(self):
        safety.reset_log(); safety.set_context(write_allowed=True, confirmed=True, confirmations=10, deb_install=True)
        ok, _, _ = safety.guard(["ssh","-p","2222","root@127.0.0.1",
                                 "/var/jb/usr/bin/dpkg -i /tmp/fde-x_1.0_iphoneos-arm64.deb"])
        self.assertTrue(ok)
        safety.set_context(write_allowed=True, confirmed=True, confirmations=10)  # no deb context
        ok, _, _ = safety.guard(["ssh","-p","2222","root@127.0.0.1",
                                 "rm -rf /var/jb"])
        self.assertFalse(ok)
        safety.set_context()
    def test_menu_actions(self):
        keys = [a[0] for a in fx.ACTIONS]
        for k in ("palera1n-native","presets","deb-install","ssh-terminal",
                   "tweak-backup","rescue-ramdisk","save-blobs",
                   "downgrade-check","bootloop-fixer","tethered-older-ios"):
            self.assertIn(k, keys)
        self.assertIn("v2.5", "\n".join(fx.render_menu("DFU")))

if __name__ == "__main__":
    unittest.main()
