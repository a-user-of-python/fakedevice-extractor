import io, sys, tempfile, unittest, zipfile
from pathlib import Path
from unittest import mock
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import features
import fakedevice_extractor as fx
import safety

class TestFeatures(unittest.TestCase):
    def test_battery(self):
        text = ('"CycleCount" = 812\n"DesignCapacity" = 1960\n'
                '"AppleRawMaxCapacity" = 1470\n"CurrentCapacity" = 64\n'
                '"Temperature" = 2910\n"IsCharging" = Yes\n')
        b = features.parse_battery(text)
        self.assertEqual(b["CycleCount"], "812")
        self.assertEqual(b["HealthPercent"], 75.0)
        self.assertEqual(b["TemperatureC"], 29.1)
    def test_battery_junk(self):
        self.assertEqual(features.parse_battery("garbage"), {})
        self.assertEqual(features.parse_battery(""), {})
    def test_storage(self):
        text = ("Filesystem Size Used Avail Capacity Mounted on\n"
                "/dev/disk0s1s1 32G 6G 26G 19% /\n"
                "/dev/disk0s1s5 32G 20G 12G 63% /private/var\n")
        rows = features.parse_storage(text)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1]["mount"], "/private/var")
    def test_packages(self):
        text = ("ii  com.opa334.dopamine 2.0 iphoneos-arm64 Dopamine\n"
                "un  not-installed 1.0 iphoneos-arm64 Nope\n"
                "ii  org.coolstar.sileo 2.5 iphoneos-arm64 Sileo\n")
        pkgs = features.parse_packages(text)
        self.assertEqual([p["name"] for p in pkgs],
                         ["com.opa334.dopamine", "org.coolstar.sileo"])
    def test_tweak_conflicts(self):
        issues = features.tweak_conflicts(["ellekit.dylib", "substrate.dylib"])
        self.assertTrue(any("injector" in i for i in issues))
        ok = features.tweak_conflicts(["ellekit.dylib", "snowboard.dylib"])
        self.assertTrue(any("No known conflicts" in i for i in ok))
    def test_ipsw_me(self):
        data = {"firmwares": [
            {"version": "15.8.5", "buildid": "19H370", "signed": True,
             "url": "https://example.com/a.ipsw", "filesize": 5000000000,
             "sha1sum": "abc"},
            {"version": "15.7", "buildid": "19H12", "signed": False,
             "url": "https://example.com/b.ipsw", "filesize": 1}]}
        parsed = features.parse_ipsw_me(data)
        self.assertEqual(len(parsed["signed"]), 1)
        self.assertEqual(parsed["signed"][0]["version"], "15.8.5")
        self.assertEqual(features.parse_ipsw_me({})["signed"], [])
        self.assertEqual(features.parse_ipsw_me(None)["all"], [])
    def test_export_zip(self):
        with tempfile.TemporaryDirectory() as td:
            report = Path(td) / "report-1"
            report.mkdir()
            (report / "a.txt").write_text("hello")
            (report / "b.txt").write_text("world")
            dest = Path(td) / "out.zip"
            self.assertEqual(features.export_report_zip(report, dest), 2)
            with zipfile.ZipFile(dest) as z:
                self.assertEqual(len(z.namelist()), 2)
    def test_fs_list_escaping(self):
        cmd = features.fs_list_command("/var/mobile/it's here")
        self.assertIn("'\\''", cmd)
        self.assertTrue(safety.classify(["ssh", "root@127.0.0.1", cmd]) == "read")

class TestMenu(unittest.TestCase):
    def test_state_actions(self):
        dfu = [a[0] for a in fx.actions_for_state("DFU")]
        self.assertIn("install-palera1n", dfu)
        self.assertNotIn("reboot", dfu)
        self.assertNotIn("fs", dfu)
        jb = [a[0] for a in fx.actions_for_state("jailbroken")]
        for key in ("fs", "packages", "battery", "backup", "remove-jailbreak"):
            self.assertIn(key, jb)
        rec = [a[0] for a in fx.actions_for_state("recovery")]
        self.assertIn("exit-recovery", rec)
        self.assertNotIn("enter-recovery", rec)
        unsup = [a[0] for a in fx.actions_for_state("unsupported")]
        self.assertIn("check", unsup)
        self.assertIn("device-matrix", unsup)
        self.assertNotIn("fs-write", unsup)
        self.assertNotIn("install-palera1n", unsup)
    def test_detect_state(self):
        self.assertEqual(fx.detect_state([], {}), "no-device")
        self.assertEqual(fx.detect_state([{"mode": "DFU"}], {}), "DFU")
        self.assertEqual(fx.detect_state([{"mode": "recovery"}], {}), "recovery")
        self.assertEqual(fx.detect_state([{"mode": "normal"}],
                                         {"ProductType": "iPhone16,2",
                                          "ProductVersion": "27.0.1"}),
                         "unsupported")
        self.assertEqual(fx.detect_state([{"mode": "normal"}],
                                         {"ProductType": "iPhone12,1",
                                          "ProductVersion": "17.3.1"}),
                         "normal")
        self.assertEqual(fx.detect_state([{"mode": "normal"}],
                                         {"ProductType": "iPhone9,3"},
                                         dopamine=True), "jailbroken")
    def test_render_menu(self):
        text = "\n".join(fx.render_menu("jailbroken"))
        self.assertIn("FakeDevice Extractor v2.7", text)
        self.assertIn("0. Exit", text)
        self.assertIn("protected", text)
    def test_interactive_exit_and_invalid(self):
        answers = iter(["99", "0"])
        with mock.patch("sys.stdout", io.StringIO()):
            rc = fx.interactive(ask=lambda prompt: next(answers),
                                state="normal")
        self.assertEqual(rc, 0)

if __name__ == "__main__":
    unittest.main()
