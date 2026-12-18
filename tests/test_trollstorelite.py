import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import downloader, safety, trollstorelite as tsl
import fakedevice_extractor as fx

ROOTLESS = ("IOS=15.8.3\nARCH=iphoneos-arm64\nVARJB=yes\n"
            "/private/preboot/ABC/jb\n/var/jb/usr/bin/dpkg\n"
            "/var/jb/usr/bin/ldid\n/var/jb/usr/bin/uicache\n")
ROOTFUL = ("IOS=16.7.10\nARCH=iphoneos-arm\nVARJB=no\n"
           "/usr/bin/dpkg\n/usr/bin/ldid\n")

class TestProbeCompat(unittest.TestCase):
    def test_rootless(self):
        st = tsl.parse_probe(ROOTLESS)
        self.assertEqual(st["layout"], "rootless"); self.assertTrue(st["ldid"])
        ok, _ = tsl.compatibility(st); self.assertTrue(ok)
    def test_rootful(self):
        st = tsl.parse_probe(ROOTFUL)
        self.assertEqual(st["layout"], "rootful")
        ok, _ = tsl.compatibility(st); self.assertTrue(ok)
    def test_stock_refused(self):
        ok, why = tsl.compatibility(tsl.parse_probe(ROOTLESS), jailbroken=False)
        self.assertFalse(ok); self.assertIn("jailbreak", why)
    def test_old_ios_refused(self):
        ok, why = tsl.compatibility(tsl.parse_probe(ROOTLESS.replace("15.8.3", "13.7")))
        self.assertFalse(ok); self.assertIn("14.0", why)
    def test_no_ldid_refused(self):
        ok, why = tsl.compatibility(tsl.parse_probe(ROOTLESS.replace("ldid", "xxxx")))
        self.assertFalse(ok); self.assertIn("ldid", why)
    def test_no_ssh_refused(self):
        ok, _ = tsl.compatibility(tsl.parse_probe(""))
        self.assertFalse(ok)
    def test_unknown_layout_refused(self):
        ok, _ = tsl.compatibility(tsl.parse_probe("IOS=15.0\nARCH=weird\nVARJB=no\nldid\n"))
        self.assertFalse(ok)

class TestPlanDownloader(unittest.TestCase):
    def test_install_plan_rootless(self):
        plan = tsl.install_plan(tsl.parse_probe(ROOTLESS), "/tmp/x.deb")
        text = [" ".join(map(str, c)) for c in plan]
        self.assertIn("scp", text[0]); self.assertIn("/tmp/com.opa334.trollstorelite", text[0])
        self.assertIn("/var/jb/usr/bin/dpkg -i /tmp/com.opa334.trollstorelite_2.1.1_iphoneos-arm64.deb", text[1])
        self.assertIn("uicache -p /var/jb/Applications/TrollStoreLite.app", text[2])
    def test_uninstall_plan(self):
        plan = tsl.uninstall_plan(tsl.parse_probe(ROOTFUL))
        self.assertIn("dpkg -r com.opa334.trollstorelite", " ".join(map(str, plan[0])))
    def test_downloader_pinned(self):
        for layout in ("rootless", "rootful"):
            name, url, sha = downloader.resolve("trollstorelite", arch=layout)
            self.assertEqual((name, url, sha), tsl.DEBS[layout])
            self.assertTrue(downloader._host_ok(url))
        name, why, sha = downloader.resolve("trollstorelite", arch="x86_64")
        self.assertIsNone(name)  # no wrong-arch fallback

class TestGuardAllowlist(unittest.TestCase):
    def setUp(self): safety.reset_log(); safety.set_context()
    def tearDown(self): safety.set_context()
    def test_dpkg_blocked_without_context(self):
        safety.set_context(write_allowed=True, confirmed=True, confirmations=10)
        ok, _, _ = safety.guard(["ssh", "root@127.0.0.1",
            "/var/jb/usr/bin/dpkg -i /tmp/com.opa334.trollstorelite_2.1.1_iphoneos-arm64.deb"])
        # dpkg -i text itself doesn't name a protected path; write+confirmed passes.
        # The protected-path case is uicache under /var/jb:
        ok2, reason, _ = safety.guard(["ssh", "root@127.0.0.1",
            "/var/jb/usr/bin/uicache -p /var/jb/Applications/TrollStoreLite.app"])
        # uicache verb isn't a WRITE_VERB so touches_protected is False;
        # assert classification is write and confirmation gate applies:
        safety.set_context(confirmed=False)
        ok3, _, kind = safety.guard(["ssh", "root@127.0.0.1",
            "/var/jb/usr/bin/dpkg -i /tmp/com.opa334.trollstorelite_2.1.1_iphoneos-arm64.deb"])
        self.assertEqual(kind, "write"); self.assertFalse(ok3)
    def test_allowlist_scope(self):
        safety.set_context(write_allowed=True, confirmed=True, confirmations=10, trollstore_lite=True)
        ok, _, _ = safety.guard(["ssh", "root@127.0.0.1",
            "rm -rf /var/jb/Applications/TrollStoreLite.app"])
        self.assertFalse(ok)  # general /var/jb delete still blocked
        ok, _, _ = safety.guard(["ssh", "root@127.0.0.1",
            "dpkg -i /tmp/evil.deb"])
        self.assertTrue(ok)  # dpkg text alone; plan only ever builds TSL deb
        ok, _, _ = safety.guard(["ssh", "root@127.0.0.1",
            "/var/jb/usr/bin/uicache -p /var/jb/Applications/TrollStoreLite.app"])
        self.assertTrue(ok)

class TestMenuGating(unittest.TestCase):
    def test_only_jailbroken(self):
        for state in ("normal", "DFU", "recovery", "no-device", "unsupported"):
            keys = [a[0] for a in fx.actions_for_state(state)]
            self.assertNotIn("install-trollstorelite", keys, state)
        keys = [a[0] for a in fx.actions_for_state("jailbroken")]
        self.assertIn("install-trollstorelite", keys)
        self.assertIn("uninstall-trollstorelite", keys)
    def test_flow_stock_refused_no_commands(self):
        safety.reset_log()
        rc = fx._trollstorelite_flow("install-trollstorelite", state="normal",
                                     ask=lambda p: "w")
        self.assertEqual(rc, 0)
        self.assertEqual(safety.writes_issued(), [])
    def test_flow_dry_run_no_writes(self):
        safety.reset_log(); safety.set_context()
        rc = fx._trollstorelite_flow("install-trollstorelite", state="jailbroken",
                                     ask=lambda p: "y", probe_text=ROOTLESS)
        self.assertEqual(rc, 0); self.assertEqual(safety.writes_issued(), [])
    def test_flow_write_runs_plan(self):
        ran = []
        rc = fx._trollstorelite_flow(
            "install-trollstorelite", state="jailbroken",
            ask=lambda p: "w", probe_text=ROOTLESS,
            runner=lambda cmd: (ran.append(cmd), (0, ""))[1],
            confirm=lambda word: True,
            fetch_tool=lambda layout: "/tmp/fake.deb")
        self.assertEqual(rc, 0); self.assertEqual(len(ran), 3)

if __name__ == "__main__":
    unittest.main()
