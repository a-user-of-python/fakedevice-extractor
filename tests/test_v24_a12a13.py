"""v2.4 A12/A13 all-tools audit tests: tool matrix fixtures,
checkm8-only refusals, Dopamine update checker, rootless paths,
ElleKit probe, hide guidance, menu gating and flow routing."""
import io
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import a12a13
import fakedevice_extractor as fx
import safety

XR = "iPhone11,8"    # iPhone XR, A12
IP11 = "iPhone12,1"  # iPhone 11, A13

CHECKM8_ONLY = ("install-palera1n", "checkra1n-install",
                "palera1n-native", "verbose-boot",
                "palera1n-safe-mode", "pongo-shell", "pongo-full",
                "demote", "dfu-helper", "custom-boot-args",
                "rescue-ramdisk", "tethered-older-ios", "force-revert")

def status_map(pt, ver, build="", jailbroken=None):
    return {e["key"]: e for e in
            a12a13.tool_matrix(pt, ver, build, jailbroken)}

class TestMatrixCoverage(unittest.TestCase):
    def test_every_menu_action_catalogued(self):
        catalog = set(a12a13.CATALOG_KEYS)
        for key, _label, _states, _write in fx.ACTIONS:
            self.assertIn(key, catalog, key)
        self.assertEqual(len(catalog), len(a12a13.CATALOG_KEYS))

    def test_statuses_and_reasons_always_present(self):
        for pt, ver in ((XR, "17.3.1"), (XR, "18.7.2"),
                        (IP11, "15.8.3"), (IP11, "26.0.1"),
                        (IP11, "26.1"), ("iPhone9,3", "15.8.3")):
            for e in a12a13.tool_matrix(pt, ver):
                self.assertIn(e["status"],
                              ("works", "guide", "refused"), e)
                self.assertTrue(e["reason"].strip(), e)
                self.assertTrue(e["label"].strip(), e)

    def test_format_matrix_groups(self):
        text = "\n".join(a12a13.format_matrix(IP11, "26.0.1"))
        for token in ("WORKS", "GUIDE", "REFUSED", "iPhone 11",
                      "26.0.1", "install-palera1n", "checkm8"):
            self.assertIn(token, text)

class TestMatrixFixtures(unittest.TestCase):
    def test_xr_ios17_works_guide_refused(self):
        m = status_map(XR, "17.3.1")
        for key in ("check", "fs", "fs-write", "deb-install",
                    "presets", "ssh-terminal", "tweak-backup",
                    "packages", "battery", "storage", "ellekit-check",
                    "sileo-procursus", "install-trollstorelite",
                    "rootless-paths", "a12a13-matrix", "ipsw",
                    "downgrade-check", "reboot", "shutdown"):
            self.assertEqual(m[key]["status"], "works", key)
        for key in ("install-dopamine", "remove-jailbreak",
                    "dopamine-update", "jailbreak-hide",
                    "bootloop-fixer", "apfs-manager", "nvram",
                    "enter-recovery", "exit-recovery", "save-blobs",
                    "diagnose", "drivers", "bootmon"):
            self.assertEqual(m[key]["status"], "guide", key)
        # 17.3.1 is outside the TrollStore window.
        self.assertEqual(m["trollstore"]["status"], "refused")
        self.assertIn("16.6.1", m["trollstore"]["reason"])

    def test_xr_ios18_and_trollstore_windows(self):
        self.assertEqual(status_map(XR, "18.7.1")
                         ["install-dopamine"]["status"], "guide")
        self.assertEqual(status_map(XR, "16.6.1")
                         ["trollstore"]["status"], "guide")
        self.assertEqual(status_map(XR, "17.0")
                         ["trollstore"]["status"], "guide")
        self.assertEqual(status_map(XR, "16.7", build="20H18")
                         ["trollstore"]["status"], "guide")
        self.assertEqual(status_map(XR, "16.7")
                         ["trollstore"]["status"], "refused")

    def test_iphone11_ios15_and_26(self):
        m = status_map(IP11, "15.8.3")
        self.assertEqual(m["install-dopamine"]["status"], "guide")
        self.assertEqual(m["trollstore"]["status"], "guide")
        self.assertEqual(m["fs"]["status"], "works")
        m = status_map(IP11, "26.0.1")
        self.assertEqual(m["install-dopamine"]["status"], "guide")
        self.assertEqual(m["trollstore"]["status"], "refused")
        self.assertEqual(m["ellekit-check"]["status"], "works")

    def test_checkm8_only_refused_with_reason_everywhere(self):
        for pt, ver in ((XR, "15.8.3"), (XR, "17.3.1"),
                        (XR, "18.7.1"), (IP11, "15.8.3"),
                        (IP11, "26.0.1")):
            m = status_map(pt, ver)
            for key in CHECKM8_ONLY:
                self.assertEqual(m[key]["status"], "refused",
                                 (pt, ver, key))
                self.assertIn("checkm8", m[key]["reason"].lower(),
                              (pt, ver, key))

    def test_unsupported_ios_refuses_jailbreak_tools_only(self):
        for pt, ver in ((XR, "18.7.2"), (IP11, "26.1"),
                        (IP11, "26.2")):
            m = status_map(pt, ver)
            self.assertEqual(m["install-dopamine"]["status"],
                             "refused", (pt, ver))
            for key in ("fs", "fs-write", "deb-install", "presets",
                        "ellekit-check", "install-trollstorelite",
                        "bootloop-fixer", "jailbreak-hide"):
                self.assertEqual(m[key]["status"], "refused",
                                 (pt, ver, key))
            # Read-only / host-side tools still work.
            for key in ("check", "device-matrix", "a12a13-matrix",
                        "ipsw", "downgrade-check", "export-logs",
                        "rootless-paths", "firmware-extract"):
                self.assertEqual(m[key]["status"], "works",
                                 (pt, ver, key))
            self.assertEqual(m["enter-recovery"]["status"], "guide")

    def test_verified_jailbreak_reenables_ssh_tools(self):
        m = status_map(IP11, "26.1", jailbroken=True)
        self.assertEqual(m["fs"]["status"], "works")
        self.assertIn("verified", m["fs"]["reason"])

    def test_non_a12a13_matrix_does_not_apply(self):
        for e in a12a13.tool_matrix("iPhone9,3", "15.8.3"):
            self.assertEqual(e["status"], "refused")
            self.assertIn("not A12/A13", e["reason"])
        self.assertTrue(a12a13.is_a12_a13(XR))
        self.assertTrue(a12a13.is_a12_a13("iPad8,1"))   # A12X
        self.assertTrue(a12a13.is_a12_a13("iPad12,1"))  # A13
        self.assertFalse(a12a13.is_a12_a13("iPhone10,3"))  # A11

    def test_deb_and_apfs_and_nvram_wording(self):
        m = status_map(IP11, "17.3.1")
        self.assertIn("iphoneos-arm64", m["deb-install"]["reason"])
        self.assertIn("hard-refused", m["apfs-manager"]["reason"])
        self.assertIn("auto-boot", m["nvram"]["reason"])
        self.assertIn("custom boot-args is refused",
                      m["nvram"]["reason"])
        self.assertIn("Dopamine", m["bootloop-fixer"]["reason"])
        self.assertIn("/var/jb", m["fs-write"]["reason"])

RELEASE = {
    "tag_name": "2.4.5",
    "published_at": "2026-01-01T00:00:00Z",
    "assets": [
        {"name": "Dopamine.tipa",
         "browser_download_url":
             "https://github.com/opa334/Dopamine/releases/download/"
             "2.4.5/Dopamine.tipa"},
        {"name": "Dopamine.ipa",
         "browser_download_url":
             "https://github.com/opa334/Dopamine/releases/download/"
             "2.4.5/Dopamine.ipa",
         "digest": "sha256:" + "a" * 64},
    ],
}

class TestDopamineUpdate(unittest.TestCase):
    def test_parse_release_and_installed(self):
        rel = a12a13.parse_github_release(RELEASE)
        self.assertEqual(rel["version"], "2.4.5")
        self.assertEqual(rel["asset"], "Dopamine.ipa")
        self.assertEqual(rel["sha256"], "a" * 64)
        self.assertIsNone(a12a13.parse_github_release({"x": 1}))
        self.assertIsNone(a12a13.parse_github_release(None))
        self.assertEqual(a12a13.parse_installed_dopamine(
            "FDE_DOPAMINE_PKG=2.4.4\n"), "2.4.4")
        self.assertEqual(a12a13.parse_installed_dopamine(
            "ii  com.opa334.dopamine  2.4.4  iphoneos-arm64  x"),
            "2.4.4")
        self.assertEqual(a12a13.parse_installed_dopamine(
            "Dopamine version: 2.3"), "2.3")
        self.assertEqual(a12a13.parse_installed_dopamine(
            "nothing useful"), "")
        self.assertTrue(a12a13.dopamine_app_present(
            "FDE_DOPAMINE_APP=/var/containers/Bundle/Application/"
            "X/Dopamine.app"))
        self.assertFalse(a12a13.dopamine_app_present(
            "FDE_DOPAMINE_APP=\n"))

    def test_compare_versions(self):
        self.assertEqual(a12a13.compare_versions("2.4.4", "2.4.5"),
                         "update-available")
        self.assertEqual(a12a13.compare_versions("2.4.5", "v2.4.5"),
                         "up-to-date")
        self.assertEqual(a12a13.compare_versions("2.5", "2.4.5"),
                         "installed-newer")
        self.assertEqual(a12a13.compare_versions("", "2.4.5"),
                         "unknown")

    def test_update_available_offers_digest_download(self):
        r = a12a13.check_dopamine_update(
            "2.4.4", fetch_json=lambda url: RELEASE)
        self.assertEqual(r["status"], "update-available")
        self.assertTrue(r["download_offered"])
        self.assertTrue(any("TrollStore" in g for g in r["guidance"]))

    def test_no_digest_no_download_offer(self):
        rel = {"tag_name": "2.4.5", "assets": [
            {"name": "Dopamine.ipa",
             "browser_download_url":
                 "https://github.com/opa334/Dopamine/releases/"
                 "download/2.4.5/Dopamine.ipa"}]}
        r = a12a13.check_dopamine_update(
            "2.4.4", fetch_json=lambda url: rel)
        self.assertEqual(r["status"], "update-available")
        self.assertFalse(r["download_offered"])

    def test_offline_is_unknown_never_faked(self):
        def boom(url):
            raise OSError("offline")
        r = a12a13.check_dopamine_update("2.4.4", fetch_json=boom)
        self.assertEqual(r["status"], "unknown")
        self.assertFalse(r["download_offered"])
        self.assertTrue(any("UNKNOWN" in g for g in r["guidance"]))

    def test_installed_unknown_and_newer(self):
        r = a12a13.check_dopamine_update(
            "", fetch_json=lambda url: RELEASE)
        self.assertEqual(r["status"], "installed-unknown")
        r = a12a13.check_dopamine_update(
            "9.9", fetch_json=lambda url: RELEASE)
        self.assertEqual(r["status"], "installed-newer")
        self.assertFalse(r["download_offered"])

class TestRootlessPaths(unittest.TestCase):
    def test_translate(self):
        cases = {
            "/usr/bin/dpkg": "/var/jb/usr/bin/dpkg",
            "/Library/MobileSubstrate/DynamicLibraries":
                "/var/jb/Library/MobileSubstrate/DynamicLibraries",
            "/Applications/Sileo.app": "/var/jb/Applications/Sileo.app",
            "/etc/apt": "/var/jb/etc/apt",
            "/var/jb/usr/bin/apt": "/var/jb/usr/bin/apt",
            "/var/mobile/Documents": "/var/mobile/Documents",
            "/System/Library": "/System/Library",
        }
        for src, want in cases.items():
            ok, got, note = a12a13.translate_path(src)
            self.assertTrue(ok, src)
            self.assertEqual(got, want, src)
            self.assertTrue(note)
        ok, got, note = a12a13.translate_path(
            "/var/mobile/Library/Preferences/com.x.plist")
        self.assertEqual(got, "/var/jb/var/mobile/Library/"
                              "Preferences/com.x.plist")
        self.assertIn("app", note)

    def test_translate_refuses_junk(self):
        for bad in ("", "relative/path", "/usr/../etc",
                    "/usr/bin/x; rm -rf /", "/a//b"):
            ok, _got, note = a12a13.translate_path(bad)
            self.assertFalse(ok, bad)
            self.assertIn("REFUSED", note)

    def test_rootful_reverse_and_common(self):
        ok, got, _n = a12a13.rootful_path("/var/jb/usr/bin/dpkg")
        self.assertTrue(ok)
        self.assertEqual(got, "/usr/bin/dpkg")
        pairs = dict(a12a13.common_paths())
        self.assertEqual(pairs["/usr/bin/dpkg"],
                         "/var/jb/usr/bin/dpkg")
        text = "\n".join(a12a13.rootless_explanation())
        self.assertIn("iphoneos-arm64", text)
        self.assertIn("/var/jb", text)

    def test_symlink_probe_parse(self):
        probe = a12a13.parse_symlink_probe(
            "FDE_VARJB_TARGET=/private/preboot/ABC/jb\n"
            "lrwxr-xr-x 1 root wheel 22 /var/jb -> "
            "/private/preboot/ABC/jb\n"
            "-rwxr-xr-x 1 root wheel 99 /var/jb/usr/bin/dpkg\n"
            "drwxr-xr-x 3 root wheel 96 "
            "/var/jb/Applications/Sileo.app\n")
        self.assertTrue(probe["var_jb_present"])
        self.assertTrue(probe["is_symlink"])
        self.assertTrue(probe["target_in_preboot"])
        self.assertTrue(probe["dpkg_present"])
        self.assertTrue(probe["sileo_present"])
        gone = a12a13.parse_symlink_probe(
            "FDE_VARJB_TARGET=\nls: /var/jb: No such file or "
            "directory\n")
        self.assertFalse(gone["var_jb_present"])
        self.assertIn("not currently jailbroken",
                      "\n".join(a12a13.symlink_report(gone)))

class TestElleKit(unittest.TestCase):
    OK_TEXT = (
        "ii  ellekit  1.1.2  iphoneos-arm64  tweak injection\n"
        "ii  mobilesubstrate  0.9  iphoneos-arm64  compat\n"
        "-rwxr-xr-x 1 root wheel 99 /var/jb/usr/lib/ellekit.dylib\n"
        "-rw-r--r-- 1 root wheel 10 SnowBoard.dylib\n"
        "mobile 123 jbserver\n")
    def test_ok(self):
        info = a12a13.parse_ellekit(self.OK_TEXT)
        self.assertEqual(info["status"], "ok")
        self.assertEqual(info["ellekit_version"], "1.1.2")
        self.assertTrue(info["ellekit_dylib"])
        self.assertTrue(info["substrate_compat"])
        self.assertEqual(info["tweak_dylibs"], ["SnowBoard.dylib"])
        self.assertIn("ok", "\n".join(a12a13.ellekit_report(info)))

    def test_conflict_missing_unknown(self):
        conflict = a12a13.parse_ellekit(
            self.OK_TEXT +
            "ii  substitute  2.3  iphoneos-arm64  injector\n")
        self.assertEqual(conflict["status"], "conflict")
        self.assertIn("substitute",
                      conflict["conflicting_injectors"])
        missing = a12a13.parse_ellekit(
            "ls: /var/jb/usr/lib/ellekit.dylib: No such file or "
            "directory\n")
        self.assertEqual(missing["status"], "missing")
        self.assertEqual(a12a13.parse_ellekit("")["status"],
                         "unknown")

class TestHideAndProcursus(unittest.TestCase):
    def test_guidance_limits_and_sources(self):
        text = "\n".join(a12a13.hide_guidance())
        for token in ("Choicy", "Shadow", "Havoc",
                      "github.com/jjolano/shadow",
                      "CANNOT be guaranteed", "semi-untethered"):
            self.assertIn(token, text)

    def test_hide_plan_preset_style_and_safety(self):
        ok, why, plan = a12a13.hide_plan("choicy")
        self.assertTrue(ok)
        self.assertIn("com.opa334.choicy", plan[1][-1])
        self.assertTrue(plan[1][-1].startswith("/var/jb/usr/bin/apt"))
        for cmd in plan:
            safety.set_context(write_allowed=True, confirmed=True,
                               preset=True)
            allowed, _reason, _kind = safety.guard(cmd)
            self.assertTrue(allowed, cmd)
        safety.set_context()
        self.assertFalse(a12a13.hide_plan("nope")[0])

    def test_procursus_plans(self):
        self.assertTrue(a12a13.procursus_plan("update")[0])
        self.assertTrue(a12a13.procursus_plan("outdated")[0])
        ok, why, plan = a12a13.procursus_plan("upgrade")
        self.assertFalse(ok)
        self.assertIn("Sileo", why)
        self.assertEqual(plan, [])
        self.assertIn("iphoneos-arm64",
                      "\n".join(a12a13.procursus_guidance()))

class TestMenuGatingAndFlows(unittest.TestCase):
    def test_new_actions_state_gating(self):
        jb = [a[0] for a in fx.actions_for_state("jailbroken")]
        for key in ("a12a13-matrix", "dopamine-update",
                    "rootless-paths", "ellekit-check",
                    "jailbreak-hide", "sileo-procursus"):
            self.assertIn(key, jb)
        normal = [a[0] for a in fx.actions_for_state("normal")]
        self.assertIn("a12a13-matrix", normal)
        self.assertNotIn("ellekit-check", normal)
        self.assertNotIn("sileo-procursus", normal)
        unsup = [a[0] for a in fx.actions_for_state("unsupported")]
        self.assertIn("a12a13-matrix", unsup)
        self.assertIn("dopamine-update", unsup)
        nodev = [a[0] for a in fx.actions_for_state("no-device")]
        self.assertIn("a12a13-matrix", nodev)
        self.assertEqual(fx.VERSION, "2.8")
        self.assertIn("v2.8", "\n".join(fx.render_menu("normal")))

    def test_matrix_flow_selected_device(self):
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            rc = fx._a12a13_flow(
                "a12a13-matrix", state="no-device",
                ask=lambda p: (_ for _ in ()).throw(
                    AssertionError("should not ask")),
                info={"ProductType": IP11,
                      "ProductVersion": "26.0.1"})
        self.assertEqual(rc, 0)
        self.assertIn("REFUSED", out.getvalue())
        self.assertIn("force-revert", out.getvalue())

    def test_rootless_and_ellekit_flows(self):
        answers = iter(["/usr/bin/dpkg"])
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            rc = fx._a12a13_flow(
                "rootless-paths", state="jailbroken",
                ask=lambda p: next(answers),
                probe_text="FDE_VARJB_TARGET=/private/preboot/A/jb\n"
                           "/var/jb/usr/bin/dpkg\nSileo.app\n")
        self.assertEqual(rc, 0)
        self.assertIn("/var/jb/usr/bin/dpkg", out.getvalue())
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            rc = fx._a12a13_flow(
                "ellekit-check", state="jailbroken",
                ask=lambda p: "",
                probe_text=TestElleKit.OK_TEXT)
        self.assertEqual(rc, 0)
        self.assertIn("ElleKit status: ok", out.getvalue())

    def test_dopamine_update_flow_preview_no_download(self):
        answers = iter(["y"])  # preview only
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            rc = fx._a12a13_flow(
                "dopamine-update", state="jailbroken",
                ask=lambda p: next(answers),
                probe_text="FDE_DOPAMINE_PKG=2.4.4\n",
                fetch_json=lambda url: RELEASE,
                fetch_tool=lambda: (_ for _ in ()).throw(
                    AssertionError("preview must not download")))
        self.assertEqual(rc, 0)
        self.assertIn("update-available", out.getvalue())
        self.assertIn("[dry-run]", out.getvalue())

    def test_hide_flow_guidance_only_by_default(self):
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            rc = fx._a12a13_flow(
                "jailbreak-hide", state="jailbroken",
                ask=lambda p: "")
        self.assertEqual(rc, 0)
        self.assertIn("Nothing installed", out.getvalue())
        self.assertIn("CANNOT be guaranteed", out.getvalue())

    def test_palera1n_native_refused_on_a13(self):
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            rc = fx._v22_flow(
                "palera1n-native", state="DFU",
                ask=lambda p: (_ for _ in ()).throw(
                    AssertionError("must refuse before asking")),
                info={"ProductType": IP11,
                      "ProductVersion": "17.3.1"})
        self.assertEqual(rc, 1)
        self.assertIn("REFUSED", out.getvalue())
        self.assertIn("checkm8", out.getvalue())

    def test_deb_install_forces_rootless_on_a12(self):
        answers = iter(["/tmp/com.example.tweak_1.0_iphoneos-arm.deb",
                        "y"])
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            rc = fx._v22_flow(
                "deb-install", state="jailbroken",
                ask=lambda p: next(answers),
                info={"ProductType": XR, "ProductVersion": "17.3.1"})
        self.assertEqual(rc, 1)  # rootful arch refused
        self.assertIn("forced to", out.getvalue())
        self.assertIn("iphoneos-arm64", out.getvalue())

    def test_bootloop_guidance_is_dopamine_on_a13(self):
        out = io.StringIO()
        with mock.patch.object(fx.d, "start_iproxy",
                               return_value=None), \
             mock.patch("sys.stdout", out):
            rc = fx._v22_flow(
                "bootloop-fixer", state="jailbroken",
                ask=lambda p: "",
                info={"ProductType": IP11,
                      "ProductVersion": "17.3.1"})
        self.assertEqual(rc, 0)
        self.assertIn("Dopamine", out.getvalue())
        self.assertNotIn("Step 1: safe-mode boot (palera1n",
                         out.getvalue())

    def test_install_palera1n_and_diagnose_gates(self):
        old = dict(fx._LAST_INFO)
        fx._LAST_INFO = {"ProductType": XR,
                         "ProductVersion": "17.3.1"}
        try:
            out = io.StringIO()
            with mock.patch("sys.stdout", out):
                rc = fx.run_action(
                    "install-palera1n", state="DFU",
                    ask=lambda p: (_ for _ in ()).throw(
                        AssertionError("must refuse before asking")))
            self.assertEqual(rc, 1)
            self.assertIn("install-dopamine", out.getvalue())
            out = io.StringIO()
            with mock.patch("sys.stdout", out):
                rc = fx.run_action("diagnose", state="normal",
                                   ask=lambda p: "y")
            self.assertEqual(rc, 1)
            self.assertIn("REFUSED", out.getvalue())
            # Enter-recovery preview routes away from palera1n.
            out = io.StringIO()
            with mock.patch("sys.stdout", out):
                rc = fx.run_action("enter-recovery", state="normal",
                                   ask=lambda p: "y")
            self.assertEqual(rc, 0)
            self.assertIn("not used", out.getvalue())
            self.assertIn("A12/A13", out.getvalue())
        finally:
            fx._LAST_INFO = old

    def test_cli_selected_matrix(self):
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            rc = fx.main(["a12a13-matrix", "--state", "no-device",
                          "--product-type", IP11,
                          "--ios-version", "26.0.1"])
        self.assertEqual(rc, 0)
        self.assertIn("A12/A13 TOOL MATRIX", out.getvalue())
        self.assertIn("FakeDevice Extractor v2.8", out.getvalue())

if __name__ == "__main__":
    unittest.main()
