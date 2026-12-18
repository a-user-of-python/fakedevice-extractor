import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import devices

class TestIdentifierTable(unittest.TestCase):
    def test_every_entry_sane(self):
        self.assertGreater(len(devices.MODELS), 100)
        for pt, (name, chip) in devices.MODELS.items():
            self.assertIn(chip, devices.KNOWN_CHIPS, pt)
            self.assertTrue(name.strip(), pt)
            self.assertIn(devices.family_of(pt),
                          ("iPhone", "iPad", "iPod", "AppleTV"), pt)
            self.assertRegex(pt, r"^(iPhone|iPad|iPod|AppleTV)\d+,\d+$")
            # Ceiling, when known, must be a plausible display string.
            m = devices.max_ios(pt)
            if m is not None:
                self.assertRegex(m, r"^\d+\.(\d+|x)$", (pt, m))
        # Chip sets only name known chips.
        for s in (devices.CHECKM8_CHIPS, devices.PALERA1N_CHIPS,
                  devices.CHECKRA1N_CHIPS, devices.ARM64E_CHIPS,
                  devices.DOPAMINE_ARM64_CHIPS,
                  devices.DOPAMINE_LONG_CHIPS,
                  devices.DOPAMINE_ARM64E_CHIPS):
            self.assertTrue(s <= devices.KNOWN_CHIPS, s)
        self.assertNotIn("A7", devices.PALERA1N_CHIPS)
        self.assertIn("A7", devices.CHECKRA1N_CHIPS)

    def test_representative_ids(self):
        cases = {
            # A7
            "iPhone6,1": "A7", "iPhone6,2": "A7", "iPad4,1": "A7",
            "iPad4,3": "A7", "iPad4,4": "A7", "iPad4,6": "A7",
            "iPad4,7": "A7", "iPad4,9": "A7",
            # A8/A8X
            "iPhone7,2": "A8", "iPhone7,1": "A8", "iPad5,1": "A8",
            "iPad5,2": "A8", "iPod7,1": "A8", "AppleTV5,3": "A8",
            "iPad5,3": "A8X", "iPad5,4": "A8X",
            # A9/A9X, A10/A10X
            "iPad6,11": "A9", "iPad6,12": "A9", "iPad6,3": "A9X",
            "iPad6,4": "A9X", "iPad6,7": "A9X", "iPad6,8": "A9X",
            "iPad7,5": "A10", "iPad7,6": "A10", "iPod9,1": "A10",
            "iPad7,3": "A10X", "iPad7,4": "A10X", "iPad7,1": "A10X",
            "iPad7,2": "A10X", "AppleTV6,2": "A10X",
            # A12 family + Apple TV
            "iPad11,3": "A12", "iPad11,4": "A12", "iPad11,1": "A12",
            "iPad11,6": "A12", "AppleTV11,1": "A12",
            "iPad8,1": "A12X", "iPad8,4": "A12X", "iPad8,5": "A12X",
            "iPad8,8": "A12X", "iPad8,9": "A12Z", "iPad8,10": "A12Z",
            "iPad8,11": "A12Z", "iPad8,12": "A12Z",
            # A13/A14
            "iPad12,1": "A13", "iPad12,2": "A13",
            "iPad13,18": "A14", "iPad13,19": "A14",
            # M1/M2
            "iPad13,16": "M1", "iPad13,17": "M1", "iPad13,4": "M1",
            "iPad13,7": "M1", "iPad13,8": "M1", "iPad13,11": "M1",
            "iPad14,8": "M2", "iPad14,11": "M2", "iPad14,3": "M2",
            "iPad14,4": "M2", "iPad14,5": "M2", "iPad14,6": "M2",
            # A15 ATV / A16 iPad / M3
            "AppleTV14,1": "A15", "iPad15,7": "A16", "iPad15,8": "A16",
            "iPad15,3": "M3", "iPad15,6": "M3",
            # A17 Pro label fix + mini; A18 Pro label + 16e
            "iPhone16,1": "A17 Pro", "iPhone16,2": "A17 Pro",
            "iPad16,1": "A17 Pro", "iPad16,2": "A17 Pro",
            "iPhone17,1": "A18 Pro", "iPhone17,2": "A18 Pro",
            "iPhone17,3": "A18", "iPhone17,5": "A18",
            # M4 Pro + Air
            "iPad16,3": "M4", "iPad16,6": "M4",
            "iPad16,8": "M4", "iPad16,11": "M4",
        }
        for pt, chip in cases.items():
            self.assertEqual(devices.chip_of(pt), chip, pt)

    def test_max_ios_ceilings(self):
        cases = {
            "iPhone6,1": "12.5", "iPad4,1": "12.5",      # A7
            "iPhone7,2": "12.5", "iPod7,1": "12.5",      # A8 phone/iPod
            "iPad5,1": "15.8", "iPad5,3": "15.8",        # mini4/Air2
            "iPhone8,1": "15.8", "iPhone9,3": "15.8",    # A9/A10 iPhone
            "iPod9,1": "15.8",                           # iPod 7
            "iPad6,11": "16.7", "iPad6,3": "16.7",       # A9/A9X iPad
            "iPhone10,3": "16.7",                        # A11
            "iPad7,5": "17.7", "iPad7,11": "18.7",       # iPad 6 vs 7
            "iPad7,3": "17.7",                           # A10X
            "iPhone11,8": "18.7",                        # A12 iPhone
            "iPad11,6": "26.x", "iPad11,3": "26.x",      # A12 iPad
            "iPad8,1": "26.x", "iPad8,9": "26.x",        # A12X/Z
            "iPhone12,1": "26.x", "iPad12,1": "26.x",    # A13
            "AppleTV5,3": "26.x",                        # ATV HD approx
        }
        for pt, want in cases.items():
            self.assertEqual(devices.max_ios(pt), want, pt)
        self.assertTrue(devices.route("AppleTV5,3", "15.0")
                        ["max_ios_approx"])
        # Still-supported / unknown: no invented ceiling.
        for pt in ("iPhone13,2", "iPhone17,1", "iPad16,3",
                   "AppleTV14,1", "iPhone99,9"):
            self.assertIsNone(devices.max_ios(pt), pt)

class TestRoutingV23(unittest.TestCase):
    def route(self, pt, ver="", build=""):
        return devices.route(pt, ver, build=build)

    def test_ipad_ipod_routes(self):
        cases = [
            ("iPad4,1", "12.5.7", "full", "checkra1n (checkm8)"),
            ("iPad5,3", "15.8.3", "full", "palera1n (checkm8)"),
            ("iPad6,11", "16.7.10", "full", "palera1n (checkm8)"),
            ("iPad7,11", "18.7.1", "full", "palera1n (checkm8)"),
            ("iPod7,1", "12.5.7", "full", "checkra1n (checkm8)"),
            ("iPod9,1", "15.8.3", "full", "palera1n (checkm8)"),
            ("iPad11,6", "26.0.1", "guide", "Dopamine"),   # A12 iPad
            ("iPad8,5", "18.7.1", "guide", "Dopamine"),    # A12X
            ("iPad8,9", "26.0", "guide", "Dopamine"),      # A12Z
            ("iPad12,1", "26.0.1", "guide", "Dopamine"),   # A13 iPad
            ("iPad13,18", "17.3.1", "guide", "Dopamine"),  # A14 iPad 10
            ("iPad15,7", "18.0", "readonly", "none"),      # A16 iPad
            ("iPad15,3", "18.3.1", "readonly", "none"),    # M3
            ("iPad16,8", "18.0", "readonly", "none"),      # M4 Air
        ]
        for pt, ver, level, exploit in cases:
            r = self.route(pt, ver)
            self.assertEqual((r["level"], r["exploit"]),
                             (level, exploit), (pt, ver, r))

    def test_apple_tv_routes(self):
        r = self.route("AppleTV5,3", "15.6")       # A8, tvOS 15+
        self.assertEqual((r["level"], r["exploit"]),
                         ("guide", "palera1n (checkm8)"))
        self.assertIn("no touchscreen", r["explanation"])
        self.assertIn("SSH", r["explanation"])
        self.assertFalse(r["trollstore"])
        r = self.route("AppleTV6,2", "14.7")       # A10X, tvOS 12-14
        self.assertEqual((r["level"], r["exploit"]),
                         ("guide", "checkra1n (checkm8)"))
        self.assertIn("no touchscreen", r["explanation"])
        for pt in ("AppleTV11,1", "AppleTV14,1"):  # A12/A15: readonly
            r = self.route(pt, "17.0")
            self.assertEqual((r["level"], r["exploit"]),
                             ("readonly", "none"), pt)
            self.assertIn("no Dopamine for tvOS", r["explanation"])
            self.assertNotIn("dopamine", r["tools"])
            self.assertFalse(r["trollstore"])

    def test_a12_a13_dopamine_windows(self):
        for pt, ver in [("iPhone11,8", "15.0"), ("iPhone11,8", "18.7.1"),
                        ("iPhone12,1", "26.0.1"), ("iPad11,1", "26.0")]:
            self.assertEqual(self.route(pt, ver)["level"], "guide",
                             (pt, ver))
        # 26.1: release / no build refused, beta build guided.
        r = self.route("iPhone12,1", "26.1")
        self.assertEqual(r["level"], "readonly")
        self.assertIn("beta", r["explanation"])
        r = self.route("iPhone12,1", "26.1", build="23B5xxx beta")
        self.assertEqual((r["level"], r["exploit"]), ("guide", "Dopamine"))
        # Gaps: 19-25 and 26.0.2+ are not Dopamine windows.
        for ver in ("19.0", "25.0", "26.0.2", "26.2"):
            self.assertEqual(self.route("iPhone12,1", ver)["level"],
                             "readonly", ver)

    def test_checkm8_bands_and_caveats(self):
        # Below 12: readonly even on checkm8 hardware.
        r = self.route("iPhone6,1", "10.3.3")
        self.assertEqual((r["level"], r["exploit"]), ("readonly", "none"))
        self.assertIn("below 12.0", r["explanation"])
        # 14.6+ untested flag; 14.5 not flagged.
        r = self.route("iPhone9,3", "14.8.1")
        self.assertTrue(r["untested"])
        self.assertIn("untested", r["explanation"])
        self.assertFalse(self.route("iPhone9,3", "14.5")["untested"])
        # A11 checkra1n BPR/passcode caveat.
        r = self.route("iPhone10,3", "14.8.1")
        self.assertTrue(any("BPR" in w and "passcode" in w
                            for w in r["warnings"]), r)
        # >=15 palera1n carries the Dopamine arm64 alternative note
        # (but not on Apple TV).
        r = self.route("iPhone9,3", "15.8.3")
        self.assertIn("Dopamine (arm64", r["explanation"])
        self.assertNotIn("Dopamine (arm64",
                         self.route("AppleTV5,3", "15.6")["explanation"])
        # A7 never palera1n: 15+ is an impossible combo for it.
        r = self.route("iPhone6,1", "15.0")
        self.assertEqual(r["level"], "readonly")
        self.assertTrue(r["impossible"])

    def test_impossible_and_unknown_version(self):
        cases = [("iPhone6,1", "12.6"), ("iPhone7,2", "15.0"),
                 ("iPhone9,3", "16.0"), ("iPhone10,3", "17.0"),
                 ("iPhone11,8", "26.0"),   # A12 iPhone stops 18.7
                 ("iPhone12,1", "27.0"),   # A13 stops 26.x
                 ("iPod9,1", "16.0"), ("iPad4,4", "15.0")]
        for pt, ver in cases:
            r = self.route(pt, ver)
            self.assertEqual((r["level"], r["exploit"]),
                             ("readonly", "none"), (pt, ver))
            self.assertTrue(r["impossible"], (pt, ver))
            self.assertIn("Impossible combo", r["explanation"])
            self.assertFalse(r["trollstore"])
            self.assertNotIn("palera1n", r["tools"])
            self.assertNotIn("dopamine", r["tools"])
        # At-ceiling patch versions are NOT impossible.
        for pt, ver in [("iPhone6,1", "12.5.7"), ("iPhone9,3", "15.8.5"),
                        ("iPhone10,3", "16.7.12"),
                        ("iPhone12,1", "26.4.1")]:
            self.assertFalse(self.route(pt, ver)["impossible"], (pt, ver))
        # Unknown version: readonly, identify first, no tools driven.
        for ver in ("", None, "unknown"):
            r = self.route("iPhone9,3", ver)
            self.assertEqual(r["level"], "readonly", ver)
            self.assertIn("identify it first", r["explanation"])
            self.assertEqual(r["tools"], ["libimobiledevice"])

    def test_trollstore_builds_and_tools(self):
        # 16.7 only as RC build 20H18.
        self.assertTrue(devices.trollstore_possible(
            "iPhone13,2", "16.7", build="20H18"))
        self.assertFalse(devices.trollstore_possible(
            "iPhone13,2", "16.7", build="20H19"))
        self.assertFalse(devices.trollstore_possible("iPhone13,2", "16.7"))
        # 17.0.0 yes, 17.0.1 no; 16.6.1 yes, 16.6.2/16.7.1 no.
        self.assertTrue(devices.trollstore_possible("iPhone13,2", "17.0.0"))
        self.assertFalse(devices.trollstore_possible("iPhone13,2", "17.0.1"))
        self.assertTrue(devices.trollstore_possible("iPhone13,2", "16.6.1"))
        self.assertFalse(devices.trollstore_possible("iPhone13,2", "16.7.1"))
        # tvOS never.
        self.assertFalse(devices.trollstore_possible("AppleTV11,1", "16.6.1"))
        # Tools include trollstore whenever flagged, incl. readonly.
        r = self.route("iPhone15,4", "16.6.1")  # A16: Dopamine guide
        self.assertTrue(r["trollstore"]); self.assertIn("trollstore", r["tools"])
        r = self.route("iPhone17,3", "17.0.0")  # A18: readonly + TS flag
        self.assertEqual(r["level"], "readonly")
        self.assertTrue(r["trollstore"]); self.assertIn("trollstore", r["tools"])
        r = self.route("iPhone9,3", "15.8.3")   # palera1n + TS tool
        self.assertIn("trollstore", r["tools"])
        r = self.route("iPhone13,2", "16.7", build="20H18")
        self.assertTrue(r["trollstore"]); self.assertIn("trollstore", r["tools"])

class TestDopaminePlan(unittest.TestCase):
    def plan(self, pt, ver="", build=""):
        return devices.dopamine_plan(pt, ver, build=build)

    def test_trollstore_install_method(self):
        for pt, ver, build in [("iPhone13,2", "15.0", ""),
                               ("iPhone13,2", "16.6.1", ""),
                               ("iPhone13,2", "16.7", "20H18"),
                               ("iPhone16,2", "17.0.0", ""),
                               ("iPhone9,3", "15.8.3", "")]:  # arm64 alt
            p = self.plan(pt, ver, build)
            self.assertTrue(p["eligible"], (pt, ver, p))
            self.assertEqual(p["install_method"], "trollstore", (pt, ver))
            self.assertEqual(p["refusals"], [])
            self.assertTrue(any("TrollStore" in s for s in p["steps"]))

    def test_sideload_install_method(self):
        for pt, ver, build in [("iPhone13,2", "17.3.1", ""),
                               ("iPhone11,8", "18.7.1", ""),
                               ("iPhone12,1", "26.0.1", ""),
                               ("iPhone12,1", "26.1", "23B5xxx beta"),
                               ("iPad11,6", "18.0", "")]:
            p = self.plan(pt, ver, build)
            self.assertTrue(p["eligible"], (pt, ver, p))
            self.assertEqual(p["install_method"], "sideload", (pt, ver))
            self.assertTrue(any("7-day" in s for s in p["steps"]),
                            (pt, ver, p["steps"]))

    def test_refusals(self):
        cases = [
            ("iPhone99,9", "16.0", ""),        # unknown device
            ("iPhone13,2", "", ""),            # unknown version
            ("iPhone6,1", "12.5.7", ""),       # A7
            ("AppleTV11,1", "16.6.1", ""),     # tvOS
            ("AppleTV5,3", "15.6", ""),        # tvOS checkm8
            ("iPhone17,1", "18.0", ""),        # A18 Pro
            ("iPhone17,5", "18.3.1", ""),      # 16e A18
            ("iPad15,3", "18.3.1", ""),        # M3
            ("iPad16,3", "17.5", ""),          # M4
            ("iPhone13,2", "14.8.1", ""),      # below 15 floor
            ("iPhone13,2", "17.4", ""),        # above arm64e window
            ("iPhone12,1", "26.1", ""),        # 26.1 release
            ("iPhone12,1", "26.0.2", ""),      # gap
            ("iPhone11,8", "26.0", ""),        # impossible (A12 iPhone)
            ("iPhone9,3", "16.0", ""),         # impossible (A10 iPhone)
        ]
        for pt, ver, build in cases:
            p = self.plan(pt, ver, build)
            self.assertFalse(p["eligible"], (pt, ver, p))
            self.assertIsNone(p["install_method"], (pt, ver))
            self.assertEqual(p["steps"], [], (pt, ver))
            self.assertTrue(p["refusals"], (pt, ver))

    def test_plan_is_pure_and_consistent_with_route(self):
        p1 = self.plan("iPhone12,1", "26.0.1")
        p2 = self.plan("iPhone12,1", "26.0.1")
        self.assertEqual(p1, p2)
        # Non-checkm8 guide routes are exactly the eligible plans.
        for pt, ver in [("iPhone11,8", "18.7.1"), ("iPhone13,2", "18.0"),
                        ("iPad8,9", "26.0"), ("iPad16,3", "18.0")]:
            r = devices.route(pt, ver)
            self.assertEqual(r["level"] == "guide",
                             self.plan(pt, ver)["eligible"], (pt, ver))

class TestMatrixLines(unittest.TestCase):
    def test_device_neutral_matrix(self):
        text = "\n".join(devices.matrix_lines())
        for needle in ("iPhone/iPad/iPod", "Apple TV", "checkra1n",
                       "palera1n", "Dopamine", "TrollStore", "20H18",
                       "READ-ONLY", "identify first", "approx",
                       "no touchscreen"):
            self.assertIn(needle, text)

if __name__ == "__main__":
    unittest.main()
