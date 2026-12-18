import hashlib, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import devices, downloader

class TestMatrix(unittest.TestCase):
    def test_routes(self):
        cases = [
            ("iPhone9,3", "15.8.3", "full", "palera1n (checkm8)"),
            ("iPhone10,3", "16.7.10", "full", "palera1n (checkm8)"),
            ("iPhone9,3", "14.8.1", "full", "checkra1n (checkm8)"),
            ("iPhone11,8", "18.7.1", "guide", "Dopamine"),
            ("iPhone12,1", "26.0.1", "guide", "Dopamine"),
            ("iPhone13,2", "17.3.1", "guide", "Dopamine"),
            ("iPhone16,2", "17.0", "guide", "Dopamine"),
            ("iPhone16,2", "27.0.1", "readonly", "none"),
            ("iPhone15,4", "18.0", "readonly", "none"),
            ("iPad13,4", "17.3.1", "guide", "Dopamine"),
            ("iPad16,3", "18.0", "readonly", "none"),
            ("iPhone99,9", "17.0", "unknown", "none"),
        ]
        for pt, ver, level, exploit in cases:
            r = devices.route(pt, ver)
            self.assertEqual((r["level"], r["exploit"]), (level, exploit), (pt, ver))
    def test_trollstore_flag(self):
        self.assertTrue(devices.route("iPhone13,2", "16.6.1")["trollstore"])
        self.assertTrue(devices.route("iPhone13,2", "17.0")["trollstore"])
        self.assertFalse(devices.route("iPhone13,2", "17.0.1")["trollstore"])
    def test_unsupported_explanation_honest(self):
        r = devices.route("iPhone16,2", "27.0.1")
        self.assertIn("No public jailbreak", r["explanation"])
        self.assertNotIn("palera1n", r["tools"])

class TestDownloader(unittest.TestCase):
    def test_pinned_official_urls(self):
        for key in ("palera1n", "checkra1n"):
            name, url, sha = downloader.resolve(key, arch="x86_64")
            self.assertTrue(downloader._host_ok(url), url)
            self.assertEqual(len(sha), 64)
    def test_cache_hit_no_network(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            name, url, sha = downloader.resolve("palera1n", arch="x86_64")
            # fixture: override catalog hash to fixture content
            data = b"fixture-binary"
            real = downloader.CATALOG["palera1n"]["pinned"]["x86_64"]
            downloader.CATALOG["palera1n"]["pinned"]["x86_64"] = (
                name, url, hashlib.sha256(data).hexdigest())
            try:
                (td / name).write_bytes(data)
                def boom(u): raise AssertionError("network called")
                got = downloader.ensure_tool(
                    "palera1n", tools_dir=td, opener=boom, arch="x86_64",
                    confirm=lambda k: True, log=lambda m: None)
                self.assertEqual(got, td / name)
            finally:
                downloader.CATALOG["palera1n"]["pinned"]["x86_64"] = real
    def test_hash_mismatch_refused_deleted(self):
        with tempfile.TemporaryDirectory() as td:
            got = downloader.ensure_tool(
                "palera1n", tools_dir=Path(td), arch="x86_64",
                opener=lambda u: b"tampered", confirm=lambda k: True,
                log=lambda m: None)
            self.assertIsNone(got)
            self.assertEqual(list(Path(td).glob("*")), [])
    def test_confirm_no_no_fetch(self):
        with tempfile.TemporaryDirectory() as td:
            def boom(u): raise AssertionError("fetched despite no")
            got = downloader.ensure_tool(
                "palera1n", tools_dir=Path(td), arch="x86_64",
                opener=boom, confirm=lambda k: False, log=lambda m: None)
            self.assertIsNone(got)
    def test_offline_no_cache(self):
        with tempfile.TemporaryDirectory() as td:
            self.assertIsNone(downloader.ensure_tool(
                "dopamine", tools_dir=Path(td), offline=True,
                log=lambda m: None))
    def test_api_digest_required(self):
        fake = lambda u: {"assets": [{"name": "Dopamine.ipa",
            "browser_download_url": "https://github.com/x/Dopamine.ipa"}]}
        name, reason, sha = downloader.resolve("dopamine", fetch_json=fake)
        self.assertIsNone(name)
        self.assertIn("refusing", reason)
    def test_api_asset_with_digest_downloads(self):
        data = b"ipa-bytes"
        sha = hashlib.sha256(data).hexdigest()
        fake = lambda u: {"assets": [{"name": "Dopamine.ipa",
            "digest": "sha256:" + sha,
            "browser_download_url": "https://github.com/x/Dopamine.ipa"}]}
        with tempfile.TemporaryDirectory() as td:
            got = downloader.ensure_tool(
                "dopamine", tools_dir=Path(td), fetch_json=fake,
                opener=lambda u: data, confirm=lambda k: True,
                log=lambda m: None)
            self.assertEqual(got.read_bytes(), data)
            # second run: cache, no network
            got2 = downloader.ensure_tool(
                "dopamine", tools_dir=Path(td), offline=True,
                opener=lambda u: (_ for _ in ()).throw(AssertionError()),
                log=lambda m: None)
            self.assertEqual(got2, got)
    def test_libimobiledevice_bundle_resolves(self):
        import host_platform
        name, url, sha = downloader.resolve(
            "libimobiledevice",
            host=host_platform.detect("Darwin", "x86_64"))
        self.assertEqual(name, "irecovery")
        self.assertIn("LukeZGD/Legacy-iOS-Kit", url)
        self.assertEqual(len(sha), 64)

if __name__ == "__main__":
    unittest.main()
