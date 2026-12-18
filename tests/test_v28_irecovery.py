import hashlib, os, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import downloader, dfu_fix as d, host_platform, safety

MAC = host_platform.detect("Darwin", "x86_64")
WIN = host_platform.detect("Windows", "AMD64")
LIN = host_platform.detect("Linux", "x86_64")

class Bundle(unittest.TestCase):
    def test_files_pinned(self):
        for host, n in ((MAC,10),(LIN,5)):
            files = downloader.bundle_files(host)
            self.assertEqual(len(files), n)
            for rel,url,sha in files:
                self.assertTrue(url.startswith(
                    "https://raw.githubusercontent.com/LukeZGD/"
                    "Legacy-iOS-Kit/"+downloader.LIK_COMMIT+"/bin/"))
                self.assertRegex(sha, r"^[0-9a-f]{64}$")
        self.assertIsNone(downloader.bundle_files(WIN))
    def test_download_verify_and_cache(self):
        # opener serves bytes whose hash we pin by monkeypatching bundle
        payload = {rel: ("data-"+rel).encode()
                   for rel,_,_ in downloader.bundle_files(MAC)}
        orig = downloader.LIK_BUNDLES["macos"]
        downloader.LIK_BUNDLES["macos"] = [
            (rel, hashlib.sha256(payload[rel]).hexdigest())
            for rel,_ in orig]
        try:
            with tempfile.TemporaryDirectory() as td:
                td = Path(td)
                def opener(url):
                    rel = url.split("/bin/macos/",1)[1]
                    return payload[rel]
                got = downloader.ensure_tool(
                    "libimobiledevice", tools_dir=td,
                    confirm=lambda k: True, opener=opener,
                    host=MAC, log=lambda *a: None)
                self.assertEqual(got, td/"irecovery")
                self.assertTrue(os.access(got, os.X_OK))
                self.assertTrue((td/"lib/libirecovery-1.0.5.dylib").exists())
                # cache: opener must not be called
                got2 = downloader.ensure_tool(
                    "libimobiledevice", tools_dir=td,
                    confirm=lambda k: True,
                    opener=lambda u: (_ for _ in ()).throw(AssertionError),
                    host=MAC, log=lambda *a: None)
                self.assertEqual(got2, td/"irecovery")
        finally:
            downloader.LIK_BUNDLES["macos"] = orig
    def test_mismatch_refused_deleted(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            got = downloader.ensure_tool(
                "libimobiledevice", tools_dir=td,
                confirm=lambda k: True, opener=lambda u: b"evil",
                host=MAC, log=lambda *a: None)
            self.assertIsNone(got)
            self.assertFalse((td/"irecovery").exists())
    def test_no_confirm_no_fetch_offline_windows(self):
        with tempfile.TemporaryDirectory() as td:
            for kw in (dict(confirm=lambda k: False),
                       dict(confirm=None), dict(offline=True,
                       confirm=lambda k: True)):
                got = downloader.ensure_tool(
                    "libimobiledevice", tools_dir=Path(td),
                    opener=lambda u: (_ for _ in ()).throw(AssertionError),
                    host=MAC, log=lambda *a: None, **kw)
                self.assertIsNone(got)
            got = downloader.ensure_tool(
                "libimobiledevice", tools_dir=Path(td),
                confirm=lambda k: True, host=WIN, log=lambda *a: None)
            self.assertIsNone(got)

class Parsing(unittest.TestCase):
    def test_query(self):
        q = d.parse_irecovery_query(
            "CPID: 0x8010\nMODE: Recovery\nPRODUCT: iPhone9,1\nECID: 123\n")
        self.assertEqual(q["MODE"], "Recovery")
        self.assertEqual(q["PRODUCT"], "iPhone9,1")
    def test_getenv(self):
        self.assertEqual(d.parse_getenv("false\n", "auto-boot"), "false")
        self.assertEqual(d.parse_getenv("auto-boot: true\n","auto-boot"),"true")
        self.assertEqual(d.parse_getenv("", "boot-args"), "")
        self.assertEqual(d.parse_getenv("error: not found","boot-args"),"")
    def test_safety_kinds(self):
        self.assertEqual(safety.guard(["irecovery","-q"])[2], "read")
        self.assertEqual(safety.guard(
            ["irecovery","-c","getenv auto-boot"])[2], "read")
        for c in (["irecovery","-c","setenv auto-boot true"],
                  ["irecovery","-c","saveenv"], ["irecovery","-n"]):
            ok,_,kind = safety.guard(c)
            self.assertEqual(kind, "write"); self.assertFalse(ok)

if __name__ == "__main__":
    unittest.main()
