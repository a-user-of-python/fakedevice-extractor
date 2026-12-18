"""v2.5 host-platform tests: macOS arm64/x86_64, Windows x86_64/x86
mocked routing, refusals, downloader asset selection, .exe safety."""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import downloader
import dfu_fix as d
import fakedevice_extractor as fx
import host_platform as hp
import safety

MAC_ARM = hp.detect("Darwin", "arm64")
MAC_INTEL = hp.detect("Darwin", "x86_64")
WIN64 = hp.detect("Windows", "AMD64")
WIN32 = hp.detect("Windows", "x86")


class DetectTests(unittest.TestCase):
    def test_labels(self):
        self.assertIn("Apple Silicon", MAC_ARM["label"])
        self.assertIn("Intel", MAC_INTEL["label"])
        self.assertEqual(WIN64["arch"], "x86_64")
        self.assertEqual(WIN64["exe_suffix"], ".exe")
        self.assertIn("32-bit", WIN32["label"])
        self.assertTrue(any("32-bit" in n for n in WIN32["notes"]))

    def test_arch_aliases(self):
        self.assertEqual(hp.normalize_arch("AMD64"), "x86_64")
        self.assertEqual(hp.normalize_arch("aarch64"), "arm64")
        self.assertEqual(hp.normalize_arch("i686"), "x86")

    def test_tool_candidates(self):
        self.assertEqual(hp.tool_candidates("iproxy", WIN64),
                         ["iproxy.exe", "iproxy"])
        self.assertEqual(hp.tool_candidates("iproxy", MAC_ARM), ["iproxy"])


class RefusalTests(unittest.TestCase):
    def test_checkm8_refused_on_windows_only(self):
        for action in hp.CHECKM8_ONLY_ACTIONS:
            self.assertIn("REFUSED on Windows",
                          hp.checkm8_refusal(action, WIN64))
            self.assertIsNone(hp.checkm8_refusal(action, MAC_ARM))
            self.assertIsNone(hp.checkm8_refusal(action, MAC_INTEL))
        # SSH-based tools are never host-refused.
        for action in ("fs-write", "deb-install", "install-dopamine",
                       "install-trollstorelite", "check"):
            self.assertIsNone(hp.checkm8_refusal(action, WIN64))

    def test_run_action_windows_gate(self):
        with mock.patch.object(hp, "detect", return_value=WIN64):
            # fx imported host_platform module; patch through it.
            with mock.patch.object(fx.host_platform, "detect",
                                   return_value=WIN64):
                rc = fx.run_action("install-palera1n", state="DFU",
                                   ask=lambda p="": "0")
        self.assertEqual(rc, 2)

    def test_matrix_statuses(self):
        win = {t: s for t, s, _ in hp.matrix(WIN64)}
        mac = {t: s for t, s, _ in hp.matrix(MAC_ARM)}
        self.assertEqual(win["palera1n jailbreak (checkm8 A8-A11)"],
                         "refused")
        self.assertEqual(mac["palera1n jailbreak (checkm8 A8-A11)"],
                         "works")
        self.assertTrue(any("Rosetta" in n
                            for _, _, n in hp.matrix(MAC_ARM)))
        text = "\n".join(hp.render_matrix(WIN64))
        self.assertIn("AltServer", text)
        self.assertIn("no official prebuilt", text)


class DownloaderPlatformTests(unittest.TestCase):
    def test_palera1n_asset_per_mac_arch(self):
        name, url, sha = downloader.resolve("palera1n", arch="arm64",
                                            host=MAC_ARM)
        self.assertEqual(name, "palera1n-macos-arm64")
        name, url, sha = downloader.resolve("palera1n", arch="AMD64",
                                            host=MAC_INTEL)
        self.assertEqual(name, "palera1n-macos-x86_64")

    def test_no_windows_checkm8_download(self):
        for key in ("palera1n", "checkra1n"):
            name, why, sha = downloader.resolve(key, arch="x86_64",
                                                host=WIN64)
            self.assertIsNone(name)
            self.assertIn("no official Windows build", why)
        # Dopamine IPA still downloadable on Windows (sideload guide).
        name, why, sha = downloader.resolve(
            "dopamine", host=WIN64,
            fetch_json=lambda u: {"tag_name": "2.0", "assets": [{
                "name": "Dopamine.ipa",
                "browser_download_url":
                    "https://github.com/opa334/Dopamine/releases/"
                    "download/2.0/Dopamine.ipa",
                "digest": "sha256:" + "a" * 64, "size": 1}]})
        self.assertEqual(name, "Dopamine.ipa")

    def test_ensure_tool_windows_refusal_no_network(self):
        logs = []
        with tempfile.TemporaryDirectory() as td:
            got = downloader.ensure_tool(
                "palera1n", tools_dir=Path(td), host=WIN64,
                confirm=lambda k: True,
                opener=lambda u: self.fail("network touched"),
                log=logs.append)
        self.assertIsNone(got)
        self.assertTrue(any("Windows" in x for x in logs))


class SafetyWindowsTests(unittest.TestCase):
    def setUp(self):
        safety.set_context()
        safety.reset_log()

    def test_exe_basename_allowlist_and_classify(self):
        self.assertEqual(safety.classify([r"C:\tools\ssh.exe", "-p",
                                          "2222", "root@127.0.0.1",
                                          "ls /var/jb"]), "read")
        allowed, reason, kind = safety.guard(
            [r"C:\tools\ideviceinfo.exe"])
        self.assertTrue(allowed, reason)
        allowed, reason, kind = safety.guard([r"C:\evil\rm.exe", "-rf",
                                              "/var/jb"])
        self.assertFalse(allowed)  # protected path still blocked

    def test_irecovery_exe_query_is_read(self):
        self.assertEqual(safety.classify([r"C:\t\irecovery.exe", "-q"]),
                         "read")
        self.assertEqual(safety.classify(
            [r"C:\t\irecovery.exe", "-c", "setenv auto-boot true"]),
            "write")


class FindToolWindowsTests(unittest.TestCase):
    def test_exe_candidate_in_tools(self):
        with tempfile.TemporaryDirectory() as td:
            exe = Path(td) / "iproxy.exe"
            exe.write_bytes(b"MZ")
            with mock.patch.object(d, "TOOLS", Path(td)), \
                 mock.patch.object(d.host_platform, "detect",
                                   return_value=WIN64), \
                 mock.patch.object(d.os, "name", "nt"):
                # tool_candidates uses its own detect() default; patch
                # the function dfu_fix calls via host_platform module.
                real_candidates = hp.tool_candidates
                with mock.patch.object(
                        d.host_platform, "tool_candidates",
                        lambda n, host=None: real_candidates(n, WIN64)):
                    self.assertEqual(d.find_tool("iproxy"), exe)


class MenuTests(unittest.TestCase):
    def test_host_matrix_action_all_states(self):
        for state in ("no-device", "normal", "jailbroken", "DFU",
                      "unsupported"):
            self.assertIn("host-matrix",
                          [a[0] for a in fx.actions_for_state(state)])
        self.assertEqual(fx.run_action("host-matrix", state="normal"),
                         0)

    def test_version(self):
        self.assertEqual(fx.VERSION, "2.7")
        self.assertIn("v2.7", "\n".join(fx.render_menu("normal")))
        self.assertIn("Host:", "\n".join(fx.render_menu("normal")))

    def test_launchers_exist(self):
        here = Path(__file__).resolve().parent.parent
        for fn in ("run.bat", "run.ps1", "run.sh"):
            self.assertTrue((here / fn).is_file(), fn)
        self.assertIn(b"\r\n", (here / "run.bat").read_bytes())


if __name__ == "__main__":
    unittest.main()
