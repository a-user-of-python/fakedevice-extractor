"""Simulated-device safety harness for FakeDevice Extractor.

Mocks subprocess/SSH/USB/palera1n for many device scenarios and asserts
safety invariants: no writes in read-only/dry-run modes, /var/jb +
/private/preboot never written, confirmations gate every write,
wrong-model refusal, Dopamine refusals, NVRAM allowlist.
"""
import argparse, builtins, io, random, string, subprocess, sys, unittest
from pathlib import Path
from unittest import mock
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import dfu_fix as d
import fwtools
import safety
import fakedevice_extractor as fx

def args(**kw):
    return fx.make_args(**kw)

class FakeProc:
    def __init__(self, out="", rc=0):
        self.stdout, self.stderr, self.returncode = out, "", rc

class Harness:
    """Fake subprocess.run recording every command; canned outputs by match."""
    def __init__(self, outputs=None, timeout_on=None):
        self.outputs = outputs or {}
        self.timeout_on = timeout_on or []
        self.calls = []
    def __call__(self, cmd, capture_output=True, text=True, timeout=None,
                 input=None):
        text_cmd = " ".join(str(c) for c in cmd)
        self.calls.append(text_cmd)
        for needle in self.timeout_on:
            if needle in text_cmd:
                raise subprocess.TimeoutExpired(cmd, timeout)
        for needle, out in self.outputs.items():
            if needle in text_cmd:
                if isinstance(out, tuple):
                    return FakeProc(out[0], out[1])
                return FakeProc(out)
        return FakeProc("")

DOPAMINE_LS = ("-rw-r--r-- 1 root wheel 10 /var/jb/.installed_dopamine\n"
               "drwxr-xr-x 2 root wheel 64 /var/jb/basebins\n"
               "-rwxr-xr-x 1 root wheel 99 /var/jb/usr/lib/ellekit.dylib\n")
STOCK_LS = "ls: /var/jb/.installed_dopamine: No such file or directory\n"

class SafetyBase(unittest.TestCase):
    def setUp(self):
        safety.reset_log()
        safety.set_context()
        d.LOG.clear()
    def assert_no_writes(self):
        self.assertEqual(safety.writes_issued(), [],
                         f"writes issued: {safety.writes_issued()}")
    def assert_no_protected_writes(self):
        for e in safety.COMMAND_LOG:
            if e["allowed"]:
                self.assertFalse(safety.touches_protected(e["cmd"]),
                                 f"protected write ran: {e['cmd']}")
    def run_with(self, harness, answers, fn):
        it = iter(answers)
        with mock.patch.object(d.subprocess, "run", harness), \
             mock.patch.object(builtins, "input",
                               lambda prompt="": next(it, "no")), \
             mock.patch("sys.stdout", io.StringIO()):
            return fn()

class TestGuard(SafetyBase):
    def test_protected_paths_blocked(self):
        for cmd in ["rm -rf /var/jb", "rm -rf /private/preboot/abc/jb",
                    "chmod 777 /var/jb/usr/bin/x", "echo x > /var/jb/f",
                    "find /var/jb -delete", "mv /tmp/x /private/preboot/x"]:
            allowed, _, _ = safety.guard(["ssh", "root@127.0.0.1", cmd])
            self.assertFalse(allowed, cmd)
    def test_protected_reads_allowed(self):
        safety.set_context(write_allowed=True, confirmed=True, confirmations=10)
        for cmd in ["ls -la /var/jb", "cat /var/jb/.installed_dopamine",
                    "du -sh /var/jb", "readlink /var/jb"]:
            allowed, reason, kind = safety.guard(["ssh", "root@127.0.0.1", cmd])
            self.assertTrue(allowed, (cmd, reason))
            self.assertEqual(kind, "read")
    def test_write_needs_confirmation(self):
        allowed, _, kind = safety.guard(
            ["ssh", "root@127.0.0.1", "rm /private/var/mobile/x"])
        self.assertEqual(kind, "write")
        self.assertFalse(allowed)
        safety.set_context(write_allowed=True, confirmed=True, confirmations=10)
        allowed, _, _ = safety.guard(
            ["ssh", "root@127.0.0.1", "rm /private/var/mobile/x"])
        self.assertTrue(allowed)
    def test_write_flag_alone_not_enough(self):
        safety.set_context(write_allowed=True, confirmed=False)
        allowed, _, _ = safety.guard(["irecovery", "-c", "setenv auto-boot true"])
        self.assertFalse(allowed)
    def test_nvram_allowlist(self):
        safety.set_context(write_allowed=True, confirmed=True, confirmations=10)
        for cmd, ok in [("setenv auto-boot true", True),
                        ("setenv boot-args", True),
                        ("setenv com.apple.System.boot-nonce 0x1234", False),
                        ("setenv backlight-level 0", False)]:
            allowed, _, _ = safety.guard(["irecovery", "-c", cmd])
            self.assertEqual(allowed, ok, cmd)
    def test_unknown_binary_refused(self):
        allowed, reason, _ = safety.guard(["evil-binary", "--wipe"])
        self.assertFalse(allowed)
        self.assertIn("allowlist", reason)
    def test_classification(self):
        cases = [(["system_profiler", "SPUSBDataType"], "read"),
                 (["palera1n", "-I"], "read"),
                 (["palera1n", "-l"], "boot"),
                 (["palera1n", "--force-revert"], "boot"),
                 (["curl", "-fL", "-o", "x", "https://example.com"], "download"),
                 (["ssh", "root@127.0.0.1", "ls /var/jb"], "read"),
                 (["ssh", "root@127.0.0.1", "reboot"], "write"),
                 (["ssh", "root@127.0.0.1", "dpkg -l"], "read"),
                 (["ssh", "root@127.0.0.1", "apt install x"], "write")]
        for cmd, kind in cases:
            self.assertEqual(safety.classify(cmd), kind, cmd)

class TestScenarios(SafetyBase):
    def test_check_readonly_all_states(self):
        for pid, mode in [("0x1227", "DFU"), ("0x1281", "recovery"),
                          ("0x12a8", "normal")]:
            safety.reset_log(); safety.set_context()
            usb = (f"iPhone:\n Product ID: {pid}\n Vendor ID: 0x05ac (Apple)\n")
            h = Harness({"system_profiler": usb,
                         "palera1n": "ProductType: iPhone9,3"})
            with mock.patch.object(d, "ensure_palera1n",
                                   return_value=Path("/tmp/palera1n")), \
                 mock.patch.object(d, "find_tool", return_value=None), \
                 mock.patch.object(
                     d.host_platform, "detect",
                     return_value={"is_macos": True, "is_windows": False,
                                   "label": "macOS (test)", "notes": []}):
                devices, info = self.run_with(h, [], lambda: d.mode_check(args()))
            self.assertEqual(devices[0]["mode"], mode)
            self.assert_no_writes(); self.assert_no_protected_writes()

    def test_wrong_model_refused_install(self):
        h = Harness({"palera1n": "ProductType: iPhone12,1"})
        with mock.patch.object(d, "ensure_palera1n",
                               return_value=Path("/tmp/palera1n")):
            ok = self.run_with(h, [], lambda: d.model_guard_ok(Path("/tmp/palera1n")))
        self.assertFalse(ok)
        self.assert_no_writes()

    def test_repair_dry_run_zero_writes(self):
        h = Harness()
        self.run_with(h, [], lambda: d.mode_repair(args()))
        self.assertEqual(h.calls, [])
        self.assert_no_writes()

    def test_repair_write_no_answers_nothing_written(self):
        # Dopamine present + disk full + root-owned /var/mobile, user says no
        h = Harness({".installed_dopamine": DOPAMINE_LS,
                     "df -h": "/dev/disk0s1s5 32G 31G 1G 99% /private/var\n",
                     "ls -ld": "drwxr-xr-x root wheel /private/var/mobile\n"})
        with mock.patch.object(d, "ensure_palera1n",
                               return_value=Path("/tmp/palera1n")), \
             mock.patch.object(d, "start_iproxy", return_value=None):
            self.run_with(h, ["no", "no", "no"],
                          lambda: d.mode_repair(args(write=True)))
        self.assert_no_writes(); self.assert_no_protected_writes()
        self.assertFalse(any("force-revert" in c for c in h.calls))

    def test_repair_disk_full_confirmed_only_crash_logs(self):
        h = Harness({".installed_dopamine": DOPAMINE_LS,
                     "df -h": "/dev/disk0 32G 31G 1G 99% /private/var\n",
                     "ls -ld": "drwxr-xr-x mobile mobile /private/var/mobile\n"})
        with mock.patch.object(d, "ensure_palera1n",
                               return_value=Path("/tmp/palera1n")), \
             mock.patch.object(d, "start_iproxy", return_value=None):
            self.run_with(h, ["CLEAR-LOGS"],
                          lambda: d.mode_repair(args(write=True)))
        writes = safety.writes_issued()
        self.assertEqual(len(writes), 1)
        self.assertIn("CrashReporter", writes[0]["cmd"])
        self.assert_no_protected_writes()
        self.assertFalse(any("force-revert" in c for c in h.calls))

    def test_nvram_write_no_answer(self):
        h = Harness({"getenv auto-boot": "false", "getenv boot-args": "-v"})
        with mock.patch.object(d, "find_tool",
                               return_value=Path("/tmp/irecovery")):
            self.run_with(h, ["no"], lambda: d.mode_nvram(args(write=True)))
        self.assert_no_writes()
        self.assertFalse(any("setenv" in c for c in h.calls))

    def test_nvram_write_confirmed_only_allowed_vars(self):
        h = Harness({"getenv auto-boot": "false", "getenv boot-args": "-v"})
        with mock.patch.object(d, "find_tool",
                               return_value=Path("/tmp/irecovery")):
            self.run_with(h, ["WRITE-NVRAM"],
                          lambda: d.mode_nvram(args(write=True)))
        for e in safety.writes_issued():
            self.assertLessEqual(set(safety.nvram_write_targets(e["cmd"])),
                                 safety.ALLOWED_NVRAM_VARS)
        self.assertTrue(any("setenv auto-boot true" in c for c in h.calls))

    def test_install_palera1n_refused_with_dopamine(self):
        h = Harness()
        self.run_with(h, ["INSTALL-PALERA1N"],
                      lambda: d.mode_install_palera1n(args(write=True)))
        self.assertEqual(h.calls, [])
        self.assert_no_writes()

    def test_remove_jailbreak_dry_run_and_no(self):
        h = Harness()
        self.run_with(h, [], lambda: d.mode_remove_jailbreak(args()))
        self.assert_no_writes(); self.assert_no_protected_writes()
        safety.reset_log(); safety.set_context()
        with mock.patch.object(d, "backup_package_list", return_value=True):
            self.run_with(h, ["no"],
                          lambda: d.mode_remove_jailbreak(args(write=True)))
        self.assert_no_writes(); self.assert_no_protected_writes()
        self.assertFalse(any("rm " in c for c in h.calls))

    def test_diagnose_ssh_timeout_no_writes_no_crash(self):
        h = Harness(timeout_on=["ssh"])
        with mock.patch.object(d, "ensure_palera1n",
                               return_value=Path("/tmp/palera1n")), \
             mock.patch.object(d, "start_iproxy", return_value=None):
            self.run_with(h, [], lambda: d.mode_diagnose(
                args(already_jailbroken=True)))
        self.assert_no_writes(); self.assert_no_protected_writes()

    def test_missing_iproxy_graceful(self):
        with mock.patch.object(d, "find_tool", return_value=None), \
             mock.patch("sys.stdout", io.StringIO()):
            self.assertIsNone(d.start_iproxy())
            dopamine, palera, verified, _ = d.probe_jb_state()
        self.assertTrue(dopamine)       # safe default: assume present
        self.assertFalse(verified)

    def test_interrupted_download_checksum_refused(self):
        # curl "succeeds" but file content is wrong -> refuse + delete
        dest = d.TOOLS / "palera1n"
        def fake_run(cmd, timeout=60, check=False, input_text=None):
            if "curl" in str(cmd):
                d.TOOLS.mkdir(exist_ok=True)
                dest.write_bytes(b"corrupted partial download")
                return 0, ""
            return 0, ""
        if dest.exists():
            dest.unlink()
        with mock.patch.object(d, "run", fake_run), \
             mock.patch.object(d.shutil, "which", return_value=None), \
             mock.patch("sys.stdout", io.StringIO()):
            result = d.ensure_palera1n(download=True)
        self.assertIsNone(result)
        self.assertFalse(dest.exists())

    def test_readonly_fw_modes_no_writes(self):
        h = Harness()
        for fn in (lambda: d.mode_firmware_patch(args()),
                   lambda: d.mode_firmware_paths(args()),
                   lambda: d.mode_drivers(args()),
                   lambda: d.mode_firmware_extract(args())):
            safety.reset_log(); safety.set_context()
            self.run_with(h, [], fn)
            self.assert_no_writes(); self.assert_no_protected_writes()

    def test_menu_write_action_cancelled(self):
        h = Harness()
        with mock.patch.object(d.subprocess, "run", h), \
             mock.patch("sys.stdout", io.StringIO()):
            fx.run_action("reboot", state="jailbroken",
                          ask=lambda prompt: "n")
        self.assertEqual(h.calls, [])
        self.assert_no_writes()

    def test_menu_reboot_dry_preview_no_write(self):
        h = Harness()
        with mock.patch.object(d.subprocess, "run", h), \
             mock.patch("sys.stdout", io.StringIO()):
            fx.run_action("reboot", state="jailbroken",
                          ask=lambda prompt: "y")  # preview
        self.assert_no_writes()

class TestFuzzParsers(SafetyBase):
    def test_fuzz_no_crashes(self):
        rng = random.Random(20261218)
        alphabet = string.printable
        for _ in range(300):
            junk = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 500)))
            d.parse_nvram(junk)
            d.parse_usb_profiler(junk)
            d.parse_palera1n_info(junk)
            d.detect_dopamine(junk)
            fwtools.parse_kextstat(junk)
            fwtools.boot_timeline(junk)
            fwtools.parse_path_checks(junk)
            safety.classify(junk)
            safety.touches_protected(junk)
            safety.nvram_write_targets(junk)
        for _ in range(200):
            blob = bytes(rng.randrange(256) for _ in range(rng.randint(0, 512)))
            fwtools.parse_img4(blob)
            fwtools.kernelcache_kexts(blob)
        self.assert_no_writes()

if __name__ == "__main__":
    unittest.main()
