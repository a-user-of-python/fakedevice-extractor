import io, re, sys, tempfile, unittest
from pathlib import Path
from unittest import mock
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import fswrite
import safety
FIXTURE = "135790"
def fixture_gate(**kw):
    return fswrite.UnlockGate(verifier=fswrite._verifier_for(FIXTURE), **kw)
import fakedevice_extractor as fx

class TestGate(unittest.TestCase):
    def test_only_correct_fixture_code_unlocks(self):
        gate = fixture_gate()
        self.assertFalse(gate.verify("000000"))
        self.assertFalse(gate.unlocked)
        self.assertTrue(gate.verify(FIXTURE))
        self.assertTrue(gate.unlocked)
        self.assertFalse(gate.verify(FIXTURE))  # no replay while unlocked
    def test_attempt_limit_and_cooldown(self):
        now = [1000.0]
        gate = fixture_gate(clock=lambda: now[0])
        for _ in range(3):
            self.assertFalse(gate.verify("000000"))
        self.assertTrue(gate.in_cooldown())
        self.assertFalse(gate.verify(FIXTURE))  # cooldown blocks even correct
        now[0] += fswrite.COOLDOWN_SECONDS + 1
        self.assertTrue(gate.verify(FIXTURE))
    def test_code_never_in_audit(self):
        gate = fixture_gate()
        gate.verify("999999")
        gate.verify(FIXTURE)
        self.assertNotIn(FIXTURE, str(gate.audit))
        self.assertEqual(gate.audit[-1]["event"], "fs-unlock-success")
    def test_default_gate_rejects_fixture(self):
        # Real verifier is not the fixture; wrong codes stay locked.
        gate = fswrite.UnlockGate()
        self.assertFalse(gate.verify(FIXTURE))
        self.assertFalse(gate.unlocked)

class TestProtectedPaths(unittest.TestCase):
    def test_protected_even_unlocked(self):
        for path in ["/var/jb/usr/bin/x", "/private/preboot/abc/jb/x",
                     "/System/Library/x", "/usr/bin/x", "/etc/hosts",
                     "/private/var/mobile/../../var/jb/x", "/",
                     "/Library/LaunchDaemons/x.plist"]:
            ok, reason, steps = fswrite.plan_action("delete", path)
            self.assertFalse(ok, path)
            self.assertEqual(steps, [])
    def test_allowed_user_paths(self):
        for path in ["/private/var/mobile/Documents/a.txt",
                     "/var/mobile/Library/Preferences/x.plist",
                     "/private/var/tmp/scratch", "/tmp/x"]:
            ok, norm, steps = fswrite.plan_action("delete", path)
            self.assertTrue(ok, path)

class TestExecute(unittest.TestCase):
    def setUp(self):
        safety.reset_log(); safety.set_context()
        self.calls = []
        self.logs = []
    def runner(self, cmd):
        self.calls.append(" ".join(str(c) for c in cmd))
        # simulate backup download creating the original file
        if cmd[0] == "ssh" and "FDE_EXISTS" in cmd[-1]:
            return 0, "FDE_EXISTS=1\nFDE_SIZE=8\nFDE_PARENT_REAL=/private/var/mobile\n"
        if cmd[0] == "scp" and "root@127.0.0.1:" in cmd[-2]:
            dest = Path(cmd[-1])
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(b"original")
        return 0, "ok"
    def test_blocked_without_unlock(self):
        gate = fswrite.UnlockGate()   # never unlocked
        ok = fswrite.execute("delete", "/private/var/mobile/x.txt", gate,
                             self.runner, confirm=lambda w, p: True,
                             log=self.logs.append)
        self.assertFalse(ok)
        self.assertEqual(self.calls, [])
    def test_backup_before_write_and_verify(self):
        gate = fixture_gate()
        gate.verify(FIXTURE)
        with tempfile.TemporaryDirectory() as td:
            ok = fswrite.execute(
                "upload", "/private/var/mobile/Documents/a.txt", gate,
                self.runner, confirm=lambda w, p: True,
                log=self.logs.append, local_path="/tmp/local-a.txt",
                backup_dir=Path(td))
            self.assertTrue(ok)
            self.assertTrue(any(Path(td).glob("a.txt.bak-*")))  # unique backup
            self.assertTrue((Path(td) / "backup-manifest.txt").exists())
        kinds = [c.split()[0] for c in self.calls]
        self.assertEqual(kinds, ["ssh", "scp", "scp", "ssh"])  # check, backup, write, verify
        self.assertFalse(gate.unlocked)                 # re-locked after
    def test_confirmation_no_means_no_write(self):
        gate = fixture_gate()
        gate.verify(FIXTURE)
        ok = fswrite.execute("delete", "/private/var/mobile/x.txt", gate,
                             self.runner, confirm=lambda w, p: False,
                             log=self.logs.append)
        self.assertFalse(ok)
        self.assertEqual(self.calls, [])
    def test_protected_blocked_when_unlocked(self):
        gate = fixture_gate()
        gate.verify(FIXTURE)
        ok = fswrite.execute("delete", "/var/jb/usr/bin/x", gate,
                             self.runner, confirm=lambda w, p: True,
                             log=self.logs.append)
        self.assertFalse(ok)
        self.assertEqual(self.calls, [])
    def test_chmod_validation(self):
        self.assertFalse(fswrite.plan_action(
            "chmod", "/private/var/mobile/x", mode="999")[0])
        self.assertTrue(fswrite.plan_action(
            "chmod", "/private/var/mobile/x", mode="644")[0])

class TestMenuFlow(unittest.TestCase):
    def test_wrong_codes_back_to_menu_no_commands(self):
        gate = fixture_gate()
        answers = iter(["000000", "111111", "222222"])
        with mock.patch("sys.stdout", io.StringIO()):
            rc = fx._fs_write_flow(ask=lambda prompt: next(answers),
                                   gate=gate, runner=lambda cmd: (0, ""))
        self.assertEqual(rc, 0)
        self.assertFalse(gate.unlocked)
    def test_fs_write_in_menu_jailbroken_only(self):
        jb = [a[0] for a in fx.actions_for_state("jailbroken")]
        self.assertIn("fs-write", jb)
        for state in ("DFU", "recovery", "normal", "no-device"):
            self.assertNotIn("fs-write",
                             [a[0] for a in fx.actions_for_state(state)])

if __name__ == "__main__":
    unittest.main()
