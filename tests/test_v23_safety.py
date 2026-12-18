"""v2.3 audit-C regressions: safety.guard, fswrite, v22 plans."""
import sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import fswrite, safety, v22

FIXTURE = "135790"
def fixture_gate():
    gate = fswrite.UnlockGate(verifier=fswrite._verifier_for(FIXTURE))
    gate.verify(FIXTURE)
    return gate

class SafetyBase(unittest.TestCase):
    def setUp(self):
        safety.reset_log(); safety.set_context()
    def tearDown(self):
        safety.set_context()
    def grant(self, n=1, **ctx):
        safety.set_context(write_allowed=True, confirmations=n, **ctx)

class TestWriteAllowedAndOneShot(SafetyBase):
    def test_write_blocked_when_write_mode_off_even_if_confirmed(self):
        safety.set_context(write_allowed=False, confirmed=True)
        ok, reason, kind = safety.guard(
            ["ssh", "root@127.0.0.1", "rm /private/var/mobile/x"])
        self.assertEqual(kind, "write"); self.assertFalse(ok)
        self.assertIn("write mode is off", reason)
    def test_boot_blocked_when_write_mode_off(self):
        safety.set_context(write_allowed=False, confirmed=True)
        ok, _, kind = safety.guard(["palera1n", "-l"])
        self.assertEqual(kind, "boot"); self.assertFalse(ok)
    def test_confirmation_is_one_shot(self):
        self.grant(1)
        cmd = ["ssh", "root@127.0.0.1", "rm /private/var/mobile/x"]
        self.assertTrue(safety.guard(cmd)[0])
        ok, reason, _ = safety.guard(cmd)
        self.assertFalse(ok); self.assertIn("one-shot", reason)
    def test_reads_do_not_consume_confirmation(self):
        self.grant(1)
        self.assertTrue(safety.guard(
            ["ssh", "root@127.0.0.1", "ls -la /var/jb"])[0])
        self.assertTrue(safety.guard(
            ["ssh", "root@127.0.0.1", "rm /private/var/mobile/x"])[0])
    def test_blocked_attempt_does_not_consume(self):
        self.grant(1)
        self.assertFalse(safety.guard(
            ["ssh", "root@127.0.0.1", "rm -rf /var/jb"])[0])
        self.assertTrue(safety.guard(
            ["ssh", "root@127.0.0.1", "rm /private/var/mobile/x"])[0])
    def test_plan_grant_covers_each_write(self):
        self.grant(3)
        for _ in range(3):
            self.assertTrue(safety.guard(
                ["ssh", "root@127.0.0.1", "rm /private/var/mobile/x"])[0])
        self.assertFalse(safety.guard(
            ["ssh", "root@127.0.0.1", "rm /private/var/mobile/x"])[0])
    def test_confirm_typed_style_preserves_write_allowed(self):
        # confirm_typed() calls set_context(confirmed=True) only; it
        # must not wipe a previously set write_allowed.
        safety.set_context(write_allowed=True)
        safety.set_context(confirmed=True)
        self.assertTrue(safety.guard(
            ["ssh", "root@127.0.0.1", "rm /private/var/mobile/x"])[0])

class TestAnchoredExemptions(SafetyBase):
    def test_compound_command_never_exempt(self):
        self.grant(5, deb_install=True)
        for remote in (
                "/var/jb/usr/bin/dpkg -i '/tmp/fde-x_1.0_iphoneos-arm64.deb'"
                "; rm -rf /var/jb",
                "dpkg -i /tmp/fde-x.deb && rm -rf /var/jb",
                "dpkg -i /tmp/fde-x.deb | tee /var/jb/log",
                "echo $(rm -rf /var/jb) dpkg -i /tmp/fde-x.deb",
                "dpkg -i /tmp/fde-x.deb `rm -rf /var/jb`"):
            self.assertFalse(safety.guard(
                ["ssh", "root@127.0.0.1", remote])[0], remote)
    def test_exact_exempt_commands_pass(self):
        self.grant(3, deb_install=True)
        self.assertTrue(safety.guard(["ssh", "root@127.0.0.1",
            "/var/jb/usr/bin/dpkg -i '/tmp/fde-x_1.0_iphoneos-arm64.deb'"])[0])
        self.assertTrue(safety.guard(
            ["ssh", "root@127.0.0.1", "uicache -a"])[0])
    def test_exemption_needs_its_context(self):
        self.grant(1)  # no deb_install context
        self.assertFalse(safety.guard(["ssh", "root@127.0.0.1",
            "/var/jb/usr/bin/dpkg -i '/tmp/fde-x_1.0_iphoneos-arm64.deb'"])[0])
    def test_tsl_compound_not_exempt(self):
        self.grant(2, trollstore_lite=True)
        self.assertTrue(safety.guard(["ssh", "root@127.0.0.1",
            "/var/jb/usr/bin/uicache -p /var/jb/Applications/"
            "TrollStoreLite.app"])[0])
        self.assertFalse(safety.guard(["ssh", "root@127.0.0.1",
            "uicache -a; rm -rf /var/jb"])[0])
    def test_bootloop_essential_not_exempt(self):
        self.grant(2, bootloop_fix=True)
        self.assertFalse(safety.guard(["ssh", "root@127.0.0.1",
            "/var/jb/usr/bin/dpkg -r dpkg"])[0])
        self.assertTrue(safety.guard(["ssh", "root@127.0.0.1",
            "/var/jb/usr/bin/dpkg -r com.example.tweak"])[0])
    def test_preset_anchored(self):
        self.grant(3, preset=True)
        self.assertTrue(safety.guard(["ssh", "root@127.0.0.1",
            "/var/jb/usr/bin/apt update"])[0])
        self.assertTrue(safety.guard(["ssh", "root@127.0.0.1",
            "/var/jb/usr/bin/apt install -y openssh ldid"])[0])
        self.assertFalse(safety.guard(["ssh", "root@127.0.0.1",
            "/var/jb/usr/bin/apt install -y openssh; rm -rf /var/jb"])[0])

class TestTouchesProtected(SafetyBase):
    def test_broadened_paths_and_verbs(self):
        bad = [
            "rm -rf /private/var/jb", "rm -rf //var//jb",
            "rm -rf /./var/./jb", "rm -rf ./var/jb", "rm -rf ../var/jb",
            "rm -rf /var/j*", "rm -rf /var/*", "rm -rf /private/pre*",
            "sed -i s/a/b/ /var/jb/x", "perl -i -pe s/a/b/ /var/jb/x",
            "perl -e 'unlink q(/var/jb/x)'",
            "python3 -c 'import os; os.remove(\"/var/jb/x\")'",
            "sh -c 'rm /var/jb/x'", "rsync -a /tmp/x/ /var/jb/",
            "tar -xf /tmp/x.tar -C /var/jb", "unzip /tmp/x.zip -d /var/jb",
            "defaults write /var/jb/x y z",
            "plutil -replace a -string b /var/jb/x.plist",
            "launchctl load /var/jb/Library/LaunchDaemons/x.plist",
            "find /var/jb -exec ls {} \\;", "find /var/jb -execdir rm {} +",
            "find /var/jb -print0 | xargs -0 rm",
            "ls /var/jb | xargs rm",
            "echo x >> /private/preboot/x", "echo x >| /var/jb/x",
            "cd /var && rm -rf jb",
            "mount_apfs /dev/disk0s1s2 /var/jb",
            "dpkg --install /var/jb/x.deb",
        ]
        for cmd in bad:
            self.assertTrue(safety.touches_protected(
                ["ssh", "root@127.0.0.1", cmd]), cmd)
    def test_reads_still_read(self):
        good = [
            "ls -la /var/jb", "du -sh /var/jb; readlink /var/jb",
            "cat /var/jb/.installed_dopamine", "dpkg -l",
            "/var/jb/usr/bin/dpkg -l", "plutil -lint /var/jb/x.plist",
            "mount; ls /private/var", "nvram -p",
            "sed -n p /var/jb/x", "command -v uicache; ls /var/jb/usr/bin",
            "find /var/jb -name '*.dylib'",
        ]
        for cmd in good:
            self.assertFalse(safety.touches_protected(
                ["ssh", "root@127.0.0.1", cmd]), cmd)
            self.assertEqual(safety.classify(
                ["ssh", "root@127.0.0.1", cmd]), "read", cmd)

class TestClassification(SafetyBase):
    def test_expanded_write_classification(self):
        writes = [
            "sed -i s/a/b/ /tmp/x", "defaults write com.x y z",
            "defaults delete com.x", "launchctl load /tmp/x.plist",
            "launchctl kickstart -k system/com.x",
            "mount_apfs -o ro /dev/disk0s1s2 /mnt2",
            "mount /dev/disk0s1 /mnt", "dpkg --install /tmp/x.deb",
            "dpkg -P com.example.x", "dpkg --purge com.example.x",
            "nvram -d boot-args", "nvram -c",
            "nvram 'boot-args=-v'", 'nvram "auto-boot=false"',
            "apt-get install -y openssh", "rsync -a /tmp/a/ /tmp/b/",
            "unzip /tmp/x.zip -d /tmp/y", "perl -i -pe s/a/b/ /tmp/x",
            "python3 -c 'pass'", "find /tmp -exec rm {} \\;",
        ]
        for cmd in writes:
            self.assertEqual(safety.classify(
                ["ssh", "root@127.0.0.1", cmd]), "write", cmd)
    def test_irecovery_non_read_is_write(self):
        for cmd, kind in [("getenv auto-boot", "read"),
                          ("printenv", "read"),
                          ("setenv auto-boot true", "write"),
                          ("saveenv", "write"), ("reboot", "write"),
                          ("boot", "write"), ("reset", "write"),
                          ("go", "write")]:
            self.assertEqual(safety.classify(["irecovery", "-c", cmd]),
                             kind, cmd)
        self.assertEqual(safety.classify(["irecovery", "-f", "x.img4"]),
                         "write")
        self.assertEqual(safety.classify(["irecovery", "-s"]), "write")
        self.assertEqual(safety.classify(["sh", "/tmp/script.sh"]), "write")
        self.assertEqual(safety.classify(["python3", "--version"]), "read")

class TestNvramSanity(SafetyBase):
    def test_targets_quoted_and_clear_all(self):
        self.assertEqual(safety.nvram_write_targets(
            ["ssh", "root@127.0.0.1", "nvram -d 'boot-args'"]),
            ["boot-args"])
        self.assertEqual(safety.nvram_write_targets(
            ["ssh", "root@127.0.0.1", 'nvram "auto-boot=false"']),
            ["auto-boot"])
        self.assertIn("*", safety.nvram_write_targets(
            ["ssh", "root@127.0.0.1", "nvram -c"]))
    def test_value_sanity(self):
        cases = [(["irecovery", "-c", "setenv auto-boot true"], True),
                 (["irecovery", "-c", "setenv auto-boot maybe"], False),
                 (["irecovery", "-c", "setenv boot-args -v keepsyms=1"],
                  True),
                 (["irecovery", "-c", "setenv boot-args"], True),
                 (["irecovery", "-c", "setenv boot-args evil=1"], False),
                 (["irecovery", "-c", "setenv boot-args -v; rm -rf /"],
                  False),
                 (["ssh", "root@127.0.0.1", "nvram boot-args=-v"], True),
                 (["ssh", "root@127.0.0.1", "nvram -c"], False),
                 (["ssh", "root@127.0.0.1", "nvram -d com.apple.x"],
                  False)]
        for cmd, expected in cases:
            self.grant(1)
            self.assertEqual(safety.guard(cmd)[0], expected, cmd)

class TestSshrdAllowlist(SafetyBase):
    def test_only_exact_pinned_invocation(self):
        self.grant(3)
        self.assertTrue(safety.guard(
            ["tools/SSHRD_Script/sshrd.sh", "boot"])[0])
        self.assertTrue(safety.guard(
            ["tools/SSHRD_Script/sshrd.sh", "15.8.3"])[0])
        for cmd in (["./sshrd.sh", "boot"],
                    ["tools/SSHRD_Script/sshrd.sh", "boot; rm -rf /"],
                    ["tools/SSHRD_Script/sshrd.sh", "rm"],
                    ["/tmp/sshrd.sh", "boot"]):
            self.assertFalse(safety.guard(cmd)[0], cmd)

class TestFsWritePlan(unittest.TestCase):
    def test_dopamine_user_paths_protected(self):
        for path in ("/var/mobile/Library/Dopamine/x",
                     "/private/var/mobile/Library/Dopamine",
                     "/var/mobile/Library/Preferences/"
                     "com.opa334.Dopamine.plist",
                     "/private/var/mobile/Library/Preferences/"
                     "com.opa334.Dopamine.plist",
                     "/private/var/jb/usr/bin/x",
                     "/private/var/mobile/Documents/ellekit.dylib"):
            self.assertFalse(fswrite.plan_action("delete", path)[0], path)
    def test_shell_metachars_refused(self):
        for path in ("/private/var/mobile/x;rm -rf /var/jb",
                     "/private/var/mobile/$(id)", "/private/var/mobile/a b",
                     "/private/var/mobile/*.txt", "/private/var/mobile/x|y",
                     "private/var/mobile/x", "/private/var/mobile/`id`",
                     "/private/var/mobile/x'y"):
            self.assertFalse(fswrite.plan_action("delete", path)[0], path)
    def test_scp_remote_quoted_and_local_option_guard(self):
        ok, norm, steps = fswrite.plan_action(
            "upload", "/private/var/mobile/Documents/a.txt",
            local_path="-oProxyCommand=evil")
        self.assertTrue(ok)
        write = [s for s in steps if s["kind"] == "write"][0]["cmd"]
        self.assertEqual(write[-2], "./-oProxyCommand=evil")
        self.assertEqual(write[-1],
                         "root@127.0.0.1:'/private/var/mobile/Documents/a.txt'")
        backup = [s for s in steps if s["kind"] == "backup"][0]["cmd"]
        self.assertIn("{backup_name}", backup[-1])
        self.assertEqual(steps[0]["kind"], "check")

class TestFsWriteExecute(unittest.TestCase):
    def run_execute(self, runner, action="upload",
                    remote="/private/var/mobile/Documents/a.txt", **kw):
        gate = fixture_gate()
        logs = []
        with tempfile.TemporaryDirectory() as td:
            ok = fswrite.execute(action, remote, gate, runner,
                                 confirm=lambda w, p: True,
                                 log=logs.append, backup_dir=Path(td),
                                 **kw)
            files = sorted(p.name for p in Path(td).iterdir())
        return ok, gate, logs, files
    def good_runner(self, calls, check_out="FDE_EXISTS=1\nFDE_SIZE=8\n"):
        def runner(cmd):
            calls.append(cmd)
            if cmd[0] == "ssh" and "FDE_TARGET_LINK" in cmd[-1]:
                return 0, check_out
            if cmd[0] == "scp" and "root@127.0.0.1:" in cmd[-2]:
                Path(cmd[-1]).write_bytes(b"original")
                return 0, ""
            return 0, "ok"
        return runner
    def test_happy_path_unique_backup_and_relock(self):
        calls = []
        ok, gate, logs, files = self.run_execute(
            self.good_runner(calls), local_path="/tmp/local-a.txt")
        self.assertTrue(ok); self.assertFalse(gate.unlocked)
        self.assertEqual([c[0] for c in calls],
                         ["ssh", "scp", "scp", "ssh"])  # check,backup,write,verify
        backups = [f for f in files if f.startswith("a.txt.bak-")]
        self.assertEqual(len(backups), 1)
        self.assertIn("backup-manifest.txt", files)
    def test_symlink_to_protected_aborts_before_write(self):
        calls = []
        runner = self.good_runner(
            calls, check_out="FDE_TARGET_LINK=/var/jb/evil\nFDE_EXISTS=1\n")
        ok, gate, logs, _ = self.run_execute(
            runner, local_path="/tmp/local-a.txt")
        self.assertFalse(ok); self.assertFalse(gate.unlocked)
        self.assertEqual(len(calls), 1)  # check only
        self.assertTrue(any("REFUSED" in l for l in logs))
    def test_parent_symlink_to_protected_aborts(self):
        calls = []
        runner = self.good_runner(
            calls, check_out="FDE_PARENT_REAL=/private/preboot/abc/jb\n"
                             "FDE_EXISTS=0\n")
        ok, gate, _, _ = self.run_execute(
            runner, local_path="/tmp/local-a.txt")
        self.assertFalse(ok); self.assertEqual(len(calls), 1)
    def test_backup_rc_failure_aborts(self):
        def runner(cmd):
            if cmd[0] == "ssh" and "FDE_TARGET_LINK" in cmd[-1]:
                return 0, "FDE_EXISTS=1\nFDE_SIZE=8\n"
            if cmd[0] == "scp" and "root@127.0.0.1:" in cmd[-2]:
                return 1, "scp: no such file"
            raise AssertionError("write must not run")
        ok, gate, logs, _ = self.run_execute(
            runner, local_path="/tmp/local-a.txt")
        self.assertFalse(ok); self.assertFalse(gate.unlocked)
        self.assertTrue(any("Backup FAILED" in l for l in logs))
    def test_backup_size_mismatch_aborts(self):
        calls = []
        runner = self.good_runner(
            calls, check_out="FDE_EXISTS=1\nFDE_SIZE=999\n")
        ok, _, logs, _ = self.run_execute(
            runner, local_path="/tmp/local-a.txt")
        self.assertFalse(ok)
        self.assertTrue(any("size mismatch" in l for l in logs))
    def test_new_file_skips_backup(self):
        calls = []
        runner = self.good_runner(calls, check_out="FDE_EXISTS=0\n")
        ok, _, _, _ = self.run_execute(runner, local_path="/tmp/local-a.txt")
        self.assertTrue(ok)
        self.assertEqual([c[0] for c in calls], ["ssh", "scp", "ssh"])
    def test_verify_rc_failure_reported_and_relocked(self):
        calls = []
        base = self.good_runner(calls)
        def runner(cmd):
            if cmd[0] == "ssh" and "sha256sum" in cmd[-1]:
                return 1, "gone"
            return base(cmd)
        ok, gate, logs, _ = self.run_execute(
            runner, local_path="/tmp/local-a.txt")
        self.assertFalse(ok); self.assertFalse(gate.unlocked)
        self.assertTrue(any("Verify FAILED" in l for l in logs))
    def test_runner_exception_relocks(self):
        def runner(cmd):
            raise RuntimeError("boom")
        ok, gate, logs, _ = self.run_execute(
            runner, local_path="/tmp/local-a.txt")
        self.assertFalse(ok); self.assertFalse(gate.unlocked)

class TestV22(unittest.TestCase):
    def test_deb_strict_and_unknown_arch_refused(self):
        for name in ("evil.deb", "x_1.0_mips.deb", "x_1.0_iphoneos-arm64.deb;rm",
                     "-x_1.0_iphoneos-arm64.deb", "x__iphoneos-arm64.deb",
                     "x_1.0_iphoneos-arm64.deb ", "x_1.0_iphoneos-arm64.tgz"):
            self.assertFalse(v22.deb_plan(name)[0], name)
        ok, _, plan = v22.deb_plan("com.example.tweak_1.2.3_iphoneos-arm64.deb")
        self.assertTrue(ok)
        self.assertIn("'/tmp/fde-com.example.tweak_1.2.3_iphoneos-arm64.deb'",
                      plan[1][-1])
        self.assertTrue(plan[0][-1].startswith("root@127.0.0.1:'"))
        # control arch unknown / package mismatch refuse
        self.assertFalse(v22.deb_plan(
            "x_1.0_iphoneos-arm64.deb", "rootless",
            "Architecture: mips\n")[0])
        self.assertFalse(v22.deb_plan(
            "x_1.0_iphoneos-arm64.deb", "rootless",
            "Package: y\nArchitecture: iphoneos-arm64\n")[0])
    def test_restore_validates_names(self):
        self.assertFalse(v22.restore_plan(
            [{"name": "ok.pkg"}, {"name": "bad;rm -rf /"}])[0])
        self.assertFalse(v22.restore_plan([{"name": "-y"}])[0])
        ok, _, plan = v22.restore_plan(
            [{"name": "a.b:iphoneos-arm64"}, {"name": "a.b"},
             {"name": "gsc.skip"}])
        self.assertTrue(ok)
        self.assertTrue(plan[1][-1].endswith("install -y a.b"))
    def test_bootloop_essential_denylist(self):
        for pkg in ("dpkg", "apt", "org.coolstar.sileo",
                    "com.opa334.dopamine", "ellekit", "ldid", "openssh"):
            self.assertFalse(v22.bootloop_plan(pkg)[0], pkg)
        self.assertTrue(v22.bootloop_plan("com.example.tweak")[0])
    def test_git_clones_pinned(self):
        _, _, rescue = v22.rescue_plan("15.8.3", "iPhone9,3")
        text = [" ".join(c) for c in rescue]
        self.assertIn(f"checkout --detach {v22.SSHRD_COMMIT}", text[1])
        self.assertFalse(any("clone --recursive" in t for t in text))
        self.assertIn("tools/SSHRD_Script/sshrd.sh boot", text)
        self.assertNotIn("./sshrd.sh boot", text)
        _, _, _, tethered = v22.tethered_plan("iPhone9,3", "15.8.3", "14.8")
        ttext = [" ".join(c) for c in tethered]
        self.assertIn(f"checkout --detach {v22.LEGACY_IOS_KIT_COMMIT}",
                      ttext[1])
        self.assertEqual(v22.LEGACY_IOS_KIT_COMMIT,
                         "63179c3b4fe9d070bb0026f76feff8e763d1f37d")
        self.assertEqual(v22.SSHRD_COMMIT,
                         "d99ec4a19172b87d80fd9dea25eabf39291425a0")
    def test_tethered_placeholders_refused_or_filled(self):
        ok, method, why, plan = v22.tethered_plan(
            "iPhone9,3", "15.8.3", "14.8", has_blobs=True)
        self.assertFalse(ok); self.assertEqual(plan, [])
        self.assertIn("Placeholder", why)
        answers = iter(["/tmp/b.shsh2", "/tmp/i.ipsw"])
        ok, _, _, plan = v22.tethered_plan(
            "iPhone9,3", "15.8.3", "14.8", has_blobs=True,
            prompt=lambda label: next(answers))
        self.assertTrue(ok)
        self.assertIn("/tmp/b.shsh2", plan[-1])
        self.assertFalse(any("<" in arg for cmd in plan for arg in cmd))
        self.assertFalse(v22.tethered_plan(
            "iPhone9,3", "15.8.3", "14.8", has_blobs=True,
            blob_path="-evil.shsh2", ipsw_path="/tmp/i.ipsw")[0])
    def test_preset_trollstore_lite_ios14_gate(self):
        self.assertFalse(v22.preset_plan("essentials",
                                         ios_version="13.7")[0])
        ok, why, _ = v22.preset_plan("essentials", ios_version="15.8")
        self.assertTrue(ok); self.assertIn("iOS 14.0+", why)
        ok, why, _ = v22.preset_plan("essentials")
        self.assertTrue(ok); self.assertIn("verify iOS 14+", why)
        self.assertTrue(v22.preset_plan("minimal", ios_version="13.7")[0])

if __name__ == "__main__":
    unittest.main()
