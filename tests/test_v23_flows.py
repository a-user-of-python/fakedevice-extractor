"""v2.3 flow/audit regression tests (downloader, dfu_fix, extractor,
features, fwtools, trollstorelite)."""
import builtins, hashlib, io, json, os, sys, tempfile, unittest, zipfile
from pathlib import Path
from unittest import mock
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import downloader, features, fwtools, trollstorelite as tsl
import dfu_fix as d
import fakedevice_extractor as fx

def sha(data):
    return hashlib.sha256(data).hexdigest()

def api_asset(name, data, url=None):
    return {"name": name, "digest": "sha256:" + sha(data),
            "browser_download_url": url or
            f"https://github.com/x/y/releases/download/v1/{name}"}

class TestDownloaderHardening(unittest.TestCase):
    def test_https_only(self):
        self.assertTrue(downloader._host_ok("https://github.com/x"))
        self.assertFalse(downloader._host_ok("http://github.com/x"))
        self.assertFalse(downloader._host_ok("https://evil.example/x"))
        self.assertFalse(downloader._host_ok("ftp://github.com/x"))

    def test_asset_name_sanitized_and_filtered(self):
        data = b"ipa"
        fake = lambda u: {"tag_name": "v9", "assets": [
            api_asset("Other.ipa", b"no"),
            api_asset("../../Dopamine.ipa", data)]}
        name, url, digest = downloader.resolve("dopamine", fetch_json=fake)
        self.assertEqual(name, "Dopamine.ipa")
        # TrollStore: Lite/helper assets are not the TrollStore tar
        fake2 = lambda u: {"assets": [
            api_asset("TrollStoreLite.tar", b"no"),
            api_asset("PersistenceHelper.tar", b"no"),
            api_asset("TrollStore.tar", data)]}
        name, _, _ = downloader.resolve("trollstore", fetch_json=fake2)
        self.assertEqual(name, "TrollStore.tar")
        # other-OS asset refused by arch/name filter
        fake3 = lambda u: {"assets": [api_asset("Dopamine-linux.ipa", data)]}
        name, reason, _ = downloader.resolve("dopamine", fetch_json=fake3)
        self.assertIsNone(name)

    def test_confirm_none_denies_and_quarantines_bad_dest(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            name, _url, _sha = downloader.resolve("palera1n", arch="x86_64")
            (td / name).write_bytes(b"bad-existing")
            got = downloader.ensure_tool(
                "palera1n", tools_dir=td, arch="x86_64",
                opener=lambda u: (_ for _ in ()).throw(AssertionError()),
                confirm=None, log=lambda m: None)
            self.assertIsNone(got)
            self.assertFalse((td / name).exists())
            self.assertTrue(list(td.glob(name + ".bad-*")))

    def test_cancel_quarantines_bad_dest(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            name, _url, _sha = downloader.resolve("palera1n", arch="x86_64")
            (td / name).write_bytes(b"bad")
            got = downloader.ensure_tool(
                "palera1n", tools_dir=td, arch="x86_64",
                opener=lambda u: b"x", confirm=lambda k: False,
                log=lambda m: None)
            self.assertIsNone(got)
            self.assertTrue(list(td.glob(name + ".bad-*")))

    def test_size_cap_and_redirect_recheck(self):
        data = b"x" * 100
        fake = lambda u: {"tag_name": "v1",
                          "assets": [api_asset("Dopamine.ipa", data)]}
        with tempfile.TemporaryDirectory() as td:
            got = downloader.ensure_tool(
                "dopamine", tools_dir=Path(td), fetch_json=fake,
                opener=lambda u: data, confirm=lambda k: True,
                max_bytes=10, log=lambda m: None)
            self.assertIsNone(got)
            self.assertEqual(list(Path(td).glob("*")), [])
        class Resp:
            headers = {}
            def geturl(self): return "https://evil.example/Dopamine.ipa"
            def read(self, n=-1): return data
        with tempfile.TemporaryDirectory() as td:
            got = downloader.ensure_tool(
                "dopamine", tools_dir=Path(td), fetch_json=fake,
                opener=lambda u: Resp(), confirm=lambda k: True,
                log=lambda m: None)
            self.assertIsNone(got)
            self.assertEqual(list(Path(td).glob("*")), [])

    def test_sidecar_json_and_online_revalidate(self):
        v1, v2 = b"ipa-v1", b"ipa-v2-longer"
        state = {"data": v1, "tag": "v1"}
        def fake(u):
            return {"tag_name": state["tag"],
                    "assets": [api_asset("Dopamine.ipa", state["data"])]}
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            got = downloader.ensure_tool(
                "dopamine", tools_dir=td, fetch_json=fake,
                opener=lambda u: state["data"], confirm=lambda k: True,
                log=lambda m: None)
            side = json.loads((td / "Dopamine.ipa.json").read_text())
            self.assertEqual(side["tool"], "dopamine")
            self.assertEqual(side["version"], "v1")
            self.assertEqual(side["sha256"], sha(v1))
            # offline exact cache OK
            self.assertEqual(downloader.ensure_tool(
                "dopamine", tools_dir=td, offline=True,
                log=lambda m: None), got)
            # online + API unreachable: stale cache NOT silently used
            def boom(u): raise OSError("offline")
            self.assertIsNone(downloader.ensure_tool(
                "dopamine", tools_dir=td, fetch_json=boom,
                opener=lambda u: v1, confirm=lambda k: True,
                log=lambda m: None))
            # online + newer release: revalidate and replace
            state.update(data=v2, tag="v2")
            got2 = downloader.ensure_tool(
                "dopamine", tools_dir=td, fetch_json=fake,
                opener=lambda u: v2, confirm=lambda k: True,
                log=lambda m: None)
            self.assertEqual(got2.read_bytes(), v2)
            self.assertEqual(json.loads(
                (td / "Dopamine.ipa.json").read_text())["version"], "v2")

    def test_cache_no_prefix_match_manual_never_cached(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            (td / "Dopamine.ipa").write_bytes(b"ipa")
            (td / "Dopamine.ipa.json").write_text(json.dumps(
                {"tool": "dopamine-evil", "filename": "Dopamine.ipa",
                 "version": "v1", "sha256": sha(b"ipa")}))
            self.assertIsNone(downloader.ensure_tool(
                "dopamine", tools_dir=td, offline=True, log=lambda m: None))
            # manual entries: even a perfect-looking cache is ignored
            (td / "tsschecker").write_bytes(b"x")
            (td / "tsschecker.json").write_text(json.dumps(
                {"tool": "tsschecker", "filename": "tsschecker",
                 "version": "v1", "sha256": sha(b"x")}))
            logs = []
            self.assertIsNone(downloader.ensure_tool(
                "tsschecker", tools_dir=td, offline=True, log=logs.append))
            self.assertIn("no", " ".join(logs).lower())
            self.assertIn("digest", " ".join(logs))
            name, reason, _ = downloader.resolve("futurerestore")
            self.assertIsNone(name)
            self.assertIn("no SHA-256", reason)

    def test_trollstorelite_arch_none_no_crash(self):
        name, reason, _ = downloader.resolve("trollstorelite", arch=None)
        self.assertIsNone(name)
        self.assertIn("layout/arch", reason)
        with tempfile.TemporaryDirectory() as td:
            self.assertIsNone(downloader.ensure_tool(
                "trollstorelite", tools_dir=Path(td), arch=None,
                confirm=lambda k: True, log=lambda m: None))
        self.assertEqual(tsl.install_plan({"layout": None}, "/tmp/x.deb"), [])
        self.assertEqual(tsl.uninstall_plan({"layout": None}), [])
        self.assertFalse(tsl.compatibility(None)[0])


class TestDfuFixFlows(unittest.TestCase):
    def test_diagnose_dry_run_no_jailbreak_no_download(self):
        with mock.patch.object(d, "ensure_palera1n") as ensure, \
             mock.patch.object(d, "run") as run, \
             mock.patch("sys.stdout", io.StringIO()):
            rc = d.mode_diagnose(fx.make_args())
        self.assertEqual(rc, 0)
        ensure.assert_not_called()
        run.assert_not_called()

    def test_tristar_readonly_only_when_jailbroken(self):
        with mock.patch.object(d, "ensure_palera1n") as ensure, \
             mock.patch("sys.stdout", io.StringIO()):
            rc = d.mode_tristar(fx.make_args(write=True))
        self.assertEqual(rc, 1)
        ensure.assert_not_called()

    def test_nvram_dry_run_all_branches(self):
        with mock.patch.object(d, "find_tool", return_value=None), \
             mock.patch.object(d, "ensure_palera1n") as ensure, \
             mock.patch.object(d, "confirm_typed") as confirm, \
             mock.patch("sys.stdout", io.StringIO()):
            rc = d.mode_nvram(fx.make_args())  # dry-run, no irecovery
        self.assertEqual(rc, 0)
        ensure.assert_not_called()
        confirm.assert_not_called()

    def test_nvram_rc_failure_stops_no_reboot(self):
        calls = []
        def fake_run(cmd, timeout=60, **kw):
            calls.append(" ".join(map(str, cmd)))
            return (1, "") if "setenv" in calls[-1] else (0, "false")
        with mock.patch.object(d, "find_tool",
                               return_value=Path("/tmp/irecovery")), \
             mock.patch.object(d, "run", fake_run), \
             mock.patch.object(d, "confirm_typed", return_value=True), \
             mock.patch("sys.stdout", io.StringIO()):
            rc = d.mode_nvram(fx.make_args(write=True))
        self.assertNotEqual(rc, 0)
        self.assertFalse(any("reboot" in c for c in calls))

    def test_ensure_palera1n_no_path_fallback_partial_cleanup(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            with mock.patch.object(d, "TOOLS", td), \
                 mock.patch.object(d.shutil, "which",
                                   return_value="/usr/bin/palera1n"), \
                 mock.patch.object(d, "run") as run, \
                 mock.patch("sys.stdout", io.StringIO()):
                self.assertIsNone(d.ensure_palera1n(download=False))
                run.assert_not_called()  # check path: no download
            def fake_curl(cmd, timeout=60, **kw):
                (td / "palera1n.part").write_bytes(b"corrupt")
                return 0, ""
            with mock.patch.object(d, "TOOLS", td), \
                 mock.patch.object(d.shutil, "which",
                                   return_value="/usr/bin/palera1n"), \
                 mock.patch.object(d, "run", fake_curl), \
                 mock.patch("sys.stdout", io.StringIO()):
                self.assertIsNone(d.ensure_palera1n(download=True))
            self.assertEqual(list(td.glob("*")), [])  # .part deleted

    def _install_with_info(self, info_text, run_rc=0):
        calls = []
        def fake_run(cmd, timeout=60, **kw):
            text = " ".join(map(str, cmd))
            calls.append(text)
            if text.endswith("-I"):
                return 0, info_text
            return run_rc, ""
        args = fx.make_args(write=True, dopamine_removed=True)
        with mock.patch.object(d, "ensure_palera1n",
                               return_value=Path("/tmp/palera1n")), \
             mock.patch.object(d, "find_tool", return_value=None), \
             mock.patch.object(d, "run", fake_run), \
             mock.patch.object(d, "probe_jb_state",
                               return_value=(False, False, True, "")), \
             mock.patch.object(d, "confirm_typed", return_value=True), \
             mock.patch("sys.stdout", io.StringIO()):
            rc = d.mode_install_palera1n(args)
        return rc, calls

    def test_install_a11_passcode_refused(self):
        rc, calls = self._install_with_info(
            "ProductType: iPhone10,3\nProductVersion: 16.7.10\n"
            "PasswordProtected: true")
        self.assertEqual(rc, 1)
        self.assertFalse(any(c.endswith("-l") for c in calls))

    def test_install_ios_below_15_refused(self):
        rc, calls = self._install_with_info(
            "ProductType: iPhone9,3\nProductVersion: 14.8.1")
        self.assertEqual(rc, 1)
        self.assertFalse(any(c.endswith("-l") for c in calls))

    def test_install_rc_failure_nonzero(self):
        rc, calls = self._install_with_info(
            "ProductType: iPhone9,3\nProductVersion: 15.8.3", run_rc=3)
        self.assertEqual(rc, 3)

    def test_diagnose_dopamine_guard(self):
        args = fx.make_args(write=True)
        with mock.patch.object(d, "ensure_palera1n",
                               return_value=Path("/tmp/palera1n")), \
             mock.patch.object(d, "model_guard_ok", return_value=True), \
             mock.patch.object(d, "probe_jb_state",
                               return_value=(True, False, True, "")), \
             mock.patch.object(d, "run") as run, \
             mock.patch("sys.stdout", io.StringIO()):
            d._LAST_DEVICE_INFO = {"ProductType": "iPhone9,3",
                                   "ProductVersion": "15.8.3"}
            rc = d.mode_diagnose(args)
        self.assertEqual(rc, 1)
        run.assert_not_called()

    def test_ssh_batchmode_timeout(self):
        seen = {}
        def fake_run(cmd, timeout=60, **kw):
            seen["cmd"] = cmd
            seen["timeout"] = timeout
            return 0, ""
        with mock.patch.object(d, "run", fake_run):
            d.ssh_cmd("ls /", timeout=42)
        self.assertIn("BatchMode=yes", seen["cmd"])
        self.assertIn("ConnectTimeout=10", seen["cmd"])
        self.assertEqual(seen["timeout"], 42)

    def test_start_iproxy_dead_child_and_port(self):
        class Dead:
            returncode = 1
            def poll(self): return 1
            def terminate(self): pass
        with mock.patch.object(d, "find_tool",
                               return_value=Path("/tmp/iproxy")), \
             mock.patch.object(d.subprocess, "Popen",
                               return_value=Dead()), \
             mock.patch("sys.stdout", io.StringIO()):
            self.assertIsNone(d.start_iproxy(wait_seconds=0.5))
        class Alive:
            returncode = None
            terminated = False
            def poll(self): return None
            def terminate(self): self.terminated = True
        alive = Alive()
        with mock.patch.object(d, "find_tool",
                               return_value=Path("/tmp/iproxy")), \
             mock.patch.object(d.subprocess, "Popen", return_value=alive), \
             mock.patch.object(d.socket, "create_connection",
                               side_effect=OSError("refused")), \
             mock.patch("sys.stdout", io.StringIO()):
            self.assertIsNone(d.start_iproxy(wait_seconds=0.3))
        self.assertTrue(alive.terminated)

    def test_ideviceinfo_parse_and_find_tool_executable(self):
        info = d.parse_ideviceinfo(
            "ProductType: iPhone12,1\nProductVersion: 17.3.1\n"
            "BuildVersion: 21D61\nPasswordProtected: false\n")
        self.assertEqual(info["ProductType"], "iPhone12,1")
        self.assertEqual(info["ProductVersion"], "17.3.1")
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            tool = td / "iproxy"
            tool.write_text("#!/bin/sh\n")
            tool.chmod(0o644)
            with mock.patch.object(d, "TOOLS", td), \
                 mock.patch.object(d.shutil, "which", return_value=None):
                self.assertIsNone(d.find_tool("iproxy"))
                tool.chmod(0o755)
                self.assertEqual(d.find_tool("iproxy"), tool)


class TestExtractorFlows(unittest.TestCase):
    def test_version_and_dopamine_action_listed(self):
        self.assertEqual(fx.VERSION, "2.8")
        self.assertIn("v2.8", "\n".join(fx.render_menu("normal")))
        keys = [a[0] for a in fx.actions_for_state("normal")]
        self.assertIn("install-dopamine", keys)

    def test_dopamine_eligible_preview_and_write(self):
        info = {"ProductType": "iPhone12,1", "ProductVersion": "18.7.1"}
        fetched = []
        with mock.patch("sys.stdout", io.StringIO()):
            rc = fx._dopamine_flow(
                ask=lambda p: "y", info=info,
                fetch_tool=lambda: fetched.append(1) or Path("/tmp/D.ipa"))
            self.assertEqual(rc, 0)
            self.assertEqual(fetched, [])  # preview downloads nothing
            answers = iter(["w", "y"])
            rc = fx._dopamine_flow(
                ask=lambda p: next(answers), info=info,
                fetch_tool=lambda: fetched.append(1) or Path("/tmp/D.ipa"))
            self.assertEqual(rc, 0)
            self.assertEqual(len(fetched), 1)

    def test_dopamine_unsupported_refused(self):
        with mock.patch("sys.stdout", io.StringIO()):
            rc = fx._dopamine_flow(
                ask=lambda p: "w",
                info={"ProductType": "iPhone16,2",
                      "ProductVersion": "27.0.1"},
                fetch_tool=lambda: Path("/tmp/D.ipa"))
        self.assertEqual(rc, 1)

    def test_run_action_state_validation_and_eof(self):
        with mock.patch("sys.stdout", io.StringIO()):
            self.assertEqual(fx.run_action("reboot", state="normal",
                                           ask=lambda p: "y"), 2)
            self.assertEqual(fx.run_action("nope", state="normal"), 2)
            def eof(prompt): raise EOFError
            self.assertEqual(fx.run_action("fs", state="jailbroken",
                                           ask=eof), 130)
            def ki(prompt): raise KeyboardInterrupt
            self.assertEqual(fx.run_action("fs", state="jailbroken",
                                           ask=ki), 130)

    def test_cli_ask_is_real_input(self):
        with mock.patch.object(builtins, "input",
                               return_value="n") as inp, \
             mock.patch("sys.stdout", io.StringIO()):
            rc = fx.main(["reboot", "--state", "jailbroken"])
        self.assertEqual(rc, 0)
        inp.assert_called()  # asked, not auto-yes

    def test_interactive_refresh_each_loop_and_eof(self):
        refreshes = []
        def refresh():
            refreshes.append(1)
            return "normal", {}
        answers = iter(["99", "0"])
        with mock.patch.object(fx.d, "mode_check",
                               return_value=([{"mode": "normal"}],
                                             {"ProductType": "iPhone12,1",
                                              "ProductVersion": "17.3.1"})), \
             mock.patch.object(fx, "probe_jailbroken",
                               return_value=(False, False, False)), \
             mock.patch("sys.stdout", io.StringIO()):
            rc = fx.interactive(ask=lambda p: next(answers),
                                refresh=refresh)
        self.assertEqual(rc, 0)
        self.assertEqual(len(refreshes), 1)  # refreshed before 2nd menu
        with mock.patch("sys.stdout", io.StringIO()):
            rc = fx.interactive(
                ask=lambda p: (_ for _ in ()).throw(EOFError),
                state="normal")
        self.assertEqual(rc, 0)

    def test_install_palera1n_menu_dopamine_ask(self):
        answers = iter(["w", "y"])  # write, Dopamine still installed
        with mock.patch.object(fx.d, "mode_install_palera1n") as mode, \
             mock.patch("sys.stdout", io.StringIO()):
            rc = fx.run_action("install-palera1n", state="DFU",
                               ask=lambda p: next(answers))
        self.assertEqual(rc, 1)
        mode.assert_not_called()

    def test_v22_ssh_plan_starts_iproxy(self):
        proxy = mock.Mock()
        answers = iter(["essentials", "w"])
        with mock.patch.object(fx.d, "mode_check",
                               return_value=([], {"ProductType": "iPhone9,3",
                                                  "ProductVersion": "15.8.3"})), \
             mock.patch.object(fx.d, "start_iproxy", return_value=proxy) as start, \
             mock.patch.object(fx.d, "confirm_typed", return_value=True), \
             mock.patch.object(fx.d, "run", return_value=(0, "")), \
             mock.patch("sys.stdout", io.StringIO()):
            rc = fx._v22_flow("presets", state="jailbroken",
                              ask=lambda p: next(answers))
        self.assertEqual(rc, 0)
        start.assert_called_once()
        proxy.terminate.assert_called_once()

    def test_ipsw_helper_manual_model(self):
        seen = {}
        def fetch(url):
            seen["url"] = url
            return {"firmwares": [{"version": "17.3.1", "buildid": "21D61",
                                   "signed": True, "url": "https://x/y.ipsw",
                                   "filesize": 1000000, "sha1sum": "a"}]}
        with mock.patch("sys.stdout", io.StringIO()):
            parsed = fx._ipsw_helper(ask=lambda p: "iPhone12,1",
                                     fetch=fetch, info={})
        self.assertIn("iPhone12,1", seen["url"])
        self.assertEqual(parsed["identifier"], "iPhone12,1")

    def test_export_logs_only_dirs(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            report = td / "report-a"
            report.mkdir()
            (report / "a.txt").write_text("hi")
            (td / "newer.zip").write_bytes(b"not a report dir")
            os.utime(td / "newer.zip", (9999999999, 9999999999))
            with mock.patch.object(fx.d, "REPORTS", td), \
                 mock.patch("sys.stdout", io.StringIO()):
                rc = fx.run_action("export-logs", state="no-device",
                                   ask=lambda p: "y")
            self.assertEqual(rc, 0)
            self.assertTrue((td / "report-a.zip").exists())


class TestFeaturesFwtoolsHardening(unittest.TestCase):
    def test_export_zip_symlink_safe(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            report = td / "report"
            report.mkdir()
            (report / "real.txt").write_text("real")
            secret = td / "secret.txt"
            secret.write_text("secret")
            (report / "link.txt").symlink_to(secret)
            dest = td / "out.zip"
            self.assertEqual(features.export_report_zip(report, dest), 1)
            with zipfile.ZipFile(dest) as z:
                self.assertEqual(z.namelist(), ["report/real.txt"])

    def test_ipsw_extract_cap_symlink_duplicate(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            ipsw = td / "x.ipsw"
            with zipfile.ZipFile(ipsw, "w") as z:
                z.writestr("a/x.im4p", b"AAAA")
                z.writestr("b/x.im4p", b"BBBBBB")
                z.writestr("big.im4p", b"Z" * 100)
                info = zipfile.ZipInfo("link.im4p")
                info.external_attr = 0o120777 << 16
                z.writestr(info, "a/x.im4p")
            out = fwtools.ipsw_extract(
                ipsw, ["a/x.im4p", "b/x.im4p", "big.im4p", "link.im4p"],
                td / "out", max_bytes=50)
            paths = [Path(o["path"]).name for o in out if "path" in o]
            self.assertEqual(paths, ["x.im4p", "x-2.im4p"])
            self.assertEqual((td / "out" / "x.im4p").read_bytes(), b"AAAA")
            self.assertEqual((td / "out" / "x-2.im4p").read_bytes(),
                             b"BBBBBB")
            errors = [o["error"] for o in out if "error" in o]
            self.assertTrue(any("cap" in e for e in errors))
            self.assertTrue(any("symlink" in e for e in errors))
            self.assertFalse((td / "out" / "big.im4p").exists())


if __name__ == "__main__":
    unittest.main()
