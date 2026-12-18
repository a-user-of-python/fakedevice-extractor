import ssl, sys, unittest, urllib.error
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import netssl


def exists_in(*paths):
    return lambda p: p in paths


class TestCASelection(unittest.TestCase):
    def test_env_wins(self):
        got = netssl.select_ca_bundle(
            env={"SSL_CERT_FILE": "/custom/ca.pem"},
            exists=exists_in("/custom/ca.pem", "/etc/ssl/cert.pem"),
            certifi_where=lambda: "/certifi/cacert.pem",
            default_cafile=None)
        self.assertEqual(got, "/custom/ca.pem")

    def test_env_missing_file_falls_through(self):
        got = netssl.select_ca_bundle(
            env={"SSL_CERT_FILE": "/nope.pem"},
            exists=exists_in("/etc/ssl/cert.pem"),
            certifi_where=lambda: None, default_cafile=None)
        self.assertEqual(got, "/etc/ssl/cert.pem")

    def test_certifi_before_system(self):
        got = netssl.select_ca_bundle(
            env={}, exists=exists_in("/certifi/cacert.pem",
                                     "/etc/ssl/cert.pem"),
            certifi_where=lambda: "/certifi/cacert.pem",
            default_cafile=None)
        self.assertEqual(got, "/certifi/cacert.pem")

    def test_macos_system_bundle(self):
        # The reported failure: python.org macOS build, no certifi,
        # no env - must find /etc/ssl/cert.pem.
        got = netssl.select_ca_bundle(
            env={}, exists=exists_in("/etc/ssl/cert.pem"),
            certifi_where=lambda: None, default_cafile=None)
        self.assertEqual(got, "/etc/ssl/cert.pem")

    def test_linux_bundle_and_default_cafile(self):
        got = netssl.select_ca_bundle(
            env={}, exists=exists_in("/etc/ssl/certs/ca-certificates.crt"),
            certifi_where=lambda: None, default_cafile=None)
        self.assertEqual(got, "/etc/ssl/certs/ca-certificates.crt")
        got = netssl.select_ca_bundle(
            env={}, exists=exists_in("/default/cafile.pem"),
            certifi_where=lambda: None,
            default_cafile="/default/cafile.pem")
        self.assertEqual(got, "/default/cafile.pem")

    def test_none_when_nothing_exists(self):
        got = netssl.select_ca_bundle(
            env={}, exists=exists_in(), certifi_where=lambda: None,
            default_cafile=None)
        self.assertIsNone(got)

    def test_candidates_deduped(self):
        cands = netssl.ca_bundle_candidates(
            env={"SSL_CERT_FILE": "/etc/ssl/cert.pem"},
            certifi_where=lambda: "/etc/ssl/cert.pem",
            default_cafile="/etc/ssl/cert.pem")
        self.assertEqual(cands.count("/etc/ssl/cert.pem"), 1)


class TestContext(unittest.TestCase):
    def test_context_uses_selected_bundle(self):
        calls = []
        def fake_create(cafile=None):
            calls.append(cafile)
            return ("ctx", cafile)
        ctx = netssl.make_ssl_context(
            env={}, exists=exists_in("/etc/ssl/cert.pem"),
            certifi_where=lambda: None, default_cafile=None,
            create_context=fake_create)
        self.assertEqual(ctx, ("ctx", "/etc/ssl/cert.pem"))
        self.assertEqual(calls, ["/etc/ssl/cert.pem"])

    def test_context_default_when_no_bundle(self):
        calls = []
        def fake_create(cafile=None):
            calls.append(cafile)
            return ("ctx", cafile)
        ctx = netssl.make_ssl_context(
            env={}, exists=exists_in(), certifi_where=lambda: None,
            default_cafile=None, create_context=fake_create)
        self.assertEqual(ctx, ("ctx", None))

    def test_bad_bundle_falls_back_to_default_not_unverified(self):
        calls = []
        def fake_create(cafile=None):
            calls.append(cafile)
            if cafile:
                raise ssl.SSLError("bad bundle")
            return ("default-ctx", None)
        ctx = netssl.make_ssl_context(
            env={}, exists=exists_in("/etc/ssl/cert.pem"),
            certifi_where=lambda: None, default_cafile=None,
            create_context=fake_create)
        self.assertEqual(ctx, ("default-ctx", None))
        self.assertEqual(calls, ["/etc/ssl/cert.pem", None])

    def test_real_context_verifies(self):
        ctx = netssl.make_ssl_context()
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)

    def test_no_unverified_anywhere(self):
        src = (Path(__file__).resolve().parent.parent
               / "netssl.py").read_text()
        self.assertNotIn("_create_unverified_context", src)
        self.assertNotIn("CERT_NONE", src)
        self.assertNotIn("check_hostname = False", src)
        self.assertNotIn("check_hostname=False", src)


class TestErrorHint(unittest.TestCase):
    def test_cert_error_detected_plain_and_wrapped(self):
        err = ssl.SSLCertVerificationError(
            "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify "
            "failed: unable to get local issuer certificate")
        self.assertTrue(netssl.is_cert_verify_error(err))
        wrapped = urllib.error.URLError(err)
        self.assertTrue(netssl.is_cert_verify_error(wrapped))
        self.assertTrue(netssl.is_cert_verify_error(
            Exception("<urlopen error [SSL: CERTIFICATE_VERIFY_FAILED] "
                      "certificate verify failed: unable to get local "
                      "issuer certificate (_ssl.c:1028)>")))

    def test_hint_has_workarounds_and_keeps_verification(self):
        err = ssl.SSLCertVerificationError("CERTIFICATE_VERIFY_FAILED")
        hint = netssl.ssl_error_hint(err)
        self.assertIn("Install Certificates.command", hint)
        self.assertIn("SSL_CERT_FILE=/etc/ssl/cert.pem", hint)
        self.assertIn("NOT disabled", hint)
        self.assertIn(hint, netssl.describe_error(err))

    def test_other_errors_no_hint(self):
        self.assertEqual(netssl.ssl_error_hint(Exception("timed out")), "")
        self.assertEqual(netssl.describe_error(Exception("timed out")),
                         "timed out")


class TestWiring(unittest.TestCase):
    def test_all_urllib_sites_use_netssl(self):
        root = Path(__file__).resolve().parent.parent
        for name in ("downloader.py", "a12a13.py",
                     "fakedevice_extractor.py"):
            src = (root / name).read_text()
            self.assertIn("import netssl", src, name)
            self.assertNotIn("urllib.request.urlopen", src, name)
            self.assertNotIn("build_opener(_CheckedRedirects())", src,
                             name)


if __name__ == "__main__":
    unittest.main()
