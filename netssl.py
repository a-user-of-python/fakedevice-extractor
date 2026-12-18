#!/usr/bin/env python3
"""Verified TLS context for every urllib download/API call.

Why this exists (v2.7): the python.org macOS build ships without a
CA bundle wired into OpenSSL unless "Install Certificates.command"
has been run, so plain urllib fails every HTTPS request with
CERTIFICATE_VERIFY_FAILED "unable to get local issuer certificate"
- even though the same URLs work fine in a browser/curl. The fix is
to point Python at a CA bundle that already exists on the system
(macOS ships /etc/ssl/cert.pem), never to disable verification.

Candidate order:
  1. $SSL_CERT_FILE (explicit user choice, if it is a real file)
  2. certifi.where() (if certifi is installed)
  3. /etc/ssl/cert.pem (macOS system bundle)
  4. common Linux bundles
  5. ssl.get_default_verify_paths().cafile
If none exists, fall back to ssl.create_default_context() (the
platform default) - verification stays ON either way.
"""
import os
import ssl
import urllib.error
import urllib.request

SYSTEM_CA_BUNDLES = (
    "/etc/ssl/cert.pem",                      # macOS
    "/etc/ssl/certs/ca-certificates.crt",     # Debian/Ubuntu
    "/etc/pki/tls/certs/ca-bundle.crt",       # Fedora/RHEL
    "/etc/ssl/certs/ca-bundle.crt",           # openSUSE
    "/usr/local/etc/openssl/cert.pem",        # misc
)


def _certifi_path():
    try:
        import certifi
        return certifi.where()
    except Exception:
        return None


def ca_bundle_candidates(env=None, certifi_where=None,
                         default_cafile=None):
    """Ordered candidate CA bundle paths (may not exist)."""
    env = os.environ if env is None else env
    out = []
    env_file = (env.get("SSL_CERT_FILE") or "").strip()
    if env_file:
        out.append(env_file)
    certifi_path = certifi_where() if certifi_where is not None \
        else _certifi_path()
    if certifi_path:
        out.append(str(certifi_path))
    out.extend(SYSTEM_CA_BUNDLES)
    if default_cafile is None:
        try:
            default_cafile = ssl.get_default_verify_paths().cafile
        except Exception:
            default_cafile = None
    if default_cafile:
        out.append(str(default_cafile))
    seen, uniq = set(), []
    for path in out:
        if path not in seen:
            seen.add(path)
            uniq.append(path)
    return uniq


def select_ca_bundle(env=None, exists=None, certifi_where=None,
                     default_cafile=None):
    """First existing candidate, or None. Pure/injectable for tests."""
    exists = os.path.isfile if exists is None else exists
    for path in ca_bundle_candidates(env=env,
                                     certifi_where=certifi_where,
                                     default_cafile=default_cafile):
        try:
            if exists(path):
                return path
        except Exception:
            continue
    return None


def make_ssl_context(env=None, exists=None, certifi_where=None,
                     default_cafile=None, create_context=None):
    """SSLContext with certificate + hostname verification ON.

    Uses the selected CA bundle when one exists; otherwise the
    platform default context. Never returns an unverified context.
    """
    create_context = ssl.create_default_context \
        if create_context is None else create_context
    bundle = select_ca_bundle(env=env, exists=exists,
                              certifi_where=certifi_where,
                              default_cafile=default_cafile)
    if bundle:
        try:
            return create_context(cafile=bundle)
        except Exception:
            # A corrupt/unreadable bundle must not silently downgrade
            # to no verification; the platform default still verifies
            # (and will surface a clear error if it cannot).
            pass
    return create_context()


def is_cert_verify_error(exc):
    """True for TLS certificate verification failures, however wrapped
    (urllib wraps ssl errors in URLError with .reason)."""
    seen = set()
    cur = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if isinstance(cur, ssl.SSLCertVerificationError):
            return True
        if "CERTIFICATE_VERIFY_FAILED" in str(cur) or \
                "unable to get local issuer certificate" in str(cur):
            return True
        cur = getattr(cur, "reason", None) or getattr(cur, "__cause__",
                                                      None)
    return False


def ssl_error_hint(exc):
    """Actionable workaround text for cert failures, else ''."""
    if not is_cert_verify_error(exc):
        return ""
    return ("TLS certificate verification failed: this Python has no "
            "usable CA bundle (common with the python.org macOS "
            "build). Verification was NOT disabled. Fix: run "
            "\"Install Certificates.command\" in /Applications/"
            "Python 3.x, or re-run with "
            "SSL_CERT_FILE=/etc/ssl/cert.pem python3 "
            "fakedevice_extractor.py, or install certifi "
            "(python3 -m pip install certifi).")


def describe_error(exc):
    """str(exc) plus the cert workaround when relevant."""
    hint = ssl_error_hint(exc)
    return f"{exc} {hint}" if hint else str(exc)


def https_opener(redirect_handler=None, context=None):
    """Opener whose HTTPS handler uses the verified context."""
    handlers = [urllib.request.HTTPSHandler(
        context=context if context is not None else make_ssl_context())]
    if redirect_handler is not None:
        handlers.append(redirect_handler)
    return urllib.request.build_opener(*handlers)


def urlopen(request, timeout=30, context=None):
    """urllib.request.urlopen with the verified context."""
    return urllib.request.urlopen(
        request, timeout=timeout,
        context=context if context is not None else make_ssl_context())
