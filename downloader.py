#!/usr/bin/env python3
"""Official-source exploit/tool downloader.

OFFICIAL sources only (project GitHub releases / checkra.in), SHA-256
verified against a pinned hash or the digest published by the GitHub
releases API, cached in tools/, progress shown, hash mismatch = refuse
+ delete, confirmation explains each download first, offline mode uses
cache only. Never mirrors or random sites.
"""
import hashlib, json, os, platform, re, time, urllib.request
import host_platform
import netssl
from pathlib import Path, PurePosixPath
from urllib.parse import urlparse

HERE = Path(__file__).resolve().parent
TOOLS = HERE / "tools"
ALLOWED_HOSTS = {"github.com", "api.github.com",
                 "objects.githubusercontent.com",
                 "release-assets.githubusercontent.com", "raw.githubusercontent.com",
                 "checkra.in", "assets.checkra.in", "havoc.app"}
GH = "https://github.com/"
CK = "754bb6ec4747b2e700f01307315da8c9c32c8b5816d0fe1e91d1bdfc298fe07b"
CATALOG = {
    "palera1n": {
        "version": "v2.4",
        "desc": "palera1n v2.4 - checkm8 jailbreak A8-A11, iOS 15+ "
                "(official palera1n GitHub release)",
        "pinned": {
            "x86_64": ("palera1n-macos-x86_64",
                       GH + "palera1n/palera1n/releases/download/v2.4/"
                            "palera1n-macos-x86_64",
                       "a1a798c4b9d9f0c74794f7d8c3bd3a4c01eee1c874b4980096d26e9403293047"),
            "arm64": ("palera1n-macos-arm64",
                      GH + "palera1n/palera1n/releases/download/v2.4/"
                           "palera1n-macos-arm64",
                      "950c357b6ae5df36128f6e42a3c6d371e55aeb69a5afcde276f096276210d0c9"),
        }},
    "checkra1n": {
        "version": "0.12.4",
        "desc": "checkra1n 0.12.4 beta - checkm8 jailbreak A7-A11, "
                "iOS 12.0-14.8.1 (official checkra.in; Intel/Rosetta)",
        "pinned": {
            "x86_64": ("checkra1n-beta-0.12.4.dmg",
                       "https://checkra.in/assets/downloads/macos/" + CK +
                       "/checkra1n%20beta%200.12.4.dmg", CK),
            "arm64": ("checkra1n-beta-0.12.4.dmg",
                      "https://checkra.in/assets/downloads/macos/" + CK +
                      "/checkra1n%20beta%200.12.4.dmg", CK),
        }},
    "dopamine": {
        "desc": "Dopamine IPA (latest official opa334/Dopamine GitHub "
                "release) - rootless jailbreak, sideload/TrollStore install",
        "api": ("https://api.github.com/repos/opa334/Dopamine/releases/latest",
                ".ipa"),
        "name_contains": ("dopamine",), "name_excludes": ("trollstore",)},
    "trollstore": {
        "desc": "TrollStore (latest official opa334/TrollStore GitHub "
                "release) - permanent IPA install, not a jailbreak",
        "api": ("https://api.github.com/repos/opa334/TrollStore/releases/latest",
                ".tar"),
        "name_contains": ("trollstore",),
        "name_excludes": ("lite", "persistencehelper", "helper")},
    "trollstorelite": {
        "version": "2.1.1",
        "desc": "TrollStore Lite 2.1.1 .deb by opa334 (official Havoc "
                "repository package com.opa334.trollstorelite) - "
                "jailbroken devices only, depends on ldid",
        "pinned": {
            "rootless": ("com.opa334.trollstorelite_2.1.1_iphoneos-arm64.deb",
                         "https://havoc.app/api/download/package/"
                         "69cd95cc6779df9c5f279ab6/"
                         "com.opa334.trollstorelite_2.1.1_iphoneos-arm64.deb",
                         "61ffce0715de3043abaf995c303a5975ecae87a406eff9219b15d7d0bba17b33"),
            "rootful": ("com.opa334.trollstorelite_2.1.1_iphoneos-arm.deb",
                        "https://havoc.app/api/download/package/"
                        "69cd95cc6779df9c5f279ab6/"
                        "com.opa334.trollstorelite_2.1.1_iphoneos-arm.deb",
                        "15901a97f599bf38f4e919ec782f63b66d0a3d87cccecf04184c62ea70578aba"),
        }},
    "tsschecker": {
        "desc": "tsschecker (tihmstar lineage) - save SHSH2 blobs for "
                "signed versions",
        "manual": "tsschecker is unavailable as a verified download here: "
                  "the AthenaCN fork publishes no GitHub release asset "
                  "with a SHA-256 digest this tool can verify (no "
                  "releases/no digest), so nothing is fetched. Build or "
                  "obtain tsschecker yourself from the project you trust, "
                  "put it on PATH, then re-run save-blobs."},
    "futurerestore": {
        "desc": "futurerestore - restore with saved SHSH blobs",
        "manual": "futurerestore is unavailable as a verified download "
                  "here: its nightly release assets publish no SHA-256 "
                  "digest this tool can verify (no digest), so nothing "
                  "is fetched. Obtain it yourself from the official "
                  "futurerestore project releases and verify it "
                  "manually before use."},
    "legacy-ios-kit": {
        "desc": "Legacy iOS Kit (LukeZGD) - restore/downgrade/ramdisk "
                "helper; cloned from official GitHub by the flows",
        "manual": "Flows clone https://github.com/LukeZGD/"
                  "Legacy-iOS-Kit directly (git), no binary download."},
    "sshrd": {
        "desc": "SSHRD_Script (verygenericname) - SSH ramdisk for "
                "checkm8 A7-A11; cloned from official GitHub",
        "manual": "Rescue flow clones https://github.com/"
                  "verygenericname/SSHRD_Script --recursive (git)."},
    "libimobiledevice": {
        "version": "Legacy iOS Kit @63179c3",
        "desc": "libimobiledevice tools (irecovery/ideviceinfo/iproxy + "
                "libraries) from Legacy iOS Kit (LukeZGD) - the "
                "libimobiledevice project itself publishes no prebuilt "
                "macOS/Linux binaries, so these are LukeZGD's builds, "
                "pinned to one commit and SHA-256 verified per file",
        "bundle": True},
}


# --- libimobiledevice bundle (v2.8) -----------------------------------
# Source honesty: libimobiledevice/libirecovery publish source tarballs
# only, no prebuilt macOS/Linux binaries. Legacy iOS Kit (LukeZGD)
# ships prebuilt universal-macOS / Linux builds in its repo; we pin
# ONE commit and verify every file's SHA-256 (computed from that
# commit's bytes). Any mismatch = refuse + delete that file.
LIK_COMMIT = "63179c3b4fe9d070bb0026f76feff8e763d1f37d"
LIK_RAW = ("https://raw.githubusercontent.com/LukeZGD/Legacy-iOS-Kit/"
           + LIK_COMMIT + "/bin/")
LIK_BUNDLES = {
 "macos": [
  ("irecovery","90aaf2dd3c5f66f57f5ad3a1eb4a4599517628eb3b0fcca52ffe32c2654203db"),
  ("ideviceinfo","0046ec32492107b9c76f23c22d764bf9f50151d9d1f59c555ca12b452f43e5e4"),
  ("iproxy","502685ee4cf721e93e89ca8755e76ec4b5b321443ad71385ad69c29b55d19ca9"),
  ("lib/libideviceactivation-1.0.2.dylib","1d1819668dc8125e74c8703d9cf8f3c11856126e4527670530c082b69b8abba7"),
  ("lib/libimobiledevice-1.0.6.dylib","85b1a7ee1a913dc27e57d6a4b7ad48ed5b7d33a841e8bf62a87a0b73bb83754c"),
  ("lib/libimobiledevice-glue-1.0.0.dylib","edecb8d6ccb2517a49abc1f5b535bcd58460501e6970039666c5852634801230"),
  ("lib/libirecovery-1.0.5.dylib","29180bf0ac15c0ec45232a61bf80e56d0395daedd8ceee354a57c2877e73bd4e"),
  ("lib/libplist-2.0.12.dylib","f28e8dec07e6d29f51a3d7bface798bd2698cd974f26de98f8f95730f5aa14b8"),
  ("lib/libtatsu.0.dylib","836bdaf5a79694ce79057d43c365a0507b8bccb2bf82edcccafb5a377fb32087"),
  ("lib/libusbmuxd-2.0.7.dylib","6bc2a936a669fd757d40561364577c58e11263604d3271a64dfaf17f99db94c5")],
 "linux/x86_64": [
  ("irecovery","ae4a77a654a36885a5ac000a89fbbb3462605ab4970f0cec54b953e8d5f25510"),
  ("ideviceinfo","2129864ee582a630dfad772cf93cd5745226653ffc1fb05b351c71f7e01e91bd"),
  ("iproxy","50ccd2507218ed98ac8793a02697d2ac8dfd6e8fbaf50215e0b13c3639a7de55"),
  ("lib/libcrypto.so.35","bf2f5b2a27150bd578c658c43894f49486880719700968bfc1100bcac6ec9194"),
  ("lib/libssl.so.35","f27de5b2e2efac1493fca146002968fdf1aa575c754b4ccc07cdce1b94fa3969")],
 "linux/arm64": [
  ("irecovery","4a1546ec2a3ca206a18248f918423bdbc541a4c21568f365a19d6d7d996e3a78"),
  ("ideviceinfo","2e4f0ac4dfdfdcc28391f887e2411b3a576fef765daac1113ba309a86716c298"),
  ("iproxy","0e1adb534315b00da989c2442405ef790f4c35e519b0d20590c59e8fcdc86550"),
  ("lib/libcrypto.so.35","67d5aae9a6827f04124577d1a18fbd6592a61f29aebfc1be9b1a1864d6a955cb"),
  ("lib/libssl.so.35","9569682cfe32fb2bde79c3bceece01c560abd9e6b985087bbad6f1d519088a39")],
}
def bundle_platform(host=None):
    host = host or host_platform.detect()
    if host["is_macos"]: return "macos"
    if host["is_linux"] and host["arch"] in ("x86_64","arm64"):
        return "linux/" + host["arch"]
    return None
def bundle_files(host=None):
    plat = bundle_platform(host)
    if not plat: return None
    return [(rel, LIK_RAW + plat + "/" + rel, sha)
            for rel, sha in LIK_BUNDLES[plat]]

MAX_DOWNLOAD_BYTES = 512 * 1024 * 1024
MAX_API_BYTES = 5 * 1024 * 1024
_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
_ARCH_TOKENS = ("x86_64", "arm64", "aarch64", "amd64", "x64")
_OTHER_OS = ("linux", "windows", "win64", "android", ".exe", ".msi")

def _host_ok(url):
    """HTTPS only, official host only. http:// is refused even on an
    allowed host (no plaintext downgrade)."""
    try:
        u = urlparse(str(url or ""))
    except Exception:
        return False
    return u.scheme == "https" and u.hostname in ALLOWED_HOSTS

def _sanitize_name(name):
    """Basename-only asset filename, or None if unusable. Directory
    components (../, absolute paths, backslashes) never survive."""
    raw = str(name or "").replace("\\", "/").strip()
    base = PurePosixPath(raw).name.strip()
    if not base or base in (".", "..") or "\x00" in base:
        return None
    if base.startswith(".") and base not in (".ipa",):
        base = base.lstrip(".")
        if not base:
            return None
    return base

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

class _CheckedRedirects(urllib.request.HTTPRedirectHandler):
    """Every redirect hop must stay https + official host."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not _host_ok(newurl):
            raise ValueError(f"refused redirect to non-official/insecure "
                             f"URL: {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)

def _open_checked(url, timeout=120):
    if not _host_ok(url):
        raise ValueError(f"refused non-official/insecure URL: {url}")
    req = urllib.request.Request(
        url, headers={"User-Agent": "FakeDevice-Extractor",
                      "Accept": "application/vnd.github+json"})
    opener = netssl.https_opener(_CheckedRedirects())
    resp = opener.open(req, timeout=timeout)
    final = resp.geturl() if hasattr(resp, "geturl") else url
    if not _host_ok(final):  # final redirect host recheck
        try:
            resp.close()
        except Exception:
            pass
        raise ValueError(f"refused final redirect URL: {final}")
    return resp

def _fetch_api_json(api_url):
    with _open_checked(api_url, timeout=30) as r:
        data = r.read(MAX_API_BYTES + 1)
    if len(data) > MAX_API_BYTES:
        raise ValueError("release API response too large")
    return json.loads(data.decode())

def _arch_ok(name, arch):
    """Reject assets clearly built for another OS/arch. If an arch was
    requested and the name carries an arch token, it must match."""
    low = name.lower()
    if any(t in low for t in _OTHER_OS):
        return False
    if arch in ("x86_64", "arm64"):
        present = [t for t in _ARCH_TOKENS if t in low]
        if present:
            want = {"x86_64": ("x86_64", "amd64", "x64"),
                    "arm64": ("arm64", "aarch64")}[arch]
            return any(t in want for t in present)
    return True

def _resolve_full(key, arch=None, fetch_json=None, host=None):
    """-> dict(name,url,sha,version) or dict(error=reason)."""
    entry = CATALOG.get(key)
    if not entry:
        return {"error": f"unknown tool {key}"}
    refusal = host_platform.download_refusal(key, host)
    if refusal:
        return {"error": refusal}
    if arch is not None:
        arch = host_platform.normalize_arch(arch)
    if entry.get("bundle"):
        files = bundle_files(host)
        if not files:
            return {"error": "no verified libimobiledevice bundle for "
                             "this host (Windows: build with MSYS2 or "
                             "supply tools/ yourself)"}
        rel, url, sha = files[0]
        return {"name": rel, "url": url, "sha": sha,
                "version": entry.get("version",""), "bundle": True}
    if "manual" in entry:
        return {"error": entry["manual"], "manual": True}
    if "pinned" in entry:
        use_arch = arch
        if use_arch is None and set(entry["pinned"]) <= {"x86_64", "arm64"}:
            use_arch = host_platform.normalize_arch(platform.machine())
        if use_arch not in entry["pinned"]:
            return {"error": f"{key}: layout/arch required "
                             f"{sorted(entry['pinned'])} "
                             f"(got {arch!r}); refusing to guess"}
        name, url, sha = entry["pinned"][use_arch]
        name = _sanitize_name(name)
        if not name or not _host_ok(url) or not _SHA_RE.match(sha or ""):
            return {"error": f"{key}: pinned entry failed validation"}
        return {"name": name, "url": url, "sha": sha,
                "version": entry.get("version", "")}
    api_url, suffix = entry["api"]
    if not _host_ok(api_url):
        return {"error": f"{key}: API URL is not official https"}
    try:
        data = fetch_json(api_url) if fetch_json is not None \
            else _fetch_api_json(api_url)
    except Exception as e:
        return {"error": "could not reach official release API "
                             f"({netssl.describe_error(e)})"}
    if not isinstance(data, dict):
        return {"error": "official release API returned unexpected data"}
    version = str(data.get("tag_name") or data.get("name") or "")
    contains = entry.get("name_contains", ())
    excludes = entry.get("name_excludes", ())
    saw_suffix = False
    for asset in data.get("assets", []) or []:
        if not isinstance(asset, dict):
            continue
        raw_name = str(asset.get("name", ""))
        if not raw_name.lower().endswith(suffix):
            continue
        saw_suffix = True
        name = _sanitize_name(raw_name)
        if not name:
            continue
        low = name.lower()
        if contains and not any(c in low for c in contains):
            continue
        if any(c in low for c in excludes):
            continue
        if not _arch_ok(name, arch):
            continue
        digest = str(asset.get("digest") or "")
        sha = digest.split(":", 1)[1].lower() \
            if digest.startswith("sha256:") else ""
        if not _SHA_RE.match(sha):
            return {"error": f"official release asset {name} has no "
                             "published SHA-256 digest; refusing "
                             "unverified download. Get it manually from "
                             "the project GitHub releases page."}
        url = str(asset.get("browser_download_url", ""))
        if not _host_ok(url):
            return {"error": f"official release asset {name} URL is not "
                             f"official https ({url}); refusing"}
        size = asset.get("size")
        if isinstance(size, int) and size > MAX_DOWNLOAD_BYTES:
            return {"error": f"official release asset {name} is "
                             f"{size} bytes, over the "
                             f"{MAX_DOWNLOAD_BYTES}-byte cap; refusing"}
        return {"name": name, "url": url, "sha": sha, "version": version}
    if saw_suffix:
        return {"error": f"no {suffix} asset matching {key} "
                         f"(name/arch filters) in latest official release"}
    return {"error": f"no {suffix} asset in latest official release"}

def resolve(key, arch=None, fetch_json=None, host=None):
    """Return (filename, url, expected_sha256) or (None, reason, None)."""
    r = _resolve_full(key, arch=arch, fetch_json=fetch_json, host=host)
    if "error" in r:
        return None, r["error"], None
    return r["name"], r["url"], r["sha"]

def _sidecar_path(tools_dir, name):
    return Path(tools_dir) / (name + ".json")

def _write_sidecar(tools_dir, key, name, sha, version):
    data = {"tool": key, "filename": name, "version": version or "",
            "sha256": sha}
    _sidecar_path(tools_dir, name).write_text(json.dumps(data, indent=1) + "\n")
    (Path(tools_dir) / (name + ".sha256")).write_text(sha + "\n")

def _quarantine(path, log, why):
    """Move a bad/symlinked dest aside so it can never be run by
    mistake. Returns quarantined path or None."""
    path = Path(path)
    if not (path.exists() or path.is_symlink()):
        return None
    stamp = time.strftime("%Y%m%d-%H%M%S")
    bad = path.with_name(path.name + f".bad-{stamp}")
    n = 1
    while bad.exists() or bad.is_symlink():
        n += 1
        bad = path.with_name(path.name + f".bad-{stamp}-{n}")
    try:
        path.rename(bad)
        log(f"Quarantined {why}: {path} -> {bad}")
        return bad
    except OSError:
        try:
            path.unlink()
            log(f"Deleted {why}: {path}")
        except OSError:
            pass
    return None

def _verified_dest(dest, sha):
    dest = Path(dest)
    return (dest.is_file() and not dest.is_symlink()
            and sha256_file(dest) == sha)

def _cached_tool(key, tools_dir, log, expected_name=None, expected_sha=None):
    """Exact-match cache lookup via JSON sidecars. No prefix matching:
    the sidecar must name this exact tool, and the file must hash to
    the sidecar digest (and to expected_sha when revalidating)."""
    tools_dir = Path(tools_dir)
    if not tools_dir.is_dir():
        return None
    for sidecar in sorted(tools_dir.glob("*.json")):
        try:
            data = json.loads(sidecar.read_text())
        except Exception:
            continue
        if not isinstance(data, dict) or data.get("tool") != key:
            continue
        name = _sanitize_name(data.get("filename", ""))
        sha = str(data.get("sha256") or "").lower()
        if not name or not _SHA_RE.match(sha):
            continue
        if expected_name and name != expected_name:
            continue
        if expected_sha and sha != expected_sha:
            continue
        if sidecar.name != name + ".json":
            continue
        dest = tools_dir / name
        if _verified_dest(dest, sha):
            log(f"{key}: using verified cache {dest} "
                f"(version {data.get('version') or '?'})")
            return dest
        if dest.exists() or dest.is_symlink():
            _quarantine(dest, log, "cache file failing its sidecar digest")
    return None

def _ensure_bundle(key, entry, tools_dir, confirm, opener, offline,
                   log, host, max_bytes):
    files = bundle_files(host)
    if not files:
        log(f"{key}: no verified bundle for this host. " +
            host_platform.libimobiledevice_guidance(host))
        return None
    tools_dir = Path(tools_dir)
    missing = [(rel,url,sha) for rel,url,sha in files
               if not _verified_dest(tools_dir/rel, sha)]
    if not missing:
        log(f"{key}: using verified cache in {tools_dir} "
            f"({entry.get('version','')}, no network)")
        return tools_dir/"irecovery"
    if offline:
        return _offline_miss(key, log)
    log(f"Download: {entry['desc']}")
    log(f"  {len(missing)} file(s) from {LIK_RAW}... "
        f"(commit {LIK_COMMIT[:7]}), each SHA-256 verified")
    if confirm is None or not confirm(key):
        log(f"{key}: download cancelled/not confirmed. Nothing fetched.")
        return None
    for rel, url, sha in missing:
        if not _host_ok(url):
            log(f"{key}: REFUSED non-official/insecure URL {url}")
            return None
        dest = tools_dir/rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_name(dest.name + ".part"); tmp.unlink(missing_ok=True)
        try:
            if opener is not None:
                got = opener(url)
                if isinstance(got,(bytes,bytearray)):
                    if len(got) > max_bytes: raise ValueError("too large")
                    tmp.write_bytes(bytes(got))
                else:
                    final = got.geturl() if hasattr(got,"geturl") else url
                    if not _host_ok(final): raise ValueError("bad redirect")
                    _stream_capped(got, tmp, max_bytes, log)
            else:
                with _open_checked(url, timeout=120) as resp:
                    _stream_capped(resp, tmp, max_bytes, log)
        except Exception as e:
            tmp.unlink(missing_ok=True)
            log(f"{key}: download failed for {rel} "
                f"({netssl.describe_error(e)}). Partial deleted.")
            return None
        if sha256_file(tmp) != sha:
            tmp.unlink(missing_ok=True)
            log(f"{key}: SHA-256 MISMATCH for {rel}. Refusing + deleted.")
            return None
        if dest.is_symlink(): _quarantine(dest, log, "symlinked destination")
        tmp.replace(dest)
        if "/" not in rel and os.name != "nt": dest.chmod(0o755)
        log(f"  verified {rel}")
    _write_sidecar(tools_dir, key, "irecovery",
                   dict((r,s) for r,u,s in files)["irecovery"],
                   entry.get("version",""))
    log(f"{key}: bundle downloaded + verified -> {tools_dir}")
    return tools_dir/"irecovery"

def ensure_tool(key, tools_dir=TOOLS, confirm=None, opener=None,
                fetch_json=None, offline=False, log=print, arch=None, host=None,
                max_bytes=MAX_DOWNLOAD_BYTES):
    entry = CATALOG.get(key)
    if not entry:
        log(f"Unknown tool: {key}")
        return None
    tools_dir = Path(tools_dir)
    if "manual" in entry:
        # Manual entries are never downloaded and never served from
        # cache, whatever happens to sit in tools/.
        log(f"{key}: {entry['manual']}")
        if key == "libimobiledevice":
            log(host_platform.libimobiledevice_guidance(host))
        return None
    if entry.get("bundle"):
        return _ensure_bundle(key, entry, tools_dir, confirm, opener,
                              offline, log, host, max_bytes)
    if "pinned" in entry:
        r = _resolve_full(key, arch=arch, host=host)
        if "error" in r:
            log(f"{key}: {r['error']}")
            return None
        dest = tools_dir / r["name"]
        if _verified_dest(dest, r["sha"]):
            try:
                _write_sidecar(tools_dir, key, r["name"], r["sha"],
                               r.get("version", ""))
            except OSError:
                pass
            log(f"{key}: using verified cache {dest} (no network)")
            return dest
        if offline and (dest.exists() or dest.is_symlink()):
            _quarantine(dest, log, "cache file failing pinned digest")
    else:
        r = None
        dest = None
        if offline:
            # Offline: exact-match verified cache only.
            return _cached_tool(key, tools_dir, log) or _offline_miss(key, log)
        # Online: revalidate against the latest official release first;
        # a stale cache is never silently used while online.
        r = _resolve_full(key, arch=arch, fetch_json=fetch_json, host=host)
        if "error" in r:
            log(f"{key}: {r['error']}")
            log(f"{key}: not using any cache while online - re-run with "
                "offline mode to use a verified cache explicitly.")
            return None
        dest = tools_dir / r["name"]
        if _verified_dest(dest, r["sha"]):
            _write_sidecar(tools_dir, key, r["name"], r["sha"], r["version"])
            log(f"{key}: cache matches latest official release "
                f"({r['version'] or '?'}) - using {dest}")
            return dest
    if offline:
        return _offline_miss(key, log)
    name, url, sha = r["name"], r["url"], r["sha"]
    if not _host_ok(url):
        log(f"{key}: REFUSED non-official/insecure URL {url}")
        return None
    log(f"Download: {entry['desc']}")
    log(f"  from {url}")
    log(f"  SHA-256 will be verified: {sha}")
    if confirm is None:
        log(f"{key}: confirmation required but none was provided - "
            "refusing to download (default is deny). Nothing fetched.")
        if dest.exists() or dest.is_symlink():
            if not _verified_dest(dest, sha):
                _quarantine(dest, log, "unverified existing file")
        return None
    if not confirm(key):
        log(f"{key}: download cancelled. Nothing fetched.")
        if (dest.exists() or dest.is_symlink()) \
                and not _verified_dest(dest, sha):
            _quarantine(dest, log, "unverified existing file")
        return None
    tools_dir.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".part")
    tmp.unlink(missing_ok=True)
    try:
        if opener is not None:
            got = opener(url)
            if isinstance(got, (bytes, bytearray)):
                if len(got) > max_bytes:
                    raise ValueError(f"download exceeds {max_bytes}-byte cap")
                tmp.write_bytes(bytes(got))
            else:  # response-like: recheck final URL, stream with cap
                final = got.geturl() if hasattr(got, "geturl") else url
                if not _host_ok(final):
                    raise ValueError(f"refused final redirect URL: {final}")
                _stream_capped(got, tmp, max_bytes, log)
        else:
            with _open_checked(url, timeout=120) as resp:
                _stream_capped(resp, tmp, max_bytes, log)
    except Exception as e:
        tmp.unlink(missing_ok=True)
        log(f"{key}: download failed "
            f"({netssl.describe_error(e)}). Partial file deleted.")
        if (dest.exists() or dest.is_symlink()) \
                and not _verified_dest(dest, sha):
            _quarantine(dest, log, "unverified existing file")
        return None
    got_sha = sha256_file(tmp)
    if got_sha != sha:
        tmp.unlink(missing_ok=True)
        log(f"{key}: SHA-256 MISMATCH (expected {sha}, got {got_sha}). "
            "Refusing + deleted. Do not use this file.")
        if (dest.exists() or dest.is_symlink()) \
                and not _verified_dest(dest, sha):
            _quarantine(dest, log, "unverified existing file")
        return None
    if dest.is_symlink():
        _quarantine(dest, log, "symlinked destination")
    tmp.replace(dest)
    _write_sidecar(tools_dir, key, name, sha, r.get("version", ""))
    if key in ("palera1n", "tsschecker", "futurerestore") \
            and os.name != "nt":
        dest.chmod(0o755)
    log(f"{key}: downloaded + SHA-256 verified -> {dest}")
    return dest

def _offline_miss(key, log):
    log(f"{key}: offline mode and no verified cache - skipping.")
    return None

def _stream_capped(resp, tmp, max_bytes, log):
    headers = getattr(resp, "headers", None) or {}
    try:
        total = int(headers.get("Content-Length") or 0)
    except Exception:
        total = 0
    if total > max_bytes:
        raise ValueError(f"download is {total} bytes, over the "
                         f"{max_bytes}-byte cap")
    done = 0
    with open(tmp, "wb") as out:
        while True:
            chunk = resp.read(1 << 16)
            if not chunk:
                break
            done += len(chunk)
            if done > max_bytes:
                raise ValueError(f"download exceeds {max_bytes}-byte cap")
            out.write(chunk)
            if total:
                print(f"\r  {done*100//total}% "
                      f"({done//1024} / {total//1024} KiB)",
                      end="", flush=True)
    if total:
        print()

def ensure_for_route(route_dict, **kw):
    return {k: ensure_tool(k, **kw) for k in route_dict.get("tools", [])}
