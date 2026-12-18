#!/usr/bin/env python3
"""Code-gated filesystem WRITE for FakeDevice Extractor.

The unlock code is a FIXED 6-digit code chosen by the tool owner and
given to the user out-of-band (in chat). It is NOT generated at
runtime and NOT stored in plaintext anywhere in this package - only a
salted SHA-256 verifier below. Max 3 attempts, then cooldown. Unlocks
ONE action, then re-locks. Entered codes are never logged.

Honest limit: 6 digits is a casual gate against random people
clicking through, not real security against someone holding this
file (offline brute force of 1,000,000 codes is trivial).

Even unlocked: /var/jb, /private/var/jb, /private/preboot, system
paths, and the Dopamine user-data paths under /var/mobile are NEVER
writable. Remote paths with shell metacharacters are refused
outright (the SCP remote operand is additionally single-quoted).
Every action shows the exact commands, needs a typed confirmation
in addition to the code, checks remotely that neither the target
nor its parent is a symlink into a protected tree, backs up the
original first (unique backup name, rc + existence/size checked),
verifies after (rc checked), re-locks in a finally block, and logs
everything.
"""
import hashlib, hmac, os, re, secrets, time
from pathlib import Path, PurePosixPath

import safety

MAX_ATTEMPTS = 3
COOLDOWN_SECONDS = 60
_VERIFIER_SALT = b"fakedevice-extractor-fs-write-v2"
_VERIFIER_SHA256 = "1196ecb9d26b3b5400a6222ae5b2e03320cfd9cf08d82f5db8913c7fccc163e1"

def _verifier_for(code):
    return hashlib.sha256(_VERIFIER_SALT + b":" +
                          str(code).strip().encode()).hexdigest()

# Paths that stay read-only even when unlocked.
PROTECTED_PREFIXES = ("/var/jb", "/private/var/jb", "/private/preboot",
                      "/System", "/usr", "/bin", "/sbin", "/etc",
                      "/Library", "/Applications", "/private/etc",
                      "/dev", "/cores",
                      # Dopamine user-data paths (dfu_fix.PROTECTED_PATHS
                      # plus the /private/var/mobile spellings): the
                      # jailbreak's own state inside the user area.
                      "/var/mobile/Library/Dopamine",
                      "/private/var/mobile/Library/Dopamine",
                      "/var/mobile/Library/Preferences/"
                      "com.opa334.Dopamine.plist",
                      "/private/var/mobile/Library/Preferences/"
                      "com.opa334.Dopamine.plist")
# Any path component naming the jailbreak itself, wherever it sits
# under an otherwise-writable root.
_PROTECTED_COMPONENTS = {"dopamine", ".installed_dopamine", "basebins",
                         "ellekit", "ellekit.dylib"}
_PROTECTED_FILENAME_PREFIXES = ("com.opa334.dopamine", "ellekit")
# Writable roots (user data areas only).
ALLOWED_PREFIXES = ("/private/var/mobile", "/var/mobile", "/private/var/tmp",
                    "/tmp", "/private/var/root")

def _normalize(path):
    p = "/" + str(path).strip().lstrip("/")
    parts = []
    for seg in p.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if parts:
                parts.pop()
            continue
        parts.append(seg)
    return "/" + "/".join(parts)

def is_protected_write_path(path):
    p = _normalize(path)
    for prefix in PROTECTED_PREFIXES:
        if p == prefix or p.startswith(prefix + "/"):
            return True, p
    for seg in p.split("/"):
        low = seg.lower()
        if low in _PROTECTED_COMPONENTS or \
                low.startswith(_PROTECTED_FILENAME_PREFIXES):
            return True, p
    for prefix in ALLOWED_PREFIXES:
        if p == prefix or p.startswith(prefix + "/"):
            return False, p
    return True, p   # default deny outside user-data roots

class UnlockGate:
    """Fixed-code gate. verifier/clock injectable for tests (tests use a
    fixture code, never the real one)."""
    def __init__(self, clock=time.monotonic, audit=None, verifier=None):
        self.clock = clock
        self.audit = audit if audit is not None else []
        self._verifier = verifier or _VERIFIER_SHA256
        self._attempts = 0
        self._cooldown_until = 0.0
        self.unlocked = False

    def in_cooldown(self):
        return self.clock() < self._cooldown_until

    def verify(self, typed):
        now = self.clock()
        ok = False
        if self.unlocked:
            ok = False  # one unlock already granted; no replay
        elif now < self._cooldown_until:
            ok = False
        else:
            self._attempts += 1
            ok = hmac.compare_digest(_verifier_for(typed), self._verifier)
            if ok:
                self.unlocked = True
                self._attempts = 0
            elif self._attempts >= MAX_ATTEMPTS:
                self._attempts = 0
                self._cooldown_until = now + COOLDOWN_SECONDS
        self.audit.append({"event": "fs-unlock-success" if ok else "fs-unlock-failure",
                           "time": time.strftime("%Y-%m-%dT%H:%M:%S"),
                           "attempts": self._attempts,
                           "cooldown": self.in_cooldown()})
        return ok

    def lock(self):
        self.unlocked = False

def _q(path):
    return "'" + str(path).replace("'", "'\\''") + "'"

# Remote paths: absolute, conservative charset only. Anything with
# shell metacharacters, whitespace, quotes, globs or substitution is
# refused before it can reach ssh/scp, quoted or not.
_REMOTE_PATH_OK = re.compile(r"/[A-Za-z0-9._+@%:=,-]+"
                             r"(/[A-Za-z0-9._+@%:=,-]+)*/?")

def _local_operand(local_path):
    """Local scp operand with option-injection guard: a local file
    named like an option (-oProxyCommand=...) is forced relative."""
    s = str(local_path)
    if s.startswith("-"):
        return "./" + s
    return s

def plan_action(action, remote_path, local_path=None, mode=None, owner=None):
    """Pure: validate + describe a write action. Returns (ok, reason, steps).
    Steps are dicts: {kind: check|backup|write|verify, cmd: [...]} using
    ssh/scp argv form so safety.guard classifies them. The backup step's
    destination carries a {backup_dir}/{backup_name} placeholder;
    execute() substitutes a unique name so backups never overwrite
    each other or a same-named file already in the report folder."""
    raw = str(remote_path or "")
    if not raw.startswith("/") or not _REMOTE_PATH_OK.fullmatch(raw):
        return False, (f"REFUSED: remote path {raw!r} is not a plain "
                       "absolute path (shell metacharacters, whitespace, "
                       "quotes and globs are never accepted)"), []
    protected, norm = is_protected_write_path(raw)
    if protected:
        return False, (f"REFUSED: {norm} is protected/system - never writable, "
                       "even unlocked (/var/jb + /private/preboot hold the "
                       "active Dopamine bootstrap)"), []
    if norm in ALLOWED_PREFIXES and action != "mkdir":
        return False, (f"REFUSED: {norm} is a writable root itself; "
                       "refusing to delete/chmod/chown/replace the root"), []
    parent = str(PurePosixPath(norm).parent)
    steps = []
    # Symlink pre-check (read-only): where do target and parent
    # actually resolve on the device? execute() aborts if either
    # resolves into a protected tree.
    steps.append({"kind": "check",
                  "cmd": ["ssh", "-p", "2222", "root@127.0.0.1",
                          f"echo FDE_TARGET_LINK=$(readlink {_q(norm)} "
                          "2>/dev/null); "
                          f"echo FDE_PARENT_LINK=$(readlink {_q(parent)} "
                          "2>/dev/null); "
                          f"echo FDE_PARENT_REAL=$(cd {_q(parent)} "
                          "2>/dev/null && pwd -P); "
                          f"if test -e {_q(norm)} -o -L {_q(norm)}; "
                          "then echo FDE_EXISTS=1; else echo FDE_EXISTS=0; "
                          "fi; "
                          f"echo FDE_SIZE=$(wc -c < {_q(norm)} "
                          "2>/dev/null); "
                          f"ls -ld {_q(norm)} 2>/dev/null"],
                  "note": "symlink check: abort if target or parent "
                          "resolves into a protected tree"})
    if action in ("upload", "replace", "delete", "chmod", "chown"):
        steps.append({"kind": "backup",
                      "cmd": ["scp", "-P", "2222", "-o", "StrictHostKeyChecking=no",
                              f"root@127.0.0.1:{_q(norm)}",
                              "{backup_dir}/{backup_name}"],
                      "note": "download original to report folder first "
                              "(skipped only if the check step proves "
                              "the file does not exist yet)"})
    if action == "upload" or action == "replace":
        if not local_path:
            return False, "upload/replace needs a local file", []
        steps.append({"kind": "write",
                      "cmd": ["scp", "-P", "2222", "-o", "StrictHostKeyChecking=no",
                              _local_operand(local_path),
                              f"root@127.0.0.1:{_q(norm)}"]})
    elif action == "delete":
        steps.append({"kind": "write",
                      "cmd": ["ssh", "-p", "2222", "root@127.0.0.1",
                              f"rm {_q(norm)}"]})
    elif action == "chmod":
        if not re.fullmatch(r"[0-7]{3,4}", str(mode or "")):
            return False, "chmod needs an octal mode like 644", []
        steps.append({"kind": "write",
                      "cmd": ["ssh", "-p", "2222", "root@127.0.0.1",
                              f"chmod {mode} {_q(norm)}"]})
    elif action == "chown":
        if not re.fullmatch(r"[A-Za-z0-9_.-]+(:[A-Za-z0-9_.-]+)?", str(owner or "")):
            return False, "chown needs owner[:group] like mobile:mobile", []
        steps.append({"kind": "write",
                      "cmd": ["ssh", "-p", "2222", "root@127.0.0.1",
                              f"chown {owner} {_q(norm)}"]})
    elif action == "mkdir":
        steps.append({"kind": "write",
                      "cmd": ["ssh", "-p", "2222", "root@127.0.0.1",
                              f"mkdir -p {_q(norm)}"]})
    else:
        return False, f"unknown action {action}", []
    if action == "delete":
        verify = f"test ! -e {_q(norm)} && echo FDE_DELETED=1"
    elif action == "mkdir":
        verify = f"ls -ld {_q(norm)}"
    elif action in ("chmod", "chown"):
        verify = f"ls -l {_q(norm)}"
    else:
        verify = (f"ls -la {_q(norm)} && "
                  f"(sha256sum {_q(norm)} 2>/dev/null || "
                  f"shasum -a 256 {_q(norm)})")
    steps.append({"kind": "verify",
                  "cmd": ["ssh", "-p", "2222", "root@127.0.0.1", verify]})
    steps.append({"kind": "undo",
                  "note": "undo: re-upload the backed-up original from the "
                          "report folder (upload action), or delete a "
                          "newly-created file"})
    return True, norm, steps

def _parse_check_output(out, norm):
    """Parse the check step. Returns (problem_or_None, exists, size).
    exists is True/False, or None if the output carried no marker
    (unknown -- backup failure then aborts rather than assuming a
    new file)."""
    parent = str(PurePosixPath(norm).parent)
    fields = {}
    for line in str(out or "").splitlines():
        m = re.match(r"(FDE_[A-Z_]+)=(.*)$", line.strip())
        if m:
            fields[m.group(1)] = m.group(2).strip()
        # ls -ld fallback: symlink arrow target
        m = re.search(r"->\s*(\S+)\s*$", line)
        if m and "FDE_TARGET_LINK" not in fields:
            fields["FDE_TARGET_LINK"] = m.group(1)
    for key, base in (("FDE_TARGET_LINK", parent),
                      ("FDE_PARENT_LINK", str(PurePosixPath(parent).parent))):
        target = fields.get(key, "")
        if target:
            resolved = target if target.startswith("/") \
                else _normalize(base + "/" + target)
            protected, resolved = is_protected_write_path(resolved)
            if protected:
                return (f"{key} resolves to protected {resolved} "
                        "(symlink into a protected tree)"), None, None
    parent_real = fields.get("FDE_PARENT_REAL", "")
    if parent_real:
        resolved = _normalize(parent_real + "/" + PurePosixPath(norm).name)
        protected, resolved = is_protected_write_path(resolved)
        if protected:
            return (f"parent resolves to protected {parent_real} "
                    "(symlink into a protected tree)"), None, None
    exists = {"1": True, "0": False}.get(fields.get("FDE_EXISTS", ""))
    size = None
    if re.fullmatch(r"\d+", fields.get("FDE_SIZE", "")):
        size = int(fields["FDE_SIZE"])
    return None, exists, size

def execute(action, remote_path, gate, runner, confirm, log,
            local_path=None, mode=None, owner=None, backup_dir=None):
    """Run a gated write. runner(cmd)->(rc,out); confirm(word,prompt)->bool.
    Blocked entirely without a successful unlock. The gate is
    re-locked in a finally block: one unlock, one action, whatever
    happens (refusal, abort, failure, exception)."""
    if not gate.unlocked:
        log("BLOCKED: filesystem write is locked. Enter the owner "
            "6-digit code first.")
        return False
    try:
        ok, reason, steps = plan_action(action, remote_path, local_path,
                                        mode, owner)
        if not ok:
            log(reason)
            return False
        norm = reason
        for step in steps:
            if "cmd" in step:
                log(f"  [{step['kind']}] {' '.join(step['cmd'])}")
            if step.get("note"):
                log(f"  {step['note']}")
        if not confirm("FS-WRITE", f"{action} {norm} - exact commands above."):
            log("Aborted at confirmation. Nothing was written.")
            return False
        safety.set_context(write_allowed=True, confirmed=True,
                           confirmations=10)
        backup_dir = Path(backup_dir or ".")
        backup_dir.mkdir(parents=True, exist_ok=True)
        backup_name = (f"{PurePosixPath(norm).name}.bak-"
                       f"{time.strftime('%Y%m%d-%H%M%S')}-"
                       f"{secrets.token_hex(4)}")
        exists, remote_size = None, None
        for step in steps:
            if step["kind"] == "check":
                rc, out = runner(step["cmd"])
                if out.strip():
                    log(out.rstrip())
                if rc != 0:
                    log(f"Symlink/existence check FAILED (rc={rc}). "
                        "Nothing was written.")
                    return False
                problem, exists, remote_size = _parse_check_output(out, norm)
                if problem:
                    log(f"REFUSED: {problem}. Nothing was written.")
                    return False
            elif step["kind"] == "backup":
                if exists is False:
                    log("  check proved no existing file - no backup "
                        "needed (new file)")
                    continue
                cmd = [c.replace("{backup_dir}", str(backup_dir))
                        .replace("{backup_name}", backup_name)
                       for c in step["cmd"]]
                rc, out = runner(cmd)
                saved = backup_dir / backup_name
                if rc != 0 or not saved.is_file():
                    log(f"Backup FAILED (rc={rc}, saved file "
                        f"{'missing' if not saved.is_file() else 'present'}"
                        "). Refusing to write without a verified backup; "
                        "nothing was written.")
                    return False
                if remote_size is not None \
                        and saved.stat().st_size != remote_size:
                    log(f"Backup size mismatch (local "
                        f"{saved.stat().st_size} != remote {remote_size}). "
                        "Refusing to write; nothing was written.")
                    return False
                digest = hashlib.sha256(saved.read_bytes()).hexdigest()
                log(f"  backup saved: {saved} "
                    f"size={saved.stat().st_size} sha256={digest}")
                (backup_dir / "backup-manifest.txt").write_text(
                    f"{norm}\nbackup={backup_name}\n"
                    f"size={saved.stat().st_size}\nsha256={digest}\n")
            elif step["kind"] in ("write", "verify"):
                rc, out = runner(step["cmd"])
                if out.strip():
                    log(out.rstrip())
                if rc != 0:
                    if step["kind"] == "write":
                        log(f"Write FAILED (rc={rc}). Original backup is "
                            f"in {backup_dir} - undo by re-uploading it.")
                    else:
                        log(f"Verify FAILED (rc={rc}) after {action} "
                            f"{norm}. Check the device before trusting "
                            "this action; backup is in "
                            f"{backup_dir}.")
                    return False
        log(f"Done + verified: {action} {norm}. Write mode re-locked.")
        return True
    except Exception as exc:  # runner/IO failure: fail closed, re-lock
        log(f"Filesystem write FAILED ({type(exc).__name__}: {exc}). "
            "Write mode re-locked; check the device state.")
        return False
    finally:
        gate.lock()   # one unlock = one action, then re-lock
        safety.set_context()
