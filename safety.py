#!/usr/bin/env python3
"""Safety layer for FakeDevice Extractor.

Every external command the tool runs goes through guard() first:
- protected jailbreak paths (/var/jb, /private/var/jb,
  /private/preboot) can never be written/deleted. The only exemptions
  are a few ANCHORED, full-match package-manager commands (TrollStore
  Lite / .deb install / preset / boot-loop removal) in their explicit
  context; a compound command that merely *contains* an exempt
  substring is never exempt;
- commands are classified read / write / boot / download / local and
  recorded in COMMAND_LOG so tests (and users) can audit exactly what ran;
- write/boot commands require BOTH write_allowed (the --write / [w]
  mode) AND a typed confirmation. A confirmation is ONE-SHOT: it is
  consumed by the first write/boot command it authorises. Multi-
  command plans must grant one confirmation per write/boot step
  (set_context(..., confirmations=N) or grant_confirmations(N)) --
  a single confirmation no longer silently authorises every later
  write in the process;
- unknown binaries are refused (allowlist).
"""
import fnmatch
import re

PROTECTED = ("/var/jb", "/private/var/jb", "/private/preboot")
# Segment forms of the protected roots, for wildcard/relative matching.
_PROTECTED_SEGS = (("var", "jb"), ("private", "var", "jb"),
                   ("private", "preboot"))
WRITE_VERBS = r"(rm|mv|cp|chmod|chown|mkdir|rmdir|touch|tee|dd|truncate|ln|install)"
READ_VERBS = {"ls", "cat", "du", "df", "stat", "readlink", "grep", "head",
              "tail", "wc", "find", "mount", "uname", "uptime", "sw_vers",
              "sysctl", "ioreg", "kextstat", "kmutil", "ps", "nvram",
              "diskutil", "plutil", "log", "dmesg", "memory_pressure",
              "dpkg", "apt", "echo", "true", "false", "test", "[", "id",
              "whoami", "date", "sha256sum", "shasum", "md5", "file",
              "defaults", "launchctl", "screencapture", "ideviceinfo",
              "idevice_id", "iproxy", "system_profiler", "curl", "xattr",
              "lsusb", "pnputil",
              "python3", "ssh", "scp", "sftp", "tar", "zip", "unzip"}
# Binaries the tool is allowed to execute at all (basename match).
# Listing a verb here only means guard() will classify it; mutating
# uses still need write_allowed + a one-shot confirmation, and
# protected-path writes are blocked regardless.
ALLOWED_BINARIES = READ_VERBS | {
    "palera1n", "irecovery", "idevicerestore", "ideviceenterrecovery",
    "idevicescreenshot", "idevicebackup2", "killall", "reboot", "halt",
    "shutdown", "find", "chown", "chmod", "rm", "mkdir", "nvram",
    "launchctl", "uicache", "sbreload", "kill", "open", "xattr", "curl", "dpkg",
    "tsschecker", "futurerestore", "git", "img4tool", "apt", "apt-get",
    "sed", "perl", "python", "sh", "bash", "zsh", "rsync", "xargs",
    "mount", "mount_apfs", "umount", "wget", "ldrestart", "killall",
    "mv", "cp", "rmdir", "touch", "tee", "dd", "truncate", "ln",
    "install", "printf", "pwd", "cd", "command", "sort", "head",
    "sgdisk", "gdisk", "py",
}
COMMAND_LOG = []          # list of dicts: cmd, kind, allowed, reason
_CONTEXT = {"write_allowed": False, "explicit_remove": False,
            "confirmed": False, "trollstore_lite": False, "deb_install": False,
            "preset": False, "bootloop_fix": False, "_confirmations": 0}

def set_context(write_allowed=None, explicit_remove=None, confirmed=None,
                trollstore_lite=None, deb_install=None, preset=None,
                bootloop_fix=None, confirmations=None):
    """Update the guard context.

    Fields left as None keep their current value, so
    confirm_typed()'s set_context(confirmed=True) no longer wipes a
    previously set write_allowed (the old full-replace behaviour).
    set_context() with no arguments resets everything (the existing
    "finally: set_context()" idiom).

    confirmed=True grants exactly ONE write/boot authorisation;
    confirmations=N (or confirmed=N) grants N, for a confirmed
    multi-command plan. Each allowed write/boot command consumes one.
    """
    updates = {"write_allowed": write_allowed,
               "explicit_remove": explicit_remove,
               "trollstore_lite": trollstore_lite,
               "deb_install": deb_install, "preset": preset,
               "bootloop_fix": bootloop_fix}
    if all(v is None for v in updates.values()) \
            and confirmed is None and confirmations is None:
        _CONTEXT.update(write_allowed=False, explicit_remove=False,
                        confirmed=False, trollstore_lite=False,
                        deb_install=False, preset=False,
                        bootloop_fix=False, _confirmations=0)
        return
    for key, value in updates.items():
        if value is not None:
            _CONTEXT[key] = bool(value)
    if confirmations is not None:
        n = max(0, int(confirmations))
        _CONTEXT["_confirmations"] = n
        _CONTEXT["confirmed"] = n > 0
    elif confirmed is not None:
        if isinstance(confirmed, bool):
            n = 1 if confirmed else 0
        else:
            n = max(0, int(confirmed))
        _CONTEXT["_confirmations"] = n
        _CONTEXT["confirmed"] = n > 0

def grant_confirmations(n):
    """Grant n one-shot write/boot authorisations (confirmed plan)."""
    _CONTEXT["_confirmations"] = max(0, int(n))
    _CONTEXT["confirmed"] = _CONTEXT["_confirmations"] > 0

def clear_context():
    set_context()

def context():
    return dict(_CONTEXT)

def reset_log():
    COMMAND_LOG.clear()

def _base_name(text):
    """Basename of argv[0], Windows-aware: backslash separators and a
    trailing .exe are normalized (C:\\tools\\ssh.exe -> ssh) so the
    allowlist/classifier see the same name on every host."""
    stripped = text.strip()
    if not stripped:
        return ""
    base = stripped.split()[0].replace("\\", "/").rsplit("/", 1)[-1]
    if base.lower().endswith(".exe"):
        base = base[:-4]
    return base

def _text(cmd):
    if isinstance(cmd, (list, tuple)):
        return " ".join(str(c) for c in cmd)
    return str(cmd)

# ------------------------------------------------------- protected paths
def _path_segments(token):
    """Segments of a path-ish token, or None if it isn't path-ish.

    Handles quotes, scp host:path operands, // and /./ collapsing,
    ../ and ./ prefixes, and trailing punctuation."""
    t = token.strip().strip("'\"`;,()[]{}<>")
    if not t or t.startswith("-"):
        return None
    # scp operand root@127.0.0.1:/var/jb/x or host:'var/jb'
    m = re.match(r"^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+:(.+)$", t)
    if m:
        t = m.group(1).strip("'\"")
    if "/" not in t:
        return None
    segs = []
    for seg in t.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            # Keep .. as a marker segment: ../var/jb must still match
            # the protected subsequence, and a/../var/jb likewise.
            segs.append(seg)
            continue
        segs.append(seg.strip("'\")]};,"))
    return segs or None

def _segs_match_protected(segs):
    """True if path segments name, are under, or could glob-match a
    protected root (contiguous subsequence, fnmatch per segment)."""
    if not segs:
        return False
    for prot in _PROTECTED_SEGS:
        for start in range(len(segs)):
            window = segs[start:start + len(prot)]
            if len(window) < len(prot):
                # Token is a prefix of a protected root only if it is
                # anchored at the filesystem root (start==0 handled by
                # caller passing absolute flag via leading empty seg
                # already stripped); a bare "var" must not match.
                continue
            if all(fnmatch.fnmatchcase(w, p) or fnmatch.fnmatchcase(p, w)
                   for w, p in zip(window, prot)):
                return True
    return False

def _mentions_protected(text):
    """Any token in the command naming/globbing a protected path.
    Also catches a bare wildcard root (/*, /private/*, /var/*) that
    would expand over a protected root."""
    for token in re.split(r"\s+", text):
        segs = _path_segments(token)
        if segs and _segs_match_protected(segs):
            return True
        t = token.strip("'\"`;,()")
        # /* /var/* /private/* /private/var/* style broad globs
        if re.fullmatch(r"/(\*|var/\*|private/\*|private/var/\*)", t):
            return True
        if re.fullmatch(r"/(var|private|private/var)/[A-Za-z]*\*.*", t):
            return True
    return False

# ---------------------------------------------------------- mutating use
def _is_mutating(text):
    """True if the (remote or direct) command text mutates state.
    Read-only forms (dpkg -l, plutil -lint, mount with no args,
    nvram -p, sed without -i, launchctl list, ...) are not mutating."""
    # Windows forms: C:\\tools\\rm.exe -> C:/tools/rm for verb checks.
    t = re.sub(r"\.exe\b", "", text.replace("\\", "/"), flags=re.I)
    if re.search(rf"(^|[;&|(`]\s*|\s|\$\(){WRITE_VERBS}\b", t):
        return True
    # redirection to a real file (not /dev/null, not fd dup 2>&1)
    if re.search(r"(?<![0-9])>>?\s*(?!/dev/null\b)(?!&)[^\s;&|]", t) \
            or re.search(r"[0-9]>>?\s*(?!/dev/null\b)(?!&)[^\s;&|]", t) \
            or re.search(r">\|", t) or re.search(r"<>\s*\S", t):
        return True
    # Command position: start, after a separator, in $(...), after
    # sudo, optionally via a path prefix (/var/jb/usr/bin/dpkg).
    # This keeps mere mentions (`command -v uicache`,
    # `ls /var/jb/usr/bin/uicache`) from counting as execution.
    pos = (r"(?:^|[;&|]\s*|&&\s*|\|\|\s*|\$\(\s*|`\s*|\bsudo\s+)"
           r"(?:[A-Za-z0-9._:/-]*/)?")
    checks = [
        pos + WRITE_VERBS + r"\b",  # /path/rm, C:/tools/rm(.exe stripped)
        pos + r"sed\b[^;&|]*\s(-i\b|--in-place)",      # sed -i
        pos + r"perl\b[^;&|]*\s(-i\b|-e\b|-E\b)",      # perl -i / -e code
        pos + r"python3?\b[^;&|]*\s-c\b",              # python -c code
        pos + r"(sh|bash|zsh)\b[^;&|]*\s-c\b",         # shell -c code
        pos + r"rsync\b",                              # rsync (--delete risk)
        pos + r"tar\b[^;&|]*\s-?[A-Za-z]*[cxru][A-Za-z]*(\s|$)",  # tar c/x/r/u
        pos + r"unzip\b",
        pos + r"(sgdisk|gdisk)\b[^;&|]*\s(-d|-n|-c|-t|-z|-Z|-o|-e|-a|-b|-l\s*\S+\.bin|--delete|--new|--change-name|--typecode|--zap|--clear|--load-backup)",  # GPT edits (not -p/-l print)
        pos + r"diskutil\b[^;&|]*\b(apfs\s+(deleteVolume|deleteContainer|resizeContainer|addVolume|encryptVolume|decryptVolume)|erase|partition|unmount|mount)\b",
        pos + r"zip\b[^;&|]*\s-\S",                    # zip writing archive
        pos + r"defaults\s+(write|delete|import|rename)\b",
        pos + r"plutil\s+(-replace|-insert|-remove|-convert|-create|-o)\b",
        pos + r"launchctl\s+(load|unload|kickstart|bootout|bootstrap|"
        r"enable|disable|remove|start|stop|asuser|bsexec)\b",
        pos + r"mount(_apfs)?\s+\S",                   # mount with args
        pos + r"umount\b",
        pos + r"dpkg\s+(-i|--install|-r|--remove|-P|--purge|--unpack|"
        r"--configure|--force\S*)\b",
        pos + r"(apt|apt-get)\s+(install|remove|purge|update|upgrade|"
        r"dist-upgrade|full-upgrade|autoremove|clean)\b",
        pos + r"nvram\s+(-d\b|-c\b|['\"]?[A-Za-z0-9._-]+['\"]?\s*=)",
        pos + r"(reboot|halt|shutdown|killall|kill|sbreload|uicache|"
        r"ldrestart)\b",
        pos + r"find\b[^;&|]*\s-(delete|exec|execdir|ok|okdir)\b",
        pos + r"xargs\b[^;&|]*\b(rm|mv|cp|chmod|chown|mkdir|rmdir|"
        r"touch|tee|dd|truncate|ln|install|sed|perl|sh|bash|tar|"
        r"rsync|unzip)\b",
        pos + r"curl\b[^;&|]*\s(-o\b|-O\b|--output\b|-T\b|--upload-file\b)",
        pos + r"wget\b",
        pos + r"git\s+(clone|checkout|reset|pull|fetch|push|clean|rm|mv)\b",
        r"\bsetenv\b", r"\bsaveenv\b",
        r"\bchmod\b", r"\bchown\b",
    ]
    return any(re.search(rx, t) for rx in checks)

def touches_protected(command):
    """True if a command would write/delete a protected path.

    Conservative by design: if a protected path is mentioned anywhere
    and the command contains any mutating construct anywhere (another
    pipeline stage, find -exec <anything>, xargs, redirection, an
    interpreter, ...), it counts. Pure reads of protected paths
    (ls/cat/du/readlink/dpkg -l/plutil -lint/mount/nvram -p) pass.
    Executing a read-only binary under /var/jb (dpkg -l) passes;
    executing a mutating one (/var/jb/usr/bin/dpkg -i ...) counts and
    needs an anchored exemption in guard()."""
    text = _text(command)
    _base = _base_name(text)
    if _base == "ssh":
        # Judge the remote command, so its first verb is in command
        # position (ssh ... /var/jb/usr/bin/dpkg -i ...).
        text = _remote_text(command)
    # scp TO a protected remote path is a write even though the verb
    # list above has no scp; scp FROM it is a read.
    if re.search(r"\bscp\b", text):
        toks = [tok for tok in re.split(r"\s+", text) if tok]
        if toks:
            dest = toks[-1]
            segs = _path_segments(dest)
            if segs and _segs_match_protected(segs):
                return True
            if re.match(r"^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+:", dest) \
                    and _mentions_protected(dest):
                return True
    if not _mentions_protected(text):
        # cd into a protected parent then write a bare child name:
        # `cd /var && rm -rf jb`, `cd /private && rm -rf preboot`
        if re.search(r"\bcd\s+['\"]?/(private/)?var['\"]?\b", text) \
                and re.search(rf"\b{WRITE_VERBS}\b[^;&|]*\b(jb|preboot)\b",
                              text):
            return True
        if re.search(r"\bcd\s+['\"]?/private['\"]?\b", text) \
                and re.search(rf"\b{WRITE_VERBS}\b[^;&|]*\bpreboot\b", text):
            return True
        return False
    if _is_mutating(text):
        return True
    # find <protected> -exec/-delete (any -exec, not just rm) and
    # xargs fed from a protected listing are covered by _is_mutating
    # for -exec; bare xargs with a protected mention is still a risk:
    if re.search(r"\bxargs\b", text):
        return True
    if re.search(r"\bfind\b[^;&|]*\s-(exec|execdir|ok|okdir|delete)\b", text):
        return True
    # Interpreter/shell executing something under a protected path
    # (command position only: `du -sh /var/jb` is a read).
    if re.search(r"(?:^|[;&|]\s*|&&\s*|\|\|\s*)(?:[A-Za-z0-9._/-]*/)?"
                 r"(python3?|perl|sh|bash|zsh)\s+['\"]?/", text):
        return True
    return False

def classify(cmd):
    """Classify a command: read | write | boot | download | local."""
    text = _text(cmd)
    stripped = text.strip()
    base = _base_name(text)
    if base == "sshrd.sh":
        return "boot"          # builds/boots an SSH ramdisk
    if base == "curl" or base == "wget" \
            or (base == "git" and re.search(r"\bgit\s+clone\b", text)):
        return "download"
    if base == "git":
        return "local"         # checkout/submodule in the pinned clone
    if base == "futurerestore":
        return "boot" if "--exit-recovery" in text else "write"
    if base == "tsschecker":
        return "download"
    if base == "palera1n":
        if re.search(r"(^|\s)-I(\s|$)", text):
            return "read"
        return "boot"          # jailbreak / recovery / force-revert actions
    if base == "pnputil":
        return "read" if "/enum-devices" in text else "write"
    if base == "pnputil":
        return "read" if "/enum-devices" in text else "write"
    if base == "irecovery":
        return _irecovery_kind(text)
    if base == "ideviceenterrecovery":
        return "boot"
    if base == "idevicerestore":
        return "write"
    if base == "ssh":
        remote = _remote_text(cmd)
        return "write" if _remote_is_write(remote) else "read"
    if base == "scp":
        # scp from device = read; scp to device = write; local = local
        toks = [tok for tok in re.split(r"\s+", stripped) if tok]
        dest = toks[-1] if toks else ""
        if re.match(r"^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+:", dest):
            return "write"
        if any(re.match(r"^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+:", tok)
               for tok in toks):
            return "read"
        return "local"
    if base in ("xattr", "mkdir", "rm", "chmod", "chown", "tar", "zip",
                "unzip", "mv", "cp", "rmdir", "touch", "ln"):
        # Local filesystem work (report folders etc.). Protected-path
        # targets are still blocked by touches_protected in guard().
        return "local"
    if base in ("reboot", "halt", "shutdown", "killall", "kill",
                "sbreload", "uicache", "ldrestart"):
        return "write"
    if base in ("sh", "bash", "zsh", "python", "python3", "perl"):
        # Running a script / -c code is never a "read".
        if re.search(r"\s(--version|-h|--help)(\s|$)", text) \
                and not re.search(r"\s-c\b", text):
            return "read"
        return "write"
    if _is_mutating(text):
        return "write"
    return "read"

def _irecovery_kind(text):
    """irecovery: only getenv/printenv/help/query are reads. setenv,
    saveenv, reboot, boot, send-file, shell, and anything unknown
    are writes (non-read commands are never waved through as read)."""
    if re.search(r"\s-q\b", text) and "-c" not in text and "-f" not in text:
        return "read"
    m = re.search(r"-c\s+['\"]?([A-Za-z]+)", text)
    if m and m.group(1) in ("getenv", "printenv", "help", "version"):
        # ...unless a second command is chained in the same -c string
        rest = text[m.end():]
        if not re.search(r"[;&|]|\b(setenv|saveenv|reboot|reset)\b"
                         r"|\sboot(\s|$)", rest):
            return "read"
        return "write"
    if "-c" in text or "-f" in text or "-s" in text or "-k" in text:
        return "write"
    # Bare irecovery / -i <id> / -v: query-ish, no command issued.
    if re.fullmatch(r"(\S+[/\\])?irecovery(\.exe)?(\s+-(i|v|q)\s*\S*)*", text.strip()):
        return "read"
    return "write"

def _remote_text(cmd):
    """The remote command string of an ssh argv, else the whole text."""
    if isinstance(cmd, (list, tuple)):
        parts = [str(c) for c in cmd]
        for i, part in enumerate(parts):
            if re.match(r"^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+$", part):
                return " ".join(parts[i + 1:])
        return " ".join(parts)
    text = str(cmd)
    m = re.search(r"\b[A-Za-z0-9._-]+@[A-Za-z0-9._-]+\s+(.*)$", text, re.S)
    return m.group(1) if m else text

def _remote_is_write(remote):
    return _is_mutating(remote)

# ------------------------------------------------------------------ NVRAM
def nvram_write_targets(cmd):
    """Variables an NVRAM write command would touch (empty if not NVRAM).
    Quoted variable names count; `nvram -c` (clear all) reports '*',
    which is never on the allowlist."""
    text = _text(cmd)
    targets = re.findall(r"\bsetenv\s+['\"]?([A-Za-z0-9._-]+)['\"]?", text)
    targets += re.findall(
        r"\bnvram\s+(?:-d\s+)?['\"]?([A-Za-z0-9._-]+)['\"]?\s*=", text)
    targets += re.findall(r"\bnvram\s+-d\s+['\"]?([A-Za-z0-9._-]+)['\"]?",
                          text)
    if re.search(r"\bnvram\s+-c\b", text):
        targets.append("*")
    # de-duplicate, keep order
    return list(dict.fromkeys(targets))

ALLOWED_NVRAM_VARS = {"auto-boot", "boot-args"}
# Mirror of v22.ALLOWED_BOOT_ARGS (kept local: safety must not import
# the plan layer). Keep the two in sync.
ALLOWED_BOOT_ARG_TOKENS = {
    "-v", "serial=3", "debug=0x14e", "keepsyms=1", "wdt=-1",
    "cs_enforcement_disable=1", "amfi_get_out_of_my_way=1",
}

def _nvram_value_problems(text):
    """Sanity-check values being written to allowlisted NVRAM vars."""
    problems = []
    # setenv <var> <value...>  /  nvram <var>=<value>
    pairs = []
    for m in re.finditer(r"\bsetenv\s+['\"]?(auto-boot|boot-args)['\"]?"
                         r"(?:\s+([^;&|]+))?", text):
        pairs.append((m.group(1), (m.group(2) or "").strip()))
    for m in re.finditer(r"\bnvram\s+['\"]?(auto-boot|boot-args)['\"]?\s*="
                         r"['\"]?([^'\";&|]*)['\"]?", text):
        pairs.append((m.group(1), m.group(2).strip()))
    for var, value in pairs:
        value = value.strip("'\"")
        if len(value) > 256:
            problems.append(f"{var} value too long")
            continue
        if re.search(r"[;&|`$<>\n\r\\]", value):
            problems.append(f"{var} value contains shell metacharacters")
            continue
        if var == "auto-boot" and value and value not in ("true", "false"):
            problems.append(
                f"auto-boot must be true/false (or cleared), not {value!r}")
        if var == "boot-args" and value:
            bad = [tok for tok in value.split()
                   if tok not in ALLOWED_BOOT_ARG_TOKENS]
            if bad:
                problems.append(
                    f"boot-args token(s) {bad} not on the allowlist "
                    f"{sorted(ALLOWED_BOOT_ARG_TOKENS)}")
    return problems

# ------------------------------------------------------------- exemptions
# Anchored full-match exemptions ONLY. The remote command (ssh) or the
# whole command must match exactly; shell separators / substitution
# anywhere disqualify it, so `dpkg -i /tmp/fde-x.deb; rm -rf /var/jb`
# is never exempt.
_SHELL_META = re.compile(r"[;&|`\n\r<>]|\$\(|\$\{|\|\|")
_BIN = r"(?:/var/jb/usr/bin/)?"
_ESSENTIAL_PACKAGES = {
    "dpkg", "apt", "apt-get", "bash", "sh", "coreutils", "base",
    "firmware", "darwin", "ldid", "openssh", "ellekit",
    "mobilesubstrate", "preferenceloader", "rocketbootstrap",
    "org.coolstar.sileo", "xyz.willy.zebra", "com.opa334.dopamine",
    "com.opa334.trollstorelite", "org.coolstar.libhooker",
    "libhooker", "substitute", "procursus-keyring",
}
def _is_essential_package(name):
    n = str(name or "").lower()
    return n in _ESSENTIAL_PACKAGES or n.startswith(
        ("com.opa334.dopamine", "org.coolstar.sileo", "ellekit"))

_TSL_PATTERNS = [
    re.compile(rf"{_BIN}dpkg\s+-i\s+/tmp/com\.opa334\.trollstorelite_"
               r"[0-9][0-9A-Za-z.+-]*_iphoneos-arm(64)?\.deb"),
    re.compile(rf"{_BIN}dpkg\s+-r\s+com\.opa334\.trollstorelite"),
    re.compile(rf"{_BIN}uicache\s+-p\s+(/var/jb)?/Applications/"
               r"TrollStoreLite\.app"),
    re.compile(rf"{_BIN}uicache\s+-a"),
]
_V22_PATTERNS = [
    (re.compile(rf"{_BIN}dpkg\s+-i\s+'?/tmp/fde-[A-Za-z0-9][A-Za-z0-9._+-]*"
                r"\.deb'?"), "deb_install"),
    (re.compile(rf"{_BIN}uicache\s+-a"), "deb_install"),
    (re.compile(rf"{_BIN}dpkg\s+-r\s+([A-Za-z0-9][A-Za-z0-9.+-]*)"),
     "bootloop_fix"),
    (re.compile(rf"{_BIN}uicache\s+-a"), "bootloop_fix"),
    (re.compile(rf"{_BIN}apt\s+update"), "preset"),
    (re.compile(rf"{_BIN}apt\s+install\s+-y\s+"
                r"[A-Za-z0-9][A-Za-z0-9.+ -]*"), "preset"),
    (re.compile(rf"{_BIN}uicache\s+-a"), "preset"),
]

def _exempt_remote(cmd):
    """Remote string eligible for exemption checks, or None."""
    text = _text(cmd)
    base = _base_name(text)
    remote = _remote_text(cmd) if base == "ssh" else text
    remote = remote.strip().strip("'\"") if base != "ssh" else remote.strip()
    if _SHELL_META.search(remote):
        return None
    return remote

def _tsl_allowlisted(cmd):
    if not _CONTEXT.get("trollstore_lite"):
        return False
    remote = _exempt_remote(cmd)
    return remote is not None and any(
        rx.fullmatch(remote) for rx in _TSL_PATTERNS)

def _v22_allowlisted(cmd):
    remote = _exempt_remote(cmd)
    if remote is None:
        return False
    for rx, ctx in _V22_PATTERNS:
        if not _CONTEXT.get(ctx):
            continue
        m = rx.fullmatch(remote)
        if not m:
            continue
        if ctx == "bootloop_fix" and m.groups() \
                and _is_essential_package(m.group(1)):
            return False
        return True
    return False

# Exact pinned SSHRD invocation (v22.rescue_plan). Any other script
# path/name/argument is refused, including ./sshrd.sh.
_SSHRD_OK = re.compile(
    r"tools/SSHRD_Script/sshrd\.sh\s+(boot|ssh|\d+\.\d+(\.\d+)?)")

def guard(cmd):
    """Return (allowed, reason, kind). Records every decision.

    An allowed write/boot command consumes one confirmation. Blocked
    commands consume nothing."""
    text = _text(cmd)
    kind = classify(cmd)
    stripped = text.strip()
    base = _base_name(text)
    allowed, reason = True, "ok"
    if base == "sshrd.sh":
        if not _SSHRD_OK.fullmatch(stripped):
            allowed, reason = False, (
                "only the exact pinned SSHRD invocation "
                "tools/SSHRD_Script/sshrd.sh <version|boot|ssh> is allowed")
    elif base and base not in ALLOWED_BINARIES:
        allowed, reason = False, f"binary not on allowlist: {base}"
    if allowed and touches_protected(text) \
            and not _tsl_allowlisted(cmd) and not _v22_allowlisted(cmd):
        # NOTE: explicit_remove deliberately does NOT bypass this.
        # The remove-jailbreak flow never script-deletes the
        # bootstrap; no context flag re-opens protected writes.
        allowed, reason = False, "protected jailbreak path write blocked"
    if allowed:
        targets = nvram_write_targets(text)
        if targets and not set(targets) <= ALLOWED_NVRAM_VARS:
            allowed, reason = False, \
                f"NVRAM write outside allowlist: {targets}"
        else:
            problems = _nvram_value_problems(text)
            if base == "irecovery":
                m = re.search(r"-c\s+(.*)$", text)
                if m and re.search(r"[;&|`$]", m.group(1)):
                    problems.append(
                        "irecovery -c argument contains shell "
                        "metacharacters / compound commands")
            if problems:
                allowed, reason = False, \
                    "NVRAM value refused: " + "; ".join(problems)
    if allowed and kind in ("write", "boot"):
        if not _CONTEXT["write_allowed"]:
            allowed, reason = False, (
                f"{kind} command blocked: write mode is off "
                "(dry-run / read-only); --write or [w] required")
        elif _CONTEXT["_confirmations"] <= 0:
            allowed, reason = False, (
                f"{kind} command without typed confirmation "
                "(confirmations are one-shot and already consumed)")
        else:
            _CONTEXT["_confirmations"] -= 1
            _CONTEXT["confirmed"] = _CONTEXT["_confirmations"] > 0
    COMMAND_LOG.append({"cmd": text, "kind": kind,
                        "allowed": allowed, "reason": reason})
    return allowed, reason, kind

def writes_issued():
    return [e for e in COMMAND_LOG if e["allowed"] and e["kind"] == "write"]

def blocked():
    return [e for e in COMMAND_LOG if not e["allowed"]]
