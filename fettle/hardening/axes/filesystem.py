"""Filesystem hygiene — can a local user tamper with shared directories?

Two questions, both answered by stat and ``/proc/mounts``, with no directory walk:

1. **Is a world-writable directory missing its sticky bit?** Without it, any local
   user can delete or rename any other user's files there, regardless of who owns
   them. This is the one check here that finds real bugs on real machines.
2. **Does a separate filesystem lack ``nosuid`` / ``noexec`` / ``nodev``?** Only
   askable when the path is its own mount — you cannot set mount options on a
   directory that lives inside ``/``, so on a single-filesystem host the honest
   answer is "not applicable", not "missing".

Deliberately no walk. Lynis's equivalent (FILE-6311) scans the whole filesystem for
world-writable files and took **19 seconds** on the machine this was written against,
earning its own "long execution" warning in its own findings stream. Every other axis
here is sub-second and this one stays that way. The paths examined are a short list
the user can extend via ``[hardening] filesystem_paths``.
"""

from __future__ import annotations

import os
import re
import stat as statmod
from pathlib import Path

from . import HIGH, LOW, MEDIUM, AxisResult, Finding

# Checked in this order. `/` is here for the world-writable check only — no mount
# options are expected on a root filesystem, since you cannot noexec the thing the
# binaries live on.
DEFAULT_PATHS = ("/", "/tmp", "/var/tmp", "/dev/shm", "/home", "/var", "/boot")

# World-writable *by design* — these are shared scratch space, so the finding is a
# missing sticky bit rather than the write bit itself. Anywhere else, world-writable
# is the finding.
SHARED = frozenset({"/tmp", "/var/tmp", "/dev/shm"})

# Mount options worth having, per path. Conservative on purpose: `/var` gets `nodev`
# only, because `nosuid` there breaks package scriptlets on some distros, and a
# recommendation that breaks the system is worse than no recommendation.
WANT = {
    "/tmp": ("nosuid", "noexec", "nodev"),
    "/var/tmp": ("nosuid", "noexec", "nodev"),
    "/dev/shm": ("nosuid", "noexec", "nodev"),
    "/home": ("nosuid", "nodev"),
    "/boot": ("nosuid", "nodev"),
    "/var": ("nodev",),
}

# uid that owns system files. A name, so a test can stand in for "root" with the uid the
# suite runs as: nothing under a tmp_path is owned by uid 0.
_ROOT_UID = 0

# The directories root finds programs in. /usr/local is here because it is on root's PATH
# on every distribution and is where people drop their own binaries.
EXEC_DIRS = ("/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/local/sbin")
_MAX_EXEC_FINDINGS = 10

# Settings in fettle's own config file that hold a credential, matched by name. Only the
# name is ever reported: the first version of this check was written the same day a
# session printed that file whole and put a live key in its output.
_SECRET_KEY = re.compile(r"(api_?key|token|password|passwd|secret)", re.I)
_ASSIGN = re.compile(r"""^\s*([A-Za-z0-9_.-]+)\s*=\s*(["'])(.+?)\2\s*(#.*)?$""")

# What each missing option actually costs, and how much. `nodev` is the mildest by a
# distance — it defends against a device node planted on a filesystem you already
# have to be root to mount — so calling it medium alongside `nosuid` would flatten a
# real difference.
_OPTION_RISK = {
    "nosuid": (MEDIUM, "a setuid binary placed here would keep its privileges"),
    "noexec": (MEDIUM, "a payload written here can be executed directly"),
    "nodev":  (LOW, "a device node placed here would be honoured"),
}


def _unescape(field: str) -> str:
    """Undo the octal escaping the kernel applies to mount fields (``\\040`` = space)."""
    if "\\" not in field:
        return field
    out, i = [], 0
    while i < len(field):
        if field[i] == "\\" and field[i + 1:i + 4].isdigit() and len(field) >= i + 4:
            out.append(chr(int(field[i + 1:i + 4], 8)))
            i += 4
        else:
            out.append(field[i])
            i += 1
    return "".join(out)


def read_mounts(root: Path = Path("/")) -> dict[str, set[str]] | None:
    """Mount point -> its options. ``None`` when the table cannot be read.

    The **last** entry for a mount point wins, because that is the one in effect: a
    later mount over the same directory shadows the earlier one, and reading the first
    would report options that nothing is currently using.
    """
    src = root / "proc/mounts" if root != Path("/") else Path("/proc/mounts")
    try:
        text = src.read_text(errors="replace")
    except OSError:
        return None
    table: dict[str, set[str]] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        table[_unescape(parts[1])] = set(parts[3].split(","))
    return table


def extra_paths(cfg) -> list[str]:
    """Additional paths from ``[hardening] filesystem_paths``.

    Additive rather than a replacement: a user who wants ``/srv`` watched should not
    have to restate the built-in list to get it, and silently losing ``/tmp`` because
    someone added one entry is the kind of surprise that makes a security check
    useless. To drop a built-in path, exclude it with ``exclude_paths``.
    """
    h = getattr(cfg, "hardening", None) or {}
    if not isinstance(h, dict):
        return []
    raw = h.get("filesystem_paths") or []
    if not isinstance(raw, (list, tuple)):
        return []
    return [str(p) for p in raw if str(p).strip()]


def _owner(uid: int) -> str:
    try:
        import pwd
        return f"{pwd.getpwuid(uid).pw_name} (uid {uid})"
    except (ImportError, KeyError):
        return f"uid {uid}"


def _writable_reasons(st, *, directory: bool = False) -> list[str]:
    """Why a user other than root can change a file or directory with this stat."""
    reasons = []
    mode = statmod.S_IMODE(st.st_mode)
    if st.st_uid != _ROOT_UID:
        reasons.append(f"owned by {_owner(st.st_uid)}")
    sticky = directory and st.st_mode & statmod.S_ISVTX
    if st.st_mode & statmod.S_IWOTH and not sticky:
        reasons.append(f"writable by every user ({mode:04o})")
    elif st.st_mode & statmod.S_IWGRP and st.st_gid != 0 and not sticky:
        reasons.append(f"writable by group {_group(st.st_gid)} ({mode:04o})")
    return reasons


def _group(gid: int) -> str:
    try:
        import grp
        return f"{grp.getgrgid(gid).gr_name} (gid {gid})"
    except (ImportError, KeyError):
        return f"gid {gid}"


def exec_owner_findings(root: Path) -> tuple[list[Finding], int, list[str]]:
    """``(findings, files examined, extra rows)`` for programs in root's PATH that a
    non-root user owns or anyone can write.

    Whoever owns an executable can replace it, so when root or a sudo rule runs it the
    owner has run code as root. Measured 2026-12-02: one program in ``/usr/bin`` was owned
    by the login user on a host where every other file there was root's. Only regular
    files with an execute bit are looked at, and symlinks are not followed: the target of
    one in these directories is examined where it lives, if it lives in one of them.

    The directories are judged too. One a user owns or can write lets that user add a
    program that shadows a system one, which no per-file test sees (2026-12 review). Group
    write counts only when the group is not root's.
    """
    found: list[Finding] = []
    extra: list[str] = []
    seen: set[int] = set()
    examined = 0
    for d in EXEC_DIRS:
        base = root / d.lstrip("/")
        try:
            real = base.resolve()
            dst = real.stat()
            if not real.is_dir() or (dst.st_dev, dst.st_ino) in seen:
                continue                 # merged-usr: /bin -> usr/bin is one directory
            seen.add((dst.st_dev, dst.st_ino))
            entries = list(os.scandir(real))
        except OSError:
            continue
        dir_reasons = _writable_reasons(dst, directory=True)
        if dir_reasons:
            found.append(Finding(
                check="exec-dir-not-root-owned", subject=d, severity=HIGH,
                summary=f"a directory in root's PATH is {' and '.join(dir_reasons)}",
                detail=(f"{d} is {' and '.join(dir_reasons)}, so a user can add a program "
                        f"there that root or a sudo rule finds by name ahead of the system "
                        f"one, or replace one that is already there"),
                fix=f"chown root:root {d} && chmod 755 {d}"))
        for entry in entries:
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if not statmod.S_ISREG(st.st_mode) or not st.st_mode & 0o111:
                continue
            examined += 1
            reasons = _writable_reasons(st)
            if not reasons:
                continue
            shown = f"{d}/{entry.name}"
            line = f"{shown} is {' and '.join(reasons)}"
            if sum(f.check == "exec-not-root-owned" for f in found) >= _MAX_EXEC_FINDINGS:
                extra.append(line)
                continue
            found.append(Finding(
                check="exec-not-root-owned", subject=shown, severity=HIGH,
                summary=f"program {' and '.join(reasons)}",
                detail=(f"{line} — whoever can write it can replace a program that root "
                        f"or a sudo rule runs, which is a way to run their code as root"),
                fix=f"chown root:root {shown} && chmod go-w {shown}   (after checking what "
                    f"it is: pacman -Qo / dpkg -S / rpm -qf {shown})"))
    return found, examined, extra


def config_secret_findings(home: Path | None) -> tuple[list[Finding], int]:
    """Credentials written as literal values in fettle's own config, by setting name only.

    Not the file's permissions, which ``config.load`` already enforces for write access
    and which are not the point here: a mode-0600 file is still a plaintext copy that
    backups, a dotfiles repository or a screen share carry along. The environment variable
    the docs prefer (``ANTHROPIC_API_KEY``) does not have that problem.
    """
    if home is None:
        return [], 0
    path = Path(home) / ".config/fettle/config.toml"
    try:
        text = path.read_text(errors="replace")
        mode = statmod.S_IMODE(path.stat().st_mode)
    except OSError:
        return [], 0
    found = []
    for line in text.splitlines():
        m = _ASSIGN.match(line)
        if not m or not _SECRET_KEY.search(m.group(1)) or not m.group(3).strip():
            continue
        name = m.group(1)
        readable = " and it is readable by other users" if mode & 0o044 else ""
        found.append(Finding(
            check="config-plaintext-secret", subject=str(path),
            severity=HIGH if mode & 0o044 else MEDIUM,
            summary=f"{name} is stored in plaintext in fettle's config",
            detail=(f"{name} is stored in plaintext in {path} (mode {mode:04o}"
                    f"{readable}) — the key is in every backup and copy of the file, and "
                    f"anything that prints or commits the file discloses it"),
            fix=(f"set it in the environment instead (ANTHROPIC_API_KEY) and delete the "
                 f"{name} line; rotate the key if the file was ever printed, shared or "
                 f"committed")))
    return found, 1


def run(backend, ctx) -> AxisResult:
    res = AxisResult(name="filesystem", title="Filesystem hygiene")
    root = ctx.root
    paths: list[str] = list(DEFAULT_PATHS)
    for p in extra_paths(ctx.config):
        if p not in paths:
            paths.append(p)

    mounts = read_mounts(root)
    if mounts is None:
        # The mode checks below still work — only the mount-option half is blind, and
        # saying so precisely beats declaring the whole axis unavailable.
        res.blind.append(("mount options were NOT checked",
                          "could not read /proc/mounts", ""))

    inherited: list[str] = []
    for p in paths:
        target = root / p.lstrip("/") if root != Path("/") else Path(p)
        try:
            st = os.stat(target)
        except OSError:
            continue                     # absent path: the question does not arise
        if not statmod.S_ISDIR(st.st_mode):
            continue
        res.checked += 1
        mode = statmod.S_IMODE(st.st_mode)

        # -- world-writable, with or without the sticky bit --------------------
        if mode & statmod.S_IWOTH:
            if not mode & statmod.S_ISVTX:
                res.findings.append(Finding(
                    check="sticky-bit", subject=p, severity=HIGH,
                    detail=(f"world-writable ({mode:04o}) with no sticky bit — any "
                            f"local user can delete or replace another user's files "
                            f"here, whoever owns them"),
                    fix=f"chmod +t {p}"))
            elif p not in SHARED:
                res.findings.append(Finding(
                    check="world-writable", subject=p, severity=MEDIUM,
                    detail=(f"world-writable ({mode:04o}); the sticky bit limits the "
                            f"damage but any local user can still create files here"),
                    fix=f"chmod o-w {p}"))
        elif p in SHARED:
            pass                          # correct: shared scratch, not world-writable

        # -- mount options, only where they can exist --------------------------
        want = WANT.get(p)
        if not want or mounts is None:
            continue
        if p not in mounts:
            inherited.append(p)           # lives inside another filesystem
            continue
        have = mounts[p]
        for opt in want:
            if opt in have:
                continue
            sev, why = _OPTION_RISK[opt]
            res.findings.append(Finding(
                check=f"mount-{opt}", subject=p, severity=sev,
                detail=f"mounted without {opt} — {why}",
                fix=f"add {opt} to the {p} entry in /etc/fstab"))

    execs, examined, extra = exec_owner_findings(root)
    res.findings += execs
    res.checked += examined
    if extra:
        res.notes.append(f"{len(extra)} more program(s) in root's PATH that are not "
                         f"root-owned (the first {_MAX_EXEC_FINDINGS} are findings)")
        res.detail_rows.extend(extra)
    secrets, looked = config_secret_findings(getattr(ctx, "user_home", None))
    res.findings += secrets
    res.checked += looked

    if inherited:
        # One line, not one per path. These are not findings: mount options are a
        # property of a filesystem, and asking for them on a directory that is not one
        # is asking the user to repartition — advice, not a defect.
        res.notes.append(
            f"not separate filesystems, so mount options are inherited from their "
            f"parent and cannot be set independently: {', '.join(inherited)}")
    return res
