"""Remote execution over SSH — ship fettle as a zipapp, run it on a host, clean up.

Shared by ``sys-audit remote`` (the scanner) and ``fettle remote`` (maintenance).
Builds a single-file zipapp of fettle (pure stdlib → runs under any ``python3``),
scp's it to the host, runs ``[sudo] python3 fettle.pyz <args>`` over ``ssh -t``,
and removes it — preserving the remote exit code. The host may be any
``~/.ssh/config`` alias; extra ssh arguments are passed through.

A standalone binary (no ``python3`` on the host) is a deferred option — see the
Phase-3 plan; the zipapp is the current transport.
"""

from __future__ import annotations

import secrets
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import zipapp
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class RemoteGroup:
    """A named set of hosts `fettle remote <group>` runs over, in order."""

    name: str
    hosts: list[str]
    ssh_args: list[str] = field(default_factory=list)  # merged with CLI --ssh-arg
    actions: list[str] = field(default_factory=list)   # default when none on the CLI
    yes: bool = False                                   # imply --yes (unattended)


def _err(msg: str) -> None:
    """Write to stderr *after* flushing stdout.

    stdout is block-buffered when it is not a terminal; stderr never is. Captured to
    a file or a pipe -- which is exactly what a group run or a CI job does -- every
    error therefore surfaced at the TOP, detached from the `=== [group] host ===`
    header it belonged to. On a four-host group you could not tell which host an
    error came from. `Output._to_stderr` already does this; these paths use bare
    prints and did not.
    """
    sys.stdout.flush()
    print(msg, file=sys.stderr)
    sys.stderr.flush()


def _str_list(value) -> list[str]:
    return [str(x) for x in value if str(x).strip()] \
        if isinstance(value, (list, tuple)) else []


# "Could not reach the host at all", as distinct from "the run failed on the host".
# They are different answers: one says something bad happened and you know what, the
# other says you learned NOTHING about that machine — and in a group run, reporting them
# identically means a host that was never contacted reads like a host that was audited
# and came back bad. 255 is ssh's own code for its connection failures, so it is the
# conventional value and it survives being passed through unchanged.
UNREACHABLE = 255


def remote_groups(cfg) -> dict[str, RemoteGroup]:
    """Parse `[remote.groups]` into ``{name: RemoteGroup}``.

    Each group is either a rich table (`hosts` + optional `ssh_args`/`actions`/
    `yes`) or a bare host list (shorthand for ``{hosts = [...]}``). Malformed
    entries are skipped, and a group with no hosts is dropped — never raises.
    """
    r = getattr(cfg, "remote", None)
    r = r if isinstance(r, dict) else {}
    raw = r.get("groups")
    raw = raw if isinstance(raw, dict) else {}
    out: dict[str, RemoteGroup] = {}
    for name, spec in raw.items():
        if isinstance(spec, (list, tuple)):
            grp = RemoteGroup(name=str(name), hosts=_str_list(spec))
        elif isinstance(spec, dict):
            grp = RemoteGroup(
                name=str(name),
                hosts=_str_list(spec.get("hosts")),
                ssh_args=_str_list(spec.get("ssh_args")),
                actions=_str_list(spec.get("actions")),
                yes=bool(spec.get("yes", False)),
            )
        else:
            continue
        if grp.hosts:
            out[str(name)] = grp
    return out


# zipapp's own `main="pkg:fn"` template generates `import pkg; pkg.fn()` — it CALLS
# the entry point and discards what it returns, so the interpreter always exits 0.
# Every remote run therefore reported success no matter what happened on the host:
# a failed `fettle remote host -u`, a sys-audit that found problems, an unsupported
# distro. Found during the sys-audit QA sweep, when a scan that correctly exited 1
# on the guest arrived back as 0. We write the entry point ourselves instead.
_ZIPAPP_MAIN = """\
import sys

import fettle.cli

sys.exit(fettle.cli.main())
"""


def bundled_zipapp() -> Path | None:
    """The zipapp embedded in a compiled build, or ``None`` in a normal install.

    A compiled build has no ``.py`` files to stage — Nuitka turns them into the binary —
    so :func:`build_zipapp` cannot construct one and fails with a bare
    ``FileNotFoundError`` traceback pointing at Nuitka's scratch directory. The build
    therefore embeds a prebuilt one (``--include-data-files``, see
    ``packaging/binary/build.sh``) and this finds it.
    """
    from .util import frozen_binary

    if not frozen_binary():
        return None
    candidate = Path(__file__).resolve().parent / "fettle.pyz"
    return candidate if candidate.is_file() else None


def build_zipapp(dest: Path) -> None:
    """Package the fettle module into a runnable ``dest`` (.pyz), stdlib-only."""
    import fettle

    from .util import frozen_binary

    if frozen_binary():
        bundled = bundled_zipapp()
        if bundled is None:
            # Loudly, and never by falling through to the staging below: that path
            # would raise FileNotFoundError from inside shutil.copytree, which says
            # nothing about the actual cause. A binary built without the data file has
            # a broken `fettle remote` and should say so in those words.
            raise RuntimeError(
                "this build has no bundled zipapp, so `fettle remote` cannot ship "
                "fettle to a host. It was compiled without "
                "--include-data-files=…/fettle.pyz=fettle/fettle.pyz — see "
                "packaging/binary/build.sh.")
        shutil.copyfile(bundled, dest)
        return

    pkg = Path(fettle.__file__).resolve().parent
    with tempfile.TemporaryDirectory() as td:
        stage = Path(td) / "stage"
        stage.mkdir()
        shutil.copytree(pkg, stage / "fettle",
                        ignore=shutil.ignore_patterns("__pycache__", "*.py[co]"))
        (stage / "__main__.py").write_text(_ZIPAPP_MAIN)
        zipapp.create_archive(stage, dest)


def target_problem(host: str) -> str:
    """Why *host* cannot be used as an ssh destination, or ``""`` if it can.

    A leading ``-`` is read as an option, and an entry like ``-oProxyCommand=...`` runs
    a command locally. Whitespace cannot be part of a destination, so it means the text
    was something else. Shared with the web UI's ad-hoc host box, where the value is
    typed into a page rather than read from your own config: placed first after
    ``remote``, ``--ssh-arg=-oProxyCommand=...`` was accepted as an ssh option before
    HOST, and the next action word became the host.
    """
    if not host:
        return "no host given"
    if host.startswith("-"):
        return "a leading '-' would be read as an ssh option"
    if any(c.isspace() for c in host):
        return "a host name cannot contain whitespace"
    return ""


def _valid_host(host: str) -> bool:
    """Print why *host* is refused and return False, or return True. See
    :func:`target_problem`."""
    why = target_problem(host)
    if why:
        print(f"Error: refusing invalid remote host {host!r} ({why})", file=sys.stderr)
        return False
    return True


def _upload_zipapp(host: str, runner, ssh_args=()) -> str | None:
    """Build the fettle zipapp and scp it to the remote user's ``$HOME`` under a
    random, unpredictable name (not world-writable ``/tmp``, so another local user
    can't pre-place or swap the file we then run under sudo). Returns the remote
    filename relative to ``$HOME``, or ``None`` on upload failure.

    ``ssh_args`` reaches scp too. It did not until v0.73.1: ``--ssh-arg`` configured
    the *run* but not the *upload*, so any host that needs an option to be reachable
    at all — a jump host, a non-default port, a specific known_hosts — failed here,
    reported as scp's uninformative "Connection closed". These are ``-o KEY=VALUE``
    options, which ssh and scp both accept; the docs say so, and scp's differing
    flags are why :func:`_fetch_remote_dir` tunnels tar over ssh instead.
    """
    remote_name = f".fettle-remote.{secrets.token_hex(16)}.pyz"
    with tempfile.TemporaryDirectory() as td:
        pyz = Path(td) / "fettle.pyz"
        build_zipapp(pyz)
        print(f"Uploading fettle to {host}:~/{remote_name} ...")
        # NOT `-q`: it suppresses the one line that says what went wrong. Measured --
        # `scp -q` to a host that does not resolve prints only "Connection closed",
        # while without it you get "ssh: Could not resolve hostname ...: Name or
        # service not known" first. lab.py's own source documents that confusion.
        # Captured instead, so success stays quiet and a failure is explained.
        scp = runner(["scp", *ssh_args, str(pyz), f"{host}:{remote_name}"],
                     capture_output=True, text=True)
    if scp.returncode != 0:
        detail = (getattr(scp, "stderr", "") or "").strip().splitlines()
        _err(f"Error: could not copy fettle to {host}"
             + (f" — {detail[0]}" if detail else f" (scp exit {scp.returncode})"))
        for line in detail[1:4]:
            _err(f"  {line}")
        return None
    return remote_name


_HOSTNAME_OK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")


def remote_hostname(host: str, *, ssh_args=(), runner=subprocess.run) -> str:
    """What the remote machine calls itself, or ``""``.

    Reports were filed under the **ssh target**, so a lab guest on DHCP became a new
    "host" every time its address moved — one machine showed up three times on the
    dashboard with its history split between them. The machine's own name is stable
    across that.

    Best-effort and validated: an unreachable host or a surprising answer falls back
    to the caller's sanitised target rather than turning arbitrary remote output into
    a local path component.
    """
    try:
        proc = runner(["ssh", *ssh_args, host, "hostname"],
                      capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return ""
    if getattr(proc, "returncode", 1) != 0:
        return ""
    lines = [ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()]
    name = lines[-1] if lines else ""
    return name if _HOSTNAME_OK.match(name) else ""


def _remote_cmd(remote_name: str, fettle_args, *, sudo: bool) -> str:
    """One-line remote shell: chmod 600, run fettle, capture rc, clean up. The
    relative upload resolves to ``$HOME``, expanded in the ssh user's shell before
    sudo runs."""
    remote_file = f'"$HOME/{remote_name}"'
    argv = " ".join(shlex.quote(a) for a in fettle_args)
    prefix = "sudo " if sudo else ""
    select = ("py=''; for candidate in python3.14 python3.13 python3.12 python3.11 python3; do "
              "if command -v \"$candidate\" >/dev/null 2>&1 && "
              "\"$candidate\" -c 'import sys; raise SystemExit(sys.version_info < (3, 11))' 2>/dev/null; "
              "then py=$candidate; break; fi; done; ")
    return (f"chmod 600 {remote_file} 2>/dev/null; " + select +
            "if [ -z \"$py\" ]; then echo 'fettle: needs Python 3.11 or newer on this host' >&2; rc=1; else "
            f"{prefix}\"$py\" {remote_file} {argv}; rc=$?; fi; "
            f"rm -f {remote_file}; exit $rc")


def run(host: str, fettle_args, *, sudo: bool = False, ssh_args=(),
        tty: bool = True, runner=subprocess.run) -> int:
    """Run ``fettle <fettle_args>`` on ``host`` via a shipped zipapp.

    ``fettle_args`` is the full argument list to hand the remote fettle, e.g.
    ``["sys-audit", "--all"]`` or ``["clean", "update", "--yes"]``. ``tty`` forces
    an ``ssh -t`` PTY (needed for interactive sudo/prompts); drop it for a fully
    unattended run. ``runner`` is the subprocess entry point (injected for tests).
    Returns the remote exit code (or 1 if the upload fails).
    """
    if not _valid_host(host):
        return 1
    print(f"Remote target: {host}  (sudo={'on' if sudo else 'off'})")
    remote_name = _upload_zipapp(host, runner, ssh_args)
    if remote_name is None:
        return UNREACHABLE
    # -t allocates a PTY for interactive sudo/prompts + ANSI; skip it for
    # unattended runs (a non-TTY stdin would otherwise warn).
    ssh_cmd = ["ssh", *(["-t"] if tty else []), *ssh_args, host,
               _remote_cmd(remote_name, fettle_args, sudo=sudo)]
    return runner(ssh_cmd).returncode


# where a remote fettle writes its own reports/logs (tagged `local` from its POV)
_REMOTE_REPORT_DIR = "~/.fettle/reports/local"
_REMOTE_LOG_DIR = "~/.fettle/logs/local"


def fetch_reports(host: str, dest_dir, *, ssh_args=(), runner=subprocess.run) -> list[str]:
    """Copy the remote's reports into ``dest_dir``; see :func:`_fetch_remote_dir`."""
    return _fetch_remote_dir(host, _REMOTE_REPORT_DIR, dest_dir,
                             ssh_args=ssh_args, runner=runner)


def fetch_logs(host: str, dest_dir, *, ssh_args=(), runner=subprocess.run) -> list[str]:
    """Copy the remote's own run-logs into ``dest_dir`` (its per-host session
    transcripts, incl. the package-update output). See :func:`_fetch_remote_dir`."""
    return _fetch_remote_dir(host, _REMOTE_LOG_DIR, dest_dir,
                             ssh_args=ssh_args, runner=runner)


def _fetch_remote_dir(host: str, remote_dir: str, dest_dir, *,
                      ssh_args=(), runner=subprocess.run) -> list[str]:
    """Copy ``remote_dir``'s ``*.txt``/``*.json`` into ``dest_dir`` and return the
    basenames pulled.

    Streams them as a tar over the *same* ssh (so ``--ssh-arg`` options apply
    verbatim — scp's flags differ, e.g. ``-p``/``-P``). A missing dir or no files
    yields an empty tar → ``[]``; never raises. Extraction is basename-only (no
    path traversal) and each file is written ``0600``.
    """
    import io
    import tarfile
    from pathlib import Path

    if not _valid_host(host):
        return []
    remote_cmd = (f"cd {remote_dir} 2>/dev/null && "
                  "tar cf - -- *.txt *.json 2>/dev/null || true")
    try:
        proc = runner(["ssh", *ssh_args, host, remote_cmd], capture_output=True)
    except OSError:
        return []
    data = getattr(proc, "stdout", b"") or b""
    if not data:
        return []
    dest = Path(dest_dir)
    fetched: list[str] = []
    try:
        with tarfile.open(fileobj=io.BytesIO(data)) as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                name = Path(member.name).name        # basename only
                if not name.endswith((".txt", ".json")) or name != member.name:
                    continue                          # skip anything with a path
                src = tf.extractfile(member)
                if src is None:
                    continue
                out = dest / name
                from .reports import atomic_bytes
                atomic_bytes(out, src.read(), None)
                fetched.append(name)
    except (tarfile.TarError, OSError):
        pass
    return fetched


def collect(host: str, fettle_args, *, ssh_args=(), runner=subprocess.run) -> str | None:
    """Run ``fettle_args`` on ``host`` and return its captured stdout, or ``None``
    on failure. Rootless, no PTY — for ``upgrade-check --collect``, where the
    remote prints a snapshot we analyse locally. Remote stderr passes through."""
    if not _valid_host(host):
        return None
    print(f"Remote target: {host}  (collect; no sudo)")
    remote_name = _upload_zipapp(host, runner, ssh_args)
    if remote_name is None:
        return None
    ssh_cmd = ["ssh", *ssh_args, host, _remote_cmd(remote_name, fettle_args, sudo=False)]
    proc = runner(ssh_cmd, capture_output=True, text=True)
    if getattr(proc, "stderr", None):
        sys.stderr.write(proc.stderr)
    if proc.returncode != 0:
        print(f"Error: remote collect on {host} failed (exit {proc.returncode})",
              file=sys.stderr)
        return None
    return proc.stdout
