"""Root writes into the invoking user's tree happen with the user's identity.

fettle runs as root and writes under the user's home (reports, run-logs, caches,
baselines). The user can plant a symlink anywhere on those paths. ``util.writing_as``
moves the permission check to the kernel; these tests pin its call order and restore
behaviour, and, where the host allows unprivileged user namespaces, repeat the measured
attack end to end against a real root -> user boundary.
"""

import os
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path
from types import SimpleNamespace

import pytest

from fettle import runlog, util

REPO = Path(__file__).resolve().parents[1]


class _Ids:
    """Records id changes instead of making them, starting from root."""

    def __init__(self, euid=0):
        self.euid = euid
        self.calls = []

    def install(self, monkeypatch):
        monkeypatch.setattr(os, "geteuid", lambda: self.euid)
        monkeypatch.setattr(os, "getegid", lambda: 0)
        monkeypatch.setattr(os, "getgroups", lambda: [0])
        monkeypatch.setattr(os, "getgrouplist", lambda user, gid: [gid, 990])
        monkeypatch.setattr(os, "setgroups", lambda g: self.calls.append(("groups", g)))
        monkeypatch.setattr(os, "setegid", lambda g: self.calls.append(("egid", g)))

        def seteuid(u):
            self.calls.append(("euid", u))
            self.euid = u
        monkeypatch.setattr(os, "seteuid", seteuid)


def _user(monkeypatch, uid=1000, gid=1000):
    import pwd
    monkeypatch.setattr(pwd, "getpwnam",
                        lambda name: SimpleNamespace(pw_uid=uid, pw_gid=gid, pw_dir="/h"))


def test_writing_as_drops_then_restores_in_the_only_order_the_kernel_allows(monkeypatch):
    ids = _Ids()
    ids.install(monkeypatch)
    _user(monkeypatch)
    with util.writing_as("alice"):
        assert ids.euid == 1000
    # groups and gid first (only euid 0 may change them), uid last; reversed on the way
    # back, because the gid and groups cannot be restored until root is.
    assert ids.calls == [("groups", [1000, 990]), ("egid", 1000), ("euid", 1000),
                         ("euid", 0), ("egid", 0), ("groups", [0])]


def test_writing_as_restores_root_when_the_write_fails(monkeypatch):
    ids = _Ids()
    ids.install(monkeypatch)
    _user(monkeypatch)
    with pytest.raises(PermissionError), util.writing_as("alice"):
        raise PermissionError("planted symlink into /etc")
    assert ids.euid == 0


@pytest.mark.parametrize("euid, user, uid", [
    (1000, "alice", 1000),   # not root: already the user, nothing to drop
    (0, None, 1000),         # root with no invoking user (logged in as root)
    (0, "root", 0),          # SUDO_USER=root
])
def test_writing_as_is_a_no_op_when_there_is_nobody_to_drop_to(monkeypatch, euid, user, uid):
    ids = _Ids(euid)
    ids.install(monkeypatch)
    _user(monkeypatch, uid=uid)
    with util.writing_as(user):
        pass
    assert ids.calls == []


def test_writing_as_nested_does_not_drop_twice(monkeypatch):
    ids = _Ids()
    ids.install(monkeypatch)
    _user(monkeypatch)
    with util.writing_as("alice"), util.writing_as("alice"):
        pass
    assert [c for c in ids.calls if c[0] == "euid"] == [("euid", 1000), ("euid", 0)]


def test_nontty_log_steps_aside_before_the_sudo_exec(tmp_path, monkeypatch):
    """exec skips `finally`, so the log the unprivileged parent opened was orphaned and
    the elevated child opened a second one. The parent now removes its own."""
    monkeypatch.delenv("FETTLE_TEST", raising=False)
    # Other tests drive runlog._run_pty, which sets the guard in os.environ directly.
    monkeypatch.delenv(runlog.GUARD, raising=False)
    monkeypatch.setattr(sys, "stdout", __import__("io").StringIO())
    cfg = SimpleNamespace(reports={"dir": str(tmp_path / "f")})
    monkeypatch.setattr(runlog, "_early_config", lambda argv: cfg)
    monkeypatch.setattr(runlog, "_invoker", lambda: (tmp_path, None))
    saved = sys.stdout
    log = runlog.start_nontty_log(["-u", "--yes"])
    assert log is not None and runlog._ACTIVE is log
    txt = log._path
    assert txt.exists()
    runlog.abandon_for_reexec()
    assert not txt.exists() and not txt.with_suffix(".json").exists()
    assert runlog._ACTIVE is None
    assert sys.stdout is saved                     # the tee is gone before exec


def test_abandon_without_a_log_is_harmless():
    runlog._ACTIVE = None
    runlog.abandon_for_reexec()


# -- the measured attack, end to end -------------------------------------------------

_HARNESS = textwrap.dedent('''
    import json, os, pwd, sys
    from pathlib import Path
    from types import SimpleNamespace
    sys.path.insert(0, sys.argv[1])
    os.environ.pop("FETTLE_TEST", None)
    from fettle import reports, runlog
    from fettle.supplychain.aur_source import AURSource

    USER = "nobody"
    pw = pwd.getpwnam(USER)
    UID, GID = pw.pw_uid, pw.pw_gid
    base = Path("/mnt")
    rootonly = base / "rootonly"; rootonly.mkdir(mode=0o755)
    secret = rootonly / "secret"; secret.write_text("TOPSECRET\\n"); os.chmod(secret, 0o600)
    target = rootonly / "target"; target.mkdir(mode=0o755)
    home = base / "home"; home.mkdir(mode=0o700); os.chown(home, UID, GID)

    def attacker(fn):
        pid = os.fork()
        if pid == 0:
            os.setgroups([]); os.setgid(GID); os.setuid(UID)
            try:
                fn()
            finally:
                os._exit(0)
        os.waitpid(pid, 0)

    def plant():
        (home / ".cache").mkdir()
        os.symlink(target, home / ".cache/fettle")
    attacker(plant)
    ctx = SimpleNamespace(user_home=home, sudo_user=USER, dry_run=False)
    AURSource()._maintainer_changes({"pkg": {"Maintainer": "m"}}, ctx)
    r = {"cache_written": (target / "aur-maintainers-pkgaudit.json").exists(),
         "cache_chowned": target.stat().st_uid == UID}

    cfg = SimpleNamespace(reports={})
    lctx = SimpleNamespace(user_home=home, sudo_user=USER, config=cfg)
    txt, directory = runlog._new_log(lctx, "local")
    def swap():
        txt.unlink(); os.symlink(secret, txt)
    attacker(swap)
    runlog._write_log_json(txt, lctx, host="local", argv=["-u"], exit_code=0)
    runlog._finalize(txt, directory, lctx)
    js = txt.with_suffix(".json")
    r["secret_leaked"] = js.exists() and "TOPSECRET" in json.loads(js.read_text())["transcript"]
    r["secret_chowned"] = secret.stat().st_uid == UID

    rctx = SimpleNamespace(user_home=home, sudo_user=USER, config=cfg, output=None)
    st = reports.write_report("pkg-audit", "body", rctx).stat()
    r["report_ok"] = st.st_uid == UID and (st.st_mode & 0o777) == 0o600
    r["root_after"] = os.geteuid() == 0
    print(json.dumps(r))
''')


def _userns_available() -> bool:
    if not shutil.which("unshare") or not os.path.isdir("/mnt"):
        return False
    probe = subprocess.run(["unshare", "--map-root-user", "--map-auto", "--mount",
                            "sh", "-c", "mount -t tmpfs tmpfs /mnt && id -u nobody"],
                           capture_output=True, text=True)
    return probe.returncode == 0


@pytest.mark.skipif(not _userns_available(),
                    reason="needs unprivileged user namespaces with subordinate ids")
def test_planted_symlinks_no_longer_reach_root_owned_files(tmp_path):
    import json
    script = tmp_path / "harness.py"
    script.write_text(_HARNESS)
    proc = subprocess.run(
        ["unshare", "--map-root-user", "--map-auto", "--mount", "sh", "-c",
         f"mount -t tmpfs tmpfs /mnt && {sys.executable} -I {script} {REPO}"],  # stale-flag-ok
        capture_output=True, text=True, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
    assert proc.returncode == 0, proc.stderr
    r = json.loads(proc.stdout.strip().splitlines()[-1])
    # On 1.21.0 the first four were all True.
    assert r == {"cache_written": False, "cache_chowned": False,
                 "secret_leaked": False, "secret_chowned": False,
                 "report_ok": True, "root_after": True}
