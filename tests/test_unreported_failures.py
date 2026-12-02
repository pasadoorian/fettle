"""A failed command cannot end an action on a ✓ (2026-12 review).

``Context.execute`` records every failed command, but only a few handlers read the
record. ``actions.run`` now reports what a handler left unsaid: a failure under
``--yes``, a warning otherwise, because package managers also exit non-zero when the
user declines their prompt.
"""

from pathlib import Path
from unittest.mock import patch

import pytest

from fettle import actions, command
from fettle.backends.base import Context, Result
from fettle.backends.debian import DebianBackend
from fettle.config import Config
from fettle.output import FAILED, Output


def _ctx(**kw):
    return Context(output=Output(color=False), config=Config(), sudo_user="paul",
                   user_home=Path("/home/paul"), **kw)


def _silent_failure(backend, ctx):
    """The orphan-removal shape every backend had: run, fail, say it calmly."""
    ctx.execute(["env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "purge", "x"])
    ctx.output.ok("nothing was removed.")
    return Result()


def test_a_failed_command_under_yes_is_a_failure_naming_the_tool(monkeypatch, capsys):
    ctx = _ctx(assume_yes=True)
    monkeypatch.setitem(actions.HANDLERS, "orphans", _silent_failure)
    with patch("fettle.command.run", return_value=command.Proc(1)):
        actions.run(["orphans"], None, ctx)
    failures = ctx.output.failures_of(FAILED)
    # apt-get, not the `env` wrapper it ran under
    assert failures == ["orphans: did NOT complete: apt-get failed; see the errors above"]
    assert ctx.output.had_failures
    assert "nothing to report" not in capsys.readouterr().out


def test_without_yes_it_is_a_warning_because_the_user_may_have_declined(monkeypatch):
    ctx = _ctx()
    monkeypatch.setitem(actions.HANDLERS, "orphans", _silent_failure)
    with patch("fettle.command.run", return_value=command.Proc(1)):
        actions.run(["orphans"], None, ctx)
    assert not ctx.output.had_failures
    assert any("apt-get stopped without finishing" in w for w in ctx.output._warnings)


def test_a_handler_that_reports_its_own_failure_is_not_reported_twice(monkeypatch):
    def reports_itself(backend, ctx):
        ctx.execute(["pacman", "-Rsn", "x"])
        ctx.output.summary_fail("removal failed", kind=FAILED)
        return Result()

    ctx = _ctx(assume_yes=True)
    monkeypatch.setitem(actions.HANDLERS, "orphans", reports_itself)
    with patch("fettle.command.run", return_value=command.Proc(1)):
        actions.run(["orphans"], None, ctx)
    assert ctx.output.failures_of(FAILED) == ["orphans: removal failed"]


def test_successful_commands_add_nothing(monkeypatch):
    ctx = _ctx(assume_yes=True)
    monkeypatch.setitem(actions.HANDLERS, "orphans", _silent_failure)
    with patch("fettle.command.run", return_value=command.Proc(0)):
        actions.run(["orphans"], None, ctx)
    assert not ctx.output.had_failures and not ctx.output._warnings


# A dpkg status with one library nothing depends on. Debian's orphan fallback reads the
# status file under ctx.root; on CI's Ubuntu runner the test once read the runner's
# real one, found orphans there, and its --yes warning hid the failed autoremove.
_STATUS_WITH_ORPHAN = ("Package: libunused1\nStatus: install ok installed\n"
                       "Version: 1.0\n\nPackage: keep\nStatus: install ok installed\n"
                       "Version: 1.0\n")


@pytest.mark.parametrize("status", [None, _STATUS_WITH_ORPHAN],
                         ids=["no-dpkg-status", "inferred-orphan-warning"])
def test_a_failed_autoremove_claims_no_removals(capsys, tmp_path, status):
    """dpkg locked by unattended-upgrades: apt-get exits 100 and removes nothing. The
    summary used to fall back to the preview count, "1 unused dependency(ies)
    autoremoved". The second case is how CI found that an unrelated warning in the same
    action (inferred orphans, not purged under --yes) suppressed the failure line."""
    if status is not None:
        (tmp_path / "var/lib/dpkg").mkdir(parents=True)
        (tmp_path / "var/lib/dpkg/status").write_text(status)
    # The same installed set before and after: the autoremove failed, nothing went.
    listings = iter(["ii libunused\nii keep\n", "ii libunused\nii keep\n"])

    def run(cmd, *, as_user=None, capture=False, timeout=None):
        argv = list(cmd)
        if argv[:3] == ["apt-get", "autoremove", "--dry-run"]:
            return command.Proc(0, "Remv libunused [1.0]\n")
        if argv[:2] == ["dpkg-query", "-W"]:
            return command.Proc(0, next(listings))
        if argv == ["apt-get", "autoremove", "-y"]:
            return command.Proc(100, "", "E: Could not get lock /var/lib/dpkg/lock-frontend")
        return command.Proc(0)

    ctx = _ctx(assume_yes=True, root=tmp_path)
    with patch("fettle.command.run", side_effect=run), \
         patch("fettle.command.which", lambda name: name not in ("deborphan",
                                                                  "apt-show-versions")):
        actions.run(["orphans"], DebianBackend(), ctx)
    out = capsys.readouterr().out
    assert "autoremoved" not in out
    assert any("apt-get failed" in f for f in ctx.output.failures_of(FAILED))


def test_stale_firmware_metadata_is_in_the_summary(capsys):
    from fettle.backends.arch import ArchBackend

    def run(cmd, *, as_user=None, capture=False, timeout=None):
        if list(cmd)[:2] == ["fwupdmgr", "refresh"]:
            return command.Proc(1, "", "Failed to download metadata")
        if list(cmd)[:2] == ["fwupdmgr", "get-updates"]:
            return command.Proc(2)          # "nothing to do", from the old metadata
        return command.Proc(0)

    ctx = _ctx()
    with patch("fettle.command.run", side_effect=run), \
         patch("fettle.command.which", return_value=True):
        actions.run(["firmware_check"], ArchBackend(), ctx)
    out = capsys.readouterr().out
    assert "could NOT be refreshed" in out
    assert "nothing to report" not in out


def test_a_firmware_dry_run_does_not_read_as_a_clean_answer(capsys):
    from fettle.backends.arch import ArchBackend

    ctx = _ctx(dry_run=True)
    with patch("fettle.command.which", return_value=True):
        actions.run(["firmware_check"], ArchBackend(), ctx)
    out = capsys.readouterr().out
    assert "would check for firmware updates" in out
    assert "nothing to report" not in out


def test_an_unrelated_warning_does_not_hide_a_failure_under_yes(monkeypatch):
    def warns_then_fails(backend, ctx):
        ctx.output.summary_warn("3 orphans found but not removed")
        ctx.execute(["apt-get", "autoremove", "-y"])
        return Result()

    ctx = _ctx(assume_yes=True)
    monkeypatch.setitem(actions.HANDLERS, "orphans", warns_then_fails)
    with patch("fettle.command.run", return_value=command.Proc(100)):
        actions.run(["orphans"], None, ctx)
    assert ctx.output.failures_of(FAILED) == [
        "orphans: did NOT complete: apt-get failed; see the errors above"]
