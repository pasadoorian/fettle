"""keyring-audit: metadata only, nothing unlocked, nothing deleted, nothing secret printed.

A fake session bus stands in for busctl. It answers the same JSON busctl --json=short
prints, measured against GNOME Keyring on the reference desktop (one GetAll per object,
values as {"type": ..., "data": ...}).
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from fettle import command
from fettle.backends.base import Context
from fettle.cli import (DEFAULT_ACTIONS, EVERYTHING_ACTIONS, NO_ROOT_ACTIONS,
                        READ_ONLY_ACTIONS, REMOTE_DEFAULT_ACTIONS)
from fettle.config import Config
from fettle.keyring import audit, busctl, inventory
from fettle.keyring.model import REDACTED, clean, safe_attributes
from fettle.output import BLIND, Output

SENTINEL = "s3cr3t-SENTINEL-value-Zq9x"
TOKEN = "sk-ant-api03-Zq9xR7tLm2Kp8Vn4Wc6Hb1Jd5Fg3"
ROOT_COL = "/org/freedesktop/secrets/collection/login"
LOCKED_COL = "/org/freedesktop/secrets/collection/vault"


def _v(t, d):
    return {"type": t, "data": d}


def _item(label, attrs, *, locked=False):
    return {"Label": _v("s", label), "Attributes": _v("a{ss}", attrs),
            "Locked": _v("b", locked), "Created": _v("t", 1700000000),
            "Modified": _v("t", 1730000000), "Type": _v("s", "org.example")}


class FakeBus:
    """Records every command fettle runs and answers busctl like the real one."""

    def __init__(self, items: dict[str, dict], *, owner=True, activatable=False,
                 locked_collection=False, stderr_for=None):
        self.objects = {busctl.SERVICE_PATH: {"Collections": _v("ao", [ROOT_COL])}}
        self.objects[ROOT_COL] = {"Label": _v("s", "Login"), "Locked": _v("b", False),
                                  "Items": _v("ao", list(items)),
                                  "Created": _v("t", 1), "Modified": _v("t", 2)}
        self.objects.update(items)
        if locked_collection:
            self.objects[busctl.SERVICE_PATH]["Collections"]["data"].append(LOCKED_COL)
            self.objects[LOCKED_COL] = {"Label": _v("s", "Vault"), "Locked": _v("b", True),
                                        "Items": _v("ao", [LOCKED_COL + "/1"])}
        self.owner, self.activatable = owner, activatable
        self.stderr_for = stderr_for          # (rc, stderr) to return for every busctl call
        self.argvs: list[list[str]] = []

    def run(self, argv, *, capture=False, as_user=None, session=False, timeout=None):
        argv = list(argv)
        self.argvs.append(argv)
        if argv[0] != "busctl":
            return command.Proc(0, "", "")
        if self.stderr_for:
            rc, err = self.stderr_for
            return command.Proc(rc, "", err)
        _, _, _, _, dest, path, iface, method, *args = argv
        if method == "NameHasOwner":
            return command.Proc(0, json.dumps(_v("b", [self.owner])))
        if method == "ListActivatableNames":
            names = [busctl.SERVICE] if self.activatable else []
            return command.Proc(0, json.dumps(_v("as", [names])))
        if method == "GetConnectionUnixProcessID":
            return command.Proc(1, "", "Call failed: no pid")
        if method == "GetAll" and path in self.objects:
            return command.Proc(0, json.dumps(_v("a{sv}", [self.objects[path]])))
        return command.Proc(1, "", f"Call failed: Object does not exist at path “{path}”")


class Backend:
    name = "arch"

    def __init__(self, packages=("bash", "coreutils")):
        self.packages = set(packages)

    def installed_packages(self, ctx):
        return set(self.packages)


@pytest.fixture
def env(tmp_path, monkeypatch, capsys):
    """Run the audit against a fake bus; returns (ctx, bus, output text)."""
    def go(items, *, backend=None, tools=("busctl", "secret-tool"), dry_run=False,
           setup=None, **bus_kw):
        bus = FakeBus(items, **bus_kw)
        monkeypatch.setattr(command, "run", bus.run)
        monkeypatch.setattr(command, "which", lambda n: n in tools)
        home = tmp_path / "home"
        home.mkdir(exist_ok=True)
        if setup:
            setup(tmp_path)
        ctx = Context(output=Output(color=False, verbose=True), config=Config(),
                      root=tmp_path, user_home=home, dry_run=dry_run)
        audit.run(backend or Backend(), ctx)
        ctx.output.print_summary()
        cap = capsys.readouterr()
        return ctx, bus, cap.out + cap.err
    return go


def _skype(**kw):
    return {ROOT_COL + "/1": _item("Skype Safe Storage",
                                   {"application": "skypeforlinux", **kw})}


# -- what is kept, and how it is cleaned ---------------------------------------------

@pytest.mark.parametrize("text", [
    "chrome_libsecret_os_crypt_password_v2", "org.gnome.keyring.NetworkPassword",
    "skypeforlinux", "YouTube Music Desktop App", "paul@example.com", "teams-for-linux",
])
def test_identifiers_and_usernames_are_kept_as_they_are(text):
    assert clean(text) == text


@pytest.mark.parametrize("secret", [
    TOKEN, "3f2504e0-4f89-11d3-9a0c-0305e82c3301",
    "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0",
    # what the live check put in a label, and the first threshold let through
    "SENTINEL-fake-Secret-9x7Qz",
])
def test_token_shaped_runs_are_redacted(secret):
    assert secret not in clean(f"token {secret} for x")
    assert REDACTED in clean(f"token {secret} for x")


@pytest.mark.parametrize("label", ["vpn password: hunter2", "router token=abc",
                                   "db pwd = letmein"])
def test_a_value_after_an_assignment_keyword_is_redacted(label):
    out = clean(label)
    assert REDACTED in out
    assert not any(v in out for v in ("hunter2", "abc", "letmein"))


def test_control_characters_are_escaped_and_long_labels_cut():
    assert clean("a\x1b[31mb\n") == "a\\x1b[31mb\\x0a"
    assert len(clean("x" * 500)) == 120


def test_only_allowlisted_attribute_values_are_kept():
    kept, exact, hidden = safe_attributes({
        "application": "Slack", "username": "paul", "xdg:schema": "org.x",
        "password": SENTINEL, "key": SENTINEL, "gnome-connections-connection-uuid": "u",
        "server": "host"})
    assert kept == {"application": "Slack", "username": "paul", "xdg:schema": "org.x"}
    assert hidden == 4 and all(exact.values())


# -- the boundary: nothing secret is requested or printed -----------------------------

def test_no_secret_reaches_the_terminal_report_json_or_dashboard(env, tmp_path):
    items = {
        ROOT_COL + "/1": _item(f"API token {TOKEN}", {
            "application": "skypeforlinux", "password": SENTINEL, "key": SENTINEL,
            "username": "paul", "service": f"svc {TOKEN}"}),
        ROOT_COL + "/2": _item("Wi-Fi", {"xdg:schema": "org.gnome.keyring.NetworkPassword",
                                         "explanation": SENTINEL}),
    }
    ctx, bus, text = env(items)
    from fettle import htmlreport
    html = htmlreport.build(SimpleNamespace(user_home=tmp_path / "home", sudo_user=None,
                                            config=Config())).read_text()
    stored = "".join(p.read_text() for p in (tmp_path / "home/.fettle").rglob("*-*.*"))
    for where in (text, stored, html):
        assert SENTINEL not in where and TOKEN not in where
    assert "paul" in text                             # usernames are fine


def test_only_allowed_methods_are_ever_called_and_secret_tool_never_runs(env):
    _, bus, _ = env(_skype(), locked_collection=True)
    for argv in bus.argvs:
        assert argv[0] != "secret-tool"
        assert not set(busctl.FORBIDDEN) & set(argv), argv
        if argv[0] == "busctl":
            assert (argv[6], argv[7]) in busctl.ALLOWED, argv


def test_the_transport_refuses_a_forbidden_method():
    with pytest.raises(ValueError):
        busctl.Bus(None).call(busctl.SERVICE, ROOT_COL, "org.freedesktop.Secret.Item",
                              "GetSecret", "o", "/x")
    with pytest.raises(ValueError):
        busctl.Bus(None).call(busctl.SERVICE, busctl.SERVICE_PATH,
                              "org.freedesktop.Secret.Service", "Unlock")


def test_a_provider_path_that_could_be_an_option_never_reaches_argv(monkeypatch):
    bus = FakeBus(_skype())
    bus.objects[busctl.SERVICE_PATH]["Collections"]["data"] += ["--help", "/a b"]
    bus.objects[ROOT_COL]["Items"]["data"].append("-x")
    monkeypatch.setattr(command, "run", bus.run)
    scan = audit._read(busctl.Bus(None))
    assert len(scan.items) == 1
    assert not any(a in argv for argv in bus.argvs for a in ("--help", "/a b", "-x"))


def test_a_locked_collection_is_not_unlocked_and_makes_the_run_blind(env):
    ctx, bus, text = env(_skype(), locked_collection=True)
    assert not any(LOCKED_COL + "/1" in a for a in bus.argvs)   # its items not read
    assert ctx.output.failures_of(BLIND)
    assert "Vault" in text and "locked" in text
    assert "secret-tool clear" not in text           # another item could match


# -- whether the application is still installed ---------------------------------------

def test_skype_not_installed_is_a_review_candidate_with_guidance(env):
    ctx, _, text = env(_skype())
    assert "1 for applications not found" in text
    assert "secret-tool clear application skypeforlinux" in text
    assert "Remove each one in" in text               # the provider's own UI first
    assert "Do not preview with `secret-tool search`" in text
    assert ctx.output._warnings and not ctx.output.had_failures


def _touch(rel):
    def setup(root):
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if rel.endswith("/"):
            p.mkdir(exist_ok=True)
        else:
            p.write_text("[Desktop Entry]\nName=Skype\n")
    return setup


@pytest.mark.parametrize("how", ["package", "flatpak", "snap", "desktop", "program"])
def test_skype_installed_any_way_is_not_a_candidate(env, how):
    backend = Backend(("bash", "skypeforlinux-bin")) if how == "package" else Backend()
    setup = {"package": None,
             "flatpak": _touch("var/lib/flatpak/app/com.skype.Client/"),
             "snap": _touch("snap/skype/"),
             "desktop": _touch("usr/share/applications/skypeforlinux.desktop"),
             "program": _touch("usr/bin/skypeforlinux")}[how]
    ctx, _, text = env(_skype(), backend=backend, setup=setup)
    assert "0 for applications not found" in text
    assert not ctx.output._warnings


def test_an_installed_apps_safe_storage_key_is_named_as_do_not_delete(env):
    items = {ROOT_COL + "/1": _item("Chromium Safe Storage", {
        "application": "Slack", "xdg:schema": "chrome_libsecret_os_crypt_password_v2"})}
    _, _, text = env(items, backend=Backend(("slack-desktop",)))
    assert "do NOT delete: Slack" in text and "logs you out" in text


def test_a_failed_package_query_makes_candidates_undetermined_not_removable(env):
    ctx, _, text = env(_skype(), backend=Backend(()))
    assert "0 for applications not found, 1 undetermined" in text
    assert "secret-tool clear" not in text
    assert any("undetermined" in w for w in ctx.output._warnings)


def test_two_items_with_one_selector_get_no_command(env):
    items = {ROOT_COL + "/1": _item("a", {"application": "skypeforlinux"}),
             ROOT_COL + "/2": _item("b", {"application": "skypeforlinux"})}
    _, _, text = env(items)
    assert "2 for applications not found" in text and "secret-tool clear" not in text


def test_no_secret_tool_means_no_command(env):
    _, _, text = env(_skype(), tools=("busctl",))
    assert "secret-tool clear" not in text and "Remove each one" in text


def test_electrons_default_label_alone_is_undetermined(env):
    items = {ROOT_COL + "/1": _item("Chromium Safe Storage", {"xdg:schema": "x"})}
    _, _, text = env(items)
    assert "1 undetermined" in text


def test_a_reverse_dns_app_id_matches_its_installed_native_package(env):
    items = {ROOT_COL + "/1": _item("", {"app_id": "org.chromium.Chromium"})}
    _, _, text = env(items, backend=Backend(("chromium",)))
    assert "1 for installed applications" in text


def test_a_library_name_is_not_an_application():
    assert inventory.normalize("Python keyring library") in inventory.NOT_APPLICATIONS


def test_multi_word_names_match_their_package_without_filler():
    inv = inventory.Inventory()
    inv.add("youtube-music-bin", "package")
    inv.add("teams-for-linux", "package")
    assert inv.find("YouTube Music Desktop App") and inv.find("Teams for Linux")
    assert not inventory.Inventory().find("YouTube Music Desktop App")


# -- could not look -------------------------------------------------------------------

def test_no_provider_is_not_applicable(env):
    ctx, _, text = env({}, owner=False)
    assert "nothing to audit" in text and not ctx.output.had_failures


def test_a_provider_that_is_not_running_is_blind_and_not_started(env):
    ctx, bus, _ = env({}, owner=False, activatable=True)
    assert ctx.output.failures_of(BLIND)
    assert not any("GetAll" in a for a in bus.argvs)


@pytest.mark.parametrize("rc, err, why", [
    (1, "Failed to connect to bus: No such file or directory", "no session bus"),
    (command.TIMED_OUT, "", "did not answer"),
    (1, "busctl: unrecognized option '--json=short'", "systemd 240"),
])
def test_an_unreachable_bus_is_blind(env, rc, err, why):
    ctx, _, text = env({}, stderr_for=(rc, err))
    assert ctx.output.failures_of(BLIND) and why in text


def test_no_busctl_is_blind(env):
    ctx, _, _ = env({}, tools=())
    assert ctx.output.failures_of(BLIND)


def test_as_root_busctl_runs_as_the_invoking_user_with_their_session(monkeypatch):
    seen = []
    monkeypatch.setattr("os.geteuid", lambda: 0)
    monkeypatch.setattr("pwd.getpwnam", lambda n: SimpleNamespace(pw_uid=1000))
    monkeypatch.setattr("os.path.isdir", lambda p: True)

    def fake(argv, **kw):
        seen.append(argv)
        return SimpleNamespace(returncode=0, stdout=json.dumps(_v("b", [False])), stderr="")
    monkeypatch.setattr("subprocess.run", fake)
    from fettle import util
    user = util.invoking_user_for(SimpleNamespace(sudo_user="alice"))
    assert busctl.Bus(user).has_owner(busctl.SERVICE) is False
    assert seen[0][:7] == ["sudo", "-u", "alice", "env", "-u", "LANGUAGE",
                           "XDG_RUNTIME_DIR=/run/user/1000"]
    assert seen[0][8:11] == ["busctl", "--user", "--json=short"]


# -- registration and the dashboard ---------------------------------------------------

def test_explicit_only_and_needs_no_root():
    assert "keyring_audit" not in DEFAULT_ACTIONS
    assert "keyring_audit" not in EVERYTHING_ACTIONS
    assert "keyring_audit" not in REMOTE_DEFAULT_ACTIONS
    assert "keyring_audit" in READ_ONLY_ACTIONS and "keyring_audit" in NO_ROOT_ACTIONS


def test_the_dashboard_escapes_labels_and_names_candidates(env, tmp_path):
    items = {ROOT_COL + "/1": _item("<img src=x onerror=alert(1)>",
                                    {"application": "skypeforlinux"})}
    env(items)
    from fettle import htmlreport
    html = htmlreport.build(SimpleNamespace(user_home=tmp_path / "home", sudo_user=None,
                                            config=Config())).read_text()
    assert "<img src=x onerror" not in html and "&lt;img src=x" in html
    assert "1 keyring item for applications not found installed" in html


def test_dry_run_writes_no_report(env, tmp_path):
    env(_skype(), dry_run=True)
    assert not list(Path(tmp_path / "home").rglob("keyring-audit-*"))
