"""Incomplete upstream data cannot acquire a current/clean cache stamp."""

import sys
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from fettle.advisories import db, osv
from fettle.advisories.osv_source import OsvLanguageSource
from fettle.advisories.debian_source import DebianAdvisorySource
from fettle.command import Proc
from fettle.config import Config


def test_osv_pagination_keeps_query_alignment():
    queries = [{"package": {"ecosystem": "PyPI", "name": n}, "version": "1"}
               for n in ("first", "second")]
    responses = [{"results": [{"vulns": [{"id": "A"}], "next_page_token": "next"},
                               {"vulns": [{"id": "B"}]}]},
                 {"results": [{"vulns": [{"id": "C"}]}]}]
    with patch.object(osv, "_post", side_effect=responses) as post:
        assert osv.querybatch(queries) == [[{"id": "A"}, {"id": "C"}], [{"id": "B"}]]
    assert post.call_args.args[1] == {"queries": [{**queries[0], "page_token": "next"}]}


@pytest.mark.parametrize("response", [{}, {"results": []}, {"results": [None]},
                                      {"results": [{"error": "failed"}]}])
def test_osv_rejects_incomplete_batch(response):
    with patch.object(osv, "_post", return_value=response), pytest.raises(ValueError):
        osv.querybatch([{"version": "1"}])


def test_missing_record_preserves_old_source_and_timestamp(tmp_path):
    conn = db.connect(tmp_path / "cache.db")
    src = OsvLanguageSource()
    row = ("osv", "old", "/env:pkg", "pending", "High", "1", None, "[]", None, "", "", "", "PyPI")
    db.replace_source(conn, "osv", [row], now=100)
    src._installed = lambda ctx: [("PyPI", "pkg", "1", "/env")]
    with patch.object(osv, "querybatch", return_value=[[{"id": "new"}]]), \
         patch.object(osv, "record", return_value=None):
        assert src.refresh(conn) == -1
    assert db.last_updated(conn, "osv") == 100
    assert db.all_rows(conn, "osv")[0][0] == "old"
    conn.close()


def test_language_inventory_change_invalidates_fresh_cache(tmp_path):
    conn = db.connect(tmp_path / "cache.db")
    src = OsvLanguageSource()
    inventory = [("PyPI", "pkg", "1", "/env")]
    src._installed = lambda ctx: inventory
    assert src.needs_refresh(conn, None)
    with patch.object(osv, "querybatch", return_value=[[]]):
        src.refresh(conn)
    assert not src.needs_refresh(conn, None)
    inventory[0] = ("PyPI", "pkg", "2", "/env")
    assert src.needs_refresh(conn, None)
    conn.close()


def test_language_roots_and_user_site_follow_invoker(tmp_path, monkeypatch):
    home = tmp_path / "invoker"
    env = home / "src/project/.venv"
    sp = env / "lib/python3.11/site-packages"
    sp.mkdir(parents=True)
    (env / "pyvenv.cfg").touch()
    # the running interpreter's version always counts as installed, so this directory is
    # live on every host that runs the suite (a hard-coded 3.12 is absent on 3.14 CI)
    user = home / f".local/lib/python{sys.version_info.major}.{sys.version_info.minor}/site-packages"
    user.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(tmp_path / "root"))
    ctx = SimpleNamespace(user_home=home, config=Config())
    paths = {p for _, p in OsvLanguageSource()._environments(ctx)}
    assert paths == {sp, user}


def test_apt_inventory_uses_source_versions_and_only_installed_packages():
    with patch("fettle.command.run", return_value=Proc(0, "libfoo 1.0 installed\nremoved 2 config-files\n", "")) as run:
        assert DebianAdvisorySource()._installed() == {"libfoo": "1.0"}
    assert "${source:Version}" in run.call_args.args[0][-1]


def test_osv_record_matching_uses_package_name():
    rec = {"affected": [
        {"package": {"ecosystem": "PyPI", "name": "other"}, "ranges": [{"events": [{"fixed": "9"}]}]},
        {"package": {"ecosystem": "PyPI", "name": "target"}, "ranges": []}]}
    assert osv.classify(rec, "PyPI", "1", "target") == ("pending", None)


def test_user_site_without_an_interpreter_is_reported_not_scanned(tmp_path, monkeypatch):
    """~/.local/lib/pythonX.Y for a removed interpreter: nothing can import it."""
    home = tmp_path / "invoker"
    live = home / f".local/lib/python{sys.version_info.major}.{sys.version_info.minor}/site-packages"
    # 1.7 rather than a real old version: the lookup also checks fixed system
    # directories, and a host with /usr/bin/python2.7 would make this pass by accident.
    dead = home / ".local/lib/python1.7/site-packages"
    for sp, pkg in ((live, "requests-2.0.dist-info"), (dead, "urllib3-1.0.dist-info"),
                    (dead, "six-1.0.dist-info")):
        (sp / pkg).mkdir(parents=True)
    monkeypatch.setattr("shutil.which", lambda name: None)
    ctx = SimpleNamespace(user_home=home, config=Config())
    src = OsvLanguageSource()
    assert {p for _, p in src._environments(ctx)} == {live}
    assert src.dead_user_sites(ctx) == [(str(dead.parent), 2)]


def test_user_site_interpreter_found_on_path_or_under_uv_stays_scanned(tmp_path, monkeypatch):
    home = tmp_path / "invoker"
    path_py = home / ".local/lib/python2.6/site-packages"
    uv_py = home / ".local/lib/python2.5/site-packages"
    odd = home / ".local/lib/pythonx/site-packages"          # not pythonX.Y: cannot judge
    for sp in (path_py, uv_py, odd):
        sp.mkdir(parents=True)
    (home / ".local/share/uv/python/cpython-2.5.9-linux-x86_64").mkdir(parents=True)
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/x" if name == "python2.6" else None)
    ctx = SimpleNamespace(user_home=home, config=Config())
    src = OsvLanguageSource()
    assert {p for _, p in src._environments(ctx)} >= {path_py, uv_py, odd}
    assert src.dead_user_sites(ctx) == []


@pytest.mark.parametrize("where", [
    "miniconda3/bin/python1.8", "miniforge3/envs/ml/bin/python1.8",
    ".local/share/mise/installs/python/1.8.4/bin/python1.8", ".local/bin/python1.8",
])
def test_an_interpreter_outside_path_keeps_its_user_site_scanned(tmp_path, monkeypatch, where):
    """Under sudo `which` sees root's secure_path, and conda, mise and ~/.local/bin
    interpreters import from ~/.local/lib/pythonX.Y like any other (2026-12 review)."""
    home = tmp_path / "invoker"
    sp = home / ".local/lib/python1.8/site-packages"
    (sp / "requests-2.0.dist-info").mkdir(parents=True)
    exe = home / where
    exe.parent.mkdir(parents=True)
    exe.touch()
    monkeypatch.setattr("shutil.which", lambda name: None)
    ctx = SimpleNamespace(user_home=home, config=Config())
    assert OsvLanguageSource().dead_user_sites(ctx) == []


def test_render_names_dead_user_sites_as_not_scanned():
    from fettle.advisories import check
    lines, data = check._render([], {}, False, ["osv"],
                                dead_dirs=[("/home/u/.local/lib/python3.10", 29)])
    text = "\n".join(lines)
    assert "NOT scanned" in text and "/home/u/.local/lib/python3.10  (29 installed" in text
    assert data["dead_user_sites"] == [{"path": "/home/u/.local/lib/python3.10", "packages": 29}]
