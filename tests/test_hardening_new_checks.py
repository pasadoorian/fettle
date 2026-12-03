"""Six checks fettle did not have, each found by hand on one host on 2026-12-02.

Every fixture below is the shape the real thing had: the docker lines are what
``docker ps -a -s`` printed, the mdstat and the unit's ``systemctl show`` output are what
the machine said, and the config line names the setting without ever holding a value that
looks like a key (the first version of this was written the day a session printed that
file whole).
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from fettle import command
from fettle.backends.base import Context
from fettle.config import Config
from fettle.hardening.axes import HIGH, LOW, MEDIUM, containers, filesystem, services, storage
from fettle.output import Output

_MAX_LABEL = 80                  # test_hardening_render's rule for a table cell


def _ctx(root: Path) -> Context:
    return Context(output=Output(color=False), config=Config(), root=root,
                   user_home=root, dry_run=True)


class _Backend:
    name = "arch"

    def map_files_to_packages(self, paths):
        return {}


def _fits(f):
    assert 0 < len(f.short()) <= _MAX_LABEL and "—" not in f.short(), f.short()


# ------------------------------------------------------------------ containers
DOCKER_PS = (
    "worker\trunning\t0B (virtual 585MB)\t127.0.0.1:7233->7233/tcp, 127.0.0.1:8233->8233/tcp\n"
    "web-app\trunning\t889kB (virtual 885MB)\t0.0.0.0:5001->5000/tcp, [::]:5001->5000/tcp\n"
    "angry_raman\texited\t1.2GB (virtual 1.86GB)\t\n"
    "emulator\texited\t453GB (virtual 453GB)\t0.0.0.0:2222->22/tcp, [::]:2222->22/tcp\n")


@pytest.fixture
def docker(monkeypatch):
    def install(*, stdout="", stderr="", rc=0, present=True):
        monkeypatch.setattr(command, "which", lambda n: present and n == "docker")
        monkeypatch.setattr(command, "run", lambda argv, **kw: command.Proc(rc, stdout, stderr))
    return install


def test_parse_size_reads_docker_si_units():
    assert containers.parse_size("453GB (virtual 453GB)") == 453 * 1000**3
    assert containers.parse_size("889kB (virtual 885MB)") == 889_000
    assert containers.parse_size("0B (virtual 585MB)") == 0
    assert containers.parse_size("43.5kB") == 43_500
    assert containers.parse_size("n/a") is None and containers.parse_size("") is None


def test_published_ports_collapse_ipv4_and_ipv6_and_ignore_loopback():
    p = "0.0.0.0:5001->5000/tcp, [::]:5001->5000/tcp, 127.0.0.1:7233->7233/tcp, 9000/tcp"
    assert containers.published_on_all_interfaces(p) == ["5001/tcp"]
    assert containers.published_on_all_interfaces("") == []
    assert containers.published_on_all_interfaces("0.0.0.0:8000-8002->8000-8002/tcp") == ["8000-8002/tcp"]


def test_a_running_container_on_every_interface_is_reported_once(tmp_path, docker):
    docker(stdout=DOCKER_PS)
    res = containers.run(_Backend(), _ctx(tmp_path))
    pub = [f for f in res.findings if f.check == "container-published-all-interfaces"]
    assert [f.subject for f in pub] == ["web-app"]          # loopback ones, and the exited one, are not
    assert pub[0].severity == MEDIUM and "5001/tcp" in pub[0].short()
    assert "127.0.0.1:<host>:<container>" in pub[0].fix
    _fits(pub[0])
    assert res.checked == 4


def test_a_stopped_container_holding_a_disks_worth_is_reported(tmp_path, docker):
    docker(stdout=DOCKER_PS)
    big = [f for f in containers.run(_Backend(), _ctx(tmp_path)).findings
           if f.check == "container-large-writable-layer"]
    assert [f.subject for f in big] == ["emulator"]       # 1.2 GB is not
    assert big[0].severity == LOW and "453 GB" in big[0].short() and "exited" in big[0].short()
    _fits(big[0])


def test_docker_absent_is_not_applicable_and_a_denied_socket_is_blindness(tmp_path, docker):
    docker(present=False)
    assert "not installed" in containers.run(_Backend(), _ctx(tmp_path)).na
    docker(rc=1, stderr="permission denied while trying to connect to the docker API")
    res = containers.run(_Backend(), _ctx(tmp_path))
    assert res.findings == [] and res.blind and "permission denied" in res.blind[0][1]
    docker(rc=1, stderr="Cannot connect to the Docker daemon. Is the docker daemon running?")
    res = containers.run(_Backend(), _ctx(tmp_path))
    # stopped containers keep their layers on disk, so this is blind, not n/a
    assert not res.na and "not running" in res.blind[0][1]


def test_podman_is_named_as_not_examined_even_when_docker_is_there(tmp_path, monkeypatch):
    monkeypatch.setattr(command, "which", lambda n: n in ("docker", "podman"))
    monkeypatch.setattr(command, "run", lambda argv, **kw: command.Proc(0, "", ""))
    res = containers.run(_Backend(), _ctx(tmp_path))
    assert any(what == "podman containers were NOT examined" for what, _, _ in res.blind)
    monkeypatch.setattr(command, "which", lambda n: n == "podman")
    res = containers.run(_Backend(), _ctx(tmp_path))
    assert not res.na and res.blind


def test_a_docker_timeout_is_blindness_not_an_empty_result(tmp_path, docker):
    docker(rc=command.TIMED_OUT)
    res = containers.run(_Backend(), _ctx(tmp_path))
    assert res.findings == [] and "120 s" in res.blind[0][1]


# --------------------------------------------------------------------- storage
MDSTAT_OK = ("Personalities : [raid6] [raid5] [raid4]\n"
             "md0 : active raid5 sdd[1] sde[2] sdf[3] sdg[0]\n"
             "      46884159488 blocks super 1.2 level 5, 512k chunk [4/4] [UUUU]\n"
             "unused devices: <none>\n")
MDSTAT_DEGRADED = MDSTAT_OK.replace("[4/4] [UUUU]", "[4/3] [UUU_]")


def _md(root, mdstat=MDSTAT_OK, conf=None):
    (root / "proc").mkdir(exist_ok=True)
    (root / "proc/mdstat").write_text(mdstat)
    if conf is not None:
        (root / "etc").mkdir(exist_ok=True)
        (root / "etc/mdadm.conf").write_text(conf)


@pytest.fixture
def unit(monkeypatch):
    def install(state="active"):
        monkeypatch.setattr(command, "which", lambda n: n == "systemctl")
        monkeypatch.setattr(command, "run",
                            lambda argv, **kw: command.Proc(0 if state == "active" else 3, state + "\n", ""))
    return install


def test_arrays_parses_member_counts():
    assert storage.arrays(MDSTAT_OK) == [("md0", "raid5", 4, 4)]
    assert storage.arrays(MDSTAT_DEGRADED) == [("md0", "raid5", 4, 3)]
    assert storage.arrays("Personalities :\nunused devices: <none>\n") == []


def test_an_inactive_array_is_a_finding_not_a_level_named_after_its_member(tmp_path, unit):
    """`md127 : inactive sdb[0](S)` was parsed as level "sdb" and said nothing."""
    assert storage.arrays("md127 : inactive sdb[0](S)\n      1953383512 blocks\n") == [
        ("md127", "inactive", None, None)]
    _md(tmp_path, mdstat="Personalities :\nmd127 : inactive sdb[0](S)\n      1953383512 blocks\n",
        conf="MAILADDR root\n")
    unit("active")
    res = storage.run(_Backend(), _ctx(tmp_path))
    assert [(f.check, f.severity) for f in res.findings] == [("raid-inactive", HIGH)]


def test_no_answer_from_systemctl_is_blind_not_a_running_monitor(tmp_path, monkeypatch):
    _md(tmp_path, conf="MAILADDR root\n")
    monkeypatch.setattr(command, "which", lambda n: n == "systemctl")
    monkeypatch.setattr(command, "run", lambda argv, **kw: command.Proc(command.TIMED_OUT, "", ""))
    res = storage.run(_Backend(), _ctx(tmp_path))
    assert res.findings == []
    assert any("mdmonitor.service was NOT checked" == what for what, _, _ in res.blind)


def test_the_fix_names_debians_conf_path(tmp_path, unit):
    _md(tmp_path)
    (tmp_path / "etc/mdadm").mkdir(parents=True)
    (tmp_path / "etc/mdadm/mdadm.conf").write_text("ARRAY /dev/md0 UUID=x\n")
    unit("active")
    f = [f for f in storage.run(_Backend(), _ctx(tmp_path)).findings
         if f.check == "raid-monitor-no-alert"][0]
    assert "/etc/mdadm/mdadm.conf" in f.fix


def test_no_alert_destination_and_a_failed_monitor_are_two_findings(tmp_path, unit):
    """The measured host: monitor failed, conf with the stock commented line only,
    array healthy."""
    _md(tmp_path, conf="#MAILADDR root@mydomain.tld\nARRAY /dev/md0 UUID=x spares=1\n")
    unit("failed")
    res = storage.run(_Backend(), _ctx(tmp_path))
    assert sorted(f.check for f in res.findings) == ["raid-monitor-no-alert",
                                                     "raid-monitor-not-running"]
    assert not any(f.check == "raid-degraded" for f in res.findings)
    for f in res.findings:
        _fits(f)
    assert res.notes == ["arrays: md0 raid5 [4/4]"]


def test_a_configured_destination_and_a_running_monitor_are_silent(tmp_path, unit):
    _md(tmp_path, conf="MAILADDR root\n")
    unit("active")
    assert storage.run(_Backend(), _ctx(tmp_path)).findings == []
    _md(tmp_path, conf="  program /usr/local/bin/md-alert\n")       # PROGRAM, any case
    assert storage.run(_Backend(), _ctx(tmp_path)).findings == []


def test_a_degraded_array_is_high(tmp_path, unit):
    _md(tmp_path, MDSTAT_DEGRADED, conf="MAILADDR root\n")
    unit("active")
    res = storage.run(_Backend(), _ctx(tmp_path))
    assert [(f.check, f.severity) for f in res.findings] == [("raid-degraded", HIGH)]
    assert "3 of 4" in res.findings[0].short()


def test_no_md_is_not_applicable(tmp_path, unit):
    unit()
    assert "no md software RAID" in storage.run(_Backend(), _ctx(tmp_path)).na
    _md(tmp_path, "Personalities :\nunused devices: <none>\n")
    assert "no md software RAID arrays" in storage.run(_Backend(), _ctx(tmp_path)).na


def test_an_unreadable_conf_is_blindness_not_a_missing_alert(tmp_path, unit):
    _md(tmp_path, conf="MAILADDR root\n")
    unit("active")
    conf = tmp_path / "etc/mdadm.conf"
    conf.chmod(0)
    try:
        if os.access(conf, os.R_OK):
            pytest.skip("running as a user that ignores file modes")
        res = storage.run(_Backend(), _ctx(tmp_path))
    finally:
        conf.chmod(0o644)
    assert res.findings == [] and res.blind and "NOT read" in res.blind[0][0]


# ------------------------------------------------- user-owned programs in PATH
def _files(result):
    """Only the per-program findings. Where a test stands in a uid other than the suite's
    for root, the directories it creates are "not root's" too."""
    found, examined, extra = result
    return [f for f in found if f.check == "exec-not-root-owned"], examined, extra


def test_a_program_not_owned_by_root_is_reported(tmp_path, monkeypatch):
    d = tmp_path / "usr/bin"
    d.mkdir(parents=True)
    exe = d / "sometool"
    exe.write_text("#!/bin/sh\n")
    exe.chmod(0o755)
    (d / "data.txt").write_text("not executable")
    monkeypatch.setattr(filesystem, "_ROOT_UID", 99999)           # nothing here is "root's"
    found, examined, extra = _files(filesystem.exec_owner_findings(tmp_path))
    assert [f.subject for f in found] == ["/usr/bin/sometool"] and examined == 1
    assert found[0].check == "exec-not-root-owned" and found[0].severity == HIGH
    assert "owned by" in found[0].short()
    _fits(found[0])


def test_a_root_owned_program_is_fine_and_a_world_writable_one_is_not(tmp_path, monkeypatch):
    d = tmp_path / "usr/bin"
    d.mkdir(parents=True)
    ok, bad = d / "ls", d / "oops"
    for p, mode in ((ok, 0o755), (bad, 0o777)):
        p.write_text("x")
        p.chmod(mode)
    monkeypatch.setattr(filesystem, "_ROOT_UID", os.getuid())     # these files ARE "root's"
    found, examined, _ = filesystem.exec_owner_findings(tmp_path)
    assert [f.subject for f in found] == ["/usr/bin/oops"]
    assert "writable by every user" in found[0].short() and examined == 2
    _fits(found[0])


def test_symlinks_and_merged_usr_are_not_double_counted(tmp_path, monkeypatch):
    (tmp_path / "usr/bin").mkdir(parents=True)
    (tmp_path / "bin").symlink_to("usr/bin")                      # merged-usr
    exe = tmp_path / "usr/bin/tool"
    exe.write_text("x")
    exe.chmod(0o755)
    (tmp_path / "usr/bin/link").symlink_to("tool")
    monkeypatch.setattr(filesystem, "_ROOT_UID", 99999)
    found, examined, _ = _files(filesystem.exec_owner_findings(tmp_path))
    assert [f.subject for f in found] == ["/usr/bin/tool"] and examined == 1


def test_findings_beyond_the_cap_go_to_the_report_not_the_table(tmp_path, monkeypatch):
    d = tmp_path / "usr/bin"
    d.mkdir(parents=True)
    for i in range(14):
        (d / f"t{i:02d}").write_text("x")
        (d / f"t{i:02d}").chmod(0o755)
    monkeypatch.setattr(filesystem, "_ROOT_UID", 99999)
    found, _, extra = _files(filesystem.exec_owner_findings(tmp_path))
    assert len(found) == 10 and len(extra) == 4


def test_a_path_directory_a_user_owns_or_can_write_is_reported(tmp_path, monkeypatch):
    """A user who can write /usr/local/bin can add a program that shadows /usr/bin's
    under the same name, and no per-file test sees that (2026-12 review)."""
    d = tmp_path / "usr/local/bin"
    d.mkdir(parents=True)
    monkeypatch.setattr(filesystem, "_ROOT_UID", 99999)            # the dir is not "root's"
    found, _, _ = filesystem.exec_owner_findings(tmp_path)
    assert [(f.check, f.subject) for f in found] == [("exec-dir-not-root-owned",
                                                      "/usr/local/bin")]


def test_a_root_owned_path_directory_writable_by_a_non_root_group_is_reported(tmp_path, monkeypatch):
    d = tmp_path / "usr/local/bin"
    d.mkdir(parents=True)
    d.chmod(0o775)
    if d.stat().st_gid == 0:
        pytest.skip("the suite runs with gid 0")
    monkeypatch.setattr(filesystem, "_ROOT_UID", os.getuid())
    found, _, _ = filesystem.exec_owner_findings(tmp_path)
    assert [f.check for f in found] == ["exec-dir-not-root-owned"]
    assert "writable by group" in found[0].detail


# ------------------------------------------- plaintext secret in fettle's config
_FAKE = "not-a-real-credential-xyz"


def _cfg(home, body, mode=0o600):
    p = home / ".config/fettle/config.toml"
    p.parent.mkdir(parents=True)
    p.write_text(body)
    p.chmod(mode)


def test_a_literal_api_key_is_reported_by_name_and_never_by_value(tmp_path):
    _cfg(tmp_path, f'ai_model = "claude-sonnet-5"\nai_api_key = "{_FAKE}"\n')
    found, looked = filesystem.config_secret_findings(tmp_path)
    assert looked == 1 and [f.check for f in found] == ["config-plaintext-secret"]
    f = found[0]
    assert "ai_api_key" in f.short() and f.severity == MEDIUM
    assert _FAKE not in f.detail and _FAKE not in f.fix and _FAKE not in f.short()
    assert "mode 0600" in f.detail and "ANTHROPIC_API_KEY" in f.fix
    _fits(f)


def test_a_world_readable_secret_is_high(tmp_path):
    _cfg(tmp_path, f'ai_api_key = "{_FAKE}"\n', mode=0o644)
    f = filesystem.config_secret_findings(tmp_path)[0][0]
    assert f.severity == HIGH and "readable by other users" in f.detail


def test_commented_empty_and_non_secret_settings_are_ignored(tmp_path):
    _cfg(tmp_path, f'#ai_api_key = "{_FAKE}"\nai_api_key = ""\nai_model = "x"\n'
                   'default_actions = ["clean"]\n')
    assert filesystem.config_secret_findings(tmp_path) == ([], 1)


def test_no_config_file_is_not_a_finding(tmp_path):
    assert filesystem.config_secret_findings(tmp_path) == ([], 0)
    assert filesystem.config_secret_findings(None) == ([], 0)


# ------------------------------------------- a root unit that uses a user's file
# `systemctl show -p Id -p User -p ExecStart ...` as the real host printed it.
WG_SHOW = (
    "User=\n"
    "ExecStart={ path=/usr/bin/wg-quick ; argv[]=/usr/bin/wg-quick up /home/u/vpn/wg-lab.conf ; "
    "ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n"
    "ExecStop={ path=/usr/bin/wg-quick ; argv[]=/usr/bin/wg-quick down /home/u/vpn/wg-lab.conf ; "
    "ignore_errors=no }\n"
    "Id=wireguard-lab.service\n\n"
    "User=nobody\n"
    "ExecStart={ path=/usr/bin/wg-quick ; argv[]=/usr/bin/wg-quick up /home/u/vpn/wg-lab.conf ; }\n"
    "Id=other.service\n\n")


def _tree(root, monkeypatch, *, conf_mode):
    """Everything is owned by the suite's uid, which stands in for root, so the only way
    for the config to be tamperable is its mode."""
    (root / "usr/bin").mkdir(parents=True)
    (root / "usr/bin/wg-quick").write_text("x")
    conf = root / "home/u/vpn/wg-lab.conf"
    conf.parent.mkdir(parents=True)
    conf.write_text("[Interface]\n")
    conf.chmod(conf_mode)
    monkeypatch.setattr(services, "_ROOT_UID", os.getuid())


def test_the_wireguard_unit_is_reported_as_using_a_file_a_user_can_edit(tmp_path, monkeypatch):
    _tree(tmp_path, monkeypatch, conf_mode=0o666)
    found = services.exec_findings(tmp_path, WG_SHOW)
    assert [f.subject for f in found] == ["wireguard-lab.service"]   # User=nobody is skipped
    f = found[0]
    assert f.check == "root-unit-user-writable" and f.severity == MEDIUM
    assert "/home/u/vpn/wg-lab.conf" in f.detail and "writable by every user" in f.detail
    assert "root service uses a file a user can edit" == f.short()
    _fits(f)


def test_a_file_owned_by_the_login_user_is_named_with_its_owner(tmp_path, monkeypatch):
    """The measured case: the config was owned by the login user. The program path is
    absent from this fixture so only the config can be the finding."""
    (tmp_path / "home/u/vpn").mkdir(parents=True)
    (tmp_path / "home/u/vpn/wg-lab.conf").write_text("x")
    monkeypatch.setattr(services, "_ROOT_UID", 99999)
    show = ("User=\nExecStart={ path=/nope/prog ; argv[]=/nope/prog up /home/u/vpn/wg-lab.conf ; }\n"
            "Id=wg.service\n\n")
    f = services.exec_findings(tmp_path, show)[0]
    assert "it is owned by" in f.detail and "(uid " in f.detail


def test_a_root_owned_config_in_root_owned_directories_is_fine(tmp_path, monkeypatch):
    _tree(tmp_path, monkeypatch, conf_mode=0o644)
    assert services.exec_findings(tmp_path, WG_SHOW) == []


def test_a_writable_program_itself_is_high(tmp_path, monkeypatch):
    (tmp_path / "opt/app").mkdir(parents=True)
    prog = tmp_path / "opt/app/run"
    prog.write_text("x")
    monkeypatch.setattr(services, "_ROOT_UID", 99999)
    show = ("User=\nExecStart={ path=/opt/app/run ; argv[]=/opt/app/run --serve ; }\n"
            "Id=app.service\n\n")
    f = services.exec_findings(tmp_path, show)[0]
    assert f.severity == HIGH and "executes /opt/app/run" in f.detail
    assert f.short() == "root service runs a file a user can edit"


def test_a_missing_file_and_a_non_path_argument_are_not_findings(tmp_path, monkeypatch):
    monkeypatch.setattr(services, "_ROOT_UID", 99999)
    show = ("User=\nExecStart={ path=/nope/x ; argv[]=/nope/x --flag value ; }\n"
            "Id=gone.service\n\n")
    assert services.exec_findings(tmp_path, show) == []


def test_a_device_node_on_a_command_line_is_not_a_file_a_user_can_edit(tmp_path, monkeypatch):
    """/dev/null is 0666 by design: `ExecStop=/bin/sh -c 'arptables-restore < /dev/null'`."""
    monkeypatch.setattr(services, "_ROOT_UID", os.getuid())
    show = ("User=\nExecStop={ path=/bin/sh ; argv[]=/bin/sh -c arptables-restore /dev/null ; }\n"
            "Id=arptables.service\n\n")
    if not Path("/dev/null").exists():
        pytest.skip("no /dev/null")
    (tmp_path / "dev").mkdir()
    # a real character device under the fake root is not creatable unprivileged, so
    # the real /dev/null is linked in; os.stat follows the link to the device
    (tmp_path / "dev/null").symlink_to("/dev/null")
    assert services.exec_findings(tmp_path, show) == []


def test_a_group_writable_file_is_reported_when_the_group_is_not_roots(tmp_path, monkeypatch):
    _tree(tmp_path, monkeypatch, conf_mode=0o664)
    gid = (tmp_path / "home/u/vpn/wg-lab.conf").stat().st_gid
    if gid == 0:
        pytest.skip("the suite runs with gid 0")
    f = services.exec_findings(tmp_path, WG_SHOW)[0]
    assert "writable by group" in f.detail


def test_a_missing_file_in_a_user_owned_directory_is_reported(tmp_path, monkeypatch):
    """Whoever can write the directory can create the file the unit expects."""
    (tmp_path / "home/u/vpn").mkdir(parents=True)
    monkeypatch.setattr(services, "_ROOT_UID", 99999)
    show = ("User=\nExecStart={ path=/nope/prog ; argv[]=/nope/prog up /home/u/vpn/wg-lab.conf ; }\n"
            "Id=wg.service\n\n")
    f = services.exec_findings(tmp_path, show)[0]
    assert "its parent /home/u/vpn is owned by" in f.detail


def test_a_failed_show_batch_is_retried_per_unit_and_the_rest_are_blind(monkeypatch):
    """systemctl show fails the whole batch on one name it cannot resolve. The first
    version discarded the exit code, so that was an empty answer and no findings."""
    calls = []

    def run(argv, *, capture=False, timeout=None, **kw):
        calls.append(argv)
        units = [a for a in argv[2:] if not a.startswith("-p") and a not in ("Id", "User")]
        if len(units) > 1 or units == ["bad@.service"]:
            return command.Proc(1, "", "Failed to get properties")
        return command.Proc(0, f"Id={units[0]}\nUser=\n\n")

    monkeypatch.setattr(command, "run", run)
    text, missed = services._exec_lines(["a.service", "bad@.service"])
    assert missed == ["bad@.service"]
    assert "Id=a.service" in text
    assert all(c.count("bad@.service") <= 1 for c in calls)


def test_exec_parser_handles_blocks_in_any_order():
    parsed = services._parse_exec(WG_SHOW)
    assert parsed["wireguard-lab.service"][0] == ""
    assert len(parsed["wireguard-lab.service"][1]) == 2
    assert parsed["other.service"][0] == "nobody"


# ----------------------------------------------------------------- registration
def test_both_new_axes_are_registered_and_can_be_disabled():
    from fettle.hardening import axes
    assert "containers" in axes.AXIS_NAMES and "storage" in axes.AXIS_NAMES
    assert not axes.unknown_disabled(Context(output=Output(color=False),
                                             config=_cfg_with_disabled(["containers", "storage"])))


def _cfg_with_disabled(names):
    cfg = Config()
    cfg.hardening = {"disable_axes": names}
    return cfg
