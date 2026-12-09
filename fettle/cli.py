"""Command-line interface: hybrid short/long flags + bare action words.

``fettle -c -u`` and ``fettle clean update`` are equivalent. With no action given,
the configured ``default_actions`` run. Root elevation happens lazily — only when
fettle is about to change the system — so ``--help`` / ``--print-config`` work
unprivileged.
"""

from __future__ import annotations

import argparse
import os
import pwd
import sys
from pathlib import Path

from . import __version__, actions
from .backends.base import Context
from .config import DEFAULT_ACTIONS, Config
from .config import load as load_config
from .distro import UnknownDistro, detect
from .output import BLIND, FAILED, Output
from . import util
from .util import invoking_user_home

# Resolved from the INVOKING user's home, not `Path.home()`. Under sudo, HOME is
# /root, so a bare Path.home() sends every consumer of this constant -- eight of them,
# including two commands that elevate themselves -- to a config that does not exist,
# where they silently fall back to built-in defaults. That was Phase 9's
# highest-impact bug, fixed then by teaching the sudo re-exec to carry `--config`;
# it came back the moment `sys-audit` learned to read config, because it elevates by
# a different path. Fixing the constant fixes every route to it.
DEFAULT_CONFIG = invoking_user_home() / ".config/fettle/config.toml"

# (option-strings, action-name). Pipeline actions selectable as flags or bare words.
# Dispatch-only shortcuts (-S sys-audit, -U upgrade-check, -p aur-precheck) are NOT
# here — they route to their own runners (see main()).
# Grouped by *purpose*, because that is how the help is read. Grouping by mechanism
# (flags here, subcommands in the epilog) is what buried `sys-audit` — the most
# security-relevant thing in the tool — in a block titled "shortcut flags".
MAINTENANCE_ACTIONS = [
    (("-c", "--clean"), "clean"),
    (("-o", "--orphans"), "orphans"),
    (("-u", "--update", "--upgrade"), "update"),
    (("-O", "--only-update"), "only_update"),
    (("-r", "--rebuild-check"), "rebuild_check"),
    (("-y", "--python-rebuild-check"), "python_rebuild_check"),
    (("-d", "--config-drift"), "config_drift"),
    (("-x", "--auto-updates"), "auto_updates"),
    # `--firmware-check` is the canonical spelling: it is what the action is called
    # everywhere else, including the prefix the summary now puts on its lines.
    # `--firmware` stays as an alias — it is what has been documented and typed
    # since the beginning, and breaking it buys nothing.
    (("-f", "--firmware-check", "--firmware"), "firmware_check"),
    (("-k", "--kernel"), "kernel"),
    (("-C", "--container-update"), "container_update"),
]
AUDIT_ACTIONS = [
    (("-P", "--pkg-audit"), "pkg_audit"),
    (("-V", "--pkg-integrity"), "pkg_integrity"),
    (("-A", "--aur-audit"), "aur_audit"),
    (("-H", "--hardening-audit"), "hardening_audit"),
    # -D for aDvisory. It became a real pipeline action in v0.95.0 (it runs under
    # --everything) but had no flag, so the one section a user scans for audits did not
    # list it at all — you had to already know the subcommand existed.
    (("-D", "--advisory-check"), "advisory_check"),
    # -M for coMpromise: -c/-C are taken by clean and container-update. A different
    # question from -H, which is why it is a different action: -H asks whether the
    # system is CONFIGURED safely, -M asks whether something is ALREADY HERE.
    (("-M", "--compromise-check"), "compromise_check"),
    # -K for Keyring. Explicit only: it reads the desktop session's keyring, which a
    # headless or scheduled run usually cannot reach, so it is in neither the default
    # set nor --everything (see EVERYTHING_ACTIONS).
    (("-K", "--keyring-audit"), "keyring_audit"),
]
# Pipeline actions with no flag of their own: each already has a subcommand
# (`fettle sys-audit`, `fettle advisory-check`), and they became pipeline actions so
# `--everything` can fold their findings into the ONE summary and one exit code rather
# than printing a second and third digest of its own. Declared here so the registry
# guard still catches a genuinely unreachable handler.
PIPELINE_ONLY_ACTIONS = {"sys_audit"}

# `--everything`: every action that is safe to run start-to-finish without supervision,
# in an order chosen so each one sees the state the previous left behind.
#
#   clean first         -- it frees space BEFORE the upgrade needs it, which is the
#                          whole point on a box with a small /var. It costs nothing to
#                          do first: `clean` removes cached packages that are no longer
#                          installed and trims the rest to `keep_versions`, while the
#                          upgrade downloads NEW versions that were never in the cache.
#                          (An earlier revision of this list put clean last, on the
#                          stated grounds that cleaning first "forces a re-download".
#                          That was simply wrong -- nothing clean removes is anything
#                          the upgrade was about to reuse.)
#   update next         -- everything downstream should describe the system you will
#                          actually be running, not the one you booted.
#   rebuild checks after update -- they exist to catch what the update just made stale,
#                          both the library ABI case and the Python one.
#   orphans, then config-drift -- an upgrade is what creates both: packages left with
#                          no dependents, and .pacnew/.rpmnew files waiting to be merged.
#   pkg-integrity after update -- otherwise it verifies packages about to be replaced.
#   advisory-check last -- run after the update it reports what is STILL unfixed, which
#                          is the actionable number. Before the update it would mostly
#                          list things the update was about to fix.
#   compromise-check after that -- the final question, and the one an update cannot
#                          answer. Patching removes a vulnerable package; it does not
#                          remove an implant that is already running. Running it last
#                          means it describes the system as it will be left.
#
# The remaining audits are genuinely order-independent, but pkg-audit and aur-audit are
# kept adjacent: both query the AUR RPC, and the second benefits from the first's
# TTL-cached fetch.
#
# keyring_audit is absent too: it reads the desktop session's keyring, so an unattended
# run (cron, ssh, a VM) reports it blind every time, and a sweep that is red for that
# reason stops being read. It is one flag away (-K).
#
# Two actions are deliberately absent. `kernel` can remove your ability to boot and is
# excluded from the default set for that reason; `container_update` pulls images over
# the network. Both are one flag away, and neither belongs in something you can leave
# running. `only_update` is redundant once `update` runs.
#
# Nothing here is Arch-specific by construction: unsupported actions are filtered
# against the backend and reported, so the same list is correct on every distro.
EVERYTHING_ACTIONS = [
    # -- make room, bring the system up to date, then describe what that left behind
    "clean",
    "update",
    "rebuild_check",
    "python_rebuild_check",
    "orphans",
    "config_drift",
    # -- posture and supply chain
    "auto_updates",
    "firmware_check",
    "pkg_audit",
    "aur_audit",
    "pkg_integrity",
    "hardening_audit",
    "sys_audit",
    "advisory_check",
    "compromise_check",
]
FLAG_ACTIONS = MAINTENANCE_ACTIONS + AUDIT_ACTIONS
ACTION_NAMES = {action for *_, action in FLAG_ACTIONS}

# Rendered in the audit group so they are findable, but never parsed here: main()
# intercepts them before argparse runs (see DISPATCH_SHORTCUTS / the routing table
# below). Each is a flag whose subcommand form takes further options.
SHORTCUT_HELP = [
    (("-S", "--sys-audit"), "sys_audit",
     "firmware/boot/hardware security scan — the deepest one fettle has; "
     "self-elevates; exits 1 on findings (`fettle sys-audit --list`)"),
    (("-p", "--aur-precheck"), "aur_precheck",
     "BEFORE installing: gate one or more named AUR packages (RPC + IoC). Also "
     "the yay hook (`fettle aur-precheck PKG …`)"),
    (("-U", "--upgrade-check"), "upgrade_check",
     "[experimental] AI pre-upgrade safety check; needs ANTHROPIC_API_KEY "
     "(`fettle upgrade-check --effort high`)"),
]

# Bare-word synonyms -> canonical action. `upgrade` mirrors the --upgrade flag
# (both alias -u/update): `fettle upgrade` == `fettle update` (install upgrades).
WORD_ALIASES = {"upgrade": "update"}

# Every subcommand `_main` routes on, in the order it checks them. Named here rather
# than only inside the routing so shell completion has one list to read instead of a
# second copy to keep in step; `tests/test_completion.py` reads this module's source
# and fails if a routed name is missing from it.
SUBCOMMANDS = ("aur-precheck", "aur-build-scan", "sys-audit", "remote", "upgrade-check", "report", "web",
               "advisory-check", "advisory-update")

# Real flags that `_main` intercepts before argparse and that are deliberately absent
# from `--help`: machine interfaces, not things to advise a person to type. Named here
# because the stale-flag guard builds its "flags fettle accepts" set from the parsers
# and the help output, so without this it correctly reports `--complete` as a spelling
# fettle no longer accepts. `tests/test_completion.py` checks this stays in step with
# the routing.
HIDDEN_FLAGS = frozenset({"--complete"})

# `fettle remote` is hand-parsed rather than argparse'd (ssh options come before HOST
# and forwarded actions after it, which argparse has no clean way to express), so there
# is no parser for completion to read. These are the flags it accepts before HOST.
# `tests/test_completion.py` scans the runner's own source and fails if a flag is added
# there without being listed here.
REMOTE_FLAGS = ("-h", "--help", "--ssh-arg", "--no-config")

# Actions that never MUTATE the system.
READ_ONLY_ACTIONS = {"pkg_audit", "aur_audit", "config_drift",
                     "auto_updates", "hardening_audit", "pkg_integrity",
                     "advisory_check", "sys_audit", "compromise_check",
                     "keyring_audit"}

# "Read-only" and "needs no root" are different questions, and they come apart in
# BOTH directions. Each exception is listed rather than derived, because assuming
# either implies the other has now been wrong once in each direction:
#
#   mutates, needs no root  -> container-update talks to the docker/podman socket as
#       the invoking user; elevating would only add a password prompt and run the
#       pull under root's environment.
#   read-only, needs root   -> pkg-integrity must hash EVERY installed file, and
#       unprivileged it cannot read ~65 of them on a stock desktop. It would still
#       run, and still print an answer — just a quieter one about less of the system.
#       Reading can need privilege too.
#   read-only, needs root   -> sys-audit reads firmware, the boot chain and hardware
#       through interfaces that are root-only; unprivileged it says so and checks far
#       less. It elevates itself when run as `fettle sys-audit`, and needs the pipeline
#       to do the same when it runs as one action among many.
#   read-only, needs root   -> compromise-check reads other users' home directories,
#       the at-job spool and /sys/fs/bpf, none of which an ordinary user can open. Like
#       sys-audit it still runs and still answers unprivileged — the system-scope
#       persistence checks need nothing special — and it names the half it could not
#       reach rather than reporting a clean result over an unasked question.
_MUTATES_BUT_NO_ROOT = {"container_update"}
# Read-only, and still needs root. "Does this change the system?" and "does this need
# root?" are different questions, and they come apart both ways.
#
# `hardening_audit` joined this set in v1.17.0 for the AppArmor axis. Measured on three
# hosts: unprivileged, `aa-status` prints "You do not have enough privilege to read the
# profile set" and **exits 0**, and /sys/kernel/security/apparmor/profiles is mode 0444
# and still returns EACCES. So without root the axis can report that the module is
# loaded and nothing about whether a single process is actually confined, which is the
# reassuring half of the answer on its own.
_READ_ONLY_BUT_NEEDS_ROOT = {"pkg_integrity", "sys_audit", "compromise_check",
                             "hardening_audit"}

# Elevation keys off this set; READ_ONLY_ACTIONS above keeps its literal meaning.
NO_ROOT_ACTIONS = (READ_ONLY_ACTIONS - _READ_ONLY_BUT_NEEDS_ROOT) | _MUTATES_BUT_NO_ROOT

# The safe set `fettle remote <host>` / `-a` runs. Destructive/interactive actions
# (orphan removal, kernel management) are NOT here — they must be named explicitly.
REMOTE_DEFAULT_ACTIONS = ("clean", "update", "firmware_check")

# Human-facing one-liners for each maintenance action (shown in --help).
ACTION_HELP = {
    "clean": ("reclaim disk from downloaded package files; keeps rollback versions "
              "on Arch (asks first; --yes to skip the prompt)"),
    "orphans": ("list foreign packages; offer to remove ones nothing needs any "
                "more (asks per package, then again for the real transaction)"),
    "update": "update everything (asks before upgrading; --yes to skip)",
    "only_update": ("check for updates: refresh repo metadata and report what's "
                    "waiting, without installing anything"),
    "rebuild_check": ("is the patch in effect? reports a pending reboot and "
                      "services still running old libraries"),
    "python_rebuild_check": ("find packages stranded on an old Python after an "
                             "interpreter upgrade (rebuild them with -R)"),
    "config_drift": ("did an upgrade change your config? flags files where YOUR "
                     "version is no longer in effect, not just new defaults"),
    "auto_updates": ("is this host patching itself? reports whether automatic "
                     "updates are enabled AND whether they are working"),
    "firmware_check": ("check for firmware updates (fwupd); says UNKNOWN rather "
                       "than \"up to date\" if the daemon cannot be reached"),
    "kernel": ("list kernels and offer to purge old ones (the running one AND "
               "the next-boot one are always protected)"),
    "aur_audit": ("AFTER installing: census of every AUR package you have — age, "
                  "votes, maintainer, and what nothing depends on any more "
                  "-> ~/.fettle/reports/"),
    "pkg_audit": "WHERE your software came from, every ecosystem (AUR/APT/Flatpak/Snap/containers/editor+shell extensions) -> ~/.fettle/reports/",
    "container_update": "pull container images (docker+podman; asks per image;\n                        skips local builds; see [containers] config)",
    "hardening_audit": "is this system hardened? twelve axes -- build flags (checksec), filesystem, services, kernel, sshd, firewall, certs, AppArmor, SELinux, auditing, containers, storage -> ~/.fettle/reports/",
    "advisory_check": "which installed packages have known CVEs — both those with a "
                      "fix you have not applied and (the distinctive part) those with "
                      "no fix released yet -> ~/.fettle/reports/",
    "pkg_integrity": "do installed files still match what the package shipped? (paccheck/debsums/rpm -Va) -> ~/.fettle/reports/",
    "keyring_audit": "what is in your desktop keyring (GNOME Keyring, KWallet, "
                     "KeePassXC): labels, applications and usernames, never secret "
                     "values; flags entries whose application was not found installed "
                     "-> ~/.fettle/reports/",
    "compromise_check": "is something ALREADY here? persistence no package installed, "
                        "loader and kernel tampering, processes running from memory. "
                        "Reports anomalies to investigate, never fixes -> "
                        "~/.fettle/reports/",
}

# Sits directly under the audit flags as its own group, because that is where someone
# is already looking. It used to be in the epilog, BELOW positional arguments and ~25
# lines of options, so the two commands most people want next were the last thing on the
# page. The old title also claimed these were "for the ones that take options", which was
# untrue of advisory-check and advisory-update — neither takes any.
_LONGFORM_TITLE = "the same audits as commands, where some take further arguments"
_LONGFORM_HELP = """\
  fettle sys-audit [CATS] [--all|--list]  == -S, but lets you pick categories
  fettle aur-precheck [PKG ...]           == -p, for named packages [arch]
  fettle aur-build-scan DIR              [experimental] static local build-tree review
  fettle upgrade-check [--effort ...]     == -U, with model/effort options
  fettle advisory-check                   == -D (takes no further options)
  fettle advisory-update                  refresh the advisory cache — the only
                                          one here that is not read-only"""

_EPILOG = """
other commands:
  fettle remote HOST|GROUP [actions]      run maintenance on a remote host/group
                                          over ssh (safe set by default; 'remote -h')
  fettle report [--open]                  build ~/.fettle/report.html from all
                                          stored reports/logs (every host)
  fettle web [--port N]                   [experimental] serve the web UI (localhost;
                                          needs: pip install fettle[web])

which package check? each answers a different question (-S scans firmware, not packages)
  -P  pkg-audit     WHERE it came from — provenance + known-bad feeds, every
                    ecosystem. The only one in the default set; a superset of what
                    -p reports, plus JS-cache traces and maintainer changes.
  -V  pkg-integrity WHETHER the FILES still match what the package shipped
                    (paccheck / debsums / rpm -Va). A tripwire for change after
                    install; not proof the package was authentic.
  -M  compromise-check  is something ALREADY here? not "could this be attacked" but
                    "did something get in" — boot persistence nothing installed,
                    loader/kernel integrity, processes, boot chain. Reports
                    anomalies to INVESTIGATE, never a fix: if a finding is real,
                    the cleanup destroys the evidence.
  -A  aur-audit     AFTER installing, AUR only — the census: age, votes, maintainer,
                    and what nothing depends on any more. Only -A tells you what is
                    safe to remove.
  -p  aur-precheck  BEFORE installing, AUR only — the gate. Takes package NAMES and
                    prints CRIT/WARN lines for a hook to parse; this is what the yay
                    hook and `-u`'s pre-upgrade check call. Bare, it scans everything
                    installed, which -P already does better.

Actions/commands tagged [arch]/[debian] are specific to that distro; untagged
ones work everywhere. fettle runs only what your distro's backend supports and
skips the rest with a note.

examples:
  fettle                       run the default maintenance set
  fettle --everything          every action that is safe unattended, in order
  fettle clean update          actions as words (== `fettle -c -u`)
  fettle upgrade               upgrade packages (synonym of `update` / -u)
  fettle -a --dry-run          preview the whole default set; change nothing
  fettle -O                    refresh metadata + show what's upgradable (no upgrade)
  fettle -S                    full security scan (sys-audit --all; self-elevates)
  fettle sys-audit --list      the security categories -S would run
  fettle -U                    AI pre-upgrade safety check
  fettle -D                    installed packages with known CVEs
  fettle remote web1 -a        the default set on another host, over ssh

documentation:
  https://github.com/pasadoorian/fettle/wiki
"""


def _distro_tags() -> dict[str, str]:
    """Map each action to a ``' [arch]'``-style tag naming the distro families that
    support it — empty when every backend does. Derived from the backends' own
    ``supported`` sets, so it stays correct as backends gain capabilities.
    """
    from .distro import _REGISTRY

    backends = {cls.name: cls.supported for cls in set(_REGISTRY.values())}
    all_names = set(backends)
    tags: dict[str, str] = {}
    for action in ACTION_NAMES:
        supporting = {name for name, sup in backends.items() if action in sup}
        tags[action] = (f" [{'/'.join(sorted(supporting))}]"
                        if supporting and supporting != all_names else "")
    return tags


def _reorder_help_groups(p: argparse.ArgumentParser) -> None:
    """Show what fettle *does* before how to tune it.

    argparse renders groups in list order and puts its two built-in groups first, so
    ~25 lines of --no-color/--config/--distro stood between the description and the
    first action. Reordering the list is the documented-by-practice way to change
    that; it is presentation only — parsing is unaffected — and it degrades to the
    stock order if argparse ever renames the built-ins.
    """
    groups = list(p._action_groups)
    front = [g for want in ("maintenance actions", "audit & security",
                            "the same audits")
             for g in groups if (g.title or "").startswith(want)]
    if not front:  # titles changed; leave argparse's own ordering alone
        return
    for g in groups:  # "options" alone does not say these apply to every action
        if (g.title or "") == "options":
            g.title = "options (apply to any action)"
    p._action_groups = front + [g for g in groups if g not in front]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="fettle",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Cross-distribution Linux system maintenance and supply-chain tool.\n"
                    "Run with no action to execute the default maintenance set.",
        epilog=_EPILOG,
    )
    tags = _distro_tags()

    def _add(group, opts, action, help_text):
        # "·" marks membership of the default set, so `-a` is answerable from the
        # help itself rather than from the README.
        mark = "· " if action in DEFAULT_ACTIONS else "  "
        group.add_argument(*opts, dest=f"do_{action}", action="store_true",
                           help=f"{mark}{help_text}{tags.get(action, '')}")

    maint = p.add_argument_group(
        "maintenance actions  (· = runs under -a, the default set)",
        "every action takes three interchangeable forms — short flag, long flag, or "
        "bare word: `fettle -c` == `fettle --clean` == `fettle clean`. They combine: "
        "`fettle -c -u` == `fettle clean update`. (`upgrade` is a synonym for "
        "`update`.)")
    for opts, action in MAINTENANCE_ACTIONS:
        _add(maint, opts, action, ACTION_HELP.get(action, action))

    audit = p.add_argument_group(
        "audit & security actions  (all read-only; · = runs under -a)",
        "these only look — none of them changes the system.")
    for opts, action in AUDIT_ACTIONS:
        _add(audit, opts, action, ACTION_HELP.get(action, action))
    for opts, action, help_text in SHORTCUT_HELP:
        # Declared for the help only — main() routes these to their own runners
        # before argparse ever sees them.
        audit.add_argument(*opts, dest=f"do_{action}", action="store_true",
                           help=f"  {help_text}")
    # A group with a description and no flags of its own: argparse still renders the
    # title and body, which is what puts this directly under the audits instead of
    # below the options where the epilog had it.
    p.add_argument_group(_LONGFORM_TITLE, _LONGFORM_HELP)
    p.add_argument("-a", "--all", action="store_true", help="run the default action set")
    p.add_argument("--host-label", metavar="NAME", default="",
                   help="label every section with NAME — set automatically by "
                        "`fettle remote <group>` so six hosts' output stays telling "
                        "apart; rarely useful by hand")
    p.add_argument("--everything", action="store_true",
                   help="run every action that is safe unattended, in a sensible order "
                        "(adds the audits -a leaves out; excludes kernel and "
                        "container-update)")
    p.add_argument("-R", "--auto-rebuild", action="store_true",
                   help="offer to rebuild (with -r / -y) instead of only listing")
    p.add_argument("--yes", action="store_true",
                   help="assume yes to all prompts incl. the upgrade confirmation (non-interactive)")
    p.add_argument("--no-aur-precheck", action="store_true",
                   help="skip the pre-upgrade AUR IoC check before yay builds [arch]")
    p.add_argument("--force-aur", action="store_true",
                   help="with --yes, install AUR pkgs despite a CRITICAL pre-check finding [arch]")
    p.add_argument("actions", nargs="*", help="action names (same as the flags above)")
    p.add_argument("--distro", metavar="NAME", help="override distro detection")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="show the raw tool output each check is reading, not just "
                        "its verdict")
    p.add_argument("-q", "--quiet", action="store_true",
                   help="suppress section headers and the end-of-run summary; "
                        "errors still print")
    p.add_argument("--no-color", action="store_true",
                   help="plain text with no ANSI colour (also honoured when output "
                        "is not a terminal)")
    p.add_argument("--dry-run", action="store_true", help="show what would run; change nothing")
    p.add_argument("--user", action="store_true",
                   help="run read-only audits unprivileged; checks that need root "
                        "report what they could not look at instead of prompting "
                        "(same meaning as `fettle sys-audit --user`)")
    p.add_argument("--no-sync", action="store_true",
                   help="dry-run preview: use cached repo data instead of a fresh sync")
    p.add_argument("--full-preview", action="store_true",
                   help="with --dry-run: elevate (sudo) so the preview can resolve new "
                        "dependencies and removals, not just upgrades [rhel]")
    p.add_argument("--only", metavar="ACTION", action="append", default=[],
                   help="restrict to these actions (repeatable)")
    p.add_argument("--skip", metavar="ACTION", action="append", default=[],
                   help="skip these actions (repeatable)")
    p.add_argument("--config", metavar="PATH", type=Path, default=DEFAULT_CONFIG,
                   help=f"read settings from PATH instead of {DEFAULT_CONFIG}")
    p.add_argument("--no-config", action="store_true", help="ignore the config file")
    p.add_argument("--print-config", action="store_true", help="print effective config and exit")
    # The build kind rides along on --version so a bug report says which artifact it
    # came from — the first thing worth knowing while the compiled paths are new.
    p.add_argument("--version", action="version",
                   version=f"fettle {__version__}"
                           f"{' (binary)' if util.frozen_binary() else ''}")
    _reorder_help_groups(p)
    return p


def _requested_actions(args: argparse.Namespace, cfg: Config) -> list[str]:
    chosen: list[str] = []
    for *_, action in FLAG_ACTIONS:
        if getattr(args, f"do_{action}"):
            chosen.append(action)
    for word in args.actions:
        name = word.replace("-", "_")
        name = WORD_ALIASES.get(name, name)
        if name not in ACTION_NAMES:
            raise SystemExit(f"fettle: unknown action '{word}'")
        chosen.append(name)

    if getattr(args, "everything", False):
        # Explicit flags still compose: `--everything --skip hardening-audit` works,
        # and naming actions alongside it is a no-op rather than an error.
        chosen = list(EVERYTHING_ACTIONS) + [a for a in chosen
                                             if a not in EVERYTHING_ACTIONS]
    elif args.all or not chosen:
        chosen = list(cfg.default_actions)

    # De-dupe (preserve order), then apply --only / --skip.
    seen: set[str] = set()
    ordered = [a for a in chosen if not (a in seen or seen.add(a))]
    # Validated, because an unrecognised name here used to be silently ignored: `--only
    # hardening-audi` selected nothing, ran nothing and exited 0 — a typo in a cron line
    # reporting success for work that never happened. Bare action words have always been
    # checked this way; these two were not.
    for flag, values in (("--only", args.only), ("--skip", args.skip)):
        for word in values:
            name = WORD_ALIASES.get(word.replace("-", "_"), word.replace("-", "_"))
            if name not in ACTION_NAMES | PIPELINE_ONLY_ACTIONS:
                raise SystemExit(f"fettle: {flag}: unknown action '{word}'")
    if args.only:
        only = {WORD_ALIASES.get(o.replace("-", "_"), o.replace("-", "_"))
                for o in args.only}
        ordered = [a for a in ordered if a in only]
    if args.skip:
        skip = {WORD_ALIASES.get(x.replace("-", "_"), x.replace("-", "_"))
                for x in args.skip}
        ordered = [a for a in ordered if a not in skip]
    return ordered


def _print_config(cfg: Config, args: argparse.Namespace) -> None:
    src = "(skipped: --no-config)" if args.no_config else str(args.config)
    print("Effective configuration")
    print("-" * 46)
    print(f"  {'config file':18} {src}")
    print(f"  {'default_actions':18} {' '.join(cfg.default_actions)}")
    print(f"  {'auto_rebuild':18} {cfg.auto_rebuild}")
    print(f"  {'exclude_foreign':18} {' '.join(cfg.exclude_foreign) or '(none)'}")
    print(f"  {'keep_orphans':18} {' '.join(cfg.keep_orphans) or '(none)'}")
    print(f"  {'ai_model':18} {cfg.ai_model}")
    # The API key is never printed in full — only its source and a last-4 hint.
    from .ai.client import redact_key
    env_key = os.environ.get("ANTHROPIC_API_KEY")
    if env_key:
        print(f"  {'ai_api_key':18} {redact_key(env_key)} (from $ANTHROPIC_API_KEY)")
    elif cfg.ai_api_key:
        print(f"  {'ai_api_key':18} {redact_key(cfg.ai_api_key)} (from config)")
    else:
        print(f"  {'ai_api_key':18} (unset — set $ANTHROPIC_API_KEY or config ai_api_key)")


def _is_root() -> bool:
    return os.geteuid() == 0


def _in_test() -> bool:
    return os.environ.get("FETTLE_TEST") == "1"


def _reexec_argv(args: argparse.Namespace | None, pythonpath: str) -> list[str]:
    """The `sudo env … -m fettle …` argv to re-exec, carrying config + PYTHONPATH.

    ``args`` is the maintenance namespace (None for sys-audit, which reads no TOML
    config). sudo's env_reset also sets HOME=/root, so without pinning, the
    elevated process would re-resolve DEFAULT_CONFIG to /root's config (usually
    absent) and silently fall back to built-in defaults — dropping the user's
    keep_orphans / exclude_foreign / [updaters]. So pin the resolved path.
    (--no-config is honoured: it's already in sys.argv and we add nothing.)
    """
    extra = [] if (args is None or args.no_config) else ["--config", str(args.config)]
    # Forward the run-log guard so the elevated child doesn't open a SECOND pty
    # (sudo's env_reset would otherwise drop it — see runlog.py).
    guard = ["FETTLE_RUNLOG=1"] if os.environ.get("FETTLE_RUNLOG") == "1" else []

    # A compiled build has no interpreter to invoke and no `fettle` module on disk, so
    # `python -m fettle` becomes two arguments it would try to parse as options. Re-exec
    # the binary itself instead — same command, now as root, which is what the user
    # asked for either way. PYTHONPATH is dropped because it exists only to make a
    # checkout resolve. See util.frozen_binary for why this is NOT sys.executable.
    binary = util.frozen_binary()
    if binary:
        return ["sudo", *(["env", *guard] if guard else []),
                binary, *sys.argv[1:], *extra]

    return ["sudo", "env", f"PYTHONPATH={pythonpath}", *guard,
            sys.executable, "-m", "fettle", *sys.argv[1:], *extra]


def _reexec_with_sudo(args: argparse.Namespace | None = None) -> None:  # pragma: no cover - exec replaces the process
    # sudo's env_reset drops PYTHONPATH, so root's `python -m fettle` would fail to
    # find the package when fettle runs from a checkout (via bin/fettle) rather than
    # an installed location. Carry the package's parent dir across with `env` so the
    # real package resolves — a regular package wins over any namespace-dir shadow.
    # Skipped for a compiled build: __file__ there is a path inside Nuitka's scratch
    # directory, so this would compute a PYTHONPATH pointing at somewhere that is about
    # to be deleted. _reexec_argv ignores it in that case anyway.
    pythonpath = ""
    if not util.frozen_binary():
        pkg_parent = str(Path(__file__).resolve().parent.parent)
        existing = os.environ.get("PYTHONPATH")
        pythonpath = pkg_parent + (os.pathsep + existing if existing else "")
    from . import runlog
    runlog.abandon_for_reexec()
    os.execvp("sudo", _reexec_argv(args, pythonpath))


_REMOTE_EPILOG = """\
fettle remote [--ssh-arg ARG]... HOST|GROUP [any fettle action/flags...]

Runs fettle on a remote host over SSH: fettle is packaged as a zipapp, scp'd to
the host, run there (under sudo for changes) over `ssh -t`, and removed. The host
needs a python3 interpreter — nothing is installed, and the host must run the same
fettle version to understand the forwarded flags.

Everything after HOST is forwarded verbatim to fettle on the remote, so ANY action
works remotely. With NO action named, the SAFE set runs: clean, update,
firmware-check (never orphan/kernel removal unless you name it).

GROUP: if the name matches a [remote.groups.<name>] in your config, fettle runs on
each host in the group IN ORDER (confirms the list first, continues past a failing
host, prints a pass/fail summary). A group name wins over a same-named single host.
Every section is labelled with the host it describes -- "[1/12] Cleaning caches
(bifrost)" -- because the per-host banner scrolls off long before the actions do.

--dry-run (change nothing; no sudo) and --yes (unattended: auto-confirm +
non-interactive) are forwarded and interpreted on the remote. NOTE: --yes also
SKIPS AUR PKGBUILD review.

`upgrade-check` (`-U`) is special: fettle collects a snapshot on the remote (read-
only, no sudo, no key) and runs the AI analysis LOCALLY with your key — the key
never leaves this machine. Each host's reports and run-log are fetched back to
~/.fettle/{reports,logs}/<host>/.

examples:
  fettle remote server1                     safe set (clean + update + firmware)
  fettle remote server1 -c -u               clean, then upgrade packages
  fettle remote server1 update --dry-run    preview an update; change nothing
  fettle remote server1 -a --yes            the full default set, unattended
  fettle remote server1 -S                  security scan on the host
  fettle remote server1 upgrade-check       AI pre-upgrade check (analysed locally)
  fettle remote bifrost-lab -a              run `fettle -a` on each host in a group
  fettle remote --ssh-arg=-oConnectTimeout=5 server1 -u
"""

# Tokens that count as "an action was named" (so we DON'T inject the safe set):
# any action flag, any dispatch shortcut, or -a/--all. Bare words also count.
def _forwarded_needs_root(forwarded: list[str]) -> bool:
    """Whether anything named in `forwarded` actually needs root on the remote host.

    `fettle remote` used to elevate for everything except `--dry-run`, which meant a
    read-only audit ran as root for no reason and asked for a sudo password to do it.
    The local path has never done that — it resolves the requested actions against
    `NO_ROOT_ACTIONS` — and this is the same question asked of the tokens being
    forwarded rather than of parsed arguments.

    **Unknown tokens count as needing root.** A run that has privilege it did not need
    works; one that lacks privilege it did need fails partway with a permissions error,
    which is the worse end to be wrong at. The shortcut commands (-S/-p/-U) are routed
    elsewhere before this and are not the pipeline's business.
    """
    by_opt = {opt: action for opts, action in FLAG_ACTIONS for opt in opts}
    named, unknown = set(), False
    for tok in forwarded:
        if tok in ("--dry-run", "--yes", "--no-sync", "--full-preview", "-v", "-q",
                   "--no-color", "--host-label"):
            continue
        if tok in by_opt:
            named.add(by_opt[tok])
        elif not tok.startswith("-"):
            name = WORD_ALIASES.get(tok.replace("-", "_"), tok.replace("-", "_"))
            if name in ACTION_NAMES:
                named.add(name)
            else:
                unknown = True          # a value, a hostname, something we cannot judge
    if unknown or not named:
        return True
    return any(a not in NO_ROOT_ACTIONS for a in named)


def _remote_has_action(forwarded: list[str]) -> bool:
    intent = ({opt for opts, _ in FLAG_ACTIONS for opt in opts}
              | set(DISPATCH_SHORTCUTS) | {"-a", "--all", "--everything"})
    return any(tok in intent or not tok.startswith("-") for tok in forwarded)


def _run_remote_maintenance(argv: list[str]) -> int:
    from . import remote

    # Grammar: [--ssh-arg X]... HOST <rest forwarded>. ssh options precede HOST;
    # the first bare token is HOST; everything after it forwards verbatim.
    ssh_args: list[str] = []
    host: str | None = None
    forwarded: list[str] = []
    i = 0
    while i < len(argv):
        tok = argv[i]
        if host is None:
            if tok in ("-h", "--help"):
                print(_REMOTE_EPILOG)
                return 0
            if tok == "--ssh-arg":
                if i + 1 >= len(argv):
                    print("fettle remote: --ssh-arg needs a value", file=sys.stderr)
                    return 2
                ssh_args.append(argv[i + 1])
                i += 2
                continue
            if tok.startswith("--ssh-arg="):
                ssh_args.append(tok.split("=", 1)[1])
            elif tok.startswith("-"):
                print(f"fettle remote: ssh options go before HOST and actions after "
                      f"it; got '{tok}' before HOST", file=sys.stderr)
                return 2
            else:
                host = tok
            i += 1
            continue
        forwarded.append(tok)
        i += 1

    if host is None:
        print("fettle remote: missing HOST. Try 'fettle remote -h'.", file=sys.stderr)
        return 2

    # A HOST token that names a config group runs on every host in the group, in
    # order (a group name wins over a same-named single host).
    from .config import Config, load
    if _in_test() or "--no-config" in argv:
        cfg = Config()
    else:
        # A config that could not be READ must not look like a config with no groups.
        # This silently swallowed both the warnings and the exception, so a stray line
        # in the file meant `fettle remote fleet` quietly treated the group name as a
        # hostname and reported "could not resolve hostname fleet" — a true statement
        # about the wrong thing, with the actual cause (invalid TOML at line 80) known
        # and discarded. The local path has always printed these.
        try:
            cfg, cfg_warnings = load(DEFAULT_CONFIG)
        except Exception as exc:
            cfg, cfg_warnings = Config(), [f"{DEFAULT_CONFIG}: could not be read "
                                           f"({exc}); using defaults."]
        for w in cfg_warnings:
            print(f"  ! {w}", file=sys.stderr)
    groups = remote.remote_groups(cfg)
    if host in groups:
        return _run_group(groups[host], ssh_args, forwarded)
    return _remote_one(host, ssh_args, forwarded)


def _remote_one(host: str, ssh_args, forwarded, label: str = "") -> int:
    """Run fettle on a single remote host: the upgrade-check collect/analyse path
    or the generic forward-and-run maintenance path (+ report fetch-back)."""
    from . import remote

    # upgrade-check is special: collect a snapshot on the remote, analyse it here
    # with the local key (the key never leaves this machine).
    uc_tokens = {"-U", "--upgrade-check", "upgrade-check"}
    if any(t in uc_tokens for t in forwarded):
        return _remote_upgrade_check(host, ssh_args, [t for t in forwarded
                                                      if t not in uc_tokens])

    fwd = list(forwarded)
    # No action named -> run the SAFE set (never destructive unless asked for).
    if not _remote_has_action(fwd):
        fwd = [a.replace("_", "-") for a in REMOTE_DEFAULT_ACTIONS] + fwd
    # dry-run needs neither sudo nor a PTY; --yes is fully unattended (no PTY).
    # --full-preview is the exception: it is a dry run that *does* need root remotely,
    # since resolving a full dnf transaction is only possible as root.
    dry_run = "--dry-run" in fwd
    unattended = "--yes" in fwd
    # Appended AFTER the action check on purpose: `--host-label bifrost` puts a bare
    # word in the argument list, and `_remote_has_action` treats any bare word as "the
    # user named an action" — so adding it earlier would suppress the default set.
    if label:
        fwd = [*fwd, "--host-label", label]
    needs_root = _forwarded_needs_root(fwd) or "--full-preview" in fwd
    rc = remote.run(host, fwd, sudo=needs_root and (not dry_run or
                                                    "--full-preview" in fwd),
                    ssh_args=ssh_args, tty=not unattended)
    if not dry_run:  # pull any reports the remote wrote back under reports/<host>/
        _fetch_remote_reports(host, ssh_args)
    return rc


def _run_group(group, cli_ssh_args, cli_forwarded) -> int:
    """Run fettle on every host in ``group``, in order. Continues past a failing
    host and prints a pass/fail summary; exit code is non-zero if any host failed."""
    from . import remote

    ssh_args = list(cli_ssh_args) + list(group.ssh_args)
    fwd = list(cli_forwarded)
    if not _remote_has_action(fwd) and group.actions:   # group's default actions
        fwd = list(group.actions) + fwd
    if group.yes and "--yes" not in fwd:                 # group implies unattended
        fwd.append("--yes")
    unattended = "--yes" in fwd
    dry_run = "--dry-run" in fwd

    action_desc = " ".join(fwd) or "the safe default set"
    if not unattended and not dry_run and not _in_test():
        print(f"About to run `{action_desc}` on {len(group.hosts)} host(s) in "
              f"group '{group.name}':")
        for h in group.hosts:
            print(f"  - {h}")
        try:
            ans = input("Proceed? [y/N] ").strip().lower()
        except (EOFError, OSError):
            ans = ""
        if ans not in ("y", "yes"):
            print("Aborted.")
            return 1

    results = []
    for idx, h in enumerate(group.hosts, 1):
        print(f"\n=== [{group.name}] {h}  ({idx}/{len(group.hosts)}) ===")
        results.append((h, _remote_one(h, ssh_args, fwd, label=h)))

    print(f"\n=== group '{group.name}' summary ===")
    for h, rc in results:
        mark = ("OK" if rc == 0 else
                "UNREACHABLE" if rc == remote.UNREACHABLE else "FAIL")
        detail = f"  (exit {rc})" if rc and rc != remote.UNREACHABLE else ""
        print(f"  {'[' + mark + ']':<14}{h}{detail}")
    unreachable = sum(1 for _, rc in results if rc == remote.UNREACHABLE)
    failed = sum(1 for _, rc in results if rc not in (0, remote.UNREACHABLE))
    ok = len(results) - failed - unreachable
    # Counted apart because they are different answers. A host that failed told you
    # something; a host you could not reach told you nothing, and the rest of this
    # summary does not speak for it.
    line = f"{ok} ok, {failed} failed"
    if unreachable:
        line += f", {unreachable} unreachable (nothing is known about those)"
    print(line)
    return 1 if (failed or unreachable) else 0


def _fetch_remote_reports(host: str, ssh_args) -> None:
    """Copy the reports AND run-logs the remote run produced into
    ~/.fettle/{reports,logs}/<host>/ and rotate them per the controller's keep.
    The fetched run-logs are that host's own session transcripts (incl. its
    package-update output), so a group `-a` run shows up under each target host.
    Best-effort — never fails the run."""
    if _in_test():  # don't spawn a real ssh under pytest
        return
    from types import SimpleNamespace

    from . import remote, reports
    from .config import load
    try:
        cfg, _ = load(DEFAULT_CONFIG)
    except Exception:
        cfg = None
    ctxlike = SimpleNamespace(user_home=Path.home(), sudo_user=None, config=cfg)
    name = host
    try:
        # File under what the MACHINE calls itself, not the ssh target: a lab guest on
        # DHCP otherwise became a new "host" every time its address moved, splitting
        # one machine's history across three dashboard cards. Falls back to the
        # target. INSIDE the try -- it shells out to ssh, and this function promises
        # never to break the run it follows.
        name = remote.remote_hostname(host, ssh_args=ssh_args) or host
        _, keep = reports._settings(ctxlike)
        dest = reports.reports_dir(ctxlike, name)
        names = remote.fetch_reports(host, dest, ssh_args=ssh_args)
        if names:
            reports.prune_known(dest, keep)
        ldest = reports.logs_dir(ctxlike, name)
        logs = remote.fetch_logs(host, ldest, ssh_args=ssh_args)
        if logs:
            reports.prune(ldest, "run", keep)
        where = f" -> {name}" if name != host else ""
        if names or logs:
            print(f"Fetched {len(set(names))} report(s), {len(set(logs))} run-log(s) "
                  f"from {host}{where}")
        else:
            # Silence here meant "the remote wrote nothing" and "we could not collect
            # what it wrote" were the same result -- and an audit action always writes
            # a report, so nothing arriving is worth saying out loud.
            remote._err(f"No reports or run-logs came back from {host}{where} — if "
                        "the run produced any, they are still on that host")
    except Exception as exc:  # fetch-back must never break a run...
        # ...but a fetch-back that silently fails leaves you believing you have
        # reports you do not.
        remote._err(f"Could not fetch reports from {host}: {exc!r}")


def report_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="fettle report",
        description="Build a single HTML dashboard (~/.fettle/report.html) from all "
                    "stored reports and run-logs, across every host. Read-only.")
    p.add_argument("--open", action="store_true", help="open the report in a browser")
    p.add_argument("--backfill-json", action="store_true",
                   help="one-off: give pre-0.12 .txt reports a JSON sibling first")
    p.add_argument("--config", metavar="PATH", type=Path, default=DEFAULT_CONFIG)
    p.add_argument("--no-config", action="store_true", help="ignore the config file")
    return p


def _run_report(argv: list[str]) -> int:
    """`fettle report` — regenerate ~/.fettle/report.html from all stored JSON.
    Read-only, no sudo. `--backfill-json` converts pre-0.12 .txt files first."""
    from types import SimpleNamespace

    from . import htmlreport

    args = report_parser().parse_args(argv)

    out = Output(color=None)
    cfg, warnings = (Config(), []) if args.no_config else load_config(args.config)
    for w in warnings:
        out.warn(w)
    sudo_user = os.environ.get("SUDO_USER") or os.environ.get("USER")
    user_home = Path.home()
    if sudo_user:
        try:
            user_home = Path(pwd.getpwnam(sudo_user).pw_dir)
        except KeyError:
            pass
    ctx = SimpleNamespace(config=cfg, user_home=user_home, sudo_user=sudo_user,
                          output=out)

    # Every path here used to `return 0` with no summary at all — the sixth instance of
    # the shape this QA pass kept finding, where a subcommand with its own entry point
    # forgets both. A dashboard that could not be written said so on one line and then
    # exited successfully, so nothing scripting `fettle report` could tell a rebuilt
    # dashboard from a failed one.
    from . import reports as _reports
    try:
        if args.backfill_json:
            n = htmlreport.backfill(ctx)
            out.note(f"backfilled {n} JSON sibling(s) for existing reports/logs")
        path = htmlreport.build(ctx, open_browser=args.open)
    except OSError as exc:
        out.err(f"could not write the report: {exc}")
        out.summary_fail(f"report was NOT written — {exc}", kind=FAILED)
        out.print_summary()
        return 1

    # Count hosts that have DATA, not host directories. The dashboard already hides
    # empty ones and says how many it hid ("2 empty hidden") — deliberately, so they do
    # not silently vanish — but this count was taken from the raw directory listing, so
    # `fettle report` claimed 19 hosts on a tree with 17. Two of them were `fleet`, a
    # GROUP name left behind by a remote run that never resolved, and an empty `wopr`.
    hosts = {h: d for h, d in htmlreport.collect(_reports._settings(ctx)[0]).items()
             if d["reports"] or d["logs"]}
    if hosts:
        out.summary_add(f"report for {len(hosts)} host(s) written to {path}")
    else:
        # A dashboard built from nothing is a valid HTML file and a useless answer.
        # Reporting only "written to <path>" invites the reader to believe their fleet
        # is represented in it.
        out.summary_warn(f"report written to {path}, but it contains NO hosts — no "
                         "stored reports or run-logs were found")
        out.not_checked("every host", f"no reports or run-logs under "
                                      f"{_reports._settings(ctx)[0]}")
    out.print_summary()
    return 1 if out.had_failures else 0


def web_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="fettle web",
        description="[EXPERIMENTAL] Serve the fettle web UI (a browser dashboard over your stored "
                    "reports and runs actions). Requires a loopback bind and "
                    "same-origin browser requests. Needs the web extra: pip install 'fettle[web]'.")
    p.add_argument("--host", default="127.0.0.1",
                   help="bind address (default 127.0.0.1 — localhost only)")
    p.add_argument("--port", type=int, default=8080, help="bind port (default 8080)")
    p.add_argument("--reload", action="store_true", help="dev auto-reload")
    p.add_argument("--show", action="store_true", help="open a browser on start")
    return p


def _run_web(argv: list[str]) -> int:
    """`fettle web` — serve the NiceGUI web UI (localhost by default). Needs the
    optional `web` extra; the core stays pure-stdlib and never imports it."""
    args = web_parser().parse_args(argv)
    from .web.guard import LOCAL_HOSTS
    if args.host not in LOCAL_HOSTS:
        print("fettle web: --host must be a loopback address (127.0.0.1, localhost, ::1)",
              file=sys.stderr)
        return 2

    # Said at run time, not only in the docs: this is the one surface that both
    # serves a page and runs privileged actions from a password typed into a browser,
    # and it is the only feature the QA pass has not reached.
    print("fettle web is EXPERIMENTAL — unlike the rest of fettle it has not been "
          "through the QA sweep in docs/qa/.\n  It serves reports AND runs actions "
          "(some under sudo). Loopback binding and same-origin requests are required.",
          file=sys.stderr)
    try:
        run_web = _web_runner()
    except ImportError as exc:
        if "nicegui" in (getattr(exc, "name", "") or ""):
            print("fettle web needs the web extra:  pip install 'fettle[web]'",
                  file=sys.stderr)
            return 1
        raise
    run_web(host=args.host, port=args.port, reload=args.reload, show=args.show)
    return 0


def _web_runner():
    """Load the web UI's ``run`` entry point. Split out so the missing-extra path is
    testable without nicegui installed. Raises ImportError (name='nicegui') when the
    web extra isn't present."""
    from .web.app import run
    return run


def advisory_parser(cmd: str) -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog=f"fettle {cmd}",
        description=("Refresh the advisory cache." if cmd == "advisory-update" else
                     "Report installed packages with known CVEs — a fix you haven't "
                     "applied, or (the distinctive part) no fix released yet. Read-only."))
    p.add_argument("--config", metavar="PATH", type=Path, default=DEFAULT_CONFIG)
    p.add_argument("--no-config", action="store_true", help="ignore the config file")
    if cmd == "advisory-check":
        p.add_argument("--dry-run", action="store_true",
                       help="print findings but don't write a report")
    return p


def _run_advisory(cmd: str, argv: list[str]) -> int:
    """`fettle advisory-check` / `advisory-update` — distro CVE/advisory tracking.
    Read-only; opt-in (not in the default `-a` set). Uses a rebuildable SQLite cache
    under ~/.cache/fettle/, refreshed on-run when stale."""
    from types import SimpleNamespace

    from .advisories import check
    args = advisory_parser(cmd).parse_args(argv)

    out = Output(color=None)
    cfg, warnings = (Config(), []) if args.no_config else load_config(args.config)
    for w in warnings:
        out.warn(w)
    sudo_user = os.environ.get("SUDO_USER") or os.environ.get("USER")
    user_home = Path.home()
    if sudo_user:
        try:
            user_home = Path(pwd.getpwnam(sudo_user).pw_dir)
        except KeyError:
            pass
    ctx = SimpleNamespace(config=cfg, user_home=user_home, sudo_user=sudo_user,
                          output=out, dry_run=getattr(args, "dry_run", False), root="/")
    (check.update if cmd == "advisory-update" else check.run)(ctx)
    # The summary was written to a channel nobody rendered, and the exit status was a
    # hardcoded 0 — the same pair sys-audit had. A CVE check that cannot report
    # "Critical, fix available" to a script is not usable in one.
    out.print_summary()
    return 1 if out.had_failures else 0


def upgrade_check_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="fettle upgrade-check",
        description="[EXPERIMENTAL] AI-assisted pre-upgrade safety check (Claude). "
                    "Read-only. Under active testing — treat its advice as a second "
                    "opinion, not gospel.",
        epilog="Uses ANTHROPIC_API_KEY (or config ai_api_key). Hardware serials are "
               "redacted before sending. Report only — you run `fettle -u` yourself.")
    p.add_argument("--no-web", action="store_true", help="disable distro-forum web search")
    p.add_argument("--model", metavar="ID", help="override the model (default claude-sonnet-5)")
    p.add_argument("--effort", choices=["low", "medium", "high"], help="thinking depth vs cost")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="explain why the AI step failed (HTTP status, errors)")
    p.add_argument("-q", "--quiet", action="store_true",
                   help="suppress section headers and the end-of-run summary; "
                        "errors still print")
    p.add_argument("--no-color", action="store_true",
                   help="plain text with no ANSI colour (also honoured when output "
                        "is not a terminal)")
    p.add_argument("--config", metavar="PATH", type=Path, default=DEFAULT_CONFIG)
    p.add_argument("--no-config", action="store_true", help="ignore the config file")
    # Internal transport flag: emit the (redacted) snapshot as JSON and exit — no
    # API call, no UI. `fettle remote HOST upgrade-check` runs this on the remote,
    # then analyses locally with the local key.
    p.add_argument("--collect", action="store_true", help=argparse.SUPPRESS)
    return p


def _run_upgrade_check(argv: list[str]) -> int:
    from .ai import snapshot as ai_snapshot
    from .ai import upgrade_check as uc
    from .ai.client import resolve_auth
    from .backends.base import Context, QueryFailed

    args = upgrade_check_parser().parse_args(argv)

    out = Output(color=(False if args.no_color else None), quiet=args.quiet)
    cfg, warnings = (Config(), []) if args.no_config else load_config(args.config)
    for w in warnings:
        out.warn(w)
    if args.model:
        cfg.ai_model = args.model
    if args.effort:
        cfg.ai_effort = args.effort
    if args.verbose:
        from .ai.client import set_debug
        set_debug(True)

    try:
        backend = detect()
    except UnknownDistro as exc:
        out.err(str(exc))
        return 1
    ctx = Context(output=out, config=cfg, user_home=Path.home())

    def _finish(rc: int) -> int:
        """Render the summary and settle the exit status.

        Every path here used to `return 0` with no summary at all, so a RISKY verdict,
        a clean bill of health and the check never running were indistinguishable to
        anything downstream. Third instance of this pair (sys-audit v0.71.0,
        advisory-check v0.74.0): each subcommand with its own entry point has to
        remember, and each one forgot.

        A verdict is an opinion about the system and exits 0 whatever it says; `✗` and
        a non-zero status are reserved for the check having been unable to run.
        """
        out.print_summary()
        return 1 if out.had_failures else rc

    if args.collect:
        # Gather + emit JSON ONLY (stdout stays clean for the caller to parse);
        # rootless, no Anthropic call. Warnings/errors above went to stderr.
        try:
            print(ai_snapshot.gather(ctx, backend).to_json())
        except QueryFailed as exc:
            # Nothing on stdout and a non-zero exit: the controller reports a host it
            # could not collect from as blind (_remote_upgrade_check).
            out.err(f"could not list pending upgrades: {exc}")
            return 1
        return 0

    out.section("Upgrade check")
    out.warn("experimental feature — still under testing; verify its advice before "
             "acting on it.")
    try:
        pending = backend.pending_upgrades(ctx)
    except QueryFailed as exc:
        # This used to be an empty list, and an empty list printed "system is up to
        # date" and exited 0 on a host where the package query had failed.
        out.warn(f"could not list pending upgrades: {exc}")
        out.summary_fail("upgrade check could NOT tell what is pending: the package "
                         "query failed, see the warning above", kind=BLIND)
        return _finish(1)
    if not pending:
        out.ok("system is up to date — nothing to upgrade.")
        out.summary_add("upgrade check: nothing pending")
        return _finish(0)

    out.note(f"{len(pending)} package(s) pending; gathering system details (inxi)...")
    snap = ai_snapshot.gather(ctx, backend, pending=pending)

    if resolve_auth(cfg) is None:
        out.warn("no API key set (ANTHROPIC_API_KEY or config ai_api_key) — "
                 "showing the package list only:")
        _print_pending(pending)
        out.summary_fail("upgrade check did NOT run — no API key "
                         "(ANTHROPIC_API_KEY or [config] ai_api_key)", kind=BLIND)
        return _finish(0)

    out.note(f"asking {cfg.ai_model} (may take a minute; searching distro forums)...")
    result = uc.analyze(snap, config=cfg, allow_web=not args.no_web)
    if result is None:
        out.warn("AI analysis unavailable (offline / declined / error) — package list:")
        if not args.verbose:
            out.note("re-run with --verbose to see why the AI step failed.")
        _print_pending(pending)
        out.summary_fail(f"upgrade check did NOT run — {len(pending)} pending "
                         "package(s) were NOT assessed (re-run with --verbose)", kind=BLIND)
        return _finish(0)

    _render_upgrade_check(out, result, user_home=ctx.user_home,
                          sudo_user=ctx.sudo_user, config=ctx.config)
    _summarize_verdict(out, result, len(pending))
    return _finish(0)


def _summarize_verdict(out: Output, result, pending: int) -> None:
    """One digest line per verdict. `risky` warns rather than fails: it is the model's
    opinion about an upgrade, not fettle being unable to do its job — and a check you
    asked for and got an answer from has not failed."""
    line = (f"upgrade check: {result.safety_verdict.upper()} "
            f"({result.failure_likelihood} failure likelihood), {pending} package(s)")
    if result.safety_verdict == "safe":
        out.summary_add(line)
    else:
        out.summary_warn(line)
    if result.dropped_watch_items:
        out.summary_warn(f"{result.dropped_watch_items} model-flagged item(s) dropped "
                         "— not in the actual upgrade set")


def _print_pending(pending) -> None:
    for name, old, new in pending:
        print(f"    {name}  {old} -> {new}")


def _render_upgrade_check(out: Output, result, *, user_home: Path,
                          sudo_user: str | None = None, host: str | None = None,
                          config=None) -> None:
    from types import SimpleNamespace

    from . import reports
    from .ai.upgrade_check import format_report

    verdict = {"safe": out.ok, "caution": out.warn, "risky": out.alert}.get(
        result.safety_verdict, out.note)
    verdict(f"Verdict{' for ' + host if host else ''}: {result.safety_verdict.upper()}"
            f"  (failure likelihood: {result.failure_likelihood})")
    report = format_report(result)
    for line in report.splitlines()[1:]:  # verdict already printed (coloured)
        print(line)
    u = result.usage or {}
    out.note(f"[usage: {u.get('input_tokens', 0)} in / {u.get('output_tokens', 0)} out "
             f"tokens, {u.get('web_searches', 0)} web search(es)]")

    if host:  # the analysed host becomes the report subdir (~/.fettle/reports/<host>/)
        report = f"Upgrade check — remote host: {host}\n\n{report}"
    import dataclasses
    data = {**dataclasses.asdict(result), "analysed_host": host}
    ctx = SimpleNamespace(user_home=user_home, sudo_user=sudo_user,
                          config=config, output=out)
    try:
        path = reports.write_report("upgrade-check", report, ctx,
                                    host=host or "local", data=data)
        out.note(f"saved to {path}")
    except OSError as exc:
        out.warn(f"could not write upgrade-check report: {exc}")


def _remote_upgrade_check(host: str, ssh_args: list[str], uc_flags: list[str]) -> int:
    """Collect a snapshot from ``host`` (rootless, no key), then analyse it LOCALLY
    with the local key — so the key never leaves this machine and only this machine
    needs Anthropic access. Analyse-side flags (--effort/--no-web/--model) apply here.
    """
    from . import remote
    from .ai import upgrade_check as uc
    from .ai.client import resolve_auth, set_debug
    from .ai.snapshot import Snapshot

    p = argparse.ArgumentParser(prog=f"fettle remote {host} upgrade-check", add_help=False)
    p.add_argument("--no-web", action="store_true")
    p.add_argument("--model", metavar="ID")
    p.add_argument("--effort", choices=["low", "medium", "high"])
    p.add_argument("-v", "--verbose", action="store_true",
                   help="show the raw tool output each check is reading, not just "
                        "its verdict")
    p.add_argument("-q", "--quiet", action="store_true",
                   help="suppress section headers and the end-of-run summary; "
                        "errors still print")
    p.add_argument("--no-color", action="store_true",
                   help="plain text with no ANSI colour (also honoured when output "
                        "is not a terminal)")
    p.add_argument("--config", metavar="PATH", type=Path, default=DEFAULT_CONFIG)
    p.add_argument("--no-config", action="store_true")
    args, _unknown = p.parse_known_args(uc_flags)

    out = Output(color=(False if args.no_color else None), quiet=args.quiet)
    cfg, warnings = (Config(), []) if args.no_config else load_config(args.config)
    for w in warnings:
        out.warn(w)
    if args.model:
        cfg.ai_model = args.model
    if args.effort:
        cfg.ai_effort = args.effort
    if args.verbose:
        set_debug(True)

    out.section(f"Upgrade check (remote: {host})")
    out.current_action = "upgrade-check"

    def _finish() -> int:
        out.print_summary()
        return int(out.had_failures)

    out.warn("experimental feature — verify its advice before acting on it.")
    out.note(f"collecting a system snapshot from {host} (read-only, no sudo)...")
    payload = remote.collect(host, ["upgrade-check", "--collect"], ssh_args=ssh_args)
    if payload is None:
        out.err(f"could not collect a snapshot from {host}.")
        out.summary_fail("upgrade check did NOT run — snapshot collection failed", kind=BLIND)
        return _finish()
    try:
        snap = Snapshot.from_json(payload)
    except (ValueError, KeyError, TypeError, AttributeError):
        out.err(f"{host} returned an unreadable snapshot (fettle version mismatch?).")
        out.summary_fail("upgrade check did NOT run — unreadable snapshot", kind=BLIND)
        return _finish()

    if not snap.pending:
        out.ok(f"{host} is up to date — nothing to upgrade.")
        out.summary_add("upgrade check: nothing pending")
        return _finish()
    if resolve_auth(cfg) is None:
        out.warn("no local API key (ANTHROPIC_API_KEY or config ai_api_key) — "
                 f"showing {host}'s pending packages only:")
        _print_pending(snap.pending)
        out.summary_fail("upgrade check did NOT run — no local API key", kind=BLIND)
        return _finish()

    if not snap.inxi:  # inxi absent on the remote — analysis still runs, less context
        out.note(f"(inxi wasn't available on {host}; analysis has less hardware context)")
    out.note(f"{len(snap.pending)} package(s) pending on {host}; asking "
             f"{cfg.ai_model} locally (your key stays here)...")
    result = uc.analyze(snap, config=cfg, allow_web=not args.no_web)
    if result is None:
        out.warn("AI analysis unavailable (offline / declined / error) — package list:")
        if not args.verbose:
            out.note("re-run with -v to see why the AI step failed.")
        _print_pending(snap.pending)
        out.summary_fail(f"{len(snap.pending)} pending package(s) were NOT assessed", kind=BLIND)
        return _finish()

    _render_upgrade_check(out, result, user_home=invoking_user_home(), host=host, config=cfg)
    _summarize_verdict(out, result, len(snap.pending))
    return _finish()


# Single-flag aliases -> subcommand runner. Handled before the pipeline parser.
DISPATCH_SHORTCUTS = {
    "-S": "sys-audit", "--sys-audit": "sys-audit",
    "-U": "upgrade-check", "--upgrade-check": "upgrade-check",
    "-p": "aur-precheck", "--aur-precheck": "aur-precheck",
}


def _find_dispatch_shortcut(argv: list[str]) -> tuple[str, list[str]] | None:
    """If argv contains a dispatch shortcut, return (target, remaining_args);
    else None. Raises SystemExit on two different shortcuts at once."""
    hits = [i for i, tok in enumerate(argv) if tok in DISPATCH_SHORTCUTS]
    if not hits:
        return None
    targets = {DISPATCH_SHORTCUTS[argv[i]] for i in hits}
    if len(targets) > 1:
        raise SystemExit("fettle: choose only one of -S/-U/-p")
    i = hits[0]
    return DISPATCH_SHORTCUTS[argv[i]], argv[:i] + argv[i + 1:]


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)

    # OUTERMOST: on an interactive tty, re-exec under a PTY so the whole session
    # (fettle + every subprocess) is recorded. Returns the child's exit code when
    # this process WAS the recorder; None means we're the real run — continue.
    # (See runlog.py for the re-exec model and its risks.)
    from . import runlog
    recorded = runlog.maybe_record(argv)
    if recorded is not None:
        return recorded
    _nontty_log = runlog.start_nontty_log(argv)  # non-tty runs still get a log
    code = 1
    try:
        code = _main(argv)
        return code
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else (1 if exc.code else 0)
        raise
    except KeyboardInterrupt:
        code = 130
        raise
    finally:
        if _nontty_log is not None:
            _nontty_log.close(exit_code=code)


# Retired spellings -> what replaced them. argparse would say "unrecognized
# arguments: -I", which says nothing about where it went.  # stale-flag-ok
_RETIRED = {                                     # stale-flag-ok: this IS the table
    "-I": "aur-ioc-scan", "--aur-ioc-scan": "aur-ioc-scan",      # stale-flag-ok
    "aur-ioc-scan": "aur-ioc-scan", "aur_ioc_scan": "aur-ioc-scan",   # stale-flag-ok
}
_RETIRED_NOTE = {
    "aur-ioc-scan": (                            # stale-flag-ok
        "retired in v0.73.0 — `fettle -P` (pkg-audit) runs every check it did, on "
        "every ecosystem, and now also reports when an IoC feed could not be read."),
}


def _main(argv: list[str]) -> int:
    # Shell completion, routed before anything else — including the retired-flag check
    # below, which would happily "helpfully" error on a half-typed word. Everything here
    # is arbitrary partial input from a user mid-keystroke, so it must never reach a
    # parser, never load config, and never elevate. See fettle/completion.py.
    if argv and argv[0] == "--complete":
        from . import completion
        return completion.main(argv[1:])

    retired = next((t for t in argv if t in _RETIRED), None)
    if retired is not None:
        name = _RETIRED[retired]
        shown = retired if retired == name else f"{retired} ({name})"
        print(f"fettle: {shown} is {_RETIRED_NOTE[name]}", file=sys.stderr)
        return 2

    # ``aur-precheck`` is a standalone, unprivileged helper (called per-package by
    # the yay install hook), not one of the maintenance actions — route it before
    # the flag parser so it bypasses config load, root elevation, and section UI.
    if argv and argv[0] == "aur-precheck":
        from .aur import precheck
        return precheck.main(argv[1:])

    if argv and argv[0] == "aur-build-scan":
        from .aur import buildscan
        return buildscan.main(argv[1:])

    # sys-audit is the System Supply Chain scanner — its own subcommand with a
    # separate category/--all/--list surface, routed before the maintenance parser.
    if argv and argv[0] == "sys-audit":
        from .secure import audit
        return audit.main(argv[1:])

    # `fettle remote <host> <actions>` runs maintenance on a remote host over SSH.
    if argv and argv[0] == "remote":
        return _run_remote_maintenance(argv[1:])

    # `fettle upgrade-check` — AI-assisted pre-upgrade safety advisor (read-only).
    if argv and argv[0] == "upgrade-check":
        return _run_upgrade_check(argv[1:])

    # `fettle report` — regenerate the HTML dashboard from stored JSON (read-only).
    if argv and argv[0] == "report":
        return _run_report(argv[1:])

    # `fettle web` — the NiceGUI web UI (optional, needs the `web` extra).
    if argv and argv[0] == "web":
        return _run_web(argv[1:])

    # `fettle advisory-check` / `advisory-update` — distro CVE/advisory tracking
    # (opt-in, read-only; NOT in the default `-a` set).
    if argv and argv[0] in ("advisory-check", "advisory-update"):
        return _run_advisory(argv[0], argv[1:])

    # Dispatch shortcuts: -S / -U / -p are single-flag aliases for the sys-audit,
    # upgrade-check, and aur-precheck runners (Q4: flag = shortcut, subcommand =
    # full control). Detected anywhere in argv; the remaining args forward to the
    # runner, so `fettle -S --list` and `fettle -U --effort high` still work.
    # Two shortcuts at once is an explicit error.
    shortcut = _find_dispatch_shortcut(argv)
    if shortcut is not None:
        target, rest = shortcut
        # A shortcut is a standalone command — mixing it with a pipeline action
        # flag (e.g. `fettle -A -S`) forwards a fettle flag the sub-runner can't
        # parse. Catch it here with a clear message instead of a cryptic subparser
        # error. (Sub-options like --list / --effort and sys-audit categories are
        # not action flags, so they still pass through.)
        pipeline_flags = {opt for opts, _ in FLAG_ACTIONS for opt in opts}
        clash = [t for t in rest if t in pipeline_flags]
        if clash:
            letter = {"sys-audit": "-S", "upgrade-check": "-U",
                      "aur-precheck": "-p"}[target]
            print(f"fettle: {letter} ({target}) can't be combined with other action "
                  f"flags ({' '.join(clash)}) — run them separately.", file=sys.stderr)
            return 2
        if target == "sys-audit":
            from .secure import audit
            return audit.main(["--all", *rest])  # bare -S == sys-audit --all
        if target == "upgrade-check":
            return _run_upgrade_check(rest)
        from .aur import precheck
        return precheck.main(rest)

    args = build_parser().parse_args(argv)
    out = Output(color=(False if args.no_color else None),
                 quiet=args.quiet, verbose=args.verbose,
                 host_label=getattr(args, "host_label", ""))

    if args.no_config:
        cfg, warnings = Config(), []
    else:
        cfg, warnings = load_config(args.config)
    for w in warnings:
        out.warn(w)

    if args.print_config:
        _print_config(cfg, args)
        return 0

    try:
        backend = detect(override=args.distro)
    except UnknownDistro as exc:
        out.err(str(exc))
        return 1

    requested = _requested_actions(args, cfg)
    runnable = [a for a in requested if backend.supports(a)]
    skipped = [a for a in requested if not backend.supports(a)]
    explicit = bool(args.actions) or any(
        getattr(args, f"do_{a}") for *_, a in FLAG_ACTIONS)
    from_default = args.all or not explicit
    if skipped:
        if not from_default:
            # The user named these, so answer each one.
            for a in skipped:
                out.note(f"skipping '{a}' — not supported by the {backend.name} backend")
        else:
            # The default set: one summary line, not a note per action. This used to
            # be silent, on the reasoning that a Debian run drops only a couple of
            # Arch-only actions and per-action notes would be noise. That holds until
            # a backend implements a small subset — on RHEL `-a` runs 1 of 10 actions,
            # and saying nothing made a nearly-empty run look like a complete one.
            out.note(f"{len(skipped)} of {len(requested)} action(s) not implemented "
                     f"by the {backend.name} backend: {', '.join(skipped)}")

    if not runnable:
        # Whether this is a failure depends entirely on who chose the actions.
        #
        # You NAMED one and this backend cannot run it: nothing happened, and saying
        # "success" lets `fettle -A && echo audited` print a lie. That is the same shape
        # as the unsupported-distro bug (F-11) reached by a different road — fettle
        # declined, and the status agreed with the request rather than the outcome.
        #
        # The DEFAULT set dropping everything is a different statement: you asked for
        # "whatever applies here" and the honest answer was "nothing does". Unusual, but
        # not a failure of the run, and failing would make a bare `fettle` red on a
        # minimal backend forever.
        if args.only and not skipped:
            # `--only` filters the set being run, and the set being run is the DEFAULT
            # one unless you named something. So `fettle -a --only compromise-check`
            # intersects "the defaults" with "compromise-check" and gets nothing —
            # correct behaviour, reported with a message that blamed the backend for it.
            #
            # Found by the compromise-check QA sweep and NOT specific to it: `--only`
            # with `hardening-audit`, `kernel` or `only-update` produced the same false
            # sentence, and each of those is implemented by the arch backend perfectly
            # well. A message that names the wrong cause sends the reader to check the
            # wrong thing.
            named = ", ".join(sorted(args.only))
            out.err(f"nothing to do — --only {named}, but none of those are in the "
                    f"action set being run. --only narrows a set; it does not add to "
                    f"one. Run them directly instead: fettle {' '.join(sorted(args.only))}")
            out.summary_fail(f"no action ran — --only {named} matched nothing in the "
                             f"selected set", kind=BLIND)
            out.print_summary()
            return 1
        if from_default:
            out.warn("nothing to do — none of the default actions are implemented by "
                     f"the {backend.name} backend.")
            out.print_summary()
            return 0
        out.err(f"nothing to do — the {backend.name} backend implements none of the "
                f"action(s) you asked for: {', '.join(requested)}")
        out.summary_fail(f"no requested action ran — {backend.name} implements none of "
                         f"{', '.join(requested)}", kind=BLIND)
        out.print_summary()
        return 1

    # Elevate only when a selected action actually needs root. --dry-run normally stays
    # passwordless; --full-preview is the explicit opt-in to elevate anyway, because the
    # only way to resolve a full dnf transaction is to run `dnf upgrade --assumeno` as
    # root (it refuses otherwise, and there is no `apt-get -s` equivalent).
    no_root = NO_ROOT_ACTIONS | getattr(backend, "extra_no_root", set())
    needs_root = any(a not in no_root for a in runnable)
    if args.user and needs_root:
        # `--user` says "audit me unprivileged", not "skip the sudo you actually need".
        # A mutating action run without root fails deep inside the package manager with
        # a permission error that says nothing about why, so refuse here instead.
        mutating = [a for a in runnable if a not in READ_ONLY_ACTIONS]
        if mutating:
            out.summary_fail(
                f"--user cannot be combined with {', '.join(sorted(mutating))}: it "
                "applies to read-only audits, and these change the system, so they "
                "need root. Drop --user, or select only audits.", kind=FAILED)
            out.print_summary()
            return 1
        needs_root = False
    if needs_root and (not args.dry_run or args.full_preview) \
            and not _is_root() and not _in_test():
        _reexec_with_sudo(args)

    sudo_user = os.environ.get("SUDO_USER") or os.environ.get("USER")
    user_home = Path.home()
    if sudo_user:
        try:
            user_home = Path(pwd.getpwnam(sudo_user).pw_dir)
        except KeyError:
            pass

    if args.no_aur_precheck:
        cfg.aur_precheck_on_update = False
    ctx = Context(output=out, config=cfg, dry_run=args.dry_run,
                  assume_yes=args.yes, auto_rebuild=args.auto_rebuild or cfg.auto_rebuild,
                  sync=not args.no_sync, force_aur=args.force_aur,
                  full_preview=args.full_preview,
                  sudo_user=sudo_user, user_home=user_home)
    actions.run(runnable, backend, ctx)
    if args.everything:
        # `--everything` answers a different question with its status than a single
        # action does, deliberately: **did the run complete**, not **is the machine
        # clean**. Fourteen actions on a real host essentially always include a finding
        # — advisory-check alone reported 142 fix-available on the QA workstation — and
        # a status that is red every time is one nobody reads.
        #
        # Blindness does not fail it either, which is the deliberate part. On this
        # workstation chipsec cannot run at all (the CPU has no register definitions),
        # so two checks report "could not run" on every single run; failing on that
        # would put the sweep permanently in the red for a condition nobody can fix.
        # The invariant is served by **visibility** instead — everything that could not
        # be checked is listed under "Not checked" at the end of the run, with how to
        # fix it where fettle knows. Read that; the exit code is about completion.
        return 1 if out.failures_of(FAILED) else 0
    # Non-zero when an action reported a failure. The pipeline used to return 0
    # unconditionally, so a cron job could not tell a completed run from one whose
    # work was blocked — the run log said so, the exit status did not.
    return 1 if out.had_failures else 0
