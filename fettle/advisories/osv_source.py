"""OSV language-ecosystem provider (PLAN.md §19.10).

Flags vulnerable **Python (PyPI)**, **Node (npm)** and **Rust (crates.io)** packages
your distro does **not** manage — virtualenvs, uv/pipx apps, per-user installs,
bun/nvm trees, ``cargo install``ed crates — which no OS tracker can see. Queries
OSV.dev (via the shared ``osv`` client + SQLite record cache) and classifies each
against its ecosystem's fix state. Cross-platform.

**Scope, and why (2026-07-28).** This provider used to enumerate
``importlib.metadata.distributions()`` — the *running interpreter's* packages. On a
distro box that is the system site-packages, which is entirely package-manager
owned, so it (a) re-reported packages the arch/debian providers already cover,
judging them by PyPI version semantics rather than the distro's own verdict
(backport / not-affected), and (b) missed every venv on the machine. Every location
scanned here is unmanaged *by construction* — a venv, a uv/pipx app, or the per-user
site dir is never owned by the package manager — so there is no overlap to dedupe
and no ownership query to run.
"""

from __future__ import annotations

import json
import hashlib
import os
import re
import shutil
import sys
from pathlib import Path

from . import base, db, osv

# Prefixes owned by the OS package manager: anything under them is the distro
# providers' territory, not ours.
_SYSTEM_PREFIXES = ("/usr", "/opt", "/snap", "/var/lib/flatpak")
# Never descend into these while hunting for venvs.
_PRUNE = {"node_modules", ".git", ".cache", "__pycache__", ".mypy_cache",
          ".ruff_cache", ".tox", "site-packages"}


def _pypi_norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _under_system_prefix(path) -> bool:
    p = str(Path(path).resolve())
    return any(p == pre or p.startswith(pre + "/") for pre in _SYSTEM_PREFIXES)


def _env_label(env: Path) -> str:
    """Short, human-meaningful name for an environment. A venv is usually named
    ``venv``/``.venv``/``venv-<task>`` inside the project it belongs to, so the
    parent directory is the useful identifier (``SploitScan``, not ``venv``)."""
    name = env.name
    if name.startswith(".venv") or name == "venv" or name.startswith("venv-"):
        return env.parent.name or name
    return name


def env_labels(paths) -> dict:
    """``{path: short label}`` for display, every label distinct.

    Identity is the path (see :meth:`OSVSource._environments`); this is purely how a
    path is spelled on a crowded terminal line. Collisions are still widened, because
    two rows reading `venv` would be worse than useless — but a collision is now a
    cosmetic problem rather than one that loses a finding.
    """
    labels = {p: _env_label(Path(p)) for p in paths}
    for level in (2, 3, 4, 5):
        seen: dict = {}
        for lbl in labels.values():
            seen[lbl] = seen.get(lbl, 0) + 1
        clashing = {lbl for lbl, n in seen.items() if n > 1}
        if not clashing:
            break
        for path, lbl in labels.items():
            if lbl in clashing:
                labels[path] = "/".join(Path(path).parts[-level:])
    return labels



def _site_packages(env: Path) -> list[Path]:
    """``site-packages`` dirs inside a venv/tool environment (any Python version)."""
    return [p for p in env.glob("lib/python*/site-packages") if p.is_dir()]


def _find_venvs(root: Path, max_depth: int) -> list[Path]:
    """Environment dirs (those containing ``pyvenv.cfg``) under ``root``, bounded.

    Depth-bounded and prune-listed on purpose: an unbounded walk of ``$HOME`` took
    over two minutes on a real machine, which is not acceptable inside a run.
    """
    found, root = [], root.expanduser()
    if not root.is_dir():
        return found
    base_depth = len(root.parts)
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        here = Path(dirpath)
        if len(here.parts) - base_depth >= max_depth:
            dirnames[:] = []
        else:
            dirnames[:] = [d for d in dirnames if d not in _PRUNE]
        if "pyvenv.cfg" in filenames:
            found.append(here)
            dirnames[:] = []                     # don't recurse into a venv
    return found


class OsvLanguageSource(base.AdvisoryProvider):
    source = "osv"

    def needs_refresh(self, conn, ctx) -> bool:
        self._inventory = self._installed(ctx)
        row = conn.execute("SELECT value FROM meta WHERE key='osv_inventory'").fetchone()
        return not row or row[0] != self._fingerprint(self._inventory)

    @staticmethod
    def _fingerprint(inventory):
        return hashlib.sha256(json.dumps(sorted(inventory)).encode()).hexdigest()

    def _stamp_inventory(self, conn, inventory):
        with conn:
            conn.execute("INSERT OR REPLACE INTO meta VALUES('osv_inventory', ?)",
                         (self._fingerprint(inventory),))

    def scope(self, ctx) -> str:
        roots, depth = self._cfg(ctx)
        envs = {e for e, _sp in self._environments(ctx)}
        where = ", ".join(roots)
        return (f"{len(envs)} Python environment(s) found on disk — a walk of "
                f"{where} (depth {depth}) plus uv/pipx apps and pip --user; "
                "environments the distro does NOT manage")

    def is_present(self, ctx) -> bool:
        return True                              # queries OSV.dev; enumerates what's installed

    # -- fetch/classify (querybatch installed pkgs -> classified rows) --------
    def refresh(self, conn, ctx=None) -> int:
        meta, queries = [], []                   # meta[i] = (eco, name, version, env)
        inventory = getattr(self, "_inventory", None)
        if inventory is None:
            inventory = self._installed(ctx)
        for eco, name, ver, env in inventory:
            meta.append((eco, name, ver, env))
            queries.append({"package": {"ecosystem": eco, "name": name}, "version": ver})
        if not queries:
            db.replace_source(conn, self.source, [])
            self._stamp_inventory(conn, inventory)
            return 0
        try:
            batches = osv.querybatch(queries)
        except (OSError, ValueError):
            return -1
        if len(batches) != len(meta):
            return -1
        rows = []
        for (eco, name, ver, env), vulns in zip(meta, batches):
            for v in vulns:
                rec = osv.record(conn, v.get("id"), v.get("modified"))
                if rec is None:
                    return -1  # leave the old rows and freshness stamp intact
                cl = osv.classify(rec, eco, ver, name)
                if cl is None:
                    continue
                status, fixed = cl
                band, cvss = osv.severity(rec)
                # The environment is part of the package identity here: the same
                # vulnerable package in three venvs is three things to fix, and
                # dedup keys on this name, so it must not collapse them.
                # `eco` used to ride in the `dclass` slot, which is the distro class
                # tag that `[advisories] exclude_classes` filters on — so
                # `exclude_classes = ["PyPI"]` would have silently dropped every
                # Python finding. It has its own column now; OSV has no distro class.
                rows.append((self.source, v.get("id"), f"{env}:{name}", status, band,
                             ver, fixed, json.dumps(osv.cve_ids(rec)), None,
                             f"https://osv.dev/vulnerability/{v.get('id')}", "", cvss,
                             eco))
        db.replace_source(conn, self.source, osv.dedup_rows(rows))
        self._stamp_inventory(conn, inventory)
        conn.commit()                            # persist osv_vulns cached during record()
        return len(rows)

    def findings(self, ctx, conn) -> list[base.AdvisoryFinding]:
        out = []
        current = set(getattr(self, "_inventory", None) or self._installed(ctx))
        for (gid, pkg, status, sev, installed, fixed, cves_json, _adv, url,
             dclass, cvss, eco) in db.all_rows(conn, self.source):
            # Stored env-qualified ("SploitScan:requests") so the row stays unique
            # per environment; split it back out so reporting can group on the
            # package and list the environments.
            env, _, name = pkg.partition(":")
            if not name:                         # defensive: unqualified legacy row
                env, name = "", pkg
            if (eco, name, installed, env) not in current:
                continue
            out.append(base.AdvisoryFinding(
                source=self.source, package=name, environment=env,
                installed_version=installed,
                status=(base.PENDING_FIX if status == "pending" else base.FIXED_AVAILABLE),
                severity=sev, cves=json.loads(cves_json) if cves_json else [],
                fixed_version=fixed or None, group_id=gid, distro_class=dclass,
                url=url, cvss=cvss, ecosystem=eco or ""))
        return out

    def uncovered(self, ctx) -> list[str]:
        return []

    # -- installed language packages (unmanaged environments only) -----------
    def _cfg(self, ctx) -> tuple[list[str], int]:
        adv = getattr(getattr(ctx, "config", None), "advisories", None) or {}
        roots = adv.get("venv_roots")
        if roots is None:
            roots = ["~/src"]
        # Depth 5, not 3: project virtualenvs are routinely nested a few levels down
        # (a cloned repo inside a topic dir, e.g. src/<topic>/<repo>/<sub>/venv). On a
        # real tree depth 3 found 41 of 50 in 0.11s and depth 5 finds 49 in 0.52s —
        # cheap next to the network time a check already spends.
        return [str(r) for r in roots], int(adv.get("venv_depth", 5))

    def _home(self, ctx) -> Path:
        return Path(getattr(ctx, "user_home", None) or Path.home())

    @staticmethod
    def _interpreter_present(home: Path, version: str) -> bool:
        """Whether a ``python<version>`` still exists to import from that user-site dir.

        The running interpreter always counts (a frozen binary may not have it on PATH).
        Otherwise PATH, then the per-user managers that install interpreters under the
        home directory. Measured 2026-12-02: ``~/.local/lib/python3.10`` and ``python3.11``
        held 38 installed distributions and produced 71 findings (3 Critical, 45 High)
        against 8 of them, on a host whose only interpreter is 3.14. Nothing can import
        those packages, so upgrading them fixes nothing.
        """
        if version == f"{sys.version_info.major}.{sys.version_info.minor}":
            return True
        exe = f"python{version}"
        if shutil.which(exe):
            return True
        # Fixed locations as well as PATH. Under sudo `which` searches root's
        # secure_path, not the invoking user's PATH, and a conda or /opt interpreter
        # imports from ~/.local/lib/pythonX.Y exactly as a system one does. Declaring
        # its user-site dead would move real findings into a line that says nothing can
        # import them (2026-12 review). When in doubt the directory stays scanned.
        fixed = [Path(d) / exe for d in ("/usr/bin", "/usr/local/bin", "/bin",
                                         "/home/linuxbrew/.linuxbrew/bin")]
        fixed += [home / d / exe for d in (".local/bin", "bin")]
        if any(p.exists() for p in fixed):
            return True
        patterns = (
            f".local/share/uv/python/cpython-{version}.*",
            f".pyenv/versions/{version}*", f".asdf/installs/python/{version}*",
            f".local/share/mise/installs/python/{version}*",
            f".rye/py/cpython@{version}.*", f".local/share/pdm/python/cpython@{version}.*",
            # conda-family base installs and their environments
            f"*conda*/bin/{exe}", f"mini*/bin/{exe}", f"mamba*/bin/{exe}",
            f"*conda*/envs/*/bin/{exe}", f"mini*/envs/*/bin/{exe}",
            f".conda/envs/*/bin/{exe}",
        )
        if any(any(home.glob(pat)) for pat in patterns):
            return True
        return any(Path("/opt").glob(f"*/bin/{exe}"))

    def _user_sites(self, ctx) -> list[tuple[Path, bool]]:
        """``(user site-packages dir, its interpreter still exists)``."""
        home = self._home(ctx)
        out: list[tuple[Path, bool]] = []
        try:
            import site
            users = list((home / ".local/lib").glob("python*/site-packages"))
            user = Path(site.getusersitepackages())
            if user.is_relative_to(home):
                users.append(user)
            for user in sorted(set(users)):
                if user.is_dir() and not _under_system_prefix(user):
                    m = re.fullmatch(r"python(\d+\.\d+)", user.parent.name)
                    # a directory whose name is not pythonX.Y cannot be judged, so it
                    # stays in the scan rather than being dropped on a guess
                    alive = not m or self._interpreter_present(home, m.group(1))
                    out.append((user, alive))
        except Exception:                        # site is absent in some embeddings
            pass
        return out

    def dead_user_sites(self, ctx) -> list[tuple[str, int]]:
        """``(directory, installed package count)`` for user-site dirs with no interpreter.

        Reported as one line each instead of as findings: the right action is to delete
        the directory, not to upgrade 34 packages nothing can load."""
        out = []
        for sp, alive in self._user_sites(ctx):
            if not alive:
                try:
                    n = len(list(sp.glob("*.dist-info"))) + len(list(sp.glob("*.egg-info")))
                except OSError:
                    n = 0
                out.append((str(sp.parent), n))
        return out

    def _environments(self, ctx) -> list[tuple[str, Path]]:
        """``(environment path, site-packages dir)`` for every unmanaged environment.

        The identity stored is the **path**, not a short label. Labels used to be the
        identity, which had two costs: two environments that shrank to the same label
        silently collapsed into one finding (hence the collision-widening below), and
        the report named `jetkvm` without ever saying where `jetkvm` was — leaving you
        to go and find it before you could act. Paths are unique by construction and
        are the thing you need in order to do anything about a finding.
        """
        out: list[tuple[str, Path]] = []
        home = self._home(ctx)

        # pip install --user — unmanaged by definition (skipped if it is somehow
        # a system path, e.g. running as root with a /usr user-base). A directory whose
        # interpreter is gone is left out here and reported by dead_user_sites().
        out += [(str(sp), sp) for sp, alive in self._user_sites(ctx) if alive]

        # uv tools / pipx apps (one environment per installed application) and
        # project venvs under the configured roots. Labels are assigned across the
        # whole set at once so collisions can be detected and widened.
        envs: list[Path] = []
        for tools_dir in (home / ".local/share/uv/tools",
                          home / ".local/share/pipx/venvs",
                          home / ".local/pipx/venvs"):
            if tools_dir.is_dir():
                envs += sorted(p for p in tools_dir.iterdir() if p.is_dir())
        roots, depth = self._cfg(ctx)
        for root in roots:
            path = home / root[2:] if root.startswith("~/") else home if root == "~" else Path(root).expanduser()
            envs += _find_venvs(path, depth)

        for env in envs:
            out += [(str(env), sp) for sp in _site_packages(env)]
        return out

    def _node_dirs(self, ctx) -> list[tuple[str, Path]]:
        """``(label, node_modules dir)`` for unmanaged Node installs. The npm global
        root is skipped when it sits under a system prefix (distro-packaged)."""
        out, home = [], self._home(ctx)
        for label, nm in (("npm-global", home / ".npm-global/lib/node_modules"),
                          ("nvm", home / ".nvm/versions/node"),
                          ("bun", home / ".bun/install/global/node_modules")):
            if label == "nvm" and nm.is_dir():
                for ver in sorted(p for p in nm.iterdir() if p.is_dir()):
                    mods = ver / "lib/node_modules"
                    if mods.is_dir():
                        out.append((f"nvm:{ver.name}", mods))
            elif nm.is_dir() and not _under_system_prefix(nm):
                out.append((label, nm))
        return out

    def _installed(self, ctx):
        return self._pip(ctx) + self._npm(ctx) + self._cargo(ctx)

    def _cargo(self, ctx):
        """Crates installed by ``cargo install`` — compiled from source into
        ``~/.cargo/bin``, unsigned, and invisible to every OS package manager.

        Read from cargo's own install index rather than guessing from the binaries
        in ``~/.cargo/bin``, whose names need not match their crate. Keys look like
        ``name 1.2.3 (registry+https://github.com/rust-lang/crates.io-index)``; the
        source kind is carried into the environment label because a ``path``/``git``
        install is a *source checkout* whose version need not be the published
        release of that name, and a finding against it should be read with that in
        mind rather than presented as a registry match.
        """
        home = self._home(ctx)
        index = home / ".cargo/.crates2.json"
        if not index.is_file():
            return []
        try:
            data = json.loads(index.read_text(errors="replace"))
            installs = data.get("installs") or {}
        except (OSError, ValueError, AttributeError):
            return []
        out, seen = [], set()
        for key in installs:
            name, _, rest = str(key).partition(" ")
            version, _, source = rest.partition(" ")
            if not name or not version:
                continue
            kind = source.strip("()").split("+", 1)[0]
            env = "cargo" if kind == "registry" else f"cargo({kind})" if kind else "cargo"
            if (env, name) in seen:
                continue
            seen.add((env, name))
            out.append(("crates.io", name, version, env))
        return out

    def _pip(self, ctx):
        try:
            from importlib.metadata import distributions
        except Exception:
            return []
        seen: dict[tuple, tuple] = {}
        for label, sp in self._environments(ctx):
            try:
                dists = list(distributions(path=[str(sp)]))
            except Exception:
                continue
            for dist in dists:
                name, ver = getattr(dist, "name", None), getattr(dist, "version", None)
                if name and ver:
                    norm = _pypi_norm(name)
                    seen.setdefault((label, norm), ("PyPI", norm, ver, label))
        return list(seen.values())

    def _npm(self, ctx):
        """Read ``node_modules/*/package.json`` directly — no npm needed, and it
        works for bun/nvm trees that ``npm ls -g`` would not report."""
        seen: dict[tuple, tuple] = {}
        for label, mods in self._node_dirs(ctx):
            for pkg_dir in sorted(p for p in mods.iterdir() if p.is_dir()):
                scoped = [pkg_dir] if not pkg_dir.name.startswith("@") else \
                    sorted(p for p in pkg_dir.iterdir() if p.is_dir())
                for d in scoped:
                    try:
                        meta = json.loads((d / "package.json").read_text("utf-8", "replace"))
                    except (OSError, ValueError):
                        continue
                    name, ver = meta.get("name"), meta.get("version")
                    if name and ver:
                        seen.setdefault((label, name), ("npm", name, ver, label))
        return list(seen.values())
