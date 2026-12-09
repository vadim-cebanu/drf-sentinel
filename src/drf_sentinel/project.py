"""Loads a Django project from disk into ASTs plus a cross-file class index."""
from __future__ import annotations

import ast
import fnmatch
import sys
from dataclasses import dataclass, field
from pathlib import Path

from .astutil import class_attr, class_methods, dict_get, dotted, last, module_assigns, name_list

DEFAULT_EXCLUDE_DIRS = {
    ".git", ".hg", ".venv", "venv", "env", ".env", "node_modules", "__pycache__",
    "migrations", "site-packages", ".tox", ".nox", "build", "dist", ".mypy_cache", ".pytest_cache",
}
DEV_NAME_TOKENS = {"dev", "local", "test", "tests", "testing", "develop", "development", "ci"}
PROD_NAME_TOKENS = {"prod", "production", "live", "deploy", "deployment"}
TEST_DIRS = {"tests", "test"}
TEST_FILE_PATTERNS = ("test_*.py", "*_test.py", "tests.py", "conftest.py")
SETTINGS_MARKERS = {"INSTALLED_APPS", "MIDDLEWARE", "REST_FRAMEWORK", "ROOT_URLCONF"}
# Weaker markers: only count when the file also star-imports (from .base import *).
SETTINGS_OVERRIDE_MARKERS = SETTINGS_MARKERS | {
    "DEBUG", "SECRET_KEY", "ALLOWED_HOSTS", "DATABASES",
    "CORS_ALLOW_ALL_ORIGINS", "CORS_ORIGIN_ALLOW_ALL", "CSRF_TRUSTED_ORIGINS",
}


@dataclass
class SourceFile:
    path: Path
    rel: str
    tree: ast.Module
    lines: list[str]

    @property
    def is_settings(self) -> bool:
        if self.path.name == "settings.py" or self.path.parent.name == "settings":
            return True
        names = {name for name, _, _, _ in module_assigns(self.tree)}
        if names & SETTINGS_MARKERS:            # e.g. config/django/base.py
            return True
        star = any(isinstance(n, ast.ImportFrom) and any(a.name == "*" for a in n.names)
                   for n in self.tree.body)
        return star and bool(names & SETTINGS_OVERRIDE_MARKERS)  # e.g. config/django/production.py

    @property
    def is_dev_settings(self) -> bool:
        tokens = set(self.path.stem.lower().replace("-", "_").split("_"))
        return bool(tokens & DEV_NAME_TOKENS)


    @property
    def is_prod_settings(self) -> bool:
        tokens = set(self.path.stem.lower().replace("-", "_").split("_"))
        return bool(tokens & PROD_NAME_TOKENS)


@dataclass
class SettingsInfo:
    found: bool = False
    # None = unknown (dynamic config, conflicting files, or no settings found)
    default_permissions: list[str] | None = None
    permissions_from_drf_default: bool = False
    throttle_configured: bool | None = None
    anchor: tuple[str, int] | None = None  # where to report project-wide findings


@dataclass
class Project:
    root: Path
    files: list[SourceFile] = field(default_factory=list)
    parse_errors: list[str] = field(default_factory=list)
    classes: dict[str, list[tuple[ast.ClassDef, SourceFile]]] = field(default_factory=dict)
    base_names: set[str] = field(default_factory=set)  # project classes used as a base by another class
    settings: SettingsInfo = field(default_factory=SettingsInfo)
    uses_drf: bool = False

    # ------------------------------------------------------------ loading
    @classmethod
    def load(cls, root: Path, exclude: list[str] | None = None, include_tests: bool = False) -> "Project":
        root = root.resolve()
        proj = cls(root=root)
        patterns = list(exclude or [])
        for path in sorted(_iter_py(root, patterns, include_tests)):
            rel = path.relative_to(root).as_posix()
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
                tree = ast.parse(text, filename=str(path))
            except (SyntaxError, ValueError) as e:
                proj.parse_errors.append(f"{rel}: {e}")
                continue
            proj.files.append(SourceFile(path, rel, tree, text.splitlines()))
        proj._index()
        proj.uses_drf = any(_imports_drf(f.tree) for f in proj.files)
        proj.settings = _read_settings([f for f in proj.files if f.is_settings])
        return proj

    def _index(self) -> None:
        for sf in self.files:
            for node in ast.walk(sf.tree):
                if isinstance(node, ast.ClassDef):
                    self.classes.setdefault(node.name, []).append((node, sf))
        for sf in self.files:
            for node in ast.walk(sf.tree):
                if isinstance(node, ast.ClassDef):
                    for b in node.bases:
                        n = last(dotted(b))
                        if n and n in self.classes and n != node.name:
                            self.base_names.add(n)

    # --------------------------------------------------------- resolution
    def _project_class(self, name: str) -> ast.ClassDef | None:
        defs = self.classes.get(name)
        return defs[0][0] if defs and len(defs) == 1 else None

    def ancestors(self, node: ast.ClassDef, _seen: set[str] | None = None) -> set[str]:
        """Last-part names of every base class, following project-local classes."""
        seen = _seen if _seen is not None else {node.name}
        out: set[str] = set()
        for b in node.bases:
            n = last(dotted(b))
            if not n or n in seen:
                continue
            seen.add(n)
            out.add(n)
            proj = self._project_class(n)
            if proj is not None:
                out |= self.ancestors(proj, seen)
        return out

    def resolve_attr(self, node: ast.ClassDef, attr: str, _seen: set[str] | None = None):
        """Find `attr` on the class or its project-local bases (MRO approximated left to right).
        Returns (status, value): status is 'found', 'missing' or 'unknown'."""
        seen = _seen if _seen is not None else {node.name}
        found, value, _ = class_attr(node, attr)
        if found:
            return "found", value
        status = "missing"
        for b in node.bases:
            n = last(dotted(b))
            if not n or n in seen:
                continue
            seen.add(n)
            if n in self.classes:
                proj = self._project_class(n)
                if proj is None:          # same name defined twice -> cannot be sure
                    return "unknown", None
                st, val = self.resolve_attr(proj, attr, seen)
                if st != "missing":
                    return st, val
            elif dotted(b) is None:       # e.g. base built by a function call
                status = "unknown"
        return status, None

    def has_method(self, node: ast.ClassDef, names: set[str], _seen: set[str] | None = None) -> bool:
        seen = _seen if _seen is not None else {node.name}
        if class_methods(node) & names:
            return True
        for b in node.bases:
            n = last(dotted(b))
            if n and n not in seen:
                seen.add(n)
                proj = self._project_class(n)
                if proj is not None and self.has_method(proj, names, seen):
                    return True
        return False


def _iter_py(root: Path, patterns: list[str], include_tests: bool):
    stack = [root]
    while stack:
        d = stack.pop()
        try:
            entries = list(d.iterdir())
        except OSError:
            continue
        for p in entries:
            rel = p.relative_to(root).as_posix()
            if any(fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(p.name, pat) for pat in patterns):
                continue
            if p.is_dir() and not p.is_symlink():
                if p.name in DEFAULT_EXCLUDE_DIRS or (not include_tests and p.name in TEST_DIRS):
                    continue
                stack.append(p)
            elif p.suffix == ".py" and p.is_file():
                if not include_tests and any(fnmatch.fnmatch(p.name, t) for t in TEST_FILE_PATTERNS):
                    continue
                yield p


def _read_settings(settings_files: list[SourceFile]) -> SettingsInfo:
    info = SettingsInfo(found=bool(settings_files))
    if not settings_files:
        return info
    info.anchor = (settings_files[0].rel, 1)

    perm_values: list[list[str] | None] = []
    throttle: bool | None = False
    rf_seen = False
    for sf in settings_files:
        if _rest_framework_is_dynamic(sf.tree):
            perm_values.append(None)
            throttle = None
        for name, value, line, aug in module_assigns(sf.tree):
            if name != "REST_FRAMEWORK":
                continue
            rf_seen = True
            info.anchor = (sf.rel, line)
            is_dict, perms = dict_get(value, "DEFAULT_PERMISSION_CLASSES")
            if aug or not is_dict:
                perm_values.append(None)
                throttle = None
                continue
            perm_values.append(name_list(perms) if perms is not None else ["AllowAny"])
            _, thr = dict_get(value, "DEFAULT_THROTTLE_CLASSES")
            if thr is not None and throttle is not None:
                lst = name_list(thr)
                throttle = True if lst is None else (throttle or len(lst) > 0)

    if not rf_seen and not perm_values:
        info.default_permissions = ["AllowAny"]  # DRF's built-in default
        info.permissions_from_drf_default = True
        info.throttle_configured = False
        return info

    known = [p for p in perm_values if p is not None]
    if len(known) == len(perm_values) and known and all(sorted(p) == sorted(known[0]) for p in known):
        info.default_permissions = known[0]
        info.permissions_from_drf_default = known[0] == ["AllowAny"]
    info.throttle_configured = throttle
    return info


def _rest_framework_is_dynamic(tree: ast.Module) -> bool:
    """REST_FRAMEWORK['X'] = ..., REST_FRAMEWORK.update(...), etc. -> cannot evaluate statically."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Store) \
                and dotted(node.value) == "REST_FRAMEWORK":
            return True
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and dotted(node.func.value) == "REST_FRAMEWORK":
            return True
    return False


# DRF itself plus packages that only exist on top of DRF.
DRF_PACKAGES = ("rest_framework", "rest_framework_simplejwt", "rest_framework_jwt", "dj_rest_auth",
                "rest_auth", "knox", "djoser")


def _imports_drf(tree: ast.Module) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module and node.level == 0 \
                and node.module.split(".")[0] in DRF_PACKAGES:
            return True
        if isinstance(node, ast.Import) and any(a.name.split(".")[0] in DRF_PACKAGES for a in node.names):
            return True
    return False


def warn(msg: str) -> None:
    print(f"drf-sentinel: warning: {msg}", file=sys.stderr)
