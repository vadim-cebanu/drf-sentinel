"""All checks. Each check yields Finding objects; nothing here touches the network or runs code."""
from __future__ import annotations

import ast
import re
from typing import Iterator

from .astutil import (class_attr, decorator_names, dict_get, dotted, find_decorator_call, inner_class,
                      last, module_assigns, name_list, str_list)
from .models import Finding
from .project import DRF_PACKAGES, Project, SourceFile

DRF_VIEW_BASES = {
    "APIView", "GenericAPIView", "ViewSet", "GenericViewSet", "ModelViewSet", "ReadOnlyModelViewSet",
    "ViewSetMixin", "ListAPIView", "CreateAPIView", "RetrieveAPIView", "DestroyAPIView", "UpdateAPIView",
    "ListCreateAPIView", "RetrieveUpdateAPIView", "RetrieveDestroyAPIView", "RetrieveUpdateDestroyAPIView",
}
OBJECT_READ_BASES = {"ReadOnlyModelViewSet", "RetrieveAPIView", "RetrieveModelMixin"}
OBJECT_WRITE_BASES = {
    "ModelViewSet", "UpdateAPIView", "DestroyAPIView", "RetrieveUpdateAPIView", "RetrieveDestroyAPIView",
    "RetrieveUpdateDestroyAPIView", "UpdateModelMixin", "DestroyModelMixin",
}
# Built-in permissions that do NOT restrict access per object.
NON_OBJECT_PERMS = {"IsAuthenticated", "IsAuthenticatedOrReadOnly",
                    "DjangoModelPermissions", "DjangoModelPermissionsOrAnonReadOnly"}
SCOPING_METHODS = {"get_queryset", "get_object", "filter_queryset"}
SERIALIZER_BASES = {"ModelSerializer", "HyperlinkedModelSerializer"}
CSRF_MIDDLEWARE = "django.middleware.csrf.CsrfViewMiddleware"
AUTH_TOKENS = {"login", "logon", "signin", "register", "registration", "signup", "password", "passwd",
               "otp", "token", "auth", "authenticate", "verify", "verification"}
# Third-party auth views that are often routed directly in urls.py.
KNOWN_AUTH_VIEWS = {"TokenObtainPairView", "TokenObtainSlidingView", "TokenRefreshView", "ObtainAuthToken",
                    "ObtainJSONWebToken", "LoginView", "RegisterView", "PasswordResetView",
                    "PasswordResetConfirmView", "KnoxLoginView"}
KNOWN_AUTH_FUNCS = {"obtain_auth_token", "obtain_jwt_token"}
# A routed view only counts if it is imported from a DRF package (see project.DRF_PACKAGES).
# Django's own django.contrib.auth.views.LoginView has the same name but ignores throttle_classes.


def run_all(project: Project) -> Iterator[Finding]:
    if project.uses_drf:  # DRF rules only make sense in projects that import rest_framework
        yield from check_views(project)
        yield from check_auth_throttling(project)
        yield from check_serializers(project)
    yield from check_settings(project)
    yield from check_csrf_exempt(project)


# ------------------------------------------------------------------ views
def _effective_perms(project: Project, node: ast.ClassDef) -> tuple[list[str] | None, bool]:
    """Returns (permission names or None if unknown, came_from_settings_default)."""
    status, value = project.resolve_attr(node, "permission_classes")
    if status == "found":
        return name_list(value), False
    if status == "unknown":
        return None, False
    return project.settings.default_permissions, True


def check_views(project: Project) -> Iterator[Finding]:
    any_view_throttle = False
    view_count = 0
    for name, defs in project.classes.items():
        for node, sf in defs:
            anc = project.ancestors(node)
            if not anc & DRF_VIEW_BASES:
                continue
            if name in project.base_names:      # base class; its subclasses are checked instead
                continue
            view_count += 1
            if project.resolve_attr(node, "throttle_classes")[0] != "missing":
                any_view_throttle = True
            perms, from_default = _effective_perms(project, node)
            if perms is None:
                continue
            if perms == [] and not from_default:
                yield Finding("DRF001", sf.rel, node.lineno,
                              f"{name} sets permission_classes = [] (same as AllowAny)")
                continue
            if "AllowAny" in perms:
                if from_default:
                    yield Finding("DRF002", sf.rel, node.lineno,
                                  f"{name}: no permission_classes; " + _default_note(project))
                else:
                    yield Finding("DRF001", sf.rel, node.lineno, f"{name} sets AllowAny")
                continue
            yield from _check_bola(project, node, sf, anc, perms)

    for sf in project.files:
        for node in ast.walk(sf.tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if "api_view" not in decorator_names(node):
                continue
            view_count += 1
            if find_decorator_call(node, "throttle_classes") is not None:
                any_view_throttle = True
            call = find_decorator_call(node, "permission_classes")
            if call is not None:
                perms = name_list(call.args[0]) if call.args else None
                if perms == []:
                    yield Finding("DRF001", sf.rel, node.lineno,
                                  f"{node.name}() sets permission_classes([]) (same as AllowAny)")
                elif perms and "AllowAny" in perms:
                    yield Finding("DRF001", sf.rel, node.lineno, f"{node.name}() sets AllowAny")
            elif project.settings.default_permissions is not None \
                    and "AllowAny" in project.settings.default_permissions:
                yield Finding("DRF002", sf.rel, node.lineno,
                              f"{node.name}(): no @permission_classes; " + _default_note(project))

    s = project.settings
    if view_count and s.found and s.throttle_configured is False and not any_view_throttle and s.anchor:
        yield Finding("DRF006", s.anchor[0], s.anchor[1],
                      "REST_FRAMEWORK has no DEFAULT_THROTTLE_CLASSES and no view sets throttle_classes")


def _default_note(project: Project) -> str:
    if project.settings.permissions_from_drf_default and project.settings.default_permissions == ["AllowAny"]:
        return "DEFAULT_PERMISSION_CLASSES is not set, so DRF falls back to AllowAny"
    return "DEFAULT_PERMISSION_CLASSES includes AllowAny"


def _check_bola(project: Project, node: ast.ClassDef, sf: SourceFile, anc: set[str],
                perms: list[str]) -> Iterator[Finding]:
    writes = bool(anc & OBJECT_WRITE_BASES)
    reads = bool(anc & OBJECT_READ_BASES)
    if not (writes or reads):
        return
    if not perms or not set(perms) <= NON_OBJECT_PERMS:
        return  # custom / admin permission present -> assume object access is handled
    if project.has_method(node, SCOPING_METHODS):
        return
    if project.resolve_attr(node, "filter_backends")[0] != "missing":
        return
    status, qs = project.resolve_attr(node, "queryset")
    if status != "found":
        return
    model = _queryset_model(qs)
    what = f"{model} objects" if model else "objects"
    if _uses_request_user(project, node):
        yield Finding("DRF005", sf.rel, node.lineno,
                      f"{node.name}: queryset is not scoped to request.user; the view reads request.user "
                      "inside a method, so ownership may be checked there. Verify it", confidence="low")
        return
    if writes:
        msg = f"{node.name}: any user passing {'/'.join(sorted(set(perms)))} can modify other users' {what}"
        yield Finding("DRF005", sf.rel, node.lineno, msg, confidence="high")
    else:
        msg = f"{node.name}: any user passing {'/'.join(sorted(set(perms)))} can read every one of the {what}; " \
              "fine for public data, a leak for private data"
        yield Finding("DRF005", sf.rel, node.lineno, msg, confidence="low")


def _uses_request_user(project: Project, node: ast.ClassDef, _seen: set[str] | None = None) -> bool:
    """True if any method in the class chain touches request.user / self.request.user."""
    seen = _seen if _seen is not None else {node.name}
    for stmt in node.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for n in ast.walk(stmt):
                if isinstance(n, ast.Attribute) and n.attr == "user" and last(dotted(n.value)) == "request":
                    return True
    for b in node.bases:
        name = last(dotted(b))
        if name and name not in seen:
            seen.add(name)
            defs = project.classes.get(name)
            if defs and len(defs) == 1 and _uses_request_user(project, defs[0][0], seen):
                return True
    return False


def _queryset_model(node: ast.AST | None) -> str | None:
    """Model.objects.all() / Model.objects.filter(...) -> 'Model'."""
    while isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        node = node.func.value
    if isinstance(node, ast.Attribute) and node.attr == "objects":
        return last(dotted(node.value))
    return None


# ------------------------------------------------------- auth throttling
def is_auth_name(name: str) -> bool:
    """CamelCase / snake_case name -> tokens; match whole tokens only (AuthorList is not 'auth')."""
    words = [w.lower() for w in re.findall(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+", name)]
    tokens = set(words) | {a + b for a, b in zip(words, words[1:])}  # Sign+In -> signin
    return bool(tokens & AUTH_TOKENS)


def check_auth_throttling(project: Project) -> Iterator[Finding]:
    """Only when we KNOW no default throttle is configured (settings found and readable)."""
    if not project.settings.found or project.settings.throttle_configured is not False:
        return
    reported: set[str] = set()
    for name, defs in project.classes.items():
        for node, sf in defs:
            if not project.ancestors(node) & DRF_VIEW_BASES or name in project.base_names:
                continue
            if not is_auth_name(name):
                continue
            if project.resolve_attr(node, "throttle_classes")[0] != "missing":
                continue
            reported.add(name)
            yield Finding("DRF007", sf.rel, node.lineno, f"{name} has no throttle_classes")
    for sf in project.files:
        imports = import_map(sf.tree)
        for node in ast.walk(sf.tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) \
                    and "api_view" in decorator_names(node) and is_auth_name(node.name) \
                    and find_decorator_call(node, "throttle_classes") is None:
                yield Finding("DRF007", sf.rel, node.lineno, f"{node.name}() has no @throttle_classes")
            # urls.py: path("token/", TokenObtainPairView.as_view()) / path("login/", obtain_auth_token)
            elif isinstance(node, ast.Call) and last(dotted(node.func)) == "as_view" \
                    and isinstance(node.func, ast.Attribute):
                view = last(dotted(node.func.value))
                if view in KNOWN_AUTH_VIEWS and view not in project.classes and view not in reported \
                        and _from_drf_package(dotted(node.func.value), imports):
                    if not any(k.arg == "throttle_classes" for k in node.keywords):
                        yield Finding("DRF007", sf.rel, node.lineno, f"{view} is routed without throttling")
            elif isinstance(node, ast.Call) and last(dotted(node.func)) in {"path", "re_path", "url"}:
                for arg in node.args[1:2]:
                    fn = last(dotted(arg))
                    if fn in KNOWN_AUTH_FUNCS and _from_drf_package(dotted(arg), imports):
                        yield Finding("DRF007", sf.rel, node.lineno, f"{fn} is routed without throttling")


def import_map(tree: ast.Module) -> dict[str, str]:
    """Local name -> fully qualified origin, from the file's import statements."""
    out: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            for a in node.names:
                out[a.asname or a.name] = f"{node.module}.{a.name}"
        elif isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    out[a.asname] = a.name
                else:
                    top = a.name.split(".")[0]
                    out[top] = top
    return out


def _from_drf_package(expr: str | None, imports: dict[str, str]) -> bool:
    """True only if we can see that `expr` was imported from a DRF auth package."""
    if not expr:
        return False
    first, _, rest = expr.partition(".")
    origin = imports.get(first)
    if origin is None:
        return False
    full = f"{origin}.{rest}" if rest else origin
    return full.split(".")[0] in DRF_PACKAGES


# ------------------------------------------------------------ serializers
def check_serializers(project: Project) -> Iterator[Finding]:
    for name, defs in project.classes.items():
        for node, sf in defs:
            if not project.ancestors(node) & SERIALIZER_BASES:
                continue
            meta = inner_class(node, "Meta")
            if meta is None:
                continue
            found, fields, line = class_attr(meta, "fields")
            if found and isinstance(fields, ast.Constant) and fields.value == "__all__":
                yield Finding("DRF003", sf.rel, line, f"{name}.Meta.fields = '__all__'")
            found, _, line = class_attr(meta, "exclude")
            if found:
                yield Finding("DRF004", sf.rel, line, f"{name}.Meta uses exclude")


# --------------------------------------------------------------- settings
def check_settings(project: Project) -> Iterator[Finding]:
    settings_files = [f for f in project.files if f.is_settings]
    all_middleware: list[str] = []
    middleware_defs: list[tuple[SourceFile, int]] = []
    # A value set in a production settings file overrides the base file for deployment.
    prod_keys = {name for sf in settings_files if sf.is_prod_settings
                 for name, _, _, aug in module_assigns(sf.tree) if not aug}

    for sf in settings_files:
        overridden = set() if sf.is_prod_settings else prod_keys
        values: dict[str, tuple[ast.AST, int]] = {}
        for name, value, line, aug in module_assigns(sf.tree):
            if name == "MIDDLEWARE":
                items = str_list(value)
                if items is None:
                    all_middleware.append(CSRF_MIDDLEWARE)  # unknown content -> do not flag
                else:
                    all_middleware.extend(items)
                if not aug:
                    middleware_defs.append((sf, line))
                continue
            if not aug and name not in overridden:
                values[name] = (value, line)

        if "DEBUG" in values and not sf.is_dev_settings:
            v, line = values["DEBUG"]
            if isinstance(v, ast.Constant) and v.value is True:
                yield Finding("DJ001", sf.rel, line, "DEBUG = True")

        for key in ("CORS_ALLOW_ALL_ORIGINS", "CORS_ORIGIN_ALLOW_ALL"):
            if key in values and not sf.is_dev_settings:
                v, line = values[key]
                if isinstance(v, ast.Constant) and v.value is True:
                    creds = values.get("CORS_ALLOW_CREDENTIALS")
                    extra = " together with CORS_ALLOW_CREDENTIALS = True" if creds and \
                        isinstance(creds[0], ast.Constant) and creds[0].value is True else ""
                    yield Finding("DJ002", sf.rel, line, f"{key} = True{extra}")

        if "ALLOWED_HOSTS" in values and not sf.is_dev_settings:
            v, line = values["ALLOWED_HOSTS"]
            hosts = str_list(v)
            if hosts and "*" in hosts:
                yield Finding("DJ003", sf.rel, line, "ALLOWED_HOSTS contains '*'")

        if "SECRET_KEY" in values and not sf.is_dev_settings:
            v, line = values["SECRET_KEY"]
            if isinstance(v, ast.Constant) and isinstance(v.value, str) and v.value:
                yield Finding("DJ004", sf.rel, line, "SECRET_KEY is a string literal")
            elif _env_call_with_literal_default(v):
                yield Finding("DJ004", sf.rel, line, "SECRET_KEY falls back to a hardcoded default")

    if middleware_defs and CSRF_MIDDLEWARE not in all_middleware:
        sf, line = middleware_defs[0]
        yield Finding("DJ005", sf.rel, line, "MIDDLEWARE has no CsrfViewMiddleware")


def _env_call_with_literal_default(node: ast.AST) -> bool:
    """os.environ.get('X', 'literal') / os.getenv('X', 'literal') / env('X', default='literal')."""
    if not isinstance(node, ast.Call):
        return False
    fn = dotted(node.func) or ""
    if not (fn.endswith("environ.get") or fn.endswith("getenv") or last(fn) in {"env", "config"}):
        return False
    candidates = list(node.args[1:2]) + [k.value for k in node.keywords if k.arg == "default"]
    return any(isinstance(c, ast.Constant) and isinstance(c.value, str) and c.value for c in candidates)


# ------------------------------------------------------------ csrf_exempt
def check_csrf_exempt(project: Project) -> Iterator[Finding]:
    for sf in project.files:
        seen: set[int] = set()
        for node in ast.walk(sf.tree):
            hit = (isinstance(node, ast.Name) and node.id == "csrf_exempt") or \
                  (isinstance(node, ast.Attribute) and node.attr == "csrf_exempt")
            if hit and isinstance(getattr(node, "ctx", None), ast.Load) and node.lineno not in seen:
                seen.add(node.lineno)
                yield Finding("DJ006", sf.rel, node.lineno, "csrf_exempt used")
