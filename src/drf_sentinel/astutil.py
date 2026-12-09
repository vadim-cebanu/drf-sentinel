"""Small, defensive AST helpers. Every helper returns None when it cannot be sure."""
from __future__ import annotations

import ast
from typing import Iterator


def dotted(node: ast.AST | None) -> str | None:
    """Name / Attribute chain -> 'a.b.c'. Anything else -> None."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def last(name: str | None) -> str | None:
    return name.rsplit(".", 1)[-1] if name else None


def name_list(node: ast.AST | None) -> list[str] | None:
    """[A, mod.B] / (A,) -> ['A', 'B'] (last parts). Strings are accepted too
    ('rest_framework.permissions.AllowAny' -> 'AllowAny'). Unknown shapes -> None."""
    if not isinstance(node, (ast.List, ast.Tuple)):
        return None
    out: list[str] = []
    for elt in node.elts:
        if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
            out.append(last(elt.value) or "")
            continue
        # IsAuthenticated & IsOwner  -> both names
        if isinstance(elt, ast.BinOp):
            names = _binop_names(elt)
            if names is None:
                return None
            out.extend(names)
            continue
        n = last(dotted(elt))
        if n is None:
            return None
        out.append(n)
    return out


def _binop_names(node: ast.AST) -> list[str] | None:
    if isinstance(node, ast.BinOp):
        left, right = _binop_names(node.left), _binop_names(node.right)
        if left is None or right is None:
            return None
        return left + right
    n = last(dotted(node))
    return [n] if n else None


def str_list(node: ast.AST | None) -> list[str] | None:
    if not isinstance(node, (ast.List, ast.Tuple)):
        return None
    out = []
    for elt in node.elts:
        if not (isinstance(elt, ast.Constant) and isinstance(elt.value, str)):
            return None
        out.append(elt.value)
    return out


def class_attr(cls: ast.ClassDef, attr: str) -> tuple[bool, ast.AST | None, int]:
    """Look for `attr = ...` directly in the class body. Returns (found, value, line)."""
    for stmt in cls.body:
        if isinstance(stmt, ast.Assign):
            for t in stmt.targets:
                if isinstance(t, ast.Name) and t.id == attr:
                    return True, stmt.value, stmt.lineno
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) \
                and stmt.target.id == attr and stmt.value is not None:
            return True, stmt.value, stmt.lineno
    return False, None, 0


def class_methods(cls: ast.ClassDef) -> set[str]:
    return {s.name for s in cls.body if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef))}


def inner_class(cls: ast.ClassDef, name: str) -> ast.ClassDef | None:
    for s in cls.body:
        if isinstance(s, ast.ClassDef) and s.name == name:
            return s
    return None


def module_assigns(tree: ast.Module) -> Iterator[tuple[str, ast.AST, int, bool]]:
    """Top-level `NAME = value` and `NAME += value`. Yields (name, value, line, is_augmented)."""
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign):
            for t in stmt.targets:
                if isinstance(t, ast.Name):
                    yield t.id, stmt.value, stmt.lineno, False
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            yield stmt.target.id, stmt.value, stmt.lineno, False
        elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name):
            yield stmt.target.id, stmt.value, stmt.lineno, True


def dict_get(node: ast.AST | None, key: str) -> tuple[bool, ast.AST | None]:
    """Literal dict lookup. Returns (is_literal_dict, value_or_None)."""
    if not isinstance(node, ast.Dict):
        return False, None
    for k, v in zip(node.keys, node.values):
        if k is None:  # **spread -> cannot be sure
            return False, None
        if isinstance(k, ast.Constant) and k.value == key:
            return True, v
    return True, None


def decorator_names(fn: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef) -> list[str]:
    """Every Name/Attribute last-part appearing anywhere inside the decorators."""
    out: list[str] = []
    for dec in fn.decorator_list:
        for n in ast.walk(dec):
            if isinstance(n, ast.Name):
                out.append(n.id)
            elif isinstance(n, ast.Attribute):
                out.append(n.attr)
    return out


def find_decorator_call(fn: ast.FunctionDef | ast.AsyncFunctionDef, name: str) -> ast.Call | None:
    for dec in fn.decorator_list:
        if isinstance(dec, ast.Call) and last(dotted(dec.func)) == name:
            return dec
    return None
