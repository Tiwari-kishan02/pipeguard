"""Static AST-based Python code quality and bug-hint scanner (zero execution)."""

import ast
import builtins

from app.rules.catalog import get_rule_meta
from app.scanners.common import is_test_or_docs_path, make_fingerprint, make_snippet
from app.schemas.scan import FindingItem

_SHADOW_WATCHLIST = frozenset(
    {"id", "list", "dict", "set", "str", "int", "type", "input", "sum", "format", "filter", "map"}
)
_BUILTIN_NAMES = frozenset(dir(builtins))


def _make_quality_finding(
    rule_id: str,
    file_path: str,
    line_no: int | None,
    content: str,
    description: str,
    fix_suggestion: str,
    preview: str | None = None,
) -> FindingItem:
    meta = get_rule_meta(rule_id)
    in_tests = is_test_or_docs_path(file_path)
    return FindingItem(
        scanner_type="python_quality",
        rule_id=rule_id,
        severity="low" if in_tests else meta.severity,  # type: ignore[arg-type]
        category="bug/quality",
        cwe=meta.cwe,
        owasp=meta.owasp,
        file_path=file_path,
        line_number=line_no,
        masked_preview=preview,
        code_snippet=make_snippet(content, line_no),
        autofix_available=meta.autofix_available,
        in_test_or_docs=in_tests,
        note="Located in tests/docs/examples." if in_tests else None,
        fingerprint=make_fingerprint(rule_id, file_path, line_no, preview),
        description=description,
        fix_suggestion=fix_suggestion,
    )


def _check_unreachable(body: list[ast.stmt]) -> list[int]:
    lines: list[int] = []
    for idx, stmt in enumerate(body):
        if idx < len(body) - 1 and isinstance(
            stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)
        ):
            nxt = body[idx + 1]
            if not isinstance(nxt, ast.Pass):
                lines.append(nxt.lineno)
                break
        for child_attr in ("body", "orelse", "finalbody"):
            child = getattr(stmt, child_attr, None)
            if isinstance(child, list) and child and isinstance(child[0], ast.stmt):
                lines.extend(_check_unreachable(child))
    return lines


def scan_python_quality(file_path: str, content: str) -> list[FindingItem]:
    """Run lightweight pyflakes-style AST quality/bug checks on a single .py file."""
    if not file_path.lower().endswith(".py") or not content.strip():
        return []

    # Skip __init__.py re-exports for unused-import noise
    is_init = (
        file_path.replace("\\", "/").lower().endswith("/__init__.py")
        or file_path.lower() == "__init__.py"
    )
    in_tests = is_test_or_docs_path(file_path)

    try:
        tree = ast.parse(content, filename=file_path)
    except (SyntaxError, ValueError):
        return []

    findings: list[FindingItem] = []
    seen: set[tuple[str, int]] = set()

    def add(rule_id: str, line_no: int, desc: str, fix: str, preview: str | None = None) -> None:
        key = (rule_id, line_no)
        if key in seen:
            return
        seen.add(key)
        findings.append(
            _make_quality_finding(rule_id, file_path, line_no, content, desc, fix, preview)
        )

    # Collect referenced names and attributes across module for unused import detection
    used_names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            used_names.add(node.id)
        # Handle string forward-reference annotations loosely (e.g., "User")
        elif (
            isinstance(node, ast.Constant) and isinstance(node.value, str) and len(node.value) < 60
        ):
            for token in (
                node.value.replace("[", " ")
                .replace("]", " ")
                .replace("|", " ")
                .replace(",", " ")
                .split()
            ):
                if token.isidentifier():
                    used_names.add(token)

    # Track open() calls inside `with` statements so we only flag bare open()
    with_open_ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if isinstance(item.context_expr, ast.Call):
                    with_open_ids.add(id(item.context_expr))

    # Detect __all__ exports
    all_exports: set[str] = set()
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign):
            for tgt in stmt.targets:
                if (
                    isinstance(tgt, ast.Name)
                    and tgt.id == "__all__"
                    and isinstance(stmt.value, (ast.List, ast.Tuple, ast.Set))
                ):
                    for el in stmt.value.elts:
                        if isinstance(el, ast.Constant) and isinstance(el.value, str):
                            all_exports.add(el.value)

    if not is_init and not in_tests:
        for stmt in tree.body:
            if isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    bound = alias.asname or alias.name.split(".")[0]
                    if (
                        bound not in used_names
                        and bound not in all_exports
                        and not bound.startswith("_")
                    ):
                        add(
                            "py-unused-import",
                            stmt.lineno,
                            f"Unused import '{alias.name}'.",
                            f"Remove unused import '{bound}'.",
                            bound,
                        )
            elif isinstance(stmt, ast.ImportFrom):
                if stmt.module == "__future__":
                    continue
                for alias in stmt.names:
                    if alias.name == "*":
                        continue
                    bound = alias.asname or alias.name
                    if (
                        bound not in used_names
                        and bound not in all_exports
                        and not bound.startswith("_")
                    ):
                        add(
                            "py-unused-import",
                            stmt.lineno,
                            f"Unused import '{bound}' from '{stmt.module or '.'}'.",
                            f"Remove unused import '{bound}'.",
                            bound,
                        )

    for node in ast.walk(tree):
        line_no = getattr(node, "lineno", 1)

        # Mutable default args & unreachable code in functions
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            all_defaults = list(node.args.defaults) + [
                d for d in node.args.kw_defaults if d is not None
            ]
            for default in all_defaults:
                if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                    add(
                        "py-mutable-default",
                        default.lineno,
                        f"Function '{node.name}' uses a mutable default argument.",
                        "Use None as default and create a fresh container inside the body.",
                        f"def {node.name}(...)",
                    )
            for uline in _check_unreachable(node.body):
                add(
                    "py-unreachable-code",
                    uline,
                    f"Unreachable code detected in function '{node.name}'.",
                    "Remove dead code or move it before the return/raise statement.",
                )

        # Bare except:
        if isinstance(node, ast.ExceptHandler) and node.type is None:
            add(
                "py-bare-except",
                line_no,
                "Bare 'except:' catches BaseException including KeyboardInterrupt.",
                "Catch a specific exception type or 'except Exception:'.",
                "except:",
            )

        # == None / != None
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and len(node.comparators) == 1:
            op = node.ops[0]
            comp = node.comparators[0]
            if (
                isinstance(op, (ast.Eq, ast.NotEq))
                and isinstance(comp, ast.Constant)
                and comp.value is None
            ):
                sym = "==" if isinstance(op, ast.Eq) else "!="
                repl = "is None" if isinstance(op, ast.Eq) else "is not None"
                add(
                    "py-eq-none",
                    line_no,
                    f"Comparison to None using '{sym}' instead of '{repl}'.",
                    f"Replace '{sym} None' with '{repl}'.",
                    f"{sym} None",
                )

        # Shadowed builtins (local assignments only, skip class attrs & params named id on models)
        if isinstance(node, ast.Assign) and not in_tests:
            for tgt in node.targets:
                if (
                    isinstance(tgt, ast.Name)
                    and tgt.id in _SHADOW_WATCHLIST
                    and tgt.id in _BUILTIN_NAMES
                ):
                    add(
                        "py-shadowed-builtin",
                        line_no,
                        f"Variable '{tgt.id}' shadows a Python built-in.",
                        f"Rename '{tgt.id}' to a descriptive name.",
                        tgt.id,
                    )

        # Unclosed open() call
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "open"
            and id(node) not in with_open_ids
            and not in_tests
        ):
            add(
                "py-unclosed-file",
                line_no,
                "open() called outside a 'with' context manager.",
                "Use 'with open(...) as f:' so the file descriptor closes deterministically.",
                "open(...)",
            )

        # f-string without placeholders
        if isinstance(node, ast.JoinedStr) and not any(
            isinstance(v, ast.FormattedValue) for v in node.values
        ):
            add(
                "py-fstring-no-placeholders",
                line_no,
                "f-string contains no {placeholder} expressions.",
                "Remove the 'f' prefix or add the missing braces.",
                'f"..."',
            )

    return findings
