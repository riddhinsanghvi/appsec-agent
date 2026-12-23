"""Read-only repo access plus a route map, which links code lines to live URLs."""
import ast
import fnmatch
import os
import re
from pathlib import Path

CODE_EXT = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
SKIP = {".git", "node_modules", "dist", "build", ".venv", "venv", "__pycache__", ".next", "coverage",
        ".pytest_cache", "appsec-out"}
METHODS = {"get", "post", "put", "patch", "delete"}
MAX_OUT = 14_000


class Repo:
    def __init__(self, root, prefixes=None):
        self.root = Path(root).resolve()
        if not self.root.is_dir():
            raise ValueError(f"not a folder: {root}")
        self.prefixes = prefixes or {}
        self._routes = None

    def safe(self, rel):
        p = (self.root / rel).resolve()
        if p != self.root and self.root not in p.parents:
            raise ValueError(f"path outside repo: {rel}")
        return p

    def files(self):
        for d, dirs, names in os.walk(self.root):
            dirs[:] = sorted(x for x in dirs if x not in SKIP)
            for n in sorted(names):
                p = Path(d) / n
                if not p.is_symlink():
                    yield p.relative_to(self.root).as_posix()

    def code_files(self):
        return [f for f in self.files() if Path(f).suffix in CODE_EXT and not f.endswith(".min.js")]

    def text(self, rel):
        return self.safe(rel).read_text(encoding="utf-8", errors="replace")

    def _show(self, rel, line):
        """Hide values from .env files before the model sees them."""
        if Path(rel).name.startswith(".env"):
            return re.sub(r"=.+", "=[REDACTED]", line)
        return line

    # --- tools given to the model ---
    def list_files(self, pattern="*"):
        hits = [f for f in self.files() if fnmatch.fnmatch(f, pattern)]
        return "\n".join(hits[:500]) + (f"\n... {len(hits) - 500} more" if len(hits) > 500 else "") or "no files"

    def read_file(self, path, start=1, end=400):
        lines = self.text(path).splitlines()
        start = max(1, int(start))
        out = "\n".join(f"{i}: {self._show(path, l)}" for i, l in enumerate(lines[start - 1:int(end)], start))
        return f"{path} ({len(lines)} lines)\n{out}"[:MAX_OUT]

    def grep(self, pattern, glob="*"):
        rx, out = re.compile(pattern, re.I), []
        for f in self.files():
            if not fnmatch.fnmatch(f, glob) or self.safe(f).stat().st_size > 1_000_000:
                continue
            for i, line in enumerate(self.text(f).splitlines(), 1):
                if rx.search(line[:1000]):
                    out.append(f"{f}:{i}: {self._show(f, line.strip())[:200]}")
                    if len(out) >= 150:
                        return "\n".join(out) + "\n... more matches, narrow the pattern"
        return "\n".join(out) or "no matches"

    # --- route map ---
    def routes(self):
        if self._routes is None:
            self._routes = []
            for f in self.code_files():
                try:
                    src = self.text(f)
                    found = _py_routes(src) if f.endswith(".py") else _js_routes(src, f)
                except (SyntaxError, ValueError, RecursionError):
                    continue
                for r in found:
                    r["path"] = "/" + "/".join(x for x in (self.prefixes.get(f, "") + "/" + r["path"]).split("/") if x)
                    self._routes.append({**r, "file": f})
        return self._routes

    def route_at(self, file, line):
        for r in self.routes():
            if r["file"] == file and r["start"] <= line <= r["end"]:
                return r["path"]
        return None


def _const(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _py_routes(src):
    tree, out, prefix = ast.parse(src), [], {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call) and isinstance(n.targets[0], ast.Name):
            for k in n.value.keywords:
                if k.arg in ("url_prefix", "prefix") and _const(k.value):
                    prefix[n.targets[0].id] = _const(k.value)
        # Django: path("orders/<int:id>/", view)
        if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "path" and len(n.args) > 1 and _const(n.args[0]) is not None:
            out.append(dict(path=_const(n.args[0]), methods=["GET"], params=[], start=n.lineno, end=n.lineno))
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for d in fn.decorator_list:
            if not (isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.args):
                continue
            verb, p = d.func.attr, _const(d.args[0])
            if p is None or verb not in METHODS | {"route"}:
                continue
            methods = [verb.upper()]
            if verb == "route":
                methods = next(([_const(e) for e in k.value.elts] for k in d.keywords
                                if k.arg == "methods" and isinstance(k.value, (ast.List, ast.Tuple))), ["GET"])
            params = set()
            for n in ast.walk(fn):
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "get" and n.args:
                    if getattr(n.func.value, "attr", "") in ("args", "query_params", "GET"):
                        params.add(_const(n.args[0]))
                if isinstance(n, ast.Subscript) and getattr(n.value, "attr", "") in ("args", "query_params", "GET"):
                    params.add(_const(n.slice))
            if verb != "route":  # FastAPI: simple typed arguments are query parameters
                for a in fn.args.args:
                    if getattr(a.annotation, "id", "") in ("str", "int", "float") and "{" + a.arg not in p:
                        params.add(a.arg)
            out.append(dict(path=prefix.get(getattr(d.func.value, "id", ""), "") + "/" + p, methods=methods,
                            params=sorted(x for x in params if x), start=d.lineno, end=fn.end_lineno))
    return out


JS_ROUTE = re.compile(r"\b(\w*(?:app|router|server|route[rs])\w*)\s*\.\s*(get|post|put|patch|delete)\(\s*['\"`](/[^'\"`]*)['\"`]", re.I)


def _js_params(chunk):
    found = set(re.findall(r"\breq(?:uest)?\.query\.(\w+)", chunk))
    found |= set(re.findall(r"\breq(?:uest)?\.query\[['\"](\w+)", chunk))
    found |= set(re.findall(r"searchParams\.get\(['\"](\w+)", chunk))
    for group in re.findall(r"\{([^{}]*)\}\s*=\s*req(?:uest)?\.query", chunk):
        found |= {x.split(":")[0].split("=")[0].strip() for x in group.split(",") if x.strip()}
    return sorted(found)


def _js_routes(src, file):
    line = lambda pos: src.count("\n", 0, pos) + 1
    m = re.search(r"(?:^|/)app/((?:.*/)?)route\.[jt]s$", file)  # Next.js app router
    if m:
        parts = [p for p in m[1].split("/") if p and not p.startswith("(")]
        hits = list(re.finditer(r"export\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|DELETE)\b", src))
        path, verb = "/" + "/".join(parts), 1
    else:
        hits, path, verb = list(JS_ROUTE.finditer(src)), None, 2
    out = []
    for i, h in enumerate(hits):
        stop = hits[i + 1].start() if i + 1 < len(hits) else len(src)
        out.append(dict(path=path or h[3], methods=[h[verb].upper()], params=_js_params(src[h.start():stop]),
                        start=line(h.start()), end=max(line(h.start()), line(stop) - (stop < len(src)))))
    return out


def fill_path(path, value="1"):
    """/orders/<int:id>, /orders/{id}, /orders/:id, /orders/[id] -> /orders/1"""
    return re.sub(r"<[^>]+>|\{[^}]+\}|\[[^\]]+\]|(?<=/):\w+\??", lambda _: value, path)
