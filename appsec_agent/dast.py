"""Deterministic live checks. They detect issues with harmless probes and never extract data."""
import html.parser
import json
import re
from urllib.parse import parse_qsl, urljoin, urlsplit

from .repo import fill_path
from .scope import ScopeError

SQL_ERR = re.compile(r"sqlite3?\.\w*Error|SQL syntax.*MySQL|unterminated quoted string|syntax error at or near"
                     r"|ORA-\d{5}|unclosed quotation mark|SQLITE_ERROR|SequelizeDatabaseError|unrecognized token", re.I)
DEBUG = re.compile(r"Traceback \(most recent call last\)|Werkzeug Debugger|at \S+ \(\S+node_modules\S+:\d+:\d+\)")
CANARY = "zq7<i>\"'zq"
ELSEWHERE = "https://redirect-test.invalid/"


class _Links(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.form = [], None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append((a["href"], []))
        elif tag == "form":
            self.form = (a.get("action") or "", []) if (a.get("method") or "get").lower() == "get" else None
            if self.form:
                self.links.append(self.form)
        elif tag in ("input", "select", "textarea") and self.form and a.get("name"):
            self.form[1].append(a["name"])

    def handle_endtag(self, tag):
        if tag == "form":
            self.form = None


class Scanner:
    def __init__(self, client, findings, routes, log):
        self.c, self.f, self.log = client, findings, log
        self.endpoints = {}  # template path -> {"params": {name: sample}, "methods": set, "from": str}
        for r in routes:
            self._add(r["path"], {p: "1" for p in r["params"]}, r["methods"], "code")
        for s in client.scope.seed_paths:
            self._url(s, "scope file")
        self.blocked = 0

    def _add(self, path, params, methods, origin):
        for known in self.endpoints:  # /orders/7 found by crawling is the same as /orders/<id> from code
            rx = "".join(re.escape(x) if i % 2 == 0 else "[^/]+" for i, x in enumerate(re.split(r"(\x00)", fill_path(known, "\0"))))
            if re.fullmatch(rx, path):
                path = known
                break
        e = self.endpoints.setdefault(path or "/", {"params": {}, "methods": set(), "from": origin})
        e["params"].update(params)
        e["methods"].update(methods)

    def _url(self, url, origin, extra=()):
        u = urlsplit(urljoin(self.c.scope.base_url + "/", url))
        if (u.scheme, u.netloc) == (self.c.scope.base.scheme, self.c.scope.base.netloc):
            self._add(u.path or "/", {**{k: "1" for k in extra}, **dict(parse_qsl(u.query))}, ["GET"], origin)

    def get(self, path, **kw):
        try:
            return self.c.request("GET", path, **kw)
        except ScopeError as e:
            if "budget" in str(e):
                raise
            self.blocked += 1
            return None

    def _live(self, title, cwe, sev, endpoint, desc, fix, ev, param=None):
        self.f.add(title=title, cwe=cwe, severity=sev, endpoint=endpoint, param=param, description=desc, fix=fix,
                   evidence=[r["id"] for r in ev], status="confirmed_live", source="live scanner")

    def run(self, coverage):
        try:
            self.crawl()
            self.passive()
            self.access()
            if self.c.scope.mode == "active":
                for path, e in list(self.endpoints.items()):
                    if "GET" in e["methods"]:
                        self.active(path, e)
        except ScopeError as e:
            coverage.append(f"**Live scan stopped early:** {e}")
        reached = [r for r in self.c.records.values() if r["status"]]
        if not reached:
            coverage.append("**Live scan: the target did not answer.** Nothing was tested live")
        coverage.append(f"Live scan: {self.c.scope.mode} mode, {len(self.endpoints)} endpoints known, {self.c.count} requests, "
                        f"{self.blocked} skipped by the scope rules")
        not_get = sum("GET" not in e["methods"] for e in self.endpoints.values())
        if not_get:
            coverage.append(f"Live scan: {not_get} endpoints without GET were not probed by the scanner")
        if len(self.c.scope.identities) < 3:
            coverage.append("**Access control between users: not tested.** Add two test users to the scope file")
        elif not self.c.scope.access_checks:
            coverage.append("Access control between users: no access_checks in the scope file, so only the AI tester can look at it")

    def crawl(self):
        ids = list(self.c.scope.identities)
        done, limit = set(), max(20, self.c.scope.max_requests // 4)
        while todo := [p for p, e in self.endpoints.items() if p not in done and "GET" in e["methods"]]:
            for path in todo:
                done.add(path)
                for ident in dict.fromkeys([ids[0], ids[min(1, len(ids) - 1)]]):
                    if self.c.count >= limit:
                        return
                    r = self.get(fill_path(path), params=self.endpoints[path]["params"], identity=ident)
                    if r and "html" in r["headers"].get("content-type", ""):
                        p = _Links()
                        p.feed(r["body"])
                        base = fill_path(path)
                        for href, names in p.links:
                            self._url(urljoin(base, href), "crawl", names)
                    if r and r["headers"].get("location"):
                        self._url(urljoin(fill_path(path), r["headers"]["location"]), "redirect")

    def passive(self):
        pages = [r for r in self.c.records.values() if r["status"]]
        ok_html = [r for r in pages if r["status"] == 200 and "html" in r["headers"].get("content-type", "")]
        wanted = {"content-security-policy": "CWE-693", "x-content-type-options": "CWE-693"}
        if self.c.scope.base.scheme == "https":
            wanted["strict-transport-security"] = "CWE-319"
        missing = [h for h in wanted if ok_html and any(h not in r["headers"] for r in ok_html)]
        if ok_html and any("x-frame-options" not in r["headers"] and "frame-ancestors" not in r["headers"].get("content-security-policy", "")
                           for r in ok_html):
            missing.append("x-frame-options or frame-ancestors")
        if missing:
            self._live("Missing security headers", "CWE-693", "low", "(site-wide)", "Missing on at least one page: " + ", ".join(missing),
                       "Set these headers in one place, such as middleware or the reverse proxy.", ok_html[:1])
        seen = set()
        for r in pages:
            path = urlsplit(r["url"]).path
            for ck in r["set_cookies"]:
                name = ck.split("=")[0]
                attrs = {a.strip().lower().split("=")[0] for a in ck.split(";")[1:]}
                gaps = [a for a in ("httponly", "samesite") if a not in attrs]
                if "secure" not in attrs and not self.c.scope.is_local:
                    gaps.append("secure")
                if gaps and name not in seen:
                    seen.add(name)
                    self._live(f"Cookie '{name}' is missing {', '.join(gaps)}", "CWE-1004", "low", path,
                               "Matters most if this is a session cookie. Some cookies must be readable by scripts, so check its purpose.",
                               "Set HttpOnly, Secure and SameSite on session cookies.", [r], name)
            if DEBUG.search(r["body"]):
                self._live("Debug output or stack trace shown to users", "CWE-209", "medium", path, "The response contains a server stack trace.",
                           "Turn debug mode off and return a generic error page.", [r])
        origin = "https://cors-test.invalid"
        for path, e in list(self.endpoints.items()):
            if self.c.scope.mode != "active" or "GET" not in e["methods"]:
                continue
            r = self.get(fill_path(path), params=e["params"], headers={"Origin": origin})
            if r and r["headers"].get("access-control-allow-origin") == origin:
                creds = r["headers"].get("access-control-allow-credentials") == "true"
                self._live("CORS allows any website", "CWE-942", "high" if creds else "low", path,
                           "The server repeats any Origin back" + (" and allows cookies, so another site can read a logged-in user's data." if creds else "."),
                           "Compare Origin with a fixed allowlist.", [r])

    def access(self):
        """Each protected path should answer its owner and refuse everyone else."""
        for chk in self.c.scope.access_checks:
            own = self.get(chk["path"], identity=chk["owner"])
            if not own or own["status"] != 200:
                self.log(f"access check {chk['path']}: owner got {own and own['status']}, skipped")
                continue
            for other in self.c.scope.identities:
                if other == chk["owner"] or other in chk.get("also_allowed", []):
                    continue
                r = self.get(chk["path"], identity=other)
                if r and r["status"] == 200 and r["body"] == own["body"]:
                    path = urlsplit(chk["path"]).path
                    tmpl = next((p for p in self.endpoints if fill_path(p, "\0").count("\0") and
                                 re.fullmatch("[^/]+".join(map(re.escape, fill_path(p, "\0").split("\0"))), path)), path)
                    anon = other == "anonymous"
                    self._live("Private data readable without login" if anon else "User can read another user's data",
                               "CWE-306" if anon else "CWE-639", "high", tmpl,
                               f"'{other}' received exactly the same response as the owner '{chk['owner']}'.",
                               "Check on the server that the record belongs to the logged-in user.", [own, r])

    # --- active probes: GET only ---
    def active(self, path, e):
        slots = [("query", p, v) for p, v in e["params"].items()]
        if fill_path(path, "\0") != path:
            slots.append(("path", "(path segment)", "1"))
        ident = list(self.c.scope.identities)[-1 if len(self.c.scope.identities) < 3 else 1]
        for kind, name, val in slots:
            def send(v):
                if kind == "path":
                    from urllib.parse import quote
                    return self.get(fill_path(path, quote(v, safe="")), params=e["params"], identity=ident)
                return self.get(fill_path(path), params={**e["params"], name: v}, identity=ident)

            base = send(val)
            if not base or not base["status"]:
                continue
            r = send(CANARY)
            if r and "html" in r["headers"].get("content-type", "") and CANARY in r["body"]:
                self._live("Reflected cross-site scripting", "CWE-79", "high", path, "HTML special characters come back in the page without escaping.",
                           "Escape output with the template engine, and add a Content-Security-Policy.", [r], name)
            if kind == "query" and (300 <= base["status"] < 400 or re.search(r"url|next|redirect|return|dest", name, re.I)):
                r = send(ELSEWHERE)
                if r and r["headers"].get("location", "").startswith(ELSEWHERE):
                    self._live("Open redirect", "CWE-601", "medium", path, "The app redirects to any site given in the parameter.",
                               "Allow only relative paths or a fixed list of targets.", [r], name)
            self._sqli(path, name, val, base, send)

    def _sqli(self, path, name, val, base, send):
        fix = "Use parameterized queries. Do not build SQL from strings."
        q, qq = send(val + "'"), None
        if q and SQL_ERR.search(q["body"]) and not SQL_ERR.search(base["body"]):
            self._live("SQL injection", "CWE-89", "high", path, "A single quote causes a database error, so input reaches the SQL parser.",
                       fix, [base, q], name)
            return
        norm = lambda r, v: (r["status"], r["body"].replace(v, "").replace(json.dumps(v)[1:-1], ""))
        for t, f in ((" AND 1=1", " AND 1=2"), ("' AND '1'='1", "' AND '1'='2")):
            rounds = []
            for _ in range(2):  # repeat, so pages that change by themselves don't count
                a, b = send(val + t), send(val + f)
                if not a or not b:
                    return
                rounds.append((a, b))
                if not (norm(a, val + t) == norm(base, val) != norm(b, val + f)):
                    break
            else:
                self._live("SQL injection", "CWE-89", "high", path, "A true condition gives the normal response and a false one changes it, twice in a row.",
                           fix, [base, *rounds[0], *rounds[1]], name)
                return


def import_zap(path, findings):
    """Load a ZAP JSON report made with zap-baseline.py -J or zap-full-scan.py -J."""
    n, sev = 0, {"3": "high", "2": "medium", "1": "low", "0": "info"}
    strip = lambda s: re.sub(r"<[^>]+>", "", s or "").strip()
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    for site in data.get("site", []):
        for a in site.get("alerts", []):
            inst = (a.get("instances") or [{}])[0]
            findings.add(title=a.get("alert") or a.get("name"), cwe=f"CWE-{a.get('cweid')}", severity=sev.get(str(a.get("riskcode")), "info"),
                         endpoint=urlsplit(inst.get("uri", "")).path or "/", param=inst.get("param") or None, source="zap",
                         description=strip(a.get("desc")), fix=strip(a.get("solution")))
            n += 1
    return n
