"""Scope guard. Every live request passes through Scope.check(), so the model cannot leave the target."""
import datetime as dt
import fnmatch
import json
import os
import posixpath
import re
from urllib.parse import unquote, urlsplit

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
WRITE_METHODS = {"POST", "PUT", "PATCH"}  # DELETE is never allowed
# Second safety net. Not complete: use a test environment, not production.
DESTRUCTIVE = re.compile(
    r"\b(drop|truncate|alter)\s+(table|database|schema)\b|\bdelete\s+from\b|\binsert\s+into\b"
    r"|\bupdate\s+\S+\s+set\b|\binto\s+(out|dump)file\b|xp_cmdshell|\bshutdown\b"
    r"|\b(pg_)?sleep\s*\(|\bbenchmark\s*\(|\bwaitfor\s+delay\b|\brm\s+-|\bmkfs\b", re.I)


class ScopeError(Exception):
    pass


def _port(u):
    return u.port or {"http": 80, "https": 443}.get(u.scheme)


def _norm(path):
    """Fully decode and collapse a path so exclusions can't be dodged with %2e or //."""
    for _ in range(5):
        decoded = unquote(path)
        if decoded == path:
            break
        path = decoded
    return posixpath.normpath("/" + path.replace("\\", "/").lstrip("/")).lower()


class Scope:
    def __init__(self, cfg):
        for key in ("base_url", "authorized_by", "expires"):
            if not str(cfg.get(key, "")).strip():
                raise ScopeError(f"scope file needs '{key}'")
        self.base_url = cfg["base_url"].rstrip("/")
        self.base = urlsplit(self.base_url)
        if self.base.scheme not in ("http", "https") or not self.base.hostname:
            raise ScopeError("base_url must be a full http(s) URL")
        if self.base.username or self.base.path:
            raise ScopeError("base_url must be scheme://host[:port] only")
        try:
            expires = dt.date.fromisoformat(cfg["expires"])
        except ValueError:
            raise ScopeError("expires must look like 2027-01-31")
        if expires < dt.date.today():
            raise ScopeError(f"authorization expired on {expires}")
        self.authorized_by = cfg["authorized_by"]
        self.mode = cfg.get("mode", "passive")
        if self.mode not in ("passive", "active"):
            raise ScopeError("mode must be passive or active")
        self.allow_writes = cfg.get("allow_writes") is True and self.mode == "active"
        self.exclude = [p.lower() for p in cfg.get("exclude_paths", [])]
        self.max_requests = int(cfg.get("max_requests", 500))
        self.rps = float(cfg.get("requests_per_second", 5))
        if self.rps <= 0:
            raise ScopeError("requests_per_second must be above 0")
        self.proxy = cfg.get("proxy")
        self.ca_file = cfg.get("ca_file")
        self.seed_paths = cfg.get("seed_paths", ["/"])
        self.route_prefixes = cfg.get("route_prefixes", {})
        self.access_checks = cfg.get("access_checks", [])
        self.identities = {"anonymous": {}}
        for name, ident in cfg.get("identities", {}).items():
            self.identities[name] = {h: self._secret(v, name) for h, v in ident["headers"].items()}
        for c in self.access_checks:
            if c.get("owner") not in self.identities:
                raise ScopeError(f"access_checks owner '{c.get('owner')}' is not in identities")

    @staticmethod
    def _secret(value, name):
        if value.startswith("env:"):
            got = os.environ.get(value[4:])
            if not got:
                raise ScopeError(f"identity '{name}': environment variable {value[4:]} is not set")
            return got
        return value

    @classmethod
    def load(cls, path):
        with open(path, encoding="utf-8") as f:
            return cls(json.load(f))

    @property
    def is_local(self):
        return self.base.hostname in LOCAL_HOSTS

    def secrets(self):
        out = set()
        for headers in self.identities.values():
            for v in headers.values():
                out.add(v)
                out.update(p for p in re.split(r"[\s;=]+", v) if len(p) >= 8)
        return sorted(out, key=len, reverse=True)

    def check(self, method, url, body=""):
        """Raise ScopeError unless this exact request is allowed."""
        method, u = method.upper(), urlsplit(url)
        if (u.scheme, u.hostname, _port(u)) != (self.base.scheme, self.base.hostname, _port(self.base)) or u.username:
            raise ScopeError(f"out of scope: {u.scheme}://{u.netloc}")
        if method not in SAFE_METHODS and not (method in WRITE_METHODS and self.allow_writes):
            raise ScopeError(f"method {method} is not allowed by the scope file")
        path = _norm(u.path or "/")
        for pat in self.exclude:
            if fnmatch.fnmatchcase(path, pat) or path == pat.rstrip("/") or path.startswith(pat.rstrip("*/") + "/"):
                raise ScopeError(f"path {path} is excluded by the scope file")
        text = unquote(unquote(u.path + "?" + u.query)).replace("+", " ") + "\n" + str(body or "")
        if DESTRUCTIVE.search(text):
            raise ScopeError("request blocked: it contains a destructive or time-delay payload")
