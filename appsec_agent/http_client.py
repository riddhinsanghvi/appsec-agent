"""The only code that talks to the target. Checks scope, throttles, counts and logs every request."""
import json
import re
import time
from urllib.parse import urljoin

import httpx

from .scope import ScopeError

JWT = re.compile(r"eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*")
MAX_BODY = 200_000


class Client:
    def __init__(self, scope, log_path):
        self.scope, self.count, self._last = scope, 0, 0.0
        self.records = {}
        self._log = open(log_path, "w", encoding="utf-8")
        self._secrets = scope.secrets()
        kw = {"proxy": scope.proxy} if scope.proxy else {}
        if scope.ca_file:
            import ssl
            kw["verify"] = ssl.create_default_context(cafile=scope.ca_file)
        # trust_env=False: ignore system proxies and .netrc. Redirects are never followed automatically.
        self._new = lambda: httpx.Client(timeout=15, follow_redirects=False, trust_env=False, **kw)

    def redact(self, text):
        for s in self._secrets:
            text = text.replace(s, "[REDACTED]")
        return JWT.sub("[REDACTED_JWT]", text)

    def request(self, method, path, identity="anonymous", params=None, json_body=None, headers=None, source="scanner"):
        method = method.upper()
        if identity not in self.scope.identities:
            raise ScopeError(f"unknown identity '{identity}'")
        if self.count >= self.scope.max_requests:
            raise ScopeError("request budget used up (max_requests)")
        url = httpx.URL(urljoin(self.scope.base_url + "/", path))
        if params:
            url = url.copy_merge_params({k: str(v) for k, v in params.items()})
        body = json.dumps(json_body) if json_body is not None else ""
        self.scope.check(method, str(url), body)
        time.sleep(max(0, self._last + 1 / self.scope.rps - time.monotonic()))
        self._last = time.monotonic()
        self.count += 1
        rid = f"R{self.count:04d}"
        rec = {"id": rid, "time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "source": source, "identity": identity,
               "method": method, "url": self.redact(str(url)), "request_body": self.redact(body)[:2000]}
        # Extra headers first, so they can never replace the identity's own headers.
        hdrs = {**(headers or {}), **self.scope.identities[identity], "User-Agent": "appsec-agent/0.2"}
        if json_body is not None:
            hdrs["Content-Type"] = "application/json"
        try:
            with self._new() as c:  # fresh client per request: cookies never leak between identities
                with c.stream(method, url, headers=hdrs, content=body or None) as r:
                    raw = b""
                    for chunk in r.iter_bytes():
                        raw += chunk
                        if len(raw) > MAX_BODY:
                            break
                    text = raw[:MAX_BODY].decode(r.encoding or "utf-8", "replace")
                    rec.update(status=r.status_code, headers=dict(r.headers),
                               set_cookies=r.headers.get_list("set-cookie"), body=text)
        except (httpx.HTTPError, LookupError) as e:
            rec.update(status=0, headers={}, set_cookies=[], body="", error=f"{type(e).__name__}: {e}")
        self.records[rid] = rec
        self._log.write(json.dumps(self.view(rid, 1000)) + "\n")
        self._log.flush()
        return rec

    def view(self, rid, limit=6000):
        """Redacted copy of an exchange, safe to log or show to the model."""
        r = self.records[rid]
        cookies = [re.sub(r"=[^;]*", "=[REDACTED]", c, count=1) for c in r["set_cookies"]]
        headers = {k: self.redact(v) for k, v in r["headers"].items() if k.lower() != "set-cookie"}
        return {**r, "headers": headers, "set_cookies": cookies, "body": self.redact(r["body"])[:limit]}

    def close(self):
        self._log.close()
