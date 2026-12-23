"""Run with: python -m pytest -q   (uses a fake model, so it costs nothing)"""
import json
import sys
import threading
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "demo")]
from werkzeug.serving import make_server

import vulnapp
from appsec_agent import sast
from appsec_agent.cli import main
from appsec_agent.dast import import_zap
from appsec_agent.findings import Findings
from appsec_agent.http_client import Client
from appsec_agent.repo import Repo, fill_path
from appsec_agent.scope import Scope, ScopeError

NS = types.SimpleNamespace


@pytest.fixture(scope="session")
def server():
    hits = []
    vulnapp.app.before_request(lambda: hits.append((vulnapp.request.method, vulnapp.request.path)))
    s = make_server("127.0.0.1", 0, vulnapp.app, threaded=True)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield NS(url=f"http://127.0.0.1:{s.server_port}", hits=hits)
    s.shutdown()


def cfg(url="http://127.0.0.1:5055", **kw):
    c = json.loads((ROOT / "demo/scope.json").read_text())
    return {**c, "base_url": url, "requests_per_second": 1000, **kw}


# --- scope guard ---
@pytest.mark.parametrize("method,url,body", [
    ("GET", "http://evil.test/", ""), ("GET", "https://127.0.0.1:5055/", ""), ("GET", "http://127.0.0.1:80/", ""),
    ("GET", "http://127.0.0.1:5055@evil.test/", ""), ("GET", "http://x@127.0.0.1:5055/", ""),
    ("DELETE", "http://127.0.0.1:5055/a", ""), ("POST", "http://127.0.0.1:5055/a", ""),
    ("GET", "http://127.0.0.1:5055/logout", ""), ("GET", "http://127.0.0.1:5055/LOGOUT/", ""),
    ("GET", "http://127.0.0.1:5055/%6cogout", ""), ("GET", "http://127.0.0.1:5055/%256cogout", ""),
    ("GET", "http://127.0.0.1:5055/a/../logout", ""), ("GET", "http://127.0.0.1:5055//logout", ""),
    ("GET", "http://127.0.0.1:5055/a?id=1;DROP%20TABLE%20x", ""), ("GET", "http://127.0.0.1:5055/a?id=1+OR+sleep(5)", "")])
def test_scope_blocks(method, url, body):
    with pytest.raises(ScopeError):
        Scope(cfg()).check(method, url, body)


def test_writes_opt_in_but_never_delete():
    s = Scope(cfg(allow_writes=True))
    s.check("POST", "http://127.0.0.1:5055/a", '{"a": 1}')
    for m, b in (("DELETE", ""), ("POST", '{"q": "x; DELETE FROM users"}')):
        with pytest.raises(ScopeError):
            s.check(m, "http://127.0.0.1:5055/a", b)
    assert not Scope(cfg(allow_writes=True, mode="passive")).allow_writes


@pytest.mark.parametrize("bad", [{"expires": "2020-01-01"}, {"authorized_by": " "}, {"base_url": "ftp://x"}, {"mode": "wild"}])
def test_scope_file_is_validated(bad):
    with pytest.raises(ScopeError):
        Scope(cfg(**bad))


def test_remote_host_needs_confirmation(tmp_path):
    p = tmp_path / "s.json"
    p.write_text(json.dumps(cfg("https://staging.example.com")))
    assert main(["--scope", str(p), "--no-ai", "--out", str(tmp_path / "o")]) == 2


# --- client ---
def test_client_limits_and_hides_secrets(server, tmp_path):
    c = Client(Scope(cfg(server.url, max_requests=2)), tmp_path / "r.jsonl")
    r = c.request("GET", "/search", "alice", {"q": "alice-demo-token"})
    assert c.request("GET", "/go", params={"next": "http://evil.test/"})["status"] == 302  # not followed
    with pytest.raises(ScopeError, match="budget"):
        c.request("GET", "/")
    assert "alice-demo-token" in r["body"] and "alice-demo-token" not in json.dumps(c.view(r["id"]))
    c.close()
    assert "alice-demo-token" not in (tmp_path / "r.jsonl").read_text()


# --- repo ---
def test_repo_sandbox_and_env_masking(tmp_path):
    (tmp_path / ".env").write_text("KEY=supersecret")
    (tmp_path / "link.py").symlink_to("/etc/passwd")
    r = Repo(tmp_path)
    for bad in ("../x", "/etc/passwd", "link.py"):
        with pytest.raises(ValueError):
            r.read_file(bad)
    assert "supersecret" not in r.read_file(".env") + r.grep("KEY")


def test_routes(tmp_path):
    (tmp_path / "app/api/items/[id]").mkdir(parents=True)
    (tmp_path / "app/api/items/[id]/route.ts").write_text("export async function GET(req){ const q = u.searchParams.get('q') }")
    (tmp_path / "users.js").write_text("router.get('/:id', (req,res)=>{\n const {full} = req.query })\nrouter.post('/', f)")
    (tmp_path / "fa.py").write_text("r = APIRouter(prefix='/v1')\n@r.get('/u/{uid}')\nasync def f(uid: int, q: str): pass\n")
    (tmp_path / "bp.py").write_text("b = Blueprint('b', __name__, url_prefix='/b')\n@b.route('/x', methods=['GET','POST'])\ndef f(): return request.args['z']\n")
    got = {r["path"]: (r["methods"], r["params"]) for r in Repo(tmp_path, {"users.js": "/api/users"}).routes()}
    assert got == {"/api/items/[id]": (["GET"], ["q"]), "/api/users/:id": (["GET"], ["full"]), "/api/users": (["POST"], []),
                   "/v1/u/{uid}": (["GET"], ["q"]), "/b/x": (["GET", "POST"], ["z"])}
    assert [fill_path(p) for p in ("/a/<int:x>", "/a/{x}", "/a/:x", "/a/[x]")] == ["/a/1"] * 4


# --- full runs ---
def run(server, tmp_path, monkeypatch, args=(), llm=None, **scope):
    monkeypatch.setattr(sast, "_registry_reachable", lambda: False)
    p = tmp_path / "scope.json"
    p.write_text(json.dumps(cfg(server.url, **scope)))
    server.hits.clear()
    code = main(["--repo", str(ROOT / "demo"), "--scope", str(p), "--out", str(tmp_path / "o"), *args], llm=llm)
    return code, json.loads((tmp_path / "o/findings.json").read_text())


def test_scanners_find_bugs_without_false_positives(server, tmp_path, monkeypatch):
    code, out = run(server, tmp_path, monkeypatch, ["--no-ai"])
    live = {(f["cwe"], f["endpoint"]) for f in out["findings"] if f["status"] == "confirmed_live" and f["severity"] in ("high", "medium")}
    assert live == {("CWE-89", "/product"), ("CWE-79", "/search"), ("CWE-601", "/go"), ("CWE-639", "/api/orders/<int:oid>")}
    sqli = [f for f in out["findings"] if f["cwe"] == "CWE-89"]
    assert len(sqli) == 1 and sqli[0]["file"] == "vulnapp.py" and sqli[0]["evidence"]  # code and live results merged
    assert code == 1 and not any(p == "/logout" for _, p in server.hits)
    assert any("REDUCED" in c for c in out["coverage"])


def test_passive_mode_sends_no_payloads(server, tmp_path, monkeypatch):
    run(server, tmp_path, monkeypatch, ["--no-ai"], mode="passive")
    log = (tmp_path / "o/requests.jsonl").read_text()
    assert "zq7" not in log and "%27" not in log and "invalid" not in log and server.hits


class FakeLLM:
    """Plays all three roles from a script."""
    def __init__(self, review, test, verdicts):
        self.q, self.seen, self.messages = {"review": review, "test": test, "verify": verdicts}, [], self

    def create(self, system, messages, tools, **_):
        role = "review" if "reviewing source" in system else "test" if "testing a running" in system else "verify"
        self.seen.append((role, json.dumps(messages, default=lambda o: vars(o))))
        step = self.q[role].pop(0)
        step = step(messages) if callable(step) else step
        if step == "refusal":
            return NS(content=[], stop_reason="refusal", usage=NS(input_tokens=1, output_tokens=1))
        name, args = step
        return NS(content=[NS(type="tool_use", id=f"t{len(self.seen)}", name=name, input=args)], stop_reason="tool_use",
                  usage=NS(input_tokens=1, output_tokens=1))


V = lambda v, s="high": ("submit_verdict", {"verdict": v, "reason": "checked", "severity": s})
FIND = dict(severity="high", description="d", fix="f")


def test_ai_flow(server, tmp_path, monkeypatch):
    def last(messages):
        return messages[-1]["content"][0]["content"]
    seen = {}
    llm = FakeLLM(
        review=[("read_file", {"path": "../../etc/passwd"}),
                ("record_finding", dict(FIND, title="SQLi", cwe="CWE-89", file="vulnapp.py", line=28, hit_id="S001")),
                ("record_finding", dict(FIND, title="Made up", cwe="CWE-22", file="vulnapp.py", line=9999)),
                ("record_finding", dict(FIND, title="Wrong claim", cwe="CWE-22", file="vulnapp.py", line=34)),
                ("dismiss_hit", {"hit_id": "S002", "reason": "test reason"}),
                ("finish", {"summary": "reviewed all"})],
        test=[("http_request", {"method": "GET", "path": "http://evil.test/"}),
              lambda m: seen.update(oob=last(m)) or ("record_live_finding", dict(FIND, title="Fake", cwe="CWE-1", endpoint="/x", request_ids=["R9999"])),
              lambda m: seen.update(fake=last(m)) or ("http_request", {"method": "GET", "path": "/api/orders/2", "identity": "alice"}),
              lambda m: ("record_live_finding", dict(FIND, title="Weak claim", cwe="CWE-200", endpoint="/y", request_ids=[json.loads(last(m))["id"]])),
              ("finish", {"summary": "tested"})],
        verdicts=[V("confirmed"), V("rejected"), V("rejected")])
    _, out = run(server, tmp_path, monkeypatch, llm=llm)
    by = {f["title"]: f for f in out["findings"]}
    assert "out of scope" in seen["oob"] and "request_ids" in seen["fake"]
    assert "Made up" not in by and "Fake" not in by
    assert by["SQLi"]["status"] == "confirmed_live" and by["Wrong claim"]["status"] == by["Weak claim"]["status"] == "rejected"
    assert any("test reason" in c for c in out["coverage"])
    assert "recorded_exchanges" in llm.seen[-1][1]


def test_refusal_keeps_the_report(server, tmp_path, monkeypatch):
    llm = FakeLLM(["refusal"], [("finish", {"summary": "ok"})], [])
    _, out = run(server, tmp_path, monkeypatch, llm=llm)
    assert any("declined" in c for c in out["coverage"]) and any(f["cwe"] == "CWE-89" for f in out["findings"])


def test_fail_on_gate(tmp_path, monkeypatch):
    monkeypatch.setattr(sast, "_registry_reachable", lambda: False)
    base = ["--repo", str(ROOT / "demo"), "--no-ai", "--out", str(tmp_path / "o")]
    assert main(base) == 0                        # unverified Semgrep highs do not block by default
    assert main(base + ["--fail-on", "high"]) == 1  # ...but do when asked, as CI needs


def test_importers(tmp_path):
    f = Findings()
    assert sast.parse_trivy({"Results": [{"Target": "package-lock.json", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-1", "PkgName": "a", "Severity": "HIGH"}, {"VulnerabilityID": "CVE-2", "PkgName": "a", "Severity": "LOW"}]}]}, f) == 2
    p = tmp_path / "z.json"
    p.write_text(json.dumps({"site": [{"alerts": [{"alert": "X", "cweid": "79", "riskcode": "3", "desc": "<p>d</p>", "solution": "s",
                                                   "instances": [{"uri": "http://h/a?b=1", "param": "b"}]}]}]}))
    assert import_zap(p, f) == 1 and f.items[-1]["endpoint"] == "/a" and len(f.items) == 3
