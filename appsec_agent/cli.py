"""Command line: code only, live only, or both."""
import argparse
import os
import sys
from pathlib import Path

from .agent import AgentStopped, Team
from .dast import Scanner, import_zap
from .http_client import Client
from .repo import Repo
from .findings import Coverage, Findings, SEV, write_reports
from .sast import changed_files, hit_to_finding, run_semgrep, run_trivy
from .scope import Scope, ScopeError


def build_parser():
    p = argparse.ArgumentParser(prog="appsec_agent", description="AI agent for SAST and DAST on web apps you are allowed to test")
    p.add_argument("--repo", help="source code folder (turns on SAST)")
    p.add_argument("--scope", help="scope JSON file (turns on DAST)")
    p.add_argument("--diff", metavar="BASE", help="review only files changed since this git ref, e.g. origin/main")
    p.add_argument("--zap-json", help="also load results from a ZAP JSON report")
    p.add_argument("--no-ai", action="store_true", help="scanners only: free, no API key")
    p.add_argument("--model", default="claude-sonnet-5-6")
    p.add_argument("--review-steps", type=int, default=40)
    p.add_argument("--test-steps", type=int, default=40)
    p.add_argument("--verify-steps", type=int, default=8)
    p.add_argument("--confirm-host", help="needed for non-local targets: repeat the host name")
    p.add_argument("--fail-on", default="confirmed", choices=["confirmed", "critical", "high", "medium", "low"],
                   help="exit 1 if a finding meets this. 'confirmed' = only AI/live-proven high+ (default). "
                        "A severity = any finding at or above it, verified or not (use this in --no-ai CI).")
    p.add_argument("--out", default="appsec-out")
    return p


def main(argv=None, llm=None):
    a = build_parser().parse_args(argv)
    log = lambda m: print(m, file=sys.stderr, flush=True)
    if not (a.repo or a.scope):
        log("Give --repo, --scope, or both.")
        return 2
    try:
        scope = Scope.load(a.scope) if a.scope else None
        repo = Repo(a.repo, scope.route_prefixes if scope else {}) if a.repo else None
        files = changed_files(repo.root, a.diff) if repo and a.diff else None
    except (ScopeError, ValueError, OSError) as e:
        log(f"error: {e}")
        return 2
    if scope and not scope.is_local and a.confirm_host != scope.base.hostname:
        log(f"This will send requests to {scope.base.hostname} (authorized by: {scope.authorized_by}).\n"
            f"If that is right, add: --confirm-host {scope.base.hostname}")
        return 2
    if not a.no_ai and llm is None:
        if not os.environ.get("ANTHROPIC_API_KEY"):
            log("Set ANTHROPIC_API_KEY, or use --no-ai to run only the scanners.")
            return 2
        import anthropic
        llm = anthropic.Anthropic(max_retries=4)

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    findings, coverage, hits, client, scanner, team = Findings(), Coverage(), [], None, None, None
    if files is not None:
        coverage.append(f"Code review limited to {len(files)} files changed since {a.diff}")
    try:
        if repo:
            log("[1] scanning code")
            hits = run_semgrep(repo, files, coverage)
            run_trivy(repo, findings, coverage)
        else:
            coverage.append("Code: not scanned (no --repo)")
        if scope:
            client = Client(scope, out / "requests.jsonl")
            scanner = Scanner(client, findings, repo.routes() if repo else [], log)
        if not a.no_ai:
            team = Team(llm, a.model, repo, client, scanner, findings, hits, coverage, log)
        if team and repo and files != []:
            log("[2] AI code review")
            guard(team, coverage, "AI code review", lambda: team.review_code(
                "Review only these changed files, reading others for context: " + ", ".join(files) + "."
                if files else "Review the whole repo.", a.review_steps))
            guard(team, coverage, "AI check of code findings", lambda: team.verify_code(a.verify_steps))
            guard(team, coverage, "AI check of dismissed hits", lambda: team.verify_dismissed(a.verify_steps))
        left = [h for h in hits if "handled" not in h]
        for h in left:  # never drop a scanner hit silently
            hit_to_finding(h, repo, findings)
        if team and left:
            coverage.append(f"{len(left)} Semgrep hits were not looked at by the AI. They are listed as not verified")
        for h in [h for h in hits if h.get("handled") == "dismissed"]:  # the second reviewer never got to it
            hit_to_finding(h, repo, findings)
            coverage.append(f"AI dismissed Semgrep hit {h['rule']} at {h['file']}:{h['line']}, but nobody checked that. Listed as not verified")
        if scanner:
            log("[3] live scan")
            scanner.run(coverage)
            findings.correlate()
            if team and scope.mode == "active" and client.records and any(r["status"] for r in client.records.values()):
                log("[4] AI live test")
                if repo is None:
                    team.repo = _NoRepo()
                guard(team, coverage, "AI live test", lambda: team.test_live(a.test_steps))
                guard(team, coverage, "AI check of live evidence", lambda: team.verify_live(a.verify_steps))
                findings.correlate()
            elif team:
                coverage.append("AI live test: not run (needs mode active and a target that answers)")
        else:
            coverage.append("Running app: not tested (no --scope)")
        if a.zap_json:
            coverage.append(f"ZAP report: {import_zap(a.zap_json, findings)} alerts loaded")
    except KeyboardInterrupt:
        coverage.fail("**Stopped by the user.** Results are partial")
    finally:
        write_reports(out, findings, coverage, client, team.usage if team else {})
        if client:
            client.close()
    log(f"\n{sum(f['status'] != 'rejected' for f in findings.items)} findings -> {out}/report.md")
    if team:
        log("tokens: " + ", ".join(f"{k}={v}" for k, v in team.usage.items()))
    if a.fail_on == "confirmed":
        gate = findings.blocking()
    else:
        cut = SEV.index(a.fail_on)
        gate = [f for f in findings.items if f["status"] != "rejected" and SEV.index(f["severity"]) <= cut]
    for f in gate:
        log(f"  {f['severity'].upper()} {f['title']} ({f.get('file') or f.get('endpoint')})")
    for note in coverage.failed:
        log("  UNFINISHED " + note.replace("**", ""))
    return 1 if gate else 3 if coverage.failed else 0


class _NoRepo:
    def __getattr__(self, _):
        raise ValueError("no source code was given for this run")


def guard(team, coverage, stage, step):
    """An API error or refusal should cost one stage, not the whole report."""
    try:
        step()
    except AgentStopped as e:
        coverage.fail(f"**{stage} stopped early:** {e}")
        team.log(f"{stage} stopped: {e}")
    except Exception as e:
        if not type(e).__module__.startswith("anthropic"):
            raise
        coverage.fail(f"**{stage} failed:** {type(e).__name__}: {str(e)[:200]}")
        team.log(f"{stage} failed: {e}")
