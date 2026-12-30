"""Deterministic code scanning: Semgrep (code) and Trivy (dependencies)."""
import json
import re
import shutil
import subprocess
from pathlib import Path

from .findings import SEV, protect

LOCAL_RULES = Path(__file__).resolve().parent / "rules" / "core.yaml"
REGISTRY = ["p/python", "p/javascript", "p/typescript", "p/owasp-top-ten", "p/secrets"]
SEVERITY = {"CRITICAL": "critical", "ERROR": "high", "HIGH": "high", "WARNING": "medium", "MEDIUM": "medium"}


def changed_files(root, base):
    r = subprocess.run(["git", "-C", str(root), "diff", "--relative", "--name-only", "--diff-filter=d", "--end-of-options", base],
                       capture_output=True, text=True)
    if r.returncode:
        raise ValueError(f"git diff failed: {r.stderr.strip()[:200]}")
    return [x for x in r.stdout.splitlines() if x]


def _semgrep(repo, configs, files):
    cmd = ["semgrep", "scan", "--json", "--quiet", "--metrics=off", "--disable-version-check", "--timeout=20"]
    for c in configs:
        cmd += ["--config", str(c)]
    r = subprocess.run(cmd + ["--"] + (files or ["."]), cwd=repo.root, capture_output=True, text=True, timeout=1800)
    try:
        data = json.loads(r.stdout)
    except ValueError:
        raise RuntimeError((r.stderr or "no output").strip()[-300:])
    if r.returncode not in (0, 1):
        raise RuntimeError("; ".join(e.get("message", "")[:150] for e in data.get("errors", [])) or r.stderr[-300:])
    return data


def _registry_reachable():
    """Semgrep retries for minutes when its rule server is blocked, so check first."""
    import httpx
    try:
        return httpx.get("https://semgrep.dev/c/p/python", timeout=10, follow_redirects=True).status_code == 200
    except httpx.HTTPError:
        return False


def run_semgrep(repo, files, coverage):
    if files == []:
        coverage.append("Semgrep: skipped, no changed files")
        return []
    if not shutil.which("semgrep"):
        coverage.fail("**Semgrep: NOT RUN** (not installed)")
        return []
    try:
        if not _registry_reachable():
            raise RuntimeError("semgrep.dev is not reachable")
        data = _semgrep(repo, [LOCAL_RULES] + REGISTRY, files)
        coverage.append("Semgrep: community rule packs plus the built-in rules")
    except (RuntimeError, subprocess.TimeoutExpired) as e:
        try:
            data = _semgrep(repo, [LOCAL_RULES], files)
            coverage.append(f"**Semgrep: REDUCED COVERAGE.** Only the small built-in rule set ran. Rule packs failed: {str(e)[:120]}")
        except (RuntimeError, subprocess.TimeoutExpired) as e2:
            coverage.fail(f"**Semgrep: FAILED** ({str(e2)[:200]})")
            return []
    if data.get("errors"):
        coverage.append(f"Semgrep: {len(data['errors'])} parse or rule errors, so some files may be partly scanned")
    hits = []
    for r in data["results"]:
        cwe = r["extra"].get("metadata", {}).get("cwe", "")
        cwe = cwe[0] if isinstance(cwe, list) and cwe else cwe
        hits.append(dict(id=f"S{len(hits) + 1:03d}", rule=r["check_id"].split(".")[-1], file=r["path"].removeprefix("./"),
                         line=r["start"]["line"], cwe=str(cwe), message=r["extra"]["message"].strip(),
                         severity=SEVERITY.get(r["extra"]["severity"], "low")))
    return hits


def run_trivy(repo, findings, coverage):
    if not shutil.which("trivy"):
        coverage.append("Trivy (vulnerable dependencies): not run, not installed")
        return
    try:
        r = subprocess.run(["trivy", "fs", "--quiet", "--scanners", "vuln", "--format", "json", str(repo.root)],
                           capture_output=True, text=True, timeout=900)
        n = parse_trivy(json.loads(r.stdout), findings)
        coverage.append(f"Trivy: {n} vulnerable dependencies (reachability not checked)")
    except (ValueError, subprocess.TimeoutExpired):
        coverage.fail("**Trivy: FAILED** to produce results")


def parse_trivy(data, findings):
    n = 0
    for res in data.get("Results") or []:
        for v in res.get("Vulnerabilities") or []:
            sev = SEVERITY.get(v.get("Severity"), "low")
            findings.items.append(dict(
                id=f"F{len(findings.items) + 1:03d}", title=f"{v['PkgName']} {v.get('InstalledVersion', '')}: {v['VulnerabilityID']}",
                cwe=(v.get("CweIDs") or ["CWE-1395"])[0], severity=sev, file=res["Target"], line=1, status="unverified",
                source="trivy", description=v.get("Title", ""), evidence=[],
                fix=f"Upgrade to {v['FixedVersion']}" if v.get("FixedVersion") else "No fixed version yet"))
            n += 1
    return n


TITLES = {"CWE-89": "SQL injection", "CWE-79": "Cross-site scripting", "CWE-78": "Command injection",
          "CWE-601": "Open redirect", "CWE-502": "Unsafe deserialization"}


def hit_to_finding(hit, repo, findings, status="unverified", **extra):
    cwe = (re.search(r"CWE-\d+", hit["cwe"]) or [""])[0]
    item = findings.add(title=TITLES.get(cwe) or re.sub(r"[-_]", " ", hit["rule"]).capitalize(), cwe=hit["cwe"], severity=hit["severity"],
                        file=hit["file"], line=hit["line"], endpoint=repo.route_at(hit["file"], hit["line"]),
                        description=hit["message"], source="semgrep", status=status, **extra)
    link_hit(item, hit)  # add() may have merged the hit into a finding the AI already rejected
    return item


def link_hit(item, hit):
    """Remember how the scanner rated a finding, so the AI cannot quietly clear it."""
    item["scanner_severity"] = min(item.get("scanner_severity", "info"), hit["severity"], key=SEV.index)
    protect(item)
