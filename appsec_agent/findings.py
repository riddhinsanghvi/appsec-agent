"""Findings store, merging of code and live results, and reports."""
import json
import re
from pathlib import Path

from .repo import fill_path

SEV = ["critical", "high", "medium", "low", "info"]
LABEL = {"confirmed_live": "Confirmed on the running app", "confirmed_code": "Confirmed by code review",
         "likely": "Likely, needs a manual check",
         "needs_human": "AI thinks this is a false positive, a person must decide", "unverified": "Not verified (raw tool result)",
         "rejected": "Rejected as false positive"}
ORDER = list(LABEL)


class Coverage(list):
    """Notes on what was covered. fail() also marks the run as unfinished, so the gate cannot pass by accident."""
    def __init__(self):
        super().__init__()
        self.failed = []

    def fail(self, note):
        self.append(note)
        self.failed.append(note)


def protect(f):
    """The AI alone may not clear or downgrade a finding that a scanner rated high or critical."""
    rated = f.get("scanner_severity")
    if rated not in ("critical", "high"):
        return
    if f["status"] == "rejected":
        f["status"] = "needs_human"
    if SEV.index(f["severity"]) > SEV.index(rated):
        f["verify_reason"] = f"{f.get('verify_reason', '')} (The AI suggested severity {f['severity']}. The scanner's {rated} was kept.)".strip()
        f["severity"] = rated


class Findings:
    def __init__(self):
        self.items = []

    def add(self, **f):
        f["cwe"] = (re.search(r"CWE-\d+", str(f.get("cwe", ""))) or ["CWE-0"])[0]
        f["severity"] = str(f.get("severity", "")).lower() if str(f.get("severity", "")).lower() in SEV else "medium"
        f.setdefault("status", "unverified")
        f.setdefault("evidence", [])
        for old in self.items:
            same_code = f.get("file") and old.get("file") == f["file"] and old.get("line") == f.get("line")  # nearby lines can be separate bugs
            same_url = not f.get("file") and not old.get("file") and (old.get("endpoint"), old.get("param")) == (f.get("endpoint"), f.get("param"))
            if old["cwe"] == f["cwe"] and (same_code or same_url) and (f["cwe"] != "CWE-0" or old["title"] == f["title"]):
                old["evidence"] = sorted(set(old["evidence"]) | set(f["evidence"]))
                return old
        f["id"] = f"F{len(self.items) + 1:03d}"
        self.items.append(f)
        return f

    def get(self, fid):
        return next((f for f in self.items if f["id"] == fid), None)

    def correlate(self):
        """A live finding on the same route with the same CWE proves the matching code finding."""
        gone = set()
        for live in self.items:
            if live.get("file") or live["status"] != "confirmed_live":
                continue
            for code in self.items:
                if code.get("file") and code.get("endpoint") and code["cwe"] == live["cwe"] \
                        and fill_path(code["endpoint"]) == fill_path(live.get("endpoint") or ""):
                    code.update(status="confirmed_live", verify_reason=live.get("description", ""))
                    code["evidence"] = sorted(set(code["evidence"]) | set(live["evidence"]))
                    code["param"] = code.get("param") or live.get("param")
                    if SEV.index(live["severity"]) < SEV.index(code["severity"]):
                        code["severity"] = live["severity"]
                    gone.add(live["id"])
        self.items = [f for f in self.items if f["id"] not in gone]
        return len(gone)

    def sorted(self):
        return sorted(self.items, key=lambda f: (ORDER.index(f["status"]), SEV.index(f["severity"])))

    def blocking(self):
        return [f for f in self.items if f["status"].startswith("confirmed") and f["severity"] in ("critical", "high")]


def _cell(s):
    return str(s or "").replace("|", "\\|").replace("\n", " ")


def write_reports(out, findings, coverage, client, usage):
    out = Path(out)
    items = findings.sorted()
    (out / "findings.json").write_text(json.dumps({"finished": not coverage.failed, "coverage": coverage, "usage": usage, "findings": items}, indent=2))
    shown = [f for f in items if f["status"] != "rejected"]
    md = ["# Application security report", "", "## What was and was not covered", ""] + [f"- {c}" for c in coverage]
    md += ["", "## Summary", "", "| ID | Severity | Status | Title | Where |", "|---|---|---|---|---|"]
    where = lambda f: f"{f['file']}:{f.get('line')}" if f.get("file") else f.get("endpoint")
    md += [f"| {f['id']} | {f['severity']} | {LABEL[f['status']]} | {_cell(f['title'])} | {_cell(where(f))} |" for f in shown]
    if not shown:
        md.append("\nNo findings. This does not prove the app is secure. Check the coverage list above.")
    for f in shown:
        md += ["", f"## {f['id']}: {f['title']}", "",
               f"- **Severity:** {f['severity']} ({f['cwe']})", f"- **Status:** {LABEL[f['status']]}"]
        for label, val in (("Code", f.get("file") and f"`{where(f)}`"), ("Endpoint", f.get("endpoint") and f"`{f['endpoint']}`"),
                           ("Parameter", f.get("param") and f"`{f['param']}`"), ("Found by", f.get("source")),
                           ("Semgrep hits merged in", ", ".join(f.get("also_reported_as", [])))):
            if val:
                md.append(f"- **{label}:** {val}")
        md += ["", f.get("description", "")]
        if f.get("verify_reason"):
            md += ["", f"**Verification:** {f['verify_reason']}"]
        if f.get("fix"):
            md += ["", f"**Fix:** {f['fix']}"]
        if f["evidence"] and client:
            md += ["", "**Evidence** (full log: `requests.jsonl`)", "", "```"]
            for rid in f["evidence"][:6]:
                r = client.view(rid)
                md.append(f"{rid} [{r['identity']}] {r['method']} {r['url']} -> {r['status']}".replace("```", "'''"))
            md.append("```")
    rejected = [f for f in items if f["status"] == "rejected"]
    if rejected:
        md += ["", "## Rejected as false positives", ""] + [f"- {f['title']} ({where(f)}): {f.get('verify_reason', '')}" for f in rejected]
    (out / "report.md").write_text("\n".join(md) + "\n")
    _sarif(out / "findings.sarif", shown)


def _sarif(path, items):
    level = {"critical": "error", "high": "error", "medium": "warning"}
    code = [f for f in items if f.get("file")]
    path.write_text(json.dumps({"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": [{
        "tool": {"driver": {"name": "appsec-agent", "rules": [{"id": c} for c in sorted({f["cwe"] for f in code})]}},
        "results": [{"ruleId": f["cwe"], "level": level.get(f["severity"], "note"),
                     "message": {"text": f"{f['title']}. {f.get('description', '')}"},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["file"]},
                                                         "region": {"startLine": max(1, f.get("line") or 1)}}}]}
                    for f in code]}]}, indent=2))
