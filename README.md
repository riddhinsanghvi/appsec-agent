# appsec-agent

One agent for code scanning (SAST) and live testing (DAST) of web apps you are allowed to test.
Code scanning covers Python, JavaScript and TypeScript.

## How it works

1. **Scan the code.** Semgrep, plus Trivy if it is installed.
2. **AI code review.** Checks every Semgrep hit and looks for logic bugs. A second AI reviewer tries to disprove each finding, and checks each hit the first one dismissed.
3. **Live scan.** Fixed checks for SQL injection, XSS, open redirect, CORS, cookies, headers, and users reading each other's data. The routes and parameters found in the code tell it where to look.
4. **AI live test.** Tries to prove the code findings on the running app. A reviewer checks the recorded requests, not the tester's story.
5. **Report.** A bug found in the code and shown on the live app becomes one finding.

## Setup

Use Python 3.10 or newer. On Windows, use WSL.

    python3 -m venv .venv && source .venv/bin/activate
    pip install -r requirements.txt

## Try it on the demo app (free, no API key)

    python demo/shop.py                          # terminal 1

    rm -rf /tmp/appsec-demo && mkdir /tmp/appsec-demo      # terminal 2
    cp demo/shop.py /tmp/appsec-demo/
    python -m appsec_agent --repo /tmp/appsec-demo --scope demo/scope.json --no-ai

The copy is needed because `.semgrepignore` hides `demo/` from code scans of this repo, so its planted bugs do not fail our own CI.

**`demo/shop.py` is vulnerable on purpose. Run it only on your own machine.** The code does not say where the bugs are, so the AI
cannot read the answers. They are listed here instead, which is also why only `shop.py` is copied:

| Route | Planted bug | Safe look-alike, which must not be reported |
|---|---|---|
| `/product` | SQL injection | `/category` |
| `/search` | Reflected XSS | `/help` |
| `/go` | Open redirect | |
| `/api/orders/<id>` | A user can read another user's order | `/api/invoices/<id>` |

Then the same with AI:

    export ANTHROPIC_API_KEY=...           # from the Claude Console, billed separately from a Claude subscription
    python -m appsec_agent --repo /tmp/appsec-demo --scope demo/scope.json


## Run it in GitHub Actions (SAST only)

`.github/workflows/appsec.yml` scans every pull request, uploads findings to the repo's **Security** tab, posts a summary on the PR, and fails the check on a high or critical.

To use it:
1. Edit the "Install the agent" line in the workflow to point at your agent repo (`git+https://github.com/<you>/appsec-agent.git@<tag>`), or vendor the agent in and `pip install ./tools/appsec-agent`.
2. Commit the workflow to the repo you want scanned.
3. Optional: add an `ANTHROPIC_API_KEY` repo secret to turn on AI triage. Without it the scan is Semgrep only: free, repeatable, and no code leaves the repo. That is the right default for CI.

Notes:
- The Security tab needs a public repo, or GitHub Advanced Security on a private one.
- Pull requests from forks get a read-only token, so the SARIF upload and PR comment are skipped for them.
- `--fail-on high` makes a raw Semgrep high block the merge. The plain `--fail-on confirmed` default only blocks on AI- or live-proven findings, so CI uses `high`.
- Live testing (DAST) is deliberately not run in CI. It needs a running app and sends attack traffic. Run it by hand against staging.

## Use it on your app

    python -m appsec_agent --repo ~/code/app                          # code only
    python -m appsec_agent --repo ~/code/app --diff origin/main       # only what changed
    python -m appsec_agent --repo ~/code/app --scope scope.json       # both
    python -m appsec_agent --scope scope.json                         # live only

Copy `scope.example.json` to `scope.json` and fill it in. For a target that is not on your machine, also add `--confirm-host <host>`.

| Scope setting | Meaning |
|---|---|
| `authorized_by`, `expires` | Who gave permission and until when. Required |
| `mode` | `passive` = normal page loads only. `active` = sends test payloads and turns on the AI live test |
| `allow_writes` | Lets the AI tester use POST, PUT and PATCH. DELETE is always blocked |
| `exclude_paths` | Never touched. Add logout, billing, email sending, and any GET link that changes data |
| `identities` | Test users. Use `env:NAME` to read a token from the environment |
| `access_checks` | A private path and its owner. Other users must not get the same answer |
| `route_prefixes` | Needed when a router is mounted in another file, e.g. `app.use('/api/users', router)` |
| `proxy`, `ca_file` | Send traffic through Burp, e.g. `http://127.0.0.1:8080`, with the Burp CA as a PEM file |

To add OWASP ZAP results, run ZAP yourself, save its JSON report, and pass `--zap-json zap.json`.

## Output (`appsec-out/`)

- `report.md`: start here. The first section says what was **not** covered
- `findings.json` and `findings.sarif` (code findings, for GitHub code scanning)
- `requests.jsonl`: every request sent to the target

Exit code 1 means a confirmed high or critical finding, so it can block a pull request (`--fail-on` changes the level). 2 means a setup error.
3 means nothing blocking was found but a scan did not finish, for example Semgrep crashed, an AI stage failed, or the target did not answer. Do not read 3 as a pass.

## When the AI and the scanner disagree

The AI cannot clear or downgrade a Semgrep hit rated high or critical. If both AI reviewers call it a false positive, it stays in the report as
"a person must decide", and `--fail-on high` still blocks on it. If you agree it is a false positive, add `# nosemgrep: <rule-id>` to that line
with a short reason. The change then shows up in code review. Hits rated medium or lower are dropped when both AI reviewers agree.

## Safety rules enforced in code, not left to the AI

- Only the exact scheme, host and port in the scope file. Redirects are not followed.
- Rate limit, request limit, excluded paths, and a block on destructive and time-delay payloads.
- The AI has no shell and cannot write files. It never sees the identity tokens.

## Limits

- The payload block is a pattern list and can miss things. A GET request can also change data in a badly built app. Test on staging, not production.
- With AI on, parts of your source code and the app's responses are sent to the Anthropic API. Check that you are allowed to share them. `.env` values are hidden, but secrets written directly in code are not.
- Response files may contain app data. Use fake accounts, and do not commit `appsec-out/`.
- No browser, so it misses DOM-based XSS and pages built by JavaScript.
- The fixed checks only probe GET endpoints. POST, PUT and PATCH rely on the AI tester.
- It cannot log in. You supply the token or cookie.
- Semgrep skips folders such as `tests/` by default.
- "Confirmed" still means a tool or AI judged it. Check a finding yourself before you report it.

Tests: `python -m pytest -q`
