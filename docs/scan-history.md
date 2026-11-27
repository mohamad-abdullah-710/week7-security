# Semgrep scan history (evidence)

Semgrep runs in GitHub Actions (`.github/workflows/semgrep.yml`) because Windows Smart App
Control blocks `semgrep.exe` on this machine. Every push is scanned with:
`--config auto --config p/secrets --config p/javascript --config .semgrep/custom-rules.yml`
plus `semgrep ci --supply-chain` (SCA, needs the `SEMGREP_APP_TOKEN` repo secret).

## Building up the scan (Part 1)
| Commit | What changed | Code findings | SCA | Run |
|---|---|---|---|---|
| `846b05a` | first scan, `--config auto` only | 6 | — | [45960110280](https://github.com/mohamad-abdullah-710/week7-security/actions/runs/45960110280) |
| `7ea1933` | + `p/secrets`, `p/javascript` (1078 rules) | 6 (no change) | — | [45960348338](https://github.com/mohamad-abdullah-710/week7-security/actions/runs/45960348338) |
| `0238945` | + custom rules (secrets, innerHTML) | 9 | — | [45960779296](https://github.com/mohamad-abdullah-710/week7-security/actions/runs/45960779296) |
| `adb4008` | + Semgrep Supply Chain | 9 | 10 | [45961474280](https://github.com/mohamad-abdullah-710/week7-security/actions/runs/45961474280) |

### Baseline findings (`adb4008`)
Code (9):
- `main.py:33`, `main.py:34` — `hardcoded-secret-assignment` (custom, Secrets, CWE-798)
- `main.py:41` — `wildcard-cors` (SAST, CWE-942)
- `main.py:102` — `formatted-sql-query` + `sqlalchemy-execute-raw-query` (SAST, CWE-89)
- `static/index.html:16` — `innerhtml-assignment` (custom, SAST/XSS, CWE-79)
- `.github/workflows/semgrep.yml` ×3 — `github-actions-mutable-action-tag` (supply chain, CWE-1357)

SCA (10): `requests 2.25.1` ×4 (CVE-2023-32681, CVE-2024-35195, CVE-2024-47081,
CVE-2026-25645), plus 6 for unpinned `fastapi`, `uvicorn` ×3, `httpx`, `pytest`.

Missed by all default packs (needed custom rules): the hardcoded secrets (fake key format
`sk-live-...` with hyphens) and the `innerHTML` write (JS inside `<script>` in an `.html` file).
Not detectable by any scanner: the prompt injection in `POST /summarize-review` (Part 3).

## Re-scans after each fix (Part 2) — each fix pushed on its own
| Fix | Commit | Code findings | SCA | Gone | Run |
|---|---|---|---|---|---|
| baseline | `adb4008` | 9 | 10 | — | [45961474280](https://github.com/mohamad-abdullah-710/week7-security/actions/runs/45961474280) |
| 1 SAST: SQL injection | `e5b4d76` | **7** | 10 | both `main.py:102` SQL rules | [45966801791](https://github.com/mohamad-abdullah-710/week7-security/actions/runs/45966801791) |
| 2 Secrets: env vars | `7eb829f` | **5** | 10 | both `hardcoded-secret-assignment` | [45967097410](https://github.com/mohamad-abdullah-710/week7-security/actions/runs/45967097410) |
| 3 SCA: requests 2.34.2 + pins | `2fe233d` | 5 | **0** | all 10 SCA findings | [45967386468](https://github.com/mohamad-abdullah-710/week7-security/actions/runs/45967386468) |

Remaining after Part 2 (not chosen for the three fixes): `wildcard-cors` (now `main.py:44`,
moved only because comment lines were added above it), `innerhtml-assignment`
(`static/index.html:16`), and the 3 mutable action tags in our own workflow.

`pytest` after every fix: **5 passed** (3 starter tests + 2 new SQL-injection tests).

## Manual proof for Fix 1 (before the fix, via FastAPI TestClient)
- `GET /books?q=' OR '1'='1` → **3 books** (all of them; should be 0)
- `GET /books?q=' UNION SELECT 1, name, sql FROM sqlite_master --` → 200, titles included
  `books`, `reviews`, `sqlite_sequence` (internal table names leaked)

After the fix both return `[]`, locked in by
`test_search_books_sql_injection_is_treated_as_text` and
`test_search_books_union_injection_does_not_leak_tables`.
