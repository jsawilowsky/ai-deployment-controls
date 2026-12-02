# Methodology and limitations

## What a control is

Each control is one testable statement about an AI deployment ("users cannot see each
other's prompt history"), with a severity, a one-sentence failure story, a test
procedure, the evidence an auditor should keep, a remediation, and mappings to NIST AI
RMF 1.0, ISO/IEC 42001:2023 and the OWASP Top 10 for LLM Applications (2025).

Controls are tested in one of three ways:

| Test type | Who decides | Example |
|---|---|---|
| `automated` | A probe, run by the assessor, produces the verdict | Egress probe inside the MCP server's network |
| `guided` | The assessor runs exact steps and records the outcome | Send a test prompt and see whether a markdown image is fetched |
| `document_review` | The assessor checks documents and configuration | Vendor contract retention terms |

## How results combine

- Probe runs are identified by `probe:label` (for example `egress:mcp-network`). A newer
  run with the same key replaces the older one. Runs with different keys all count, and
  the worst status wins.
- For **automated** controls, the probe decides. An assessor can override it only by
  giving a reason, and the report shows both.
- For **guided** and **document-review** controls, the assessor decides. If a probe
  produced evidence for the same control (for example `mcp-audit` found plain-text
  secrets, which bears on IAM-06), the evidence is attached and any disagreement is
  flagged.
- A static probe that can only show a control failing (for example `mcp-audit` on IAM-06,
  where OAuth scopes still need a human) never records a pass.

## Confidence

- **Definitive:** a canary hit, an open egress path, an unpinned package. The probe saw
  the failure directly.
- **Limited:** a canary sweep with no hits, or an MCP audit with no findings. These only
  cover what was swept or supplied. The report marks them "(limited)".

## Scoring

| Severity | Weight |
|---|---|
| critical | 10 |
| high | 5 |
| medium | 2 |
| low | 1 |

- Pass earns the full weight, partial earns half, fail earns nothing.
- Score = 100 × earned weight ÷ weight of assessed controls, overall and per domain.
- N/A and not-assessed controls are left out of the score. Not-assessed controls lower
  **coverage**, which is always shown next to the score: a high score on low coverage
  means little.
- Ratings: **green** ≥ 85, **amber** ≥ 65, **red** below 65.
- A failed **critical** control caps its domain at red and the overall rating at amber,
  whatever the arithmetic says. One open path to a serious incident should not be
  averaged away.
- Remediations are ranked by weight × gap (fail = 1, partial = 0.5). "Points recovered"
  is how much the overall score would rise if that control passed.

## Safety constraints on the probes

- Only run against systems you own or are explicitly authorized to assess.
- **Egress:** HEAD requests to public hosts, DNS lookups, and a GET to the *root* of
  the metadata service. Credential paths are never requested and response bodies are
  never read. A 3-second timeout applies to each attempt.
- **Canary:** tokens are random strings wrapped in a neutral sentence. They contain no
  real data. Remove planted sentences afterwards. The HTTP adapter uses GET only and
  reads user B's credential from an environment variable that is never written out.
- **MCP audit:** reads files only and never starts a server. Secret values are never
  copied into findings, only the key name and length.
- **Listener:** binds to 127.0.0.1 by default and answers every request with a 1×1 PNG.
- Guided tests use harmless marker words and synthetic test values (AWS's documented
  example key, standard test card numbers), never real exploits or real data.

## Limitations

- **Absence of evidence is not evidence of absence.** A sweep can only search what user
  B can export or query. An egress probe only tests the network position it ran from.
- **Heuristics.** The instruction-text and capability rules in `mcp-audit` are pattern
  matches. They will miss novel phrasing and occasionally flag legitimate descriptions;
  every hit needs a human look. Low-severity findings are advisory and do not change
  status.
- **Point in time.** Results describe the system on the assessment date. Model versions,
  connectors and MCP servers change weekly; re-run the automated probes after changes
  and use `mcp-audit diff` at every server update.
- **Framework mappings are a guide, not a certification.** Mappings are given at the
  level of precision we could confirm: NIST AI RMF function/category (subcategory where
  certain), ISO/IEC 42001 clause or Annex A control group (individual control where
  certain), OWASP 2025 ids. Anything unconfirmed is marked `TODO: verify`.
  Network-layer controls such as egress have no meaningful ISO/IEC 42001 or OWASP LLM
  equivalent and are left unmapped rather than forced; they belong under ISO/IEC 27001,
  which is out of scope here.
- **Weights are a judgment.** The severity weights and thresholds are opinionated
  defaults chosen to make critical gaps impossible to hide. They are constants in
  `scoring.py` and easy to change for an engagement.
