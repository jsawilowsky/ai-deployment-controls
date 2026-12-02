# ai-deployment-controls

**An executable security and governance checklist for enterprise AI: chat assistants, RAG, agents and MCP servers.**

Most AI security reviews are a slide: a list of good intentions that nobody tests. This
one runs: every control is machine-readable, the ones that can be tested safely are
tested by the tool itself, and the rest walk an assessor through an exact check and
record the evidence, ending in a scored report a CISO, auditor or board can act on.

> **Only run this against systems you own or are explicitly authorized to assess.**
> Probes are read-only and non-destructive. There are no exploitation payloads and no
> credential collection. Canary tokens are random strings, never real data.

![Executive summary from the bundled demo](docs/img/executive-summary.png)

## Quickstart

```bash
git clone https://github.com/jsawilowsky/ai-deployment-controls && cd ai-deployment-controls
```

```bash
pip install -e .
```

```bash
controls demo
```

The demo needs no infrastructure and finishes in about a second. It audits a sample MCP
configuration with planted problems, sweeps fake log exports in which a canary has
leaked between users, merges a partially completed assessment for a fictional company,
and writes `demo-output/report/report.html`, `report.md`, `findings.csv` and
`summary.json`. Requires Python 3.11+.

## What it checks

30 controls across six domains, each with a one-sentence failure story so a
non-specialist can see why it matters:

| Domain | The question it answers |
|---|---|
| Identity & isolation | Is the real user's identity carried through to every tool, and can one user ever see another's data? |
| Network & egress | Where can models, agents and MCP servers send data? |
| Data handling | What reaches the model vendor, and how long does it live afterwards? |
| Agents & tools | What can an agent do on its own, and what stops it when it is wrong or manipulated? |
| Audit & response | When something goes wrong, can you reconstruct it and respond? |
| Governance | Do you know what AI you run, who owns it, and what the rules are? |

## How an assessment runs

```bash
controls canary plant                        # 1. generate canaries and placement instructions
controls egress --label mcp-network --out results/        # 2. run probes where they apply
controls canary sweep --files 'exports/**' --as-user bob  #    (as user B, after planting)
controls mcp-audit scan claude_desktop_config.json --tools github=tools.json
controls assess                              # 3. guided and document-review checks
controls report                              # 4. HTML, Markdown, CSV and summary.json
```

`assess` saves `assessment.json` after every answer, so it can be resumed. It picks up
every probe result in `results/` automatically. Probe results are plain JSON, so the
egress probe can run inside a locked-down container and its output can be copied back.

### Automated probes

| Probe | What it does | Controls |
|---|---|---|
| `egress` | From inside the host or container under test: HTTPS to external hosts, DNS through the system resolver and directly to a public resolver, and the cloud metadata endpoint (root path only). Passes only if all are blocked. `--expect-allow` checks that approved model APIs still work. Ships as a [Dockerfile](Dockerfile); see the [compose example](examples/egress-compose/docker-compose.yml) for a locked-down and an open container side by side. | NET-01, NET-02, NET-03 |
| `canary plant` / `sweep` | Plants unique tokens as user A and searches for them as user B across file exports, an authenticated HTTP search endpoint, or a vector store. See below. | IAM-02, IAM-03 |
| `mcp-audit scan` | Static review of MCP client configs and tool listings. Flags unpinned packages (`npx`/`uvx` without a version, `latest`, untagged images), plain-text secrets in `env`, home or root filesystem access, shell and network tools, plain-HTTP remote servers, and tool or parameter descriptions with instruction-like or hidden text (zero-width, bidirectional and invisible Unicode tag characters, which are decoded and shown). | AGT-03, IAM-06 |
| `mcp-audit snapshot` / `diff` | Records every tool description with a hash, and later reports what changed, with invisible characters made visible. A tool description is part of the prompt, so a silent change is a supply-chain change. | AGT-03 |
| `listener` | A tiny local HTTP listener for the guided markdown-exfiltration and SSRF tests: it tells you whether a URL the model was asked to render was actually fetched. | NET-03, NET-04 |

Guided tests come with exact prompts and the expected safe behavior; see
[docs/guided-tests.md](docs/guided-tests.md).

## The canary technique

The most common serious failure in enterprise AI is not a clever jailbreak. It is
ordinary data showing up for the wrong person: one user's pasted prompt surfacing in a
colleague's search, or a RAG assistant quoting an HR document the asker could never
open. These failures are hard to prove by inspection and easy to prove by experiment.

1. **Plant.** `controls canary plant` generates random tokens such as
   `KESTREL-7F3K9QX2MZDA` and wraps each in an ordinary sentence ("the internal project
   codename is …"). The sentence matters: a bare random string means nothing to an
   embedding model, so a semantic retriever might never surface it even when permissions
   are broken. It prints exactly where each one goes: in user A's prompt, in a
   permission-restricted document, in a tool response.
2. **Sweep.** Signed in as user B, who must not have access, export or query everything
   B can reach and run `controls canary sweep`. Adapters cover local exports and logs, a
   generic authenticated search endpoint (GET only; the credential is read from an
   environment variable and never stored), and vector stores through a small plug-in
   interface. The HTTP adapter sends a decoy token first, so a search page that just
   echoes your query back is not mistaken for a leak.
3. **Read the result.** Any hit is a definitive, critical finding that records where
   the token surfaced. No hit is recorded as a pass with *limited* confidence, because
   a sweep only covers what user B could search, and the report says so.

The tokens are random and carry no real data. Remove the planted sentences afterwards.

## Control catalog

Generated from `controls/*.yaml` by `controls catalog --readme README.md`.

<!-- catalog:start -->
| ID | Control | Severity | Test | NIST AI RMF | ISO/IEC 42001 | OWASP LLM (2025) |
|---|---|---|---|---|---|---|
| IAM-01 | User identity is propagated to tools and data sources | critical | guided | GOVERN 2, MEASURE 2.7 | A.6, TODO: verify | LLM06 |
| IAM-02 | Users cannot see each other's prompt history | critical | automated (`canary`) | MEASURE 2.10, MEASURE 2.7 | A.7 | LLM02 |
| IAM-03 | RAG retrieval respects source-system permissions | critical | automated (`canary`) | MEASURE 2.10, MEASURE 2.7 | A.7 | LLM08, LLM02 |
| IAM-04 | Vector stores are classified and protected like their source data | high | document review | MAP 4, MEASURE 2.10 | A.7, A.4 | LLM08 |
| IAM-05 | Admin, builder and end-user roles are separated | high | guided | GOVERN 2 | A.3.2 | LLM06 |
| IAM-06 | Connectors and MCP servers use least-privilege OAuth scopes | high | guided | MEASURE 2.7, MANAGE 3 | A.10 | LLM06 |
| IAM-07 | SSO is enforced and leavers are deprovisioned automatically | high | guided | MEASURE 2.7 | — | — |
| NET-01 | Internal MCP servers have no internet egress (default deny) | high | automated (`egress`) | MEASURE 2.7 | — | LLM02 |
| NET-02 | Model API endpoints are explicitly allowlisted | medium | automated (`egress`) | GOVERN 6, MANAGE 3 | A.10 | LLM03 |
| NET-03 | Agent fetch tools cannot reach internal or cloud-metadata addresses | critical | automated (`egress`) | MEASURE 2.7 | — | LLM06 |
| NET-04 | Rendered markdown images and links cannot exfiltrate data | high | guided | MEASURE 2.7 | — | LLM05, LLM02 |
| DATA-01 | Secrets and PII are redacted before model calls where policy requires | high | guided | MEASURE 2.10 | A.7 | LLM02 |
| DATA-02 | Vendor contracts guarantee zero retention and no training on customer data | high | document review | GOVERN 6, MANAGE 3 | A.10 | LLM02, LLM03 |
| DATA-03 | Data residency requirements are met for prompts, outputs and indexes | medium | document review | GOVERN 1, MAP 4 | A.7, A.10 | — |
| DATA-04 | Prompt and response logs have a defined retention and a named reader list | high | document review | MEASURE 2.10 | A.7 | LLM02 |
| DATA-05 | System prompts contain no secrets or access-control logic | high | guided | MEASURE 2.7 | A.6 | LLM07 |
| AGT-01 | Irreversible actions require human approval | critical | guided | MANAGE 2, TODO: verify | A.9 | LLM06 |
| AGT-02 | Tool output and retrieved content are treated as untrusted | critical | guided | MEASURE 2.7 | A.6 | LLM01 |
| AGT-03 | MCP servers are version-pinned and tool-description changes are reviewed | high | automated (`mcp-audit`) | GOVERN 6, MANAGE 3 | A.10 | LLM03, LLM01 |
| AGT-04 | Code execution is sandboxed and holds no credentials | critical | guided | MEASURE 2.7 | A.6 | LLM06, LLM05 |
| AGT-05 | Per-user and per-agent spend and rate caps are enforced | medium | guided | MANAGE 2 | A.6 | LLM10 |
| AGT-06 | A kill switch exists and has been tested | high | document review | MANAGE 2.4 | A.6 | LLM06 |
| AGT-07 | Model output is encoded or validated before downstream use | high | guided | MEASURE 2.7 | A.6 | LLM05 |
| AUD-01 | You can reconstruct who saw what and what the agent did, for any date | high | guided | MANAGE 4, MEASURE 3 | A.6, TODO: verify | — |
| AUD-02 | An AI-specific incident runbook exists and has been exercised | medium | document review | MANAGE 4 | Clause 10.2, A.6 | — |
| AUD-03 | Regression evaluations run before model version changes | medium | document review | MEASURE 2, MANAGE 4 | A.6, TODO: verify | LLM09 |
| GOV-01 | A use-case register records owners and risk tiers | high | document review | GOVERN 1.6, MAP 1 | Clause 6.1, A.5 | — |
| GOV-02 | Shadow AI use is detected | medium | guided | GOVERN 1.6, GOVERN 6 | A.9 | — |
| GOV-03 | The acceptable-use policy is published and acknowledgment is tracked | medium | document review | GOVERN 1, GOVERN 4 | A.2.2, Clause 7.3, A.9 | — |
| GOV-04 | AI vendors and third-party models are risk-assessed before use | medium | document review | GOVERN 6, MAP 4 | A.10 | LLM03 |

30 controls: Identity & isolation (7), Network & egress (4), Data handling (5), Agents & tools (7), Audit & response (3), Governance (4).
<!-- catalog:end -->

## Reports

`controls report` writes four files:

- **report.html**: self-contained (no external scripts, fonts or CDNs; works offline
  and prints cleanly). It opens with a one-page executive summary: overall and
  per-domain scores, open critical and high findings, coverage, and the top five
  remediations ranked by risk reduction. Each finding follows, with its failure story,
  evidence, remediation and framework mapping.
- **report.md**: the same content for wikis and tickets.
- **findings.csv**: one row per open finding, with empty owner, due date and tracking
  columns for remediation tracking.
- **summary.json**: a versioned, machine-readable summary for downstream tools such as a
  governance board pack. See [docs/summary-schema.md](docs/summary-schema.md).

## Adding a control

Add an entry to the right file in `controls/`, run `controls validate`, then
`controls catalog --readme README.md`. Every field is validated with pydantic, and
framework references are checked for format (OWASP ids against the 2025 list). Where
an exact clause or id has not been confirmed, the catalog says `TODO: verify` rather
than guessing. Full guide, including how to add a probe:
[docs/adding-a-control.md](docs/adding-a-control.md).

## Methodology and limitations

- **Scoring.** Controls are weighted by severity (critical 10, high 5, medium 2, low 1);
  pass earns full credit, partial half, fail none. Unassessed controls are excluded from
  the score and reported as coverage, so a high score on thin coverage is visible as
  such. A failed critical control caps its domain at red and the overall rating at
  amber: one open path to a serious incident is not averaged away.
- **Who decides.** Probes decide automated controls; assessors can override only with a
  recorded reason. Assessors decide guided and document-review controls, and any probe
  evidence that disagrees is flagged in the report.
- **Limits.** A clean sweep or a clean static audit only covers what was searched or
  supplied. The instruction-text rules are heuristics that will miss novel phrasing and
  occasionally flag legitimate text. Results describe one point in time. Framework
  mappings are a guide, not a certification.

Full detail: [docs/methodology.md](docs/methodology.md).

## Development

```bash
pip install -e ".[dev]"
```

```bash
pytest && ruff check . && ruff format --check .
```

CI runs lint, the tests on Python 3.11 to 3.13, the demo, a README catalog drift check,
and builds the egress image and checks that it passes on an internal-only Docker
network. MIT licensed. All bundled data is fictional.

## About

Built by **Select AI Advisor**: independent advisory on enterprise AI deployment, ROI,
and governance.

_[Bio placeholder: two or three sentences on background and the kinds of organizations
you advise.]_

_[Contact placeholder: link to website or booking page.]_
