# `summary.json` schema

`controls report` writes `summary.json` next to the HTML and Markdown reports. It is the
stable, machine-readable output for other tools, such as a governance board-pack
generator, a GRC import, or a dashboard.

- Formal definition: [`summary.schema.json`](summary.schema.json) (JSON Schema 2020-12,
  generated from the pydantic model in `src/ai_deployment_controls/report/summary.py`;
  regenerate with `python scripts/export_schema.py`, a test fails if it drifts).
- Current version: **1.0**.

## Versioning

`schema_version` is `MAJOR.MINOR`. A minor bump only adds optional fields. A major bump
renames, removes or changes the meaning of a field. Consumers should check the major
version and ignore fields they do not know.

## Top-level fields

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | string | `"1.0"` |
| `generated_at` | datetime (ISO 8601, UTC) | When the report was built |
| `tool` | object | `name`, `version` of ai-deployment-controls |
| `engagement` | object | `organization`, `assessor`, `scope`, `assessment_date` (date), `systems_in_scope` (string[]) |
| `contains_sample_data` | bool | `true` if any merged probe result is bundled sample data (the demo). Downstream tools should refuse or watermark these. |
| `overall` | object | See below |
| `open_findings_by_severity` | object | `{"critical": n, "high": n, "medium": n, "low": n}`: controls currently `fail` or `partial` |
| `domains` | array | One entry per domain, in catalog order |
| `top_remediations` | array | Up to five, ranked by risk reduction |
| `findings` | array | Every control with status `fail` or `partial`, most severe first |
| `controls` | array | Every control with its status, for coverage views |

### `overall`

| Field | Type | Meaning |
|---|---|---|
| `score` | number \| null | 0–100 weighted score; `null` if nothing assessed |
| `rating` | `green` \| `amber` \| `red` \| `unrated` | See [methodology](methodology.md) |
| `coverage` | number | Share of applicable controls assessed, 0–1 |
| `controls_total` | int | Controls in the catalog |
| `controls_assessed` | int | Controls with pass / partial / fail |
| `controls_not_applicable` | int | Controls marked N/A |
| `critical_failed` | int | Critical controls with status `fail` |

### `domains[]`

`id` (`identity`, `network`, `data`, `agents`, `audit`, `governance`), `title`, `score`,
`rating`, `coverage`, `critical_failed`, `open_findings`.

### `top_remediations[]`

`rank` (1-based), `control_id`, `title`, `severity`, `status`, `points_recovered`
(how much the overall score would rise if this control passed), `remediation`.

### `findings[]`

| Field | Type | Meaning |
|---|---|---|
| `control_id`, `title`, `domain`, `severity` | | From the catalog |
| `status` | `fail` \| `partial` | |
| `confidence` | `definitive` \| `limited` \| null | `limited` means an automated pass covers only what the probe could see |
| `source` | `assessor` \| `probe` | Who decided the status |
| `test_type` | `automated` \| `guided` \| `document_review` | |
| `failure_story` | string | One sentence: what goes wrong without this control |
| `summary` | string | Assessor notes or probe summary |
| `evidence` | string[] | Evidence file paths and probe findings (`title (location)`) |
| `remediation` | string | |
| `framework_mappings` | object | `nist_ai_rmf`, `iso_42001`, `owasp_llm` (string[]; may contain `"TODO: verify"`) |

### `controls[]`

`control_id`, `domain`, `severity`, `status` (`pass`, `partial`, `fail`, `na`,
`not_assessed`).

## Example (abridged)

```json
{
  "schema_version": "1.0",
  "generated_at": "2026-11-19T15:30:00Z",
  "tool": {"name": "ai-deployment-controls", "version": "0.1.0"},
  "engagement": {
    "organization": "Example Org (fictional)",
    "assessor": "Demo Assessor",
    "scope": "Internal chat assistant, HR knowledge assistant (RAG), IT service agent with MCP tools",
    "assessment_date": "2026-11-19",
    "systems_in_scope": ["chat-assistant", "hr-knowledge", "it-agent"]
  },
  "contains_sample_data": true,
  "overall": {"score": 50.0, "rating": "red", "coverage": 0.862, "controls_total": 30,
              "controls_assessed": 25, "controls_not_applicable": 1, "critical_failed": 2},
  "open_findings_by_severity": {"critical": 4, "high": 10, "medium": 2, "low": 0},
  "domains": [{"id": "identity", "title": "Identity & isolation", "score": 45.0,
               "rating": "red", "coverage": 1.0, "critical_failed": 2, "open_findings": 4}],
  "top_remediations": [{"rank": 1, "control_id": "IAM-01", "title": "User identity is propagated to tools and data sources",
                        "severity": "critical", "status": "fail", "points_recovered": 7.0,
                        "remediation": "Use delegated (on-behalf-of) credentials ..."}],
  "findings": [{"control_id": "IAM-02", "status": "fail", "confidence": "definitive", "source": "probe",
                "evidence": ["Canary from 'user-prompt' visible to demo.user.b (.../conversation-search-export.jsonl:1)"]}],
  "controls": [{"control_id": "IAM-01", "domain": "identity", "severity": "critical", "status": "fail"}]
}
```
