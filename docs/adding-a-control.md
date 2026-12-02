# Adding a control

1. Pick the domain file in `controls/` and the next free id (`IAM-08`, `GOV-05`, ...).
   Prefixes: `IAM` identity, `NET` network, `DATA` data, `AGT` agents, `AUD` audit,
   `GOV` governance.
2. Add an entry:

   ```yaml
   - id: GOV-05
     domain: governance
     title: AI features in SaaS tools are reviewed before they are switched on
     severity: medium               # critical | high | medium | low
     failure_story: A collaboration suite enables an AI summariser by default and starts sending meeting transcripts to a new sub-processor.
     test_type: document_review     # automated | guided | document_review
     probe: null                    # required for automated: egress | canary | mcp-audit
     applies_to: [chat, rag]        # chat | rag | agent | mcp
     test_procedure: |
       1. ...
       Expected safe behavior: ...
     evidence_required:
       - ...
     remediation: |
       ...
     framework_mappings:
       nist_ai_rmf: ["GOVERN 6"]
       iso_42001: ["A.10"]
       owasp_llm: []
   ```

3. Rules the validator enforces:
   - `failure_story` is exactly one sentence, the consequence in plain business terms.
   - The id prefix matches the domain, and the control sits in that domain's file.
   - `automated` controls name a probe.
   - OWASP ids must be from the 2025 list (`LLM01:2025` ... `LLM10:2025`). NIST
     references look like `GOVERN 1` or `MANAGE 2.4`. ISO/IEC 42001 references look like
     `Clause 6.1` or `A.6` / `A.6.2`.
   - **Never guess a framework reference.** If you are not certain of the exact clause or
     subcategory, write `"TODO: verify"` (you can combine it with a coarser reference you
     are sure of, for example `["A.6", "TODO: verify"]`). Leave a list empty when there is
     no meaningful mapping.
4. Check and regenerate the README table:

   ```bash
   controls validate
   ```

   ```bash
   controls catalog --readme README.md
   ```

5. Run `pytest`. CI fails if the README table is out of date.

## Adding a probe

A probe is a function that returns a `ProbeResult` (see
`src/ai_deployment_controls/probes/base.py`) with:

- `verdicts`: one per control it can judge, each with a status, a confidence
  (`definitive` when it saw the failure directly, `limited` when a pass only covers
  what it could see) and a one-line summary;
- `observations`: what it tried;
- `findings`: specific issues, each tied to a control.

Register its name in `KNOWN_PROBES` in `schema.py`, add a CLI command in `cli.py`, and
write tests with the network mocked. Probes must stay read-only, use short timeouts, and
never record credentials or response bodies.
