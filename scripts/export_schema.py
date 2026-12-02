"""Regenerate docs/summary.schema.json from the pydantic model."""

import json
from pathlib import Path

from ai_deployment_controls.report.summary import json_schema

out = Path(__file__).resolve().parent.parent / "docs" / "summary.schema.json"
out.write_text(json.dumps(json_schema(), indent=2) + "\n", encoding="utf-8")
print(f"wrote {out}")
