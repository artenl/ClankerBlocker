# review.json format

The auditor's input to the report. `scan.json` is never edited; this file is merged over it by `report.py`, which validates it and exits with a clear error if something is wrong.

```json
{
  "meta": {
    "target_name": "Support agent platform",
    "auditor": "Security team",
    "summary": "Plain-language executive summary.\n\nA second paragraph is allowed."
  },
  "triage": {
    "CB-1a2b3c": {"status": "confirmed", "note": "Reachable from the public webhook.", "severity": "critical"},
    "CB-4d5e6f": {"status": "false_positive", "note": "Test fixture, never deployed."}
  },
  "findings": [
    {
      "sector": "injection",
      "severity": "high",
      "title": "Support agent reads inbound email and can send email",
      "file": "agents/support.py",
      "line": 42,
      "evidence": "tools=[read_inbox, search_crm, send_email]",
      "description": "The agent processes untrusted email, has CRM access and can send mail, so an email can instruct it to forward customer data.",
      "fix": "Split into a reader agent with no send tool and a sender that only accepts structured, approved drafts.",
      "monitor": "Alert on outbound email to domains not seen in the originating thread.",
      "references": ["OWASP LLM01:2025 Prompt Injection", "OWASP LLM06:2025 Excessive Agency"]
    }
  ],
  "sectors": {
    "injection": {"reviewed": true, "note": "Two-to-three sentence assessment, including what is done well."},
    "memory": {"applicable": false, "reviewed": true, "note": "No memory, RAG or vector store in this system"},
    "observability": {"reviewed": true, "note": "…", "monitor": ["Extra monitoring item specific to this target"]}
  }
}
```

## Fields

- `meta` (optional): `target_name` overrides the directory name in the title; `summary` replaces the auto-generated executive summary; blank lines split paragraphs.
- `triage`: keyed by finding `id` from `scan.json`. `status` is `confirmed` or `false_positive`. `severity` is optional and overrides the rule's default. False positives are removed from scoring and listed in an appendix with the note, so the reader can see what was dismissed and why.
- `findings`: issues found in manual review. Required: `sector`, `severity`, `title`, `description`, `fix`. Optional: `file`, `line`, `evidence`, `monitor`, `references`. They are treated as confirmed.
- `sectors`: per sector id. `reviewed: true` removes the "scanner only" label. `applicable: false` shows the sector as n/a and excludes it from the overall score; the `note` is shown as the reason. `monitor` adds target-specific items to the monitoring plan.

Sector ids: `injection`, `execution`, `secrets`, `agency`, `supply_chain`, `data`, `memory`, `infra`, `observability`.
Severities: `critical`, `high`, `medium`, `low`, `info`.

## Writing findings

- `description`: what is wrong and what an attacker gains, in two or three sentences. Describe the path, not a payload.
- `fix`: a concrete change the owner can make, most effective first.
- `monitor`: one signal that would show the issue being exploited or reintroduced.
- `evidence`: the shortest quote that proves it. Redact credential values.
