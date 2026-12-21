# ClankerBlocker

A defensive security audit skill for AI agent workflows. Point it at a repository and it checks the agent code, configuration and surrounding infrastructure for vulnerabilities, then produces an HTML and PDF report with a score out of 10 for each sector, how to fix each finding and what to monitor afterwards.

It is static and read-only: nothing in the audited repository is executed, installed or contacted.

## What it audits

| Target | Examples |
|---|---|
| Claude Code, MCP, Agent SDK | `settings.json` permissions and hooks, `.mcp.json`, skills, subagents and commands (found by frontmatter, wherever they live), plugin manifests |
| Agent frameworks | LangChain, LangGraph, CrewAI, AutoGen, LlamaIndex, OpenAI and Anthropic SDK code (Python, JS/TS) |
| No-code automation | n8n workflow exports in depth; Flowise and Dify code nodes; secrets in any export |
| Surrounding infrastructure | Dockerfiles, Compose and Kubernetes YAML, GitHub Actions, Terraform, dependency manifests, `.env` files |

## Sectors scored

Prompt injection & input trust · Code execution & tool safety · Secrets & credentials · Access control & excessive agency · MCP & supply chain · Data protection & output handling · Memory, RAG & multi-agent trust · Infrastructure & CI/CD · Observability & resilience

## How it works

1. `scan.py` runs about 60 deterministic rules (regex, Python AST, JSON structure) and writes `scan.json`. Secrets are redacted in its output.
2. Claude triages each hit (confirmed or false positive) and reviews what patterns cannot judge, guided by `references/checklist.md`: trust boundaries, tool combinations, approval flows, tenant isolation. The result is `review.json`.
3. `report.py` merges both, computes the scores and renders the report.

Rules map to the OWASP Top 10 for LLM Applications 2025, the OWASP Agentic AI threat list and CWE.

## Install

Copy `skills/agent-security-audit` into `.claude/skills/` in a project or `~/.claude/skills/` for all projects, or load this repository as a plugin:

```bash
claude --plugin-dir /path/to/ClankerBlocker
```

Then ask Claude to "run a security audit of this agent workflow".

Requirements: Python 3.9+, no packages. PDF output needs WeasyPrint or any Chromium-based browser; without either you still get the HTML, which prints cleanly to PDF.

## Run the scripts directly

```bash
python3 skills/agent-security-audit/scripts/scan.py path/to/repo --out scan.json
```

```bash
python3 skills/agent-security-audit/scripts/report.py scan.json --out report.html --pdf
```

Without a `review.json` the report is marked "scanner only". To see a full report on a deliberately vulnerable sample:

```bash
python3 tests/make_fixture.py /tmp/vulnerable-agent
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Limits

- Static only: no runtime behaviour, no test of how well a model resists injection.
- The known-vulnerability check is a small offline table of high-impact agent-ecosystem advisories, not a CVE scanner. Use `osv-scanner`, `pip-audit` or `npm audit` alongside it.
- YAML is matched line by line rather than parsed.
- A high score means these checks found nothing, not that the system is secure.

For use on systems you own or are authorized to assess.
