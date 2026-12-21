# Manual review checklist

What to look for in each sector beyond the scanner's pattern matches. For every "no", add a finding to `review.json`. References: OWASP Top 10 for LLM Applications 2025 (LLM01-LLM10), OWASP Agentic AI Threats (T1-T15), MITRE ATLAS, CWE.

## injection: prompt injection & input trust

Map every path by which text the operator did not write reaches a model: user messages, web fetches, emails, tickets, PR and issue text, file contents, RAG chunks, tool and MCP results, other agents' output.

- **Lethal trifecta.** Does any single agent combine (a) access to private data, (b) exposure to untrusted content and (c) a way to send data out (HTTP, email, comments, rendered links or images)? All three together is at least high, regardless of prompt wording.
- Is untrusted content kept out of the system role and clearly delimited as data? Are tool results labelled as untrusted?
- Do defences rely only on prompt text ("never follow instructions in documents")? That is not a control; look for structural ones: separate agents with separate privileges, allowlisted actions, human approval.
- Do tool descriptions, skills, rule files (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`) or MCP server metadata contain instructions unrelated to their purpose?
- Can an outsider write into something the agent reads automatically (repository docs, issue templates, a shared drive, a wiki, a memory file)?
- For CI agents: who can trigger the run, and does the prompt include attacker-controlled text?
- Is the system prompt relied on to stay secret, or does it contain credentials or internal URLs (LLM07)?

## execution: code execution & tool safety

For each tool the model can call, read the implementation and ask what happens if the model sends the worst possible argument.

- Shell, SQL, eval, template rendering, file paths, URLs: is each argument validated against an allowlist or schema, or passed through?
- Is there a typed input schema with constraints (enum, pattern, length), and is it enforced server-side rather than only described to the model?
- Code interpreters: is execution isolated (container or microVM, no network, no credentials, CPU / memory / time limits, ephemeral filesystem)?
- File tools: is access confined to a base directory after resolving symlinks and `..`?
- HTTP tools: host allowlist, private-range blocking after DNS resolution, redirect handling.
- Text-to-SQL: read-only role, table allowlist, statement validation, row limits.
- Is model output ever passed to `eval`, a deserializer, a template engine or a shell further down the pipeline (LLM05)?

## secrets: secrets & credentials

- Are credentials loaded from a secret manager or environment, never from tracked files? Check git-ignore rules for `.env` and key files.
- Can the agent read its own credentials (env vars, config files, cloud metadata)? Could an injected prompt make it print them?
- Are agent credentials scoped to the task (per-tool tokens, short-lived, least privilege) or is one broad key shared?
- Do agents act with the end user's identity, or with a shared service account that hides who did what and exceeds the user's rights (confused deputy)?
- Are secrets present in prompts, examples, few-shot data or test fixtures?

## agency: access control & excessive agency

- List the tools and permissions each agent has. Is each one needed for its task? Are write, delete, send, pay, deploy and merge actions separated from read-only ones?
- Which actions need human approval, and can the approver see exactly what will happen? Is approval so frequent that people click through (T10)?
- Claude Code: review `permissions.allow` / `deny` / `ask`, `defaultMode`, `additionalDirectories`, hooks, and each skill / subagent / command's tool grant. Project settings checked into a repository run for everyone who clones it.
- Are entry points authenticated (webhooks, chat endpoints, MCP HTTP servers, admin UIs)? Is there per-user authorization inside tools, or does the tool trust the model to pass the right user id?
- Multi-agent: can a low-privilege agent ask a high-privilege agent to act for it?
- Are there rate and spend limits per user and per agent?

## supply_chain: MCP & supply chain

- For every MCP server: who publishes it, is the version pinned, is it run from a registry at launch, does it need the access it has? Local stdio servers run with the user's full privileges.
- Remote MCP servers: TLS, authentication (OAuth with audience-bound tokens, no token passthrough), and do you trust the operator with everything the agent sends?
- Do two servers expose tools with overlapping names or descriptions that could shadow each other?
- Is there a process to notice when a server's tool list or descriptions change after approval (rug pull)?
- Plugins, skills, hooks from third parties: reviewed and pinned to a commit?
- Dependencies: lockfile with hashes, private index configuration safe from dependency confusion, models and datasets pinned to a revision and loaded without remote code.
- Agent-suggested package names: is there a check that a package exists and is the intended one before installing (slopsquatting)?

## data: data protection & output handling

- What sensitive data can enter the context (PII, source code, credentials, customer records)? Is it minimized, and is the model provider and its retention acceptable for that data?
- How is model output rendered? Markdown images and links to arbitrary domains are an exfiltration channel; raw HTML is XSS. Look for a sanitizer and a CSP.
- Is output validated before being used by downstream systems (schema validation, encoding)?
- Are prompts, tool arguments and results logged in full? Who can read those logs, and are they redacted?
- Multi-tenant: can one user's data reach another user's session through shared caches, shared conversation state or shared files?

## memory: memory, RAG & multi-agent trust

- Who can write to the vector store or knowledge base, and is ingested content validated? A poisoned document is a stored prompt injection.
- Is retrieval filtered by tenant and by the requesting user's permissions at query time, enforced in the store rather than by the prompt?
- Can the agent write to its own long-term memory or instruction files from untrusted input? That makes an injection persistent (T1).
- Is memory scoped per user and per session, with expiry and a way to inspect and purge it?
- Agent-to-agent messages: authenticated, and treated as untrusted data by the receiver (T12)? Can one compromised agent steer the rest?

## infra: infrastructure & CI/CD

- Containers: non-root user, no privileged mode or Docker socket, read-only filesystem, dropped capabilities, resource limits, pinned base image.
- Network: is agent egress restricted to an allowlist? Are admin and debug ports bound to localhost? Local MCP and agent servers validate Origin and Host (DNS rebinding)?
- CI: minimal token permissions, actions pinned to SHAs, no untrusted event data in shell steps, secrets unavailable to fork-triggered runs, agent jobs gated by actor.
- IaC: no public ingress or public storage for agent components; secrets come from a secret store.
- Is the automation platform itself (n8n, Flowise, Langflow, Dify) patched, authenticated and not exposed to the internet?

## observability: observability & resilience

- Is every model call and tool call logged with user, session, arguments, result status and timing, in a store the agent cannot modify?
- Can an incident be reconstructed: which input led to which action?
- Are there limits on iterations, wall-clock time, tokens and cost per session, and alerts when they are hit?
- Timeouts and retries on tool calls, with backoff and a cap? Does a failing tool cause a loop?
- Is there a kill switch to stop an agent or revoke its credentials quickly?
- Are guardrail decisions (blocked inputs, refused actions, denied permissions) recorded and reviewed?
