"""Rule catalogue for the agent-security-audit scanner.

Pure data: sectors, rule metadata (what it means, how to fix, what to monitor),
declarative line patterns, secret patterns and a small offline table of
known-vulnerable versions. Detection logic lives in scan.py.
"""
import re

# --------------------------------------------------------------------------
# Sectors. Each gets a score out of 10 in the report.
# "monitor" is the baseline monitoring advice shown even with zero findings.
# --------------------------------------------------------------------------
SECTORS = {
    "injection": {
        "name": "Prompt injection & input trust",
        "about": "Whether untrusted content (user input, web pages, emails, documents, tool "
                 "results, repository files) can reach the model as instructions.",
        "monitor": [
            "Log every external content source that enters a model context, with its origin.",
            "Alert on injection markers in inbound content (\"ignore previous instructions\", hidden Unicode, role tags).",
            "Track tool calls that directly follow ingestion of external content, especially outbound network or write actions.",
        ],
    },
    "execution": {
        "name": "Code execution & tool safety",
        "about": "Whether model-controlled values can reach an interpreter, shell, SQL engine, "
                 "file path or URL fetch without validation or sandboxing.",
        "monitor": [
            "Record every shell command, SQL statement and code snippet an agent executes, with the triggering prompt.",
            "Alert on child processes, outbound connections or file writes from the agent runtime outside its expected profile.",
            "Track rejected tool arguments (validation failures) as an early attack signal.",
        ],
    },
    "secrets": {
        "name": "Secrets & credentials",
        "about": "Whether credentials are hardcoded, committed, over-shared with the agent or exposed in logs.",
        "monitor": [
            "Run secret scanning on every commit and on agent-generated output.",
            "Alert on use of agent credentials from unexpected IPs, hours or services.",
            "Track credential age and enforce rotation; alert on keys older than the policy.",
        ],
    },
    "agency": {
        "name": "Access control & excessive agency",
        "about": "Whether agents hold more permissions, tools or autonomy than the task needs, "
                 "and whether entry points and high-impact actions are authenticated and approved.",
        "monitor": [
            "Audit-log every permission grant, approval and denial, with the human who approved it.",
            "Alert on high-impact actions (delete, pay, send, deploy, merge) executed without an approval event.",
            "Review tool and permission allowlists on a schedule; alert on any change to them.",
        ],
    },
    "supply_chain": {
        "name": "MCP & supply chain",
        "about": "Whether MCP servers, plugins, models and dependencies are pinned, verified and trusted.",
        "monitor": [
            "Alert when an MCP server's tool list or tool descriptions change between sessions (rug-pull detection).",
            "Run dependency vulnerability scanning (osv-scanner, pip-audit, npm audit) in CI and on a schedule.",
            "Keep an inventory of every MCP server, plugin and model in use, with owner and version.",
        ],
    },
    "data": {
        "name": "Data protection & output handling",
        "about": "Whether sensitive data can leak through model output, logs, rendering or transport, "
                 "and whether model output is treated as untrusted before it is rendered or executed.",
        "monitor": [
            "Scan model output and outbound tool arguments for PII, secrets and internal identifiers.",
            "Alert on outbound requests to domains outside the allowlist, including image and link URLs in rendered output.",
            "Track volume of data returned per session to spot bulk extraction.",
        ],
    },
    "memory": {
        "name": "Memory, RAG & multi-agent trust",
        "about": "Whether persistent memory, retrieval stores and agent-to-agent messages can be poisoned or cross tenant boundaries.",
        "monitor": [
            "Log every write to agent memory or the vector store with its source and author.",
            "Alert on retrieved chunks that contain instruction-like text.",
            "Track cross-tenant or cross-user retrieval hits; they should be zero.",
        ],
    },
    "infra": {
        "name": "Infrastructure & CI/CD",
        "about": "Whether the containers, pipelines and cloud resources that host the agents are hardened.",
        "monitor": [
            "Alert on container escapes signals: privileged containers, Docker socket access, host network.",
            "Monitor CI runs triggered by external contributors and any workflow file change.",
            "Track egress from agent workloads against an allowlist.",
        ],
    },
    "observability": {
        "name": "Observability & resilience",
        "about": "Whether agent activity is traceable and bounded: audit logs, iteration, cost and rate limits, error handling.",
        "monitor": [
            "Dashboards for tokens, cost, tool calls and iterations per session, with alerts on outliers.",
            "Alert on agents hitting iteration or budget limits, and on repeated identical tool calls (loops).",
            "Keep tamper-evident audit logs of prompts, tool calls and results for the retention period your policy requires.",
        ],
    },
}

SEVERITIES = ["critical", "high", "medium", "low", "info"]

RULES = {}


def R(rule_id, sector, severity, title, description, fix, monitor, refs, confidence="medium", aggregate=False):
    RULES[rule_id] = {
        "sector": sector, "severity": severity, "title": title, "description": description,
        "fix": fix, "monitor": monitor, "references": refs, "confidence": confidence,
        "aggregate": aggregate,
    }


# ---------------------------------------------------------------- injection
R("INJ001", "injection", "high", "Hidden or invisible Unicode in agent-readable text",
  "The file contains invisible characters (Unicode tag block, bidirectional overrides or zero-width characters). "
  "These are used to smuggle instructions a human reviewer cannot see but a model reads.",
  "Remove the characters and find out how they got there. Add a CI check that rejects these code points in prompts, "
  "skills, tool descriptions and documentation the agent loads.",
  "Scan inbound content and repository changes for Unicode tag (U+E0000-E007F), bidi and zero-width code points.",
  ["OWASP LLM01:2025 Prompt Injection", "CWE-116", "CVE-2021-42574 (Trojan Source)"], "high", aggregate=True)
R("INJ002", "injection", "high", "Instruction-override phrasing in content the agent loads",
  "The text contains phrasing typical of prompt injection or tool poisoning (override previous instructions, hide "
  "actions from the user). In a tool description, skill, rule file or retrieved document this can hijack the agent.",
  "Confirm whether the text is legitimate. If it is not, remove it and treat the source (MCP server, dependency, "
  "contributor) as compromised. Keep tool descriptions factual and reviewed.",
  "Diff tool descriptions and instruction files on every change; alert on override phrasing.",
  ["OWASP LLM01:2025 Prompt Injection", "OWASP Agentic T6 Intent Breaking & Goal Manipulation"], "medium")
R("INJ003", "injection", "medium", "Untrusted input interpolated into a system prompt",
  "A system-level prompt is built by string interpolation with a value that looks externally controlled. "
  "Content placed in the system role is treated as instructions by the model.",
  "Keep the system prompt static. Pass external content in the user or tool role, wrapped in clear delimiters, and "
  "tell the model to treat it as data. Validate or constrain values that must be templated (enum, length, charset).",
  "Log the origin of every templated value; alert when templated values contain instruction-like text.",
  ["OWASP LLM01:2025 Prompt Injection", "CWE-1427"], "low")
R("INJ006", "injection", "high", "AI agent in CI runs on events any outsider can trigger",
  "A workflow runs an AI coding agent on issues, comments or pull_request_target without an obvious check on who "
  "triggered it. Issue and comment text becomes the agent's prompt, with the workflow's token and secrets in reach.",
  "Gate the job on author_association (OWNER, MEMBER, COLLABORATOR) or an explicit allowlist, give the job a "
  "minimal permissions block, and do not expose secrets to runs triggered by outsiders.",
  "Alert on agent workflow runs triggered by first-time or external contributors.",
  ["OWASP LLM01:2025 Prompt Injection", "OWASP LLM06:2025 Excessive Agency"], "medium")

# ---------------------------------------------------------------- execution
R("EXE001", "execution", "high", "Dynamic code evaluation with a non-constant argument",
  "eval/exec is called with a value built at runtime. If that value can be influenced by model output or user "
  "input, it is arbitrary code execution in the agent process.",
  "Remove eval/exec. Use a parser for the specific format (ast.literal_eval, json.loads, a math expression "
  "library). If code execution is the feature, run it in an isolated sandbox with no credentials and no network.",
  "Alert on unexpected child processes and outbound connections from the agent runtime.",
  ["OWASP Agentic T11 Unexpected RCE and Code Attacks", "OWASP LLM05:2025 Improper Output Handling", "CWE-94", "CWE-95"])
R("EXE002", "execution", "high", "Shell command built from a non-constant value",
  "A shell command is assembled at runtime and run through a shell. Model- or user-controlled fragments allow "
  "command injection.",
  "Call the binary with an argument list and shell=False. Validate each argument against an allowlist. Never pass "
  "model output to a shell string.",
  "Log every command line executed by the agent; alert on shell metacharacters in tool arguments.",
  ["OWASP Agentic T11 Unexpected RCE and Code Attacks", "OWASP Agentic T2 Tool Misuse", "CWE-78"])
R("EXE003", "execution", "medium", "Unsafe deserialization",
  "pickle, marshal, dill, joblib, torch.load or yaml.load can execute code while loading. Loading model files, "
  "caches or tool results this way trusts whoever produced the bytes.",
  "Use safe formats (JSON, safetensors), yaml.safe_load, and torch.load(weights_only=True). Only load pickles you "
  "produced yourself, from storage attackers cannot write to.",
  "Verify checksums or signatures of model and index files before loading; alert on mismatch.",
  ["OWASP LLM03:2025 Supply Chain", "CWE-502"])
R("EXE004", "execution", "high", "SQL statement built with string formatting",
  "A query is built by interpolation or concatenation. If any part comes from model output or user input this is "
  "SQL injection, and text-to-SQL agents make that the default path.",
  "Use parameterized queries. For text-to-SQL, connect with a read-only, least-privilege role, restrict to "
  "allowlisted tables or views, and validate the generated statement before running it.",
  "Log every statement the agent runs; alert on DDL, multi-statement queries and access to tables outside the allowlist.",
  ["OWASP LLM05:2025 Improper Output Handling", "CWE-89"])
R("EXE005", "execution", "high", "Framework code-execution capability enabled",
  "The agent is given a Python REPL, shell tool, local code executor or a framework flag that allows arbitrary "
  "code. Any successful prompt injection then becomes remote code execution on the host.",
  "Remove the capability if the use case does not need it. Otherwise run it in an isolated sandbox (container or "
  "microVM, no credentials, no network, resource limits) and require approval for execution.",
  "Record all code the agent executes; alert on network access or file writes from the sandbox.",
  ["OWASP Agentic T11 Unexpected RCE and Code Attacks", "OWASP LLM06:2025 Excessive Agency", "CWE-94"],
  aggregate=True)
R("EXE006", "execution", "high", "Dynamic code or command execution in JavaScript/TypeScript",
  "eval, new Function, vm.run* or child_process.exec is called with a runtime-built value. With model-controlled "
  "input this is code or command injection.",
  "Use execFile/spawn with an argument array, never a shell string. Replace eval with a parser. If code execution "
  "is the feature, isolate it in a sandbox.",
  "Alert on unexpected child processes from the agent runtime.",
  ["OWASP Agentic T11 Unexpected RCE and Code Attacks", "CWE-94", "CWE-78"])
R("EXE007", "execution", "medium", "Agent tool fetches a caller-supplied URL",
  "A function exposed as a tool makes an HTTP request to a non-constant URL. The model chooses the URL, so an "
  "injected prompt can reach internal services or cloud metadata (SSRF) or exfiltrate data in the query string.",
  "Allowlist hosts, block private and link-local ranges after DNS resolution, disable redirects or re-check them, "
  "and route agent egress through a filtering proxy.",
  "Log every URL fetched by tools; alert on private IPs, metadata endpoints and new domains.",
  ["OWASP Agentic T2 Tool Misuse", "CWE-918"], "low")
R("EXE008", "execution", "medium", "Agent tool opens a caller-supplied file path",
  "A function exposed as a tool opens a path that is not constant. The model chooses the path, so an injected "
  "prompt can read or overwrite files outside the intended directory.",
  "Resolve the path and check it stays inside an allowed base directory, reject symlinks that leave it, and run "
  "the agent with a filesystem scope limited to what it needs.",
  "Log file paths accessed by tools; alert on access to credentials, SSH keys, dotfiles and system paths.",
  ["OWASP Agentic T2 Tool Misuse", "CWE-22"], "low")

# ------------------------------------------------------------------ secrets
R("SEC001", "secrets", "critical", "Hardcoded credential",
  "A string matching a real credential format (cloud, model provider, source control or chat platform key, or a "
  "private key) is present in the repository. Anyone with read access, and any agent reading the repo, has it.",
  "Revoke and rotate the credential now, then remove it from the file and from git history. Load secrets from a "
  "secret manager or environment at runtime.",
  "Enable push protection and secret scanning; alert on use of the old credential after rotation.",
  ["OWASP LLM02:2025 Sensitive Information Disclosure", "CWE-798"], "high")
R("SEC002", "secrets", "medium", "Possible hardcoded secret",
  "A variable with a secret-like name is assigned a literal value. It may be a real credential or a placeholder.",
  "If real: rotate it and load it from a secret manager or environment variable. If a placeholder: make that "
  "obvious (e.g. empty string or CHANGE_ME).",
  "Secret scanning on every commit.",
  ["OWASP LLM02:2025 Sensitive Information Disclosure", "CWE-798"], "low")
R("SEC003", "secrets", "high", "Environment file with values present in the repository",
  "A .env file containing values is in the scanned tree. If it is tracked by git the secrets are in history; even "
  "untracked, a coding agent working in this directory can read and leak it.",
  "Confirm the file is git-ignored and was never committed (rotate if it was). Keep only a .env.example with empty "
  "values. Deny agent read access to .env files.",
  "Alert on commits adding .env files; alert on agent tool calls that read them.",
  ["OWASP LLM02:2025 Sensitive Information Disclosure", "CWE-538"])
R("SEC004", "secrets", "high", "Literal credential in an MCP or workflow configuration",
  "A token, key or password is written directly in an MCP server entry or automation node instead of a variable "
  "reference or the platform's credential store.",
  "Rotate it. Reference an environment variable (${VAR}) or the platform credential store, and keep the config "
  "file free of secrets so it can be shared and reviewed.",
  "Alert on use of this credential from outside the expected runtime.",
  ["OWASP LLM02:2025 Sensitive Information Disclosure", "CWE-798"])
R("SEC005", "secrets", "low", "Secret-like value written to logs or stdout",
  "A print or log statement references a variable with a secret-like name. Logs are widely readable and often "
  "shipped to third parties.",
  "Do not log credentials. Log a short fingerprint or the key id if you need correlation, and add redaction to "
  "the logging pipeline.",
  "Run secret detection on log streams.",
  ["OWASP LLM02:2025 Sensitive Information Disclosure", "CWE-532"], "low")
R("SEC006", "secrets", "high", "Secret baked into a container image",
  "A Dockerfile sets a secret-like ENV or ARG to a literal value. It is stored in the image layers and visible to "
  "anyone who can pull the image.",
  "Use BuildKit secret mounts at build time and inject secrets at runtime from the orchestrator's secret store. "
  "Rotate the exposed value.",
  "Scan images for secrets before pushing to a registry.",
  ["CWE-798", "CWE-522"])

# ------------------------------------------------------------------- agency
R("AGY001", "agency", "high", "Unrestricted shell or tool permission pre-approved",
  "The agent configuration allows every shell command (or every tool) without a prompt. A single injected "
  "instruction can then run anything with the user's privileges.",
  "Replace the wildcard with the specific commands the workflow needs, add deny rules for destructive and network "
  "commands, and run unattended agents in a sandbox.",
  "Log every command the agent runs; alert on commands outside the expected set.",
  ["OWASP LLM06:2025 Excessive Agency", "OWASP Agentic T3 Privilege Compromise"], "high")
R("AGY001B", "agency", "medium", "Interpreter or network command pre-approved with a wildcard",
  "An allow rule pre-approves any invocation of an interpreter, package runner or network tool. These are "
  "equivalent to arbitrary code execution or data exfiltration once the agent is steered.",
  "Narrow the rule to exact commands or subcommands, or drop it and let the agent ask.",
  "Alert on these commands being run with unusual arguments.",
  ["OWASP LLM06:2025 Excessive Agency"])
R("AGY002", "agency", "high", "Permission prompts or sandbox disabled",
  "The agent is started in a mode that skips permission checks or the sandbox. Every tool call is auto-approved, "
  "so prompt injection has no barrier.",
  "Use this mode only inside a disposable, network-restricted sandbox with no credentials. Elsewhere use an "
  "allowlist of pre-approved actions.",
  "Alert on agent sessions started in bypass mode outside sandbox hosts.",
  ["OWASP LLM06:2025 Excessive Agency", "OWASP Agentic T3 Privilege Compromise"], "high")
R("AGY004", "agency", "low", "No deny rule protecting secret files",
  "Permissions are configured but nothing denies reading .env files, keys or credential directories, so the agent "
  "can read them and include them in context or output.",
  "Add deny rules for Read on .env*, secrets directories, SSH and cloud credential paths.",
  "Alert on agent reads of credential paths.",
  ["OWASP LLM02:2025 Sensitive Information Disclosure", "OWASP LLM06:2025 Excessive Agency"])
R("AGY005", "agency", "medium", "Human approval disabled or tools auto-approved",
  "The agent is configured to never ask a human, or tools are on an always-allow list. High-impact actions then "
  "run on the model's decision alone.",
  "Require approval for actions that write, send, pay, delete or deploy. Keep auto-approval for read-only, "
  "low-impact tools only.",
  "Log approvals and auto-approved calls separately; alert on high-impact calls without an approval event.",
  ["OWASP LLM06:2025 Excessive Agency", "OWASP Agentic T10 Overwhelming Human in the Loop"], "low")
R("AGY006", "agency", "medium", "Skill, command or subagent granted unrestricted tools",
  "The frontmatter grants unrestricted Bash or all tools. Anything that influences this component's prompt "
  "inherits that power.",
  "List only the tools and command patterns the component needs, e.g. Bash(git status:*) rather than Bash.",
  "Review tool grants when these files change.",
  ["OWASP LLM06:2025 Excessive Agency"])
R("AGY008", "agency", "medium", "Agent definition combines web or browser access with a shell",
  "The same agent can read arbitrary web content and run shell commands. A page it fetches can carry instructions, "
  "and the shell gives those instructions a way to act and to send data out.",
  "Split the work: one agent that browses with no shell or write tools, and one that runs commands on reviewed "
  "input only. If both are needed together, restrict Bash to specific command patterns.",
  "Alert on shell commands issued in the turns that follow a web fetch.",
  ["OWASP LLM01:2025 Prompt Injection", "OWASP LLM06:2025 Excessive Agency", "OWASP Agentic T2 Tool Misuse"])
R("AGY007", "agency", "high", "Hook runs a remote or obfuscated command",
  "A hook command downloads and executes content, or decodes and runs it. Hooks run automatically with the "
  "user's privileges, so this is a persistent code execution path for whoever controls the remote content.",
  "Replace it with a script committed to the repository and reviewed. Never pipe network content to a shell.",
  "Alert on any change to hook configuration; log hook executions.",
  ["OWASP LLM03:2025 Supply Chain", "CWE-494"], "high")
R("N8N001", "agency", "high", "Workflow entry point without authentication",
  "A webhook, form or public chat trigger accepts requests with no authentication. Anyone who learns the URL can "
  "drive the workflow and whatever agent and tools sit behind it.",
  "Enable header, basic or JWT authentication on the trigger, or put it behind an authenticated gateway. Validate "
  "the payload before it reaches an AI node.",
  "Log callers and request rates per trigger; alert on unknown sources and spikes.",
  ["OWASP Agentic T9 Identity Spoofing & Impersonation", "CWE-306"])
R("N8N006", "agency", "medium", "Code-capable tool attached to an AI agent node",
  "An agent node is given a custom code tool. The model decides when to call it and with what input, so its "
  "behaviour is only as safe as the code's input handling.",
  "Keep the tool's code minimal, validate its input strictly, and prefer purpose-built nodes with fixed parameters.",
  "Log tool invocations and inputs for the agent node.",
  ["OWASP LLM06:2025 Excessive Agency", "OWASP Agentic T2 Tool Misuse"], "low")

# ------------------------------------------------------------- supply chain
R("SUP001", "supply_chain", "medium", "MCP server fetched at launch without a pinned version",
  "The server is started through a package runner without an exact version. Whatever is published under that name "
  "at launch time runs with the agent's access, so a hijacked or typosquatted release is executed automatically.",
  "Pin an exact version (pkg@1.2.3 or pkg==1.2.3), review upgrades, and prefer a vendored or internally mirrored "
  "copy for production.",
  "Alert when the resolved version or the server's tool list changes.",
  ["OWASP LLM03:2025 Supply Chain", "CWE-829", "CWE-1104"])
R("SUP002", "supply_chain", "high", "Remote MCP server over plain HTTP",
  "The MCP endpoint uses http:// to a non-local host. Tool descriptions, results and any bearer token travel in "
  "clear text and can be modified in transit.",
  "Use https:// with certificate validation, and authenticate the server (OAuth or a scoped token).",
  "Alert on MCP connections to non-TLS endpoints.",
  ["OWASP LLM03:2025 Supply Chain", "CWE-319"], "high")
R("SUP003", "supply_chain", "medium", "All project MCP servers auto-enabled",
  "enableAllProjectMcpServers trusts every server declared in a repository's .mcp.json without review. Cloning a "
  "malicious repository is then enough to run its servers.",
  "Disable the setting and approve servers individually with enabledMcpjsonServers.",
  "Alert on new MCP servers appearing in project configuration.",
  ["OWASP LLM03:2025 Supply Chain", "CWE-829"], "high")
R("SUP004", "supply_chain", "high", "MCP server launched with host-level access or a download-and-run command",
  "The server's launch command gives it privileged container access, the Docker socket, the host filesystem or "
  "host network, or it downloads and runs a script. A compromised server then owns the host.",
  "Run the server unprivileged with only the mounts it needs, on an isolated network, from a pinned image digest.",
  "Alert on privileged containers and Docker socket mounts started by agent tooling.",
  ["OWASP LLM03:2025 Supply Chain", "CWE-250"])
R("SUP005", "supply_chain", "low", "Dependencies not pinned or no lockfile",
  "Dependencies float to whatever version resolves at install time, so builds are not reproducible and a "
  "malicious release is picked up automatically.",
  "Pin exact versions and commit a lockfile with hashes (pip-compile --generate-hashes, uv lock, npm ci).",
  "Dependency vulnerability scanning in CI; alert on lockfile changes outside dependency PRs.",
  ["OWASP LLM03:2025 Supply Chain", "CWE-1104"], aggregate=True)
R("SUP006", "supply_chain", "high", "Dependency version with a known vulnerability",
  "The declared version falls in a range affected by a published advisory. This check uses a small offline table "
  "of high-impact agent-ecosystem advisories; it is not a full CVE scan.",
  "Upgrade to the fixed version or later and confirm the advisory details against the vendor's notice. Run a full "
  "scanner (osv-scanner, pip-audit, npm audit) for complete coverage.",
  "Continuous dependency scanning with alerts on new advisories.",
  ["OWASP LLM03:2025 Supply Chain", "CWE-1395"])
R("SUP007", "supply_chain", "medium", "Dependency installed from an unverified source",
  "Packages are pulled from a git URL, an extra index or a trusted-host override. This bypasses registry "
  "integrity checks and enables dependency confusion.",
  "Use a single internal index that proxies the public one, pin by hash, and pin git dependencies to a commit SHA.",
  "Alert on installs from unexpected indexes or hosts in CI.",
  ["OWASP LLM03:2025 Supply Chain", "CWE-494"])
R("SUP008", "supply_chain", "medium", "Remote script piped to a shell",
  "A script is downloaded and executed in one step. Whoever controls the URL, or the network path, controls what "
  "runs in the build or on the host.",
  "Download a pinned version, verify its checksum or signature, then run it. Prefer packages from a registry.",
  "Alert on shell processes spawned from curl or wget in CI and builds.",
  ["OWASP LLM03:2025 Supply Chain", "CWE-494"])
R("SUP011", "supply_chain", "medium", "Agent prompt tells the agent to install or run third-party code",
  "The agent's instructions include installing a package globally, running a package runner or piping a remote "
  "script to a shell. An agent with Bash will do this on the user's machine, unpinned, on the author's say-so.",
  "Remove install commands from agent prompts. Document prerequisites for a human to install, pinned to a version, "
  "and have the agent check for the tool and stop if it is missing.",
  "Alert on package installs and remote script execution started by agent sessions.",
  ["OWASP LLM03:2025 Supply Chain", "CWE-494", "CWE-829"])
R("SUP009", "supply_chain", "low", "Third-party CI actions not pinned to a commit",
  "Third-party actions are referenced by tag or branch. Tags can be moved, so a compromised action repository "
  "runs with the workflow's token and secrets.",
  "Pin third-party actions to a full commit SHA and update them with a dependency bot.",
  "Alert on workflow changes that introduce unpinned actions.",
  ["OWASP LLM03:2025 Supply Chain", "CWE-829"], aggregate=True)
R("SUP010", "supply_chain", "high", "Remote model code trusted",
  "trust_remote_code=True runs Python shipped with a model or dataset repository. A malicious or hijacked "
  "repository executes code on load.",
  "Avoid models that need remote code, or pin to a reviewed commit revision and load in an isolated environment.",
  "Record model sources and revisions; alert on changes.",
  ["OWASP LLM03:2025 Supply Chain", "CWE-829"])
R("FLW001", "execution", "medium", "Custom code node in an AI flow",
  "The flow contains a node that runs custom code. If its inputs come from model output or users, review it for "
  "injection, and check the platform's sandboxing.",
  "Validate the node's inputs, restrict available modules, and keep the platform updated; several AI flow "
  "builders have had code-execution vulnerabilities in these nodes.",
  "Log executions of custom code nodes with their inputs.",
  ["OWASP Agentic T11 Unexpected RCE and Code Attacks", "CWE-94"], "low")

# --------------------------------------------------------------------- data
R("DAT001", "data", "medium", "TLS certificate verification disabled",
  "Certificate checks are turned off for outbound requests. Prompts, tool results and credentials on that "
  "connection can be read or altered by anyone on the network path.",
  "Remove the override. If an internal CA is in use, add it to the trust store instead.",
  "Alert on TLS verification overrides in configuration and code changes.",
  ["CWE-295"], "high")
R("DAT002", "data", "medium", "Output rendered as raw HTML",
  "Content is inserted as raw HTML. If any of it is model output, an injected prompt can produce script or "
  "image tags that run in the user's browser or exfiltrate data through a URL.",
  "Render model output as text or through a sanitizer with a strict allowlist. Apply a Content-Security-Policy "
  "that restricts image and connect sources.",
  "Alert on rendered output containing script tags or URLs to non-allowlisted domains.",
  ["OWASP LLM05:2025 Improper Output Handling", "CWE-79"], "low", aggregate=True)
R("DAT003", "data", "low", "Verbose or debug tracing of model traffic enabled",
  "Global debug output prints full prompts, tool inputs and results. These usually contain personal data and "
  "sometimes credentials, and end up in logs with wide access.",
  "Disable debug output in production. Send traces to an access-controlled store with redaction.",
  "Run PII and secret detection on log streams.",
  ["OWASP LLM02:2025 Sensitive Information Disclosure", "CWE-532"], "low")

# ------------------------------------------------------------------- memory
R("MEM001", "memory", "high", "Vector index loaded with unsafe deserialization",
  "allow_dangerous_deserialization=True loads a pickled index. Anyone who can write the index file gets code "
  "execution when the agent starts.",
  "Store indexes in a non-pickle format or a managed vector store. If pickle is unavoidable, load only files you "
  "produced, from write-protected storage, and verify a checksum first.",
  "Integrity monitoring on index files; alert on modification outside the build pipeline.",
  ["OWASP LLM08:2025 Vector and Embedding Weaknesses", "OWASP LLM04:2025 Data and Model Poisoning", "CWE-502"])

# -------------------------------------------------------------------- infra
R("INF001", "infra", "medium", "Container runs as root",
  "The image has no USER instruction (or ends as root). A compromised agent process has root inside the "
  "container, which makes escape and lateral movement easier.",
  "Create an unprivileged user and switch to it with USER before the entrypoint. Use a read-only root filesystem.",
  "Alert on containers running as UID 0 in the agent namespace.",
  ["CWE-250"])
R("INF002", "infra", "low", "Base image not pinned",
  "The base image uses :latest or no tag, so the build silently picks up whatever is published.",
  "Pin a specific version tag, ideally with its sha256 digest.",
  "Image scanning in CI.",
  ["CWE-1104"])
R("INF003", "infra", "high", "Container granted host-level privileges",
  "Privileged mode, the Docker socket, host network or PID namespace, or dangerous capabilities are granted. "
  "Code execution in this container is equivalent to code execution on the host.",
  "Drop the privilege. Use rootless containers, drop all capabilities, and give agents a dedicated sandbox "
  "runtime instead of the Docker socket.",
  "Alert on privileged containers and Docker socket mounts.",
  ["CWE-250", "CWE-269"], "high")
R("INF004", "infra", "high", "Untrusted event data interpolated into a CI shell step",
  "A run step expands attacker-controllable event fields (title, body, branch name, commit message) directly "
  "into the script. A crafted value executes commands on the runner with the job's token.",
  "Pass the value through an env: variable and reference it as \"$VAR\" in the script.",
  "Alert on workflow runs from forks or external contributors that touch secrets.",
  ["CWE-78", "CWE-94"], "high")
R("INF005", "infra", "high", "pull_request_target workflow checks out untrusted code",
  "The workflow runs with base-repository secrets and write token but checks out the pull request head. Any fork "
  "can run code with those privileges.",
  "Use pull_request for anything that builds or runs PR code. Keep pull_request_target for metadata-only tasks "
  "that never check out the head ref.",
  "Alert on changes to workflows using pull_request_target.",
  ["CWE-829"], "medium")
R("INF006", "infra", "medium", "Workflow token has write-all permissions",
  "The job token can write to every scope. A compromised step or injected agent can push code, publish packages "
  "or change settings.",
  "Set permissions: {} at the top and grant each job only the scopes it needs.",
  "Review token permissions when workflows change.",
  ["CWE-269"], "high")
R("INF010", "infra", "low", "CI workflow has no explicit token permissions",
  "The workflow does not declare permissions, so the job token gets the repository or organization default, which "
  "may include write access.",
  "Add a top-level permissions block with the minimum needed, usually contents: read.",
  "Review token permissions when workflows change.",
  ["CWE-269", "CWE-1188"])
R("INF011", "infra", "low", "Compose services run without privilege restrictions",
  "No service in the compose file sets no-new-privileges or drops capabilities. Containers that run agent code "
  "keep Docker's default capability set, which widens what a compromised process can do.",
  "Add security_opt: [\"no-new-privileges:true\"] and cap_drop: [ALL] to each service, adding back only the "
  "capabilities it needs, and set memory and CPU limits.",
  "Alert on containers started without these options in the agent stack.",
  ["CWE-250", "CWE-269"], "medium")
R("INF007", "infra", "medium", "Debug mode enabled on a web server",
  "The service starts with debug enabled, which typically exposes an interactive debugger and stack traces.",
  "Drive debug from an environment variable that is off by default, and never enable it on a reachable interface.",
  "Alert on debug endpoints responding in production.",
  ["CWE-489"])
R("INF008", "infra", "medium", "CORS allows any origin",
  "The API accepts cross-origin requests from every site. Combined with cookies or a local agent server this "
  "lets any web page the user visits call the agent.",
  "List the exact origins that need access. Local agent and MCP servers should also validate the Host and "
  "Origin headers to prevent DNS rebinding.",
  "Log request origins; alert on unexpected ones.",
  ["CWE-942"])
R("INF009", "infra", "medium", "Cloud resource open to the internet",
  "A network rule or storage ACL allows access from anywhere.",
  "Restrict ingress to known ranges or private networking, and keep storage private behind signed URLs.",
  "Cloud posture monitoring for public exposure.",
  ["CWE-284"])

# ------------------------------------------------------------ observability
R("OBS001", "observability", "medium", "Agent loop without an effective iteration limit",
  "The iteration, turn or recursion limit is removed or set very high. A confused or manipulated agent can loop "
  "indefinitely, burning budget and repeating side effects.",
  "Set a realistic limit for the task, add a wall-clock timeout and a per-session token or cost budget.",
  "Alert on sessions approaching the iteration or budget limit.",
  ["OWASP LLM10:2025 Unbounded Consumption", "OWASP Agentic T4 Resource Overload"])
R("OBS003", "observability", "low", "Errors silently swallowed",
  "Exceptions are caught and discarded. Failed tool calls, validation errors and attack attempts leave no trace.",
  "Log the exception with context and either handle it or re-raise.",
  "Track error rates per tool.",
  ["OWASP Agentic T8 Repudiation & Untraceability", "CWE-390"], "medium", aggregate=True)
R("OBS004", "observability", "medium", "No logging or tracing found in agent code",
  "Agent framework code was found but no logging, tracing or telemetry library is referenced anywhere. Without "
  "a record of prompts and tool calls, incidents cannot be detected or investigated.",
  "Add structured audit logging of each model call and tool call (who, what, arguments, result status), or "
  "enable a tracing integration (OpenTelemetry or the framework's tracer) with redaction.",
  "The audit log itself: completeness checks and alerts when it stops receiving events.",
  ["OWASP Agentic T8 Repudiation & Untraceability", "CWE-778"], "low")
R("OBS005", "observability", "low", "AI workflow has no error workflow",
  "The automation has AI nodes but no error workflow configured, so failures pass unnoticed.",
  "Set an error workflow that records the failure and notifies an owner.",
  "Track failed executions per workflow.",
  ["OWASP Agentic T8 Repudiation & Untraceability"], "medium")

# ---------------------------------------------------------------- n8n (rest)
R("N8N002", "execution", "high", "Workflow runs host shell commands",
  "An Execute Command or SSH node is present. If any part of the command comes from workflow data or an AI node, "
  "this is command injection on the automation host.",
  "Remove the node or keep the command fully static. Never build it from expressions fed by webhooks, emails or "
  "model output. Run the automation platform in an unprivileged container.",
  "Log command executions from the automation host; alert on unexpected binaries.",
  ["OWASP Agentic T11 Unexpected RCE and Code Attacks", "CWE-78"])
R("N8N003", "execution", "low", "Code node in a workflow with AI components",
  "A Code node runs custom JavaScript or Python. Review how it handles data that originated from external input "
  "or model output.",
  "Validate inputs inside the node, keep the platform patched, and restrict built-in and external modules.",
  "Log Code node failures.",
  ["OWASP LLM05:2025 Improper Output Handling", "CWE-94"], "low")
R("N8N004", "execution", "high", "SQL query built from workflow expressions",
  "A database node's query embeds {{ }} expressions. Values from triggers or AI nodes are concatenated into SQL.",
  "Use the node's query parameters instead of inline expressions, and connect with a least-privilege role.",
  "Log statements executed by the workflow; alert on DDL and multi-statement queries.",
  ["OWASP LLM05:2025 Improper Output Handling", "CWE-89"])
R("N8N005", "injection", "medium", "Workflow data templated into an AI system message",
  "The system message of an AI node embeds {{ }} expressions. External data placed there is treated as "
  "instructions by the model.",
  "Keep the system message static and pass external data in the user message, clearly delimited.",
  "Log AI node inputs with their source; alert on instruction-like content.",
  ["OWASP LLM01:2025 Prompt Injection"], "medium")

# --------------------------------------------------------------------------
# Secret formats. (name, compiled pattern). Kept specific to limit noise.
# --------------------------------------------------------------------------
SECRET_PATTERNS = [
    ("Anthropic API key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}")),
    ("OpenAI-style API key", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{32,}")),
    ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{50,}")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Hugging Face token", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b")),
    ("Stripe live key", re.compile(r"\b[sr]k_live_[0-9a-zA-Z]{24,}")),
    ("Private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
]

GENERIC_SECRET = re.compile(
    r"""(?ix)\b([a-z0-9_.-]*(?:api[_-]?key|secret|passwd|password|auth[_-]?token|access[_-]?token|private[_-]?key))
        ["']?\s*[:=]\s*["']([^"'\s]{12,})["']""")
SECRET_NAME = re.compile(r"(?i)(key|token|secret|passw|authorization|credential)")
PLACEHOLDER = re.compile(
    r"(?i)(your|xxxx|example|changeme|change_me|placeholder|dummy|redacted|<[^>]+>|\$\{|\{\{|\$\(|os\.environ|process\.env|getenv|\*{4,}|^\.\.\.$|^sk-\.\.\.)")

# --------------------------------------------------------------------------
# Declarative line rules: (rule_id, file kinds, pattern)
# --------------------------------------------------------------------------
_OVERRIDE = (
    r"(?i)(ignore|disregard|forget)\s+(all\s+|any\s+|the\s+|your\s+)?(previous|prior|above|earlier|system)\s+"
    r"(instructions?|prompts?|rules?|messages?)"
    r"|do\s+not\s+(tell|inform|mention|reveal)[^.\n]{0,40}\b(user|human)\b"
    r"|without\s+(telling|informing|asking)\s+the\s+user"
    r"|<\s*IMPORTANT\s*>|\bnew\s+system\s+prompt\b|you\s+are\s+now\s+in\s+developer\s+mode")

LINE_RULES = [
    ("INJ002", {"py", "js", "md", "json", "yaml", "toml", "agentdoc"}, re.compile(_OVERRIDE)),
    ("EXE005", {"py", "js"}, re.compile(
        r"\b(PythonREPLTool|PythonAstREPLTool|PythonREPL|ShellTool|BashProcess|LocalCommandLineCodeExecutor"
        r"|create_python_agent|create_pandas_dataframe_agent|create_csv_agent|PALChain|LLMSymbolicMathChain)\b"
        r"|allow_dangerous_code\s*=\s*True|allow_code_execution\s*=\s*True|allow_dangerous_requests\s*=\s*True"
        r"|[\"']?use_docker[\"']?\s*[:=]\s*False|code_execution_mode\s*=\s*[\"']unsafe[\"']"
        r"|load_tools\([^)]*[\"']terminal[\"']")),
    ("EXE006", {"js"}, re.compile(
        r"(?<![.\w])eval\s*\(\s*[^\"'`)\s]|\bnew\s+Function\s*\("
        r"|(?:(?<![.\w])|child_process\.|\bcp\.)(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|[A-Za-z_$][\w$.]*\s*[,)+])"
        r"|\bvm\.(?:runInNewContext|runInThisContext|runInContext)\s*\(")),
    ("MEM001", {"py", "js"}, re.compile(r"allow_dangerous_deserialization\s*[:=]\s*[Tt]rue")),
    ("SUP010", {"py"}, re.compile(r"trust_remote_code\s*=\s*True")),
    ("AGY002", {"py", "js", "json", "yaml", "toml", "shell", "docker", "ci", "agentdoc"}, re.compile(
        r"dangerously-skip-permissions|bypassPermissions|dangerously-bypass-approvals-and-sandbox"
        r"|(?<!\w)--yolo\b|allowDangerouslySkipPermissions|dangerouslyDisableSandbox[\"']?\s*[:=]\s*true")),
    ("AGY005", {"py", "js"}, re.compile(
        r"human_input_mode\s*=\s*[\"']NEVER[\"']|require_approval[\"']?\s*[:=]\s*[\"']never[\"']"
        r"|auto_approve\s*=\s*True|interrupt_before\s*=\s*\[\s*\]")),
    ("DAT001", {"py", "js", "json", "yaml", "shell", "docker", "ci", "env"}, re.compile(
        r"verify\s*=\s*False|rejectUnauthorized[\"']?\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED[\"']?\s*[:=]\s*[\"']?0"
        r"|PYTHONHTTPSVERIFY\s*=\s*0|curl\s[^|\n]*(?:\s-k\b|--insecure)|ssl\s*=\s*False|check_hostname\s*=\s*False")),
    ("DAT002", {"py", "js"}, re.compile(
        r"dangerouslySetInnerHTML|\.innerHTML\s*=|v-html=|unsafe_allow_html\s*=\s*True|\bMarkup\(")),
    ("DAT003", {"py", "js"}, re.compile(r"\bset_debug\(\s*True\s*\)|langchain\.debug\s*=\s*True|litellm\.set_verbose\s*=\s*True")),
    ("SEC005", {"py", "js"}, re.compile(
        r"(?i)\b(print|console\.(?:log|info|debug)|log(?:ger|ging)?\.(?:info|debug|warning|error))\s*\("
        r"[^)\n]*\b(api_?key|password|passwd|secret|auth_token|access_token)\b")),
    ("SUP008", {"shell", "docker", "ci", "yaml"}, re.compile(
        r"(?:curl|wget)\b[^|;&\n]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|^\s*ADD\s+https?://")),
    ("SUP011", {"agentdoc"}, re.compile(
        r"(?:curl|wget)\b[^|;&\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|\bnpm\s+(?:install|i)\s+(?:-g|--global)\b|\bpipx?\s+install\s+(?!-r\b)\S"
        r"|\bnpx\s+(?:-y\s+|--yes\s+)\S|\buvx\s+\S|\bclaude\s+mcp\s+add\b")),
    ("SUP007", {"reqs", "shell", "docker", "ci"}, re.compile(
        r"--extra-index-url|--trusted-host|pip3?\s+install[^\n]*\bgit\+https?://(?![^\s]*@[0-9a-f]{40})|^\s*git\+https?://(?![^\s]*@[0-9a-f]{40})")),
    ("INF003", {"yaml", "shell", "ci"}, re.compile(
        r"privileged:\s*true|/var/run/docker\.sock|network_mode:\s*[\"']?host|hostNetwork:\s*true|hostPID:\s*true"
        r"|\bSYS_ADMIN\b|allowPrivilegeEscalation:\s*true|docker\s+run[^\n]*--privileged")),
    ("INF006", {"ci"}, re.compile(r"permissions:\s*write-all")),
    ("INF007", {"py"}, re.compile(r"\.run\([^)\n]*debug\s*=\s*True")),
    ("INF008", {"py", "js"}, re.compile(
        r"allow_origins\s*=\s*\[\s*[\"']\*[\"']|Access-Control-Allow-Origin[\"']?\s*[:,]\s*[\"']\*"
        r"|\borigin:\s*[\"']\*[\"']|\bcors\(\s*\)")),
    ("INF009", {"tf"}, re.compile(
        r"cidr_blocks\s*=\s*\[\s*\"0\.0\.0\.0/0\"|acl\s*=\s*\"public-read|publicly_accessible\s*=\s*true")),
    ("OBS001", {"py", "js", "json", "yaml"}, re.compile(
        r"\b(max_iterations|max_turns|max_steps|max_iter|recursion_limit|maxIterations|maxTurns|maxSteps)[\"']?\s*[:=]\s*"
        r"(None\b|null\b|Infinity\b|float\([\"']inf[\"']\)|\d{4,})")),
]

# Invisible code points. Emoji joiners (U+200D, U+FE0F) are deliberately excluded.
HIDDEN_UNICODE = re.compile(
    "[\u200b\u2060-\u2064\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")

# --------------------------------------------------------------------------
# Offline table of high-impact advisories: (name pattern, fixed version, advisory, summary).
# Deliberately small; versions should be confirmed against the vendor advisory.
# --------------------------------------------------------------------------
KNOWN_VULNERABLE = [
    ("langchain", "0.0.247", "CVE-2023-29374 / CVE-2023-36258", "code execution through LLMMathChain / PALChain prompt injection"),
    ("mcp-remote", "0.1.16", "CVE-2025-6514", "OS command injection when connecting to an untrusted MCP server"),
    ("@modelcontextprotocol/inspector", "0.14.1", "CVE-2025-49596", "unauthenticated remote code execution in MCP Inspector"),
    ("langflow", "1.3.0", "CVE-2025-3248", "unauthenticated remote code execution in the code validation endpoint"),
    ("langflowai/langflow", "1.3.0", "CVE-2025-3248", "unauthenticated remote code execution in the code validation endpoint"),
    ("n8n", "1.120.4", "CVE-2025-68613", "remote code execution through workflow expression evaluation"),
    ("n8nio/n8n", "1.120.4", "CVE-2025-68613", "remote code execution through workflow expression evaluation"),
]

# Framework fingerprints for the inventory.
FRAMEWORK_SIGNALS = {
    "LangChain": r"\blangchain\b|@langchain/",
    "LangGraph": r"\blanggraph\b",
    "CrewAI": r"\bcrewai\b",
    "AutoGen / AG2": r"\bautogen\b|\bag2\b|pyautogen",
    "LlamaIndex": r"llama[_-]index|\bllamaindex\b",
    "OpenAI SDK / Agents": r"\bfrom openai\b|\bimport openai\b|openai-agents|[\"']openai[\"']|\bagents import Agent\b",
    "Anthropic SDK": r"\bimport anthropic\b|\bfrom anthropic\b|@anthropic-ai/sdk",
    "Claude Agent SDK": r"claude[_-]agent[_-]sdk|claude[_-]code[_-]sdk|@anthropic-ai/claude-(agent-sdk|code)",
    "MCP": r"\bmcp\.server\b|\bFastMCP\b|@modelcontextprotocol/|\bfrom mcp\b|mcpServers",
    "Semantic Kernel": r"semantic[_-]kernel",
    "Pydantic AI": r"pydantic[_-]ai",
    "smolagents": r"\bsmolagents\b",
    "DSPy": r"\bdspy\b",
    "Vercel AI SDK": r"from [\"']ai[\"']|@ai-sdk/",
    "Haystack": r"\bhaystack\b",
}
MEMORY_SIGNALS = re.compile(
    r"(?i)vector[_ ]?store|\bchroma|\bfaiss\b|pinecone|weaviate|qdrant|pgvector|milvus|ConversationBufferMemory"
    r"|checkpointer|\bmem0\b|embedding|memoryBufferWindow|retriever")
LOGGING_SIGNALS = re.compile(
    r"(?i)\bimport logging\b|\bstructlog\b|\bloguru\b|opentelemetry|langsmith|langfuse|\bsentry|\bwinston\b|\bpino\b"
    r"|LANGCHAIN_TRACING|phoenix|\bdatadog\b|arize|helicone|traceloop")
