#!/usr/bin/env python3
"""Static scanner for agent workflows. Read-only, standard library only.

It never imports, installs or executes anything from the target tree: files
are read as text and parsed (ast / json) only.

    python3 scan.py <target-dir> --out scan.json [--exclude GLOB ...]
"""
import argparse
import ast
import datetime
import fnmatch
import hashlib
import json
import os
import re
import sys
from pathlib import PurePosixPath

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rules import (FRAMEWORK_SIGNALS, GENERIC_SECRET, HIDDEN_UNICODE, KNOWN_VULNERABLE, LINE_RULES,  # noqa: E402
                   LOGGING_SIGNALS, MEMORY_SIGNALS, PLACEHOLDER, RULES, SECRET_NAME, SECRET_PATTERNS, SECTORS)

VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", "dist", "build", ".next", "target",
             "vendor", "site-packages", ".tox", ".mypy_cache", ".pytest_cache", ".terraform", "coverage", ".idea"}
LOCKFILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb", "poetry.lock",
             "uv.lock", "pipfile.lock", "cargo.lock", "composer.lock", "go.sum"}
JS_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
AGENT_DOCS = {"skill.md", "agents.md", "claude.md", "gemini.md", ".cursorrules", ".windsurfrules",
              "copilot-instructions.md", ".clinerules"}
MAX_BYTES = 1_000_000
MAX_LINE = 4000
UNTRUSTED_HINT = re.compile(
    r"(?i)(user|query|question|input|message|request|document|doc|email|body|content|text|page|result|payload|comment|issue|ticket|html|transcript)")
SYSTEM_KW = {"system", "system_prompt", "system_message", "instructions", "system_instruction", "developer"}
SEV_UP = {"low": "medium", "medium": "high", "high": "critical", "critical": "critical"}
BROAD_ALLOW = re.compile(r"^(\*|Bash|Bash\(\s*(\*|\*\*|\*:\*|:\*)\s*\)|mcp__\*)$")
RISKY_ALLOW = re.compile(
    r"^Bash\(\s*(curl|wget|nc|ncat|ssh|scp|rm|sudo|python3?|node|deno|bun|bash|sh|zsh|eval|npx|uvx|pip3?|npm|docker|kubectl|env)\b[^)]*\*\s*\)$")
AI_ACTION = re.compile(
    r"(?i)claude-code-(base-)?action|openai/codex-action|run-gemini-cli|gemini-cli|aider|copilot-cli|\bclaude\s+(-p|--print)\b|\bcodex\s+exec\b")
WEB_TOOL = re.compile(r"(?i)^(WebFetch|WebSearch)\b|browser|chrome|playwright|puppeteer|computer-use|fetch")
COLLAPSE_AT = 8
OUTSIDER_TRIGGER = re.compile(r"\b(issue_comment|issues|pull_request_target|discussion(_comment)?|pull_request_review(_comment)?)\b")
ACTOR_GATE = re.compile(r"author_association|github\.actor\s*==|allowed_(users|bots|non_write_users)|github\.triggering_actor\s*==|permission-level|getCollaboratorPermissionLevel")
GH_INJECT = re.compile(
    r"\$\{\{\s*(github\.event\.(issue|pull_request|comment|review|discussion|head_commit|commits|pages|workflow_run)"
    r"[\w.\[\]*]*\.(title|body|message|name|email|ref|label|default_branch|head_branch)|github\.head_ref)\b")


def dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return dotted(node.func)
    return ""


def is_const(node):
    return isinstance(node, ast.Constant)


def is_interpolated(node):
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return not (is_const(node.left) and is_const(node.right))
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return True
    return False


def names_in(node):
    out = []
    for n in ast.walk(node):
        if isinstance(n, ast.Name):
            out.append(n.id)
        elif isinstance(n, ast.Attribute):
            out.append(n.attr)
        elif isinstance(n, ast.Constant) and isinstance(n.value, str) and isinstance(node, ast.Call):
            out.extend(re.findall(r"\{(\w+)", n.value))
    return out


def vtuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", v)[:4])


def mask(text):
    """Redact credential-looking substrings so the report never repeats a secret."""
    for _, pat in SECRET_PATTERNS:
        text = pat.sub(lambda m: m.group(0)[:6] + "…[redacted]", text)

    def _generic(m):
        val = m.group(2)
        return m.group(0).replace(val, val[:3] + "…[redacted]") if not PLACEHOLDER.search(val) else m.group(0)
    return GENERIC_SECRET.sub(_generic, text)


class Scanner:
    def __init__(self, root, excludes):
        self.root = os.path.abspath(root)
        self.excludes = excludes
        self.findings = []
        self.agg = {}
        self.seen = set()
        self.by_kind = {}
        self.files_scanned = 0
        self.frameworks = set()
        self.artefacts = {k: [] for k in ("mcp_configs", "claude_settings", "automation_workflows", "agent_docs",
                                           "dockerfiles", "ci_workflows", "dependency_manifests", "iac", "env_files",
                                           "plugin_manifests")}
        self.tool_files = set()
        self.prompt_files = set()
        self.memory_signal = []
        self.logging_signal = False
        self.code_files = 0

    # ------------------------------------------------------------ plumbing
    def add(self, rule_id, rel, line, evidence, severity=None, detail=None, title=None):
        rule = RULES[rule_id]
        evidence = mask((evidence or "").strip())[:240]
        if rule["aggregate"]:
            slot = self.agg.setdefault((rule_id, rel), {"lines": [], "evidence": evidence, "detail": detail})
            if line not in slot["lines"]:
                slot["lines"].append(line)
            return
        key = (rule_id, rel, line)
        if key in self.seen:
            return
        self.seen.add(key)
        self._emit(rule_id, rel, line, evidence, severity, detail, title)

    def _emit(self, rule_id, rel, line, evidence, severity=None, detail=None, title=None):
        rule = RULES[rule_id]
        fid = "CB-" + hashlib.sha1(f"{rule_id}|{rel}|{line}".encode()).hexdigest()[:6]
        desc = rule["description"] + (f" {detail}" if detail else "")
        self.findings.append({
            "id": fid, "rule_id": rule_id, "sector": rule["sector"], "severity": severity or rule["severity"],
            "confidence": rule["confidence"], "title": title or rule["title"], "file": rel, "line": line,
            "evidence": evidence, "description": desc, "fix": rule["fix"], "monitor": rule["monitor"],
            "references": rule["references"], "source": "scanner",
        })

    def classify(self, rel):
        p = PurePosixPath(rel)
        name, suf = p.name.lower(), p.suffix.lower()
        kinds = set()
        if suf == ".py":
            kinds.add("py")
        elif suf in JS_EXT:
            kinds.add("js")
        elif suf in (".md", ".mdx", ".txt", ".prompt", ".j2", ".jinja", ".tmpl", ".mdc"):
            kinds.add("md")
        elif suf == ".json":
            kinds.add("json")
        elif suf in (".yml", ".yaml"):
            kinds.add("yaml")
        elif suf == ".toml":
            kinds.add("toml")
        elif suf in (".sh", ".bash", ".zsh") or name in ("makefile", "justfile"):
            kinds.add("shell")
        elif suf in (".tf", ".tfvars"):
            kinds.add("tf")
        if name.startswith("dockerfile") or suf == ".dockerfile" or name == "containerfile":
            kinds.add("docker")
        if "yaml" in kinds and (".github/workflows/" in rel or name in (".gitlab-ci.yml", "azure-pipelines.yml", "bitbucket-pipelines.yml") or ".circleci/" in rel):
            kinds.add("ci")
        if (name == ".env" or name.startswith(".env.")) and not re.search(r"example|sample|template|dist", name):
            kinds.add("env")
        slashed = "/" + rel.lower()
        if name in AGENT_DOCS or any(d in slashed for d in ("/.claude/agents/", "/.claude/commands/", "/.cursor/rules/", "/.claude/skills/")) and "md" in kinds:
            kinds |= {"agentdoc", "md"}
        if re.match(r"requirements.*\.txt$", name) or name in ("constraints.txt",):
            kinds.add("reqs")
        return kinds

    def excluded(self, rel):
        return any(fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(rel, g.rstrip("/") + "/*") for g in self.excludes)

    def walk(self):
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for fn in sorted(filenames):
                full = os.path.join(dirpath, fn)
                rel = os.path.relpath(full, self.root).replace(os.sep, "/")
                if self.excluded(rel) or fn.lower() in LOCKFILES or os.path.islink(full):
                    continue
                kinds = self.classify(rel)
                if not kinds:
                    continue
                try:
                    if os.path.getsize(full) > MAX_BYTES:
                        continue
                    with open(full, "rb") as fh:
                        raw = fh.read()
                except OSError:
                    continue
                if b"\x00" in raw:
                    continue
                self.scan_file(rel, raw.decode("utf-8", errors="replace"), kinds)

    # --------------------------------------------------------- per file
    def scan_file(self, rel, text, kinds):
        self.files_scanned += 1
        for k in kinds:
            self.by_kind[k] = self.by_kind.get(k, 0) + 1
        lines = text.splitlines()
        if "md" in kinds and "agentdoc" not in kinds and lines and lines[0].strip() == "---":
            # Subagents, skills and commands are recognised by their frontmatter wherever they live.
            head = []
            for ln in lines[1:40]:
                if ln.strip() == "---":
                    break
                head.append(ln)
            keys = {m.group(1).lower() for m in (re.match(r"([A-Za-z-]+)\s*:", h) for h in head) if m}
            if "description" in keys and keys & {"name", "tools", "allowed-tools", "argument-hint", "model"}:
                kinds = kinds | {"agentdoc"}
                self.by_kind["agentdoc"] = self.by_kind.get("agentdoc", 0) + 1
        if PurePosixPath(rel).name.lower() in ("plugin.json", "marketplace.json") and ".claude-plugin/" in rel:
            self.artefacts["plugin_manifests"].append(rel)
        self.line_pass(rel, lines, kinds)
        if kinds & {"py", "js"}:
            self.code_files += 1
            for name, pat in FRAMEWORK_SIGNALS.items():
                if re.search(pat, text):
                    self.frameworks.add(name)
            if LOGGING_SIGNALS.search(text):
                self.logging_signal = True
            if MEMORY_SIGNALS.search(text) and len(self.memory_signal) < 20:
                self.memory_signal.append(rel)
            if re.search(r"(?i)system_prompt|SYSTEM_PROMPT|role[\"']?\s*:\s*[\"']system", text):
                self.prompt_files.add(rel)
            if re.search(r"@\w*\.?tool\b|\.tool\(|\bStructuredTool\b|\bBaseTool\b|tools\s*[:=]\s*\[|server\.tool\(|input_schema|inputSchema", text):
                self.tool_files.add(rel)
        if "py" in kinds:
            self.scan_python(rel, text, lines)
        if "json" in kinds:
            self.scan_json(rel, text)
        if "docker" in kinds:
            self.artefacts["dockerfiles"].append(rel)
            self.scan_dockerfile(rel, lines)
        if "ci" in kinds:
            self.artefacts["ci_workflows"].append(rel)
            self.scan_ci(rel, text, lines)
        if "env" in kinds:
            self.artefacts["env_files"].append(rel)
            self.scan_env(rel, lines)
        if "tf" in kinds or ("yaml" in kinds and re.search(r"(?m)^(apiVersion|services):", text)):
            self.artefacts["iac"].append(rel)
            if re.search(r"(?m)^services:", text) and re.search(r"(?m)^\s+image:", text) \
                    and not re.search(r"no-new-privileges|cap_drop", text):
                self.add("INF011", rel, self.find_line(text, "services:"), "no security_opt or cap_drop on any service")
        if "agentdoc" in kinds:
            self.artefacts["agent_docs"].append(rel)
            self.scan_frontmatter(rel, lines)
        if "yaml" in kinds and re.search(r"(?m)^\s*workflow:", text) and re.search(r"(?m)^\s*type:\s*code\s*$", text):
            self.artefacts["automation_workflows"].append(rel)
            for i, ln in enumerate(lines, 1):
                if re.match(r"\s*type:\s*code\s*$", ln):
                    self.add("FLW001", rel, i, ln)
        name = PurePosixPath(rel).name.lower()
        if "reqs" in kinds or name in ("package.json", "pyproject.toml", "pipfile", "setup.py", "setup.cfg"):
            self.artefacts["dependency_manifests"].append(rel)
            self.scan_deps(rel, text, lines, name)
        if kinds & {"docker", "yaml", "reqs"} or name in ("package.json", "pyproject.toml"):
            self.known_vulnerable(rel, lines)

    def line_pass(self, rel, lines, kinds):
        hidden = {}
        for i, ln in enumerate(lines, 1):
            if len(ln) > MAX_LINE:
                continue
            for name, pat in SECRET_PATTERNS:
                if pat.search(ln):
                    self.add("SEC001", rel, i, ln, title=f"Hardcoded credential ({name})")
                    break
            else:
                m = GENERIC_SECRET.search(ln)
                if m and not PLACEHOLDER.search(m.group(2)) and not PLACEHOLDER.search(ln[m.end():m.end() + 1] or "x") \
                        and "env" not in kinds and len(set(m.group(2))) > 5:
                    self.add("SEC002", rel, i, ln)
            # A commented-out line in a script or config is not live; secrets above are still checked.
            is_comment = bool(kinds & {"shell", "docker", "yaml", "toml"}) and ln.lstrip().startswith("#")
            for rule_id, rule_kinds, pat in LINE_RULES:
                if not is_comment and kinds & rule_kinds and pat.search(ln):
                    self.add(rule_id, rel, i, ln)
            for m in HIDDEN_UNICODE.finditer(ln):
                cp = ord(m.group(0))
                cls = "tag" if cp >= 0xE0000 else "bidi" if 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069 else "zero-width"
                hidden.setdefault(cls, {"lines": [], "cps": set()})
                if i not in hidden[cls]["lines"]:
                    hidden[cls]["lines"].append(i)
                hidden[cls]["cps"].add(f"U+{cp:04X}")
        for cls, info in hidden.items():
            cps = ", ".join(sorted(info["cps"])[:8])
            shown = ", ".join(map(str, info["lines"][:12]))
            self._emit("INJ001", rel, info["lines"][0], f"{cls} characters: {cps}",
                       severity="high" if cls != "zero-width" else "medium",
                       detail=f"Class: {cls}. Lines: {shown}{' …' if len(info['lines']) > 12 else ''}.",
                       title=f"Hidden Unicode ({cls} characters) in agent-readable text")

    # ----------------------------------------------------------- python
    def scan_python(self, rel, text, lines):
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError):
            return
        scanner = self

        def ev(node):
            i = getattr(node, "lineno", 1)
            return i, lines[i - 1] if 0 < i <= len(lines) else ""

        class V(ast.NodeVisitor):
            tool_depth = 0

            def visit_FunctionDef(self, node):
                is_tool = any("tool" in dotted(d).lower() for d in node.decorator_list)
                if is_tool:
                    scanner.tool_files.add(rel)
                self.tool_depth += is_tool
                self.generic_visit(node)
                self.tool_depth -= is_tool
            visit_AsyncFunctionDef = visit_FunctionDef

            def flag(self, rule_id, node, bump=False, detail=None):
                i, line = ev(node)
                sev = RULES[rule_id]["severity"]
                if bump and self.tool_depth:
                    sev = SEV_UP[sev]
                    detail = "This call is inside a function exposed to the model as a tool, so its arguments are model-controlled."
                scanner.add(rule_id, rel, i, line, severity=sev, detail=detail)

            def visit_Call(self, node):
                name = dotted(node.func)
                a0 = node.args[0] if node.args else None
                kw = {k.arg: k.value for k in node.keywords if k.arg}
                if name in ("eval", "exec") and a0 is not None and not is_const(a0):
                    self.flag("EXE001", node, bump=True)
                elif name.startswith("subprocess.") and a0 is not None and not is_const(a0) \
                        and is_const(kw.get("shell")) and kw["shell"].value is True:
                    self.flag("EXE002", node, bump=True)
                elif name in ("os.system", "os.popen", "commands.getoutput", "subprocess.getoutput") \
                        and a0 is not None and not is_const(a0):
                    self.flag("EXE002", node, bump=True)
                elif re.search(r"(^|\.)(pickle|cPickle|dill|marshal|cloudpickle)\.loads?$|(^|\.)joblib\.load$", name):
                    self.flag("EXE003", node)
                elif name == "yaml.load" and "safe" not in dotted(kw.get("Loader") or (node.args[1] if len(node.args) > 1 else ast.Constant(None))).lower():
                    self.flag("EXE003", node)
                elif name == "torch.load" and not (is_const(kw.get("weights_only")) and kw["weights_only"].value is True):
                    self.flag("EXE003", node)
                elif name.split(".")[-1] in ("execute", "executemany", "executescript", "raw", "read_sql", "read_sql_query") \
                        and a0 is not None and is_interpolated(a0):
                    self.flag("EXE004", node, bump=True)
                elif self.tool_depth and a0 is not None and not is_const(a0) and (
                        re.match(r"(requests|httpx|aiohttp)\.(get|post|put|patch|delete|request|head)$", name)
                        or name.endswith("urlopen") or re.search(r"(session|client)\.(get|post|put|request)$", name)):
                    self.flag("EXE007", node)
                elif self.tool_depth and name == "open" and a0 is not None and not is_const(a0):
                    self.flag("EXE008", node)
                for k, v in kw.items():
                    if k in SYSTEM_KW and is_interpolated(v) and any(UNTRUSTED_HINT.search(n) for n in names_in(v)):
                        self.flag("INJ003", v)
                self.generic_visit(node)

            def visit_Dict(self, node):
                pairs = {k.value: v for k, v in zip(node.keys, node.values) if is_const(k) and isinstance(k.value, str)}
                role, content = pairs.get("role"), pairs.get("content")
                if is_const(role) and role.value in ("system", "developer") and content is not None \
                        and is_interpolated(content) and any(UNTRUSTED_HINT.search(n) for n in names_in(content)):
                    self.flag("INJ003", content)
                self.generic_visit(node)

            def visit_ExceptHandler(self, node):
                broad = node.type is None or dotted(node.type) in ("Exception", "BaseException")
                if broad and len(node.body) == 1 and isinstance(node.body[0], (ast.Pass, ast.Continue)):
                    self.flag("OBS003", node)
                self.generic_visit(node)

        try:
            V().visit(tree)
        except RecursionError:
            pass

    # ------------------------------------------------------------- json
    @staticmethod
    def find_line(text, needle, start=0):
        idx = text.find(needle, start)
        return text.count("\n", 0, idx) + 1 if idx >= 0 else 1

    def scan_json(self, rel, text):
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            return
        if not isinstance(data, dict):
            return
        name = PurePosixPath(rel).name.lower()
        servers = data.get("mcpServers")
        if servers is None and name in ("mcp.json", ".mcp.json"):
            servers = data.get("servers")
        if isinstance(servers, dict):
            self.artefacts["mcp_configs"].append(rel)
            for sname, cfg in servers.items():
                if isinstance(cfg, dict):
                    self.scan_mcp_server(rel, text, str(sname), cfg)
        if "/.claude/" in "/" + rel or name.startswith("settings") and (
                "permissions" in data or "hooks" in data or "enableAllProjectMcpServers" in data):
            if any(k in data for k in ("permissions", "hooks", "enableAllProjectMcpServers", "mcpServers", "env")):
                self.artefacts["claude_settings"].append(rel)
                self.scan_claude_settings(rel, text, data)
        nodes = data.get("nodes")
        if isinstance(nodes, list) and nodes and all(isinstance(n, dict) for n in nodes):
            if any(isinstance(n.get("type"), str) and "parameters" in n for n in nodes):
                self.artefacts["automation_workflows"].append(rel)
                self.scan_n8n(rel, text, data, nodes)
            elif any(isinstance(n.get("data"), dict) and "inputParams" in n["data"] for n in nodes):
                self.artefacts["automation_workflows"].append(rel)
                for n in nodes:
                    nm = str(n["data"].get("name", "")) if isinstance(n.get("data"), dict) else ""
                    if re.search(r"(?i)customFunction|customTool|codeInterpreter|ifElseFunction|customMCP|executeFlow", nm):
                        self.add("FLW001", rel, self.find_line(text, f'"{nm}"'), f"Flowise node: {nm}")
        elif isinstance(data.get("flow"), list) and any(isinstance(m, dict) and "module" in m for m in data["flow"]):
            self.artefacts["automation_workflows"].append(rel)

    def scan_mcp_server(self, rel, text, sname, cfg):
        line = self.find_line(text, f'"{sname}"')
        cmd = str(cfg.get("command", ""))
        args = [str(a) for a in cfg.get("args", [])] if isinstance(cfg.get("args"), list) else []
        full = " ".join([cmd] + args)
        base = os.path.basename(cmd)
        runner = base in ("npx", "bunx", "pnpx", "uvx") or (base in ("npm", "pnpm", "yarn", "bun", "pipx", "uv") and args[:1] and args[0] in ("dlx", "exec", "run", "x", "tool"))
        if runner:
            skip_next, pkg = False, None
            for a in args:
                if skip_next:
                    skip_next = False
                    continue
                if a in ("--from", "-p", "--package", "--with", "--python"):
                    skip_next = a in ("--with", "--python")
                    continue
                if a.startswith("-") or a in ("dlx", "exec", "run", "x", "tool"):
                    continue
                pkg = a
                break
            if pkg and not re.match(r"^(\.|/|~|[A-Za-z]:\\)", pkg):
                pinned = re.search(r"(?<!^)@v?\d+\.\d+|==\d", pkg) and not pkg.endswith("@latest")
                if not pinned:
                    self.add("SUP001", rel, line, f"{sname}: {full}", detail=f"Server \"{sname}\" runs package \"{pkg}\".")
        for key in ("url", "serverUrl", "httpUrl"):
            url = cfg.get(key)
            if isinstance(url, str) and url.startswith("http://") and not re.match(r"http://(localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0|host\.docker\.internal)([:/]|$)", url):
                self.add("SUP002", rel, line, f"{sname}: {url}")
        if re.search(r"--privileged|docker\.sock|-v\s+/:/|--(net|network)[= ]host|--pid[= ]host", full) or \
                (base in ("sh", "bash", "zsh") and re.search(r"curl|wget", full)):
            self.add("SUP004", rel, line, f"{sname}: {full}")
        for section in ("env", "headers"):
            block = cfg.get(section)
            if isinstance(block, dict):
                for k, v in block.items():
                    if isinstance(v, str) and SECRET_NAME.search(k) and len(v) >= 8 and not PLACEHOLDER.search(v):
                        self.add("SEC004", rel, self.find_line(text, f'"{k}"', text.find(f'"{sname}"')),
                                 f"{sname}.{section}.{k} = {v[:3]}…[redacted]")
        for key in ("alwaysAllow", "autoApprove"):
            if isinstance(cfg.get(key), list) and cfg[key]:
                self.add("AGY005", rel, line, f"{sname}: {key} = {json.dumps(cfg[key])[:160]}")
        if cfg.get("trust") is True:
            self.add("AGY005", rel, line, f"{sname}: trust = true")

    def scan_claude_settings(self, rel, text, data):
        perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
        allow = [a for a in perms.get("allow", []) if isinstance(a, str)] if isinstance(perms.get("allow"), list) else []
        for entry in allow:
            line = self.find_line(text, json.dumps(entry))
            if BROAD_ALLOW.match(entry.strip()):
                self.add("AGY001", rel, line, f"permissions.allow: {entry}")
            elif RISKY_ALLOW.match(entry.strip()):
                self.add("AGY001B", rel, line, f"permissions.allow: {entry}")
        deny = json.dumps(perms.get("deny", []))
        if allow and not re.search(r"\.env|secret|credential|\.ssh|\.aws", deny):
            self.add("AGY004", rel, self.find_line(text, '"permissions"'), "permissions.deny has no rule for secret files")
        if data.get("enableAllProjectMcpServers") is True:
            self.add("SUP003", rel, self.find_line(text, "enableAllProjectMcpServers"), "enableAllProjectMcpServers: true")

        def hooks(node):
            if isinstance(node, dict):
                for k, v in node.items():
                    if k == "command" and isinstance(v, str):
                        yield v
                    else:
                        yield from hooks(v)
            elif isinstance(node, list):
                for v in node:
                    yield from hooks(v)
        for cmd in hooks(data.get("hooks", {})):
            if re.search(r"(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba|z)?sh|base64\s+(-d|--decode)[^|]*\|\s*(ba|z)?sh|\bnc\s+-e|/dev/tcp/|\beval\s+\"?\$\(", cmd):
                self.add("AGY007", rel, self.find_line(text, json.dumps(cmd)[1:20]), cmd)

    def scan_n8n(self, rel, text, data, nodes):
        has_ai = False
        for n in nodes:
            t = str(n.get("type", ""))
            tl = t.lower()
            params = n.get("parameters") if isinstance(n.get("parameters"), dict) else {}
            blob = json.dumps(params)
            nname = str(n.get("name", t))
            line = self.find_line(text, json.dumps(nname))
            where = f"node \"{nname}\" ({t})"
            if "langchain" in tl or "openai" in tl or "anthropic" in tl:
                has_ai = True
            if tl.endswith((".webhook", ".formtrigger")) and str(params.get("authentication", "none")) == "none":
                self.add("N8N001", rel, line, f"{where}: authentication = none")
            elif tl.endswith(".chattrigger") and params.get("public") is True and \
                    str(params.get("authentication", "none")) == "none":
                self.add("N8N001", rel, line, f"{where}: public chat, authentication = none")
            if tl.endswith((".executecommand", ".ssh")):
                dyn = "{{" in blob
                self.add("N8N002", rel, line, f"{where}: {str(params.get('command', ''))[:140]}",
                         severity="critical" if dyn else "high",
                         detail="The command embeds workflow expressions." if dyn else None)
            elif tl.endswith((".code", ".function", ".functionitem")):
                self.add("N8N003", rel, line, where)
            elif tl.endswith(".toolcode"):
                self.add("N8N006", rel, line, where)
            if re.search(r"\.(postgres|mysql|microsoftsql|snowflake|mariadb|oracledb|clickhouse|questdb|timescaledb|cratedb)$", tl):
                q = str(params.get("query", ""))
                if "{{" in q:
                    self.add("N8N004", rel, line, f"{where}: {q[:160]}")
            if "langchain" in tl:
                for key, val in self.walk_items(params):
                    if "system" in key.lower() and isinstance(val, str) and "{{" in val:
                        self.add("N8N005", rel, line, f"{where}: {key} = {val[:140]}")
            if '"allowUnauthorizedCerts": true' in blob:
                self.add("DAT001", rel, line, f"{where}: allowUnauthorizedCerts = true")
            for key, val in self.walk_items(params):
                if isinstance(val, str) and SECRET_NAME.search(key) and len(val) >= 12 and "{{" not in val \
                        and not val.startswith("=") and not PLACEHOLDER.search(val) and " " not in val.strip()[7:]:
                    self.add("SEC004", rel, line, f"{where}: {key} = {val[:3]}…[redacted]")
            self.header_pairs(rel, line, where, params)
        settings = data.get("settings") if isinstance(data.get("settings"), dict) else {}
        if has_ai and not settings.get("errorWorkflow"):
            self.add("OBS005", rel, 1, "settings.errorWorkflow is not set")

    def walk_items(self, node, prefix=""):
        if isinstance(node, dict):
            for k, v in node.items():
                if isinstance(v, (dict, list)):
                    yield from self.walk_items(v, k)
                else:
                    yield k, v
        elif isinstance(node, list):
            for v in node:
                yield from self.walk_items(v, prefix)

    def header_pairs(self, rel, line, where, node):
        if isinstance(node, dict):
            n, v = node.get("name"), node.get("value")
            if isinstance(n, str) and isinstance(v, str) and re.search(r"(?i)authorization|api[-_]?key|token", n) \
                    and len(v) >= 12 and "{{" not in v and not PLACEHOLDER.search(v):
                self.add("SEC004", rel, line, f"{where}: header {n} = {v[:8]}…[redacted]")
            for val in node.values():
                self.header_pairs(rel, line, where, val)
        elif isinstance(node, list):
            for val in node:
                self.header_pairs(rel, line, where, val)

    # --------------------------------------------------------- other kinds
    def scan_frontmatter(self, rel, lines):
        if not lines or lines[0].strip() != "---":
            return
        for i, ln in enumerate(lines[1:60], 2):
            if ln.strip() == "---":
                break
            m = re.match(r"\s*(allowed-tools|tools)\s*:\s*(.+)", ln)
            if m:
                items = [x.strip().strip("\"'[]") for x in re.split(r",(?![^(]*\))", m.group(2))]
                if any(BROAD_ALLOW.match(x) for x in items if x):
                    self.add("AGY006", rel, i, ln)
                has_shell = any(re.match(r"Bash\b", x) for x in items)
                if has_shell and any(WEB_TOOL.search(x) for x in items):
                    self.add("AGY008", rel, i, ln)

    def scan_dockerfile(self, rel, lines):
        last_user, last_from, aliases = None, 1, set()
        for i, ln in enumerate(lines, 1):
            s = ln.strip()
            m = re.match(r"(?i)FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", s)
            if m:
                image, last_from, last_user = m.group(1), i, None
                if m.group(2):
                    aliases.add(m.group(2).lower())
                if image.lower() not in aliases and image.lower() != "scratch" and "$" not in image and "@sha256:" not in image:
                    if ":" not in image.split("/")[-1] or image.endswith(":latest"):
                        self.add("INF002", rel, i, s)
            m = re.match(r"(?i)USER\s+(\S+)", s)
            if m:
                last_user = m.group(1)
            m = re.match(r"(?i)(ENV|ARG)\s+(\w+)[=\s]+[\"']?([^\"'\s]+)", s)
            if m and SECRET_NAME.search(m.group(2)) and len(m.group(3)) >= 8 and not PLACEHOLDER.search(m.group(3)) \
                    and not re.search(r"(?i)_(file|path|url|name|id)$", m.group(2)):
                self.add("SEC006", rel, i, f"{m.group(1)} {m.group(2)}={m.group(3)[:3]}…[redacted]")
        if lines and (last_user is None or last_user.split(":")[0] in ("root", "0")):
            self.add("INF001", rel, last_from, "No USER instruction" if last_user is None else f"USER {last_user}")

    def scan_ci(self, rel, text, lines):
        run_indent = None
        for i, ln in enumerate(lines, 1):
            indent = len(ln) - len(ln.lstrip())
            m = re.match(r"\s*(?:-\s*)?run:\s*(.*)", ln)
            if m:
                run_indent = len(ln) - len(ln.lstrip(" -"))
                if GH_INJECT.search(m.group(1)):
                    self.add("INF004", rel, i, ln)
                continue
            if run_indent is not None:
                if ln.strip() and indent <= run_indent:
                    run_indent = None
                elif GH_INJECT.search(ln):
                    self.add("INF004", rel, i, ln)
            m = re.search(r"uses:\s*([\w.-]+)/([\w./-]+)@([\w.\-/]+)", ln)
            if m and m.group(1).lower() not in ("actions", "github") and not re.fullmatch(r"[0-9a-f]{40}", m.group(3)):
                self.add("SUP009", rel, i, ln)
        if "pull_request_target" in text:
            m = re.search(r"ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.(sha|ref)|refs/pull/", text)
            if m:
                self.add("INF005", rel, text.count("\n", 0, m.start()) + 1, lines[text.count("\n", 0, m.start())])
        if not re.search(r"(?m)^\s*permissions:", text) and ".github/workflows/" in rel:
            self.add("INF010", rel, 1, "no permissions: block")
        on_block = re.search(r"(?ms)^[\"']?on[\"']?:(.*?)(?=^\S)", text + "\nEOF")
        triggers = on_block.group(1) if on_block else ""
        inline = re.search(r"(?m)^[\"']?on[\"']?:\s*(\[.*\]|\w+)\s*$", text)
        triggers += inline.group(1) if inline else ""
        ai = AI_ACTION.search(text)
        if ai and OUTSIDER_TRIGGER.search(triggers) and not ACTOR_GATE.search(text):
            ln = text.count("\n", 0, ai.start())
            self.add("INJ006", rel, ln + 1, lines[ln])

    def scan_env(self, rel, lines):
        hits = []
        for i, ln in enumerate(lines, 1):
            m = re.match(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*[\"']?([^\"'#\s]+)", ln)
            if m and SECRET_NAME.search(m.group(1)) and len(m.group(2)) >= 8 and not PLACEHOLDER.search(m.group(2)):
                hits.append((i, m.group(1)))
        if hits:
            names = ", ".join(n for _, n in hits[:8])
            self.add("SEC003", rel, hits[0][0], f"Variables with values: {names}")

    def scan_deps(self, rel, text, lines, name):
        if "reqs" in self.classify(rel):
            for i, ln in enumerate(lines, 1):
                s = ln.split("#")[0].strip()
                if s and not s.startswith(("-", "git+", "http")) and "==" not in s and " @ " not in s:
                    self.add("SUP005", rel, i, s, detail="Unpinned requirement lines.")
        elif name == "package.json":
            try:
                data = json.loads(text)
            except ValueError:
                return
            for section in ("dependencies", "devDependencies", "optionalDependencies"):
                deps = data.get(section) if isinstance(data, dict) else None
                if isinstance(deps, dict):
                    for pkg, ver in deps.items():
                        if isinstance(ver, str) and (ver in ("*", "latest", "") or ver.startswith(("git", "http", "github:"))):
                            self.add("SUP005", rel, self.find_line(text, f'"{pkg}"'), f"{pkg}: {ver}",
                                     detail="Dependencies resolved to a floating or remote version.")
            folder = os.path.dirname(os.path.join(self.root, rel))
            if isinstance(data, dict) and data.get("dependencies") and not any(
                    os.path.exists(os.path.join(folder, lf)) for lf in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb", "npm-shrinkwrap.json")):
                self.add("SUP005", rel, 1, "No lockfile next to package.json", detail="No lockfile is committed.")

    def known_vulnerable(self, rel, lines):
        for i, ln in enumerate(lines, 1):
            if len(ln) > 400:
                continue
            for pkg, fixed, advisory, summary in KNOWN_VULNERABLE:
                m = re.search(r"(?<![\w/@.-])" + re.escape(pkg) + r"(?![\w/-])(?:\[[^\]]*\])?[\"']?\s*[:=]?\s*[\"']?\s*(==|~=|\^|~|=)?\s*v?(\d+\.\d+(?:\.\d+)*)", ln)
                if m and vtuple(m.group(2)) < vtuple(fixed):
                    self.add("SUP006", rel, i, ln, title=f"{pkg} {m.group(2)} is affected by {advisory}",
                             detail=f"{pkg} {m.group(2)}: {summary} ({advisory}). Fixed in {fixed}.")

    # ------------------------------------------------------------ finish
    def collapse(self):
        """Merge a rule that fires in many places into one finding with a location list."""
        groups = {}
        for f in self.findings:
            groups.setdefault((f["rule_id"], f["title"], f["severity"]), []).append(f)
        out = []
        for (rule_id, title, sev), items in groups.items():
            if len(items) <= COLLAPSE_AT:
                out.extend(items)
                continue
            files = sorted({f["file"] for f in items})
            first = dict(items[0])
            first["id"] = "CB-" + hashlib.sha1(f"{rule_id}|{title}|{sev}|collapsed".encode()).hexdigest()[:6]
            first["locations"] = [f"{f['file']}:{f['line']}" if f["line"] else f["file"] for f in items]
            first["description"] = RULES[rule_id]["description"] + f" Found at {len(items)} locations in {len(files)} file(s)."
            first["evidence"] = f"e.g. {items[0]['file']}: {items[0]['evidence']}"[:240]
            first["file"], first["line"] = (f"{len(files)} files" if len(files) > 1 else files[0]), 0
            out.append(first)
        self.findings = out

    def finish(self):
        for (rule_id, rel), slot in sorted(self.agg.items()):
            ls = sorted(slot["lines"])
            shown = ", ".join(map(str, ls[:15])) + (" …" if len(ls) > 15 else "")
            detail = (slot["detail"] + " " if slot["detail"] else "") + f"{len(ls)} occurrence(s) at line(s) {shown}."
            self._emit(rule_id, rel, ls[0], slot["evidence"], detail=detail)
        if self.frameworks and self.code_files and not self.logging_signal:
            self._emit("OBS004", "(repository)", 0, "Frameworks: " + ", ".join(sorted(self.frameworks)))
        self.collapse()
        order = {s: i for i, s in enumerate(["critical", "high", "medium", "low", "info"])}
        self.findings.sort(key=lambda f: (order[f["severity"]], f["sector"], f["file"], f["line"]))
        art = {k: sorted(set(v)) for k, v in self.artefacts.items()}
        has_any = self.files_scanned > 0
        sectors = {}
        for sid in SECTORS:
            applicable, signal = has_any, "agent artefacts present"
            if sid == "supply_chain":
                applicable = bool(art["mcp_configs"] or art["dependency_manifests"] or art["ci_workflows"])
                signal = "MCP configuration, dependency manifests or CI workflows" if applicable else "no MCP config or dependency manifest found"
            elif sid == "infra":
                applicable = bool(art["dockerfiles"] or art["ci_workflows"] or art["iac"])
                signal = "Dockerfiles, CI workflows or IaC" if applicable else "no container, CI or IaC files found"
            elif sid == "memory":
                applicable = bool(self.memory_signal) or any(f["sector"] == "memory" for f in self.findings)
                signal = "memory or retrieval code detected" if applicable else "no memory, RAG or vector store usage detected"
            if any(f["sector"] == sid for f in self.findings):
                applicable = True
            sectors[sid] = {"name": SECTORS[sid]["name"], "applicable": applicable, "signal": signal}
        return {
            "tool": "agent-security-audit", "version": VERSION,
            "generated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "target": os.path.basename(self.root.rstrip(os.sep)) or self.root,
            "stats": {"files_scanned": self.files_scanned, "by_kind": dict(sorted(self.by_kind.items())),
                      "rules": len(RULES)},
            "inventory": {
                "frameworks": sorted(self.frameworks), "artefacts": art,
                "review_targets": {
                    "tool_definitions": sorted(self.tool_files)[:60],
                    "prompt_construction": sorted(self.prompt_files)[:60],
                    "memory_and_retrieval": sorted(set(self.memory_signal))[:20],
                },
            },
            "sectors": sectors, "findings": self.findings,
        }


def main():
    ap = argparse.ArgumentParser(description="Static security scanner for agent workflows (read-only).")
    ap.add_argument("target", help="directory to audit")
    ap.add_argument("--out", default="scan.json", help="where to write the JSON result")
    ap.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                    help="path glob relative to the target to skip (repeatable)")
    args = ap.parse_args()
    if not os.path.isdir(args.target):
        sys.exit(f"error: {args.target} is not a directory")
    sc = Scanner(args.target, args.exclude)
    sc.walk()
    result = sc.finish()
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2, ensure_ascii=False)
    counts = {}
    for f in result["findings"]:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    summary = ", ".join(f"{counts[s]} {s}" for s in ("critical", "high", "medium", "low", "info") if s in counts) or "none"
    print(f"Scanned {result['stats']['files_scanned']} files. Findings: {summary}. Written to {args.out}")
    print("Frameworks: " + (", ".join(result["inventory"]["frameworks"]) or "none detected"))


if __name__ == "__main__":
    main()
