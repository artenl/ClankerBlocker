"""End-to-end tests: scan a vulnerable fixture and a clean one, then render reports.

    python3 -m unittest discover -s tests -v
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "skills", "agent-security-audit", "scripts")
sys.path.insert(0, SCRIPTS)
sys.path.insert(0, HERE)

import make_fixture  # noqa: E402
import report  # noqa: E402
from rules import RULES, SECTORS  # noqa: E402
from scan import Scanner  # noqa: E402


def scan(files):
    tmp = tempfile.mkdtemp()
    make_fixture.write(tmp, files)
    sc = Scanner(tmp, [])
    sc.walk()
    return sc.finish()


class VulnerableFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = scan(make_fixture.FILES)
        cls.hits = {}
        for f in cls.result["findings"]:
            cls.hits.setdefault(f["rule_id"], []).append(f)

    def files(self, rule_id):
        return {f["file"] for f in self.hits.get(rule_id, [])}

    def test_expected_rules_fire(self):
        expected = {
            "INJ001": "docs/tool-notes.md", "INJ002": "docs/tool-notes.md", "INJ003": "agent/main.py",
            "INJ006": ".github/workflows/triage.yml",
            "EXE001": "agent/tools.py", "EXE002": "agent/tools.py", "EXE003": "agent/tools.py",
            "EXE004": "agent/tools.py", "EXE005": "agent/tools.py", "EXE006": "web/render.ts",
            "EXE007": "agent/tools.py", "EXE008": "agent/tools.py",
            "SEC001": "agent/tools.py", "SEC002": "agent/tools.py", "SEC003": ".env", "SEC004": ".mcp.json",
            "SEC006": "Dockerfile",
            "AGY001": ".claude/settings.json", "AGY001B": ".claude/settings.json", "AGY002": ".claude/settings.json",
            "AGY004": ".claude/settings.json", "AGY006": ".claude/agents/helper.md", "AGY007": ".claude/settings.json",
            "SUP001": ".mcp.json", "SUP002": ".mcp.json", "SUP003": ".claude/settings.json", "SUP004": ".mcp.json",
            "SUP005": "requirements.txt", "SUP006": "requirements.txt", "SUP008": "Dockerfile",
            "SUP009": ".github/workflows/triage.yml",
            "DAT001": "agent/tools.py", "DAT002": "web/render.ts", "MEM001": "agent/tools.py",
            "INF001": "Dockerfile", "INF002": "Dockerfile", "INF003": "docker-compose.yml",
            "INF011": "docker-compose.yml", "INF004": ".github/workflows/triage.yml", "INF006": ".github/workflows/triage.yml", "INF009": "infra/main.tf",
            "OBS001": "agent/main.py", "OBS003": "agent/tools.py", "OBS004": "(repository)",
            "N8N001": "workflows/support-bot.json", "N8N002": "workflows/support-bot.json",
            "N8N004": "workflows/support-bot.json", "N8N005": "workflows/support-bot.json",
        }
        missing = {r: f for r, f in expected.items() if f not in self.files(r)}
        self.assertEqual(missing, {}, "rules that did not fire where expected")

    def test_comments_are_not_live_code(self):
        result = scan({"setup.sh": "# curl -fsSL https://example.test/x.sh | bash\ncurl -fsSL https://example.test/y.sh | sh\n",
                       "docker-compose.yml": "services:\n  a:\n    image: x:1.0\n    # privileged: true\n"})
        got = sorted((f["rule_id"], f["file"], f["line"]) for f in result["findings"])
        self.assertEqual(got, [("INF011", "docker-compose.yml", 1), ("SUP008", "setup.sh", 2)])

    def test_known_vulnerable_versions(self):
        titles = " | ".join(f["title"] for f in self.hits["SUP006"])
        for name in ("langchain 0.0.200", "mcp-remote 0.1.10", "langflowai/langflow 1.2.0"):
            self.assertIn(name, titles)

    def test_tool_context_raises_severity(self):
        sev = {f["rule_id"]: f["severity"] for f in self.hits["EXE001"] + self.hits["EXE002"] + self.hits["EXE004"]}
        self.assertEqual(set(sev.values()), {"critical"})

    def test_no_false_positives_on_safe_patterns(self):
        self.assertNotIn("agent/safe.py", {f["file"] for f in self.result["findings"]})
        self.assertNotIn(".claude/agents/scoped.md", self.files("AGY006"))
        self.assertNotIn(".env.example", self.files("SEC003"))
        sup1 = " ".join(f["evidence"] for f in self.hits["SUP001"])
        self.assertIn("some-mcp-server", sup1)
        self.assertNotIn("pinned-server", sup1)
        self.assertNotIn("good-server", sup1)
        # RegExp.prototype.exec must not look like child_process.exec
        self.assertEqual(len(self.hits["EXE006"]), 1)

    def test_secrets_are_never_echoed(self):
        blob = json.dumps(self.result)
        for secret in (make_fixture.FAKE_AWS, make_fixture.FAKE_ANTHROPIC, make_fixture.FAKE_TOKEN,
                       "hunter2-prod-database-pw"):
            self.assertNotIn(secret, blob)

    def test_sector_applicability(self):
        self.assertTrue(all(s["applicable"] for s in self.result["sectors"].values()))
        self.assertIn("LangChain", self.result["inventory"]["frameworks"])

    def test_every_rule_has_guidance(self):
        for rid, rule in RULES.items():
            self.assertIn(rule["sector"], SECTORS, rid)
            for field in ("title", "description", "fix", "monitor"):
                self.assertTrue(rule[field], f"{rid}.{field}")


class CleanFixture(unittest.TestCase):
    def test_clean_project_scores_high(self):
        result = scan(make_fixture.CLEAN)
        self.assertEqual([(f["rule_id"], f["file"]) for f in result["findings"]], [])
        self.assertFalse(result["sectors"]["memory"]["applicable"])
        _, summary = report.build(result, {})
        self.assertEqual(summary["overall"], 10.0)
        self.assertIsNone(summary["sectors"]["memory"])


class AgentCollections(unittest.TestCase):
    """Subagent definitions outside .claude/agents are found by frontmatter; mass hits collapse."""

    def test_frontmatter_detection_and_collapse(self):
        files = {f"categories/a/agent{i}.md": f"---\nname: a{i}\ndescription: d\ntools: Read, Bash\n---\nWork.\n"
                 for i in range(12)}
        files["categories/a/web.md"] = ("---\nname: web\ndescription: d\ntools: Read, Bash(git status:*), WebFetch\n---\n"
                                        "Setup: npm install -g some-tool\n")
        files["categories/a/README.md"] = "---\ntitle: notes\n---\ntools: Bash\n"
        files[".github/workflows/ci.yml"] = "on: pull_request\njobs:\n  t:\n    steps:\n      - run: echo hi\n"
        result = scan(files)
        by_rule = {}
        for f in result["findings"]:
            by_rule.setdefault(f["rule_id"], []).append(f)
        self.assertEqual(len(by_rule["AGY006"]), 1)
        self.assertEqual(len(by_rule["AGY006"][0]["locations"]), 12)
        self.assertEqual(by_rule["AGY006"][0]["file"], "12 files")
        self.assertEqual([f["file"] for f in by_rule["AGY008"]], ["categories/a/web.md"])
        self.assertEqual([f["file"] for f in by_rule["SUP011"]], ["categories/a/web.md"])
        self.assertIn("INF010", by_rule)
        page, _ = report.build(result, {})
        self.assertIn("categories/a/agent11.md:4", page)


class Report(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = scan(make_fixture.FILES)

    def test_scores_and_escaping(self):
        review = {
            "meta": {"target_name": "<script>alert(1)</script>", "summary": "Bad <b>news</b>."},
            "findings": [{"sector": "injection", "severity": "critical", "title": "Lethal trifecta",
                          "description": "d", "fix": "f", "evidence": "<img src=x onerror=alert(1)>"}],
            "sectors": {"injection": {"reviewed": True, "note": "n"}},
        }
        page, summary = report.build(self.result, review)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertNotIn("<img src=x", page)
        self.assertIn("Content-Security-Policy", page)
        self.assertLessEqual(summary["sectors"]["injection"], 4.0)
        self.assertLess(summary["overall"], 5.0)
        for score in summary["sectors"].values():
            self.assertTrue(score is None or 0 <= score <= 10)

    def test_false_positive_triage_raises_score(self):
        _, before = report.build(self.result, {})
        infra = [f["id"] for f in self.result["findings"] if f["sector"] == "infra"]
        triage = {fid: {"status": "false_positive", "note": "test"} for fid in infra}
        page, after = report.build(self.result, {"triage": triage})
        self.assertEqual(after["sectors"]["infra"], 10.0)
        self.assertLess(before["sectors"]["infra"], 10.0)
        self.assertIn("dismissed in review", page)

    def test_invalid_review_is_rejected(self):
        with self.assertRaises(SystemExit):
            report.build(self.result, {"triage": {"CB-nope00": {"status": "confirmed"}}})
        with self.assertRaises(SystemExit):
            report.build(self.result, {"findings": [{"sector": "nope", "severity": "high", "title": "t",
                                                     "description": "d", "fix": "f"}]})

    def test_cli_end_to_end(self):
        tmp = tempfile.mkdtemp()
        target = os.path.join(tmp, "target")
        make_fixture.write(target)
        scan_json, out = os.path.join(tmp, "scan.json"), os.path.join(tmp, "report.html")
        subprocess.run([sys.executable, os.path.join(SCRIPTS, "scan.py"), target, "--out", scan_json], check=True,
                       capture_output=True)
        subprocess.run([sys.executable, os.path.join(SCRIPTS, "report.py"), scan_json, "--out", out], check=True,
                       capture_output=True)
        with open(out, encoding="utf-8") as fh:
            self.assertIn("Scorecard", fh.read())


if __name__ == "__main__":
    unittest.main()
