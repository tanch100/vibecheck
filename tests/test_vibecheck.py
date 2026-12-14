import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

from vibecheck.cli import main
from vibecheck.scanner import scan

HERE = os.path.dirname(__file__)
DEMO = os.path.join(HERE, "..", "examples", "vibe-app")


def make_project(files):
    d = tempfile.mkdtemp()
    for rel, content in files.items():
        p = os.path.join(d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(content)
    return d


def rules_found(files):
    files.setdefault(".gitignore", ".env\nnode_modules\n")
    return [f.rule for f in scan(make_project(files)).findings]


class Positives(unittest.TestCase):
    def test_demo_app_catches_everything(self):
        found = {f.rule for f in scan(DEMO).findings}
        expected = {"secret-anthropic", "secret-openai", "secret-generic", "sql-injection",
                    "shell-injection", "unsafe-deserialize", "ai-truncation", "debug-mode",
                    "no-gitignore", "env-not-ignored", "missing-dependency", "cors-wildcard",
                    "ai-placeholder-key", "xss-html", "eval"}
        self.assertEqual(expected - found, set())

    def test_secrets(self):
        cases = {
            'k = "AKIAIOSFODNN7EXAMPLQ"': "secret-aws",
            'k = "ghp_' + "a" * 36 + '"': "secret-github",
            'k = "sk_live_' + "a" * 24 + '"': "secret-stripe",
            'k = "xoxb-123456789012-abc"': "secret-slack",
            "-----BEGIN RSA PRIVATE KEY-----": "secret-private-key",
            'k = "AIza' + "b" * 35 + '"': "secret-google",
        }
        for line, rule in cases.items():
            with self.subTest(rule=rule):
                self.assertIn(rule, rules_found({"a.py": line}))

    def test_secret_is_masked(self):
        d = make_project({"a.py": 'token = "sk-ant-api03-SUPERSECRETVALUE123456"', ".gitignore": ""})
        f = scan(d).findings[0]
        self.assertNotIn("SUPERSECRETVALUE", f.snippet)

    def test_ai_truncation_variants(self):
        for line in ["    // ... rest of the code here", "# ... existing code unchanged",
                     "/* rest of implementation */", "<!-- ... other methods here -->"]:
            ext = ".html" if line.startswith("<!--") else ".js"
            with self.subTest(line=line):
                self.assertIn("ai-truncation", rules_found({"x" + ext: line}))

    def test_sql_variants(self):
        for line in ['cur.execute("SELECT * FROM t WHERE id=" + uid)',
                     'cur.execute("SELECT * FROM t WHERE id=%s" % uid)',
                     'cur.execute("SELECT * FROM t WHERE id={}".format(uid))',
                     'cur.execute(f"DELETE FROM t WHERE id={uid}")']:
            with self.subTest(line=line):
                self.assertIn("sql-injection", rules_found({"a.py": line}))

    def test_env_in_subfolder_not_ignored(self):
        self.assertIn("env-not-ignored",
                      rules_found({"backend/.env": "X=1", ".gitignore": "node_modules\n"}))


class Negatives(unittest.TestCase):
    """Safe code must not be flagged."""

    def test_clean_project_scores_100(self):
        d = make_project({
            ".gitignore": ".env\nnode_modules/\n",
            ".env": "OPENAI_API_KEY=sk-proj-realkeyrealkeyrealkey123",
            ".env.example": "OPENAI_API_KEY=",
            "app.py": "\n".join([
                "import os, json, subprocess, yaml",
                'API_KEY = os.environ["OPENAI_API_KEY"]',
                'password = os.getenv("DB_PASSWORD")',
                'cur.execute("SELECT * FROM users WHERE id = ?", (uid,))',
                'subprocess.run(["ls", "-l"], check=True)',
                "data = yaml.safe_load(fh)",
                "cfg = yaml.load(fh, Loader=yaml.SafeLoader)",
                "app.run(debug=os.getenv('DEBUG') == '1')",
                'm = re.compile("a+").match(s)',
                'x = eval("1 + 1")',
            ]),
            "web.js": "\n".join([
                'import fs from "node:fs";',
                'import path from "path";',
                'import express from "express";',
                'import { helper } from "./helper.js";',
                'import Button from "@/components/Button";',
                "const key = process.env.STRIPE_KEY;",
                'const m = /a+/.exec(s);',
                'el.textContent = msg;',
                'el.innerHTML = "";',
                'app.use(cors({ origin: ["https://myapp.com"] }));',
                'db.query("SELECT * FROM items WHERE id = $1", [id]);',
            ]),
            "package.json": json.dumps({"dependencies": {"express": "1"}}),
        })
        report = scan(d)
        self.assertEqual(report.findings, [], [(f.rule, f.file, f.line) for f in report.findings])
        self.assertEqual(report.score, 100)

    def test_env_example_and_ignored_env_ok(self):
        self.assertNotIn("env-not-ignored", rules_found({".env": "A=1", ".env.example": "A="}))

    def test_inline_ignore(self):
        self.assertEqual(rules_found({"a.py": "eval(x)  # vibecheck: ignore"}), [])

    def test_placeholder_credentials_not_reported_as_secrets(self):
        found = rules_found({"a.py": 'password = "changeme123"\napi_key = "<your-key>"'})
        self.assertNotIn("secret-generic", found)

    def test_skips_node_modules_and_binaries(self):
        d = make_project({".gitignore": "", "node_modules/x/a.js": "eval(x)"})
        with open(os.path.join(d, "img.png"), "wb") as fh:
            fh.write(b"\x89PNG\x00\x00 eval(x) sk-ant-aaaaaaaaaaaaaaaaaaaaaaaa")
        self.assertEqual(scan(d).findings, [])

    def test_workspaces_skip_dep_check(self):
        found = rules_found({"package.json": '{"workspaces": ["pkgs/*"]}', "a.js": 'import x from "zzz";'})
        self.assertNotIn("missing-dependency", found)


class RealWorldNoise(unittest.TestCase):
    def test_sql_tagged_template_is_safe(self):
        self.assertNotIn("sql-injection", rules_found({"a.ts": "await sql`DELETE FROM t WHERE id = ${id}`;"}))
        self.assertIn("sql-injection", rules_found({"a.ts": "db.query(`DELETE FROM t WHERE id = ${id}`);"}))

    def test_nearest_package_json_is_used(self):
        found = rules_found({
            "package.json": '{"dependencies": {}}',
            "apps/web/package.json": '{"dependencies": {"date-fns": "1"}}',
            "apps/web/lib/a.js": "import { format } from 'date-fns';",
        })
        self.assertNotIn("missing-dependency", found)

    def test_no_package_json_means_no_dep_check(self):
        self.assertNotIn("missing-dependency", rules_found({"a.js": "import x from 'zzz';"}))

    def test_tests_and_docs_only_get_vendor_secret_rules(self):
        files = {"tests/test_a.py": 'password = "hunter2hunter2"\napp.debug = True\neval(x)',
                 "docs/guide.md": "app.run(debug=True)"}
        self.assertEqual(rules_found(dict(files)), [])
        self.assertIn("secret-github",
                      rules_found({"tests/test_a.py": 'T = "ghp_' + "a" * 36 + '"'}))
        d = make_project(dict(files, **{".gitignore": ""}))
        self.assertTrue(scan(d, include_tests=True).findings)

    def test_abstract_method_not_flagged(self):
        self.assertEqual(rules_found({"a.py": "def f(self):\n    raise NotImplementedError"}), [])


class Cli(unittest.TestCase):
    def run_cli(self, *args):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(list(args))
        return code, buf.getvalue()

    def test_json_output(self):
        code, out = self.run_cli(DEMO, "--json")
        data = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual(data["grade"], "F")
        self.assertGreater(data["counts"]["critical"], 0)

    def test_fail_on(self):
        self.assertEqual(self.run_cli(DEMO, "--fail-on", "critical")[0], 1)
        clean = make_project({".gitignore": "", "a.py": "print('hi')"})
        self.assertEqual(self.run_cli(clean, "--fail-on", "low")[0], 0)

    def test_prompt_output(self):
        code, out = self.run_cli(DEMO, "--prompt")
        self.assertIn("## Findings", out)
        self.assertIn("app.py:", out)
        self.assertNotIn("REALLOOKINGKEY", out)

    def test_min_severity(self):
        _, out = self.run_cli(DEMO, "--json", "--min-severity", "critical")
        self.assertTrue(all(f["severity"] == "critical" for f in json.loads(out)["findings"]))

    def test_bad_path(self):
        self.assertEqual(main(["/definitely/not/here"]), 2)


if __name__ == "__main__":
    unittest.main()
