# vibecheck ✅

**Catch the mistakes AI coding assistants leave behind before you ship.**

You vibe-coded an app with Claude Code, Cursor, Copilot or Codex. It works! But did the AI…

- paste your real API key into `app.py`?
- write `# ... rest of the code remains the same` and silently drop half a function?
- build SQL with an f-string?
- `import` a package that doesn't exist (or isn't in `package.json`)?
- leave `debug=True`, `cors({ origin: "*" })` and `verify=False` on?

`vibecheck` scans your project in under a second, gives it a **vibe score**, and writes a
**fix-it prompt** you can paste straight back into your AI agent.

Zero dependencies. Pure Python 3.8+. Works on any language's repo.

```
$ vibecheck examples/vibe-app

app.py
  ✖ critical L5     OpenAI-style API key in source  [secret-openai]
           OPENAI_API_KEY = "sk-p**************************GHIJ"
           → Revoke the key and read it from an environment variable.
  ✖ critical L12    SQL built from string formatting  [sql-injection]
           cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
           → Use parameterised queries (placeholders + params) instead of string building.
  ▲ high     L23    AI left code out ("rest of code" placeholder)  [ai-truncation]
           # ... rest of the code remains the same
           → The assistant truncated this file. Ask it for the complete code for this section.
src/api.js
  ● medium   L3     Import 'super-auth-helper-pro' is not in package.json  [missing-dependency]
  ...
Scanned 4 files · Vibe score 0/100 (F) · 4 critical, 6 high, 6 medium
```

## Install

```bash
pip install git+https://github.com/tanch100/vibecheck
# or run without installing:
git clone https://github.com/tanch100/vibecheck && python -m vibecheck path/to/project
```

## Usage

```bash
vibecheck                    # scan the current folder
vibecheck path/to/project    # scan another folder
vibecheck --prompt           # print a fix-it prompt for your AI agent
vibecheck --prompt | pbcopy  # …straight to the clipboard (macOS)
vibecheck --json             # machine-readable output
vibecheck --fail-on high     # exit 1 on high/critical findings (CI)
vibecheck --min-severity medium
vibecheck --ignore "legacy/*"
vibecheck --include-tests    # also apply code rules to tests/docs/examples
```

### The fix-it loop

```bash
vibecheck --prompt > fix.md
claude "$(cat fix.md)"      # or paste into Cursor / Codex / ChatGPT
vibecheck                   # check again until you're at an A
```

The prompt tells the agent to fix each finding in place, move secrets to env vars, write out any
truncated code in full, explain false positives instead of "fixing" them, and list what it changed.
Secrets are masked in every output, so the prompt never re-leaks your key.

## What it checks

| Category | Rules |
|---|---|
| 🔑 Leaked secrets | AWS, Anthropic, OpenAI, GitHub, Stripe live, Google, Slack keys, private keys, hard-coded passwords/tokens |
| 🤖 AI leftovers | `// ... rest of code` truncation, `"your_api_key_here"` placeholders, `TODO: implement` stubs, mock data in app code, **imports missing from `package.json`** (catches hallucinated packages) |
| 💉 Injection | SQL via f-strings / `+` / `.format` / JS template literals, `shell=True` / `os.system` / `exec`, `eval()` |
| 🔓 Insecure config | `verify=False` / `rejectUnauthorized: false`, CORS `*`, `debug=True`, `pickle.loads`, `yaml.load`, JWT verification off, MD5/SHA1 passwords, `innerHTML` / `dangerouslySetInnerHTML` |
| 📁 Project hygiene | no `.gitignore`, `.env` not git-ignored |

**Score:** starts at 100; each finding subtracts critical 25 · high 10 · medium 4 · low 1.
A ≥ 90 · B ≥ 75 · C ≥ 60 · D ≥ 40 · F below.

### Built to stay quiet on real code

Noisy linters get ignored, so vibecheck was tuned against real projects (Flask, Express,
Next.js Learn, the FastAPI full-stack template):

- Files listed in `.gitignore` aren't scanned, so a git-ignored `.env` holding your keys is fine.
- Tests, docs and examples only get the vendor-key rules (a real `ghp_…` token is a leak anywhere).
- `` sql`... ${id}` `` tagged templates (Vercel Postgres, postgres.js, Slonik) are recognised as safe.
- Imports are checked against the **nearest** `package.json`, so monorepos work.
- Comments, JSDoc examples and minified files are skipped.

### Silencing a finding

```python
eval(trusted_expr)  # vibecheck: ignore
```

Or skip whole paths with a `.vibecheckignore` file (one glob per line).

## Use in CI

**GitHub Actions**

```yaml
- uses: actions/setup-python@v5
  with: { python-version: "3.12" }
- run: pip install git+https://github.com/tanch100/vibecheck && vibecheck --fail-on high
```

**pre-commit**

```yaml
repos:
  - repo: https://github.com/tanch100/vibecheck
    rev: v0.1.0
    hooks:
      - id: vibecheck
```

## Tip: let your agent run it

Add this to your `CLAUDE.md` / `.cursorrules` / `AGENTS.md`:

```
Before saying a task is done, run `vibecheck --fail-on high` and fix anything it reports.
```

## Development

```bash
python -m unittest discover -s tests -t . -v
```

`vibecheck` is a fast first pass, not a full security audit. Pair it with a real SAST tool and
a code review for anything handling money or personal data.

## License

MIT
