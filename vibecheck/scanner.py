"""Walk a project and collect findings."""
import fnmatch
import json
import os
import re
from dataclasses import dataclass, asdict

from .rules import ALWAYS_ON, RULES, SEVERITY_WEIGHT, SEVERITY_ORDER

SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "env", "__pycache__", "dist", "build",
    ".next", ".nuxt", ".svelte-kit", "out", "coverage", ".tox", ".mypy_cache",
    ".pytest_cache", "target", "vendor", ".idea", ".vscode", ".turbo", ".cache",
}
SKIP_FILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Cargo.lock"}
MAX_BYTES = 1_000_000
IGNORE_MARK = "vibecheck: ignore"
TEST_OR_DOC = re.compile(
    r"(^|/)(tests?|__tests__|spec|specs|docs?|examples?|fixtures?|__mocks__)/"
    r"|\.(test|spec|stories)\.[a-z]+$|(^|/)test_[^/]+\.py$|_test\.(py|go)$|\.(md|mdx|rst|txt)$")

NODE_BUILTINS = {
    "assert", "async_hooks", "buffer", "child_process", "cluster", "console", "constants",
    "crypto", "dgram", "diagnostics_channel", "dns", "domain", "events", "fs", "http", "http2",
    "https", "inspector", "module", "net", "os", "path", "perf_hooks", "process", "punycode",
    "querystring", "readline", "repl", "stream", "string_decoder", "sys", "timers", "tls",
    "trace_events", "tty", "url", "util", "v8", "vm", "wasi", "worker_threads", "zlib", "test",
}
JS_IMPORT = re.compile(
    r"""(?:^|[^\w.])(?:import\s[^'"]*?from\s*|import\s*\(\s*|require\s*\(\s*|import\s+)["']([^"'./][^"']*)["']"""
)


@dataclass
class Finding:
    rule: str
    severity: str
    title: str
    file: str
    line: int
    snippet: str
    fix: str


def mask(text: str) -> str:
    if len(text) <= 8:
        return "*" * len(text)
    return text[:4] + "*" * (len(text) - 8) + text[-4:]


def load_gitignore(root):
    path = os.path.join(root, ".gitignore")
    pats = []
    if os.path.isfile(path):
        with open(path, encoding="utf-8", errors="ignore") as fh:
            for raw in fh:
                line = raw.strip()
                if line and not line.startswith("#") and not line.startswith("!"):
                    pats.append(line.rstrip("/").lstrip("/"))
    return pats


def load_vibecheckignore(root):
    """Globs in .vibecheckignore are skipped entirely (one per line, # comments)."""
    path = os.path.join(root, ".vibecheckignore")
    if not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8", errors="ignore") as fh:
        return [l.strip() for l in fh if l.strip() and not l.strip().startswith("#")]


def is_ignored(rel, pats):
    name = os.path.basename(rel)
    for p in pats:
        if fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(name, p) or rel.startswith(p + "/"):
            return True
    return False


def iter_files(root, extra_ignores=()):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            if fn in SKIP_FILES:
                continue
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if any(fnmatch.fnmatch(rel, p) for p in extra_ignores):
                continue
            yield full, rel


def read_text(path):
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return None
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return None
    if b"\x00" in data[:4096]:
        return None  # binary
    return data.decode("utf-8", errors="ignore")


def ext_of(rel):
    name = os.path.basename(rel)
    if name.startswith(".env"):
        return ".env"
    return os.path.splitext(name)[1].lower()


def scan_text(text, rel, findings, include_tests=False):
    ext = ext_of(rel)
    secrets_only = not include_tests and bool(TEST_OR_DOC.search(rel))
    is_minified = rel.endswith(".min.js") or rel.endswith(".min.css")
    if is_minified:
        return
    for lineno, line in enumerate(text.splitlines(), 1):
        if IGNORE_MARK in line or len(line) > 2000:
            continue
        for rule in RULES:
            if rule.exts is not None and ext not in rule.exts:
                continue
            if secrets_only and rule.id not in ALWAYS_ON:
                continue
            m = rule.pattern.search(line)
            if not m:
                continue
            secret = m.group("val") if "val" in rule.pattern.groupindex else m.group(0)
            if rule.exclude is not None and rule.exclude.search(line if not rule.secret else secret):
                continue
            snippet = line.strip()
            if rule.secret:
                snippet = snippet.replace(secret, mask(secret))
            if len(snippet) > 160:
                snippet = snippet[:157] + "..."
            findings.append(Finding(rule.id, rule.severity, rule.title, rel, lineno, snippet, rule.fix))
            if rule.secret:
                break  # one secret finding per line is enough


def project_checks(root, rels, findings, include_tests=False):
    gitignore = os.path.join(root, ".gitignore")
    pats = load_gitignore(root)
    env_files = [r for r in rels if os.path.basename(r).startswith(".env")
                 and not os.path.basename(r).endswith((".example", ".sample", ".template"))
                 and (include_tests or not TEST_OR_DOC.search(r))]
    if not os.path.isfile(gitignore):
        findings.append(Finding("no-gitignore", "medium", "No .gitignore", ".gitignore", 0, "",
                                "Add a .gitignore (node_modules, .env, build output, venv)."))
    for env in env_files:
        if not is_ignored(env, pats):
            findings.append(Finding("env-not-ignored", "high", ".env file is not git-ignored", env, 0, "",
                                    "Add .env to .gitignore and commit a .env.example instead."))
    check_js_deps(root, rels, findings, include_tests)


def load_package(root, pkg_dir, cache, findings):
    """Return (declared deps, aliases) for the package.json in pkg_dir, or None."""
    if pkg_dir in cache:
        return cache[pkg_dir]
    result = None
    pkg_path = os.path.join(root, pkg_dir, "package.json")
    if os.path.isfile(pkg_path):
        try:
            with open(pkg_path, encoding="utf-8") as fh:
                pkg = json.load(fh)
        except (OSError, ValueError):
            rel = os.path.join(pkg_dir, "package.json").lstrip("./") if pkg_dir else "package.json"
            findings.append(Finding("bad-package-json", "high", "package.json is not valid JSON",
                                    rel, 0, "", "Fix the JSON syntax."))
            pkg = None
        if isinstance(pkg, dict):
            declared = set()
            for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
                declared.update((pkg.get(key) or {}).keys())
            aliases = set()
            for cfg in ("tsconfig.json", "jsconfig.json"):
                raw = read_text(os.path.join(root, pkg_dir, cfg)) or ""
                aliases.update(re.findall(r'"([^"*]+)/\*"\s*:', raw))
            result = (declared, aliases, bool(pkg.get("workspaces")))
    cache[pkg_dir] = result
    return result


def nearest_package(root, rel, cache, findings):
    d = os.path.dirname(rel)
    while True:
        info = load_package(root, d, cache, findings)
        if info is not None:
            return info
        if not d:
            return None
        d = os.path.dirname(d)


def check_js_deps(root, rels, findings, include_tests=False):
    cache, seen = {}, set()
    for rel in rels:
        if ext_of(rel) not in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"}:
            continue
        if not include_tests and TEST_OR_DOC.search(rel):
            continue
        info = nearest_package(root, rel, cache, findings)
        if info is None or info[2]:
            continue  # no package.json, or a workspace root whose deps live in sub-packages
        declared, aliases, _ = info
        text = read_text(os.path.join(root, rel))
        if not text:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            if IGNORE_MARK in line or line.lstrip().startswith(("*", "//", "/*")):
                continue  # comments / JSDoc examples aren't real imports
            for spec in JS_IMPORT.findall(line):
                if spec.startswith(("node:", "bun:", "virtual:", "~", "#", "$", "@/", "http:", "https:")):
                    continue
                parts = spec.split("/")
                name = "/".join(parts[:2]) if spec.startswith("@") else parts[0]
                if name in NODE_BUILTINS or name in declared or name in aliases or spec in aliases:
                    continue
                if (name, rel) in seen:
                    continue
                seen.add((name, rel))
                findings.append(Finding(
                    "missing-dependency", "medium", f"Import '{name}' is not in package.json",
                    rel, lineno, line.strip()[:160],
                    f"Run `npm install {name}` if it's real, or check that the AI didn't invent this package."))


def scan(root, extra_ignores=(), include_tests=False):
    root = os.path.abspath(root)
    findings, rels = [], []
    ignored = load_gitignore(root)
    extra_ignores = list(extra_ignores) + load_vibecheckignore(root)
    for full, rel in iter_files(root, extra_ignores):
        rels.append(rel)
        if is_ignored(rel, ignored):
            continue  # never committed, so secrets there are fine (e.g. a git-ignored .env)
        text = read_text(full)
        if text is not None:
            scan_text(text, rel, findings, include_tests)
    project_checks(root, rels, findings, include_tests)
    findings.sort(key=lambda f: (SEVERITY_ORDER.index(f.severity), f.file, f.line))
    return Report(root, len(rels), findings)


class Report:
    def __init__(self, root, files_scanned, findings):
        self.root = root
        self.files_scanned = files_scanned
        self.findings = findings

    @property
    def score(self):
        penalty = sum(SEVERITY_WEIGHT[f.severity] for f in self.findings)
        return max(0, 100 - penalty)

    @property
    def grade(self):
        s = self.score
        return "A" if s >= 90 else "B" if s >= 75 else "C" if s >= 60 else "D" if s >= 40 else "F"

    def counts(self):
        c = {s: 0 for s in SEVERITY_ORDER}
        for f in self.findings:
            c[f.severity] += 1
        return c

    def to_dict(self):
        return {
            "root": self.root,
            "files_scanned": self.files_scanned,
            "score": self.score,
            "grade": self.grade,
            "counts": self.counts(),
            "findings": [asdict(f) for f in self.findings],
        }
