"""Line-level rules. Each rule is a regex plus metadata.

Severity weights are used for the score: critical > high > medium > low.
"""
import re
from dataclasses import dataclass, field

CODE_EXT = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".rb", ".php",
    ".java", ".kt", ".rs", ".cs", ".swift", ".vue", ".svelte", ".sh", ".html",
}
CONFIG_EXT = {".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".env", ".properties", ".tf"}
ANY = None  # rule applies to every text file


@dataclass
class Rule:
    id: str
    severity: str
    title: str
    pattern: "re.Pattern"
    fix: str
    exts: object = ANY  # set of extensions or ANY
    secret: bool = False  # mask the match in output
    exclude: "re.Pattern" = field(default=None)  # skip line if this matches


def r(p, flags=0):
    return re.compile(p, flags)


PLACEHOLDER_VALUE = r(
    r"(your[_-]?(api[_-]?)?(key|token|secret|password)|xxx+|changeme|example|placeholder|"
    r"<[^>]+>|\$\{|process\.env|os\.environ|getenv|env\(|\*\*\*|dummy|test|fake|sample)",
    re.I,
)

RULES = [
    # ---- secrets -------------------------------------------------------
    Rule("secret-aws", "critical", "AWS access key in source",
         r(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
         "Revoke the key in AWS IAM, then load it from an environment variable.", secret=True),
    Rule("secret-anthropic", "critical", "Anthropic API key in source",
         r(r"\bsk-ant-[A-Za-z0-9_\-]{20,}"),
         "Revoke it in the Anthropic Console and read it from ANTHROPIC_API_KEY.", secret=True),
    Rule("secret-openai", "critical", "OpenAI-style API key in source",
         r(r"\bsk-(proj-)?[A-Za-z0-9_\-]{20,}"),
         "Revoke the key and read it from an environment variable.", secret=True,
         exclude=r(r"sk-ant-")),
    Rule("secret-github", "critical", "GitHub token in source",
         r(r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})"),
         "Revoke it at github.com/settings/tokens and use an env var or secret store.", secret=True),
    Rule("secret-stripe", "critical", "Stripe live secret key in source",
         r(r"\b(sk|rk)_live_[A-Za-z0-9]{16,}"),
         "Roll the key in the Stripe dashboard; never ship live keys in code.", secret=True),
    Rule("secret-google", "high", "Google API key in source",
         r(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
         "Restrict or rotate the key and load it from configuration.", secret=True),
    Rule("secret-slack", "critical", "Slack token in source",
         r(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}"),
         "Revoke the token in Slack and use an env var.", secret=True),
    Rule("secret-private-key", "critical", "Private key committed",
         r(r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY( BLOCK)?-----"),
         "Remove the key from the repo (and its git history) and rotate it.", secret=True),
    Rule("secret-generic", "high", "Hard-coded credential",
         r(r"""(?i)\b[\w\-]*(api[_\-]?key|secret|passwd|password|auth[_\-]?token|access[_\-]?token)[\w\-]*["']?\s*[:=]\s*["'](?P<val>[^"'\s]{8,})["']"""),
         "Move the value to an environment variable or secret manager.", secret=True,
         exclude=PLACEHOLDER_VALUE),

    # ---- AI leftovers (the vibe-coding special) -------------------------
    Rule("ai-truncation", "high", "AI left code out (\"rest of code\" placeholder)",
         r(r"(//|#|/\*|<!--)\s*\.{2,}\s*(rest|remaining|existing|other|previous|same)\b.*\b(code|implementation|logic|methods|functions|unchanged|here|as before)"
           r"|(//|#|/\*)\s*(rest of|remaining) (the )?(code|implementation|file)"
           r"|(implementation|code) (omitted|goes here)\b", re.I),
         "The assistant truncated this file. Ask it for the complete code for this section.",
         exts=CODE_EXT),
    Rule("ai-placeholder-key", "medium", "Placeholder credential never replaced",
         r(r"(?i)[\"'](your[_\- ]?(openai|anthropic|api|secret|stripe)?[_\- ]?(api[_\- ]?)?(key|token)[_\- ]?(here)?|sk-\.{3}|insert[_\- ]key[_\- ]here|replace[_\- ]me)[\"']"),
         "Read the value from an environment variable and document it in .env.example.",
         exts=CODE_EXT),
    Rule("ai-todo-stub", "low", "Unimplemented stub",
         r(r"(?i)(throw new Error\(\s*[\"'](not implemented|todo)|#\s*TODO:? implement|//\s*TODO:? implement)"),
         "Finish the implementation or remove the dead code path.", exts=CODE_EXT),
    Rule("ai-mock-data", "low", "Mock / fake data in app code",
         r(r"(?i)\b(mock(ed)?_?(data|users|response)|fake_?(data|users)|lorem ipsum)\b"),
         "Make sure mock data isn't what production users see.", exts=CODE_EXT,
         exclude=r(r"(?i)(test|spec|stories|fixture)")),

    # ---- insecure code ---------------------------------------------------
    Rule("eval", "high", "eval()/exec() on dynamic input",
         r(r"(?<![\w.])(eval|exec)\s*\((?!\s*[\"'][^\"']*[\"']\s*\))"),
         "Avoid eval/exec; parse the data explicitly (json.loads, ast.literal_eval, a lookup table).",
         exts={".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".php", ".rb"},
         ),
    Rule("sql-injection", "critical", "SQL built from string formatting",
         r(r"""(execute|query|raw)\s*\(\s*(f["']|["'][^"']*\b(select|insert|update|delete)\b[^"']*["']\s*(\+|%(?!\s*\()|\.format))"""
           r"""|`[^`\n]*\b(select|insert into|update|delete from)\b[^`\n]*\$\{""", re.I),
         "Use parameterised queries (placeholders + params) instead of string building.",
         exts=CODE_EXT, exclude=r(r"\bsql(<[^>]*>)?\s*`")),  # sql`...${x}` tags are parameterised
    Rule("shell-injection", "high", "Shell command with shell=True / string exec",
         r(r"(shell\s*=\s*True|os\.system\s*\(|child_process\.exec\s*\(|\bexecSync\s*\(\s*`)"),
         "Pass an argument list (subprocess.run([...]) / execFile) instead of a shell string.",
         exts=CODE_EXT),
    Rule("tls-disabled", "high", "TLS certificate verification disabled",
         r(r"(verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0|InsecureSkipVerify:\s*true)"),
         "Keep certificate verification on; fix the CA bundle instead.", exts=CODE_EXT | CONFIG_EXT),
    Rule("cors-wildcard", "medium", "CORS allows any origin",
         r(r"""(Access-Control-Allow-Origin["']?\s*[,:]\s*["']\*["']|origin\s*:\s*["']\*["']|allow_origins\s*=\s*\[\s*["']\*["']\s*\]|CORS_ORIGIN_ALLOW_ALL\s*=\s*True)"""),
         "List the exact origins that may call the API.", exts=CODE_EXT | CONFIG_EXT),
    Rule("debug-mode", "medium", "Debug mode left on",
         r(r"(?i)(\bdebug\s*=\s*True\b|app\.run\([^)]*debug\s*=\s*True|^\s*DEBUG\s*[:=]\s*(true|1|True)\s*$)"),
         "Drive debug mode from an env var and keep it off in production.",
         exts={".py", ".env", ".yaml", ".yml", ".toml", ".ini", ".cfg"},
         exclude=r(r"``|^\s*#")),  # rst docstrings and comments
    Rule("xss-html", "medium", "Raw HTML injection",
         r(r"(dangerouslySetInnerHTML|\.innerHTML\s*=(?!\s*[\"'`]\s*[\"'`]?;?\s*$)|v-html=|\{@html\s)"),
         "Render text with textContent / framework escaping, or sanitise with DOMPurify.",
         exts=CODE_EXT),
    Rule("unsafe-deserialize", "high", "Unsafe deserialisation",
         r(r"(pickle\.loads?\(|yaml\.load\((?![^)]*Loader\s*=\s*yaml\.SafeLoader)(?![^)]*SafeLoader)|marshal\.loads\()"),
         "Use json or yaml.safe_load; never unpickle untrusted data.", exts={".py"}),
    Rule("weak-hash", "medium", "Weak hash for passwords",
         r(r"(?i)(md5|sha1)\s*\(.*pass(word)?|pass(word)?.*\b(md5|sha1)\s*\("),
         "Hash passwords with bcrypt, scrypt or argon2.", exts=CODE_EXT),
    Rule("jwt-none", "high", "JWT verification disabled",
         r(r"""(verify_signature["']?\s*:\s*False|algorithms\s*=\s*\[\s*["']none["']|jwt\.decode\([^)]*verify\s*=\s*False)"""),
         "Always verify the JWT signature with a fixed algorithm list.", exts=CODE_EXT),
]

# Vendor key formats are real leaks wherever they appear, even in tests or docs.
ALWAYS_ON = {"secret-aws", "secret-anthropic", "secret-openai", "secret-github",
             "secret-stripe", "secret-google", "secret-slack", "secret-private-key"}

SEVERITY_WEIGHT = {"critical": 25, "high": 10, "medium": 4, "low": 1}
SEVERITY_ORDER = ["critical", "high", "medium", "low"]
