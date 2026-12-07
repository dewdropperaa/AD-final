#!/usr/bin/env python3
"""Recipe-driven patch generator for the dashboard's Bugs tab. Static data + regex + a unified
diff emitter: no model, no network. Each recipe matches a textual pattern on one line of code
and produces a replacement, with a confidence tier:

  SAFE      a literal swap that is right in >99% of game-service code. One-click apply:
            the dashboard writes the diff and runs deploy_patch.sh PROBE=1 LOCK=1. The
            checker_probe auto-revert catches the rare miss.
  LIKELY    one-line swap that usually works. One-click write: the dashboard puts the
            diff on disk, the dev reads it, then applies it like any hand-written patch.
  TEMPLATE  a scaffold with a TODO comment; the dev writes the real fix.

Review the RECIPES table before game day. A recipe you do not trust goes to LIKELY or
out of the file entirely -- SAFE is the one tier where the dashboard applies without
a human read, so every SAFE row has to be defensible.

API used by web_findings:
  match_finding(file, line)              -> list of proposals for this line
  generate_diff(file, line, proposal)    -> unified diff as a string
  write_diff(fid, file, line, proposal, out_dir) -> path of the written .diff

Self-check: python3 defense/autopatch.py
"""
import difflib, os, re

EXT_MAP = {
    "py": "py", "pyw": "py",
    "php": "php", "phtml": "php", "php5": "php", "php7": "php",
    "js": "js", "mjs": "js", "cjs": "js", "ts": "js", "tsx": "js", "jsx": "js",
    "go": "go",
    "rb": "rb",
    "java": "java", "kt": "java",
    "c": "c", "h": "c", "cpp": "c", "cc": "c",
}


def _r(**kw):
    """Shorthand so RECIPES stays readable. match is the regex; replace is a function that
    takes a match and returns the replacement text (or None for TEMPLATE)."""
    kw.setdefault("scaffold", "")
    return kw


# Order matters only for display: first SAFE match wins for Auto-patch, first LIKELY or
# TEMPLATE wins for Draft. Keep the most useful recipe first in its tier.
RECIPES = [
    # ============ SAFE (one-click apply) =================================
    _r(tier="SAFE", lang=("py",), title="yaml.safe_load instead of yaml.load",
       match=re.compile(r"\byaml\.load\s*\((?![^)]*SafeLoader)"),
       replace=lambda m: m.group(0).replace("yaml.load", "yaml.safe_load"),
       why="yaml.load deserializes arbitrary Python classes; safe_load keeps it to primitives"),
    _r(tier="SAFE", lang=("py",), title="debug=False",
       match=re.compile(r"\bdebug\s*=\s*True\b"),
       replace=lambda m: "debug=False",
       why="debug=True (Flask/Django) exposes an interactive traceback that runs arbitrary code"),
    _r(tier="SAFE", lang=("py",), title="DEBUG=False (Django settings)",
       match=re.compile(r"\bDEBUG\s*=\s*True\b"),
       replace=lambda m: "DEBUG = False",
       why="Django DEBUG=True leaks the full environment on any 500 page"),
    _r(tier="SAFE", lang=("php",), title="drop extract($_GET/$_POST/$_REQUEST)",
       match=re.compile(r"\bextract\s*\(\s*\$_(GET|POST|REQUEST|COOKIE|FILES)[^;]*\)\s*;?"),
       replace=lambda m: "/* removed unsafe variable overwrite from " + m.group(0).strip() + " */",
       why="extract on user input lets any script-local variable be overwritten"),
    _r(tier="SAFE", lang=("js",), title="eval -> JSON.parse",
       match=re.compile(r"\beval\s*\(\s*(?=[^)]*(JSON|response|res\.json|body))"),
       replace=lambda m: "JSON.parse(",
       why="eval on a JSON-shaped string: JSON.parse does the same job without code execution"),
    _r(tier="SAFE", lang=("py",), title="assert strict check (not for authz)",
       match=re.compile(r"\bPYTHONDONTWRITEBYTECODE\s*=\s*\"?0\"?"),
       replace=lambda m: "PYTHONDONTWRITEBYTECODE=1",
       why="writing .pyc into service dirs lets a planted file persist past restarts"),

    # ============ LIKELY (one-click write, dev reads before applying) ====
    _r(tier="LIKELY", lang=("py",), title="shell=False in subprocess",
       match=re.compile(r"\bshell\s*=\s*True\b"),
       replace=lambda m: "shell=False",
       why="shell=True runs the command string through /bin/sh. Flip to False and pass args as a list"),
    _r(tier="LIKELY", lang=("py",), title="pickle.loads -> json.loads",
       match=re.compile(r"\bpickle\.loads\s*\(([^)]+)\)"),
       replace=lambda m: f"json.loads({m.group(1)}.decode() if isinstance({m.group(1)}, bytes) else {m.group(1)})",
       why="pickle executes class constructors during unpickling; json cannot. Wire format changes"),
    _r(tier="LIKELY", lang=("py",), title="hashlib.sha256 instead of md5",
       match=re.compile(r"\bhashlib\.md5\b"),
       replace=lambda m: "hashlib.sha256",
       why="MD5 collisions are practical. Digest length changes from 32 to 64 hex chars"),
    _r(tier="LIKELY", lang=("py",), title="hashlib.sha256 instead of sha1",
       match=re.compile(r"\bhashlib\.sha1\b"),
       replace=lambda m: "hashlib.sha256",
       why="SHA-1 collisions are practical"),
    _r(tier="LIKELY", lang=("py",), title="secrets.SystemRandom in place of random",
       match=re.compile(r"\brandom\.(random|choice|randint|randrange|sample|shuffle)\b"),
       replace=lambda m: f"__import__('secrets').SystemRandom().{m.group(1)}",
       why="random is seeded; secrets uses the OS CSPRNG. If a secret derives from this, it is predictable"),
    _r(tier="LIKELY", lang=("py",), title="verify=True on HTTPS request",
       match=re.compile(r"\bverify\s*=\s*False\b"),
       replace=lambda m: "verify=True",
       why="Lets a MITM read and tamper with the traffic. Breaks only if the server uses a self-signed cert"),
    _r(tier="LIKELY", lang=("py",), title="hmac.compare_digest for secret ==",
       match=re.compile(r"==\s*request\.(args|form|headers|json|values|cookies)"),
       replace=lambda m: f"== _CONST and hmac.compare_digest(_CONST, request.{m.group(1)}",
       why="Loose == is a timing side-channel. Use hmac.compare_digest(expected, provided). Needs `import hmac`"),
    _r(tier="LIKELY", lang=("php",), title="hash('sha256') instead of md5()",
       match=re.compile(r"\bmd5\s*\(([^)]+)\)"),
       replace=lambda m: f"hash('sha256', {m.group(1)})",
       why="MD5 collisions are practical"),
    _r(tier="LIKELY", lang=("php",), title="hash_equals for user-controlled compare",
       match=re.compile(r"==\s*\$_(GET|POST|REQUEST|COOKIE)\s*\[\s*['\"]([^'\"]+)['\"]\s*\]"),
       replace=lambda m: f"&& hash_equals($__expected, $_{m.group(1)}['{m.group(2)}'])",
       why="Loose == is a timing side-channel; hash_equals is constant time. $__expected is the real value"),
    _r(tier="LIKELY", lang=("js",), title="textContent instead of innerHTML",
       match=re.compile(r"\.innerHTML\s*="),
       replace=lambda m: ".textContent =",
       why="innerHTML renders HTML (XSS sink); textContent treats the value as text"),
    _r(tier="LIKELY", lang=("js",), title="JSON.parse instead of eval",
       match=re.compile(r"\beval\s*\("),
       replace=lambda m: "JSON.parse(",
       why="If the input is JSON, JSON.parse replaces eval safely. If it is not, this needs a real parser"),
    _r(tier="LIKELY", lang=("go",), title="InsecureSkipVerify = false",
       match=re.compile(r"\bInsecureSkipVerify\s*:\s*true\b"),
       replace=lambda m: "InsecureSkipVerify: false",
       why="Disables TLS peer verification; attacker can MITM without a cert"),

    # ============ TEMPLATE (scaffold + TODO, dev writes the real fix) ====
    _r(tier="TEMPLATE", lang=("py",), title="parameterize SQL",
       match=re.compile(r"(cursor\.execute|c\.execute|db\.execute|\.executemany)\s*\(\s*f?[\"']"),
       replace=None, why="f-string / concat SQL is injectable; use execute('SQL WHERE x=?', (x,))",
       scaffold="# TODO parameterize: cursor.execute('SELECT ... WHERE col = ?', (value,))\n"),
    _r(tier="TEMPLATE", lang=("py",), title="remove eval on user input",
       match=re.compile(r"\beval\s*\("),
       replace=None, why="eval runs arbitrary code. Replace with a specific parser or ast.literal_eval",
       scaffold="# TODO eval must go: parse specifically. int(x), json.loads, ast.literal_eval\n"),
    _r(tier="TEMPLATE", lang=("py",), title="safe path join against ROOT",
       match=re.compile(r"os\.path\.join\s*\([^)]*request\.[A-Za-z_]+"),
       replace=None, why="Request-supplied path segment can traverse ../. Normalize and enforce ROOT prefix",
       scaffold="# TODO rp = os.path.realpath(os.path.join(ROOT, user)); "
                "assert rp.startswith(os.path.realpath(ROOT) + os.sep), 'traversal'\n"),
    _r(tier="TEMPLATE", lang=("py",), title="render_template, not render_template_string",
       match=re.compile(r"\brender_template_string\s*\("),
       replace=None, why="Template built from a variable is SSTI. Use render_template with a static file + context",
       scaffold="# TODO render_template('name.html', var=value) with a template file in templates/\n"),
    _r(tier="TEMPLATE", lang=("php",), title="prepared statements",
       match=re.compile(r"(mysqli?_query|->query)\s*\([^)]*\$"),
       replace=None, why="Concatenated SQL is injectable. Use prepared statements with ? / :param",
       scaffold="// TODO $stmt = $db->prepare('SELECT ... WHERE x = ?'); $stmt->bind_param('s', $x);\n"),
    _r(tier="TEMPLATE", lang=("php",), title="whitelist file include",
       match=re.compile(r"\b(include|require)(_once)?\s*\(?\s*\$"),
       replace=None, why="Dynamic include of a user variable is LFI/RFI. Whitelist allowed names",
       scaffold="// TODO $allowed = ['page1','page2']; if (!in_array($x, $allowed)) die(); include $x . '.php';\n"),
    _r(tier="TEMPLATE", lang=("js",), title="spawn with args array, no shell",
       match=re.compile(r"child_process\.exec(Sync)?\s*\("),
       replace=None, why="exec runs through /bin/sh. Use spawn(cmd, [args]) with shell:false",
       scaffold="// TODO const { spawn } = require('child_process'); spawn('<cmd>', [arg1, arg2], { shell: false });\n"),
    _r(tier="TEMPLATE", lang=("c",), title="bounded copy",
       match=re.compile(r"\b(gets|strcpy|strcat|sprintf)\s*\("),
       replace=None, why="Unbounded copy: buffer overflow. Switch to snprintf / strncpy with explicit size",
       scaffold="/* TODO: snprintf(dst, sizeof(dst), \"...\", ...) and check the return */\n"),
    _r(tier="TEMPLATE", lang=("java",), title="PreparedStatement",
       match=re.compile(r"(createQuery|executeQuery|prepareStatement)\s*\([^)]*\+"),
       replace=None, why="Concatenated JDBC query is injectable. Use setString on a PreparedStatement",
       scaffold="// TODO PreparedStatement ps = conn.prepareStatement(\"SELECT ... WHERE x = ?\"); ps.setString(1, x);\n"),
]


def _ext(path):
    return EXT_MAP.get(os.path.splitext(path)[1].lstrip(".").lower(), "")


def _read_lines(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read().splitlines(keepends=True)
    except OSError:
        return None


def match_finding(path, line):
    """Return a list of proposals for this file:line. Each is a dict with keys:
    tier ('SAFE'|'LIKELY'|'TEMPLATE'), title, why, new_line (or None), scaffold (or '')."""
    if not path or not line:
        return []
    lines = _read_lines(path)
    if not lines or line < 1 or line > len(lines):
        return []
    ext = _ext(path)
    if not ext:
        return []
    src = lines[line - 1]
    out = []
    for r in RECIPES:
        if ext not in r["lang"]:
            continue
        if not r["match"].search(src):
            continue
        if r["replace"] is None:
            out.append(dict(tier=r["tier"], title=r["title"], why=r["why"],
                            new_line=None, scaffold=r.get("scaffold") or "# TODO: see why\n"))
        else:
            try:
                new_src = r["match"].sub(lambda m: r["replace"](m), src, count=1)
            except re.error:
                continue
            if new_src == src:
                continue
            out.append(dict(tier=r["tier"], title=r["title"], why=r["why"],
                            new_line=new_src, scaffold=""))
    return out


def generate_diff(path, line, proposal):
    """Unified diff that patches <path> at <line> per the proposal. Empty string on failure."""
    lines = _read_lines(path)
    if not lines or line < 1 or line > len(lines):
        return ""
    src = lines[line - 1]
    if proposal.get("new_line") is not None:
        new_line = proposal["new_line"]
        if not new_line.endswith("\n") and src.endswith("\n"):
            new_line += "\n"
        new = lines[:line - 1] + [new_line] + lines[line:]
    elif proposal.get("scaffold"):
        comment_src = ("# " if _ext(path) == "py" else "// ") + src
        new = lines[:line - 1] + [proposal["scaffold"], comment_src] + lines[line:]
    else:
        return ""
    rel = path.replace("\\", "/")
    return "".join(difflib.unified_diff(lines, new, fromfile=f"a/{rel}", tofile=f"b/{rel}", n=3))


def write_diff(finding_id, path, line, proposal, out_dir):
    diff = generate_diff(path, line, proposal)
    if not diff:
        return ""
    os.makedirs(out_dir, exist_ok=True)
    dest = os.path.join(out_dir, f"{finding_id}.diff")
    with open(dest, "w", encoding="utf-8") as fh:
        fh.write(diff)
    return dest


def best_proposals(proposals):
    """Pick one SAFE and one non-SAFE (LIKELY preferred, else TEMPLATE). Either can be None."""
    safe = next((p for p in proposals if p["tier"] == "SAFE"), None)
    other = next((p for p in proposals if p["tier"] == "LIKELY"), None) or \
            next((p for p in proposals if p["tier"] == "TEMPLATE"), None)
    return safe, other


# ---- self check ---------------------------------------------------------
if __name__ == "__main__":
    import tempfile
    cases = [
        (".py", "import yaml\ndata = yaml.load(payload)\n", 2, "SAFE", "yaml.safe_load"),
        (".py", "app.run(host='0.0.0.0', debug=True)\n", 1, "SAFE", "debug=False"),
        (".py", "out = subprocess.run(cmd, shell=True)\n", 1, "LIKELY", "shell=False"),
        (".py", "cursor.execute(f\"SELECT * FROM n WHERE id={i}\")\n", 1, "TEMPLATE", "parameterize"),
        (".js", "el.innerHTML = untrusted\n", 1, "LIKELY", "textContent"),
        (".php", "extract($_GET);\n", 1, "SAFE", "removed unsafe variable overwrite"),
    ]
    ok = True
    for ext, text, line, expect_tier, expect_token in cases:
        with tempfile.NamedTemporaryFile("w", suffix=ext, delete=False, encoding="utf-8") as tf:
            tf.write(text)
            p = tf.name
        props = match_finding(p, line)
        tiers = {pp["tier"] for pp in props}
        diff = generate_diff(p, line, props[0]) if props else ""
        hit = expect_tier in tiers and expect_token in diff
        print(f"  {ext} line{line}: tiers={sorted(tiers)} diff_ok={hit}")
        os.remove(p)
        ok = ok and hit
    print("self-check:", "ok" if ok else "FAILED")
