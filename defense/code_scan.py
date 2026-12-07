#!/usr/bin/env python3
"""Offline grep-style source scanner: points at lines worth reading first when patching.

  code_scan.py /root/svc1 [/root/svc2 ...]      # HIGH first
  code_scan.py --min med /root/svc1

It finds candidates, not proof. Read each hit before patching.
"""
import argparse, os, re, sys

# (severity, extensions, regex, what to check)
RULES = [
    ("HIGH", "py", r"\b(eval|exec)\s*\(", "code execution if input reaches it"),
    ("HIGH", "py", r"os\.(system|popen)\s*\(|subprocess\.\w+\(.*shell\s*=\s*True", "command built from input? use an argv list"),
    ("HIGH", "py", r"pickle\.loads?\(|yaml\.load\((?!.*SafeLoader)|marshal\.loads", "unsafe deserialization"),
    ("HIGH", "py", r"render_template_string\(|Template\(.*request", "template built from input"),
    ("HIGH", "py", r"execute\(\s*(f[\"']|[\"'].*(%|\+|\.format))", "SQL built by string formatting; use parameters"),
    ("MED", "py", r"open\(.*(request|args|form|input)|send_file\(|os\.path\.join\(.*request", "path from input; check for ../"),
    ("MED", "py", r"debug\s*=\s*True|verify\s*=\s*False", "debug mode / TLS check off"),
    ("HIGH", "php", r"\b(eval|assert|system|exec|shell_exec|passthru|popen|proc_open)\s*\(|`.*\$", "command / code execution"),
    ("HIGH", "php", r"unserialize\s*\(", "unsafe deserialization"),
    ("HIGH", "php", r"(include|require)(_once)?\s*\(?.*\$", "file include from a variable"),
    ("HIGH", "php", r"(query|exec)\s*\(.*\$|mysqli?_query\(.*\$", "SQL with interpolated variable; use prepared statements"),
    ("MED", "php", r"file_(get|put)_contents\(.*\$|move_uploaded_file|extract\s*\(\s*\$_", "file access / upload / variable overwrite"),
    ("MED", "php", r"==\s*\$_|\$_\w+\[.*\]\s*==[^=]|strcmp\(", "loose comparison on user input"),
    ("HIGH", "js,ts", r"\beval\s*\(|new\s+Function\s*\(|child_process|\.exec(Sync)?\s*\(", "code / command execution"),
    ("HIGH", "js,ts", r"(query|execute)\s*\(\s*`.*\$\{|(query|execute)\s*\(.*\+", "SQL built from input"),
    ("MED", "js,ts", r"\.innerHTML\s*=|res\.sendFile\(|fs\.(readFile|createReadStream)\(.*req\.", "XSS sink / path from request"),
    ("MED", "js,ts", r"Object\.assign\(.*req\.|merge\(.*req\.body|__proto__", "prototype pollution"),
    ("HIGH", "go", r"exec\.Command\(|fmt\.Sprintf\(\s*\"[^\"]*(SELECT|INSERT|UPDATE|DELETE)", "command exec / SQL via Sprintf"),
    ("MED", "go", r"template\.HTML\(|filepath\.Join\(.*r\.(URL|Form)|InsecureSkipVerify", "unescaped HTML / path from request"),
    ("HIGH", "c,h,cpp,cc", r"\b(gets|strcpy|strcat|sprintf|vsprintf)\s*\(|scanf\(\s*\"[^\"]*%s", "unbounded copy"),
    ("HIGH", "c,h,cpp,cc", r"\b(printf|fprintf|syslog)\s*\(\s*(\w+\s*,\s*)?[a-z_]\w*\s*\)", "format string from a variable"),
    ("HIGH", "c,h,cpp,cc", r"\bsystem\s*\(|\bpopen\s*\(", "command execution"),
    ("MED", "c,h,cpp,cc", r"\b(memcpy|read|recv|fgets)\s*\(|\bfree\s*\(|alloca\(", "check length / double free / use after free"),
    ("HIGH", "java,kt", r"Runtime\.getRuntime\(\)\.exec|ProcessBuilder|ObjectInputStream|readObject\(", "command exec / deserialization"),
    ("HIGH", "java,kt", r"(createQuery|executeQuery|prepareStatement)\(.*\+", "SQL concatenation"),
    ("HIGH", "rb", r"\b(eval|system|exec|instance_eval)\b|`.*#\{|Marshal\.load|YAML\.load\(", "code exec / deserialization"),
    ("HIGH", "*", r"(?i)(SELECT|INSERT|UPDATE|DELETE)\b[^;\n]*[\"']\s*(\+|\.|%)\s*\w", "SQL concatenation"),
    ("MED", "*", r"(?i)\b(md5|sha1)\s*\(|random\.(random|randint|choice)|Math\.random|\brand\s*\(", "weak hash / predictable random for a secret?"),
    ("MED", "*", r"(?i)(secret|passw(or)?d|api_?key|token)\s*[:=]\s*[\"'][^\"']{3,}[\"']", "hardcoded secret; same on every team's box"),
    ("LOW", "*", r"(?i)\b(TODO|FIXME|HACK|XXX|backdoor|debug)\b", "author hint"),
]
SKIP_DIRS = {".git", "node_modules", "vendor", "venv", ".venv", "__pycache__", "dist", "build", "static"}
ORDER = {"HIGH": 0, "MED": 1, "LOW": 2}
COMPILED = [(s, set(e.split(",")), re.compile(r), w) for s, e, r, w in RULES]


def scan(root):
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for fn in fns:
            ext = fn.rsplit(".", 1)[-1].lower() if "." in fn else ""
            path = os.path.join(dp, fn)
            try:
                if os.path.getsize(path) > 2_000_000:
                    continue
                lines = open(path, errors="ignore").read().splitlines()
            except OSError:
                continue
            for n, line in enumerate(lines, 1):
                if len(line) > 1000:  # minified
                    continue
                for sev, exts, rx, why in COMPILED:
                    if (ext in exts or ("*" in exts and ext)) and rx.search(line):
                        yield sev, path, n, why, line.strip()[:140]


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--min", choices=["high", "med", "low"], default="low")
    a = ap.parse_args()
    hits = sorted({h for p in a.paths for h in scan(p) if ORDER[h[0]] <= ORDER[a.min.upper()]},
                  key=lambda h: (ORDER[h[0]], h[1], h[2]))
    for sev, path, n, why, src in hits:
        print(f"[{sev}] {path}:{n}  {why}\n       {src}")
    counts = {s: sum(h[0] == s for h in hits) for s in ORDER}
    print(f"\n{counts['HIGH']} high, {counts['MED']} med, {counts['LOW']} low", file=sys.stderr)
    sys.exit(1 if counts["HIGH"] else 0)
