#!/usr/bin/env python3
"""auto_patch.py  --  watch pcaps, classify stolen-flag attacks into known classes,
                      and write a copy-paste patch proposal per (service port, class).

For teams that don't want to think under pressure. It does NOT auto-apply patches
(that is the unsolved problem). It DOES tell you, in plain English, exactly what
to type and where, with a pre-filled defense/deploy_patch.sh invocation.

Rules compliance: proposals constrain input format inside the service code
(Rules §6.2, which explicitly permits regex input validation). No sidecar WAF,
no iptables rules (§6.3, §8.9, §8.11).

  auto_patch.py                            # one scan of pcaps/*.pcap -> proposals in logs/patch-proposals/
  auto_patch.py --loop                     # keep scanning every --interval seconds
  auto_patch.py --once                     # one scan, then exit
  auto_patch.py --selftest                 # offline: synthesize attack traffic, verify every class is caught
  auto_patch.py --list                     # list every attack class and its signatures (for reading)

The classifier recognises these classes (ones APTs actually throw at AD-CTFs):
  json_deser      JSON with __type__/__class__/__reduce__ (Python/Node/Jackson)
  php_unserialize PHP O:N:"Class":N:{...}
  pickle          Python pickle magic bytes / cos\\nsystem gadgets
  path_traversal  ../, %2e%2e, /etc/passwd, C:\\Windows
  sqli            ' OR, UNION SELECT, -- , /*, sleep(), benchmark(
  ssti            {{7*7}}, {% ... %}, ${ ... }, <%= ... %>
  cmd_inject      shell metacharacters in URL params / JSON values
  ssrf            file://, gopher://, dict://, http://127., http://localhost
  xxe             <!ENTITY, SYSTEM "file:
  proto_pollution __proto__, constructor.prototype in JSON
  xxl_java_deser  rO0AB (Base64 of \\xac\\xed\\x00\\x05 Java serialized magic)

For each attack seen, a proposal is written to:
  logs/patch-proposals/svc_<port>_<class>_<ts>.md

The proposal has FOUR options, from safest to most code:
  A. Rotate the related shared secret (if any)             zero coding
  B. Prepend an input validator to the service entry file  3 lines, one paste
  C. Patch the vulnerable handler directly                 requires reading code
  D. Disable the endpoint entirely (if checker doesn't use it)
"""
import argparse, glob, hashlib, json, os, re, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import pcap_search  # same package

LOG_DIR = Path(os.environ.get("LOG_DIR", HERE.parent / "logs"))
PROPOSAL_DIR = LOG_DIR / "patch-proposals"
SERVICE_DIRS = [d for d in os.environ.get("SERVICE_DIRS", "").split() if d and "{{" not in d]


# ---------- attack-class library --------------------------------------------
# Each class: (patterns, name, risk, hint about what to do).
# Patterns are bytes regexes applied to the raw client->server bytes of the flow.
# Risk GREEN = pattern is diagnostic (attacks only), YELLOW = may false-positive on
# weird normal traffic, so the patch should narrow the check to the vulnerable endpoint.

CLASSES = {
    "json_deser": {
        "patterns": [rb'"\s*__(?:type|class|reduce|dict|module|builtins|globals)__\s*"'],
        "name": "JSON deserialization (__type__/__class__/__reduce__)",
        "risk": "GREEN",
        "why": "The service deserialises JSON into live Python / JS / Java objects. "
               "Attacker-supplied class names give arbitrary object creation or RCE.",
        "key_bytes": b'__type__',
    },
    "php_unserialize": {
        "patterns": [rb'O:\d+:"[A-Za-z_][\w\\]*":\d+:\{', rb'(?<![a-z])a:\d+:\{[si]:'],
        "name": "PHP unserialize() gadget chain",
        "risk": "GREEN",
        "why": "The service calls unserialize() on input you control. Combined with the "
               "right class in scope (e.g. Monolog, PHPGGC targets), this is RCE.",
        "key_bytes": b'O:',
    },
    "pickle": {
        "patterns": [rb'^\x80[\x02-\x05]', rb'cnumpy\.core', rb'cos\nsystem', rb'ccopy_reg',
                     rb'c__builtin__\neval', rb'csubprocess\n'],
        "name": "Python pickle deserialization",
        "risk": "GREEN",
        "why": "The service calls pickle.loads() on input you control. Pickle is "
               "Turing-complete; any such call is RCE.",
        "key_bytes": b'\x80\x04',
    },
    "path_traversal": {
        "patterns": [rb'\.\./\.\./', rb'\.\.\\\.\.\\', rb'%2e%2e%2f', rb'%2e%2e/',
                     rb'/etc/passwd', rb'/etc/shadow', rb'/root/\.ssh', rb'C:\\Windows',
                     rb'file:///', rb'\.\.%252f'],
        "name": "Path traversal / local file read",
        "risk": "GREEN",
        "why": "A parameter that should be a short filename is being used to walk up the "
               "directory tree or open an absolute path.",
        "key_bytes": b'../',
    },
    "sqli": {
        # [\s+]+ catches URL-encoded spaces (`+` in query strings). %20 is still just two chars so \s is fine when decoded.
        "patterns": [rb"'[\s+]*(?:or|OR)[\s+]+['\"\d]", rb"UNION[\s+]+(?:ALL[\s+]+)?SELECT",
                     rb"'\s*--", rb"'[+]--", rb'/\*!', rb'\bsleep\s*\(\s*\d', rb'\bbenchmark\s*\(',
                     rb"' or '1'='1", rb'"\s*or\s*"\s*=\s*"'],
        "name": "SQL injection",
        "risk": "YELLOW",  # 'UNION SELECT' may rarely appear in search text
        "why": "User input flows into a SQL string without parameterisation.",
        "key_bytes": b"' OR ",
    },
    "ssti": {
        "patterns": [rb'\{\{\s*[\d\'"]*\s*[*+/-]\s*[\d\'"]', rb'\{%\s*(?:if|for|import)',
                     rb'\$\{\s*(?:T\(|new\s|Runtime)', rb'<%=\s*system', rb'#\{\s*open',
                     rb'\{\{\s*self\.', rb'\{\{\s*config\.'],
        "name": "Server-side template injection (Jinja2 / Twig / Freemarker / ERB)",
        "risk": "GREEN",
        "why": "User input is rendered as a template, not just displayed. {{expr}} runs on the server.",
        "key_bytes": b'{{',
    },
    "cmd_inject": {
        "patterns": [rb'[;&|`]\s*(?:id|ls|cat|whoami|uname|sh|bash|wget|curl|nc)\b',
                     rb'\$\((?:id|ls|cat|whoami|wget|curl|nc)',
                     rb'`(?:id|ls|cat|whoami|wget|curl|nc)'],
        "name": "Command injection via shell metacharacters",
        "risk": "GREEN",
        "why": "A parameter flows into system()/exec()/popen()/subprocess with shell=True.",
        "key_bytes": b';id',
    },
    "ssrf": {
        "patterns": [rb'(?:https?|gopher|dict|file|ftp)://(?:127\.|0\.0\.0\.0|localhost|169\.254\.|\[::1\])',
                     rb'gopher://', rb'file:///', rb'dict://'],
        "name": "Server-side request forgery (SSRF)",
        "risk": "GREEN",
        "why": "The service fetches a URL you control. Pointing it at localhost reaches internal APIs; "
               "file:// reads local files; gopher:// talks to arbitrary TCP services.",
        "key_bytes": b'http://127.',
    },
    "xxe": {
        "patterns": [rb'<!ENTITY', rb'SYSTEM\s+["\']file:', rb'SYSTEM\s+["\']http',
                     rb'<!DOCTYPE[^>]+\[\s*<!ENTITY'],
        "name": "XML external entity (XXE)",
        "risk": "GREEN",
        "why": "The service parses XML with external-entity processing enabled. &xxe; reads local files.",
        "key_bytes": b'<!ENTITY',
    },
    "proto_pollution": {
        "patterns": [rb'"\s*__proto__\s*"', rb'"\s*constructor\s*"\s*:\s*\{\s*"\s*prototype\s*"',
                     rb'"\s*prototype\s*"\s*:\s*\{'],
        "name": "JavaScript prototype pollution",
        "risk": "GREEN",
        "why": "A recursive merge/extend in the service writes __proto__ fields from user JSON, "
               "polluting every object until restart. Often chains to auth bypass or RCE.",
        "key_bytes": b'__proto__',
    },
    "java_deser": {
        # rO0AB is the Base64 of the Java ObjectInputStream magic \xac\xed\x00\x05. The prefix alone is
        # diagnostic (no normal English/HTTP text produces it), so one more char after is enough.
        "patterns": [rb'rO0AB[A-Za-z0-9+/=]', rb'\xac\xed\x00\x05'],
        "name": "Java ObjectInputStream deserialization",
        "risk": "GREEN",
        "why": "The service calls ObjectInputStream.readObject() on input you control. "
               "With Commons-Collections / Spring / Hibernate on the classpath = RCE.",
        "key_bytes": b'rO0AB',
    },
}


# ---------- patch templates per language -----------------------------------
# Snippets that constrain input FORMAT in the service code, per Rules §6.2.
# They go at the top of the service entry file (app.py / index.php / app.js / etc.).

PY_WAF_TEMPLATE = """# --- auto_patch defensive validator ---------------------------------
# Rejects {attack_name}. Rules §6.2: input-format validation inside the service code.
try:
    from flask import request as _apw_req, abort as _apw_abort
    @app.before_request
    def _apw_check():
        body = _apw_req.get_data(cache=True) or b""
        if {check_expr}:
            return "input rejected", 400
except Exception:
    pass
# --------------------------------------------------------------------
"""

PHP_WAF_TEMPLATE = """<?php
// --- auto_patch defensive validator ---------------------------------
// Rejects {attack_name}. Rules §6.2: input-format validation inside the service code.
(function() {{
    $raw = file_get_contents('php://input') ?: '';
    $qs  = $_SERVER['QUERY_STRING'] ?? '';
    foreach ([$raw, $qs] as $src) {{
        if ({check_expr}) {{
            http_response_code(400);
            exit('input rejected');
        }}
    }}
}})();
// --------------------------------------------------------------------
?>
"""

NODE_WAF_TEMPLATE = """// --- auto_patch defensive validator ---------------------------------
// Rejects {attack_name}. Rules §6.2: input-format validation inside the service code.
app.use((req, res, next) => {{
    const raw = (req.rawBody || JSON.stringify(req.body || {{}})) + '|' + (req.url || '');
    if ({check_expr}) return res.status(400).send('input rejected');
    next();
}});
// --------------------------------------------------------------------
"""


def _py_check(cls):
    patterns_lit = ", ".join(repr(p) for p in cls["patterns"])
    return f"any(__import__('re').search(p, body) for p in [{patterns_lit}])"


def _php_check(cls):
    patterns = " || ".join(f"preg_match({_php_regex_literal(p)}, $src)" for p in cls["patterns"])
    return patterns


def _php_regex_literal(p):
    # Turn a Python bytes regex into a PHP PCRE string, using ~...~ delimiters.
    s = p.decode("latin-1")
    s = s.replace("\\", "\\\\").replace("~", "\\~").replace("'", "\\'")
    return f"'~{s}~'"


def _node_check(cls):
    patterns = " || ".join(f"/{_js_regex_body(p)}/.test(raw)" for p in cls["patterns"])
    return patterns


def _js_regex_body(p):
    s = p.decode("latin-1")
    # Escape forward slashes for JS regex literal.
    s = s.replace("/", "\\/")
    return s


def build_patch(cls, language):
    name = cls["name"].replace("'", "\\'")
    if language == "python":
        return PY_WAF_TEMPLATE.format(attack_name=name, check_expr=_py_check(cls))
    if language == "php":
        return PHP_WAF_TEMPLATE.format(attack_name=name, check_expr=_php_check(cls))
    if language == "node":
        return NODE_WAF_TEMPLATE.format(attack_name=name, check_expr=_node_check(cls))
    raise ValueError(f"unknown language: {language}")


# ---------- service detection ----------------------------------------------

def guess_service_dir(port):
    """Pick the SERVICE_DIRS entry whose docker-compose.yml or source hints at this port."""
    port_s = str(port)
    for d in SERVICE_DIRS:
        p = Path(d)
        if not p.is_dir():
            continue
        for sub in list(p.rglob("docker-compose*.yml"))[:3] + list(p.rglob("Dockerfile"))[:3]:
            try:
                if port_s in sub.read_text(errors="ignore"):
                    return str(p)
            except OSError:
                pass
    return SERVICE_DIRS[0] if SERVICE_DIRS else ""


def guess_language(service_dir):
    """Pick a language from the files found in the service dir."""
    p = Path(service_dir) if service_dir else None
    if not p or not p.is_dir():
        return "python"
    counts = {"python": 0, "php": 0, "node": 0}
    for ext, lang in ((".py", "python"), (".php", "php"), (".js", "node"), (".ts", "node"), (".mjs", "node")):
        counts[lang] += sum(1 for _ in p.rglob("*" + ext))
    return max(counts, key=counts.get) if any(counts.values()) else "python"


def guess_entry_file(service_dir, language):
    """Best-guess entry file for each language. User can override in the proposal."""
    p = Path(service_dir) if service_dir else None
    if not p or not p.is_dir():
        return "<service-dir>/" + {"python": "app.py", "php": "index.php", "node": "app.js"}[language]
    candidates = {
        "python": ["app.py", "wsgi.py", "main.py", "server.py", "run.py", "manage.py"],
        "php":    ["index.php", "public/index.php", "app.php"],
        "node":   ["app.js", "server.js", "index.js", "src/app.js", "src/server.js"],
    }[language]
    for name in candidates:
        hits = list(p.rglob(name))
        if hits:
            return str(hits[0])
    return str(p / candidates[0])


# ---------- classification --------------------------------------------------

def classify(c2s):
    """Return list of (class_key, class_def) that match this client payload."""
    hits = []
    for key, cls in CLASSES.items():
        for pat in cls["patterns"]:
            if re.search(pat, c2s, re.MULTILINE):
                hits.append((key, cls))
                break
    return hits


# ---------- proposal writing -----------------------------------------------

def proposal_md(flow, cls_key, cls, service_dir, language, entry_file, patch_body, request_sample):
    """Return (markdown, safe_name, restart_cmd). Written for a tired non-coder:
    one numbered sequence of steps, exact commands, clear rollback at the end.
    """
    safe_name = re.sub(r"[^a-zA-Z0-9_.-]", "_", cls["name"])[:60]
    svc_name = os.path.basename(service_dir.rstrip("/")) if service_dir else "<svc>"
    restart_cmd = f"docker compose -f {service_dir}/docker-compose.yml restart"
    deeper_fix = {
        "json_deser":     "Replace `json.loads(x, object_hook=...)` with plain `json.loads(x)` and parse manually.",
        "php_unserialize":"Replace `unserialize($x)` with `json_decode($x, true)` and change all callers.",
        "pickle":         "Replace `pickle.loads(x)` with `json.loads(x.decode())`. Never pickle untrusted data.",
        "path_traversal": "Validate the filename: `if not re.match(r'^[A-Za-z0-9_.-]+$', name): abort(400)`.",
        "sqli":           "Use parameterised queries: `cur.execute('SELECT ... WHERE id=%s', (id,))` instead of string concat.",
        "ssti":           "Pass user input as a VARIABLE to the template (`render_template(tpl, user=x)`), not INTO it.",
        "cmd_inject":     "Use `subprocess.run([...], shell=False)` with a list of args; never `shell=True` on user input.",
        "ssrf":           "Validate the URL host against an allowlist before fetching; block `127.*`, `169.254.*`, `::1`.",
        "xxe":            "Python: `defusedxml.ElementTree.parse(x)`. PHP: `libxml_disable_entity_loader(true)`. Java: disable DOCTYPE.",
        "proto_pollution":"Use `Map` not `{}`; or lodash `_.mergeWith` with an `__proto__` guard.",
        "java_deser":     "Add `-Djdk.serialFilter='!*'` to the JVM args and allowlist only the DTOs the app actually needs.",
    }.get(cls_key, "See `defense/hardening-snippets/README.md` for this class.")

    sample = request_sample[:400].decode("latin-1").replace("```", "``​`")

    md = (
        f"# ATTACK: {cls['name']} on service :{flow['sport']}\n\n"
        f"- **Risk tag**: {cls['risk']} · pattern seen in the capture\n"
        f"- **Why it works**: {cls['why']}\n"
        f"- **Attacker**: {flow['cip']}:{flow['cport']}  ·  **Seen**: {time.strftime('%H:%M:%S', time.localtime(flow['ts']))}"
        f"  ·  **Flag leaked**: {'YES' if flow['leaked'] else 'no (attempt only)'}\n"
        f"- **Captured request (first 400 bytes)**:\n\n"
        f"  ```\n  {sample}\n  ```\n\n"
        f"Do the steps IN ORDER. If anything fails, jump to the ROLLBACK block at the bottom. "
        f"Nothing here needs you to understand the code.\n\n"
        f"## Step 1 — rotate shared secrets (30 seconds, no coding, biggest ROI)\n\n"
        f"On the vulnbox:\n\n"
        f"```bash\n./lm9edem           # press 'k'\n```\n\n"
        f"Follow each rotation recipe it prints. Most AD-CTF exploits rely on the same framework secret "
        f"(Flask SECRET_KEY / Laravel APP_KEY / JWT secret / Rails secret_key_base / default DB password) "
        f"on every team's box. Rotate those and the pre-written exploit breaks on yours even if the bug stays. "
        f"Run `./lm9edem health` after — every line should say PASS.\n\n"
        f"If the scoreboard shows no more stolen flags from this attack class after Step 1, you are done. "
        f"Only continue to Step 2 if attacks keep coming.\n\n"
        f"## Step 2 — paste a validator at the top of the service entry file (1 minute, no thinking)\n\n"
        f"a) Backup first (snapshot of current code):\n\n"
        f"```bash\ndefense/backup.sh save\n```\n\n"
        f"b) Open the file (ssh into the vulnbox if you are not already on it):\n\n"
        f"```bash\nvim {entry_file}       # or: nano {entry_file}\n```\n\n"
        f"c) At the very top (line 1), paste exactly this block:\n\n"
        f"```{language}\n{patch_body}```\n\n"
        f"d) Save and quit. In vim: press `Esc`, type `:wq`, press `Enter`. In nano: `Ctrl-X`, `Y`, `Enter`.\n\n"
        f"e) Restart the service:\n\n"
        f"```bash\n{restart_cmd}\n```\n\n"
        f"f) Check it still answers:\n\n"
        f"```bash\n./lm9edem health\n```\n\n"
        f"If every line says PASS: you are done. Go back to watching the scoreboard for one round to confirm.\n"
        f"If any line says FAIL: do the ROLLBACK block below.\n\n"
        f"## Step 3 — only if Steps 1-2 did not stop the bleed (needs reading code)\n\n"
        f"Open `{entry_file}` (or the top file in `logs/code_scan.txt` — the kit already ranked the risky lines). "
        f"Change the specific unsafe call this way: {deeper_fix}\n\n"
        f"Then back up and restart as in Step 2b-f.\n\n"
        f"## Step 4 — if the checker does NOT use the vulnerable endpoint, disable it\n\n"
        f"Look at `logs/monitor.log` or the service's access log and search for the URL path from the captured "
        f"request above. If the checker never requests it, comment out that route's handler in `{entry_file}` "
        f"and restart. SLA stays green, exploit dies.\n\n"
        f"## ROLLBACK (if any step broke the service)\n\n"
        f"```bash\ndefense/backup.sh list                                          # find the newest snapshot of {svc_name}\n"
        f"defense/backup.sh restore backups/{svc_name}-prepatch-<timestamp>.tgz {service_dir}   # code only, data kept\n"
        f"{restart_cmd}\n"
        f"./lm9edem health\n```\n\n"
        f"`backup.sh restore` restores the service CODE only; the service's data (where the flags live) is "
        f"left alone, so no stored flag is lost. Never pass `--full` unless the service cannot start at all.\n"
    )
    return md, safe_name, restart_cmd


def write_proposal(flow, cls_key, cls, state_seen):
    key = f"svc{flow['sport']}_{cls_key}"
    if key in state_seen:
        return None
    state_seen.add(key)
    service_dir = guess_service_dir(flow["sport"])
    language = guess_language(service_dir)
    entry_file = guess_entry_file(service_dir, language)
    patch_body = build_patch(cls, language)
    md, safe_name, _deploy = proposal_md(flow, cls_key, cls, service_dir, language, entry_file,
                                         patch_body, flow["c2s"])
    PROPOSAL_DIR.mkdir(parents=True, exist_ok=True)
    out = PROPOSAL_DIR / f"svc{flow['sport']}_{cls_key}_{int(flow['ts'])}.md"
    out.write_text(md, encoding="utf-8")
    return out


def load_state(state_path):
    try:
        return set(state_path.read_text().split())
    except OSError:
        return set()


def save_state(state_path, seen):
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state_path.write_text("\n".join(sorted(seen)))


def scan(flag_regex, pcap_glob, state_seen, verbose=True):
    flag_re = re.compile(flag_regex.encode()) if flag_regex and "{{" not in flag_regex else None
    paths = sorted(glob.glob(pcap_glob))
    if not paths:
        if verbose:
            print(f"auto_patch: no pcaps match {pcap_glob} yet (capture needs to run on the vulnbox)", flush=True)
        return 0
    flows = pcap_search.load(paths, flag_re)
    new = 0
    for f in flows:
        # Consider every flow, but prioritise ones that stole a flag.
        if not f["c2s"]:
            continue
        hits = classify(f["c2s"])
        if not hits:
            continue
        for cls_key, cls in hits:
            # If a flag is known to leak, always propose. Otherwise, propose only for high-risk classes.
            if not f["leaked"] and cls["risk"] != "GREEN":
                continue
            out = write_proposal(f, cls_key, cls, state_seen)
            if out:
                new += 1
                if verbose:
                    tag = "FLAG-OUT" if f["leaked"] else "attempt"
                    print(f"auto_patch: {tag} on :{f['sport']} -> {cls['name']}  ->  {out}", flush=True)
    return new


# ---------- selftest --------------------------------------------------------

def synth_pcap(path, examples):
    """Write a tiny pcap containing one attack per example (host->192.168.0.10:PORT)."""
    import struct
    PCAP = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1)
    body = b""
    now = int(time.time())
    for i, (port, payload) in enumerate(examples):
        sip = b"\x0a\x00\x00\x01"; dip = b"\x0a\x00\x00\x02"
        sport = 40000 + i
        tcp_hdr = struct.pack(">HHII", sport, port, 100, 0) + b"\x50\x18\xff\xff\x00\x00\x00\x00"
        ip_total = 20 + len(tcp_hdr) + len(payload)
        ip_hdr = struct.pack(">BBHHHBBH", 0x45, 0, ip_total, 0, 0, 64, 6, 0) + sip + dip
        eth = b"\x00" * 12 + b"\x08\x00"
        pkt = eth + ip_hdr + tcp_hdr + payload
        body += struct.pack("<IIII", now + i, 0, len(pkt), len(pkt)) + pkt
    Path(path).write_bytes(PCAP + body)


SELFTEST_CASES = [
    ("json_deser",     8081, b'POST /x HTTP/1.1\r\nHost: v\r\nContent-Type: application/json\r\n\r\n{"__type__":"RCE","cmd":"id"}\n'),
    ("php_unserialize",8082, b'POST /y HTTP/1.1\r\nHost: v\r\n\r\ndata=O:4:"Evil":1:{s:3:"cmd";s:2:"id";}'),
    ("pickle",         8083, b'\x80\x04cnumpy.core.multiarray\n\x00'),
    ("path_traversal", 8084, b'GET /read?f=../../../../etc/passwd HTTP/1.1\r\n\r\n'),
    ("sqli",           8085, b"GET /u?id=1'+UNION+SELECT+1,2,3--+ HTTP/1.1\r\n\r\n"),
    ("ssti",           8086, b'GET /r?n={{7*7}} HTTP/1.1\r\n\r\n'),
    ("cmd_inject",     8087, b'GET /ping?h=1.1.1.1;id HTTP/1.1\r\n\r\n'),
    ("ssrf",           8088, b'GET /fetch?u=http://127.0.0.1:6379/ HTTP/1.1\r\n\r\n'),
    ("xxe",            8089, b'POST /xml HTTP/1.1\r\n\r\n<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><a>&x;</a>'),
    ("proto_pollution",8090, b'POST /m HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{"__proto__":{"isAdmin":true}}'),
    ("java_deser",     8091, b'POST /j HTTP/1.1\r\n\r\ndata=rO0ABXNy'),
]


def selftest():
    import tempfile
    tmp = Path(tempfile.mkdtemp(prefix="apw-"))
    pcap = tmp / "t.pcap"
    synth_pcap(pcap, [(p, payload) for _, p, payload in SELFTEST_CASES])
    global PROPOSAL_DIR
    PROPOSAL_DIR = tmp / "proposals"
    state = set()
    # Direct classification on each payload (bypasses pcap reconstruction uncertainties)
    missed = []
    for key, port, payload in SELFTEST_CASES:
        got = [k for k, _ in classify(payload)]
        if key not in got:
            missed.append(f"  classifier missed {key} (got {got}) on payload: {payload[:60]!r}")
    # Patch templates for each language
    for key, cls in CLASSES.items():
        for lang in ("python", "php", "node"):
            try:
                body = build_patch(cls, lang)
                assert "{check_expr}" not in body and "{attack_name}" not in body, f"{key}/{lang} left placeholder"
                # Validate the python template compiles (we are running python)
                if lang == "python":
                    compile(body, "<waf>", "exec")
            except Exception as e:
                missed.append(f"  build_patch({key}, {lang}) failed: {e}")
    # End to end: scan the synthetic pcap and count proposals
    before = {p.name for p in PROPOSAL_DIR.glob("*.md")} if PROPOSAL_DIR.exists() else set()
    scan(r"UNREACHABLE_PATTERN_NOT_IN_PCAP", str(pcap), state, verbose=False)
    after = {p.name for p in PROPOSAL_DIR.glob("*.md")} if PROPOSAL_DIR.exists() else set()
    produced = after - before
    # Non-leaking YELLOW classes are skipped by scan(), so we expect len(GREEN cases) proposals.
    green_cases = [k for k, _, _ in SELFTEST_CASES if CLASSES[k]["risk"] == "GREEN"]
    if len(produced) < len(green_cases):
        missed.append(f"  scan produced {len(produced)} proposals, expected >= {len(green_cases)} (missing one or more GREEN classes)")
    # Report
    if missed:
        print("SELFTEST FAILED:")
        for m in missed:
            print(m)
        return 1
    print(f"SELFTEST PASSED: {len(SELFTEST_CASES)} attack classes classified, "
          f"{len(CLASSES)*3} patch templates build cleanly, {len(produced)} proposals written.")
    print(f"sample proposal: {sorted(produced)[0] if produced else '(none)'}")
    return 0


# ---------- main ------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--pcaps", default=os.environ.get("PCAP_DIR", "pcaps") + "/*.pcap")
    ap.add_argument("--flag-regex", default=os.environ.get("FLAG_REGEX", ""))
    ap.add_argument("--state", default=str(LOG_DIR / "auto_patch.seen"))
    ap.add_argument("--interval", type=float, default=15)
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--loop", action="store_true")
    ap.add_argument("--list", action="store_true", help="print every attack class and its signatures")
    ap.add_argument("--selftest", action="store_true", help="offline: synthesize traffic, verify classifier and templates")
    args = ap.parse_args()

    if args.selftest:
        raise SystemExit(selftest())

    if args.list:
        for k, cls in CLASSES.items():
            print(f"[{cls['risk']}] {k:17s} {cls['name']}")
            for p in cls["patterns"]:
                print(f"     signature: {p!r}")
            print(f"     why:       {cls['why']}")
        return 0

    state_path = Path(args.state)
    seen = load_state(state_path)

    def one():
        n = scan(args.flag_regex, args.pcaps, seen)
        if n:
            save_state(state_path, seen)
        return n

    if args.once or not args.loop:
        one()
        return 0

    print(f"auto_patch: watching {args.pcaps} every {args.interval:.0f}s. "
          f"Proposals go to {PROPOSAL_DIR}/. Ctrl-C to stop.", flush=True)
    while True:
        one()
        time.sleep(args.interval)


if __name__ == "__main__":
    raise SystemExit(main())
