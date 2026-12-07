#!/usr/bin/env python3
"""Shared-secret checker: finds application secrets baked into the services and says how to rotate each one safely.
Every team runs an identical vulnbox, so a SECRET_KEY, JWT key, APP_KEY or default password found here is the same
on every other team's box: anyone who reads the code can forge sessions and tokens on all of them.

  secrets_check.py [DIR ...]          # default: SERVICE_DIRS from the environment
  secrets_check.py --json             # machine-readable list (values masked)
  secrets_check.py --report [FILE]    # also write the text report (default $LOG_DIR/secrets-report.txt)
  secrets_check.py --no-docker        # skip `docker inspect` of running containers (also: SECRETS_NO_DOCKER=1)
  secrets_check.py --selftest

Values are never printed in full (screens are recorded): at most the first 3 characters and the length.
Exit code 1 when a weak or default secret is found, else 0. Offline, stdlib only, read-only.
Reuse: scan(paths) -> [dict], RECIPES[kind], steps(finding, new) -> [(text, command)].
"""
import argparse, base64, bisect, hashlib, hmac, json, os, re, shlex, shutil, subprocess, sys

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_DIRS = {"node_modules", ".git", "vendor", "venv", ".venv", "__pycache__"}
CODE_EXTS = {".py", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx", ".php", ".rb", ".go", ".java"}
CONF_EXTS = {".env", ".yml", ".yaml", ".json", ".ini", ".conf", ".toml", ".properties"}
KEY_EXTS = {".pem", ".key"}  # scanned for private keys only
ENV_TEMPLATES = {"example", "sample", "template", "dist", "tpl", "defaults"}
COMPOSE_RE = re.compile(r"^(docker-)?compose(\.[\w-]+)?\.ya?ml$", re.I)
MAX_BYTES, MAX_FILES, MAX_LINE = 1_000_000, 50_000, 2000

KINDS = ("admin_password", "jwt_secret", "flask_secret", "django_secret", "laravel_app_key", "session_secret",
         "private_key", "db_password", "generic_secret")  # also the impact order inside a service
_SALT = os.urandom(16)  # fingerprints group equal values within one run and cannot be reversed afterwards

# ---------------------------------------------------------------- detection
# variable name (upper-cased, '.' and '-' turned into '_', camelCase kept: jwtSecret -> JWTSECRET) -> kind, first match wins
NAME_RULES = [(k, re.compile(r)) for k, r in (
    ("django_secret", r"DJANGO_SECRET(_?KEY)?$"),
    ("laravel_app_key", r"^APP_KEY$"),
    ("jwt_secret", r"JWT_?(SECRET|KEY|SIGNING_?KEY|TOKEN_?SECRET)(_?KEY)?$|(^|_)(TOKEN_?SECRET|SIGNING_?KEY|SECRET_?KEY_?JWT|(ACCESS|REFRESH)_?TOKEN_?SECRET)$"),
    ("session_secret", r"(SESSION|COOKIE)_?(SECRET|KEY|SIGNING_?KEY)S?$|SECRET_?KEY_?BASE$"),
    ("flask_secret", r"^((APP|FLASK)_)?SECRET_?KEY$|^APP_SECRET$"),
    ("db_password", r"(^|_)(POSTGRES|PG|MYSQL|MYSQL_ROOT|MARIADB|MARIADB_ROOT|MONGO|MONGO_INITDB_ROOT|MONGODB|DB|DATABASE|DATASOURCE|REDIS|SQL)_?(PASS(WORD|WD)?|PWD)$"),
    ("admin_password", r"(^|_)(ADMIN|SUPERUSER|ROOT|DEFAULT)_?(PASS(WORD|WD)?|PWD)$"),
    ("generic_secret", r"(API_?KEY|ACCESS_?KEY|AUTH_?KEY|PRIVATE_?KEY|SECRET(_?KEY)?|TOKEN|PASS(WORD|WD)?)$"),
)]
# NAME op VALUE  (python/js/php/yaml/env/json/properties/toml/ini); op '=' never matches '=='
ASSIGN = re.compile(r"""(?<![\w])\$?(?P<kq>['"]?)(?P<name>[A-Za-z_][\w.-]*)(?P=kq)\]?\s*(?:=>|:=|=(?!=)|:(?![:/]))[ \t]*""")
# env lookups with a literal fallback: os.environ.get("SECRET_KEY", "dev") -> the fallback is what runs on every box
FALLBACK = [re.compile(r) for r in (
    r"""(?:os\.environ\.get|os\.getenv|environ\.get|\bgetenv|\benv|ENV\.fetch|\bconfig)\(\s*['"](?P<name>\w+)['"]\s*,\s*(?:default\s*=\s*)?""",
    r"""process\.env\.(?P<name>\w+)\s*(?:\|\||\?\?)\s*""",
    r"""process\.env\[\s*['"](?P<name>\w+)['"]\s*\]\s*(?:\|\||\?\?)\s*""",
    r"""getenv\(\s*['"](?P<name>\w+)['"]\s*\)\s*(?:\?:|\?\?|\|\|)\s*""",
    r"""ENV\[\s*['"](?P<name>\w+)['"]\s*\]\s*\|\|\s*""",
    r"""\bdefine\(\s*['"](?P<name>\w+)['"]\s*,\s*""",
)]
DB_URL = re.compile(r"""(?i)\b(?P<scheme>postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver)(?:\+\w+)?://(?P<user>[^:@/\s'"]*):(?P<v>[^@/\s'"]+)@""")
DB_CONNECT = re.compile(r"(?i)connect\s*\(|createConnection|createPool|create_engine|MongoClient|new\s+PDO|mysqli|DriverManager|\bpsycopg|sql\.Open")
REDIS_CONF = re.compile(r"^\s*(?P<name>requirepass|masterauth)\s+(?P<v>\S+)")
# hard-coded password comparisons
CMP_L = re.compile(r"""(?i)(?P<side>[\w$.\[\]'"]*(?:pass|pwd)[\w$.\[\]'"]*)\s*(?:===?|!==?)\s*""")
CMP_R = re.compile(r"""(?P<q>['"])(?P<v>[^'"\n]{3,128})(?P=q)\s*(?:===?|!==?)\s*(?P<side>\$?[\w.\[\]'"]+)""")
CMP_FN = re.compile(r"(?i)\b(?:strcmp|strcasecmp|hash_equals|compare_digest|safe_str_cmp|timingSafeEqual)\s*\(")
JAVA_EQ = re.compile(r"""(?i)(?P<q>")(?P<v>[^"\n]{3,128})"\.equals(?:IgnoreCase)?\(\s*\w*(?:pass|pwd)\w*\s*\)|(?:\w*(?:pass|pwd)\w*)\.equals(?:IgnoreCase)?\(\s*"(?P<v2>[^"\n]{3,128})"\s*\)""")
NOT_PW_SIDE = re.compile(r"(?i)(type|length|len|name|label|key|id|field|hash|policy|reset|confirm\w*)['\"\]]*$")
COMMENT = re.compile(r"^\s*(#|//|/\*|\*|--|;|<!--|REM\b)")
PEM = re.compile(r"-----BEGIN (?P<name>(?:[A-Z0-9]+ )*PRIVATE KEY)(?: BLOCK)?-----(?P<body>[\s\S]{0,20000}?)-----END")
# calls whose N-th argument is the key: (extensions, call regex ending at '(', argument index or None = any, kind)
JS = {".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"}
CALLS = [(e, re.compile(r), i, k) for e, r, i, k in (
    ({".py"}, r"\bjwt\.(?:encode|decode)\s*\(", 1, "jwt_secret"),
    (JS, r"\bjwt\.(?:sign|verify)\s*\(", 1, "jwt_secret"),
    (JS, r"\bcookieParser\s*\(", 0, "session_secret"),
    ({".php"}, r"\bJWT::(?:encode|decode)\s*\(", 1, "jwt_secret"),
    ({".php"}, r"\bnew\s+Key\s*\(", 0, "jwt_secret"),
    ({".php"}, r"(?i)\b(?:new\s+mysqli|mysqli_connect|new\s+PDO)\s*\(", 2, "db_password"),
    ({".rb"}, r"\bJWT\.(?:encode|decode)\s*\(", 1, "jwt_secret"),
    ({".go"}, r"\.SignedString\s*\(", 0, "jwt_secret"),
    ({".go"}, r"\bsessions\.NewCookieStore\s*\(", 0, "session_secret"),
    ({".java"}, r"\bAlgorithm\.HMAC(?:256|384|512)\s*\(", 0, "jwt_secret"),
    ({".java"}, r"\b(?:signWith|setSigningKey|hmacShaKeyFor)\s*\(", None, "jwt_secret"),
    ({".py"}, r"\bcreate_superuser\s*\(", 2, "admin_password"),
)]
PY_KEY_KW = re.compile(r"(?:key|secret|secret_key|signing_key|password)\s*=\s*")
TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|specs?|fixtures?|testdata|e2e)/|(^|/)(test_[^/]*|[^/]*_test\.\w+|[^/]*\.(test|spec)\.\w+|conftest\.py)$")
SESSION_LIBS = re.compile(r"express-session|cookie-session|koa-session|@fastify/(?:secure-)?session|fastify-(?:secure-)?session|@fastify/cookie|iron-session")

# ---------------------------------------------------------------- weakness
DEFAULTS = {
    "changeme", "change_me", "change-me", "changeit", "secret", "secrets", "password", "passwd", "pass", "admin", "administrator",
    "root", "toor", "dev", "development", "test", "testing", "default", "supersecret", "super-secret", "super_secret", "s3cr3t",
    "s3cret", "secr3t", "example", "your-secret-key", "your_secret_key", "yoursecretkey", "secretkey", "secret-key", "secret_key",
    "mysecret", "my-secret", "my_secret", "mysecretkey", "keyboard cat", "postgres", "mysql", "guest", "123456", "12345678",
    "password123", "admin123", "qwerty", "letmein", "jwt_secret", "jwtsecret", "jwt-secret", "notsecret", "insecure", "key",
    "foobar", "hunter2", "flask", "django", "laravel", "shhhh", "topsecret", "top-secret", "please-change-me", "abc123",
}
TELLTALE = ("secret", "passw", "changeme", "change_me", "change-me", "changethis", "insecure", "example", "default", "dummy",
            "sample", "replace", "your-", "your_", "keyboard", "admin", "test", "qwerty", "letmein")


def weakness(v, kind):
    """Why the value is weak (a short reason that does not reveal it), or ''."""
    low = v.lower()
    if low.startswith("django-insecure-"):
        return "Django's generated 'django-insecure-' placeholder key"
    if low in DEFAULTS:
        return "a well-known default value"
    if kind != "private_key" and len(v) < 16:
        return f"short ({len(v)} characters)"
    if kind != "private_key" and any(w in low for w in TELLTALE):
        return "made of guessable words"
    if len(set(v)) <= 3:
        return "very little variety"
    return ""


def mask(v):
    """First 3 characters (fewer for short values, so a short secret is never shown whole) + '…' + length."""
    return f"{v[:min(3, len(v) // 4)]}…({len(v)})"


# ---------------------------------------------------------------- recipes
GEN = {
    "hex32": ("python3 -c 'import secrets; print(secrets.token_hex(32))'", lambda s: s.token_hex(32)),
    "urlsafe50": ("python3 -c 'import secrets; print(secrets.token_urlsafe(50))'", lambda s: s.token_urlsafe(50)),
    "hex16": ("python3 -c 'import secrets; print(secrets.token_hex(16))'", lambda s: s.token_hex(16)),
    "laravel": ("python3 -c 'import base64, secrets; print(\"base64:\" + base64.b64encode(secrets.token_bytes(32)).decode())'",
                lambda s: "base64:" + base64.b64encode(s.token_bytes(32)).decode()),
    "key": ("openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048", None),
}
SAFE = "Safe to rotate: it logs everyone out once; the checker logs in again each round."
EDIT = ("Edit {where}: put the new value in place of the old one (same variable {name}, keep the quotes).", "")
RESTART = ("Restart so the service reads it:", "{restart}")
WATCH = ("Watch one round: the service must stay up. If the checker fails to read back flags stored before the change, put the old value back and restart.", "")
RECIPES = {
    "flask_secret": {"label": "Flask SECRET_KEY", "risk": SAFE, "gen": "hex32",
                     "steps": [EDIT, RESTART, WATCH], "note": "It signs the Flask session cookie: anyone with the old value can forge a login as any user."},
    "django_secret": {"label": "Django SECRET_KEY", "risk": SAFE, "gen": "urlsafe50",
                      "steps": [EDIT, RESTART, WATCH], "note": "It signs sessions, password-reset links and signed cookies. Password hashes do not depend on it."},
    "jwt_secret": {"label": "JWT signing key", "risk": SAFE, "gen": "hex32",
                   "steps": [EDIT, ("If more than one place uses this value (another service checks the same tokens), change all of them to the same new value.", ""), RESTART, WATCH],
                   "note": "With the old key anyone can sign a token for any user, including admin."},
    "laravel_app_key": {"label": "Laravel APP_KEY", "risk": SAFE + " Exception: values the app stored encrypted with it become unreadable.", "gen": "laravel",
                        "steps": [("First check the app does not store encrypted data with it: grep for Crypt::, encrypt( and 'encrypted' casts in app/. If it does, leave it.", "grep -rnE \"Crypt::|encrypt\\(|'encrypted'\" {dir}"),
                                  ("Edit {where}: set APP_KEY to the new value (the base64: prefix is part of it).", ""),
                                  ("If the config is cached, clear it inside the container: php artisan config:clear", ""), RESTART, WATCH],
                        "note": "It encrypts Laravel session and remember-me cookies: the old key lets anyone forge them."},
    "session_secret": {"label": "session / cookie secret", "risk": SAFE, "gen": "hex32",
                       "steps": [EDIT, RESTART, WATCH], "note": "It signs the session cookie: the old value lets anyone forge a session."},
    "db_password": {"label": "database password",
                    "risk": "Rotate ONLY if you change it in the database and in every app config together; a mismatch takes the service down (lost SLA). If the database port is not reachable from the network (not published: docker compose ps, ss -ltn), leave it.",
                    "gen": "hex16",
                    "steps": [("Every place with this same value must get the same new value: {where}.", ""),
                              ("Change it inside the running database first (a database container's *_PASSWORD variable only applies when its data volume is created; editing the file alone changes nothing). Open a database shell:", "{dbshell}"),
                              ("and run:", "{dbsql}"),
                              ("Edit every place listed above with the same new value.", ""),
                              ("Restart the app and the database together:", "{restart}"),
                              ("Watch one round. If the service goes down, put the old value back everywhere at once and restart.", "")],
                    "note": "Matters only if the database is reachable by other teams, or the password is reused elsewhere."},
    "admin_password": {"label": "admin / default password",
                       "risk": "Change it, but first check the checker does not log in as admin (read the service and checker docs); if unsure, leave it.",
                       "gen": "hex16",
                       "steps": [("Check the checker does not use this account: read the service description and look for logins from the gameserver address in the traffic. If unsure, stop here.", ""),
                                 ("Edit {where}: put the new value in place of the old one.", ""),
                                 ("If the admin user was created in the database at first start, the file alone changes nothing: change the password in the app's admin page or user table too.", ""),
                                 RESTART, WATCH],
                       "note": "Every other team knows this password from their own copy of the code."},
    "private_key": {"label": "private key", "risk": "Regenerate only if nothing external (the checker) pins the matching public key or certificate; if unsure, leave it.",
                    "gen": "key",
                    "steps": [("Check nothing outside this box pins the public key (a checker that verifies signatures or pins a TLS certificate). If unsure, stop here.", ""),
                              ("Make a new key of the same type, keep the old one to roll back:", "{keygen}"),
                              ("If the key is pasted inside {file} rather than being its own file, replace the text between the BEGIN and END lines with the new key. A TLS key needs a new certificate too.", ""),
                              RESTART, WATCH],
                    "note": "Every team has the same private key: they can sign tokens or decrypt traffic as your service."},
    "generic_secret": {"label": "possible secret (API key / token)",
                       "risk": "Lowest confidence. Rotate only if this service both issues and checks the value (an internal token); if the checker or another service sends it, changing it breaks the checker. If unsure, leave it.",
                       "gen": "hex32", "steps": [EDIT, RESTART, WATCH], "note": "A literal assigned to a secret-looking name; read the code to see what it protects."},
}


def new_value(kind):
    import secrets
    fn = GEN[RECIPES[kind]["gen"]][1]
    return fn(secrets) if fn else ""


def db_engine(name):
    n = name.upper()
    for key, eng in (("POSTGRES", "pg"), ("PG", "pg"), ("MYSQL", "my"), ("MARIADB", "my"), ("MONGO", "mongo"), ("REDIS", "redis"), ("REQUIREPASS", "redis")):
        if key in n:
            return eng
    return ""


def steps(f, new):
    """[(text, command)] for one finding; `new` is the replacement value or a placeholder such as '<new value>'."""
    r = RECIPES[f["kind"]]
    where = f"{f['file']}:{f['line']}" if f["line"] else f["file"]
    if f.get("also"):
        where += " and " + ", ".join(f["also"])
    eng = db_engine(f.get("name", ""))
    shell, sql = {
        "pg": ("docker compose exec <db service> psql -U <user>", f"ALTER USER <user> WITH PASSWORD '{new}';"),
        "my": ("docker compose exec <db service> mysql -u root -p", f"ALTER USER '<user>'@'%' IDENTIFIED BY '{new}'; FLUSH PRIVILEGES;"),
        "mongo": ("docker compose exec <db service> mongosh -u <user> -p", f'db.getSiblingDB("admin").changeUserPassword("<user>", "{new}")'),
        "redis": ("docker compose exec <db service> redis-cli", f'AUTH <old password>   then   CONFIG SET requirepass "{new}"'),
    }.get(eng, ("the database's own client (psql, mysql, mongosh...)", f"ALTER USER <user> ... password '{new}'"))
    kf = shlex.quote(f["file"]) if f["source"] == "file" else "<key file>"
    if "OPENSSH" in f.get("name", ""):
        keygen = f"cp {kf} {kf}.old && ssh-keygen -t ed25519 -N '' -f {kf}.new && mv {kf}.new {kf}"
    else:
        algo = "-algorithm EC -pkeyopt ec_paramgen_curve:P-256" if f.get("name", "").startswith("EC ") else "-algorithm RSA -pkeyopt rsa_keygen_bits:2048"
        keygen = f"cp {kf} {kf}.old && openssl genpkey {algo} -out {kf}.new && mv {kf}.new {kf}"
    v = {"where": where, "name": f.get("name") or "?", "file": f["file"], "restart": f["restart"], "dbshell": shell, "dbsql": sql,
         "keygen": keygen, "dir": shlex.quote(f.get("compose_dir") or os.path.dirname(f["file"]) or ".")}
    out = []
    for text, cmd in r["steps"]:
        if cmd == "{restart}" and not f["restart"]:
            out.append(("Restart the service however it runs (systemctl restart <unit>, or stop and start its process).", ""))
            continue
        out.append((text.format(**v), cmd.format(**v)))
    return out


# ---------------------------------------------------------------- parsing helpers
def literal_at(s, j, conf):
    """(value, end) of the literal starting at s[j], or None. Unquoted values only count in config files."""
    m = re.match(r"""\[\]byte\(\s*|[bBrRuU]{1,2}(?=['"])""", s[j:])
    if m:
        j += m.end()
    if j < len(s) and s[j] in "'\"`":
        q, k = s[j], j + 1
        while k < len(s) and s[k] != q:
            k += 2 if s[k] == "\\" else 1
        return (s[j + 1:k], k + 1) if k < len(s) else None
    if s.startswith("[", j):  # keys: ['first', 'second'] -> the first element
        m = re.match(r"\[\s*", s[j:])
        r = literal_at(s, j + m.end(), False)
        return r
    if conf:
        m = re.match(r"\$\{[^}\n]*\}|[^\s'\"#,;}\]]+", s[j:])
        if m:
            return m.group(0), j + m.end()
    return None


def usable(v):
    """The literal if it is a real value, None for references, placeholders and empties."""
    v = v.strip()
    if v.startswith("${"):  # ${VAR:-default}: the default runs when VAR is not set
        m = re.fullmatch(r"\$\{\w+:?-([^}]*)\}", v)
        return usable(m[1]) if m else None
    if len(v) < 3 or re.match(r"(\$|%\(|\{\{|<%|#\{|process\.env|os\.environ|ENV\[)", v) or "{{" in v or "${" in v:
        return None
    if v.lower() in ("none", "null", "nil", "true", "false", "undefined", "required", "optional"):
        return None
    if re.fullmatch(r"<[^<>]*>|\{\w*\}|\*+|x{3,}|X{3,}|\.{3,}|…+|-+|%[sd]", v):
        return None
    return v


def generic_ok(v, name):
    """Extra filters for the lowest-confidence bucket: 8+ characters, one token, not a label/path/URL/variable name."""
    low = v.lower()
    if len(v) < 8 or re.search(r"\s", v) or low == name.lower() or low.replace("_", "") == name.lower().replace("_", ""):
        return False
    if re.match(r"(https?://|/|\./|\.\./|~/)", v) or re.fullmatch(r"[A-Z]+(_[A-Z0-9]+)*", v) or re.fullmatch(r"[A-Z][a-z]+", v):
        return False
    return not re.fullmatch(r"[a-z]+(\.[a-z_]+)+", v)  # config.key reference written as a string


def classify(name, path, flags, line, section=""):
    n = re.sub(r"[.\-]", "_", name.lstrip("$")).upper()
    ext = os.path.splitext(path)[1].lower()
    if re.search(r"CSRF|XSRF", n):
        return None
    if flags.get("session") and n in ("SECRET", "KEYS"):
        return "session_secret"
    if ext == ".py" and name.lower().endswith(".secret_key"):
        return "django_secret" if flags.get("django") else "flask_secret"
    kind = next((k for k, rx in NAME_RULES if rx.search(n)), None)
    if kind == "session_secret" and ext in CODE_EXTS and "SECRET" not in n:
        return None  # SESSION_KEY / COOKIE_KEY in code is usually a storage or cookie *name*
    if kind == "flask_secret":
        if ext == ".py":
            return "django_secret" if flags.get("django") else "flask_secret"
        if ext in CODE_EXTS:
            return "generic_secret"
    if kind == "generic_secret" and re.search(r"PASS(WORD|WD)?$|PWD$", n):
        if DB_CONNECT.search(line) or re.search(r"(?i)db|database|mysql|postgres|mongo|redis", section):
            return "db_password"
        if re.search(r"(?i)\badmin\b", line):
            return "admin_password"
    return kind


def call_args(text, i, limit=3000):
    """[(offset, raw)] top-level arguments of the call whose '(' ends at text[i]; [] if it does not close."""
    depth, out, start, k, end = 0, [], i, i, min(len(text), i + limit)
    while k < end:
        c = text[k]
        if c in "'\"`":
            q, k = c, k + 1
            while k < end and text[k] != q:
                k += 2 if text[k] == "\\" else 1
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                out.append((start, text[start:k]))
                return out if out != [(i, "")] else []
            depth -= 1
        elif c == "," and depth == 0:
            out.append((start, text[start:k]))
            start = k + 1
        k += 1
    return []


def lit_arg(raw, py):
    """(value, offset) when the argument is exactly one string literal (optionally []byte(..) / .getBytes() / b'..')."""
    s = raw.lstrip()
    off = len(raw) - len(s)
    if py:
        m = PY_KEY_KW.match(s)
        if m:
            s, off = s[m.end():], off + m.end()
        elif re.match(r"\w+\s*=(?!=)", s):
            return None
    r = literal_at(s, 0, False)
    if not r or not re.fullmatch(r"\)?(\s*\.\s*\w+\([^()]*\))*", s[r[1]:].strip()):
        return None
    return r[0], off


def strip_comment(line, ext, conf):
    """The line without a trailing comment (quote-aware): '#' for python/ruby/php/config, '//' for C-like code."""
    marks = ("#",) if conf or ext in (".py", ".rb") else ("#", "//") if ext == ".php" else ("//",) if ext in CODE_EXTS else ()
    if not marks:
        return line
    q, k = "", 0
    while k < len(line):
        c = line[k]
        if q:
            if c == "\\":
                k += 1
            elif c == q:
                q = ""
        elif c in "'\"`":
            q = c
        elif "//" in marks and line.startswith("//", k) and (k == 0 or line[k - 1] != ":"):  # keep scheme://
            return line[:k]
        elif "#" in marks and c == "#" and (k == 0 or line[k - 1] in " \t"):
            return line[:k]
        k += 1
    return line


def file_type(fn):
    low = fn.lower()
    if low == "dockerfile" or low.startswith("dockerfile.") or low.endswith(".dockerfile"):
        return "conf"
    if low == ".env" or (low.startswith(".env.") and low.rsplit(".", 1)[-1] not in ENV_TEMPLATES):
        return "conf"
    ext = os.path.splitext(low)[1]
    return "code" if ext in CODE_EXTS else "conf" if ext in CONF_EXTS else "key" if ext in KEY_EXTS else None


def scan_text(text, path, ft, is_test=False):
    """Yield raw findings {kind, name, line, _v} for one file. In test files the low-confidence
    buckets (generic_secret, password comparisons) are dropped: fixtures are not what the service runs."""
    starts = [0] + [m.end() for m in re.finditer(r"\n", text)]
    line_of = lambda pos: bisect.bisect_right(starts, pos)
    lines = text.split("\n")
    seen = set()

    def hit(kind, name, ln, v):
        if is_test and (kind == "generic_secret" or name == "password compare"):
            return None
        if kind and v is not None and (ln, v) not in seen:
            seen.add((ln, v))
            return {"kind": kind, "name": name, "line": ln, "_v": v}

    for m in PEM.finditer(text):
        body = re.sub(r"\\[nr]|[\s'\"+,]|^Proc-Type:.*$|^DEK-Info:.*$", "", m["body"], flags=re.M)
        first = lines[line_of(m.start()) - 1]
        if len(body) >= 64 and not (COMMENT.match(first) and not first.lstrip().startswith("-----")):  # '-----BEGIN' is not a '--' comment
            f = hit("private_key", m["name"], line_of(m.start()), body)
            if f:
                yield f
    if ft == "key":
        return
    low = text.lower()
    base = os.path.basename(path).lower()
    flags = {"django": bool(re.match(r"settings.*\.py$", base) or os.path.basename(os.path.dirname(path)) == "settings" or "django" in low),
             "session": bool(SESSION_LIBS.search(text))}
    ext = os.path.splitext(base)[1]
    for e, rx, idx, kind in CALLS:
        if ext not in e:
            continue
        for m in rx.finditer(text):
            ln = line_of(m.start())
            if COMMENT.match(lines[ln - 1]) or len(strip_comment(lines[ln - 1], ext, False)) <= m.start() - starts[ln - 1]:
                continue
            args = call_args(text, m.end())
            cands = range(len(args)) if idx is None else [idx] + [k for k, (_, a) in enumerate(args) if ext == ".py" and k != idx and PY_KEY_KW.match(a.lstrip())]
            for k in cands:
                if k >= len(args):
                    continue
                r = lit_arg(args[k][1], ext == ".py")
                v = usable(r[0]) if r else None
                f = hit(kind, m.group(0).rstrip("( ").split()[-1], line_of(args[k][0] + r[1]) if r else 0, v)
                if f:
                    yield f
    conf, code = ft == "conf", ft == "code"
    docker = base == "dockerfile" or base.startswith("dockerfile.") or base.endswith(".dockerfile")
    section = ""
    for n, line in enumerate(lines, 1):
        if len(line) > MAX_LINE or COMMENT.match(line):
            continue
        sm = re.match(r"^\s*\[([^\]]+)\]\s*$", line)
        if sm and conf:
            section = sm[1]
            continue
        line = strip_comment(line, ext, conf)
        if docker:  # ENV KEY value (old form) -> KEY=value
            line = re.sub(r"^\s*(ENV|ARG)\s+(\w+)\s+(?!=)(\S.*)$", r"\2=\3", line)
        for m in DB_URL.finditer(line):
            f = hit("db_password", m["scheme"].lower() + " URL password", n, usable(m["v"]))
            if f:
                yield f
        if conf:
            m = REDIS_CONF.match(line)
            if m:
                f = hit("db_password", m["name"], n, usable(m["v"]))
                if f:
                    yield f
        for rx in FALLBACK:
            for m in rx.finditer(line):
                r = literal_at(line, m.end(), False)
                v = usable(r[0]) if r else None
                kind = classify(m["name"], path, flags, line) if v else None
                if kind == "generic_secret" and not generic_ok(v, m["name"]):
                    continue
                f = hit(kind, m["name"], n, v)
                if f:
                    yield f
        pos = 0
        while True:
            m = ASSIGN.search(line, pos)
            if not m:
                break
            r = literal_at(line, m.end(), conf)
            pos = r[1] if r else m.end()
            v = usable(r[0]) if r else None
            if v is None:
                continue
            kind = classify(m["name"], path, flags, line, section)
            if v.lower().startswith("django-insecure-"):
                kind = "django_secret"
            if not kind or (kind == "generic_secret" and not generic_ok(v, m["name"].rsplit(".", 1)[-1])):
                continue
            if kind == "laravel_app_key" and not conf and not v.startswith("base64:"):
                continue
            f = hit(kind, m["name"], n, v)
            if f:
                yield f
        if not code:
            continue
        for m in CMP_L.finditer(line):
            r = literal_at(line, m.end(), False)
            v = usable(r[0]) if r else None
            if v and not NOT_PW_SIDE.search(m["side"]) and ".type" not in m["side"].lower():
                f = hit("admin_password", "password compare", n, v)
                if f:
                    yield f
        for m in CMP_R.finditer(line):
            if re.search(r"(?i)pass|pwd", m["side"]) and not NOT_PW_SIDE.search(m["side"]):
                f = hit("admin_password", "password compare", n, usable(m["v"]))
                if f:
                    yield f
        for m in CMP_FN.finditer(line):
            args = call_args(line, m.end())
            if len(args) >= 2:
                lits = [lit_arg(a, False) for _, a in args[:2]]
                for a, b in ((0, 1), (1, 0)):
                    if lits[a] and not lits[b] and re.search(r"(?i)pass|pwd", args[b][1]):
                        f = hit("admin_password", "password compare", n, usable(lits[a][0]))
                        if f:
                            yield f
        for m in JAVA_EQ.finditer(line):
            f = hit("admin_password", "password compare", n, usable(m["v"] or m["v2"]))
            if f:
                yield f


# ---------------------------------------------------------------- compose / restart
def compose_file(path, root):
    d = os.path.dirname(os.path.abspath(path))
    for _ in range(8):
        try:
            names = sorted(x for x in os.listdir(d) if COMPOSE_RE.match(x))
        except OSError:
            names = []
        if names:
            return os.path.join(d, next((x for x in names if "override" not in x), names[0]))
        if d == os.path.dirname(d):
            return ""
        d = os.path.dirname(d)
    return ""


def compose_services(path):
    """[[name, first_line, last_line, build_context]] from a compose file (simple indentation parse)."""
    out, cur, indent, inside = [], None, None, False
    try:
        lines = open(path, errors="replace").read().splitlines()
    except OSError:
        return out
    for n, line in enumerate(lines, 1):
        if re.match(r"^services\s*:", line):
            inside = True
            continue
        if inside and re.match(r"^[^\s#]", line):
            inside = False
        if not inside:
            continue
        m = re.match(r"^(\s+)([\w.-]+)\s*:\s*(#.*)?$", line)
        if m and (indent is None or len(m[1]) == indent):
            indent, cur = len(m[1]), [m[2], n, n, ""]
            out.append(cur)
        elif cur:
            cur[2] = n
            b = re.match(r"""^\s+(?:build|context)\s*:\s*['"]?([^'"#\s]+)""", line)
            if b:
                cur[3] = b[1]
    return out


def restart_for(path, root, line):
    """(compose_dir, compose service or '') of the service that uses this file; ('', '') without a compose file."""
    cf = compose_file(path, root)
    if not cf:
        return "", ""
    cdir, svc = os.path.dirname(cf), ""
    services = compose_services(cf)
    if os.path.abspath(path) == os.path.abspath(cf):
        svc = next((s for s, a, b, _ in services if a <= line <= b), "")
    else:
        best = -1
        for s, _, _, ctx in services:
            if ctx:
                c = os.path.normpath(os.path.join(cdir, ctx))
                p = os.path.abspath(path)
                if (p == c or p.startswith(c.rstrip(os.sep) + os.sep)) and len(c) > best:
                    svc, best = s, len(c)
    return cdir, svc


def restart_cmd(cdir, svcs, build=True):
    return f"cd {shlex.quote(cdir)} && docker compose up -d{' --build' * build} {' '.join(svcs)}".rstrip() if cdir else ""


# ---------------------------------------------------------------- docker
def docker_env():
    """[(container, service, compose_dir, KEY, VALUE)] of running containers; [] when docker is missing or fails."""
    if os.environ.get("SECRETS_NO_DOCKER") or not shutil.which("docker"):
        return []
    try:
        kw = dict(capture_output=True, text=True, errors="replace", stdin=subprocess.DEVNULL)
        r = subprocess.run(["docker", "ps", "-q"], timeout=8, **kw)
        ids = r.stdout.split() if r.returncode == 0 else []
        if not ids:
            return []
        r = subprocess.run(["docker", "inspect", *ids[:200]], timeout=20, **kw)
        data = json.loads(r.stdout) if r.returncode == 0 else []
    except (OSError, subprocess.SubprocessError, ValueError):
        return []
    out = []
    for c in data if isinstance(data, list) else []:
        cfg = c.get("Config") or {}
        labels = cfg.get("Labels") or {}
        name = str(c.get("Name", "")).lstrip("/") or str(c.get("Id", ""))[:12]
        for e in cfg.get("Env") or []:
            k, _, v = str(e).partition("=")
            out.append((name, labels.get("com.docker.compose.service", name), labels.get("com.docker.compose.project.working_dir", ""), k, v))
    return out


# ---------------------------------------------------------------- scan
def _files(root):
    if os.path.isfile(root):
        yield root
        return
    for dp, dns, fns in os.walk(root):
        dns[:] = sorted(d for d in dns if d not in SKIP_DIRS)
        for fn in sorted(fns):
            yield os.path.join(dp, fn)


def scan(paths, docker=True):
    """Findings for the folders (or files) in `paths`, highest impact first. Each is a dict:
    kind, label, service, file, line, name, masked, length, weak, weak_why, count, also, fingerprint, source, restart, compose_dir.
    restart is a shell command ('' when no compose file was found); with count > 1 it restarts every service holding the value.
    The secret itself is never part of a finding."""
    if isinstance(paths, str):
        paths = [paths]
    raw, seen, nfiles = [], set(), 0
    for root in paths:
        if not os.path.exists(root):
            continue
        rdir = root if os.path.isdir(root) else os.path.dirname(os.path.abspath(root))
        rname = os.path.basename(os.path.abspath(rdir)) or rdir
        root_is_svc = any(COMPOSE_RE.match(x) or x == "Dockerfile" for x in os.listdir(rdir)) if os.path.isdir(rdir) else True
        for path in _files(root):
            ft = file_type(os.path.basename(path))
            if not ft:
                continue
            try:
                real = os.path.realpath(path)
                if real in seen or os.path.getsize(path) > MAX_BYTES or not os.path.isfile(path):
                    continue
                seen.add(real)
                nfiles += 1
                if nfiles > MAX_FILES:
                    break
                with open(path, "rb") as fh:
                    data = fh.read(MAX_BYTES + 1)
            except OSError:
                continue
            if b"\0" in data[:8192]:
                continue
            rel = os.path.relpath(path, rdir)
            svc = rname if root_is_svc or os.sep not in rel else rel.split(os.sep)[0]
            for f in scan_text(data.decode("utf-8", "replace"), path, ft, bool(TEST_PATH.search(rel.replace(os.sep, "/")))):
                f.update(service=svc, file=path, source="file")
                f["compose_dir"], f["compose_service"] = restart_for(path, rdir, f["line"])
                raw.append(f)
    if docker:
        in_files = {f["_v"] for f in raw}
        for cont, svc, wdir, k, v in docker_env():
            v = usable(v)
            kind = classify(k, "docker.env", {}, "") if v else None
            if v and v.lower().startswith("django-insecure-"):
                kind = "django_secret"
            if not kind or v in in_files or (kind == "generic_secret" and not generic_ok(v, k)):
                continue
            in_files.add(v)
            raw.append({"kind": kind, "name": k, "line": 0, "_v": v, "service": svc, "file": f"docker:{cont}", "source": "docker",
                        "compose_dir": wdir, "compose_service": svc if wdir else ""})
    groups = {}
    for f in raw:
        groups.setdefault(f["_v"], []).append(f)
    out = []
    for v, fs in groups.items():
        fp = hmac.new(_SALT, v.encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:12]
        svcs = {}  # the same value in several places: one restart covering every compose service that holds it
        for f in fs:
            if f["compose_dir"] and f["compose_service"] not in svcs.setdefault(f["compose_dir"], []):
                svcs[f["compose_dir"]].append(f["compose_service"])
        for f in fs:
            cdir = f["compose_dir"]
            f["restart"] = restart_cmd(cdir, [] if "" in svcs.get(cdir, [""]) else svcs[cdir], f["source"] == "file")
            why = weakness(v, f["kind"])
            out.append({"kind": f["kind"], "label": RECIPES[f["kind"]]["label"], "service": f["service"], "file": f["file"], "line": f["line"],
                        "name": f["name"], "masked": mask(v), "length": len(v), "weak": bool(why), "weak_why": why, "count": len(fs),
                        "also": [f"{o['file']}:{o['line']}" if o["line"] else o["file"] for o in fs if o is not f],
                        "fingerprint": fp, "source": f["source"], "restart": f["restart"], "compose_dir": f["compose_dir"]})
    return sort(out)


def impact(f):
    return (not (f["weak"] and f["count"] > 1), not f["weak"], KINDS.index(f["kind"]), f["file"], f["line"])


def sort(finds):
    best = {}
    for f in finds:
        best[f["service"]] = min(best.get(f["service"], impact(f)), impact(f))
    return sorted(finds, key=lambda f: (best[f["service"]], f["service"], impact(f)))


# ---------------------------------------------------------------- output
def summary(finds):
    n, m, k = len(finds), len({f["service"] for f in finds}), sum(f["weak"] for f in finds)
    return f"{n} secret{'s' * (n != 1)} in {m} service{'s' * (m != 1)}, {k} weak"


def report(finds, new=None):
    """Text report. `new` maps fingerprint -> replacement value (generated here when not given)."""
    new = new if new is not None else {}
    out = ["Shared secrets: every team runs this same machine, so each value below is the same on every other team's box,",
           "and anyone who reads the code can forge sessions or tokens with it. Values are masked (first characters + length).", ""]
    if not finds:
        return "\n".join(out + ["Nothing found.", "", summary(finds)]) + "\n"
    svc, done = None, set()
    for f in finds:
        if f["service"] != svc:
            svc = f["service"]
            fs = [x for x in finds if x["service"] == svc]
            out.append(f"== {svc}  ({len(fs)} secret{'s' * (len(fs) != 1)}, {sum(x['weak'] for x in fs)} weak)")
        tags = ",".join(t for t in ("WEAK" if f["weak"] else "", f"SHARED x{f['count']}" if f["count"] > 1 else "") if t)
        r = RECIPES[f["kind"]]
        out.append(f"[{tags or 'ok'}] {f['kind']}  {f['name']}  value {f['masked']}")
        out.append(f"    at    {f['file']}" + (f":{f['line']}" if f["line"] else "") + (f"   (same value also at {', '.join(f['also'])})" if f["also"] else ""))
        if f["weak"]:
            out.append(f"    weak  {f['weak_why']}")
        if f["fingerprint"] in done:
            out += ["    same value as listed above: rotate them together, steps above", ""]
            continue
        done.add(f["fingerprint"])
        out.append(f"    risk  {r['risk']}")
        if r["gen"] != "key":
            val = new.setdefault(f["fingerprint"], new_value(f["kind"]))
            out.append(f"    new   {val}" + ("   (use this same value in every place listed)" if f["count"] > 1 else "")
                       + "   [fresh each run; or make one: " + GEN[r["gen"]][0] + "]")
        else:
            val = "<new value>"
        for i, (text, cmd) in enumerate(steps(f, val), 1):
            out.append(f"    {i}. {text}")
            if cmd:
                out.append(f"         $ {cmd}")
        out.append("")
    out.append(summary(finds))
    return "\n".join(out) + "\n"


def default_dirs():
    return [d for d in os.environ.get("SERVICE_DIRS", "").split() if "{{" not in d]


def main(argv=None):
    ap = argparse.ArgumentParser(description="Find shared application secrets and say how to rotate them safely.")
    ap.add_argument("paths", nargs="*", help="service folders (default: $SERVICE_DIRS)")
    ap.add_argument("--json", action="store_true", help="machine-readable list (values masked)")
    ap.add_argument("--report", nargs="?", const=os.path.join(os.environ.get("LOG_DIR") or os.path.join(KIT, "logs"), "secrets-report.txt"),
                    help="also write the text report to FILE (default $LOG_DIR/secrets-report.txt)")
    ap.add_argument("--no-docker", action="store_true", help="do not read the environment of running containers")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args(argv)
    if a.selftest:
        return selftest()
    paths = a.paths or default_dirs()
    if not paths:
        print("No folders to scan: give them as arguments or set SERVICE_DIRS (./lm9edem quickstart).", file=sys.stderr)
        return 2
    for p in paths:
        if not os.path.exists(p):
            print(f"warning: {p} does not exist, skipped", file=sys.stderr)
    finds = scan(paths, docker=not a.no_docker)
    new = {}
    text = report(finds, new)
    if a.json:
        print(json.dumps([dict(f, new_value=new.get(f["fingerprint"], ""), generate=GEN[RECIPES[f["kind"]]["gen"]][0]) for f in finds], indent=1))
    else:
        sys.stdout.write(text)
    if a.report:
        try:
            os.makedirs(os.path.dirname(os.path.abspath(a.report)), exist_ok=True)
            with open(a.report, "w") as fh:
                fh.write(text)
            print(f"report written to {a.report}", file=sys.stderr)
        except OSError as e:
            print(f"could not write the report: {e}", file=sys.stderr)
    return 1 if any(f["weak"] for f in finds) else 0


# ---------------------------------------------------------------- self-check
def selftest():
    import random, tempfile
    w = lambda p, s: (os.makedirs(os.path.dirname(p), exist_ok=True), open(p, "w").write(s))
    rnd = random.Random(7)
    b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    pem_body = "".join(rnd.choice(b64) for _ in range(1600))
    dj = "django-insecure-" + "".join(rnd.choice("abcdefghijklmnopqrstuvwxyz0123456789!@#%^&*(-_=+)") for _ in range(50))
    lk = "base64:" + base64.b64encode(bytes(rnd.randrange(256) for _ in range(32))).decode()
    secrets_ = ["supersecretkey123", dj, pem_body[:48], "Zq9vLm2Pr7TxW4kd", lk, "ignoredsecret123", "binarysecret123", "hugesecret12345"]
    with tempfile.TemporaryDirectory() as d:
        os.environ["SECRETS_NO_DOCKER"] = "1"
        w(f"{d}/flaskapp/app.py", "from flask import Flask\napp = Flask(__name__)\napp.secret_key = 'dev'\n")
        w(f"{d}/flaskapp/util.py",
          "# Never hard-code a secret here: the secret key and every password come from the environment.\n"
          "# rotate the secret often; token handling lives in auth.py\nimport os\n"
          "SECRET_KEY = os.environ['SECRET_KEY']\napi_key = os.getenv('API_KEY')\n"
          "token = request.headers.get('X-Token', '')\npassword = request.form['password']\n"
          "if password == stored_password:\n    pass\nif field.type == 'password':\n    pass\n"
          "secret_label = 'Secret'\nPASSWORD_MIN_LENGTH = 12\n")
        w(f"{d}/flaskapp/node_modules/lib/index.js", "const SESSION_SECRET = 'ignoredsecret123';\n")
        w(f"{d}/djangoapp/mysite/settings.py", f"DEBUG = True\nSECRET_KEY = '{dj}'\n")
        w(f"{d}/shop/docker-compose.yml",
          "services:\n  db:\n    image: postgres:15\n    environment:\n      - POSTGRES_PASSWORD=postgres\n"
          "  web:\n    build: ./web\n    environment:\n      POSTGRES_PASSWORD: postgres\n      API_TOKEN: ${API_TOKEN}\n")
        w(f"{d}/shop/web/auth.js", "const jwt = require('jsonwebtoken');\nfunction login(payload) {\n"
                                   "  return jwt.sign(payload, 'supersecretkey123', { expiresIn: '1h' });\n}\n")
        w(f"{d}/shop/web/key.pem", "-----BEGIN RSA PRIVATE KEY-----\n" + "\n".join(pem_body[i:i + 64] for i in range(0, 1600, 64))
          + "\n-----END RSA PRIVATE KEY-----\n")
        w(f"{d}/billing/.env", f"APP_KEY={lk}\nDATABASE_URL=mysql://billing:Zq9vLm2Pr7TxW4kd@db:3306/billing\nAPI_TOKEN=${{API_TOKEN}}\n")
        w(f"{d}/billing/.env.example", "JWT_SECRET=example\n")
        with open(f"{d}/billing/blob.json", "wb") as fh:
            fh.write(b"\0\x01\x02 API_KEY='binarysecret123'\n")
        w(f"{d}/billing/huge.json", '{"api_key": "hugesecret12345"}\n' + " " * (MAX_BYTES + 10))
        finds = scan([d])
        got = sorted((f["kind"], os.path.relpath(f["file"], d), f["line"]) for f in finds)
        want = sorted([("flask_secret", "flaskapp/app.py", 3), ("django_secret", "djangoapp/mysite/settings.py", 2),
                       ("db_password", "shop/docker-compose.yml", 5), ("db_password", "shop/docker-compose.yml", 9),
                       ("jwt_secret", "shop/web/auth.js", 3), ("private_key", "shop/web/key.pem", 1),
                       ("laravel_app_key", "billing/.env", 1), ("db_password", "billing/.env", 2)])
        assert got == want, got
        by = {(f["kind"], os.path.basename(f["file"]), f["line"]): f for f in finds}
        fl, jw, pk = by["flask_secret", "app.py", 3], by["jwt_secret", "auth.js", 3], by["private_key", "key.pem", 1]
        assert fl["masked"] == "…(3)" and fl["weak"] and fl["service"] == "flaskapp", fl
        assert jw["masked"] == "sup…(17)" and jw["weak"] and jw["count"] == 1 and jw["name"] == "jwt.sign", jw
        assert jw["restart"] == f"cd {shlex.quote(d + '/shop')} && docker compose up -d --build web", jw["restart"]
        assert not pk["weak"] and pk["name"] == "RSA PRIVATE KEY" and pk["service"] == "shop"
        assert by["django_secret", "settings.py", 2]["weak"] and "insecure" in by["django_secret", "settings.py", 2]["weak_why"]
        db1, db2 = by["db_password", "docker-compose.yml", 5], by["db_password", "docker-compose.yml", 9]
        assert db1["count"] == db2["count"] == 2 and db1["weak"] and db1["fingerprint"] == db2["fingerprint"]
        assert db1["also"] == [f"{d}/shop/docker-compose.yml:9"] and db1["restart"] == db2["restart"] and db1["restart"].endswith("up -d --build db web")
        assert not any(f["weak"] for f in finds if f["service"] == "billing") and by["db_password", ".env", 2]["masked"] == "Zq9…(16)"
        assert all("node_modules" not in f["file"] and "util.py" not in f["file"] and "blob" not in f["file"] and "huge" not in f["file"] for f in finds)
        assert [f["service"] for f in finds][0] == "shop" and finds[0]["kind"] == "db_password", [f["service"] for f in finds]
        text, js = report(finds), json.dumps(finds)
        for s in secrets_ + ["postgres", "'dev'"]:
            assert s not in text and s not in js, s
        assert text.rstrip().endswith("8 secrets in 4 services, 5 weak") and text.index("== shop") < text.index("== flaskapp")
        assert "ALTER USER <user> WITH PASSWORD" in text and "same value also at" in text and "SHARED x2" in text and text.count("same value as listed above") == 1
        assert summary([]) == "0 secrets in 0 services, 0 weak" and "Nothing found." in report([])
        assert set(RECIPES) == set(KINDS) and all(steps(f, "<new value>") for f in finds)
        # the command line: exit codes, --json, --report; a folder of strong secrets only exits 0
        me = [sys.executable, os.path.abspath(__file__)]
        env = dict(os.environ, SECRETS_NO_DOCKER="1", LOG_DIR=f"{d}/logs")
        r = subprocess.run(me + [d, "--report"], capture_output=True, text=True, env=env)
        assert r.returncode == 1 and r.stdout.rstrip().endswith("8 secrets in 4 services, 5 weak"), (r.returncode, r.stdout[-300:], r.stderr)
        assert open(f"{d}/logs/secrets-report.txt").read() == r.stdout
        r = subprocess.run(me + [d, "--json"], capture_output=True, text=True, env=env)
        data = json.loads(r.stdout)
        assert r.returncode == 1 and len(data) == 8 and all(x["generate"] for x in data)
        assert all(s not in r.stdout for s in secrets_ + ["postgres"])
        r = subprocess.run(me + [f"{d}/billing", "--report", f"{d}/r.txt"], capture_output=True, text=True, env=env)
        assert r.returncode == 0 and "2 secrets in 1 service, 0 weak" in r.stdout and os.path.isfile(f"{d}/r.txt"), r.stdout
        r = subprocess.run(me, capture_output=True, text=True, env=dict(env, SERVICE_DIRS="{{SERVICE_DIRS}}"))
        assert r.returncode == 2 and "quickstart" in r.stderr
    # precision: things that must and must not be reported
    cases = [
        ("a.py", "app.config['SECRET_KEY'] = 'abc'", "flask_secret"),
        ("a.py", "SECRET_KEY = os.environ.get('SECRET_KEY', 'fallback-dev-key')", "flask_secret"),
        ("a.py", "token = jwt.encode({'user': u, 'admin': True}, 'k3y-not-random', algorithm='HS256')", "jwt_secret"),
        ("a.py", "if username == 'admin' and password == 'admin123':", "admin_password"),
        ("a.py", "conn = psycopg2.connect(host='db', user='app', password='pgpass')", "db_password"),
        ("a.py", "engine = create_engine('postgresql+psycopg2://app:pw1234@db/app')", "db_password"),
        ("a.js", "app.use(session({ secret: 'keyboard cat', resave: false })) // express-session", "session_secret"),
        ("a.js", "const s = process.env.JWT_SECRET || 'devsecret';", "jwt_secret"),
        ("a.php", "if ($_POST['password'] === 'letmein') {", "admin_password"),
        ("a.php", "$db = new mysqli('db', 'root', 'rootpw', 'app');", "db_password"),
        ("a.php", "'key' => env('APP_KEY', 'base64:c29tZWtleXNvbWVrZXlzb21la2V5c29tZWtleXM='),", "laravel_app_key"),
        ("a.go", 'tokenString, err := token.SignedString([]byte("gosecret"))', "jwt_secret"),
        ("A.java", 'Algorithm algorithm = Algorithm.HMAC256("javasecret");', "jwt_secret"),
        ("a.rb", "JWT.encode(payload, 'rbsecret', 'HS256')", "jwt_secret"),
        ("Dockerfile", "ENV ADMIN_PASSWORD admin", "admin_password"),
        ("x.properties", "spring.datasource.password=s3cr3t", "db_password"),
        ("x.yml", "MONGO_INITDB_ROOT_PASSWORD: ${MONGO_PW:-example}", "db_password"),
        ("x.json", '{"apiKey": "AKIA1234567890ABCD"}', "generic_secret"),
        ("x.ini", "[database]\npassword = dbpw", "db_password"),
        ("a.py", "# SECRET_KEY = 'commented-out'", None),
        ("a.py", "api_key = os.getenv('API_KEY')", None),
        ("a.py", "password = request.form['password']", None),
        ("a.js", "if (input.type === 'password') {}", None),
        ("a.js", "const label = { password: 'Password' };", None),
        ("a.py", "MAX_TOKENS = 'unlimited-tokens'", None),
        ("a.py", "csrf_token = 'abcdefgh12345678'", None),
        ("a.py", "def check(password: str = 'x'): pass", None),
        ("a.js", "const token = `${prefix}-${id}`;", None),
        ("a.py", "url = 'http://example.com/a:b@c'", None),
        ("a.py", "x = parse(s)  # keys: ['first', 'second']", None),
        ("a.jsx", "const SESSION_KEY = 'myapp_session';", None),
        (".env", "SESSION_SECRET=abcdef0123456789abcdef", "session_secret"),
        ("secrets.yml", "  secret_key_base: 3b7f0c9e1a2d4f6b8c0e2a4d6f8b0c2e", "session_secret"),
        ("a.js", "let a = 1; // jwt.sign(p, 'in-a-comment')", None),
        ("x.yml", "DB_PASSWORD: \"pa#ss\"  # the db password", "db_password"),
        ("a.py", "f'SUBMIT_TOKEN=\"{secret}\"'", None),
        ("a.js", "const s = process.env.JWT_SECRET || 'devsecret'; // express-session", "jwt_secret"),
    ]
    for fn, src, kind in cases:
        ft = file_type(fn)
        got = [f["kind"] for f in scan_text(src + "\n", "/svc/" + fn, ft)]
        assert got == ([kind] if kind else []), (fn, src, got)
    print("secrets_check self-check: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
