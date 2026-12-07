#!/usr/bin/env python3
"""Console page "Bugs": one row per vulnerability from code_scan, cve_scan, secrets_check or
typed in by hand. Each finding walks  NEW -> PATCHED -> STAGED -> PROVEN -> LIVE , with the
proof flag from the self-test kept on the row and the exploit file names tracked alongside.
State lives in logs/findings.json. Writes go through a tiny atomic rename; actions run via
deploy_patch.sh (patch), direct python (stage + test), file copy (promote). DEFENSE + OFFENSE
work surface for the team; the dashboard mounts it as its Bugs tab.

Self-check: python3 defense/web_findings.py
"""
import glob, hashlib, html, json, os, re, shutil, sqlite3, subprocess, sys, time

import autopatch

E = lambda s: html.escape(str(s), quote=True)

# Status machine. Order matters: findings are grouped and shown top-down by this order.
STATES = ("NEW", "PATCHED", "STAGED", "PROVEN", "LIVE", "RETIRED", "FP")
STATE_ORDER = {s: i for i, s in enumerate(STATES)}
# Which buttons show for each status.
ACTIONS_BY_STATE = {
    "NEW":     ("patch", "stage", "fp", "retire"),
    "PATCHED": ("stage", "rollback", "retire"),
    "STAGED":  ("test", "rollback", "retire"),
    "PROVEN":  ("promote", "rollback", "retire"),
    "LIVE":    ("rollback", "retire"),
    "RETIRED": ("revive",),
    "FP":      ("revive",),
}
TEMPLATES = {"http": "_template_http.py", "tcp": "_template_tcp.py", "raw": "_template.py"}


# ---- storage ------------------------------------------------------------
def _path(ctx, *rest):
    return os.path.join(ctx.kit, *rest)


def _state_file(ctx):
    return os.path.join(ctx.log_dir, "findings.json")


def _load(ctx):
    try:
        with open(_state_file(ctx), encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except (OSError, ValueError):
        return []


def _save(ctx, findings):
    os.makedirs(ctx.log_dir, exist_ok=True)
    tmp = _state_file(ctx) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(findings, f, indent=2, sort_keys=True)
    os.replace(tmp, _state_file(ctx))   # atomic: a crash mid-write leaves the old file


def _slug(s, n=16):
    s = re.sub(r"[^a-z0-9]+", "_", (s or "").lower()).strip("_")
    return (s[:n] or hashlib.sha1((s or "x").encode()).hexdigest()[:n])


def _new_id(service, title, existing):
    base = f"{_slug(service, 8)}_{_slug(title, 20)}"
    taken = {f["id"] for f in existing}
    if base not in taken:
        return base
    i = 2
    while f"{base}_{i}" in taken:
        i += 1
    return f"{base}_{i}"


def _find(findings, fid):
    for f in findings:
        if f["id"] == fid:
            return f
    return None


def _service_from_path(path, dirs):
    """Best-effort: a scan hit's file path -> which service folder it is in."""
    ap = os.path.abspath(path) if path else ""
    for d in dirs:
        ad = os.path.abspath(d)
        if ap.startswith(ad + os.sep) or ap == ad:
            return os.path.basename(ad)
    return "unknown"


def _port_for(service):
    """SERVICE_DIRS / SERVICE_PORTS from config.env: match service name to its port."""
    dirs = os.environ.get("SERVICE_DIRS", "").split()
    ports = os.environ.get("SERVICE_PORTS", "").split()
    for d, p in zip(dirs, ports):
        if os.path.basename(d) == service:
            return p
    return ""


def _svc_dir_for(service):
    for d in os.environ.get("SERVICE_DIRS", "").split():
        if os.path.basename(d) == service:
            return d
    return ""


# ---- scanners -----------------------------------------------------------
def _run(cmd, env=None, timeout=180, cwd=None):
    """Child process capture. Never raises; returns (rc, combined_output_tail)."""
    try:
        full_env = os.environ.copy()
        if env:
            full_env.update(env)
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=full_env, cwd=cwd)
        tail = (p.stdout + ("\n" + p.stderr if p.stderr else ""))[-4000:]
        return p.returncode, tail
    except subprocess.TimeoutExpired:
        return 124, f"timeout after {timeout}s"
    except (OSError, FileNotFoundError) as e:
        return 127, f"cannot run: {e}"


# code_scan.py print format is "SEV path:lineno  message"
CODE_LINE = re.compile(r"^\s*(HIGH|MED|LOW)\s+(\S+?):(\d+)\s+(.*?)\s*$")


def _scan_code(ctx):
    dirs = os.environ.get("SERVICE_DIRS", "").split()
    if not dirs:
        return [], "SERVICE_DIRS not set in config.env"
    rc, out = _run([sys.executable, _path(ctx, "defense/code_scan.py"), "--min", "med", *dirs], timeout=120)
    hits = []
    for line in out.splitlines():
        m = CODE_LINE.match(line)
        if not m:
            continue
        sev, fpath, lineno, what = m.groups()
        hits.append(dict(source="code_scan", service=_service_from_path(fpath, dirs), severity=sev,
                         file=fpath, line=int(lineno), title=what[:200], description=line.strip()[:800]))
    note = "" if rc in (0, 1) else f"code_scan exited {rc}; output: {out[-400:]}"
    return hits, note


CVE_LINE = re.compile(r"(CVE-\d{4}-\d+|GHSA(?:-[0-9a-z]{4}){3})")
CVE_SEV = re.compile(r"\b(CRITICAL|HIGH|MEDIUM|LOW)\b", re.I)


def _scan_cve(ctx):
    """tools/cve_scan.sh writes logs/cve-report.txt; parse ids + sev per line."""
    rpt = os.path.join(ctx.log_dir, "cve-report.txt")
    if not os.path.exists(rpt):
        return [], f"no {rpt} yet. Run 'Scan installed software' on the Actions tab first (needs root)."
    text = open(rpt, errors="replace").read()
    text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", text)
    hits, seen = [], set()
    for line in text.splitlines():
        m = CVE_LINE.search(line)
        if not m:
            continue
        cid = m.group(0)
        if cid in seen:
            continue
        seen.add(cid)
        sm = CVE_SEV.search(line)
        sev = (sm.group(1) if sm else "MEDIUM").upper()
        sev = {"CRITICAL": "HIGH", "MEDIUM": "MED"}.get(sev, sev)
        hits.append(dict(source="cve", service="host", severity=sev,
                         file="", line=0, title=cid, description=line.strip()[:400]))
    return hits, ""


SEC_LINE = re.compile(r"^\s*(HIGH|MED|LOW|WARN)?\s*(\S+?):(\d+)\s*(.*?)\s*$")


def _scan_secrets(ctx):
    rc, out = _run([sys.executable, _path(ctx, "defense/secrets_check.py")], timeout=60)
    dirs = os.environ.get("SERVICE_DIRS", "").split()
    hits = []
    for line in out.splitlines():
        if ":" not in line:
            continue
        m = SEC_LINE.match(line)
        if not m:
            continue
        sev, fpath, lineno, what = m.groups()
        sev = (sev or "MED").replace("WARN", "MED").upper()
        hits.append(dict(source="secrets", service=_service_from_path(fpath, dirs), severity=sev,
                         file=fpath, line=int(lineno), title=(what or "shared secret")[:200],
                         description=line.strip()[:400]))
    note = "" if rc in (0, 1) else f"secrets_check exited {rc}; output: {out[-300:]}"
    return hits, note


def _import(ctx, hits):
    """Add new hits as NEW findings, deduped by (source, file, line, title)."""
    findings = _load(ctx)
    keyset = {(f["source"], f["file"], f["line"], f["title"]) for f in findings}
    added = 0
    for h in hits:
        key = (h["source"], h["file"], h["line"], h["title"])
        if key in keyset:
            continue
        fid = _new_id(h["service"], h["title"], findings)
        findings.append(dict(h, id=fid, status="NEW", created_at=int(time.time()),
                             patch_file="", exploit_file="", live_file="",
                             proof_flag="", proof_at=0, accepted=0, notes="", history=[]))
        keyset.add(key)
        added += 1
    if added:
        _save(ctx, findings)
    return added


# ---- actions ------------------------------------------------------------
def _hist(f, act, **extra):
    f.setdefault("history", []).append(dict(t=int(time.time()), act=act, **extra))


def _safe_under_kit(ctx, path):
    ap = os.path.abspath(path)
    base = os.path.abspath(ctx.kit)
    return ap == base or ap.startswith(base + os.sep)


def _action_scan(ctx, source):
    fn = {"code": _scan_code, "cve": _scan_cve, "secrets": _scan_secrets}[source]
    hits, note = fn(ctx)
    added = _import(ctx, hits)
    msg = f"{source}: {added} new finding{'s' if added != 1 else ''} (parsed {len(hits)} hit{'s' if len(hits) != 1 else ''})"
    return (msg + (" — " + note if note else ""), "") if not (note and added == 0 and not hits) else ("", note or msg)


def _action_add(ctx, form):
    service = (form.get("service", [""])[0] or "").strip()[:40]
    severity = (form.get("severity", ["MED"])[0] or "MED").strip().upper()
    if severity not in ("HIGH", "MED", "LOW"):
        severity = "MED"
    title = (form.get("title", [""])[0] or "").strip()[:200]
    description = (form.get("description", [""])[0] or "").strip()[:2000]
    file_ = (form.get("file", [""])[0] or "").strip()[:300]
    try:
        lineno = max(0, int(form.get("line", ["0"])[0] or "0"))
    except ValueError:
        lineno = 0
    if not title or not service:
        return "", "service and title are required"
    findings = _load(ctx)
    fid = _new_id(service, title, findings)
    row = dict(id=fid, source="manual", service=service, severity=severity,
               file=file_, line=lineno, title=title, description=description,
               status="NEW", created_at=int(time.time()),
               patch_file="", exploit_file="", live_file="",
               proof_flag="", proof_at=0, accepted=0, notes="", history=[])
    findings.append(row)
    _save(ctx, findings)
    return f"added finding {fid}", ""


def _action_patch(ctx, form):
    fid = (form.get("id", [""])[0] or "").strip()
    patch = (form.get("patch", [""])[0] or "").strip()
    restart = (form.get("restart", [""])[0] or "").strip()
    if not patch:
        return "", "patch file path is required"
    if not os.path.exists(patch) or not _safe_under_kit(ctx, patch):
        return "", f"patch not found or outside the kit: {patch}"
    findings = _load(ctx)
    f = _find(findings, fid)
    if not f:
        return "", "finding not found"
    svc_dir = _svc_dir_for(f["service"])
    port = _port_for(f["service"])
    if not svc_dir:
        return "", f"no SERVICE_DIRS entry for service '{f['service']}' (set it in config.env)"
    if not port:
        return "", f"no SERVICE_PORTS entry for service '{f['service']}' (set it in config.env)"
    if not restart:
        restart = f"docker compose -f {svc_dir}/docker-compose.yml restart"
    rc, out = _run(["bash", _path(ctx, "defense/deploy_patch.sh"), svc_dir, patch, port, restart],
                   env={"PROBE": "1", "LOCK": "1"}, timeout=300, cwd=ctx.kit)
    if rc == 0:
        f["status"] = "PATCHED"
        f["patch_file"] = patch
        _hist(f, "patch", ok=True)
        _save(ctx, findings)
        return f"patched; checker_probe OK", ""
    _hist(f, "patch", ok=False, err=out[-600:])
    _save(ctx, findings)
    return "", f"deploy_patch failed (rc={rc}); last lines: {out[-300:]}"


def _action_stage(ctx, form):
    fid = (form.get("id", [""])[0] or "").strip()
    kind = (form.get("template", ["http"])[0] or "http").strip()
    findings = _load(ctx)
    f = _find(findings, fid)
    if not f:
        return "", "finding not found"
    if kind not in TEMPLATES:
        return "", f"unknown template: {kind}"
    src = _path(ctx, "offense/exploits", TEMPLATES[kind])
    if not os.path.exists(src):
        return "", f"template missing: {src}"
    staged_dir = _path(ctx, "offense/exploits_staged")
    os.makedirs(staged_dir, exist_ok=True)
    dest = os.path.join(staged_dir, f"{fid}.py")
    port = _port_for(f["service"]) or "0"
    with open(src, encoding="utf-8") as a:
        text = a.read()
    text = text.replace("{{SERVICE_PORT}}", port).replace("{{USER_AGENT}}", f"adctf/{fid}")
    text = re.sub(r"PORT\s*=\s*0", f"PORT = {port}", text, count=1)
    with open(dest, "w", encoding="utf-8") as a:
        a.write(text)
    try:
        os.chmod(dest, 0o755)
    except OSError:
        pass
    f["status"] = "STAGED"
    f["exploit_file"] = dest
    _hist(f, "stage", template=kind)
    _save(ctx, findings)
    return f"staged at {os.path.relpath(dest, ctx.kit)} — open it in VS Code and fill in the request", ""


def _action_test(ctx, form):
    fid = (form.get("id", [""])[0] or "").strip()
    findings = _load(ctx)
    f = _find(findings, fid)
    if not f or not f.get("exploit_file"):
        return "", "no exploit staged for this finding"
    if not os.path.exists(f["exploit_file"]):
        return "", f"staged file gone: {f['exploit_file']}"
    vulnbox = os.environ.get("VULNBOX_IP", "")
    if not vulnbox:
        return "", "VULNBOX_IP not set in config.env (needed to self-test)"
    rc, out = _run([sys.executable, f["exploit_file"], vulnbox], timeout=30, cwd=ctx.kit)
    flag_re = os.environ.get("FLAG_REGEX", "")
    flag = ""
    if flag_re and "{{" not in flag_re:
        try:
            m = re.search(flag_re, out)
            if m:
                flag = m.group(0)
        except re.error as e:
            return "", f"FLAG_REGEX will not compile: {e}"
    if rc == 0 and flag:
        f["status"] = "PROVEN"
        f["proof_flag"] = flag
        f["proof_at"] = int(time.time())
        _hist(f, "test", ok=True, flag=flag)
        _save(ctx, findings)
        return f"proven — read flag {flag}", ""
    _hist(f, "test", ok=False, rc=rc, out=out[-400:])
    _save(ctx, findings)
    if rc != 0:
        return "", f"exploit errored (rc={rc}); last lines: {out[-300:]}"
    return "", "exploit ran but no flag matched FLAG_REGEX; check the exploit output or the regex"


def _action_promote(ctx, form):
    fid = (form.get("id", [""])[0] or "").strip()
    findings = _load(ctx)
    f = _find(findings, fid)
    if not f or not f.get("exploit_file"):
        return "", "no staged exploit to promote"
    if not os.path.exists(f["exploit_file"]):
        return "", f"staged file gone: {f['exploit_file']}"
    live = _path(ctx, "offense/exploits", f"{fid}.py")
    shutil.copy2(f["exploit_file"], live)
    try:
        os.chmod(live, 0o755)
    except OSError:
        pass
    f["status"] = "LIVE"
    f["live_file"] = live
    _hist(f, "promote")
    _save(ctx, findings)
    return f"live — runner.py will throw {os.path.basename(live)} at every team next tick", ""


def _abs_in_kit(ctx, path):
    """Resolve a finding's stored file (which may be relative to the kit) to an absolute path."""
    if not path:
        return ""
    return path if os.path.isabs(path) else _path(ctx, path)


def _proposals_for(ctx, f):
    fp = _abs_in_kit(ctx, f.get("file", ""))
    line = int(f.get("line", 0) or 0)
    if not fp or not line:
        return []
    try:
        return autopatch.match_finding(fp, line)
    except Exception:
        return []


def _action_autopatch(ctx, form):
    """One-click SAFE auto-patch: write the recipe's diff, run deploy_patch.sh PROBE=1 LOCK=1.
    checker_probe auto-reverts if the swap breaks the service."""
    fid = (form.get("id", [""])[0] or "").strip()
    findings = _load(ctx)
    f = _find(findings, fid)
    if not f:
        return "", "finding not found"
    if not f.get("file") or not f.get("line"):
        return "", "no file:line on this finding — cannot auto-match. Add them manually or use Patch…"
    fp = _abs_in_kit(ctx, f["file"])
    proposals = _proposals_for(ctx, f)
    safe = next((p for p in proposals if p["tier"] == "SAFE"), None)
    if not safe:
        return "", "no SAFE recipe matched this line — use Draft or Patch… instead"
    patch_dir = _path(ctx, "defense", "patches")
    dest = autopatch.write_diff(fid, fp, int(f["line"]), safe, patch_dir)
    if not dest:
        return "", "could not generate a diff (empty match or file missing)"
    # Hand off to the normal patch path so PROBE=1 LOCK=1 and auto-revert still fire.
    passthru = {"id": [fid], "patch": [dest], "restart": form.get("restart", [""])}
    info, err = _action_patch(ctx, passthru)
    # Tag the history entry _action_patch just wrote so the row shows this was auto.
    cur = _load(ctx)
    cf = _find(cur, fid)
    if cf and cf.get("history"):
        last = cf["history"][-1]
        if last.get("act") == "patch":
            last["recipe"] = safe["title"]
            last["tier"] = "SAFE"
            _save(ctx, cur)
    if err:
        return "", f"auto-patch ({safe['title']}): {err}"
    return f"auto-patch applied — {safe['title']}. {info}", ""


def _action_genpatch(ctx, form):
    """LIKELY / TEMPLATE path: write the diff to defense/patches/<id>.diff and stop.
    The dev opens it in VS Code, reads it, then uses the normal Patch… button to apply."""
    fid = (form.get("id", [""])[0] or "").strip()
    findings = _load(ctx)
    f = _find(findings, fid)
    if not f:
        return "", "finding not found"
    if not f.get("file") or not f.get("line"):
        return "", "no file:line on this finding"
    fp = _abs_in_kit(ctx, f["file"])
    proposals = _proposals_for(ctx, f)
    draft = next((p for p in proposals if p["tier"] == "LIKELY"), None) or \
            next((p for p in proposals if p["tier"] == "TEMPLATE"), None)
    if not draft:
        return "", "no recipe matched this line"
    patch_dir = _path(ctx, "defense", "patches")
    dest = autopatch.write_diff(fid, fp, int(f["line"]), draft, patch_dir)
    if not dest:
        return "", "could not generate a diff"
    f["patch_file"] = dest   # pre-fill so the Patch… form already shows the path
    _hist(f, "genpatch", recipe=draft["title"], tier=draft["tier"])
    _save(ctx, findings)
    rel = os.path.relpath(dest, ctx.kit).replace("\\", "/")
    return (f"wrote {rel} ({draft['tier']}: {draft['title']}). "
            f"Open it in VS Code, read it, then click Patch… to apply."), ""


def _latest_prepatch(ctx, service):
    """Newest backups/<svc>-prepatch-*.tgz for this service, or empty string."""
    pat = os.path.join(ctx.backup_dir, f"{service}-prepatch-*.tgz")
    hits = sorted(glob.glob(pat), key=os.path.getmtime, reverse=True)
    return hits[0] if hits else ""


def _action_rollback(ctx, form):
    """Roll back the code of the finding's service to the newest pre-patch backup.
    Code only (keeps the service's data volume): every flag already stored is kept,
    exactly what backup.sh restore does without --full. The finding moves back to NEW
    so you know to patch again."""
    fid = (form.get("id", [""])[0] or "").strip()
    findings = _load(ctx)
    f = _find(findings, fid)
    if not f:
        return "", "finding not found"
    svc_dir = _svc_dir_for(f["service"])
    if not svc_dir:
        return "", f"no SERVICE_DIRS entry for service '{f['service']}'"
    tgz = _latest_prepatch(ctx, f["service"])
    if not tgz:
        return "", f"no prepatch backup for {f['service']} under {ctx.backup_dir}"
    # Also drop the live exploit if it was promoted (the bug is open again on our box — don't throw it)
    gone = ""
    if f.get("live_file") and os.path.exists(f["live_file"]):
        try:
            os.remove(f["live_file"])
            gone = f"; live exploit {os.path.basename(f['live_file'])} removed"
        except OSError:
            pass
    rc, out = _run(["bash", _path(ctx, "defense/backup.sh"), "restore", tgz, svc_dir], timeout=120, cwd=ctx.kit)
    if rc == 0:
        f["status"] = "NEW"
        f["patch_file"] = ""
        f["live_file"] = ""
        _hist(f, "rollback", tgz=os.path.basename(tgz), ok=True)
        _save(ctx, findings)
        return f"rolled back to {os.path.basename(tgz)} (code only){gone}", ""
    _hist(f, "rollback", tgz=os.path.basename(tgz), ok=False, err=out[-400:])
    _save(ctx, findings)
    return "", f"backup.sh restore failed (rc={rc}); last lines: {out[-300:]}"


def _action_retire(ctx, form):
    fid = (form.get("id", [""])[0] or "").strip()
    findings = _load(ctx)
    f = _find(findings, fid)
    if not f:
        return "", "finding not found"
    gone = ""
    if f.get("live_file") and os.path.exists(f["live_file"]):
        try:
            os.remove(f["live_file"])
            gone = f" (removed {os.path.basename(f['live_file'])} from the live folder)"
        except OSError:
            pass
    f["status"] = "RETIRED"
    _hist(f, "retire")
    _save(ctx, findings)
    return f"retired{gone}", ""


def _action_fp(ctx, form):
    fid = (form.get("id", [""])[0] or "").strip()
    findings = _load(ctx)
    f = _find(findings, fid)
    if not f:
        return "", "finding not found"
    f["status"] = "FP"
    _hist(f, "fp")
    _save(ctx, findings)
    return "marked as false positive", ""


def _action_revive(ctx, form):
    fid = (form.get("id", [""])[0] or "").strip()
    findings = _load(ctx)
    f = _find(findings, fid)
    if not f:
        return "", "finding not found"
    f["status"] = "NEW"
    _hist(f, "revive")
    _save(ctx, findings)
    return "revived as NEW", ""


DISPATCH = {
    "scan_code":    lambda ctx, form: _action_scan(ctx, "code"),
    "scan_cve":     lambda ctx, form: _action_scan(ctx, "cve"),
    "scan_secrets": lambda ctx, form: _action_scan(ctx, "secrets"),
    "add":     _action_add,
    "patch":   _action_patch,
    "stage":   _action_stage,
    "test":    _action_test,
    "promote": _action_promote,
    "retire":  _action_retire,
    "rollback": _action_rollback,
    "autopatch": _action_autopatch,
    "genpatch":  _action_genpatch,
    "fp":      _action_fp,
    "revive":  _action_revive,
}


def post(action, form, ctx):
    """Called by traffic_ui.do_POST. Returns (info, err): one of them non-empty."""
    fn = DISPATCH.get(action)
    if not fn:
        return "", f"unknown action: {action}"
    try:
        return fn(ctx, form)
    except Exception as e:
        return "", f"{action}: {e!r}"


def _accepted_counts(ctx):
    """{exploit_name: count_of_accepted_flags} from offense/flags.db. Tolerant of a missing
    db or table: returns {} silently. runner.py stores exploit=<filename.stem>; our promoted
    files are <fid>.py, so the exploit key equals the finding id."""
    db_path = os.environ.get("FLAGS_DB", _path(ctx, "offense", "flags.db"))
    if not os.path.exists(db_path):
        return {}
    try:
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2)
        try:
            cur = con.execute("SELECT exploit, COUNT(*) FROM flags WHERE status='accepted' GROUP BY 1")
            return {row[0]: row[1] for row in cur}
        finally:
            con.close()
    except sqlite3.Error:
        return {}


# ---- rendering ----------------------------------------------------------
def count(ctx):
    return sum(1 for f in _load(ctx) if f.get("status") == "NEW")


def _row(f, token, accepted, proposals):
    acts = ACTIONS_BY_STATE.get(f.get("status", "NEW"), ())
    base = f"/{token}/fx"
    safe = next((p for p in proposals if p["tier"] == "SAFE"), None)
    draft = next((p for p in proposals if p["tier"] == "LIKELY"), None) or \
            next((p for p in proposals if p["tier"] == "TEMPLATE"), None)

    def simple(name, label, cls=""):
        return (f'<form method=post action="{base}/{name}" style="display:inline;margin:0 2px">'
                f'<input type=hidden name=id value="{E(f["id"])}">'
                f'<button class="{cls}">{E(label)}</button></form>')

    btns = []
    if "patch" in acts and safe:
        btns.append(
            f'<form method=post action="{base}/autopatch" style="display:inline;margin:0 2px">'
            f'<input type=hidden name=id value="{E(f["id"])}">'
            f'<button title="{E(safe["title"])} — {E(safe["why"])}">⚡ Auto-patch</button>'
            f'</form>')
    if "patch" in acts and draft:
        btns.append(
            f'<form method=post action="{base}/genpatch" style="display:inline;margin:0 2px">'
            f'<input type=hidden name=id value="{E(f["id"])}">'
            f'<button class="quiet" title="{E(draft["title"])} — {E(draft["why"])}">'
            f'Draft ({E(draft["tier"])})</button>'
            f'</form>')
    if "patch" in acts:
        placeholder = f"defense/patches/{f['id']}.diff"
        btns.append(
            f'<details style="display:inline;margin:0 2px"><summary>Patch…</summary>'
            f'<form method=post action="{base}/patch" style="margin-top:4px">'
            f'<input type=hidden name=id value="{E(f["id"])}">'
            f'<label>patch (diff or dir): <input name=patch size=40 placeholder="{placeholder}" required></label><br>'
            f'<label>restart (optional): <input name=restart size=48></label><br>'
            f'<button class="risky">Mark patched</button> '
            f'<span class=dim>runs deploy_patch.sh PROBE=1 LOCK=1</span>'
            f'</form></details>')
    if "stage" in acts:
        btns.append(
            f'<details style="display:inline;margin:0 2px"><summary>Stage…</summary>'
            f'<form method=post action="{base}/stage" style="margin-top:4px">'
            f'<input type=hidden name=id value="{E(f["id"])}">'
            f'<select name=template>'
            f'<option value=http>HTTP template</option>'
            f'<option value=tcp>TCP template</option>'
            f'<option value=raw>Raw template</option>'
            f'</select> <button>Stage exploit</button></form></details>')
    if "test" in acts:
        btns.append(simple("test", "Test on our box"))
    if "promote" in acts:
        btns.append(simple("promote", "Go live", cls="risky"))
    if "rollback" in acts:
        btns.append(simple("rollback", "Rollback", cls="risky"))
    if "retire" in acts:
        btns.append(simple("retire", "Retire", cls="quiet"))
    if "fp" in acts:
        btns.append(simple("fp", "False positive", cls="quiet"))
    if "revive" in acts:
        btns.append(simple("revive", "Revive", cls="quiet"))

    where = f"{E(f['file'])}:{f['line']}" if f.get("file") else "—"
    proof = E(f["proof_flag"]) if f.get("proof_flag") else "—"
    exploit = E(os.path.basename(f["exploit_file"])) if f.get("exploit_file") else "—"
    patch = E(os.path.basename(f["patch_file"])) if f.get("patch_file") else "—"
    status = f.get("status", "NEW")
    sev_class = {"HIGH": "pill down", "MED": "pill warn", "LOW": "pill"}.get(f.get("severity", "MED"), "pill")
    acc_cell = (f'<b>{accepted}</b>' if accepted else '<span class=dim>0</span>') if status == "LIVE" else '<span class=dim>—</span>'
    return (f'<tr>'
            f'<td><span class="pill">{E(status)}</span></td>'
            f'<td>{E(f.get("service", ""))}</td>'
            f'<td><span class="{sev_class}">{E(f.get("severity", "MED"))}</span></td>'
            f'<td><b>{E(f.get("title", ""))}</b><br>'
            f'<span class=dim>{E(f.get("source", ""))} · {where}</span></td>'
            f'<td><code>{proof}</code></td>'
            f'<td>{acc_cell}</td>'
            f'<td><span class=dim>patch:</span> {patch}<br>'
            f'<span class=dim>exploit:</span> {exploit}</td>'
            f'<td>{"".join(btns)}</td>'
            f'</tr>')


def render(q, ctx):
    findings = _load(ctx)
    findings.sort(key=lambda f: (STATE_ORDER.get(f.get("status", "NEW"), 99), -int(f.get("created_at", 0))))
    token = ctx.token
    base = f"/{token}/fx"
    err = (q.get("err", [""])[0] or "")[:600]
    info = (q.get("info", [""])[0] or "")[:600]
    scan_bar = (
        f'<section class=card>'
        f'<h2>Find bugs</h2>'
        f'<form method=post action="{base}/scan_code" style="display:inline"><button>Scan code</button></form> '
        f'<form method=post action="{base}/scan_cve" style="display:inline"><button>Import CVE scan</button></form> '
        f'<form method=post action="{base}/scan_secrets" style="display:inline"><button>Scan shared secrets</button></form>'
        f' <span class=dim>CVE scan itself (long, root) lives on the Actions tab.</span>'
        f'<details style="margin-top:0.6rem"><summary>+ Add finding manually</summary>'
        f'<form method=post action="{base}/add" style="margin-top:0.4rem">'
        f'<label>service (folder name): <input name=service required></label> '
        f'<label>severity: <select name=severity><option>HIGH</option><option selected>MED</option><option>LOW</option></select></label><br>'
        f'<label>title: <input name=title required size=60></label><br>'
        f'<label>file (optional): <input name=file size=50></label> '
        f'<label>line: <input name=line type=number value=0 min=0 style="width:5rem"></label><br>'
        f'<label>description:<br><textarea name=description rows=3 cols=70></textarea></label><br>'
        f'<button>Add</button></form></details>'
        f'</section>')
    toast = ""
    if err:
        toast = f'<div class=next urgent><b>Error</b> {E(err)}</div>'
    elif info:
        toast = f'<div class=next><b>Done</b> {E(info)}</div>'
    if not findings:
        body = scan_bar + toast + '<p class=dim>No findings yet. Click <b>Scan code</b> to seed from the service source.</p>'
        return "Bugs", body
    accepted = _accepted_counts(ctx)
    # Match recipes once per NEW row (reading the file is cheap for a few dozen rows, and
    # the whole page gets cached by traffic_ui.module_page on findings.json's mtime).
    proposals_cache = {}
    for f in findings:
        if f.get("status") == "NEW":
            proposals_cache[f["id"]] = _proposals_for(ctx, f)
    thead = ('<thead><tr><th>Status</th><th>Service</th><th>Sev</th>'
             '<th>What</th><th>Proof flag</th><th>Accepted</th><th>Files</th><th>Actions</th></tr></thead>')
    table = (f'<table class=t>{thead}<tbody>'
             + "".join(_row(f, token, accepted.get(f["id"], 0), proposals_cache.get(f["id"], []))
                       for f in findings)
             + '</tbody></table>')
    legend = ('<p class=dim style="margin-top:1rem">'
              'NEW → patch our box first (deploy_patch with PROBE=1 LOCK=1). '
              'PATCHED → stage an exploit from a template, edit the file in VS Code. '
              'STAGED → test on our own box (reads VULNBOX_IP). '
              'PROVEN → the read-back flag is on this row; Go live copies it into offense/exploits/ and runner.py throws it every tick.'
              '</p>')
    return "Bugs", scan_bar + toast + table + legend


# ---- self check ---------------------------------------------------------
if __name__ == "__main__":
    class _Ctx:
        kit = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        log_dir = os.path.join(kit, "logs")
        token = "selftest"
        backup_dir = os.path.join(kit, "backups")
        env_file = os.path.join(kit, "config.env")
    os.makedirs(_Ctx.log_dir, exist_ok=True)
    print("count NEW:", count(_Ctx))
    title, body = render({}, _Ctx)
    print("title:", title, "body chars:", len(body))
    info, err = post("add", {"service": ["svc1"], "severity": ["HIGH"], "title": ["self test row"]}, _Ctx)
    print("add:", info or err)
    ff = _load(_Ctx)
    print("findings:", len(ff))
    # clean up the self-test row so repeat runs stay quiet
    ff = [f for f in ff if f.get("title") != "self test row"]
    _save(_Ctx, ff)
    print("self-check ok")
