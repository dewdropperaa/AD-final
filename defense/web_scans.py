#!/usr/bin/env python3
"""Console page: known-CVE report, the source code reading list and the shared secrets to rotate. Read-only, DEFENSE ONLY.
Reads <log_dir>/cve-report.txt (tools/cve_scan.sh) and <log_dir>/code_scan.txt (defense/code_scan.py);
the secrets view runs defense/secrets_check.py live on SERVICE_DIRS (values masked).
Self-check: python3 defense/web_scans.py"""
import html, os, re, time, urllib.parse

ID = re.compile(r"^(CVE-\d{4}-\d+|GHSA(-[0-9a-z]{4}){3})$", re.I)
SEVS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
CODE_SEVS = (("HIGH", "high", "pill down"), ("MED", "medium", "pill off"), ("LOW", "low", "tag"))
MAX_ROWS = 500
E = lambda s: html.escape(str(s), quote=True)


def read(path):
    """Text of a report with terminal colour codes removed, or None when there is no file."""
    try:
        with open(path, errors="replace") as f:
            return re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", f.read(8_000_000)), os.path.getmtime(path)
    except OSError:
        return None, 0


def age(mtime):
    m = max(0, int(time.time() - mtime)) // 60
    if m < 1:
        return "less than a minute ago"
    if m < 60:
        return f"{m} minute{'s' * (m != 1)} ago"
    if m < 2880:
        return f"{m // 60} hour{'s' * (m // 60 != 1)} ago"
    return f"{m // 1440} days ago"


def parse_cve(text):
    """-> rows [{target, pkg, id, sev, installed, fixed, title}], targets [str], failed [str]. Never raises."""
    rows, targets, failed, target, prev = [], [], [], "", None
    for line in text.splitlines():
        if line.startswith("== "):
            target = re.sub(r"\s{2,}\(scanning;.*$", "", line[3:]).strip()
            targets.append(target) if target not in targets else None
            prev = None
            continue
        m = re.match(r"\s*scan failed for (.*)", line)
        if m:
            failed.append(m[1].strip())
            continue
        if "│" not in line:
            prev = None if line.strip() and line.lstrip()[0] not in "├└┌" else prev
            continue
        c = [x.strip() for x in line.strip().strip("│").split("│")]
        i = next((k for k, x in enumerate(c) if ID.match(x)), None)
        if i is None:
            # wrapped text of the row above: same cell layout, so add it to the long cells
            if prev and len(c) == prev["cells"] and not any(x in SEVS for x in c):
                prev["fixed"] = (prev["fixed"] + " " + c[-2]).strip()
                prev["title"] = (prev["title"] + " " + c[-1]).strip()
            continue
        if i == 0 or len(c) < i + 4:
            continue
        rest = c[i + 2:]   # with a status column: status, installed, fixed, title; older Trivy has no status
        installed, fixed, title = (rest[-3], rest[-2], rest[-1]) if len(rest) >= 3 else ("", rest[0], rest[-1])
        same = prev if prev and prev["target"] == target else {}
        # Trivy leaves a cell empty when it repeats the row above (same package, severity, version)
        prev = {"target": target, "pkg": c[i - 1] or same.get("pkg", ""), "id": c[i].upper(),
                "sev": (c[i + 1] or same.get("sev", "UNKNOWN")).upper(), "installed": installed or same.get("installed", ""),
                "fixed": fixed, "title": title, "cells": len(c)}
        rows.append(prev)
    return rows, targets, failed


def parse_code(text):
    """-> [{sev, path, line, why, src}]"""
    out = []
    for line in text.splitlines():
        m = re.match(r"\[(HIGH|MED|LOW)\] (.*):(\d+)  (.*)$", line)
        if m:
            out.append({"sev": m[1], "path": m[2], "line": m[3], "why": m[4], "src": ""})
        elif out and line[:1] in (" ", "\t") and line.strip() and not out[-1]["src"]:
            out[-1]["src"] = line.strip()
    return out


def count(ctx):
    """Number of critical CVE rows, for the navigation badge."""
    try:
        text = read(os.path.join(ctx.log_dir, "cve-report.txt"))[0]
        return sum(r["sev"] == "CRITICAL" for r in parse_cve(text)[0]) if text else 0
    except Exception:
        return 0


def render(q, ctx):
    g = lambda k: (q.get(k) or [""])[0].strip()
    view = g("view") if g("view") in ("code", "secrets") else "cve"
    me = f"/{ctx.token}/scans"

    def url(**kw):
        qs = urllib.parse.urlencode({k: v for k, v in kw.items() if v})
        return E(me + ("?" + qs if qs else ""))

    tabs = "<nav class=tabs aria-label='which scan to show'>" + "".join(
        f"<a href=\"{url(view=k)}\"{' aria-current=page' if k == view else ''}>{name}</a>"
        for k, name in (("cve", "Known bugs in installed software"), ("code", "Code to read first"), ("secrets", "Shared secrets"))) + "</nav>"
    body = {"cve": cve_view, "code": code_view, "secrets": secrets_view}[view](g, ctx, url)
    return "Scans", "<h1>Scans</h1>" + tabs + body


def opts(pairs, cur):
    return "".join(f"<option value=\"{E(v)}\"{' selected' if v == cur else ''}>{E(name)}</option>" for v, name in pairs)


def cve_view(g, ctx, url):
    text, mtime = read(os.path.join(ctx.log_dir, "cve-report.txt"))
    what = "<p>These are publicly known bugs in the software installed on this machine, not the bugs planted in the event's own services.</p>"
    if text is None:
        if not os.path.exists(os.path.join(ctx.kit, "offline", "cve", "trivy")):
            return (f"<h3>No scan yet, and the scanner is not installed</h3>{what}<div class=next><b>Install the scanner while you have internet</b>"
                    "<code>tools/cve_scan.sh update</code><p>Then scan, which works offline: <code>tools/cve_scan.sh scan</code></p></div>")
        return (f"<h3>No scan yet</h3>{what}<div class=next><b>Run this in a terminal</b><code>tools/cve_scan.sh scan</code>"
                "<p class=dim>It works offline. A whole machine can take several minutes.</p></div>")
    rows, targets, failed = parse_cve(text)
    raw = f"<details><summary>Full report as written by the scanner</summary><pre>{E(text)}</pre></details>"
    fail = ""
    if failed:
        fail = ("<div class='next urgent'><b>The scan failed for " + (f"{len(failed)} targets" if len(failed) != 1 else "1 target")
                + "</b>Nothing is known about: " + ", ".join(f"<code>{E(t)}</code>" for t in failed)
                + ". The reason is in the full report at the bottom of this page.</div>")
    stamp = f"<p class=dim>Scan written {E(age(mtime))}. Scan again: <code>tools/cve_scan.sh scan</code></p>"
    if not rows:
        if not targets:
            head = "<h3>The report is empty</h3><p>A scan may still be running, or it stopped before it started.</p>"
        elif failed and len(failed) >= len(targets):
            head = "<h3>No result: every scan failed</h3>"
        else:
            head = (f"<p class='state good'>No known critical or high bugs found</p>"
                    f"<p>Scanned: {', '.join(f'<code>{E(t)}</code>' for t in targets)}.</p>")
        return head + what + fail + stamp + raw

    sev, target, text_q = g("sev").upper(), g("target"), g("q")
    nc, nh = sum(r["sev"] == "CRITICAL" for r in rows), sum(r["sev"] == "HIGH" for r in rows)
    out = [f"<p class='state{' bad' if nc else ''}'>{nc} critical and {nh} high known bug{'s' * (nc + nh != 1)}</p>", what, fail,
           "<div class=cards>"]
    for t in targets:
        c, h = (sum(r["target"] == t and r["sev"] == s for r in rows) for s in ("CRITICAL", "HIGH"))
        out.append(f"<a class='card{' hit' if c else ''}' href=\"{url(target=t)}\" title='show only this target'><b>{'the whole machine (/)' if t == '/' else E(t)}</b><br>{c} critical, {h} high</a>")
    out.append("</div>")
    out.append("<form class=filters><select name=sev aria-label=severity>" + opts([("", "any severity")] + [(s, s.lower()) for s in SEVS if any(r["sev"] == s for r in rows)], sev)
               + "</select> <select name=target aria-label=target>" + opts([("", "every target")] + [(t, t) for t in targets], target)
               + f"</select> <input name=q size=28 aria-label=search placeholder='package or bug id' value=\"{E(text_q)}\"> <button>show</button></form>")
    hit = [r for r in rows if (not sev or r["sev"] == sev) and (not target or r["target"] == target)
           and (not text_q or text_q.lower() in r["pkg"].lower() or text_q.lower() in r["id"].lower())]
    active = [x for x in (sev and f"severity {sev.lower()}", target and f"target {target}", text_q and f"search “{text_q}”") if x]
    if active:
        out.append(f"<p>Showing {len(hit)} of {len(rows)}: {E(', '.join(active))}. <a href=\"{url()}\">Clear filters</a></p>")
    if not hit:
        out.append("<p>Nothing matches these filters.</p>")
    else:
        rank = {s: k for k, s in enumerate(SEVS)}
        hit.sort(key=lambda r: (rank.get(r["sev"], 9), not r["fixed"], r["pkg"], r["id"]))
        fixable = sum(bool(r["fixed"]) for r in hit)
        out.append(f"<p class=dim>{fixable} of these {len(hit)} have a fixed version (tinted rows): updating that package removes the bug. Check the service still works after an update.</p>"
                   "<table><tr><th>Severity<th>Package<th>Bug id<th>Installed<th>Fixed in<th>What it is<th>Found in</tr>")
        for r in hit[:MAX_ROWS]:
            s = f"<span class=leak>{E(r['sev'].lower())}</span>" if r["sev"] == "CRITICAL" else E(r["sev"].lower())
            out.append(f"<tr{' class=hit' if r['fixed'] else ''}><td>{s}<td>{E(r['pkg'])}<td>{E(r['id'])}<td>{E(r['installed'])}"
                       f"<td>{E(r['fixed']) or '<span class=dim>no fix yet</span>'}<td style='white-space:normal'>{E(r['title'])}<td class=dim>{E(r['target'])}</tr>")
        out.append("</table>")
        if len(hit) > MAX_ROWS:
            out.append(f"<p class=dim>Showing the first {MAX_ROWS} of {len(hit)}; narrow the filters to see the rest.</p>")
    return "".join(out) + stamp + raw


def code_view(g, ctx, url):
    text, mtime = read(os.path.join(ctx.log_dir, "code_scan.txt"))
    what = "<p>These are places in the service code worth reading first, not proof of a bug.</p>"
    if text is None:
        return (f"<h3>No code scan yet</h3>{what}<div class=next><b>Run this in a terminal</b><code>python3 defense/code_scan.py $SERVICE_DIRS</code>"
                "<p>Or choose menu entry 5 in <code>./lm9edem</code>.</p></div>")
    finds = parse_code(text)
    raw = f"<details><summary>Full list as written by the code scan</summary><pre>{E(text)}</pre></details>"
    stamp = f"<p class=dim>Scan written {E(age(mtime))}. Scan again: <code>python3 defense/code_scan.py $SERVICE_DIRS</code></p>"
    if not finds:
        return "<p class='state good'>Nothing flagged in the service code</p>" + what + \
               "<p class=dim>The scan only knows common risky patterns, so the services still deserve a read.</p>" + stamp + raw
    sev, text_q = g("sev").upper(), g("q")
    sev = sev if sev in [s for s, _, _ in CODE_SEVS] else ""
    n = {s: sum(f["sev"] == s for f in finds) for s, _, _ in CODE_SEVS}
    out = [f"<p class=state>{len(finds)} place{'s' * (len(finds) != 1)} to read in {len({f['path'] for f in finds})} file(s)</p>", what, "<div class=cards>"]
    out += [f"<a class='card{' hit' if s == 'HIGH' and n[s] else ''}' href=\"{url(view='code', sev=s, q=text_q)}\" title='show only {name} priority'><b>{n[s]}</b> {name}</a>"
            for s, name, _ in CODE_SEVS]
    out.append("</div><form class=filters><input type=hidden name=view value=code><select name=sev aria-label=priority>"
               + opts([("", "any priority")] + [(s, name) for s, name, _ in CODE_SEVS], sev)
               + f"</select> <input name=q size=28 aria-label=search placeholder='file, reason or code' value=\"{E(text_q)}\"> <button>show</button></form>")
    low = text_q.lower()
    hit = [f for f in finds if (not sev or f["sev"] == sev) and (not low or low in f["path"].lower() or low in f["why"].lower() or low in f["src"].lower())]
    active = [x for x in (sev and f"priority {dict((s, nm) for s, nm, _ in CODE_SEVS)[sev]}", text_q and f"search “{text_q}”") if x]
    if active:
        out.append(f"<p>Showing {len(hit)} of {len(finds)}: {E(', '.join(active))}. <a href=\"{url(view='code')}\">Clear filters</a></p>")
    if not hit:
        out.append("<p>Nothing matches these filters.</p>")
    pill = {s: f"<span class='{cls}'>{name}</span>" for s, name, cls in CODE_SEVS}
    files = {}
    for f in hit[:MAX_ROWS]:
        files.setdefault(f["path"], []).append(f)
    for path, fs in files.items():
        out.append(f"<h4>{E(path)} <span class=dim>({len(fs)})</span></h4>")
        out += [f"<p>{pill[f['sev']]} line {E(f['line'])}: {E(f['why'])}</p><pre>{E(f['src'])}</pre>" for f in fs]
    if len(hit) > MAX_ROWS:
        out.append(f"<p class=dim>Showing the first {MAX_ROWS} of {len(hit)}; narrow the filters to see the rest.</p>")
    return "".join(out) + stamp + raw


def service_dirs(ctx):
    """SERVICE_DIRS from the environment, else from the settings file; {{PLACEHOLDER}} values dropped."""
    clean = lambda v: [d for d in (v or "").split() if "{{" not in d]
    dirs = clean(os.environ.get("SERVICE_DIRS"))
    if dirs:
        return dirs
    try:
        with open(ctx.env_file, errors="replace") as f:
            for line in f:
                m = re.match(r"\s*(?:export\s+)?SERVICE_DIRS=(.*)$", line)
                if m:
                    v = m[1].strip()
                    q = v[:1] if v[:1] in ("'", '"') and v.find(v[0], 1) > 0 else ""
                    dirs = clean(v[1:v.find(q, 1)] if q else v.split("#")[0])
    except OSError:
        pass
    return dirs


def secrets_view(g, ctx, url):
    why = ("<p>Every team runs an identical copy of this machine, so a secret key or default password baked into a service is the same "
           "on every other team's box: anyone who reads the code can forge your sessions and tokens. Rotating the safe ones early is one of the cheapest defenses.</p>")
    dirs = service_dirs(ctx)
    if not dirs:
        return (f"<h3>The service folders are not set yet</h3>{why}<div class=next><b>Fill in the settings first</b><code>./lm9edem quickstart</code>"
                "<p>It writes <code>SERVICE_DIRS</code> (the folders holding the service code) to the settings file. Then reload this page.</p></div>")
    try:
        import secrets_check
        finds = secrets_check.scan(dirs)
    except Exception as e:  # a broken checker must not take the page down
        return f"<h3>The secrets check could not run</h3>{why}<p>{E(type(e).__name__)}: {E(e)}</p><p>Try it in a terminal: <code>python3 defense/secrets_check.py</code></p>"
    missing = [d for d in dirs if not os.path.exists(d)]
    miss = (f"<div class='next urgent'><b>Some service folders do not exist on this box</b>Not scanned: "
            + ", ".join(f"<code>{E(d)}</code>" for d in missing) + ". Fix <code>SERVICE_DIRS</code> with <code>./lm9edem quickstart</code>.</div>") if missing else ""
    stamp = ("<p class=dim>This page scans live each time it loads; values are masked (first characters and length) because screens get recorded. "
             "Full report with fresh replacement values, in a terminal: <code>python3 defense/secrets_check.py --report</code></p>")
    if not finds:
        return (f"<p class='state good'>No shared secrets found in the service code</p>{why}{miss}"
                f"<p>Scanned: {', '.join(f'<code>{E(d)}</code>' for d in dirs)}.</p>"
                "<p class=dim>The check knows common frameworks; a secret under an unusual name still deserves a read of the config files.</p>" + stamp)
    nweak = sum(f["weak"] for f in finds)
    services = list(dict.fromkeys(f["service"] for f in finds))
    kinds = [k for k in secrets_check.KINDS if any(f["kind"] == k for f in finds)]
    kind, svc = g("kind"), g("service")
    kind, svc = (kind if kind in kinds else ""), (svc if svc in services else "")
    out = [f"<p class='state {'bad' if nweak else 'good'}'>{E(secrets_check.summary(finds))}</p>", why, miss, "<div class=cards>"]
    for s_ in services:
        fs = [f for f in finds if f["service"] == s_]
        w = sum(f["weak"] for f in fs)
        out.append(f"<a class='card{' hit' if w else ''}' href=\"{url(view='secrets', service=s_, kind=kind)}\" title='show only this service'>"
                   f"<b>{E(s_)}</b><br>{len(fs)} secret{'s' * (len(fs) != 1)}, {w} weak</a>")
    out.append("</div><form class=filters><input type=hidden name=view value=secrets><select name=kind aria-label=kind>"
               + opts([("", "every kind")] + [(k, secrets_check.RECIPES[k]["label"]) for k in kinds], kind)
               + "</select> <select name=service aria-label=service>" + opts([("", "every service")] + [(s_, s_) for s_ in services], svc)
               + "</select> <button>show</button></form>")
    hit = [f for f in finds if (not kind or f["kind"] == kind) and (not svc or f["service"] == svc)]
    active = [x for x in (kind and f"kind {secrets_check.RECIPES[kind]['label']}", svc and f"service {svc}") if x]
    if active:
        out.append(f"<p>Showing {len(hit)} of {len(finds)}: {E(', '.join(active))}. <a href=\"{url(view='secrets')}\">Clear filters</a></p>")
    cur, done = None, set()
    for f in hit[:MAX_ROWS]:
        if f["service"] != cur:
            cur = f["service"]
            out.append(f"<h4>{E(cur)} <span class=dim>({sum(x['service'] == cur for x in hit)})</span></h4>")
        r = secrets_check.RECIPES[f["kind"]]
        where = f"{f['file']}:{f['line']}" if f["line"] else f["file"]
        tags = (f" <span class=leak>weak: {E(f['weak_why'])}</span>" if f["weak"] else "") + \
               (f" <span class=tag>same value in {f['count']} places</span>" if f["count"] > 1 else "")
        out.append(f"<div class='alert{' crit' if f['weak'] else ''}'><span class=t>{E(r['label'])}</span><b>{E(where)}</b>{tags}"
                   f"<p class=dim>service {E(f['service'])} · variable <code>{E(f['name'])}</code> · value <code>{E(f['masked'])}</code>"
                   + (f" · also at {', '.join(f'<code>{E(a)}</code>' for a in f['also'])}" if f["also"] else "") + "</p>")
        if f["fingerprint"] in done:
            out.append("<p>Same value as the entry above: rotate them together with the steps there.</p></div>")
            continue
        done.add(f["fingerprint"])
        out.append(f"<p><b>{E(r['risk'])}</b> {E(r['note'])}</p><ol>")
        gen = secrets_check.GEN[r["gen"]][0]
        if r["gen"] != "key":
            out.append(f"<li>Make a new value in a terminal (not on a shared screen){' and use it in every place listed' if f['count'] > 1 else ''}:<div class=do>{E(gen)}</div></li>")
        for text, cmd in secrets_check.steps(f, "<new value>"):
            out.append(f"<li>{E(text)}" + (f"<div class=do>{E(cmd)}</div>" if cmd else "") + "</li>")
        out.append("</ol></div>")
    if len(hit) > MAX_ROWS:
        out.append(f"<p class=dim>Showing the first {MAX_ROWS} of {len(hit)}; narrow the filters to see the rest.</p>")
    return "".join(out) + stamp


if __name__ == "__main__":
    import tempfile, types
    CVE = """== /   (scanning; a whole filesystem can take several minutes, do not interrupt)

box (ubuntu 22.04)
Total: 3 (HIGH: 2, CRITICAL: 1)

┌─────────┬────────────────┬──────────┬────────┬───────────┬────────┬──────────────────────┐
│ Library │ Vulnerability  │ Severity │ Status │ Installed │ Fixed  │ Title                │
├─────────┼────────────────┼──────────┼────────┼───────────┼────────┼──────────────────────┤
│ openssl │ CVE-2024-1111  │ CRITICAL │ fixed  │ 3.0.2     │ 3.0.13 │ openssl: bad thing   │
│         │                │          │        │           │        │ https://avd/cve-1111 │
│         ├────────────────┼──────────┤        │           ├────────┼──────────────────────┤
│         │ CVE-2024-2222  │ HIGH     │        │           │        │ <script>alert(1)</script> │
├─────────┼────────────────┼──────────┼────────┼───────────┼────────┼──────────────────────┤
│ <b>zlib │ CVE-2023-3333  │ HIGH     │ fixed  │ 1.2       │ 1.3    │ zlib overflow        │
│ broken │ CVE-2020-1 │
│ CVE-2020-9999 │
│││││││││││
│ x │ CVE-NOT-AN-ID │ HIGH │
└─────────┴────────────────┴──────────┴────────┴───────────┴────────┴──────────────────────┘
== /srv/app   (scanning; a whole filesystem can take several minutes, do not interrupt)
  scan failed for /srv/app
== image web:latest
│ flask │ GHSA-abcd-1234-efgh │ CRITICAL │ 1.0 │ 2.0 │ old trivy row, no status │
"""
    CODE = """[HIGH] /srv/app/a.py:12  command exec with shell
       os.system("ping " + request.args["h"] + "<script>alert(1)</script>")
[HIGH] /srv/app/a.py:40  SQL built by string formatting
       cur.execute("SELECT * FROM u WHERE n='%s'" % n)
[MED] /srv/app/b.php:7  file access / upload / variable overwrite
       move_uploaded_file($_FILES['f']['tmp_name'], $dst);
[LOW] /srv/<i>x/c.go:3  weak random
[WHAT] not a finding
usage: code_scan.py: error

2 high, 1 med, 1 low
"""
    with tempfile.TemporaryDirectory() as d:
        ctx = types.SimpleNamespace(token="tok", kit=d, log_dir=d, backup_dir=d, env_file=d + "/config.env")
        R = lambda **kw: render({k: [v] for k, v in kw.items()}, ctx)[1]
        # empty states
        assert count(ctx) == 0
        t, b = render({}, ctx)
        assert t == "Scans" and b.startswith("<h1>Scans</h1>") and "tools/cve_scan.sh update" in b and "tools/cve_scan.sh scan" in b
        os.makedirs(d + "/offline/cve"); open(d + "/offline/cve/trivy", "w").close()
        b = R()
        assert "tools/cve_scan.sh update" not in b and "tools/cve_scan.sh scan" in b and "view=code" in b
        b = R(view="code")
        assert "python3 defense/code_scan.py $SERVICE_DIRS" in b and "menu entry 5" in b and "./lm9edem" in b
        cve, code = d + "/cve-report.txt", d + "/code_scan.txt"
        open(cve, "w").write("")
        assert "The report is empty" in R() and count(ctx) == 0
        open(cve, "w").write("== /lab   (scanning; x)\n\nReport Summary\n│ Target │ Type │ Vulnerabilities │\n│   -    │  -   │        -        │\n")
        b = R()
        assert "No known critical or high bugs found" in b and "<code>/lab</code>" in b and "<table>" not in b
        open(cve, "w").write("== /a   (scanning; x)\n  scan failed for /a\n")
        assert "every scan failed" in R() and "next urgent" in R()
        # CVE view
        open(cve, "w").write(CVE)
        rows, targets, failed = parse_cve(CVE)
        assert [r["id"] for r in rows] == ["CVE-2024-1111", "CVE-2024-2222", "CVE-2023-3333", "GHSA-ABCD-1234-EFGH"], rows
        assert rows[1]["pkg"] == "openssl" and rows[1]["installed"] == "3.0.2" and rows[1]["fixed"] == "" and rows[0]["fixed"] == "3.0.13"
        assert rows[0]["title"] == "openssl: bad thing https://avd/cve-1111"
        assert rows[3] | {"cells": 0} == {"target": "image web:latest", "pkg": "flask", "id": "GHSA-ABCD-1234-EFGH", "sev": "CRITICAL",
                                          "installed": "1.0", "fixed": "2.0", "title": "old trivy row, no status", "cells": 0}
        assert targets == ["/", "/srv/app", "image web:latest"] and failed == ["/srv/app"]
        assert count(ctx) == 2
        for kw in ({}, {"sev": "high"}, {"target": "/"}, {"q": "<script>"}, {"view": "code"}, {"view": "<x>", "sev": "\"><script>", "target": "'><u>", "q": "\"><u>"}):
            b = R(**kw)
            assert "<script>" not in b and "<b>zlib" not in b and "<i>x" not in b and "<u>" not in b, kw
            assert b.count("aria-current=page") == 1 and "action=" not in b
        b = R().split("<details>")[0]
        assert "2 critical and 2 high known bugs" in b and "not the bugs planted" in b and "The scan failed for 1 target" in b
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in b and b.count("<tr class=hit>") == 3 and b.count("<tr>") == 2 and "no fix yet" in b
        assert "1 critical, 2 high" in b and "/tok/scans?target=image+web%3Alatest" in b and "Clear filters" not in b
        b = R(sev="HIGH").split("<details>")[0]
        assert "CVE-2024-2222" in b and "CVE-2024-1111" not in b and "Showing 2 of 4: severity high" in b and "Clear filters" in b
        b = R(target="image web:latest").split("<details>")[0]
        assert "GHSA-ABCD-1234-EFGH" in b and "CVE-2023-3333" not in b and "Showing 1 of 4" in b
        b = R(q="ZLIB").split("<details>")[0]
        assert "CVE-2023-3333" in b and "CVE-2024-1111" not in b
        b = R(q="cve-2024", sev="critical", target="/").split("<details>")[0]
        assert "CVE-2024-1111" in b and "CVE-2024-2222" not in b and "severity critical, target /, search “cve-2024”" in b
        assert "Nothing matches these filters" in R(q="nope")
        # code view
        open(code, "w").write("\n0 high, 0 med, 0 low\n")
        assert "Nothing flagged in the service code" in R(view="code")
        open(code, "w").write(CODE)
        f = parse_code(CODE)
        assert [(x["sev"], x["line"]) for x in f] == [("HIGH", "12"), ("HIGH", "40"), ("MED", "7"), ("LOW", "3")] and f[3]["src"] == ""
        b = R(view="code").split("<details>")[0]
        assert "4 places to read in 3 file(s)" in b and "not proof of a bug" in b and b.count("<h4>") == 3 and "/srv/app/a.py <span class=dim>(2)" in b
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in b and "<pre>cur.execute(" in b and "/tok/scans?view=code&amp;sev=MED" in b
        assert "<input type=hidden name=view value=code>" in b and "not a finding" not in b
        b = R(view="code", sev="med").split("<details>")[0]
        assert "b.php" in b and "a.py" not in b and "Showing 1 of 4: priority medium" in b
        b = R(view="code", q="SELECT").split("<details>")[0]
        assert "line 40" in b and "line 12" not in b
        b = R(view="code", q="shell", sev="HIGH").split("<details>")[0]
        assert "line 12" in b and "line 40" not in b and "Clear filters" in b
        assert "Nothing matches these filters" in R(view="code", q="nope")
        # shared secrets view: empty states, escaping, masking, filters, env precedence
        os.environ.pop("SERVICE_DIRS", None)
        os.environ["SECRETS_NO_DOCKER"] = "1"
        import secrets_check
        secrets_check.docker_env = lambda: []
        b = R(view="secrets")
        assert "<code>./lm9edem quickstart</code>" in b and "identical copy" in b and b.count("aria-current=page") == 1 and "action=" not in b
        assert "view=secrets\" aria-current=page>Shared secrets</a>" in b and "view=code" in b
        open(ctx.env_file, "w").write('SERVICE_DIRS="{{SERVICE_DIRS}}"   # fill me\n')
        assert "./lm9edem quickstart" in R(view="secrets")
        os.makedirs(d + "/svc-empty")
        open(ctx.env_file, "w").write(f'VULNBOX_IP=1.2.3.4\nSERVICE_DIRS="{d}/svc-empty {d}/nope"  # dirs\n')
        b = R(view="secrets")
        assert "state good" in b and "No shared secrets found" in b and "do not exist" in b and f"<code>{d}/nope</code>" in b and "alert" not in b
        root, shop = d + "/svcs", d + "/svcs/shop<b>x"
        os.makedirs(shop + "/web"); os.makedirs(root + "/other")
        open(shop + "/docker-compose.yml", "w").write("services:\n  db:\n    image: postgres\n    environment:\n      - POSTGRES_PASSWORD=postgres\n"
                                                      "  web:\n    build: ./web\n    environment:\n      POSTGRES_PASSWORD: postgres\n")
        open(shop + "/web/app.py", "w").write("from flask import Flask\napp = Flask(__name__)\napp.secret_key = \"'><u>bad\"\n")
        open(shop + "/web/<i>.js", "w").write("const t = jwt.sign(p, 'k9Qm2Lx7Vb4Nz8Rt6Wp3');\n")
        open(root + "/other/.env", "w").write("SESSION_SECRET=9f8e7d6c5b4a39281706f5e4d3c2b1a0\n")
        open(ctx.env_file, "w").write(f"SERVICE_DIRS='{root}'\n")
        full = ["postgres", "'><u>bad", E("'><u>bad"), "k9Qm2Lx7Vb4Nz8Rt6Wp3", "9f8e7d6c5b4a39281706f5e4d3c2b1a0"]
        for kw in ({}, {"kind": "db_password"}, {"service": "other"}, {"kind": "\"><script>", "service": "'><u>"}):
            b = R(view="secrets", **kw)
            assert "<script>" not in b and "<u>" not in b and "<i>" not in b and "<b>x" not in b and "action=" not in b, kw
            assert b.count("aria-current=page") == 1 and "<form class=filters><input type=hidden name=view value=secrets>" in b, kw
            assert not [x for x in full if x in b], (kw, [x for x in full if x in b])
        b = R(view="secrets")
        assert "<p class='state bad'>5 secrets in 2 services, 3 weak</p>" in b and "forge your sessions" in b and "Clear filters" not in b
        assert b.count("<div class='alert crit'>") == 3 and b.count("<div class='alert'>") == 2 and b.count("<h4>") == 2
        assert b.index("shop&lt;b&gt;x") < b.index("<h4>other") and "same value in 2 places" in b and b.count("Same value as the entry above") == 1
        assert "<div class=do>ALTER USER &lt;user&gt; WITH PASSWORD &#x27;&lt;new value&gt;&#x27;;</div>" in b and "Rotate ONLY if" in b
        assert "Safe to rotate" in b and "token_hex(32)" in b and "<code>&#x27;&gt;…(8)</code>" in b and "/web/&lt;i&gt;.js:1" in b
        assert "/tok/scans?view=secrets&amp;service=other" in b and "<option value=\"db_password\">database password</option>" in b
        b = R(view="secrets", kind="db_password")
        assert "Showing 2 of 5: kind database password" in b and "Clear filters" in b and "Flask SECRET_KEY</span>" not in b
        assert "<option value=\"db_password\" selected>" in b
        b = R(view="secrets", service="other")
        assert "Showing 1 of 5: service other" in b and "session / cookie secret</span>" in b and "database password</span>" not in b
        b = R(view="secrets", kind="nope", service="nope")
        assert "Showing" not in b and b.count("<div class='alert") == 5
        os.environ["SERVICE_DIRS"] = root + "/other {{X}}"  # the environment wins over the settings file
        b = R(view="secrets")
        assert "<p class='state good'>1 secret in 1 service, 0 weak</p>" in b and "shop" not in b
        os.environ.pop("SERVICE_DIRS")
        real, secrets_check.scan = secrets_check.scan, lambda dirs: 1 / 0
        assert "could not run" in R(view="secrets") and "ZeroDivisionError" in R(view="secrets") and "Scans" in render({"view": ["secrets"]}, ctx)[0]
        secrets_check.scan = real
        ctx.log_dir = d + "/missing"
        assert count(ctx) == 0 and "No scan yet" in R()
    print("web_scans self-check: ok")
