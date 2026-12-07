#!/usr/bin/env python3
"""Console page "Alerts": the full history of <log_dir>/alerts.log (written by tools/alerts.py).

Read-only. Everything from the log is attacker-influenced and is HTML-escaped before display.
Query: sev=problems|crit|warn|ok|info|all (default problems = critical + warnings), src=<source>,
q=<text to search for>, auto=1 (only carried through links and the form).
"""
import html, os, re
from urllib.parse import urlencode

HEAD = re.compile(r"(\d\d:\d\d:\d\d) (CRIT|WARN|OK|INFO)\s+\[([^\]]+)\] (.*)")
MORE = re.compile(r"  \(x(\d+) more in \d+s\)$")
SEVS = [("problems", "critical and warnings", ("CRIT", "WARN")), ("crit", "critical only", ("CRIT",)), ("warn", "warnings only", ("WARN",)),
        ("ok", "good news only", ("OK",)), ("info", "information only", ("INFO",)), ("all", "everything", ("CRIT", "WARN", "OK", "INFO"))]
CAP = 300
esc = lambda s: html.escape(str(s), quote=True)


def read_lines(ctx):
    """Lines of alerts.log, or None when the file does not exist yet."""
    try:
        with open(os.path.join(ctx.log_dir, "alerts.log"), "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - 2_000_000))   # a very large log must not slow every page: the newest 2 MB is plenty
            lines = f.read().decode(errors="ignore").splitlines()
            return lines[1:] if size > 2_000_000 else lines
    except OSError:
        return None


def parse(lines):
    """Oldest first: dicts(time, sev, src, text, why, do, n). n = how many alerts the line stands for."""
    out = []
    for line in lines:
        m = HEAD.match(line)
        if m:
            text, n = m.group(4), 1
            more = MORE.search(text)
            if more:  # alerts.py summary line: N repeats it kept off the screen
                text, n = text[:more.start()], int(more.group(1))
            out.append(dict(time=m.group(1), sev=m.group(2), src=m.group(3), text=re.sub(r"^(WARN|CRIT) ", "", text), why="", do="", n=n))
        elif out and line.startswith("         why: "):
            out[-1]["why"] = line[14:]
        elif out and line.startswith("         do:  "):
            out[-1]["do"] = line[14:]
    return out


def group(entries):
    """Merge neighbours with the same severity, source and text (digits ignored). Oldest first."""
    out = []
    for e in entries:
        key = (e["sev"], e["src"], re.sub(r"\d+", "#", e["text"]))
        if out and out[-1]["key"] == key:
            g = out[-1]
            g.update(n=g["n"] + e["n"], last=e["time"], text=e["text"], why=g["why"] or e["why"], do=g["do"] or e["do"])
        else:
            out.append(dict(e, key=key, first=e["time"], last=e["time"]))
    return out


def count(ctx):
    """Critical entries among the last 200 log lines (navigation badge)."""
    return sum(1 for line in (read_lines(ctx) or [])[-200:] if (HEAD.match(line) or [None] * 3)[2] == "CRIT")


def render(q, ctx):
    get = lambda k: (q.get(k) or [""])[0].strip()
    sev, src, find, auto = get("sev"), get("src"), get("q"), get("auto") == "1"
    if sev not in [s[0] for s in SEVS]:
        sev = "problems"
    label, wanted = next((s[1], s[2]) for s in SEVS if s[0] == sev)

    def link(**kw):
        p = {k: v for k, v in {"sev": "" if sev == "problems" else sev, "src": src, "q": find, "auto": "1" if auto else "", **kw}.items() if v}
        return esc(f"/{ctx.token}/alerts?{urlencode(p)}")

    clear = link(sev="", src="", q="")
    lines = read_lines(ctx)
    if lines is None:
        return "Alerts", ("<h1>Alerts</h1><p>There is no alert log yet, so nothing is watching this machine.</p>"
                          "<p>Start the watchers. In a terminal, in the kit folder:</p><div class=alert><div class=do>sudo -E ./lm9edem up</div></div>"
                          "<p class=dim>Warnings appear here as soon as a watcher reports one.</p>")
    entries = parse(lines)
    if not entries:
        return "Alerts", ("<h1>Alerts</h1><p>The watchers are running and have reported nothing so far.</p>"
                          "<p class=dim>If you expected warnings, check that every watcher is up. In a terminal:</p>"
                          "<div class=alert><div class=do>./lm9edem health</div></div>")

    crit = [e for e in entries if e["sev"] == "CRIT"]
    warn = sum(e["n"] for e in entries if e["sev"] == "WARN")
    ncrit = sum(e["n"] for e in crit)
    if crit:
        summary = (f"<p class='state bad'>{ncrit} critical alert{'' if ncrit == 1 else 's'} in the log.</p>"
                   f"<p>The newest at <span class=t>{esc(crit[-1]['time'])}</span>. {warn} warning{'' if warn == 1 else 's'}.</p>")
    else:
        summary = (f"<p class='state good'>No critical alerts in the log.</p><p>{warn} warning{'' if warn == 1 else 's'}.</p>")

    per = {}  # source -> [critical, warnings]
    for e in entries:
        c = per.setdefault(e["src"], [0, 0])
        if e["sev"] in ("CRIT", "WARN"):
            c[e["sev"] == "WARN"] += e["n"]
    cards = "".join(f"<a class='card{' hit' if c[0] else ''}' href=\"{link(src=s)}\"><b>{esc(s)}</b><br>"
                    f"<span class=dim>{c[0]} critical, {c[1]} warning{'' if c[1] == 1 else 's'}</span></a>" for s, c in sorted(per.items()))

    opt = lambda value, text, cur: f"<option value=\"{esc(value)}\"{' selected' if value == cur else ''}>{esc(text)}</option>"
    form = ("<form class=filters method=get>"
            f"<select name=sev aria-label='which alerts'>{''.join(opt(k, name, sev) for k, name, _ in SEVS)}</select> "
            f"<select name=src aria-label=source><option value=''>every source</option>{''.join(opt(s, s, src) for s in sorted(per))}</select> "
            f"<input name=q value=\"{esc(find)}\" placeholder='text to search for' aria-label='text to search for'> "
            + ("<input type=hidden name=auto value=1>" if auto else "") + "<button>Apply filters</button></form>")

    low = find.lower()
    shown = [e for e in entries if e["sev"] in wanted and (not src or e["src"] == src)
             and (not low or low in " ".join((e["text"], e["why"], e["do"], e["src"])).lower())]
    groups = group(shown)[::-1]  # newest first
    active = (f"<p class=dim>Showing {label}" + (f", from <b>{esc(src)}</b>" if src else "") + (f", containing <b>{esc(find)}</b>" if find else "")
              + f": {len(groups)} entr{'y' if len(groups) == 1 else 'ies'}."
              + (f" <a href=\"{clear}\">Clear filters</a>" if (sev != "problems" or src or find) else "") + "</p>")
    body = ["<h1>Alerts</h1>", summary, f"<div class=cards>{cards}</div>", form, active]
    if not groups:
        body.append(f"<p>Nothing matches these filters. <a href=\"{clear}\">Clear filters</a></p>")
    if len(groups) > CAP:
        body.append(f"<p class=dim>Only the newest {CAP} of {len(groups)} entries are shown. Narrow the filters to see older ones.</p>")
    for g in groups[:CAP]:
        when = esc(g["last"]) if g["n"] == 1 else f"{esc(g['last'])} (first {esc(g['first'])})"
        body.append(
            f"<div class='alert{' crit' if g['sev'] == 'CRIT' else ''}'><span class=t>{when}</span><span class=tag>{esc(g['src'])}</span>"
            + (f"<span class='pill {'down' if g['sev'] == 'CRIT' else 'off'}'>{g['n']} times</span> " if g["n"] > 1 else "")
            + f"<b>{esc(g['text'])}</b>"
            + (f"<div>{esc(g['why'])}</div>" if g["why"] else "")
            + (f"<div class=dim>What to run (click to select):</div><div class=do>{esc(g['do'])}</div>" if g["do"] else "") + "</div>")
    return "Alerts", "".join(body)


if __name__ == "__main__":
    import tempfile, types
    with tempfile.TemporaryDirectory() as d:
        ctx = types.SimpleNamespace(token="tok", kit=d, log_dir=d, backup_dir=d, env_file=os.path.join(d, "config.env"))
        R = lambda **kw: render({k: [v] for k, v in kw.items()}, ctx)[1]

        body = R()  # no log file yet
        assert body.startswith("<h1>Alerts</h1>") and "sudo -E ./lm9edem up" in body and count(ctx) == 0

        open(os.path.join(d, "alerts.log"), "w").close()  # log exists, nothing in it
        assert "reported nothing so far" in R()

        with open(os.path.join(d, "alerts.log"), "w") as f:
            f.write("10:00:00 INFO [runner] tick 4 started\n"
                    "10:00:01 OK   [monitor] 10.0.0.2:8080 UP\n"
                    "10:00:02 CRIT [monitor] CRIT 10.0.0.2:8080 DOWN\n"
                    "         why: service on port 8080 is not answering: SLA is being lost every tick\n"
                    "         do:  restart the service; defense/backup.sh restore <tgz> <dir>\n"
                    "10:00:22 CRIT [monitor] CRIT 10.0.0.2:8080 DOWN  (x3 more in 20s)\n"
                    "10:00:40 CRIT [monitor] CRIT 10.0.0.2:8081 DOWN\n"
                    "10:01:00 WARN [filter<b>] WARN BLOCK 10.0.0.9 rule=<script>alert(1)</script>\n"
                    "         why: filter rule <script>alert(1)</script> matched traffic from 10.0.0.9\n"
                    "         do:  watch the scoreboard one tick\n"
                    "10:02:00 CRIT [watch_host] NEW LISTENER 0.0.0.0:4444\n")
        body = R()
        assert body.startswith("<h1>Alerts</h1>")
        assert "<script>" not in body and "&lt;script&gt;alert(1)&lt;/script&gt;" in body and "filter<b>" not in body  # escaping
        assert "tick 4 started" not in body and ":8080 UP" not in body  # default hides OK and INFO
        assert "5 times" in body and "10:00:40 (first 10:00:02)" in body  # 1 + 3 hidden repeats + 1 on another port, one entry
        assert body.count("class='alert") == 3 and "CRIT 10.0.0.2" not in body  # duplicate severity word stripped
        assert body.index("NEW LISTENER") < body.index("BLOCK 10.0.0.9") < body.index("8081 DOWN")  # newest first
        assert "6 critical alerts" in body and "newest at <span class=t>10:02:00" in body  # summary
        assert 'href="/tok/alerts?src=watch_host"' in body and "Clear filters" not in body
        assert "restart the service; defense/backup.sh restore &lt;tgz&gt; &lt;dir&gt;" in body

        assert "tick 4 started" in R(sev="all") and ":8080 UP" in R(sev="all") and "Clear filters" in R(sev="all")  # severity
        assert "NEW LISTENER" not in R(sev="warn") and "BLOCK" in R(sev="warn")
        body = R(src="monitor")  # source
        assert "8081 DOWN" in body and "<b>NEW LISTENER" not in body and "from <b>monitor</b>" in body
        body = R(q="listener", auto="1")  # search, auto kept in links and form
        assert "<b>NEW LISTENER" in body and "8081 DOWN" not in body and "containing <b>listener</b>" in body
        assert 'href="/tok/alerts?auto=1"' in body and "name=auto value=1" in body
        assert "8081 DOWN" not in R(sev="all", src="monitor", q="UP") and ":8080 UP" in R(sev="all", src="monitor", q="UP")  # combined
        body = R(q="\"><script>x</script>")  # nothing matches, and the query itself is escaped
        assert "Nothing matches these filters" in body and "<script>" not in body and 'href="/tok/alerts?"' in body
        assert count(ctx) == 4

        with open(os.path.join(d, "alerts.log"), "w") as f:  # cap, and count() only looks at the last 200 lines
            f.write("".join(f"10:{i // 60:02d}:{i % 60:02d} {'CRIT' if i % 2 else 'WARN'} [s] {'a' if i % 2 else 'b'} thing\n" for i in range(400)))
        body = R()
        assert body.count("class='alert") == CAP and "Only the newest 300 of 400 entries" in body and count(ctx) == 100
    print("web_alerts self-check: all assertions passed")
