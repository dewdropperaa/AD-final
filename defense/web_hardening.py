#!/usr/bin/env python3
"""Console page: what the hardening run did and what is left for a person. Read-only, DEFENSE ONLY.
Reads <log_dir>/hardening-report.txt (written by defense/harden_all.sh). Self-check: python3 defense/web_hardening.py"""
import html, os, re, time

RERUN = "sudo -E ./lm9edem up"
KINDS = {"NEEDS-HUMAN": "todo", "DONE": "done", "SKIPPED": "skipped"}
VIEWS = (("todo", "Needs a person"), ("done", "Done"), ("skipped", "Skipped"), ("all", "All steps"))
E = lambda s: html.escape(str(s), quote=True)


def read(path):
    """Text of a report with terminal colour codes removed, or None when there is no file."""
    try:
        with open(path, errors="replace") as f:
            return re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", f.read(4_000_000)), os.path.getmtime(path)
    except OSError:
        return None, 0


def age(mtime):
    m = max(0, int(time.time() - mtime)) // 60
    if m < 1:
        return "less than a minute ago", m
    if m < 60:
        return f"{m} minute{'s' * (m != 1)} ago", m
    if m < 2880:
        return f"{m // 60} hour{'s' * (m // 60 != 1)} ago", m
    return f"{m // 1440} days ago", m


def parse(text):
    """-> steps [{n, total, title, items [{kind, text, cmd}]}], audit [(script, mark, text)], summary dict."""
    steps, audit, script, summary = [], [], "", {}
    for line in text.splitlines():
        m = re.match(r"\[(\d+)/(\d+)\]\s*(.*)", line)
        if m:
            steps.append({"n": m[1], "total": m[2], "title": m[3], "items": []})
            script = ""
            continue
        m = re.match(r"  (DONE|SKIPPED|NEEDS-HUMAN)\s+(.*)", line)
        if m and steps:
            steps[-1]["items"].append({"kind": KINDS[m[1]], "text": m[2], "cmd": ""})
            continue
        m = re.match(r"\s+->\s?(.*)", line)
        if m and steps and steps[-1]["items"] and steps[-1]["items"][-1]["kind"] == "todo":
            steps[-1]["items"][-1]["cmd"] = m[1]
            continue
        m = re.match(r"#####\s*(\S+)", line)
        if m:
            script = m[1]
            continue
        m = re.match(r"\s+(\?\?|!!)\s*(.*)", line)
        if m:
            audit.append((script, m[1], m[2]))
            continue
        m = re.search(r"(\d+) done, (\d+) skipped, (\d+) need", line)
        if m:
            summary.update(done=int(m[1]), skipped=int(m[2]), todo=int(m[3]))
        m = re.search(r"services before:\s*(\S+)\s+after:\s*(\S+)", line)
        if m:
            summary.update(before=m[1], after=m[2])
    return steps, audit, summary


def render(q, ctx):
    me = f"/{ctx.token}/hardening"
    text, mtime = read(os.path.join(ctx.log_dir, "hardening-report.txt"))
    if text is None:
        return "Hardening", (
            "<h1>Hardening</h1><h3>No hardening report yet</h3>"
            "<p>Hardening backs up every service, then applies the protections that cannot break a service or lock you out: "
            "safe kernel settings and key-only SSH. It does NOT touch iptables (Rules §8.11) or install any sidecar proxy (§6.3). "
            "Everything else is listed here with the exact command for a person to run.</p>"
            f"<div class=next><b>Run this in a terminal</b><code>{RERUN}</code></div>")
    steps, audit, summary = parse(text)
    items = [(s, it) for s in steps for it in s["items"]]
    n = {k: summary.get(k, sum(it["kind"] == k for _, it in items)) for k in ("todo", "done", "skipped")}
    show = (q.get("show") or ["todo"])[0]
    show = show if show in dict(VIEWS) else "todo"
    when, minutes = age(mtime)

    out = ["<h1>Hardening</h1>"]
    if n["todo"]:
        out.append(f"<p class='state bad'>{n['todo']} thing{'s' * (n['todo'] != 1)} still need{'s' * (n['todo'] == 1)} a person</p>")
    else:
        out.append("<p class='state good'>Nothing left for a person to do</p>")
    before, after = summary.get("before"), summary.get("after")
    if "done" not in summary:
        svc = "The run did not reach its summary, so it may have been interrupted or is still running."
    elif (before, after) == ("up", "up"):
        svc = "Services stayed up."
    elif before == "up":
        svc = ""
    elif after == "up":
        svc = "A service was down before hardening and answers now."
    else:
        svc = "A service was already down before hardening."
    out.append(f"<p>{n['done']} done, {n['skipped']} skipped, {n['todo']} need a person. {svc} <span class=dim>Report written {E(when)}.</span></p>")
    if before == "up" and after != "up" and "done" in summary:
        out.append("<div class='next urgent'><b>A service went down during hardening</b>Look at the backups: "
                   "<code>defense/backup.sh list</code>, then restore code with <code>defense/backup.sh restore &lt;tgz&gt; &lt;dir&gt;</code>.</div>")
    if minutes > 30:
        out.append(f"<div class=next><b>This report is older than 30 minutes</b>The machine may have changed since. Run it again in a terminal: <code>{RERUN}</code></div>")

    out.append("<nav class=tabs aria-label='which items to show'>" + "".join(
        f"<a href='{me}?show={k}'{' aria-current=page' if k == show else ''}>{name}{'' if k == 'all' else f' ({n[k]})'}</a>" for k, name in VIEWS) + "</nav>")

    if show in ("todo", "all"):
        out.append("<h2>Needs a person</h2>")
        todo = [(s, it) for s, it in items if it["kind"] == "todo"]
        if not todo:
            out.append("<p>Nothing. Every check either passed or was applied.</p>")
        for s, it in todo:
            cmd = f"<div class=do>{E(it['cmd'])}</div>" if it["cmd"] else ""
            out.append(f"<div class=alert><b>{E(it['text'])}</b> <span class=dim>step {E(s['n'])}: {E(s['title'])}</span>{cmd}</div>")
        if todo:
            out.append("<p class=dim>Run each command in a terminal on the machine. Text in angle brackets is a placeholder to replace. These items need a person: nothing here is applied automatically.</p>")
    if show != "todo":
        label = {"done": "<span class='pill up'>done</span>", "todo": "<span class='pill off'>needs a person</span>", "skipped": "<span class=dim>skipped</span>"}
        out.append(f"<h2>{'All steps' if show == 'all' else dict(VIEWS)[show]}</h2>")
        shown = 0
        for s in steps:
            its = [it for it in s["items"] if show in ("all", it["kind"])]
            if not its and show != "all":
                continue
            shown += len(its)
            out.append(f"<h4>{E(s['n'])} of {E(s['total'])}: {E(s['title'])}</h4><ul class=plain>" + "".join(
                f"<li><span{' class=dim' if it['kind'] == 'skipped' else ''}>{E(it['text'])}</span>{label[it['kind']]}</li>" for it in its)
                + ("" if its else "<li><span class=dim>no result recorded for this step</span></li>") + "</ul>")
        if not shown:
            out.append("<p>Nothing in this list.</p>")

    out.append("<h2>Audit findings</h2>")
    if audit:
        mark = {"!!": "<span class='pill down'>exposed</span>", "??": "<span class='pill off'>check this</span>"}
        out.append("<p class=dim>Lines the audit scripts flagged. Exposed means reachable or over-privileged right now; check this means it was not declared as a service.</p><ul class=plain>"
                   + "".join(f"<li><span>{E(t)} <span class=dim>{E(sc)}</span></span>{mark[mk]}</li>" for sc, mk, t in sorted(audit, key=lambda a: a[1] != "!!")) + "</ul>")
    else:
        out.append("<p>The audit flagged nothing.</p>")
    out.append(f"<details><summary>Full report as written by the hardening run</summary><pre>{E(text)}</pre></details>")
    return "Hardening", "".join(out)


if __name__ == "__main__":
    import tempfile, types
    SAMPLE = """
[1/9] Backup of every service directory (nothing else runs without it)
saved /srv/app -> backups/app-1.tgz
  DONE        snapshots in backups/

[2/9] Audit: host, containers, data stores
##### harden.sh
  ok  22 sshd
  ?? /srv/<script>alert(1)</script>/x is world-writable
##### harden_db.sh
  !!  redis on 0.0.0.0:6379 is reachable from the game network
  DONE        full audit written to the report (2 item(s) marked ?? or !!)

[3/9] Deep audit: accounts, privileges, debug switches, container escapes
  NEEDS-HUMAN accounts with an EMPTY password: bob <img src=x onerror=alert(2)>
              -> passwd <user>   or lock it: passwd -l <user>
  SKIPPED     container checks (docker not available)
  NEEDS-HUMAN
[x/y] not a step
\x1b[31mgarbage\x1b[0m \x00 line with no meaning

== SUMMARY ==
2 done, 1 skipped, 1 need a human
services before: up   after: up
"""
    with tempfile.TemporaryDirectory() as d:
        ctx = types.SimpleNamespace(token="tok", kit=d, log_dir=d, backup_dir=d, env_file=d + "/config.env")
        title, body = render({}, ctx)
        assert title == "Hardening" and body.startswith("<h1>Hardening</h1>") and RERUN in body and "No hardening report yet" in body
        p = os.path.join(d, "hardening-report.txt")
        open(p, "w").write(SAMPLE)
        for show in ("", "todo", "done", "skipped", "all", "<bogus>"):
            body = render({"show": [show]} if show else {}, ctx)[1]
            assert body.startswith("<h1>Hardening</h1>")
            assert "<script>" not in body and "<img" not in body and "\x1b[" not in body, show
            assert "&lt;script&gt;alert(1)&lt;/script&gt;" in body          # audit finding and raw report, escaped
            assert "1 thing still needs a person" in body and "Services stayed up." in body
            assert "2 done, 1 skipped, 1 need a person" in body
            assert body.count("aria-current=page") == 1 and "<button" not in body and "action=" not in body
            assert "older than 30 minutes" not in body and "/tok/hardening?show=all" in body
        todo = render({}, ctx)[1].split("<details>")[0]
        assert "<div class=do>passwd &lt;user&gt;   or lock it: passwd -l &lt;user&gt;</div>" in todo
        assert "step 3: Deep audit" in todo and "pill up" not in todo
        assert "show=todo' aria-current=page" in todo
        done = render({"show": ["done"]}, ctx)[1].split("<details>")[0]
        assert "pill up" in done and "snapshots in backups/" in done and "container checks" not in done and "class=do" not in done
        skipped = render({"show": ["skipped"]}, ctx)[1].split("<details>")[0]
        assert "container checks" in skipped and "snapshots in backups/" not in skipped
        allv = render({"show": ["all"]}, ctx)[1]
        assert all(x in allv for x in ("pill up", "pill off", "container checks", "class=do", "1 of 9", "pill down", "check this"))
        assert allv.index("Needs a person</h2>") < allv.index("All steps</h2>") < allv.index("Audit findings") < allv.index("<details>")
        os.utime(p, (time.time() - 3600, time.time() - 3600))
        old = render({}, ctx)[1]
        assert "older than 30 minutes" in old and "1 hour ago" in old
        open(p, "w").write(SAMPLE.replace("after: up", "after: down").replace("1 need a human", "0 need a human"))
        down = render({}, ctx)[1]
        assert "next urgent" in down and "Nothing left for a person to do" in down and "Services stayed up" not in down
        open(p, "w").write("[1/9] Backup\n  DONE        ok\n\xff\xfe broken")           # interrupted run, no summary
        cut = render({"show": ["all"]}, ctx)[1]
        assert "did not reach its summary" in cut and "1 done, 0 skipped, 0 need a person" in cut
        open(p, "w").write("")
        assert "Nothing left" in render({"show": ["all"]}, ctx)[1]
    print("web_hardening self-check: ok")
