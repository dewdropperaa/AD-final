#!/usr/bin/env python3
"""Setup page of the read-only defense console: config, backups, block rules, scheduled jobs.
Shows state and the exact terminal command for every change; never changes the box itself.
Self-check: python3 defense/web_setup.py"""
import glob
import html
import os
import re
import shlex
import subprocess
import time

E = html.escape
VIEWS = [("config", "Config"), ("backups", "Backups"), ("rules", "Block rules"), ("jobs", "Scheduled jobs")]
DEFENSE = [  # same wording as config_tab in lm9edem
    ("VULNBOX_IP", "Address of this box in the game network"),
    ("GAMESERVER_IP", "Address the checker comes from (never blocked or filtered)"),
    ("SERVICE_PORTS", "Ports of the scored services, space separated"),
    ("SERVICE_DIRS", "Folders holding the service code, space separated"),
    ("FLAG_REGEX", "Flag format as a regex, for example [A-Z0-9]{31}="),
    ("TICK_SECONDS", "Round length in seconds"),
    ("NAT_MODE", "1 if all game traffic arrives from one router address, else 0"),
    ("ADMIN_IPS", "Your laptops, space separated (allowed to SSH); empty means SSH is open to all"),
    ("NOTIFY_WALL", "1 means critical alerts are also broadcast to every logged-in terminal"),
]
SECRET = re.compile(r"TOKEN|PASSWORD|SECRET|KEY")
TAG = "# lm9edem-scheduled"


def read_env(path):
    """{KEY: (value, comment)} in file order."""
    out = {}
    try:
        lines = open(path, errors="replace").read().splitlines()
    except OSError:
        return out
    for line in lines:
        m = re.match(r"\s*(?:export\s+)?([A-Za-z_]\w*)=(.*)$", line)
        if not m:
            continue
        key, rest = m.group(1), m.group(2).strip()
        if rest[:1] in ("'", '"') and rest.find(rest[0], 1) > 0:
            end = rest.find(rest[0], 1)
            val, rest = rest[1:end], rest[end + 1:]
        else:
            # shortcut: an unquoted value is cut at the first #, quote the value if it ever needs one
            val, _, rest = rest.partition("#")
            val = val.strip()
        out[key] = (val, rest.strip().lstrip("#").strip())
    return out


def rule_lines(path):
    """[(line number, text)] without comments and blanks; [] if the file is missing."""
    try:
        return [(n, l.rstrip("\n")) for n, l in enumerate(open(path, errors="replace"), 1) if l.strip() and not l.lstrip().startswith("#")]
    except OSError:
        return []


def run(cmd):
    """(exit code, stdout) or None when the command is missing or hangs."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=5, stdin=subprocess.DEVNULL)
        return p.returncode, p.stdout
    except (OSError, subprocess.SubprocessError):
        return None


def ago(seconds):
    seconds = max(0, int(seconds))
    for size, word in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size:
            n = seconds // size
            return f"{n} {word}{'s' if n != 1 else ''} ago"
    return "less than a minute ago"


def size_words(n):
    if n < 1024:
        return f"{n} bytes"
    for unit in ("KB", "MB", "GB"):
        n /= 1024
        if n < 1024 or unit == "GB":
            return f"{n:.1f} {unit}"


def filled(val):
    return "{{" not in val


def dirs_of(env):
    v = env.get("SERVICE_DIRS", ("", ""))[0]
    return v.split() if filled(v) else []


def cmd(text):
    return f"<code>{E(text)}</code>"


# ---------------------------------------------------------------- views

def config_view(ctx):
    env = read_env(ctx.env_file)
    if not env:
        return (f"<div class='next urgent'><b>No settings file found</b>Expected at {cmd(ctx.env_file)}. "
                f"Create it in a terminal: {cmd('./lm9edem')} then press {cmd('g')}.</div>")
    names = dict(DEFENSE)
    missing = [k for k, (v, _) in env.items() if not filled(v)] + [k for k in names if k not in env]
    missing_def = [k for k in missing if k in names]
    warns = []

    def val(k):
        v = env.get(k, ("", ""))[0]
        return v if k in env and filled(v) else None

    if val("FLAG_REGEX") is not None:
        try:
            re.compile(val("FLAG_REGEX"))
        except re.error as e:
            warns.append(f"FLAG_REGEX is not a valid regex ({E(str(e))}). Flag detection will not work until it is fixed.")
    if val("SERVICE_PORTS") is not None:
        bad = [p for p in val("SERVICE_PORTS").split() if not (p.isdigit() and 1 <= int(p) <= 65535)]
        if bad:
            warns.append("SERVICE_PORTS has entries that are not port numbers from 1 to 65535: " + ", ".join(cmd(p) for p in bad))
    if val("SERVICE_DIRS") is not None:
        bad = [d for d in val("SERVICE_DIRS").split() if not os.path.isdir(d)]
        if bad:
            warns.append("SERVICE_DIRS has folders that do not exist on this box: " + ", ".join(cmd(d) for d in bad))
    if val("NAT_MODE") is not None and val("NAT_MODE") not in ("0", "1"):
        warns.append(f"NAT_MODE should be 0 or 1, but it is {cmd(val('NAT_MODE'))}.")

    def shown(k):
        if k not in env:
            return "<span class='pill off'>missing from the file</span>"
        v = env[k][0]
        if SECRET.search(k.upper()):  # never print a secret, only whether it exists
            return "<span class='pill up'>set</span>" if v and filled(v) else "<span class='pill off'>not set</span>"
        if not filled(v):
            return "<span class='pill off'>needs a value</span>"
        return cmd(v) if v else "<span class=dim>empty</span>"

    def row(k, desc):
        return f"<tr{' class=hit' if k in missing else ''}><td>{E(k)}</td><td>{shown(k)}</td><td class=dim>{E(desc)}</td></tr>"

    if missing:
        n = len(missing)
        head = (f"<div class='next{' urgent' if missing_def else ''}'><b>{n} setting{'s' if n != 1 else ''} still need{'' if n != 1 else 's'} a value</b>"
                + (f"{len(missing_def)} of them matter for defense: {E(', '.join(missing_def))}. " if missing_def
                   else "None of them matter for defense; they are for submitting flags and attacking. ")
                + f"To fill them in, run {cmd('./lm9edem')} in a terminal and press {cmd('g')}.</div>")
    else:
        head = (f"<div class=next><b>Config complete</b>Every setting has a value. To change one, run {cmd('./lm9edem')} "
                f"in a terminal and press {cmd('g')}.</div>")
    others = [k for k in env if k not in names]
    return (head + "".join(f"<div class=alert>{w}</div>" for w in warns)
            + "<h2>Defense settings</h2><table><tr><th>Setting</th><th>Value</th><th>What it is</th></tr>"
            + "".join(row(k, d) for k, d in DEFENSE) + "</table>"
            + (("<h2>Other settings</h2><p class=dim>Used for submitting flags and attacking. Secrets are never shown here, only whether they are set.</p>"
                "<table class=dim><tr><th>Setting</th><th>Value</th><th>Note from the file</th></tr>"
                + "".join(row(k, env[k][1]) for k in others) + "</table>") if others else "")
            + f"<p class=dim>Read from {cmd(ctx.env_file)}. This page cannot edit it.</p>")


def backups_view(ctx):
    env = read_env(ctx.env_file)
    dirs = dirs_of(env)
    by_name = {os.path.basename(d.rstrip("/")): d for d in dirs}
    now, rows = time.time(), []
    for f in glob.glob(os.path.join(ctx.backup_dir, "*.tgz")):
        try:
            st = os.stat(f)
        except OSError:
            continue
        m = re.match(r"(.+?)(-prepatch)?-\d{6}\.tgz$", os.path.basename(f))
        rows.append((st.st_mtime, m.group(1) if m else os.path.basename(f)[:-4], bool(m and m.group(2)), st.st_size, f))
    rows.sort(reverse=True)
    lacking = [d for d in dirs if os.path.basename(d.rstrip("/")) not in {r[1] for r in rows}]
    warn = "".join(f"<div class='alert crit'>No backup yet for the service folder {cmd(d)}. Take one now:"
                   f"<div class=do>defense/backup.sh save</div></div>" for d in lacking)
    if not rows:
        return (f"<div class='next urgent'><b>No backups yet</b>Take a snapshot of every service folder before changing anything. "
                f"Run this in a terminal from the kit folder: {cmd('defense/backup.sh save')}</div>" + warn
                + f"<p class=dim>Looking in {cmd(ctx.backup_dir)}.</p>")
    per = {}
    for mt, name, _, _, _ in rows:
        per.setdefault(name, [mt, 0])[1] += 1  # rows are newest first, so the first one seen is the newest
    summary = "".join(f"<li><span>{E(n)}</span><span>newest {ago(now - mt)}, {c} backup{'s' if c != 1 else ''}</span></li>" for n, (mt, c) in sorted(per.items()))
    trs = "".join(
        f"<tr><td>{E(name)}</td><td>{'<span class=tag>before a patch</span>' if pre else 'scheduled or manual'}</td>"
        f"<td>{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(mt))} <span class=dim>({ago(now - mt)})</span></td><td>{size_words(size)}</td>"
        f"<td>{cmd('defense/backup.sh restore ' + shlex.quote(f) + ' ' + (shlex.quote(by_name[name]) if name in by_name else '<service dir>'))}</td></tr>"
        for mt, name, pre, size, f in rows)
    return (warn + f"<div class=grid><section><h2>Newest backup per service</h2><ul class=plain>{summary}</ul></section>"
            f"<section><h2>Disk use</h2><ul class=plain><li><span>Backups</span><span>{len(rows)}</span></li>"
            f"<li><span>Total size</span><span>{size_words(sum(r[3] for r in rows))}</span></li>"
            f"<li><span>Folder</span><span>{cmd(ctx.backup_dir)}</span></li></ul></section></div>"
            "<h2>All backups, newest first</h2>"
            "<p>To restore, run the command of that row in a terminal from the kit folder. It puts back the code and leaves the data alone, "
            "so flags stored since the backup are kept (losing them makes the checker report CORRUPT). Add <code>--full</code> only if the "
            "service cannot start because of its data. Where the command says <code>&lt;service dir&gt;</code>, type the folder of that service.</p>"
            # inline style: the restore command is long and table cells do not wrap
            "<div style='overflow-x:auto'><table><tr><th>Service</th><th>Kind</th><th>Taken</th><th>Size</th><th>Command to restore it</th></tr>"
            + trs + "</table></div>"
            f"<p class=dim>To take a new backup of every service folder: {cmd('defense/backup.sh save')}</p>")


def rules_view(ctx):
    def block(title, what, path, add, check):
        lines = rule_lines(path)
        trs = ""
        for n, text in lines:
            err = check(text)
            trs += (f"<tr{' class=hit' if err else ''}><td class=dim>{n}</td><td>{cmd(text)}</td>"
                    f"<td>{'<span class=leak>not a valid regex: ' + E(err) + '</span>' if err else ''}</td></tr>")
        body = f"<table><tr><th>Line</th><th>Rule</th><th>Problem</th></tr>{trs}</table>" if lines else "<p class=dim>no rules yet</p>"
        return (f"<h2>{title}</h2><p>{what}</p>{body}"
                f"<p>To add one: {cmd(add)}</p><p class=dim>File: {cmd(path)}</p>")

    def bad_regex(text):
        try:
            re.compile(text.encode())  # the proxy matches raw client bytes
        except (re.error, ValueError) as e:
            return str(e)

    d = os.path.join(ctx.kit, "defense")
    return (block("Firewall strings", "The firewall resets any connection that contains one of these exact strings.",
                  os.path.join(d, "block_patterns.txt"), "sudo defense/block.sh '<string>'", lambda t: None)
            + block("Filter proxy patterns", "The filter proxy drops any request whose raw bytes match one of these regexes, and reloads the file live.",
                    os.path.join(d, "rules.txt"), "defense/block.sh --proxy '<regex>'", bad_regex)
            + f"<div class=next><b>To undo the last rule</b>{cmd('defense/block.sh --undo')} removes the last line of each file. "
              "A rule that also matches the checker costs points every round, so watch the scoreboard for one round after adding one.</div>"
            + f"<p>This page shows the rule files only. To see what the firewall is doing right now, use a terminal: {cmd('sudo defense/firewall.sh status')}</p>")


def plain_job(line):
    spec = line.split(None, 5)
    m = re.fullmatch(r"\*/(\d+)", spec[0]) if len(spec) > 5 and spec[1:5] == ["*"] * 4 else None
    when = f"every {m.group(1)} minutes" if m else "on the schedule " + " ".join(spec[:5])
    if "backup.sh save" in line:
        keep = re.search(r"tail -n \+(\d+)", line)
        return ("Backup of every service folder " + when
                + (f", keeping the newest {int(keep.group(1)) - 1} (backups taken before a patch are never deleted)" if keep else ""))
    if "lm9edem health" in line:
        return "Health check of the services " + when
    return "Other job " + when


def jobs_view(ctx):
    res = run(["crontab", "-l"])
    lines = [l.strip() for l in (res[1] if res else "").splitlines() if TAG in l and not l.lstrip().startswith("#")]
    daemon = [run(["pgrep", "-x", name]) for name in ("cron", "crond")]
    if any(r and r[0] == 0 for r in daemon):
        cron = "<li><span>Cron daemon</span><span class='pill up'>running</span></li>"
    elif all(r is None for r in daemon):
        cron = "<li><span>Cron daemon</span><span class='pill off'>could not check</span></li>"
    else:
        cron = "<li><span>Cron daemon</span><span class='pill down'>not running</span></li>"
    how = f"run {cmd('./lm9edem')} in a terminal and press {cmd('t')}"
    if lines:
        head = (f"<div class=next><b>{len(lines)} scheduled job{'s' if len(lines) != 1 else ''} installed</b>To remove or reinstall them, {how}.</div>"
                "<table><tr><th>What it does</th></tr>" + "".join(f"<tr><td>{E(plain_job(l))}</td></tr>" for l in lines) + "</table>"
                "<h2>Exact crontab lines</h2><pre>" + E("\n".join(lines)) + "</pre>")
    else:
        head = ("<div class=next><b>No scheduled jobs installed</b>"
                + ("The <code>crontab</code> command is not available on this box, so the jobs could not be read. " if res is None else "")
                + f"To install a health check every 2 minutes and a backup every 15 minutes (keeping the newest 40), {how}.</div>")
    stopped = "pill down" in cron
    return (head + ("<div class='alert crit'>No cron daemon is running, so scheduled jobs will not fire until it is started.</div>" if stopped else "")
            + f"<div class=grid><section><h2>Scheduler</h2><ul class=plain>{cron}"
              f"<li><span>Jobs from this kit</span><span>{len(lines)}</span></li></ul></section></div>"
            + f"<p class=dim>Only jobs tagged {cmd(TAG)} in your own crontab are shown. This page never writes the crontab.</p>")


def render(q, ctx):
    """q: dict from urllib.parse.parse_qs (values are lists). ctx attributes: token (str), kit (str path),
    log_dir (str), backup_dir (str), env_file (str). Returns (title, body_html)."""
    view = (q.get("view") or ["config"])[0]
    if view not in dict(VIEWS):
        view = "config"
    tabs = "<nav class=tabs aria-label='views in this section'>" + "".join(
        f"<a href='/{E(ctx.token)}/setup?view={k}'{' aria-current=page' if k == view else ''}>{name}</a>" for k, name in VIEWS) + "</nav>"
    body = {"config": config_view, "backups": backups_view, "rules": rules_view, "jobs": jobs_view}[view](ctx)
    return "Setup: " + dict(VIEWS)[view].lower(), "<h1>Setup</h1>" + tabs + body


if __name__ == "__main__":
    import tempfile
    import types

    with tempfile.TemporaryDirectory() as tmp:
        kit, bk, svc = os.path.join(tmp, "kit"), os.path.join(tmp, "backups"), os.path.join(tmp, "svc1")
        for d in (os.path.join(kit, "defense"), bk, svc, os.path.join(tmp, "bin"), os.path.join(tmp, "empty")):
            os.makedirs(d)
        envf = os.path.join(tmp, "config.env")
        secret = "s3cr3t-team-token-XYZ"
        open(envf, "w").write(
            'VULNBOX_IP="10.0.0.2"   # your own box\n'
            'GAMESERVER_IP="{{GAMESERVER_IP}}"   # checker source\n'
            f'SERVICE_PORTS="8080 99999 abc"\nSERVICE_DIRS="{svc} /nonexistent/svc2"\n'
            "FLAG_REGEX='[A-Z'   # e.g. [A-Z0-9]{31}=\n"
            'TICK_SECONDS=120\nNAT_MODE=7        # 1 if SNAT\nADMIN_IPS=""\nNOTIFY_WALL=0\n'
            f'SUBMIT_TOKEN="{secret}"   # http mode\nSUBMIT_URL="{{{{SUBMIT_URL}}}}"\n'
            'TEAM_ID="<script>alert(1)</script>"\n')
        ctx = types.SimpleNamespace(token="tok", kit=kit, log_dir=tmp, backup_dir=bk, env_file=envf)

        env = read_env(envf)
        assert env["VULNBOX_IP"] == ("10.0.0.2", "your own box") and env["NAT_MODE"][0] == "7" and env["ADMIN_IPS"][0] == ""
        assert env["FLAG_REGEX"][0] == "[A-Z" and env["TICK_SECONDS"][0] == "120"

        pages = {}
        # empty states first: no rule files, no backups, no crontab command at all
        old_path, os.environ["PATH"] = os.environ.get("PATH", ""), os.path.join(tmp, "empty")
        pages["jobs_nocmd"] = render({"view": ["jobs"]}, ctx)[1]
        assert "No scheduled jobs installed" in pages["jobs_nocmd"] and "could not check" in pages["jobs_nocmd"]
        b = pages["backups_empty"] = render({"view": ["backups"]}, ctx)[1]
        assert "No backups yet" in b and "defense/backup.sh save" in b and "No backup yet for the service folder" in b
        r = pages["rules_empty"] = render({"view": ["rules"]}, ctx)[1]
        assert r.count("no rules yet") == 2 and "sudo defense/firewall.sh status" in r

        # crontab that prints nothing, then one with the kit's two jobs plus an unrelated one
        fake = os.path.join(tmp, "bin", "crontab")
        os.environ["PATH"] = os.path.join(tmp, "bin")
        open(fake, "w").write("#!/bin/sh\nexit 1\n")
        os.chmod(fake, 0o755)
        assert "No scheduled jobs installed" in render({"view": ["jobs"]}, ctx)[1]
        open(fake, "w").write("#!/bin/sh\ncat <<'EOF'\n0 3 * * * /usr/bin/private-thing\n"
                              "*/2 * * * * cd '/k' && ENV_FILE='/k/<b>.env' ./lm9edem health >/dev/null 2>&1 # lm9edem-scheduled\n"
                              "*/15 * * * * cd '/k' && bash defense/backup.sh save >/dev/null 2>&1; ls -t '/b'/*.tgz | grep -v prepatch | tail -n +41 | xargs -r rm -f # lm9edem-scheduled\nEOF\n")
        os.environ["PATH"] = os.path.join(tmp, "bin") + os.pathsep + "/bin" + os.pathsep + "/usr/bin"  # the fake needs cat
        j = pages["jobs"] = render({"view": ["jobs"]}, ctx)[1]
        os.environ["PATH"] = old_path
        assert "2 scheduled jobs installed" in j and "Health check of the services every 2 minutes" in j
        assert "every 15 minutes, keeping the newest 40" in j and "private-thing" not in j and "<b>.env" not in j

        # config
        c = pages["config"] = render({}, ctx)[1]
        assert c == render({"view": ["nonsense"]}, ctx)[1]
        assert "2 settings still need a value" in c and "1 of them matter for defense: GAMESERVER_IP" in c
        assert "FLAG_REGEX is not a valid regex" in c and "<code>99999</code>, <code>abc</code>" in c and "<code>8080</code>," not in c
        assert "/nonexistent/svc2" in c and "NAT_MODE should be 0 or 1" in c
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in c and "<span class='pill up'>set</span>" in c
        assert "<a href='/tok/setup?view=config' aria-current=page>" in c and c.count("aria-current=page") == 1
        open(envf, "a").write('GAMESERVER_IP="10.0.0.1"\nSUBMIT_URL="http://x"\n')
        assert "Config complete" in render({}, ctx)[1]

        # rules
        open(os.path.join(kit, "defense", "block_patterns.txt"), "w").write("# comment\n\n<script>evil\n")
        open(os.path.join(kit, "defense", "rules.txt"), "w").write("# {{RULE_1}}\nunion\\s+select\n(unclosed\n")
        r = pages["rules"] = render({"view": ["rules"]}, ctx)[1]
        assert "no rules yet" not in r and "&lt;script&gt;evil" in r and "{{RULE_1}}" not in r
        assert r.count("not a valid regex") == 1 and "<td class=dim>3</td><td><code>(unclosed</code>" in r
        for needle in ("sudo defense/block.sh '<string>'", "defense/block.sh --proxy '<regex>'", "defense/block.sh --undo"):
            assert cmd(needle) in r, needle

        # backups
        for i, name in enumerate(("svc1-101500.tgz", "svc1-prepatch-102000.tgz", "other-103000.tgz", "<i>x-104000.tgz")):
            p = os.path.join(bk, name)
            open(p, "w").close()
            os.utime(p, (time.time() - 600 + i * 60,) * 2)
        b = pages["backups"] = render({"view": ["backups"]}, ctx)[1]
        assert b.index("other-103000.tgz") < b.index("svc1-prepatch-102000.tgz") < b.index("svc1-101500.tgz")  # newest first
        assert f"svc1-101500.tgz {svc}</code>" in b and "other-103000.tgz &lt;service dir&gt;</code>" in b
        assert "before a patch" in b and "0 bytes" in b and "newest 9 minutes ago, 2 backups" in b
        assert "No backup yet for the service folder <code>/nonexistent/svc2</code>" in b and f"folder <code>{svc}</code>" not in b
        assert size_words(1536) == "1.5 KB" and ago(7200) == "2 hours ago"

        # across every page: the secret never leaks, nothing unescaped, the shell is intact, nothing can change the box
        for name, page in pages.items():
            assert page.startswith("<h1>Setup</h1><nav class=tabs"), name
            assert secret not in page and "<script" not in page and "<i>x" not in page, name
            assert not re.search(r"<(form|button|input|style)\b", page), name
            assert all(h.startswith("/tok/setup?view=") for h in re.findall(r"href='([^']*)'", page)), name
    print(f"web_setup self-check passed: {len(pages)} pages rendered")
