#!/usr/bin/env python3
"""Regenerate every screenshot in docs/img/ from a live demo of the real kit.

  python3 docs/screenshots/build.py          # needs docker (or podman's docker CLI) and chromium, ~3 minutes

A throwaway Alpine container gets the kit read-only at /opt/lm9edem and runs stage.sh: the practice lab, a second
team attacking our box, the real watchers, capture, hardening and scans. Web pages are photographed from the host
through a forwarded port; terminal screens are captured from tmux with their colours and rendered to PNG here.
"""
import html, json, os, re, shutil, subprocess, sys, tempfile, time, urllib.parse, urllib.request

KIT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(KIT, "docs", "img")
NAME = "lm9edem-shots"
PORT = 18800
CHROME = shutil.which("chromium") or shutil.which("chromium-browser") or shutil.which("google-chrome")


def sh(*cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def shoot(url, path, size="1440,900", scale=1):
    try:   # no virtual-time budget: auto-refreshing pages would make Chromium follow the refresh forever
        sh(CHROME, "--headless", "--no-sandbox", "--disable-gpu", "--hide-scrollbars", f"--force-device-scale-factor={scale}",
           f"--window-size={size}", f"--screenshot={path}", url, timeout=60)
    except subprocess.TimeoutExpired:
        print("  timed out:", os.path.basename(path), flush=True)


# ---------------------------------------------------------------- ANSI (tmux capture) -> HTML
BASE16 = ["#1b2028", "#ff5d5d", "#4ade80", "#f5b83d", "#6ea8ff", "#c38bff", "#5fd0c8", "#d6dde4",
          "#4b5563", "#ff8a8a", "#86efac", "#fcd34d", "#93c5fd", "#d8b4fe", "#8ae6df", "#ffffff"]


def x256(n):
    if n < 16:
        return BASE16[n]
    if n < 232:
        n -= 16
        c = [0, 95, 135, 175, 215, 255]
        return "#%02x%02x%02x" % (c[n // 36], c[n // 6 % 6], c[n % 6])
    v = 8 + (n - 232) * 10
    return "#%02x%02x%02x" % (v, v, v)


def ansi_html(text):
    out, st = [], {}
    for part in re.split(r"(\x1b\[[0-9;:]*m)", text):
        m = re.match(r"\x1b\[([0-9;:]*)m", part)
        if not m:
            if not part:
                continue
            fg, bg = st.get("fg"), st.get("bg")
            if st.get("rev"):
                fg, bg = bg or "#08090b", fg or "#d6dde4"
            css = (f"color:{fg};" if fg else "") + (f"background:{bg};" if bg else "") + ("font-weight:700;" if st.get("b") else "") + \
                  ("opacity:.6;" if st.get("dim") else "") + ("text-decoration:underline;" if st.get("u") else "")
            out.append(f"<span style='{css}'>{html.escape(part)}</span>" if css else html.escape(part))
            continue
        codes = [int(c or 0) for c in re.split("[;:]", m.group(1) or "0")]
        i = 0
        while i < len(codes):
            c = codes[i]
            if c == 0: st = {}
            elif c == 1: st["b"] = 1
            elif c == 2: st["dim"] = 1
            elif c == 4: st["u"] = 1
            elif c == 7: st["rev"] = 1
            elif c == 22: st.pop("b", None); st.pop("dim", None)
            elif c == 24: st.pop("u", None)
            elif c == 27: st.pop("rev", None)
            elif 30 <= c <= 37: st["fg"] = BASE16[c - 30]
            elif 90 <= c <= 97: st["fg"] = BASE16[c - 82]
            elif 40 <= c <= 47: st["bg"] = BASE16[c - 40]
            elif 100 <= c <= 107: st["bg"] = BASE16[c - 92]
            elif c == 39: st.pop("fg", None)
            elif c == 49: st.pop("bg", None)
            elif c in (38, 48) and i + 1 < len(codes):
                key = "fg" if c == 38 else "bg"
                if codes[i + 1] == 5 and i + 2 < len(codes):
                    st[key] = x256(codes[i + 2]); i += 2
                elif codes[i + 1] == 2 and i + 4 < len(codes):
                    st[key] = "#%02x%02x%02x" % tuple(codes[i + 2:i + 5]); i += 4
            i += 1
    return "".join(out)


def term_png(ans, png, width=1320):
    rows = open(ans, encoding="utf-8", errors="replace").read().rstrip("\n").split("\n")
    while rows and not re.sub(r"\x1b\[[0-9;:]*m", "", rows[-1]).strip():
        rows.pop()
    page = (f"<!doctype html><meta charset=utf-8><body style='margin:0;background:#08090b'>"
            f"<div style='margin:14px;border:1px solid #252b32;border-radius:6px;overflow:hidden;display:inline-block'>"
            f"<div style='background:#13171b;padding:6px 10px;font:12px sans-serif;color:#8b96a1'>● ● ●  terminal</div>"
            f"<pre style='margin:0;padding:12px 14px;background:#08090b;color:#d6dde4;font:13px/1.25 \"DejaVu Sans Mono\",monospace'>"
            + "\n".join(ansi_html(r) for r in rows) + "</pre></div>")
    tmp = png + ".html"
    open(tmp, "w", encoding="utf-8").write(page)
    shoot("file://" + tmp, png, f"{width},{min(1500, 80 + len(rows) * 17)}")
    os.remove(tmp)


# ---------------------------------------------------------------- the run
def main():
    if not CHROME or not shutil.which("docker"):
        sys.exit("needs chromium and docker")
    os.makedirs(OUT, exist_ok=True)
    sh("docker", "rm", "-f", NAME)
    r = sh("docker", "run", "-d", "--name", NAME, "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN", "-p", f"127.0.0.1:{PORT}:{PORT}",
           "-v", f"{KIT}:/opt/lm9edem:ro", "alpine:3", "sleep", "3600")
    if r.returncode:
        sys.exit(r.stderr)
    try:
        print("staging the demo game (about two minutes)…", flush=True)
        r = sh("docker", "exec", NAME, "sh", "-c", "apk add -q bash >/dev/null 2>&1; bash /opt/lm9edem/docs/screenshots/stage.sh", timeout=600)
        if "staged" not in r.stdout:   # no point photographing a demo that did not come up
            sys.exit("staging failed:\n" + r.stdout[-1500:] + r.stderr[-1500:])
        token = sh("docker", "exec", NAME, "cat", "/opt/demo/token").stdout.strip()
        base = f"http://127.0.0.1:{PORT}/{token}/"
        get = lambda p: urllib.request.urlopen(base + p, timeout=20).read().decode()
        post = lambda p, data: urllib.request.urlopen(urllib.request.Request(base + p, data=data.encode(), headers={
            "Origin": f"http://127.0.0.1:{PORT}", "Content-Type": "application/x-www-form-urlencoded"}), timeout=60)
        leak = re.findall(r"/flow/([0-9a-f]{10})'>", get("traffic?leak=1"))
        normal = [i for i in re.findall(r"/flow/([0-9a-f]{10})'>", get("traffic")) if i not in leak]
        pages = [("web-01-overview", ""), ("web-02-live", "live"), ("web-03-live-expanded", "live?pane=leaks"), ("web-04-alerts", "alerts"),
                 ("web-05-traffic", "traffic"), ("web-06-flags-sent-out", "traffic?leak=1")]
        if leak:
            pages += [("web-07-connection", f"flow/{leak[0]}"), ("web-08-connection-hex", f"flow/{leak[0]}?hex=1")]
            if normal:
                pages.append(("web-09-compare", f"diff/{leak[0]}/{normal[0]}"))
        pages += [("web-10-network-map", "map"), ("web-11-timeline", "timeline"), ("web-12-suricata", "suricata"),
                  ("web-13-hardening", "hardening"), ("web-14-hardening-all", "hardening?show=all"),
                  ("web-15-scans-cve", "scans"), ("web-16-scans-code", "scans?view=code"), ("web-17-scans-secrets", "scans?view=secrets"),
                  ("web-18-setup-config", "setup?view=config"), ("web-19-setup-backups", "setup?view=backups"),
                  ("web-20-setup-rules", "setup?view=rules"), ("web-21-setup-jobs", "setup?view=jobs"), ("web-22-actions", "actions"),
                  ("web-25-help", "help")]
        tall = {"web-22-actions": "1440,1750", "web-14-hardening-all": "1440,1500", "web-17-scans-secrets": "1440,1500", "web-18-setup-config": "1440,1400"}
        for name, path in pages:
            shoot(base + path, os.path.join(OUT, name + ".png"), tall.get(name, "1440,1100"))
            print("  shot", name, flush=True)
        # an action started from the Overview: the result panel on the same page
        r = post("run/health", "back=" + urllib.parse.quote(f"/{token}/"))
        time.sleep(4)
        shoot(r.geturl(), os.path.join(OUT, "web-23-action-result.png"), "1440,900")
        # a risky action asks first
        page = post("run/harden", "back=" + urllib.parse.quote(f"/{token}/hardening")).read().decode()
        tmp = os.path.join(tempfile.mkdtemp(), "confirm.html")
        open(tmp, "w").write(page)
        shoot("file://" + tmp, os.path.join(OUT, "web-24-confirm.png"), "1440,700")
        shoot(base, os.path.join(OUT, "web-26-phone.png"), "420,1400")
        # terminal screens
        tmpd = tempfile.mkdtemp()
        sh("docker", "cp", f"{NAME}:/opt/demo/shots/.", tmpd)
        for f in sorted(os.listdir(tmpd)):
            if f.endswith(".ans"):
                name = "term-hardening" if f == "harden.ans" else f[:-4]
                term_png(os.path.join(tmpd, f), os.path.join(OUT, name + ".png"))
                print("  shot", name, flush=True)
    finally:
        sh("docker", "rm", "-f", NAME)
    print(f"done: {len(os.listdir(OUT))} images in {OUT}")


if __name__ == "__main__":
    main()
