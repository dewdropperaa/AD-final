#!/usr/bin/env python3
"""Full-screen terminal view of your captures: connection list on the left, the selected
connection on the right, like an IDE. Stdlib curses only; opens no port at all.

  traffic_tui.py                 # reads $PCAP_DIR (./pcaps), refreshes by itself every 5 s
  traffic_tui.py --dir pcaps

Keys:  up/down or j/k  move        PgUp/PgDn  page        Tab  switch pane (list <-> detail)
       Filters combine (a connection must match ALL active ones):
       f  flag was sent out      p  next service      a  next attack type      t  next tag
       /  search text            c  clear all filters
       m  mark the selected connection with a tag (shared with the browser view)
       x  plain text <-> hex view                     d  compare with the nearest normal connection
       1-5  switch tab (Connections, Detail, Network map, Timeline, Help)   n map   ? help
       r  reload now             Ctrl-L  repaint      q  quit
       Under 100 columns the panes become tabs; Tab flips between the list and the detail.
Name the hosts on the map: create defense/hosts.txt with one "<ip> <name>" per line.
Captured bytes come from attackers, so every non-printable byte is shown as '.', never sent to
your terminal.
"""
import argparse, curses, difflib, glob, hashlib, json, os, re, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pcap_search as ps

ap = argparse.ArgumentParser()
ap.add_argument("--dir", default=os.environ.get("PCAP_DIR", "pcaps"))
ap.add_argument("--flag-regex", default=os.environ.get("FLAG_REGEX", ""))
ap.add_argument("--last", type=int, default=30, help="only read the newest N capture files")
ap.add_argument("--hosts", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "hosts.txt"), help='"<ip> <name>" per line, for the map')
args = ap.parse_args()
flag_re = re.compile(args.flag_regex.encode()) if args.flag_regex and "{{" not in args.flag_regex else None
HELP = [l[7:] for l in __doc__.splitlines() if l.startswith(("Keys:", "       "))]
TAGS_FILE = os.path.join(args.dir, "tags.json")


def load_tags():
    try:
        return json.load(open(TAGS_FILE))
    except (OSError, ValueError):
        return {}


hexdump = ps.hexdump


def netmap(flows, w):
    """Lines: per service, every client address with counts, flags sent and attack types."""
    names, out = ps.host_names(args.hosts), [("NETWORK MAP   who reached which service", "head"), ("", "")]
    for port, total, leaks, clients in ps.network(flows):
        out.append((f"[service :{port}]   {total} connections   {leaks} flags sent out", "head"))
        for i, (c, n, lk, kinds) in enumerate(clients):
            branch = "`--" if i == len(clients) - 1 else "|--"
            text = f"  {branch} {c:<15} {names.get(c, ''):<20} {n:>4} conn  {str(lk) + ' FLAG' if lk else '-':>8}  {' '.join('[' + k.split(' /')[0] + ']' for k in kinds)}"
            out += [(x, "leak" if lk else "warn" if kinds else "") for x in wrap(text, w)]
        if len(clients) == 1:
            out.append(("      one address for everything: traffic is NATed through a router, so the address identifies nobody", "dim"))
        out.append(("", ""))
    out += [("red = received a flag   yellow = sent a known attack pattern", "dim"),
            (f"name the hosts: put '<ip> <name>' lines in {args.hosts}", "dim"),
            ("the checker reads flags too: a red line is only an attacker if it is not the gameserver", "dim")]
    return out


def timeline_lines(flows, w):
    rows = ps.timeline(flows, float(os.environ.get("TICK_SECONDS", 120) or 120))
    out = [("TIMELINE   one line per round, newest at the bottom", "head"), ("", "")]
    top = max((r[1] for r in rows), default=1)
    bar = max(10, w - 44)
    for t, n, lk, size in rows:
        full = max(1, n * bar // top)
        red = min(full, -(-lk * bar // top)) if lk else 0
        out.append((f"{time.strftime('%H:%M:%S', time.localtime(t))} {'#' * red}{'=' * (full - red):<{bar - red}} {n:>4} conn {lk:>3} flag {size:>8}B", "leak" if lk else ""))
    out += [("", ""), ("# = connections in which a flag was sent out   = = other connections", "dim")]
    return out if rows else [("no captures yet", "dim")]


per = {}  # path -> (signature, flows): finished files are parsed once


def load():
    files = sorted(glob.glob(os.path.join(args.dir, "*.pcap")))[-args.last:]
    for path in files:
        sig = (os.path.getmtime(path), os.path.getsize(path))
        if per.get(path, (None,))[0] != sig:
            fl = ps.load([path], flag_re)
            for f in fl:
                f["nature"] = ps.nature(f["c2s"])
                # same id as the browser view, so tags made in either show up in both
                f["id"] = hashlib.sha1(f"{f['ts']}-{f['cip']}-{f['cport']}-{f['sport']}-{len(f['c2s'])}".encode()).hexdigest()[:10]
            per[path] = (sig, fl)
    for gone in set(per) - set(files):
        del per[gone]
    uniq = {}
    for f in (f for _, v in per.values() for f in v):
        uniq.setdefault(f["id"], f)   # two captures running at once write the same connection twice
    return sorted(uniq.values(), key=lambda f: f["ts"], reverse=True)


def clean(b, limit=6000):
    """Bytes -> display lines. Nothing but printable ASCII ever reaches the terminal."""
    t = ps.http_decode(b)[:limit].decode("latin-1").replace("\r\n", "\n").replace("\t", "    ")
    return ["".join(c if " " <= c <= "~" else "." for c in line) for line in t.split("\n")]


def wrap(line, w):
    return [line[i:i + w] for i in range(0, len(line), w)] or [""]


def stamp(f):
    return time.strftime("%H:%M:%S", time.localtime(f["ts"]))


def detail(f, flows, w, compare, hexview=False, tags=()):
    """Lines for the right pane as (text, colour-name)."""
    out = [(f"{stamp(f)}   {f['cip']}:{f['cport']}  ->  service on port {f['sport']}", "head")]
    out.append(("[!] FLAG SENT OUT - if this is not the checker, it is an attack that works", "leak") if f["leaked"]
               else ("[ ] no flag left in this connection", "dim"))
    out.append(("attack type: " + (" ".join(f"[{n}]" for n in f["nature"]) or "no known pattern (probably a logic bug: compare with a normal one, key d)"), "warn" if f["nature"] else "dim"))
    out.append(("tags: " + (" ".join(f"<{t}>" for t in tags) or "none  (m = mark this connection)"), "ok" if tags else "dim"))
    out.append((f"in {len(f['c2s'])} bytes   out {len(f['s2c'])} bytes", "dim"))
    if compare:
        other = min((g for g in flows if g["sport"] == f["sport"] and not g["leaked"] and g is not f),
                    key=lambda g: abs(g["ts"] - f["ts"]), default=None)
        if other is None:
            out.append(("", "")); out.append(("no normal connection on this service to compare with", "dim"))
        else:
            out.append(("", "")); out.append((f"-- COMPARE  - this one   + normal connection at {stamp(other)}  (d = back) --", "head"))
            for l in difflib.unified_diff(clean(other["c2s"]), clean(f["c2s"]), lineterm="", n=2):
                if l.startswith(("---", "+++")):
                    continue
                # '+' lines exist only in the suspicious request: that is the attack
                col = "leak" if l.startswith("+") else "ok" if l.startswith("-") else "dim" if l.startswith("@@") else ""
                out += [(x, col) for x in wrap(("ONLY HERE " + l[1:]) if l.startswith("+") else ("normal    " + l[1:]) if l.startswith("-") else l, w)]
            out.append(("", "")); out.append(("lines marked ONLY HERE are the difference -> pick a string from them to block", "dim"))
    else:
        for title, data in (("REQUEST  (what the client sent)", f["c2s"]), ("RESPONSE (what your service answered)", f["s2c"])):
            out.append(("", "")); out.append((f"-- {title}{'  [hex, x = plain]' if hexview else ''} --", "head"))
            if hexview:
                out += [(x, "") for x in hexdump(data, w)]
                continue
            for line in clean(data):
                hit = bool(flag_re and flag_re.search(line.encode()))
                out += [(x, "leak" if hit else "") for x in wrap(line, w)]
    out.append(("", "")); out.append(("-- PATCH HINT (owner patches the service code, Rules §6.2) --", "head"))
    out += [("defense/block.sh '<string only the attack sends>'   # appends to logs/patch-hints.txt", ""),
            ("defense/block.sh --undo                              # remove the last hint", "dim")]
    return out


TABS = [("list", "1 Connections"), ("detail", "2 Detail"), ("map", "3 Network map"), ("time", "4 Timeline"), ("help", "5 Help")]


def main(scr):
    curses.curs_set(0); curses.use_default_colors(); scr.timeout(5000)
    curses.mousemask(curses.ALL_MOUSE_EVENTS)
    pairs = {"head": (curses.COLOR_CYAN, 1), "leak": (curses.COLOR_RED, 2), "warn": (curses.COLOR_YELLOW, 3), "ok": (curses.COLOR_GREEN, 4), "dim": (8 if curses.COLORS > 8 else curses.COLOR_WHITE, 5)}
    col = {"": 0}
    for name, (fg, n) in pairs.items():
        curses.init_pair(n, fg, -1); col[name] = curses.color_pair(n) | (curses.A_BOLD if name in ("head", "leak") else 0)

    def put(y, x, text, attr=0, width=None):
        h, w = scr.getmaxyx()
        if 0 <= y < h and 0 <= x < w:
            try:
                scr.addnstr(y, x, text, min(width if width is not None else w, w - x - 1), attr)
            except curses.error:
                pass

    def cycle(cur, values):
        values = sorted(values)
        return values[0] if cur is None and values else (values[values.index(cur) + 1] if cur in values and values.index(cur) + 1 < len(values) else None)

    def ask(label, n=40):
        hh, ww = scr.getmaxyx()
        put(hh - 1, 0, f" {label}: ".ljust(ww - 1), curses.A_REVERSE)
        curses.echo(); curses.curs_set(1); scr.timeout(-1)
        try:
            return scr.getstr(hh - 1, len(label) + 3, n).decode(errors="ignore").strip()
        finally:
            curses.noecho(); curses.curs_set(0); scr.timeout(5000)

    flows, alltags = load(), load_tags()
    sel = top = dtop = 0
    view, focus = "detail", 0          # view = what the right side (or the whole narrow screen) shows
    only, port, query, nat, tagf = False, None, "", None, None
    compare = hexview = False
    msg, tabx = "", []
    while True:
        rows = [f for f in flows if (not only or f["leaked"]) and (port is None or f["sport"] == port)
                and (not query or query.lower().encode() in f["c2s"].lower() or query.lower().encode() in ps.http_decode(f["s2c"]).lower())
                and (nat is None or nat in f["nature"]) and (tagf is None or tagf in alltags.get(f["id"], []))]
        sel = max(0, min(sel, len(rows) - 1))
        h, w = scr.getmaxyx()
        wide = w >= 100                 # below that, panes become tabs instead of squeezing side by side
        if wide and view == "list":
            view = "detail"
        lw = max(30, min(58, w * 2 // 5)) if wide else (w if view == "list" else 0)
        body = h - 5
        top = min(max(top, sel - body + 1), sel) if rows else 0
        scr.erase()
        title = f" lm9edem traffic   {len(rows)}/{len(flows)} connections   {sum(f['leaked'] for f in flows)} with a flag sent out "
        put(0, 0, (title + "── 4ymn ".rjust(max(0, w - len(title) - 1))).ljust(w), col["head"] | curses.A_REVERSE)
        act = [x for x in (only and "flag sent out", port and f"service :{port}", nat and f"type [{nat.split(' /')[0]}]", tagf and f"tag <{tagf}>", query and f'text "{query}"') if x]
        label = ps.combo_label(only, port, nat)
        put(1, 0, " filters: " + (" AND ".join(act) if act else "none (f p a t / add one; they combine)") + (f"   => {label}" if label else ""), col["warn"] if act else col["dim"])
        x, tabx = 1, []
        for key, title in TABS:
            if wide and key == "list":
                continue
            on = key == view
            put(2, x, f" {title} ", (curses.A_REVERSE | curses.A_BOLD) if on else col["dim"])
            tabx.append((x, x + len(title) + 2, key)); x += len(title) + 3
        if lw:
            put(3, 0, " TIME     FROM                 PORT   OUT  TYPE / <tags>".ljust(lw), curses.A_UNDERLINE | (curses.A_BOLD if focus == 0 or not wide else 0))
            for i in range(body):
                if wide:
                    put(4 + i, lw, "|", col["dim"])
                if top + i < len(rows):
                    f = rows[top + i]
                    kinds = f["nature"][0].split(" /")[0] + (f" +{len(f['nature']) - 1}" if len(f["nature"]) > 1 else "") if f["nature"] else ""
                    tg = " <" + ",".join(alltags[f["id"]]) + ">" if alltags.get(f["id"]) else ""
                    text = f"{'!' if f['leaked'] else ' '}{stamp(f)} {f['cip'] + ':' + str(f['cport']):<20.20} {f['sport']:>5} {len(f['s2c']):>5}  {kinds}{tg}"
                    attr = col["leak"] if f["leaked"] else col["warn"] if f["nature"] else 0
                    put(4 + i, 0, text.ljust(lw), attr | (curses.A_REVERSE if top + i == sel else 0), lw)
            if not flows:
                put(5, 2, f"no captures in {args.dir} yet", col["warn"]); put(6, 2, "start them: sudo -E ./lm9edem up", col["dim"])
            elif not rows:
                put(5, 2, "nothing matches: press c", col["warn"])
        if wide or view != "list":
            rx, rw = (lw + 2, w - lw - 4) if wide else (1, w - 3)
            rw = max(20, rw)
            if view == "help":
                lines = [(l, "head" if i == 0 else "") for i, l in enumerate(HELP)] + [("", ""), ("Mouse: click a row, click a tab, wheel scrolls.", "dim")]
            elif view == "map":
                lines = netmap(flows, rw)
            elif view == "time":
                lines = timeline_lines(flows, rw)
            elif rows:
                lines = detail(rows[sel], flows, rw, compare, hexview, alltags.get(rows[sel]["id"], ()))
            else:
                lines = [("select a connection in tab 1", "dim")]
            put(3, rx - 1, f" {dict(TABS)[view][2:].upper()}".ljust(rw + 1), curses.A_UNDERLINE | (curses.A_BOLD if focus == 1 or not wide else 0))
            dtop = max(0, min(dtop, max(0, len(lines) - body)))
            for i, (text, c) in enumerate(lines[dtop:dtop + body]):
                put(4 + i, rx, text, col.get(c, 0), rw)
        put(h - 1, 0, (msg or " 1-5 tabs  Tab pane | filter: f flag  p service  a type  t tag  / text  c clear | m mark  x hex  d compare  q quit").ljust(w - 1), curses.A_REVERSE)
        scr.refresh()
        msg = ""
        k = scr.getch()
        if k == -1:  # 5 s without a key: pick up new captures and teammates' tags
            flows, alltags = load(), load_tags(); continue
        if k in (ord("q"), 27):
            return
        on_right = (wide and focus == 1) or (not wide and view != "list")
        down = up = 0
        if k == curses.KEY_MOUSE:
            try:
                _, mx, my, _, bs = curses.getmouse()
            except curses.error:
                continue
            if bs & curses.BUTTON4_PRESSED:
                up = 3; on_right = (wide and mx > lw) or (not wide and view != "list")
            elif bs & getattr(curses, "BUTTON5_PRESSED", 0x200000):
                down = 3; on_right = (wide and mx > lw) or (not wide and view != "list")
            elif my == 2:
                for x0, x1, key in tabx:
                    if x0 <= mx < x1:
                        view, dtop = key, 0
            elif my >= 4 and lw and mx < lw and top + my - 4 < len(rows):
                sel, dtop, focus = top + my - 4, 0, 0
            elif wide and mx > lw:
                focus = 1
        page = body - 1
        if k in (curses.KEY_DOWN, ord("j")): down = 1
        elif k == curses.KEY_NPAGE: down = page
        elif k in (curses.KEY_UP, ord("k")): up = 1
        elif k == curses.KEY_PPAGE: up = page
        if down or up:
            if on_right: dtop = max(0, dtop + down - up)
            else: sel = max(0, sel + down - up); dtop = 0
        elif k in (ord("1"), ord("2"), ord("3"), ord("4"), ord("5")):
            view, dtop = TABS[k - ord("1")][0], 0
            focus = 0 if view == "list" else focus
        elif k == ord("n"):
            view, dtop = ("detail" if view == "map" else "map"), 0
        elif k == ord("?"):
            view, dtop = ("detail" if view == "help" else "help"), 0
        elif k in (9, curses.KEY_RIGHT, curses.KEY_LEFT, 10):
            if wide: focus = 1 - focus
            else: view, dtop = ("detail" if view == "list" else "list"), 0
        elif k == ord("f"): only, sel, top = not only, 0, 0
        elif k == ord("p"): port, sel, top = cycle(port, {f["sport"] for f in flows}), 0, 0
        elif k == ord("a"): nat, sel, top = cycle(nat, {n for f in flows for n in f["nature"]}), 0, 0
        elif k == ord("t"): tagf, sel, top = cycle(tagf, {t for v in alltags.values() for t in v}), 0, 0
        elif k == ord("c"): only, port, query, nat, tagf, sel, top = False, None, "", None, None, 0, 0
        elif k == ord("d"): compare, dtop, view = not compare, 0, "detail"
        elif k == ord("x"): hexview, dtop, view = not hexview, 0, "detail"
        elif k == ord("r"): flows, alltags, msg = load(), load_tags(), " reloaded"
        elif k == 12: scr.clear()   # Ctrl-L: full repaint after the terminal got garbled
        elif k == ord("/"): query, sel, top = ask("search text", 60), 0, 0
        elif k == ord("m") and rows:
            new = re.sub(r"[^\w .:+-]", "", ask("tag for this connection (empty = remove all)"))[:40].strip()
            alltags = load_tags()
            cur = alltags.get(rows[sel]["id"], []) if new else []
            if new and new not in cur:
                cur.append(new)
            alltags[rows[sel]["id"]] = cur
            json.dump(alltags, open(TAGS_FILE + ".tmp", "w")); os.replace(TAGS_FILE + ".tmp", TAGS_FILE)  # atomic
            msg = f" tagged <{new}>" if new else " tags removed"


if __name__ == "__main__":
    try:
        curses.wrapper(main)
    except KeyboardInterrupt:
        pass
