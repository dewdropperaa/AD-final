#!/usr/bin/env python3
"""Availability per round, rebuilt from the service monitor's log. Shared by the web console and the terminal.

  sla.py                 # coloured strip for the terminal (SERVICE_PORTS, LOG_DIR, TICK_SECONDS from env)
  sla.py --rounds 20 --plain

Cell states: up (answering), mumble (answering but failing checks), down (not answering), None (no data:
the monitor was not running). The round in progress always reflects a live check of the port.
"""
import argparse, calendar, os, re, socket, sys, time

WORST = {"down": 3, "mumble": 2, "up": 1}


def tail_lines(path, max_bytes=400_000):
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - max_bytes))
            lines = f.read().decode(errors="ignore").splitlines()
    except OSError:
        return []
    return lines[1:] if size > max_bytes else lines


def events(log_path, now=None):
    """[(epoch, port, state)] from monitor.log lines 'HH:MM:SS host:port STATE' (no dates in the log)."""
    now = time.time() if now is None else now
    base = time.mktime(time.localtime(now)[:3] + (0, 0, 0, 0, 0, -1))
    raw = []
    for line in tail_lines(log_path):
        m = re.match(r"\a?(\d\d):(\d\d):(\d\d) \S+:(\d+) (UP|DOWN|MUMBLE)", line)
        if m:
            raw.append((int(m.group(1)) * 3600 + int(m.group(2)) * 60 + int(m.group(3)), m.group(4), m.group(5).lower()))
    # walk back from the newest line; whenever the clock jumps forward going back, that line is from the day before
    out, day, last = [], 0 if not raw or raw[-1][0] <= now - base + 60 else -1, None
    for sod, port, st in reversed(raw):
        if last is not None and sod > last + 60:
            day -= 1
        last = sod
        out.append((base + day * 86400 + sod, port, st))
    return out[::-1]


def round_start(value=None, now=None):
    """Game start as epoch seconds, or None if unknown. Accepts:
         13:00+04:00 / 13:00 +4 / 13:00 GMT+4 / 13:00 UTC+04 / 13:00Z   that time in that zone (use this: the box's
                                                                          clock is often UTC, the event is not)
         13:00 / 13:00:30                                                 the machine's own local time
         1765530000                                                       epoch seconds
       The day is today in that zone, or yesterday if the time is still ahead."""
    v = (os.environ.get("ROUND_START", "") if value is None else value).strip()
    now = time.time() if now is None else now
    if re.fullmatch(r"\d{9,11}", v):
        return float(v)
    m = re.fullmatch(r"(\d{1,2}):(\d{2})(?::(\d{2}))?\s*(?:(?:UTC|GMT)?\s*([+-])(\d{1,2})(?::?(\d{2}))?|(Z|UTC|GMT))?", v, re.I)
    if not m or int(m.group(1)) > 23 or int(m.group(2)) > 59:
        return None
    h, mi, se = int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)
    if m.group(4) or m.group(7):
        off = 0 if m.group(7) else (1 if m.group(4) == "+" else -1) * (int(m.group(5)) * 3600 + int(m.group(6) or 0) * 60)
        day = time.gmtime(now + off)                       # today's date in the given zone
        t = calendar.timegm((day.tm_year, day.tm_mon, day.tm_mday, h, mi, se, 0, 0, 0)) - off
    else:
        lt = time.localtime(now)
        t = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, h, mi, se, 0, 0, -1))
    return t - 86400 if t > now + 60 else t


def bounds(tick, n, now, start=None):
    """Start time of each of the last n rounds, oldest first. With a known game start they sit on real
    round boundaries and the last one is the round in progress; otherwise they count back from now."""
    if start is None:
        return [now - (n - i) * tick for i in range(n)]
    cur = int((now - start) // tick)
    return [start + (cur - n + 1 + i) * tick for i in range(n)]


def history(ports, log_path, tick, n=30, live=None, now=None, start=None):
    """{port: [state per round, oldest first]}; live = {port: bool} overrides the round in progress."""
    now = time.time() if now is None else now
    ev = events(log_path, now)
    starts = bounds(tick, n, now, start)
    out = {}
    for p in ports:
        pe = [(t, st) for t, q, st in ev if q == p]
        row = []
        for i in range(n):
            lo, hi = starts[i], starts[i] + tick
            before = [st for t, st in pe if t < lo]
            states = ([before[-1]] if before else []) + [st for t, st in pe if lo <= t < hi]
            row.append(max(states, key=WORST.get) if states else None)
        if live is not None and p in live and (row[-1] is None or (not live[p] and row[-1] == "up")):
            row[-1] = "up" if live[p] else "down"   # the live check is the truth for the round in progress
        out[p] = row
    return out


def percent(row):
    known = [c for c in row if c]
    return 100 * sum(c == "up" for c in known) // len(known) if known else None


def probe(port):
    """Answering on loopback or on the box address (a service bound only to the game address is up too)."""
    for host in ("127.0.0.1", os.environ.get("VULNBOX_IP", "")):
        if host and "{{" not in host:
            try:
                socket.create_connection((host, int(port)), timeout=0.5).close()
                return True
            except (OSError, ValueError):
                pass
    return False


def strip(ports, log_path, tick, n=30, color=True, live=None, start=None):
    """Terminal lines: one lane per service, same colours and meaning as the web scoreboard."""
    live = {p: probe(p) for p in ports} if live is None else live
    hist = history(ports, log_path, tick, n, live, start=start)
    c = (lambda code, t: f"\033[{code}m{t}\033[0m") if color else (lambda code, t: t)
    # a distinct glyph per state as well as a colour: readable without colour and for colour-blind operators
    cell = {"up": c("32", "█"), "mumble": c("33", "▒"), "down": c("1;31", "×"), None: c("2", "·")}
    rnd = f", round {int((time.time() - start) // tick) + 1} in progress" if start else ""
    lines = [c("1", f"  AVAILABILITY, ROUND BY ROUND") + c("2", f"   last {n} rounds of {tick:.0f} s{rnd}, newest on the right")]
    for p in ports:
        row, pct = hist[p], percent(hist[p])
        now_txt = c("32", "up  ") if live[p] else c("1;31", "DOWN")
        lines.append(f"  :{p:<6} {''.join(cell[x] for x in row)} {now_txt} {(str(pct) + '%') if pct is not None else '–':>4}")
    lines.append(c("2", "          ") + f"{cell['up']} answering  {cell['mumble']} failing checks  {cell['down']} not answering  {cell[None]} no data")
    return lines


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        import tempfile
        now = time.mktime((2026, 11, 30, 12, 0, 0, 0, 0, -1))
        log = os.path.join(tempfile.mkdtemp(), "monitor.log")
        fmt = lambda t: time.strftime("%H:%M:%S", time.localtime(t))
        with open(log, "w") as f:
            f.write(f"{fmt(now - 600)} 127.0.0.1:80 UP\n{fmt(now - 300)} 127.0.0.1:80 DOWN\n{fmt(now - 170)} 127.0.0.1:80 UP\n\a{fmt(now - 50)} 127.0.0.1:81 MUMBLE\n")
        h = history(["80", "81", "82"], log, 60, 10, now=now)
        assert h["80"][:5] == ["up"] * 5 and h["80"][5:8] == ["down", "down", "down"] and h["80"][-1] == "up", h["80"]
        assert h["81"][:9] == [None] * 9 and h["81"][-1] == "mumble" and h["82"] == [None] * 10, h
        assert percent(h["80"]) == 70 and percent(h["82"]) is None
        assert history(["80"], log, 60, 10, live={"80": False}, now=now)["80"][-1] == "down"   # live check wins
        b = bounds(60, 3, now, start=now - 150)          # game started 2.5 rounds ago: round 2 is in progress
        assert b == [now - 150, now - 90, now - 30], b
        assert round_start("1767225600") == 1767225600 and round_start("later") is None and round_start("00:00") <= time.time()
        # 13:00 Dubai (UTC+4) on 12 Dec 2026 is 09:00 UTC, whatever zone this machine is in
        game = calendar.timegm((2026, 12, 12, 9, 0, 0, 0, 0, 0))
        for form in ("13:00+04:00", "13:00 +4", "13:00 GMT+4", "13:00 utc+04", "13:00+0400"):
            assert round_start(form, now=game + 3600) == game, (form, round_start(form, now=game + 3600))
        assert round_start("09:00Z", now=game + 60) == game and round_start("13:00+04:00", now=game - 3600) == game - 86400
        assert round_start("25:00") is None and round_start("13:00+4x") is None
        # across midnight: 23:59 then 00:01 must be read as yesterday then today
        mid = time.mktime((2026, 11, 30, 0, 2, 0, 0, 0, -1))
        with open(log, "w") as f:
            f.write("23:58:00 h:80 DOWN\n00:01:00 h:80 UP\n")
        ev = events(log, mid)
        assert ev[0][0] < ev[1][0] and ev[1][0] - ev[0][0] == 180, ev
        assert "".join(strip(["80"], log, 60, 5, color=False, live={"80": True})).count("█") >= 2
        assert "×" in "".join(strip(["80"], log, 60, 5, color=False, live={"80": False}))
        print("sla self-check: ok")
        raise SystemExit
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=30)
    ap.add_argument("--plain", action="store_true", help="no colours")
    a = ap.parse_args()
    ports = [p for p in os.environ.get("SERVICE_PORTS", "").split() if p.isdigit()]
    if not ports:
        print("  no service ports configured yet (menu g)")
        raise SystemExit
    kit = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    log = os.path.join(os.environ.get("LOG_DIR", os.path.join(kit, "logs")), "monitor.log")
    print("\n".join(strip(ports, log, float(os.environ.get("TICK_SECONDS", 120) or 120), a.rounds, color=not a.plain and sys.stdout.isatty(), start=round_start())))
