#!/usr/bin/env python3
"""Drives defense/traffic_tui.py in a pseudo-terminal with scripted keys and checks what it paints.

  python3 tests/tui_check.py
"""
import fcntl, json, os, pty, re, select, struct, sys, tempfile, termios, time
from pathlib import Path

KIT = Path(__file__).resolve().parent.parent
d = tempfile.mkdtemp(prefix="tui-")


def pkt(src, sp, dst, dp, seq, fl, data=b"", ts=1700000000):
    tcp = struct.pack(">HHIIBBHHH", sp, dp, seq, 0, 5 << 4, fl, 8192, 0, 0) + data
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0, bytes(src), bytes(dst))
    fr = b"\0" * 12 + b"\x08\x00" + ip + tcp
    return struct.pack("<IIII", ts, 0, len(fr), len(fr)) + fr


box, atk, chk = [10, 0, 0, 1], [10, 0, 0, 9], [10, 0, 0, 5]
cap = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
cap += pkt(chk, 40001, box, 8080, 100, 2) + pkt(chk, 40001, box, 8080, 101, 0x18, b"GET /note/mine HTTP/1.1\r\nX-Token: abc\r\n\r\n")
cap += pkt(box, 8080, chk, 40001, 900, 0x18, b"HTTP/1.1 200 OK\r\n\r\nok")
cap += pkt(atk, 40000, box, 8080, 100, 2, ts=1700000050)
cap += pkt(atk, 40000, box, 8080, 101, 0x18, b"GET /note/../../etc/passwd HTTP/1.1\r\nX-Evil: \x1b[2J\x1b]0;pwned\x07\r\n\r\n", ts=1700000050)
cap += pkt(box, 8080, atk, 40000, 500, 0x18, b"HTTP/1.1 200 OK\r\n\r\nFLAG{deadbeef}", ts=1700000050)
cap += pkt(atk, 40002, box, 8080, 100, 2, ts=1700000060) + pkt(atk, 40002, box, 8080, 101, 0x18, b"GET /?q=1' or '1'='1 HTTP/1.1\r\n\r\n", ts=1700000060)
open(d + "/a.pcap", "wb").write(cap)
open(d + "/hosts.txt", "w").write("10.0.0.9 team-nine\n")


def run(keys, cols=150):
    """Send keys one by one, then Ctrl-L (full repaint), return (text painted after the repaint, all raw bytes)."""
    pid, fd = pty.fork()
    if pid == 0:
        os.environ.update(TERM="xterm-256color", GAMESERVER_IP="10.0.0.5")
        os.execv(sys.executable, [sys.executable, str(KIT / "defense/traffic_tui.py"), "--dir", d, "--hosts", d + "/hosts.txt",
                                  "--flag-regex", r"FLAG\{[a-f0-9]{8}\}"])
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, cols, 0, 0))
    out, sent, mark, t0 = b"", 0, 0, time.time()
    seq = list(keys) + ["\x0c", "q"]
    while time.time() - t0 < 10:
        r, _, _ = select.select([fd], [], [], 0.35)
        if r:
            try:
                out += os.read(fd, 65536)
            except OSError:
                break
        elif sent < len(seq):
            if seq[sent] == "\x0c":
                mark = len(out)
            os.write(fd, seq[sent].encode("latin-1")); sent += 1
    try:
        os.waitpid(pid, 0)
    except OSError:
        pass
    strip = lambda b: re.sub(rb"\x1b\[[0-9;?]*[a-zA-Z]|\x1b[()][A-Z0-9]|\x1b[=>]", b"", b).decode("latin-1")
    return strip(out[mark:]), out


def click(x, y):  # xterm SGR mouse report: press then release at column x, row y (0-based)
    return f"\x1b[<0;{x + 1};{y + 1}M\x1b[<0;{x + 1};{y + 1}m"


results = {}
t, raw = run([])
results["split view: list + detail side by side"] = "3/3 connections   1 with a flag sent out" in t and "10.0.0.9:40000" in t and "1' or '1'='1" in t and "REQUEST" in t
results["tab bar without a Connections tab when wide"] = "2 Detail" in t and "3 Network map" in t and "1 Connections" not in t
t, raw = run(["j"])
results["hostile escape sequence neutralised"] = b"\x1b[2J\x1b]0;pwned" not in raw and "X-Evil: .[2J.]0;pwned." in t
t, _ = run(["f", "a"])
results["filters combine and are labelled"] = "flag sent out AND type [Path traversal]" in t and "=> working Path traversal attacks" in t and "1/3 connections" in t
t, _ = run(["x"])
results["hex view"] = "0000  47 45 54 20" in t and "[hex, x = plain]" in t
t, _ = run(["3"])
# the second label wraps at the pane edge, so only its start is checked
results["network map with host names"] = all(x in t for x in ("NETWORK MAP", "team-nine", "gameserver/checker", "1 FLAG", "[Path traversal]", "[SQL in"))
t, _ = run(["4"])
results["timeline"] = "TIMELINE" in t and "1 flag" in t and "#" in t
t, _ = run(["j", "j", "k", "d"])
results["compare view"] = "ONLY HERE" in t
t, _ = run(["m", "svc1-traversal\r"])
results["tag saved and shown"] = "<svc1-traversal>" in t and "svc1-traversal" in json.dumps(json.load(open(d + "/tags.json")))
t, _ = run(["t"])
results["tag filter"] = "tag <svc1-traversal>" in t and "1/3 connections" in t
t, _ = run([], cols=80)
results["narrow: tabs instead of split"] = "1 Connections" in t and "2 Detail" in t
t, _ = run(["1"], cols=80)
results["narrow: list tab full width"] = "10.0.0.9:40000" in t and "REQUEST" not in t
t, _ = run([click(20, 2)])  # the '3 Network map' tab sits at columns 11-27 on row 2 when wide
results["mouse: click a tab"] = "NETWORK MAP" in t
t, _ = run([click(5, 6)])   # third list row
results["mouse: click a row"] = "GET /note/mine" in t

for k, v in results.items():
    print(("ok   " if v else "FAIL ") + k)
sys.exit(0 if all(results.values()) else 1)
