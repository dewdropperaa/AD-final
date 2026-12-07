#!/usr/bin/env python3
"""Braille portrait with blinking eyes and shimmering hair, for the terminal (made for lm9edem by 4ymn).

  portrait.py                    # play for 3 s (any key ends it early)
  portrait.py --loop             # play until a key, Ctrl-C or SIGTERM
  portrait.py --frame closed     # print one frame (open, half or closed) and exit
  portrait.py --import FILE.js   # rebuild portrait.json from ascii-portrait.js (data only, nothing is run)

Data: portrait.json next to this file, PORTRAIT {cols, rows, frames: {open, half, closed: {text[], color[]}}}
and PALETTE (hex per colour code; hair 'h' is computed). Colour: 24-bit when COLORTERM is truecolor/24bit,
otherwise the nearest of the 256 xterm colours; none with NO_COLOR. Not a terminal: the open frame once, plain.
"""
import argparse, colorsys, json, math, os, random, re, select, shutil, signal, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "portrait.json")
BOLD = set("Gig")                                    # glasses, iris, glint: a terminal stand-in for the glow
BLINK = [("half", 0.055), ("closed", 0.090), ("half", 0.055), ("open", 0.0)]
FPS = 12


def load(path=DATA):
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    return d["PORTRAIT"], d["PALETTE"]


def hair_rgb(row, rows, t_ms):
    """Violet at the crown to pink at the ends, shimmering slowly."""
    hue = 262 + (row / rows) * 62 + math.sin(t_ms / 900 + row * 0.35) * 8
    light = 70 + math.sin(t_ms / 650 + row * 0.6) * 4
    r, g, b = colorsys.hls_to_rgb((hue % 360) / 360, light / 100, 0.95)
    return round(r * 255), round(g * 255), round(b * 255)


def hex_rgb(h):
    h = h.lstrip("#")
    return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)


_CUBE = [0, 95, 135, 175, 215, 255]


def xterm256(rgb):
    """Nearest xterm-256 index: best of the 6x6x6 cube and the 24-step grey ramp."""
    def near(v):
        return min(range(6), key=lambda i: abs(_CUBE[i] - v))
    ci = [near(v) for v in rgb]
    cube = tuple(_CUBE[i] for i in ci)
    grey_i = max(0, min(23, round((sum(rgb) / 3 - 8) / 10)))
    grey = (8 + grey_i * 10,) * 3
    dist = lambda a: sum((x - y) ** 2 for x, y in zip(a, rgb))
    return 16 + 36 * ci[0] + 6 * ci[1] + ci[2] if dist(cube) <= dist(grey) else 232 + grey_i


def color_mode():
    if os.environ.get("NO_COLOR"):
        return None
    return "truecolor" if os.environ.get("COLORTERM", "").lower() in ("truecolor", "24bit") else "256"


def render(portrait, palette, frame, t_ms=0.0, mode="truecolor"):
    """One frame as a list of rows; runs of the same colour code share one escape sequence."""
    fr, rows = portrait["frames"][frame], portrait["rows"]
    out = []
    for r in range(rows):
        text, col = fr["text"][r], fr["color"][r]
        if mode is None:
            out.append(text)
            continue
        line, i = [], 0
        while i < len(text):
            c, j = col[i], i + 1
            while j < len(text) and col[j] == c:
                j += 1
            chunk = text[i:j]
            if c == ".":
                line.append(chunk)
            else:
                rgb = hair_rgb(r, rows, t_ms) if c == "h" else hex_rgb(palette.get(c, "#cccccc"))
                fg = f"38;2;{rgb[0]};{rgb[1]};{rgb[2]}" if mode == "truecolor" else f"38;5;{xterm256(rgb)}"
                line.append(f"\x1b[{'1;' if c in BOLD else ''}{fg}m{chunk}\x1b[0m")
            i = j
        out.append("".join(line))
    return out


def play(portrait, palette, seconds, mode):
    rows, cols = portrait["rows"], portrait["cols"]
    size = shutil.get_terminal_size((0, 0))
    if size.columns < cols or size.lines < rows + 1:
        print(f"lm9edem: the portrait needs a {cols}x{rows + 1} terminal, this one is {size.columns}x{size.lines}. Widen it to see it.")
        return
    out = sys.stdout
    tty_in = sys.stdin.isatty()
    old = None

    def bye(*_):
        raise SystemExit(0)

    prev_term = signal.signal(signal.SIGTERM, bye)
    try:
        if tty_in:
            import termios, tty
            old = termios.tcgetattr(sys.stdin)
            tty.setcbreak(sys.stdin)              # keys arrive at once; Ctrl-C still sends SIGINT
        out.write("\x1b[?25l")
        t0 = time.monotonic()
        frame, drawn = "open", False
        steps, step_at = [], 0.0                  # pending blink steps (frame, duration) and when the next one starts
        next_blink = t0 + random.uniform(2, 6)
        next_draw = t0
        while True:
            now = time.monotonic()
            if seconds and now - t0 >= seconds:
                break
            if not steps and now >= next_blink:
                steps = list(BLINK) + ([("open", 0.140)] + list(BLINK) if random.random() < 0.18 else [])
                step_at = now
            if steps and now >= step_at:
                frame, dur = steps.pop(0)
                step_at = now + dur
                next_draw = now                   # a blink step is drawn immediately
                if not steps:
                    next_blink = now + random.uniform(2, 6)
            if now >= next_draw:
                lines = render(portrait, palette, frame, (now - t0) * 1000, mode)
                # whole frame in one write: back to the top of the art, overwrite every row
                out.write((f"\x1b[{rows}A\r" if drawn else "") + "\n".join(lines) + "\n")
                out.flush()
                drawn = True
                next_draw = now + 1 / FPS
            wake = min(next_draw, step_at if steps else next_blink, t0 + seconds if seconds else math.inf)
            timeout = max(0.0, wake - time.monotonic())
            if tty_in:
                if select.select([sys.stdin], [], [], timeout)[0]:
                    sys.stdin.read(1)
                    break
            else:
                time.sleep(timeout)
    except KeyboardInterrupt:
        pass
    finally:
        out.write("\x1b[0m\x1b[?25h")             # colours reset and cursor back, whatever ended the animation
        out.flush()
        if old is not None:
            import termios
            termios.tcsetattr(sys.stdin, termios.TCSADRAIN, old)
        signal.signal(signal.SIGTERM, prev_term)


def import_js(path):
    """Read PORTRAIT (a JSON literal) and PALETTE (a small JS object) out of ascii-portrait.js as text."""
    src = open(path, encoding="utf-8").read()
    m = re.search(r"export const PORTRAIT\s*=\s*(\{.*?\});\s*\n", src, re.S)
    p = re.search(r"export const PALETTE\s*=\s*\{(.*?)\};", src, re.S)
    if not m or not p:
        raise SystemExit("could not find PORTRAIT and PALETTE in " + path)
    portrait = json.loads(m.group(1))
    palette = dict(re.findall(r"^\s*(\w+)\s*:\s*'(#[0-9a-fA-F]{6})'", p.group(1), re.M))
    return {"PORTRAIT": portrait, "PALETTE": palette}


def selftest():
    portrait, palette = load()
    cols, rows = portrait["cols"], portrait["rows"]
    assert (cols, rows) == (84, 35)
    known = set("hsnbleigkdG.")
    for name in ("open", "half", "closed"):
        fr = portrait["frames"][name]
        assert len(fr["text"]) == len(fr["color"]) == rows, name
        for t, c in zip(fr["text"], fr["color"]):
            assert len(t) == len(c) == cols, (name, len(t), len(c))
            assert set(c) <= known, set(c) - known
    assert portrait["frames"]["open"]["text"] != portrait["frames"]["closed"]["text"]
    assert all(k in palette for k in "snbleigkdG"), palette
    assert render(portrait, palette, "open", 0, None) == portrait["frames"]["open"]["text"]   # no colour = art untouched
    tc = render(portrait, palette, "open", 0, "truecolor")
    assert "\x1b[1;38;2;94;231;255m" in "".join(tc)                                          # glasses: bold cyan
    assert re.sub(r"\x1b\[[0-9;]*m", "", "".join(tc)) == "".join(portrait["frames"]["open"]["text"])
    assert "38;5;" in "".join(render(portrait, palette, "open", 0, "256"))
    assert xterm256((255, 255, 255)) == 231 and xterm256((0, 0, 0)) == 16 and 232 <= xterm256((128, 128, 128)) <= 255
    top, bottom = hair_rgb(0, rows, 0), hair_rgb(rows - 1, rows, 0)
    assert top[2] > top[1] and bottom[0] > top[0], (top, bottom)                             # violet at the crown, pinker below
    assert hair_rgb(5, rows, 0) != hair_rgb(5, rows, 1500)                                   # it shimmers
    if os.path.exists(os.path.expanduser("~/ascii-portrait.js")):
        assert import_js(os.path.expanduser("~/ascii-portrait.js"))["PORTRAIT"] == portrait  # the JSON matches its source
    print("portrait self-check: ok")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--seconds", type=float, default=3)
    ap.add_argument("--loop", action="store_true")
    ap.add_argument("--frame", choices=["open", "half", "closed"])
    ap.add_argument("--import", dest="imp", metavar="FILE.js")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.imp:
        data = import_js(a.imp)
        with open(DATA, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, separators=(",", ":"))
        print(f"wrote {DATA}: {data['PORTRAIT']['cols']}x{data['PORTRAIT']['rows']}, colours {', '.join(sorted(data['PALETTE']))}")
        sys.exit(0)
    if a.selftest:
        selftest()
        sys.exit(0)
    portrait, palette = load()
    if a.frame or not sys.stdout.isatty():
        mode = color_mode() if sys.stdout.isatty() else None
        print("\n".join(render(portrait, palette, a.frame or "open", 0, mode)) + ("\x1b[0m" if mode else ""))
        sys.exit(0)
    play(portrait, palette, 0 if a.loop else a.seconds, color_mode())
