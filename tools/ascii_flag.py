#!/usr/bin/env python3
"""Procedural text-mode animation: the Moroccan flag waving on its pole (made for lm9edem by 4ymn).

  ascii_flag.py                  # play in the terminal for 3 s (any key ends it early)
  ascii_flag.py --loop           # play until Ctrl-C
  ascii_flag.py --frame 5        # print one frame
  ascii_flag.py --size 58x20     # columns x rows

Each character cell holds two vertical pixels ('▀' with a foreground and a background colour), so pixels are
square and the pentagram keeps clean lines. The cloth is lit by how much light each fold catches; the green
star is drawn in cloth coordinates, so it rides the wave. Needs a terminal with 24-bit colour (Windows
Terminal, most Linux terminals). The web console uses css_animation() to play it with CSS only.
"""
import argparse, math, os, select, sys, time

RED, GREEN, POLE = (193, 39, 45), (0, 98, 51), (176, 188, 199)   # flag red #C1272D, green #006233


def _seg_dist(px, py, ax, ay, bx, by):
    vx, vy, wx, wy = bx - ax, by - ay, px - ax, py - ay
    t = max(0.0, min(1.0, (wx * vx + wy * vy) / (vx * vx + vy * vy)))
    return math.hypot(px - (ax + t * vx), py - (ay + t * vy))


def _pentagram(cx, cy, r):
    pts = [(cx + r * math.cos(math.radians(-90 + 72 * k)), cy + r * math.sin(math.radians(-90 + 72 * k))) for k in range(5)]
    order = [0, 2, 4, 1, 3, 0]   # join every second vertex
    return [(pts[order[i]], pts[order[i + 1]]) for i in range(5)]


def _shade(rgb, f):
    return tuple(max(0, min(255, int(c * f))) for c in rgb)


def pixels(t, w=58, h=20):
    """Pixel grid (h*2 rows x w columns) of RGB tuples or None, for phase t in 0..1."""
    H = h * 2
    top, cw = 3.0, w - 4                 # cloth starts at column 4 (pole at 1..2)
    ch = H - 2 * top - 2
    star = _pentagram(cw / 2, ch / 2, 0.31 * ch)
    half = max(0.75, 0.027 * ch)         # star line half-width in pixels: an open, interlaced outline like the real flag
    grid = [[None] * w for _ in range(H)]
    for py in range(H):
        grid[py][1], grid[py][2] = POLE, _shade(POLE, 0.72)          # lit side and shadow side of the pole
    grid[0][1] = grid[0][2] = (230, 196, 90)                        # gilt finial
    for x in range(4, w):
        u = (x - 4) / cw                                             # 0 at the pole, 1 at the free edge
        phase = (x - 4) * 0.30 - t * 2 * math.pi
        dy = 2.6 * u * math.sin(phase)                               # the edge on the pole does not move
        light = 0.78 + 0.32 * math.cos(phase) * (0.3 + 0.7 * u)      # folds facing the light are brighter
        for py in range(H):
            cy = py + 0.5 - top - dy
            if not 0 <= cy <= ch:
                continue
            on_star = min(_seg_dist(x - 4 + 0.5, cy, a[0], a[1], b[0], b[1]) for a, b in star) < half
            grid[py][x] = _shade(GREEN, light * 1.15) if on_star else _shade(RED, light)
    return grid


def _cells(grid):
    """Pairs of pixel rows -> rows of (top, bottom) colours."""
    return [list(zip(grid[y], grid[y + 1])) for y in range(0, len(grid), 2)]


def ansi(grid, color=True):
    if not color:   # monochrome fallback: just the silhouette and the star
        return "\n".join("".join(" " if a is None and b is None else ("#" if (a or b)[1] > (a or b)[0] else "▒") for a, b in row).rstrip() for row in _cells(grid))
    out = []
    for row in _cells(grid):
        line = []
        for a, b in row:
            if a is None and b is None:
                line.append("\033[0m ")
            elif b is None:
                line.append(f"\033[0;38;2;{a[0]};{a[1]};{a[2]}m▀")
            elif a is None:
                line.append(f"\033[0;38;2;{b[0]};{b[1]};{b[2]}m▄")
            else:
                line.append(f"\033[38;2;{a[0]};{a[1]};{a[2]};48;2;{b[0]};{b[1]};{b[2]}m▀")
        out.append("".join(line) + "\033[0m")
    return "\n".join(out)


def _q(c, steps=24):
    """Quantize a colour so the web version can reuse a small set of CSS classes."""
    return None if c is None else tuple(round(v / 255 * (steps - 1)) * 255 // (steps - 1) for v in c)


def html(grid, palette):
    """HTML for one frame; palette maps colour -> class index and grows as needed. Runs of equal cells are merged."""
    rows = []
    for row in _cells(grid):
        parts, cur, n = [], None, 0
        for a, b in row:
            a, b = _q(a), _q(b)
            key = ("sp",) if a is None and b is None else ("lo", b) if a is None else ("hi", a) if b is None else ("both", a, b)
            if key == cur:
                n += 1
                continue
            if cur:
                parts.append(_span(cur, n, palette))
            cur, n = key, 1
        parts.append(_span(cur, n, palette))
        rows.append("".join(parts))
    return "\n".join(rows)


def _span(key, n, palette):
    cls = lambda c, pre: f"{pre}{palette.setdefault(c, len(palette))}"
    if key[0] == "sp":
        return " " * n
    if key[0] == "lo":
        return f"<b class={cls(key[1], 'f')}>{'▄' * n}</b>"
    if key[0] == "hi":
        return f"<b class={cls(key[1], 'f')}>{'▀' * n}</b>"
    return f"<b class='{cls(key[1], 'f')} {cls(key[2], 'k')}'>{'▀' * n}</b>"


def css_animation(n=12, w=46, h=16, period=1.4):
    """A <div> playing the flag with CSS only (no JavaScript); a still frame under reduced motion."""
    palette, dt = {}, period / n
    pres = "".join(f"<pre aria-hidden=true style='animation-delay:{(k - n) * dt:.3f}s'>{html(pixels(k / n, w, h), palette)}</pre>" for k in range(n))
    colours = "".join(f".wave .f{i}{{color:rgb{c}}}.wave .k{i}{{background:rgb{c}}}" for c, i in palette.items())
    style = (f"<style>.wave{{position:relative;width:{w}ch;height:{h}em;font:12px/1 'DejaVu Sans Mono','Cascadia Mono',Menlo,monospace}}"
             f".wave pre{{position:absolute;inset:0;margin:0;padding:0;border:0;background:none;font:inherit;line-height:1;white-space:pre;visibility:hidden;"
             f"animation:wave {period}s steps(1,end) infinite}}.wave b{{font-weight:400}}"
             f"@keyframes wave{{0%{{visibility:visible}}{100 / n:.3f}%{{visibility:hidden}}100%{{visibility:hidden}}}}{colours}"
             f"@media(prefers-reduced-motion:reduce){{.wave pre{{animation:none}}.wave pre:first-child{{visibility:visible}}}}</style>")
    return f"{style}<div class=wave role=img aria-label='The flag of Morocco waving'>{pres}</div>"


def play(seconds, color, w=58, h=20, fps=15):
    """Animate in place; stops after `seconds` (0 = until Ctrl-C) or on any key."""
    fr = [ansi(pixels(k / 30, w, h), color) for k in range(30)]
    tty = sys.stdin.isatty()
    old = None
    if tty:
        import termios, tty as ttymod
        old = termios.tcgetattr(sys.stdin)
        ttymod.setcbreak(sys.stdin)
    sys.stdout.write("\033[?25l")
    try:
        t0, k = time.time(), 0
        while not seconds or time.time() - t0 < seconds:
            sys.stdout.write(("\033[%dA\r" % h if k else "") + fr[k % len(fr)] + "\n")
            sys.stdout.flush()
            k += 1
            if tty and select.select([sys.stdin], [], [], 1 / fps)[0]:
                sys.stdin.read(1)
                break
            if not tty:
                time.sleep(1 / fps)
    except KeyboardInterrupt:
        pass
    finally:
        sys.stdout.write("\033[0m\033[?25h")
        sys.stdout.flush()
        if old is not None:
            termios.tcsetattr(sys.stdin, termios.TCSADRAIN, old)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--seconds", type=float, default=3)
    ap.add_argument("--loop", action="store_true")
    ap.add_argument("--frame", type=int)
    ap.add_argument("--size", default="58x20")
    ap.add_argument("--plain", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    w, h = (int(v) for v in a.size.lower().split("x"))
    if a.selftest:
        g0, g1 = pixels(0, 40, 14), pixels(0.5, 40, 14)
        assert len(g0) == 28 and all(len(r) == 40 for r in g0)
        flat = [c for r in g0 for c in r if c]
        assert any(c[1] > c[0] for c in flat) and any(c[0] > c[1] for c in flat)       # green star on red cloth
        assert g0[5][1] == g1[5][1] and g0 != g1                                        # pole fixed, cloth moves
        assert ansi(g0).count("\n") == 13 and "▀" in ansi(g0)
        h_ = css_animation(3, 30, 10)
        assert h_.count("<pre") == 3 and "<script" not in h_ and "prefers-reduced-motion" in h_
        print("ascii_flag self-check: ok")
        raise SystemExit
    color = not a.plain and sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
    if a.frame is not None:
        print(ansi(pixels(a.frame / 30, w, h), color))
    else:
        play(0 if a.loop else a.seconds, color, w, h)
