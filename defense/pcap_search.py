#!/usr/bin/env python3
"""Offline traffic analysis for your own vulnbox captures (stdlib only, no Wireshark needed).

Answers "which connections stole a flag, and what did the client send?" so you can find the bug
you have not patched yet and write a filter rule for it.

  pcap_search.py pcaps/*.pcap --flag-out              # flows where the server sent a flag
  pcap_search.py pcaps/*.pcap --flag-out --show       # ...and print what the client sent
  pcap_search.py pcaps/*.pcap --grep 'union.select'   # flows whose client data matches a regex
  pcap_search.py pcaps/*.pcap --port 8080 --stats     # per-port flow / flag-out counts
  --exclude IP   drop flows from that client (the gameserver, when it is not behind NAT)

When the checker is not distinguishable by IP, compare: checker flows repeat every tick with the
same shape; an attack shows up as a different request shape that also ends in a flag.
Browser view of the same data: defense/traffic_ui.py
"""
import argparse, os, re, struct, sys, time, zlib
from collections import defaultdict

LINK_HDR = {1: 14, 113: 16, 276: 20, 101: 0, 12: 0, 0: 4, 108: 4}


def load_signatures():
    """rules_examples.txt doubles as the classifier: '## Class' headings, then '# regex' lines."""
    sigs, name = [], None
    try:
        for line in open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules_examples.txt"), "rb").read().splitlines():
            if line.startswith(b"## "):
                name = line[3:].decode()
            elif name and line.startswith(b"# ") and b"{{" not in line:
                try:
                    sigs.append((name, re.compile(line[2:].strip())))
                except re.error:
                    pass
    except OSError:
        pass
    return sigs


SIGS = load_signatures()


def nature(c2s):
    return sorted({n for n, r in SIGS if r.search(c2s)})


def ip_str(b):
    return ".".join(map(str, b)) if len(b) == 4 else ":".join(f"{b[i] << 8 | b[i + 1]:x}" for i in range(0, 16, 2))


def packets(path):
    with open(path, "rb") as f:
        hdr = f.read(24)
        if len(hdr) < 24:
            return
        magic = hdr[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            e = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            e = ">"
        else:
            print(f"skip {path}: not a classic pcap (pcapng? re-save with: tcpdump -r in -w out)", file=sys.stderr)
            return
        link = struct.unpack(e + "I", hdr[20:24])[0] & 0xFFFF
        if link not in LINK_HDR:
            print(f"skip {path}: unsupported link type {link}", file=sys.stderr)
            return
        while len(ph := f.read(16)) == 16:
            ts, _, caplen, _ = struct.unpack(e + "IIII", ph)
            data = f.read(caplen)
            if len(data) < caplen:  # file still being written: stop at the last complete packet
                break
            off = LINK_HDR[link]
            if link == 1 and data[12:14] == b"\x81\x00":  # 802.1Q
                off += 4
            yield ts, data[off:]


def tcp_segments(path):
    for ts, ip in packets(path):
        if len(ip) < 20:
            continue
        v = ip[0] >> 4
        if v == 4:
            ihl = (ip[0] & 15) * 4
            if ip[9] != 6:
                continue
            src, dst, tcp = ip[12:16], ip[16:20], ip[ihl:struct.unpack(">H", ip[2:4])[0] or None]
        elif v == 6 and ip[6] == 6:  # shortcut: no IPv6 extension headers, add if the game uses them
            src, dst, tcp = ip[8:24], ip[24:40], ip[40:]
        else:
            continue
        if len(tcp) < 20:
            continue
        sp, dp, seq = struct.unpack(">HHI", tcp[:8])
        yield ts, ip_str(src), sp, ip_str(dst), dp, seq, tcp[13], tcp[(tcp[12] >> 4) * 4:]


def stream(segs):
    """Rebuild one direction from {seq: payload}: in sequence order (wraparound-safe), with
    retransmitted and overlapping bytes dropped. A gap (lost capture) is simply skipped."""
    if not segs:
        return b""
    base = min(segs)  # shortcut: assumes the first-seen lowest seq is the start; fine below 2 GiB per flow
    out, end = bytearray(), 0
    for rel, data in sorted(((s - base) & 0xFFFFFFFF, d) for s, d in segs.items()):
        if rel < end:
            data = data[end - rel:]
            rel = end
        if data:
            out += data
            end = rel + len(data)
    return bytes(out)


def http_decode(b, limit=1_000_000):
    """If b is an HTTP message with a chunked and/or gzip/deflate body, return headers + decoded body.
    Anything else, or anything malformed, is returned unchanged. Output is capped (decompression bombs)."""
    head, sep, body = b.partition(b"\r\n\r\n")
    if not sep or not re.match(rb"(HTTP/\d|[A-Z]+ \S+ HTTP/\d)", head):
        return b
    low = head.lower()
    try:
        if b"transfer-encoding: chunked" in low:
            out, rest = bytearray(), body
            while rest:
                line, _, rest = rest.partition(b"\r\n")
                n = int(line.split(b";")[0].strip() or b"0", 16)
                if n == 0:
                    break
                out += rest[:n]
                rest = rest[n + 2:]
            body = bytes(out)
        m = re.search(rb"content-encoding:\s*(gzip|deflate)", low)
        if m:
            d = zlib.decompressobj(16 + zlib.MAX_WBITS if m.group(1) == b"gzip" else zlib.MAX_WBITS)
            body = d.decompress(body, limit)
    except (ValueError, zlib.error):
        return b
    return head + sep + body


def hexdump(b, width=80, limit=4096):
    n = 16 if width >= 76 else 8
    out = []
    for off in range(0, min(len(b), limit), n):
        chunk = b[off:off + n]
        out.append(f"{off:04x}  {' '.join(f'{c:02x}' for c in chunk):<{n * 3}} {''.join(chr(c) if 32 <= c < 127 else '.' for c in chunk)}")
    if len(b) > limit:
        out.append(f"... {len(b) - limit} more bytes not shown")
    return out or ["(empty)"]


def host_names(path):
    """ip -> name from a '<ip> <name>' file, plus the gameserver from the environment."""
    names = {}
    gs = os.environ.get("GAMESERVER_IP", "")
    if gs and "{{" not in gs:
        names[gs] = "gameserver/checker"
    try:
        for line in open(path):
            parts = line.split("#")[0].split(None, 1)
            if len(parts) == 2:
                names[parts[0]] = parts[1].strip()[:24]
    except OSError:
        pass
    return names


def network(flows):
    """[(port, total, leaks, [(client, connections, leaks, [attack types])...])] - most flags taken first."""
    out = []
    for port in sorted({f["sport"] for f in flows}):
        fl = [f for f in flows if f["sport"] == port]
        clients = []
        for c in {f["cip"] for f in fl}:
            cf = [f for f in fl if f["cip"] == c]
            clients.append((c, len(cf), sum(f["leaked"] for f in cf), sorted({n for f in cf for n in f.get("nature", [])})))
        out.append((port, len(fl), sum(f["leaked"] for f in fl), sorted(clients, key=lambda x: (-x[2], -x[1], x[0]))))
    return out


def combo_label(only, port, nat):
    """Name what a combination of filters means, so the result reads as one finding."""
    kind = nat.split(" /")[0] if nat else ""
    where = f" on service :{port}" if port else ""
    if only and nat:
        return f"working {kind} attacks{where}"
    if only:
        return f"flags taken{where}" if port else ""
    if nat:
        return f"{kind} attempts{where} (not all succeeded)"
    return ""


def timeline(flows, bucket, n=40):
    """[(bucket start, connections, leaks, bytes out)] for the newest n buckets, oldest first."""
    if not flows:
        return []
    t1 = int(max(f["ts"] for f in flows) // bucket)
    rows = {}
    for f in flows:
        k = int(f["ts"] // bucket)
        if k > t1 - n:
            r = rows.setdefault(k, [0, 0, 0])
            r[0] += 1; r[1] += f["leaked"]; r[2] += len(f["s2c"])
    return [(k * bucket, *rows[k]) for k in sorted(rows)]


def load(paths, flag_re=None):
    """Return flows sorted by time: dict(ts, cip, cport, sip, sport, c2s, s2c, leaked)."""
    raw = {}
    for path in paths:
        for ts, s, sp, d, dp, seq, fl, payload in tcp_segments(path):
            a, b = (s, sp), (d, dp)
            key = (a, b) if a < b else (b, a)
            fw = raw.get(key)
            if fw is None or (fl & 0x12) == 0x02 and fw["c2s"]:  # fresh SYN on a reused 4-tuple
                if fw is not None:
                    raw[key + (ts, seq)] = fw
                # client = SYN sender; without a SYN, the side talking to the lower port
                client = a if (fl & 0x12) == 0x02 or sp > dp else b
                fw = raw[key] = {"client": client, "server": b if client == a else a, "ts": ts, "c2s": {}, "s2c": {}}
            if payload:
                fw["c2s" if a == fw["client"] else "s2c"].setdefault(seq, payload)
    flows = []
    for fw in sorted(raw.values(), key=lambda f: f["ts"]):
        c2s, s2c = stream(fw["c2s"]), stream(fw["s2c"])
        flows.append({"ts": fw["ts"], "cip": fw["client"][0], "cport": fw["client"][1], "sip": fw["server"][0],
                      "sport": fw["server"][1], "c2s": c2s, "s2c": s2c,
                      "leaked": bool(flag_re and (flag_re.search(s2c) or flag_re.search(http_decode(s2c))))})
    return flows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcaps", nargs="+")
    ap.add_argument("--flag-regex", default=os.environ.get("FLAG_REGEX", ""))
    ap.add_argument("--flag-out", action="store_true")
    ap.add_argument("--grep")
    ap.add_argument("--port", type=int, action="append")
    ap.add_argument("--exclude", action="append", default=[])
    ap.add_argument("--show", action="store_true")
    ap.add_argument("--max-bytes", type=int, default=1500)
    ap.add_argument("--stats", action="store_true")
    args = ap.parse_args()
    if args.flag_out and (not args.flag_regex or "{{" in args.flag_regex):
        ap.error("--flag-out needs FLAG_REGEX")
    flag_re = re.compile(args.flag_regex.encode()) if args.flag_regex and "{{" not in args.flag_regex else None
    grep_re = re.compile(args.grep.encode(), re.I | re.S) if args.grep else None

    stats = defaultdict(lambda: [0, 0])
    shown = 0
    for f in load(args.pcaps, flag_re):
        cip, cport, sport, c2s, s2c, leaked = f["cip"], f["cport"], f["sport"], f["c2s"], f["s2c"], f["leaked"]
        if cip in args.exclude or (args.port and sport not in args.port):
            continue
        stats[sport][0] += 1
        stats[sport][1] += leaked
        if args.flag_out and not leaked or grep_re and not grep_re.search(c2s):
            continue
        if args.stats:
            continue
        shown += 1
        print(f"{time.strftime('%H:%M:%S', time.localtime(f['ts']))} {cip}:{cport} -> :{sport}  "
              f"in={len(c2s)}B out={len(s2c)}B{'  FLAG-OUT' if leaked else ''}")
        if args.show:
            kinds = nature(c2s)
            print("    nature: " + (", ".join(kinds) if kinds else "no known signature -> likely a logic / access-control bug; compare with a checker request"))
            print(f"    source: {cip}" + ("  (same address as other clients? then traffic is NATed and the address means nothing)" if cip.startswith("127.") else ""))
            text = c2s[:args.max_bytes].decode("latin-1").encode("unicode_escape").decode().replace("\\r\\n", "\n      ").replace("\\n", "\n      ")
            print("    > " + text + ("\n    ...(truncated)" if len(c2s) > args.max_bytes else ""))
            print("    hint:  defense/block.sh '<a string from above that the checker never sends>'   (appends to logs/patch-hints.txt; owner patches the service code)")
    if args.stats:
        for port, (n, leak) in sorted(stats.items()):
            print(f"port {port}: {n} flows, {leak} with a flag going out")
    else:
        print(f"{shown} flows", file=sys.stderr)


if __name__ == "__main__":
    main()
