#!/usr/bin/env python3
"""Fill config.env from what this machine shows, asking only for what it cannot see.

  quickstart.py                  # detect, ask, show the result, write after confirmation
  quickstart.py --yes            # take every detected value and default, no questions
  quickstart.py --env FILE       # another settings file (default: ENV_FILE or <kit>/config.env)

Detected: this box's address, the scored service ports (listening sockets and docker-published ports,
SSH excluded), the service folders (docker compose projects, and the working folder of each listening
process), the default gateway (often the game router). Asked: gameserver address, flag format, round
length, game start time, NAT mode. Comments in the file are kept.
"""
import argparse, glob, os, re, shutil, subprocess, sys, time

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def sh(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=8).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


def box_addresses():
    """Non-loopback IPv4 addresses, the one carrying the default route first, VPN interfaces marked."""
    out, primary = [], ""
    m = re.search(r"\bsrc (\d+\.\d+\.\d+\.\d+)", sh(["ip", "-4", "route", "get", "1.1.1.1"]))
    if m:
        primary = m.group(1)
    for line in sh(["ip", "-4", "-o", "addr", "show"]).splitlines():
        m = re.match(r"\d+:\s+(\S+)\s+inet (\d+\.\d+\.\d+\.\d+)/", line)
        if m and not m.group(2).startswith("127."):
            out.append((m.group(2), m.group(1)))
    out.sort(key=lambda a: (a[0] != primary, not a[1].startswith(("tun", "wg", "game"))))
    return out


def gateway():
    m = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", sh(["ip", "-4", "route", "show", "default"]))
    return m.group(1) if m else ""


def listening():
    """{port: [pid,...]} for TCP sockets listening on a non-loopback address, plus docker-published ports."""
    ports = {}
    for line in sh(["ss", "-tlnpH"]).splitlines():
        f = line.split()
        if len(f) < 4:
            continue
        addr = f[3]
        if addr.startswith(("127.", "[::1]")):
            continue
        port = addr.rsplit(":", 1)[-1]
        if port.isdigit() and port != "22":
            ports.setdefault(port, []).extend(int(p) for p in re.findall(r"pid=(\d+)", line))
    if shutil.which("docker"):
        for p in re.findall(r"(?:0\.0\.0\.0|\[::\]|::):(\d+)->", sh(["docker", "ps", "--format", "{{.Ports}}"])):
            if p != "22":
                ports.setdefault(p, [])
    return dict(sorted(ports.items(), key=lambda kv: int(kv[0])))


def service_dirs(ports):
    dirs = []
    for pat in ("/root/*", "/root/*/*", "/home/*/*", "/home/*/*/*", "/opt/*", "/opt/*/*", "/srv/*", "/srv/*/*"):
        for d in glob.glob(pat):
            if os.path.isdir(d) and any(os.path.exists(os.path.join(d, n)) for n in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")):
                dirs.append(d)
    for pids in ports.values():   # services run straight on the host: their working folder
        for pid in pids:
            try:
                cwd = os.readlink(f"/proc/{pid}/cwd")
            except OSError:
                continue
            if cwd not in ("/", "/root") and not cwd.startswith(("/proc", "/sys", "/usr", "/var/lib/docker", KIT)):
                dirs.append(cwd)
    seen, out = set(), []
    for d in sorted(dirs, key=len):
        if d not in seen and not any(d.startswith(s + "/") for s in seen):   # keep the outermost project folder
            seen.add(d); out.append(d)
    return out


def read_env(path):
    vals = {}
    try:
        for line in open(path):
            m = re.match(r"\s*([A-Z_]+)=(.*)", line)
            if m:
                v = re.sub(r"\s+#.*$", "", m.group(2)).strip()
                vals[m.group(1)] = v[1:-1] if len(v) > 1 and v[0] == v[-1] and v[0] in "'\"" else v
    except OSError:
        pass
    return vals


def write_env(path, updates):
    lines = open(path).read().splitlines() if os.path.exists(path) else []
    done = set()
    for i, line in enumerate(lines):
        m = re.match(r"\s*([A-Z_]+)=", line)
        if m and m.group(1) in updates:
            c = re.search(r"\s+#.*$", line)
            lines[i] = f"{m.group(1)}='{updates[m.group(1)]}'" + (c.group(0) if c else "")
            done.add(m.group(1))
    lines += [f"{k}='{v}'" for k, v in updates.items() if k not in done]
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(tmp, path)


def parse_start(v):
    """Same rules as the scoreboard (defense/sla.py): 13:00+04:00, 13:00 GMT+4, 13:00 (local), or epoch seconds."""
    sys.path.insert(0, os.path.join(KIT, "defense"))
    import sla
    return sla.round_start(v)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--env", default=os.environ.get("ENV_FILE", os.path.join(KIT, "config.env")))
    ap.add_argument("--yes", action="store_true")
    a = ap.parse_args()
    tty = sys.stdin.isatty() and not a.yes
    B = (lambda t: f"\033[1m{t}\033[0m") if sys.stdout.isatty() else (lambda t: t)
    cur = read_env(a.env)
    keep = lambda k: cur.get(k, "") if "{{" not in cur.get(k, "{{") else ""

    print(B("lm9edem quickstart") + "  reading this machine…")
    addrs, gw, ports = box_addresses(), gateway(), listening()
    dirs = service_dirs(ports)
    print(f"  addresses   {', '.join(f'{ip} ({dev})' for ip, dev in addrs) or 'none found'}")
    print(f"  gateway     {gw or 'none'}   (often the game router; with NAT every team appears to come from it)")
    print(f"  open ports  {' '.join(ports) or 'none (are the services running?)'}")
    print(f"  folders     {' '.join(dirs) or 'none found'}\n")

    def ask(key, question, default):
        default = keep(key) or default
        if not tty:
            return default
        got = input(f"{B(key)}  {question}\n  [{default}] > ").strip()
        return got or default

    vals = {
        "VULNBOX_IP": ask("VULNBOX_IP", "address of this box in the game network", addrs[0][0] if addrs else ""),
        "SERVICE_PORTS": ask("SERVICE_PORTS", "ports of the scored services (remove anything that is not a service)", " ".join(ports)),
        "SERVICE_DIRS": ask("SERVICE_DIRS", "folders holding the service code", " ".join(dirs)),
        "GAMESERVER_IP": ask("GAMESERVER_IP", "address the checker comes from (from the rules; the gateway if traffic is NATed)", gw),
        "FLAG_REGEX": ask("FLAG_REGEX", "flag format as a regular expression (from the rules)", "[A-Z0-9]{31}="),
        "TICK_SECONDS": ask("TICK_SECONDS", "round length in seconds", "120"),
        "ROUND_START": ask("ROUND_START", "game start WITH its time zone, e.g. 13:00+04:00 for 13:00 Dubai (lines the scoreboard up with real rounds; empty = unknown)", ""),
        "NAT_MODE": ask("NAT_MODE", "1 if all game traffic arrives from one router address, else 0", "0"),
    }
    problems = []
    try:
        re.compile(vals["FLAG_REGEX"])
    except re.error as e:
        problems.append(f"FLAG_REGEX does not compile: {e}")
    if any(not p.isdigit() or not 0 < int(p) < 65536 for p in vals["SERVICE_PORTS"].split()):
        problems.append("SERVICE_PORTS must be numbers between 1 and 65535")
    if vals["ROUND_START"] and parse_start(vals["ROUND_START"]) is None:
        problems.append("ROUND_START must look like 13:00+04:00 (time and zone), 13:00, or epoch seconds")
    if not vals["TICK_SECONDS"].isdigit():
        problems.append("TICK_SECONDS must be a whole number")
    if vals["NAT_MODE"] not in ("0", "1"):
        problems.append("NAT_MODE must be 0 or 1")
    if any("'" in v or "\n" in v for v in vals.values()):
        problems.append("values may not contain a single quote")

    print("\n" + B("Will write") + f" to {a.env}:")
    for k, v in vals.items():
        print(f"  {k:<14} {v or '(empty)'}")
    if problems:
        print("\n" + "\n".join(f"  problem: {p}" for p in problems) + "\nNothing written. Run again and correct those values.")
        return 2
    if tty and input("\nWrite these settings? [Y/n] ").strip().lower() not in ("", "y", "yes"):
        print("Nothing written.")
        return 1
    write_env(a.env, vals)
    left = [k for k, v in read_env(a.env).items() if "{{" in v]
    print(f"Written. {len(left)} setting(s) still hold placeholders" + (f" (offense only: {', '.join(left)})" if left else "") + ".")
    print("Next:  sudo -E ./lm9edem up")
    return 0


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        import tempfile
        d = tempfile.mkdtemp()
        env = os.path.join(d, "c.env")
        open(env, "w").write('VULNBOX_IP="{{VULNBOX_IP}}"              # your box\nFLAG_REGEX=\'{{FLAG_REGEX}}\'\nTEAM_ID="7"\n')
        write_env(env, {"VULNBOX_IP": "10.60.1.3", "FLAG_REGEX": "[A-Z]{3}=", "ROUND_START": "14:00"})
        txt = open(env).read()
        assert "VULNBOX_IP='10.60.1.3'              # your box" in txt and "FLAG_REGEX='[A-Z]{3}='" in txt and 'TEAM_ID="7"' in txt and "ROUND_START='14:00'" in txt, txt
        assert read_env(env)["VULNBOX_IP"] == "10.60.1.3" and read_env(env)["TEAM_ID"] == "7"
        t = parse_start("00:00"); assert t is not None and t <= time.time() and time.time() - t < 86400 + 60
        assert parse_start("13:00+04:00") is not None and parse_start("13:00 GMT+4") is not None and parse_start("1pm") is None
        assert parse_start("1767225600") == 1767225600 and parse_start("soon") is None
        assert isinstance(listening(), dict) and isinstance(box_addresses(), list)
        print("quickstart self-check: ok")
        sys.exit(0)
    sys.exit(main())
