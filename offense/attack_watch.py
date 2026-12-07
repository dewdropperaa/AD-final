#!/usr/bin/env python3
"""
attack_watch.py  --  watch captures for NEW attack shapes and suggest weaponising them.

WHAT IT DOES (hands-off detection, human stays in control of the trigger)
-------------------------------------------------------------------------
It keeps re-reading your capture files. The moment it sees a NEW kind of attack that stole a
flag (an attack "shape" it has not seen before), it:

  1. generates a ready-to-run exploit for it (via exploit_from_capture.py),
  2. saves it to a STAGING folder (offense/exploits_staged/) -- NOT the live folder, so nothing
     is thrown automatically,
  3. prints a WARN alert with the exact next command to test and then go live.

So you never watch pcaps by hand. When a team attacks you, within seconds you get:
   "NEW attack on :8080 -> here is the exploit, test it with this one line."
You run the one test command; if it prints flags, you move the file to make it live for all teams.

TWO MODES
---------
  default (human gate)   STAGE + SUGGEST. It stages the exploit and prints the one command to
                         test it and the one to make it live. A human stays in the loop.

  --auto-promote         CLOSE THE LOOP. After staging, it immediately VERIFIES the exploit by
                         running it against YOUR OWN box (via runner.py --test). Only if it
                         actually reads a flag back does it copy the exploit into the live folder,
                         where runner.py throws it at ALL teams next tick. If it reads nothing, it
                         does NOT promote -- it falls back to the suggest-and-wait alert.

Why --auto-promote is safe to automate: the self-test proves the exploit works AND that it only
reads a flag (the generated code never writes) BEFORE it ever touches another team -- exactly what
RULES.md requires. A generated exploit that does not verify never goes live, so a bad one costs
nothing. It needs --vulnbox set to your own box's IP (that is what it tests against).

USAGE
-----
  python3 offense/attack_watch.py                 # loop, STAGE + SUGGEST (human promotes)
  python3 offense/attack_watch.py --auto-promote --vulnbox 10.0.0.1   # verify vs own box, auto-go-live
  python3 offense/attack_watch.py --once          # one pass (for testing)
  python3 offense/attack_watch.py --pcaps 'pcaps/*.pcap' --interval 10
  python3 offense/attack_watch.py --selftest      # offline: promote/parse logic

  Needs FLAG_REGEX set (source config.env) to know what a flag looks like. Until you fill that
  in from the rulebook, it idles and reminds you once.
  To generalise the flag-id across teams, it also reads the runner's offense/flag_ids.json if present.
"""

import argparse
import glob
import hashlib
import os
import re
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)                                   # exploit_from_capture.py (same dir)
sys.path.insert(0, os.path.join(HERE, os.pardir, "defense"))  # pcap_search.py
try:
    import pcap_search
    import exploit_from_capture as efc
except Exception as e:  # pragma: no cover
    sys.exit(f"could not import helpers (exploit_from_capture / pcap_search): {e}")


def shape_key(method, path, port, headers, flag_values):
    """A stable fingerprint of an attack: method + path (flag-ids blanked) + port + auth headers."""
    p = path
    for val in flag_values:
        if val in p:
            p = p.replace(val, "<id>")
    auth = tuple(sorted(k.lower() for k in headers if k.lower() in efc.AUTH_HEADERS))
    return (method, p, port, auth)


def short_id(key):
    return hashlib.sha1(repr(key).encode()).hexdigest()[:6]


def load_seen(path):
    try:
        return set(line.strip() for line in open(path) if line.strip())
    except OSError:
        return set()


def save_seen(path, seen):
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "w") as f:
            f.write("\n".join(sorted(seen)) + "\n")
    except OSError:
        pass


def alert(log_path, lines):
    """Print (bell on the WARN line) and append to the log, kit-style WARN + why/do."""
    stamp = time.strftime("%H:%M:%S")
    for i, ln in enumerate(lines):
        out = f"{stamp} {ln}" if i == 0 else f"         {ln}"
        print(("\a" if i == 0 else "") + out, flush=True)
    try:
        os.makedirs(os.path.dirname(log_path) or ".", exist_ok=True)
        with open(log_path, "a") as f:
            f.write("\n".join((f"{stamp} {lines[0]}", *("         " + l for l in lines[1:]))) + "\n")
    except OSError:
        pass


def parse_flag_count(text):
    """Largest 'N flags' count in runner.py --test output ('... vs <host>: N flags, error=...')."""
    return max([int(m.group(1)) for m in re.finditer(r":\s*(\d+)\s+flags\b", text)] or [0])


def verify_against_own_box(basename, staging, vulnbox, flag_regex, teams, flag_ids_url, timeout):
    """Run the staged exploit against OUR OWN box via runner.py --test (stores nothing).
    Return (flag_count, combined_output). flag_count > 0 means the exploit works and only read."""
    runner = os.path.join(HERE, "runner.py")
    cmd = [sys.executable, runner, "--test", str(vulnbox), "--exploits", staging,
           "--only", basename, "--regex", flag_regex]
    if teams:
        cmd += ["--teams", teams]
    if flag_ids_url:
        cmd += ["--flag-ids-url", flag_ids_url]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           cwd=os.path.join(HERE, os.pardir))
    except subprocess.TimeoutExpired:
        return 0, "verify timed out"
    except OSError as e:
        return 0, f"verify could not run: {e}"
    return parse_flag_count(p.stdout), (p.stdout + p.stderr)


def promote(staged, live_dir):
    """Copy a staged exploit into the live folder so runner.py will throw it. Return the dest path."""
    os.makedirs(live_dir, exist_ok=True)
    dest = os.path.join(live_dir, os.path.basename(staged))
    shutil.copy2(staged, dest)
    try:
        os.chmod(dest, 0o755)
    except OSError:
        pass
    return dest


def selftest():
    import tempfile
    tmp = tempfile.mkdtemp(prefix="attackwatch-")
    checks = []
    # parse_flag_count reads runner --test output
    out = ("--- auto_8000_ab12.py vs 127.0.1.2: 3 flags, error=None\n"
           "FLAG0000000000000000000000000000=\n")
    checks.append(("parse flag count = 3", parse_flag_count(out) == 3))
    checks.append(("parse flag count 0 when none", parse_flag_count("vs host: 0 flags, error=x") == 0))
    checks.append(("parse flag count 0 on junk", parse_flag_count("no counts here") == 0))
    # promote copies a staged file into a (new) live dir
    staged = os.path.join(tmp, "auto_8000_ab12.py")
    with open(staged, "w") as fh:
        fh.write("#!/usr/bin/env python3\nprint('x')\n")
    live = os.path.join(tmp, "live")
    dest = promote(staged, live)
    checks.append(("promote creates live dir + file", os.path.isfile(dest) and os.path.dirname(dest) == live))
    checks.append(("promote keeps the staged copy", os.path.isfile(staged)))
    checks.append(("promoted content matches", open(dest).read() == open(staged).read()))
    ok = True
    for name, passed in checks:
        print(f"{'ok ' if passed else 'FAIL'} {name}")
        ok = ok and passed
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser()
    if "--selftest" in sys.argv:
        raise SystemExit(selftest())
    ap.add_argument("--pcaps", default=os.path.join(os.environ.get("PCAP_DIR", "pcaps"), "*.pcap"))
    ap.add_argument("--flag-regex", default=os.environ.get("FLAG_REGEX", ""))
    ap.add_argument("--flag-ids", default=os.path.join(HERE, "flag_ids.json"))
    ap.add_argument("--staging", default=os.path.join(HERE, "exploits_staged"))
    ap.add_argument("--live", default=os.environ.get("EXPLOITS_DIR", os.path.join(HERE, "exploits")))
    ap.add_argument("--state", default=os.path.join(os.environ.get("LOG_DIR", "logs"), "attack_watch.seen"))
    ap.add_argument("--log", default=os.path.join(os.environ.get("LOG_DIR", "logs"), "attack_watch.log"))
    ap.add_argument("--vulnbox", default=os.environ.get("VULNBOX_IP", "<our-box-ip>"))
    ap.add_argument("--auto-promote", action="store_true",
                    help="verify each new exploit against --vulnbox and, if it reads a flag, make it live")
    ap.add_argument("--teams", default=os.environ.get("TEAMS_FILE", ""))
    ap.add_argument("--flag-ids-url", default=os.environ.get("FLAG_IDS_URL", ""))
    ap.add_argument("--verify-timeout", type=float, default=20)
    ap.add_argument("--interval", type=float, default=10)
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if "{{" in str(args.vulnbox):
        args.vulnbox = "<our-box-ip>"
    can_verify = args.auto_promote and not str(args.vulnbox).startswith("<")
    if args.auto_promote and not can_verify:
        print("attack_watch: --auto-promote needs --vulnbox set to your own box IP; "
              "falling back to stage-and-suggest.", flush=True)

    reminded = False
    seen = load_seen(args.state)

    def have_flag_regex():
        return args.flag_regex and "{{" not in args.flag_regex

    while True:
        if not have_flag_regex():
            if not reminded:
                print("attack_watch: FLAG_REGEX is not set yet -- idling. Fill it in config.env from the "
                      "rulebook (the flag format), then this starts spotting attacks.", flush=True)
                reminded = True
            if args.once:
                return
            time.sleep(args.interval)
            args.flag_regex = os.environ.get("FLAG_REGEX", args.flag_regex)  # pick it up if exported later
            continue

        flag_re = re.compile(args.flag_regex.encode())
        paths = glob.glob(args.pcaps)
        flag_values = []
        if os.path.exists(args.flag_ids):
            try:
                import json
                flag_values = efc.flatten_values(json.load(open(args.flag_ids)))
            except (OSError, ValueError):
                pass

        if paths:
            flows = pcap_search.load(paths, flag_re)
            for f in flows:
                if not f["leaked"]:
                    continue
                parsed = efc.parse_http_request(f["c2s"])
                if not parsed:
                    continue
                method, path, headers, body = parsed
                key = shape_key(method, path, f["sport"], headers, flag_values)
                sid = short_id(key)
                if sid in seen:
                    continue
                seen.add(sid)
                save_seen(args.state, seen)

                # generate the exploit into STAGING (not live -> nothing throws yet)
                basename = f"auto_{f['sport']}_{sid}"
                os.makedirs(args.staging, exist_ok=True)
                token_source = efc.find_token_source(flows, f["sport"])
                code = efc.build_exploit(method, path, headers, body, f["sport"],
                                         basename, token_source, flag_values)
                staged = os.path.join(args.staging, basename + ".py")
                with open(staged, "w") as fh:
                    fh.write(code)
                os.chmod(staged, 0o755)

                test_cmd = (f"python3 offense/runner.py --test {args.vulnbox} "
                            f"--exploits {args.staging} --only {basename}")
                live_cmd = f"mv {staged} {args.live}/"
                head = f"WARN attack_watch: NEW attack on :{f['sport']} -> {method} {path[:48]} (flag stolen)"

                if can_verify:
                    n, _out = verify_against_own_box(basename, args.staging, args.vulnbox, args.flag_regex,
                                                     args.teams, args.flag_ids_url, args.verify_timeout)
                    if n > 0:
                        dest = promote(staged, args.live)
                        alert(args.log, [
                            head,
                            f"auto-verify: read {n} flag(s) from our own box ({args.vulnbox}) -> PROMOTED LIVE",
                            f"live: {dest}  (runner.py throws it at ALL teams next tick)",
                            "do:  patch this bug on our box now; farm_monitor tells you when others patch it",
                        ])
                    else:
                        alert(args.log, [
                            head,
                            f"auto-verify read 0 flags from our own box ({args.vulnbox}): NOT promoted -- check by hand",
                            f"do:  {test_cmd}",
                            f"     if it prints flags, go live for ALL teams:  {live_cmd}",
                        ])
                else:
                    alert(args.log, [
                        head,
                        "why: a team found a bug you have not weaponised; the same service runs on every team",
                        f"do:  {test_cmd}",
                        f"     if it prints flags, go live for ALL teams:  {live_cmd}",
                    ])

        if args.once:
            return
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
