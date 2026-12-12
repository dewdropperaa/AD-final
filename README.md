# lm9edem · Blue-team / defense operations console 4 Dewdropper

lm9edem is an offline defense console for attack-defense scenarios/competitions. It hardens your vulnbox, watches every service and every flag that leaves it, shows you how each attack worked, and helps owners patch the service code — the only defence allowed under GCC Dubai 2026 rules (see `RULES.md`).

**GCC Dubai 2026 rule compliance**: `defense/firewall.sh apply` and `defense/filter_proxy.py` are disabled on purpose (Rules §8.11 forbids iptables changes, §6.3 and §8.9 forbid sidecar WAFs). `defense/block.sh` records patch hints to `logs/patch-hints.txt`; the service owner patches the code with `defense/deploy_patch.sh`.

Offline, stdlib-only (Python 3 + bash). One tool per file, every setting a `{{PLACEHOLDER}}` in
`config.env`. Load it in every shell:

    set -a; source config.env; set +a

**Start here: [the illustrated guide](docs/GUIDE.md)** walks through every screen, terminal and web, step by step.

## Screenshots

| Web console: overview | Web console: live defense screen |
|---|---|
| ![Overview: availability per round, next step, tiles and panels](docs/img/web-01-overview.png) | ![Live: alerts, service health, watchdog, flag leaks and capture](docs/img/web-02-live.png) |
| **A stolen flag, request and response** | **Actions (opt-in buttons, fixed list)** |
| ![A connection where a flag left the box](docs/img/web-07-connection.png) | ![Actions grouped by watchers, check, protect, firewall, block](docs/img/web-22-actions.png) |
| **Shared secrets with safe rotation steps** | **Hardening: what still needs a person** |
| ![Shared secrets found in the services](docs/img/web-17-scans-secrets.png) | ![Hardening report](docs/img/web-13-hardening.png) |
| **Terminal console** | **Terminal traffic view** |
| ![The lm9edem menu with the availability strip](docs/img/term-menu.png) | ![Split view of captured connections](docs/img/term-tui-detail.png) |
| **Full hardening, run first** | **Tiled defense screen (tmux)** |
| ![Hardening progress and summary](docs/img/term-hardening.png) | ![The defense window with all watchers](docs/img/term-dashboard.png) |

All 42 screenshots, one per page and screen, are in [the guide](docs/GUIDE.md). They come from a demo game and are
regenerated with `python3 docs/screenshots/build.py`.

Read `RULES.md` (what the event forbids and how the kit stays inside it) and `PLAYBOOK.md`
(who does what, minute by minute) before the event.

## Layers

| Layer | Tool | Purpose |
|---|---|---|
| Safety net | `defense/backup.sh save` | Snapshot service dirs before touching anything |
| | `defense/deploy_patch.sh DIR PATCH PORT "RESTART"` | Backup, apply, restart, auto-rollback if the port dies |
| Run first | `sudo -E defense/harden_all.sh` | All-in-one hardening with progress and `logs/hardening-report.txt`; applies only what is safe, lists the rest as NEEDS-HUMAN |
| Host | `defense/harden.sh [--apply]` | Audit ports, users, keys, cron, SUID, secrets; lock SSH to keys |
| Containers | `defense/harden_docker.sh` | Exposed ports, privileged containers, mounts, compose files |
| Data stores | `defense/harden_db.sh` | Databases / caches reachable from the game network |
| PHP runtime | `bash defense/php-hardening.sh [--audit|--apply]` | Audit PHP version/configuration; opt-in guarded PHP/FPM hardening with backups and rollback |
| Code | `defense/code_scan.py DIR...` | Risky lines in Python, PHP, JS, Go, C, Java, Ruby: where to read first |
| Network | `defense/firewall.sh status` / `flush` only | Read-only inspect or remove leftover ADCTF chains. `apply` and `confirm` refuse per Rules §8.11. No pattern blocking, no flood limit, no default DROP. |
| Application | `defense/block.sh "<string>"` | Appends a patch hint to `logs/patch-hints.txt`. Owner then patches the service code with `deploy_patch.sh` (Rules §6.2). `filter_proxy.py` is disabled (Rules §6.3/§8.9). |
| Auto-patch proposer | `defense/auto_patch.py --loop` | Classifies every attack it sees in the pcaps into one of 11 known classes (JSON/PHP/pickle/Java deser, path traversal, SQLi, SSTI, cmd inject, SSRF, XXE, proto pollution). Writes a numbered copy-paste patch proposal per (service, class) to `logs/patch-proposals/<svc>-<class>.md` with exact vim/nano steps and rollback. Already in `./dashboard.sh defense`. Also menu `p` in `./lm9edem`. |
| Visibility | `defense/monitor.py` | UP / MUMBLE / DOWN with HTTP and custom functional checks, disk warning |
| | `defense/checker_probe.py` | Checker-style store-a-flag-read-it-back probe: catches MUMBLE and silent CORRUPT (lost stored flags) before the jury does; gates `deploy_patch.sh` |
| | `defense/flag_watch.sh` | Live alert when a flag leaves the box |
| | `defense/pcap_capture.sh` | One pcap per tick, old ones pruned |
| | `defense/pcap_search.py` | Offline: which flows leaked a flag and what the client sent |
| Offense | `offense/runner.py` | Runs your exploits against all teams each tick, with flag ids, throttled |
| | `offense/submitter.py` | Submits with batch / rate / lifetime limits, fair across exploits; `--stats`; skips exploits `farm_monitor` paused |
| | `offense/farm_monitor.py` | Watches which exploits still score (EARNING/PATCHED/DEAD); `--write` pauses the patched ones so the submit budget goes to earners |
| | `offense/attack_watch.py` | Spots a new flag-stealing attack in the captures and weaponises it; `--auto-promote` verifies it against your own box and makes it live only if it reads a flag |
| | `offense/exploits/_template*.py` | Skeletons (raw, HTTP, TCP). You write the exploit steps at the event |
| Defense console | `./lm9edem` | Operator menu for everything defensive: hardening, health, CVE and code scans, flag-theft lookup, patch hints, backups, firewall status / flush only, reports. Also `sudo -E ./lm9edem up`, `./lm9edem health`, `./lm9edem 120` |
| Practice | `lab/lab.py` | Local game on loopback: mock gameserver, toy service, scoreboard |
| Bridge | `tools/sync_pull.sh` | Pull fresh pcaps from the vulnbox to your laptop each interval (incremental, pull-only) so `attack_watch` always has the latest attacks |
| Prep | `tools/fetch_offline.sh` | Run once with internet before the event: wheels, repos, base images |

## Check the kit

    python3 tests/selftest.py     # 12 end-to-end checks on 127.x, no network

## Practice loop (see lab/README.md)

    python3 lab/lab.py --teams 4 --tick 10
    set -a; source lab/lab.env; set +a
    python3 offense/runner.py & python3 offense/submitter.py &
    curl -s 127.0.0.1:9000/scoreboard

## One-screen dashboard (tmux)

    sudo -E ./dashboard.sh defense    # on the vulnbox: alerts, health, host watchdog, flag leaks, capture, shell
    ./dashboard.sh offense            # on the farm laptop: alerts, runner, submitter, ATTACK AUTO-EXPLOIT, PCAP SYNC, per-exploit stats, shell
    ./dashboard.sh all | lab | stop   # both windows / practice against the local lab / kill everything

`./dashboard.sh offense` starts the full auto-exploit chain in two extra panes:
`tools/sync_pull.sh` pulls fresh pcaps from the vulnbox every 15 s, and
`offense/attack_watch.py --auto-promote --vulnbox $VULNBOX_IP` watches them,
auto-generates an exploit from any new flag-stealing attack it sees, verifies
it against your own box, and promotes it live for `runner.py` to fire at every
other team next tick. Both panes refuse to start (with the fix message) if
`VULNBOX_IP` is still a `{{PLACEHOLDER}}`, so a half-configured kit fails loudly.

The ALERTS pane (`tools/alerts.py`) follows every tool's log in `logs/`, colours by severity,
collapses repeats and rings on CRIT. `defense/watch_host.py` reports new listeners, outbound
connections, shell-like processes, changed identity files, changed service code, logins and
container state changes. Keys: Ctrl-b arrows move, Ctrl-b z zoom, Ctrl-b d detach; mouse works.

## Reading the dashboard

Tabs (bottom bar; `Ctrl-b n` next, `Ctrl-b p` previous, or click the name): `defense`, `offense`, `logs`
(alert history on the left, every tool's raw log on the right), plus `lab` in practice mode.

Every WARN / CRIT line in ALERTS is followed by two lines:
`why:` what it most likely is and where it comes from, `do:` the exact command to run next.

From alert to block:
1. `defense/pcap_search.py pcaps/*.pcap --flag-out --show` prints, per stolen flag: `nature:` (attack class),
   `source:`, the request the client sent, and a ready `block:` line.
2. `defense/block.sh '<string from that request>'` records a patch hint in `logs/patch-hints.txt` (no iptables / no proxy — Rules §8.11, §6.3, §8.9).
3. Owner reads the hint, patches the service code with `defense/deploy_patch.sh` (Rules §6.2), and watches the next few rounds on the scoreboard. If anything went wrong, `defense/backup.sh restore` puts the pre-patch code back without touching data.

Using a captured attack yourself: every team runs the same service, so the request you captured works
against all of them, not only its sender. Copy it into a copy of `offense/exploits/_template_http.py`,
test with `offense/runner.py --test $VULNBOX_IP --only <name>`, and the runner picks it up next tick.

## Defense console extras (`./lm9edem`)

- `g` Config: asks for each setting, shows detected open ports and compose folders, writes `config.env`.
- `m` Live status board: services, watchers, disk, backups, leaks, last alerts; refreshes every 2 s.
- `t` Scheduled jobs: installs or removes two cron entries (health every 2 min, backup every 15 min keeping the newest 40; pre-patch backups are never pruned).
- `NOTIFY_WALL=1` in the config: critical alerts are also broadcast to every logged-in terminal.
- Full hardening (`1`) now has a progress bar, a deep-audit step, PHP configuration inventory, and an offline Trivy CVE scan when its database is installed: empty passwords, passwordless sudo, extra root accounts, services running as root, debug switches, docker socket mounts, executables in temp folders, and vulnerable installed packages.
- PHP configuration is inventoried during full hardening but never changed automatically. Review [the runtime hardening snippets](defense/hardening-snippets/README.md) for PHP settings, CVE scanning, web-server/WAF configuration, runtime guards, and auditd examples. The `bash defense/php-hardening.sh --apply` mode is opt-in and performs configuration tests and graceful reloads with rollback; it does not upgrade packages.

## Traffic review in the browser (`./lm9edem` → `w`, or `python3 defense/traffic_ui.py`)

Loopback only, random token per run, closes on Ctrl-C or after 30 idle minutes. From a laptop:
`ssh -L 8765:127.0.0.1:8765 root@<vulnbox>`, then open the printed URL (teammates on the same tunnel can share flow links).
Flow list with filters (port, attack class, tag, flag went out, regex), timeline plot, flow view with decoded
gzip/chunked bodies, compare two flows, your own tags, Suricata alerts when `eve.json` exists, live reading of the
capture file still being written.

## Traffic review in the terminal (`./lm9edem` → `v`, or `python3 defense/traffic_tui.py`)

Same data and features as the browser view, with no port opened. Tabs: Connections, Detail, Network map, Timeline, Help
(side by side from 100 columns, one tab at a time below that). Filters combine (flag sent, service, attack type, tag, text)
and the combination is labelled. `m` tags a connection (shared with the browser view), `x` switches plain text and hex,
`d` compares with a normal connection. Mouse: click a row or a tab, wheel scrolls.
Name hosts on the map with `defense/hosts.txt` (`<ip> <name>` per line). Check: `python3 tests/tui_check.py`.

## Web console (`./lm9edem` → `w`, or `python3 defense/traffic_ui.py`)

A read-only browser view of the whole defense console. Top bar: Overview, Alerts, Traffic, Hardening, Scans, Setup,
How to read this. It shows state and the exact command to run; it never runs anything itself (flow tags are the only thing it writes).
Page modules: `defense/web_alerts.py`, `web_hardening.py`, `web_scans.py`, `web_setup.py` (each has its own self-check:
`python3 defense/web_alerts.py`). Loopback only, random token per run, closes on Ctrl-C or after 30 idle minutes.

### Web console actions (opt-in)

`./lm9edem` → `w` asks whether to allow action buttons; directly: `python3 defense/traffic_ui.py --actions`.
Without it the console is read-only. With it, an Actions section and buttons on each page run a fixed list of the kit's
own defense scripts (health, backup, code scan, CVE scan, full hardening, record a patch hint,
undo). Risky ones show what they will do and ask to confirm; every run is recorded in `logs/web-actions.log`.
Root actions need the console started as root (`sudo -E ./lm9edem`). Traffic also has Timeline and Suricata alerts tabs.

### Overview scoreboard

The top of the web Overview shows each service's availability round by round for the last 30 rounds (green answering,
amber answering but failing checks, red not answering, dark = no data), built from the service monitor's history in
`logs/monitor.log`, with the live state for the round in progress. Keep `monitor.py` running for it to fill in.

### The waving flag

`python3 tools/ascii_flag.py` plays a procedural, text-mode Moroccan flag (half-block pixels, 24-bit colour) for 3 s;
`--loop` until Ctrl-C, `--size 70x24` for a bigger one. The web console shows it, CSS-only, on "How to read this" and on
the Overview when nothing needs you.

### Startup portrait

`lm9edem` opens with a braille portrait (blinking eyes, shimmering violet-to-pink hair) for 3 s when its menu starts; any
key skips it, `LM9EDEM_INTRO=0` disables it, `./lm9edem portrait` plays it until a key. Renderer `tools/portrait.py`, art
in `tools/portrait.json` (rebuild from the browser version with `tools/portrait.py --import ascii-portrait.js`). 24-bit
colour when `COLORTERM` is truecolor/24bit, else the nearest 256 colours; `NO_COLOR` respected; needs an 84x36 terminal.

## The opening (GCC final: credentials at 11:00, play at 13:00 Dubai time; see PLAYBOOK.md)

    tools/deploy.sh root@<vulnbox>            # laptop: preflight, copy the kit, pull the service source to ./service-src/
    ssh root@<vulnbox>; passwd                # rotate the shared root password first
    cd ad-ctf-kit && sudo -E ./lm9edem quickstart   # detects address, ports, service folders; asks flag format, gameserver, game start
    sudo -E ./lm9edem up                      # backup, hardening (incl. shared secrets), watchers, defense screen

- `quickstart` (also menu `g`; the old field-by-field editor is `G`) writes `config.env` and keeps its comments.
- `ROUND_START` (game start with its time zone, e.g. `13:00+04:00`) puts the availability scoreboard on the game's real
  round boundaries and shows the current round number; without it rounds are counted back from now. Always give the
  zone: the vulnbox clock is often UTC.
- Web console **Live** section: the terminal defense screen in the browser (alerts, service health, host watchdog, flag
  leaks, capture), refreshed every 3 s; with actions on, it can start and stop the watchers. There is deliberately no
  command shell in the web console.

## Shared secrets

`python3 defense/secrets_check.py` finds secret keys and default passwords baked into the services (Flask/Django keys,
JWT and session secrets, Laravel APP_KEY, database and admin passwords, private keys). They are identical on every
team's box, so anyone can forge sessions with them. Values are always masked; each finding has safe rotation steps
(database passwords: change them inside the database first). It never changes anything. Also: menu `k`, step 9 of the
full hardening, web console Scans > Shared secrets, and the Overview's next step when weak ones exist.

## Deploy

`tools/deploy.sh root@<vulnbox>` checks the box has python3 ≥ 3.8, tcpdump, tmux, iptables or nft, docker compose, ss
and sudo (and prints the install line for anything missing), copies the kit (an existing config.env on the box is kept),
and pulls the service source to `./service-src/`. `--dry-run` shows every command; `--local` runs the checks here.

## Flags live in the data: never roll data back

The checker marks a service **CORRUPT** when old flags are lost, and that costs points like DOWN. So `deploy_patch.sh`
undoes a failed patch by reversing only the files it changed, `backup.sh restore` puts back code and keeps data
(`--full` for everything, last resort), and `deploy_patch.sh` refuses restart commands that delete Docker volumes and
warns when a restart recreates containers (data not in a volume is lost).
