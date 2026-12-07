# lm9edem user guide

lm9edem is the defense console of this kit. It runs on your team's vulnbox and puts everything defensive in one
place: hardening, health checks, watchers that raise alerts, traffic review, code, CVE and secret scans, blocking,
backups and the firewall. It has a terminal menu (`./lm9edem`) and an optional web console in your browser.

The kit also contains an exploit farm in `offense/` (runner and submitter). This guide does not cover it.

What lm9edem never does:

- It has no web shell. The web console cannot run a command you type; at most it runs a fixed list of the
  kit's own defense scripts.
- The web console is read-only unless you start it with action buttons switched on. Even then, risky
  buttons ask you to confirm first, and every run is written to `logs/web-actions.log`.
- Nothing leaves the machine. Everything works offline, and the web console listens on `127.0.0.1` only, never
  on the game network. You reach it through an SSH tunnel.
- It never blocks a team by IP address. Blocking is always by content, because under NAT every team and the
  checker share one address.

About the screenshots: they come from a demo game. Our box is `127.0.1.1` and a second team attacks it. Port
`8000` (a notes service) is up and port `8080` (a shop) is down on purpose. The shop holds weak demo secrets, and
the CVE report is sample data in the scanner's format. You can regenerate every image with
`python3 docs/screenshots/build.py` (needs docker and chromium).

## Contents

- [Game day: the opening](#game-day-the-opening)
  - [Step 1: deploy the kit](#step-1-deploy-the-kit)
  - [Step 2: change the root password](#step-2-change-the-root-password)
  - [Step 3: fill in the config](#step-3-fill-in-the-config)
  - [Step 4: harden and start the watchers](#step-4-harden-and-start-the-watchers)
- [The terminal console](#the-terminal-console)
  - [Startup portrait](#startup-portrait)
  - [Main menu](#main-menu)
  - [Live status board](#live-status-board)
  - [Health check](#health-check)
  - [Full hardening](#full-hardening)
  - [Shared secrets](#shared-secrets)
  - [Risky lines in service code](#risky-lines-in-service-code)
  - [Who took a flag, and how](#who-took-a-flag-and-how)
  - [Traffic review in the terminal](#traffic-review-in-the-terminal)
- [The web console](#the-web-console)
  - [Opening the web console](#opening-the-web-console)
  - [Overview](#overview)
  - [Live](#live)
  - [Alerts](#alerts)
  - [Traffic](#traffic)
  - [Hardening](#hardening)
  - [Scans](#scans)
  - [Setup](#setup)
  - [Actions](#actions)
  - [Help](#help)
  - [Phone layout](#phone-layout)
- [Troubleshooting](#troubleshooting)

## Game day: the opening

At the GCC final, credentials arrive and the network opens at 11:00 and play starts at 13:00 (Dubai time), so there
are two hours to set up, harden and read the code before anyone attacks. [PLAYBOOK.md](../PLAYBOOK.md) has the full
timeline and roles. The setup itself takes four commands; run them in this order as soon as you get access to the
vulnbox.

```
tools/deploy.sh root@<vulnbox>                     # on your laptop
ssh root@<vulnbox>; passwd                         # on the box: rotate the shared root password
cd ad-ctf-kit && sudo -E ./lm9edem quickstart      # fill in config.env
sudo -E ./lm9edem up                               # backup, hardening, watchers, defense screen
```

### Step 1: deploy the kit

`tools/deploy.sh` checks that the box has what the kit needs, copies the kit to `~/ad-ctf-kit` on the box (an
existing `config.env` there is kept) and pulls the service source back to `./service-src/` on your laptop. It
installs nothing and uses no internet.

![Preflight output: one line per tool with a green OK or an amber MISSING, and a suggested install line at the end](img/term-deploy-preflight.png)

1. On your laptop, in the kit folder, run `tools/deploy.sh root@<vulnbox>`. Add `--port N` or `--key FILE` if
   your SSH access needs them. Use `--dry-run` to see every command first.
2. Read the preflight list. Green `OK` means the tool is there. Amber `MISSING` explains what you lose without
   it; most of them still leave the kit usable. Red `MISSING` (for example no Python 3.8 or newer) means the kit
   cannot run.
3. The last line is an install command for the missing tools. It is not run for you; use it only if the box
   has a package mirror.
4. To run only the checks on the machine you are on, use `tools/deploy.sh --local` (that is what the screenshot
   shows).

### Step 2: change the root password

Every team often gets the same starting password. Change it before anything else.

1. `ssh root@<vulnbox>`
2. Run `passwd` and set a new password. Share it with your team only.

### Step 3: fill in the config

Quickstart reads the machine (address, listening ports, service folders, default gateway), asks only for what it
cannot see, shows the result and writes `config.env`. Comments in the file are kept.

![Quickstart output: detected addresses, gateway, open ports and folders, then the list of settings it will write](img/term-quickstart.png)

1. Run `cd ad-ctf-kit && sudo -E ./lm9edem quickstart`.
2. Check the detected values. Remove any port that is not a scored service (for example a port you opened
   yourself).
3. Answer the questions: gameserver address, flag format (regex), round length in seconds, game start time
   with its time zone (`13:00+04:00` for 13:00 Dubai time; the box's clock is often UTC), which lines the scoreboard up with the real rounds, and NAT mode (`1` if all game traffic arrives from
   one router address). Press Enter to keep the value in brackets.
4. Confirm with Enter at "Write these settings?". The last line tells you the next command.
5. Read the "Written." line. Settings it names as still holding placeholders (`TEAM_ID`, the `SUBMIT_...`
   settings, `FLAG_IDS_URL`) are only used by the exploit farm; the defense side starts without them. `ADMIN_IPS`
   is worth setting: while it is empty, SSH stays open to every address.
6. You can run it again any time from the menu with `g`.

### Step 4: harden and start the watchers

`sudo -E ./lm9edem up` takes a backup, runs the full hardening (with a progress bar and a report), then opens the
defense screen, which starts every watcher (a watcher that is already running is followed, not started twice).
It refuses to start until the five defense settings are filled in (box address, gameserver, service ports,
service folders, flag format) and names any that are missing. Without root it skips the hardening and only takes
a backup.

![Full hardening: ten numbered steps with progress bars, each result marked DONE, SKIPPED or NEEDS-HUMAN, and a summary](img/term-hardening.png)

1. Run `sudo -E ./lm9edem up` and watch the ten steps. What each status means is explained in
   [Full hardening](#full-hardening).
2. Note the `NEEDS-HUMAN` lines. Each comes with the exact command to run when you have a moment. They are all
   in `logs/hardening-report.txt` (menu `r`).
3. After a few seconds the defense screen opens:

![The defense screen in tmux: a large ALERTS pane on the left, and on the right panes for the shell, traffic capture, flag leaks, the lm9edem health loop, the host watchdog and service health](img/term-dashboard.png)

4. Read the big **ALERTS** pane on the left. It collects every tool's warnings, coloured by severity: red
   background for `CRIT`, amber for `WARN`, green for `OK`, grey for `INFO`. Every warning is followed by a
   `why:` line (what it most likely is) and a `do:` line (the exact command to run next).
5. The other panes are the raw watchers: **service health** (UP / MUMBLE / DOWN per port), **host watchdog** (new
   listeners, outbound connections, changed files), **flag leaks (live)**, **traffic capture**, **lm9edem
   (120s)** (the health check every 120 seconds) and a **shell** with the most used commands printed.
6. Move around with `Ctrl-b` then an arrow key, or click a pane. `Ctrl-b z` zooms a pane and back. `Ctrl-b n` /
   `Ctrl-b p` switch to the next / previous tab; the `logs` tab has the alert history and every tool's raw log.
7. `Ctrl-b d` detaches: everything keeps running. Reattach with `sudo -E ./dashboard.sh defense`.
8. A pane that shows `needs root: start the dashboard with sudo -E ./dashboard.sh defense` was started without
   root. See [Troubleshooting](#troubleshooting).

## The terminal console

Start it with `./lm9edem` (or `sudo -E ./lm9edem`, so root steps do not ask for a password each time). Every menu
entry runs a script that already exists in `defense/` or `tools/`.

Command-line shortcuts:

| Command | What it does |
|---|---|
| `./lm9edem` | The operator menu |
| `sudo -E ./lm9edem quickstart` | Fill in `config.env` |
| `sudo -E ./lm9edem up` | Full hardening, then the defense screen |
| `./lm9edem health` | Health check once (exit code 1 if anything fails) |
| `./lm9edem 120` | Health check every 120 seconds; failures go to the ALERTS pane |
| `./lm9edem portrait` | The startup portrait, until a key is pressed |

### Startup portrait

When the menu starts, it shows an animated portrait for 3 seconds (blinking eyes, shimmering hair). It needs a
terminal of at least 84 x 36 characters.

![Braille-dot portrait of a face with glasses and violet-to-pink hair](img/term-portrait.png)

1. Press any key to skip it.
2. To turn it off, start the menu with `LM9EDEM_INTRO=0 ./lm9edem`.
3. To watch it until you press a key, run `./lm9edem portrait`.

### Main menu

The menu is the home screen. The top shows the state of the box, the availability strip and one recommended next
step; below are the entries, grouped by job.

![The main menu: status line, availability strip for ports 8000 and 8080, the NEXT line, and the menu entries in four groups](img/term-menu.png)

1. Read the status line: box address, services up out of total, number of backups, number of critical alerts in
   the log. If you are not root it adds "(not root: root steps will ask sudo)".
2. Read the **availability strip**. Each service port has one lane showing the last 30 rounds, newest on the
   right. Each round is one glyph:
   - green `█` answering
   - amber `▒` answering but failing checks
   - red `×` not answering
   - dim `·` no data (the service monitor was not running)

   After the lane comes the live state right now (`up` or a red `DOWN`) and the share of rounds with data in
   which the service answered. When the game start time is set, the header also shows the current round number.
3. Read the **NEXT** line. It names one key to press, most urgent first: a service is down (`2`), the config is
   not filled in (`g`), hardening has not run (`1`), the watchers are not running (`3`), otherwise "all set"
   (`m`).
4. Type a key and press Enter:

| Key | What it does |
|---|---|
| `1` | Full hardening, with progress bar and report (root) |
| `2` | Health check: PASS or FAIL per item, with a fix for each failure |
| `3` | Open the defense screen (starts all watchers) |
| `4` | Scan installed software for known CVEs, offline (root); read the result with `c` |
| `5` | List risky lines in the service code, then open the list |
| `u` | Update the CVE database. Needs internet, so do it before the event |
| `k` | Shared secrets: find them and show how to rotate each one |
| `6` | Who took a flag, and how (searches the captures) |
| `7` | Block an attack by its content: shows the current rules and asks for a string; type `undo` to remove the last rule, or press Enter to cancel |
| `8` | Save a backup of every service folder, list all backups and print the restore command |
| `9` | Firewall status, then `a` apply, `c` confirm (keep), `f` flush (remove). Applied rules remove themselves after 60 seconds unless you confirm |
| `w` | Web console (see [The web console](#the-web-console)) |
| `v` | Traffic review in this terminal (opens no port) |
| `r` | Hardening report |
| `c` | CVE report |
| `s` | Code scan list |
| `a` | Alert history |
| `g` | Quickstart: detect and fill in the config |
| `G` | The older field-by-field config editor (not listed in the menu) |
| `m` | Live status board |
| `t` | Scheduled jobs: install or remove a health check every 2 minutes and a backup every 15 minutes (keeping the newest 40) |
| `q` | Quit |

Reports (`r`, `c`, `s`, `a`, and the lists from `5`, `6`, `k`) open in a pager: scroll with the arrow keys, press
`q` to return. Other entries end with "[enter] back to menu".

### Live status board

Menu `m` opens a board that refreshes every 2 seconds. Keep it open on a spare screen once everything is set up.

![The live status board: services up or down, the five watchers, the availability strip, disk, backups, leaks and the newest alerts](img/term-live-board.png)

1. Press `m` and Enter.
2. **SERVICES**: each port as green `UP` or a red `DOWN` with "<- losing SLA".
3. **WATCHERS**: service monitor, host watchdog, flag-leak watcher, traffic capture and alert feed, each
   `● running` (green) or `○ stopped` (amber).
4. The availability strip (same as on the menu), then **DISK** use as a bar, the number of **BACKUPS**, and
   **LEAKS** (flag leaks among the last 200 alerts).
5. **LAST ALERTS**: the 8 newest critical (red `CRIT`) and warning (amber `WARN`) lines.
6. Press any key to go back to the menu.

### Health check

Menu `2` (or `./lm9edem health`) checks the config, every service port, the backups, the four watchers, disk use
and recent critical alerts. Run it whenever something looks wrong.

![Health check output: PASS lines in green, FAIL lines in red, each FAIL followed by a fix line](img/term-health.png)

1. Press `2` and Enter.
2. Green `PASS` needs nothing. Red `FAIL` is followed by `fix:` with what to do, for example "restart it; if a
   patch broke it: menu 8 (backups), then restore".
3. Failures are also written to `logs/lm9edem.log`, so they show up in the ALERTS pane.
4. For a repeating check, run `./lm9edem 120` (every 120 seconds). The defense screen already runs this in its
   "lm9edem (120s)" pane.

### Full hardening

Menu `1` (or `sudo -E ./lm9edem up`) runs ten steps: backup, audits, a deep audit, kernel settings, SSH, exposed
ports, file permissions, firewall, shared secrets and a code review list. It applies only what cannot break a
service or lock you out, and lists everything else for a person. Run it once at the start, and again after big
changes.

![Full hardening: ten numbered steps with progress bars, each result marked DONE, SKIPPED or NEEDS-HUMAN, and a summary](img/term-hardening.png)

1. Press `1` and Enter (it asks for sudo if you are not root).
2. Read each step's result:
   - green `DONE`: applied or checked, nothing to do
   - grey `SKIPPED`: not possible on this machine (for example no docker, or a kernel setting that cannot be
     changed here)
   - amber `NEEDS-HUMAN`: needs a decision; the `->` line below it is the command to run
3. Read the summary: counts, whether the services were up before and after, and where the full report is.
4. If a service was already down, the firewall step is not applied. Bring the service up first, then use menu
   `9`.
5. Read the report later with menu `r`, or in the web console under Hardening.

### Shared secrets

Every team runs an identical copy of the box, so a secret key or default password baked into a service is the
same on every other team's box. Anyone who reads the code can forge your sessions and tokens with it. Menu `k`
finds them and gives safe rotation steps. It never changes anything.

![Shared secrets report: findings for the shop service tagged WEAK and SHARED, with masked values, risk notes and numbered rotation steps](img/term-secrets.png)

1. Press `k` and Enter. The report opens in the pager (it is also saved as `logs/secrets-report.txt`).
2. Each finding shows its tags (`WEAK` = a well-known default value; `SHARED x2` = the same value in two places),
   the kind and variable name, the value masked to its first characters and length, and the file and line.
3. Read the `risk` line first. It tells you whether rotating is safe (a Flask key: logs everyone out once) or
   delicate (a database password must be changed inside the database and in every config at the same time, or
   the service goes down).
4. The `new` line is a fresh random value you can use. Follow the numbered steps in order, then watch one round.
   If the service goes down, put the old value back everywhere at once and restart.

### Risky lines in service code

Menu `5` lists lines in the service code that are worth reading first when you look for the bug to patch. These
are candidates, not proof.

![Code scan output: a HIGH finding (command built from input) and a MED finding (path from input) in the shop app, with the code line under each](img/term-codescan.png)

1. Press `5` and Enter. The list is saved as `logs/code_scan.txt` and opens in the pager.
2. Each hit is `[HIGH]`, `[MED]` or `[LOW]`, then file and line, then what to check, then the code itself.
3. Start with the `HIGH` lines. Split the files between the people who own each service.
4. Patch with `defense/deploy_patch.sh`, which backs up first and rolls back if the port dies.

### Who took a flag, and how

Menu `6` searches the captured traffic for connections in which your service sent a flag out, and shows what the
client sent. Use it as soon as the ALERTS pane reports a leak.

![pcap search output: one block per connection with a flag sent out, showing time, client, port, byte counts, the guessed attack type, the source and the request](img/term-pcap-search.png)

1. Press `6` and Enter. (If there are no captures yet, start the defense screen with `3` as root first.)
2. Each block starts with the time, the client address and port, the service port, bytes in and out, and
   `FLAG-OUT`.
3. `nature:` is the attack type when the request matches a known pattern. "no known signature" usually means a
   logic or access-control bug: compare it with a normal request.
4. `source:` is the client address. If every client has the same address, traffic is NATed and the address means
   nothing.
5. The lines starting with `>` are the request the client sent.
6. Pick a string from that request which the checker never sends, and block it: menu `7`, type the string (at
   least 6 characters), press Enter. As root this re-applies the firewall, which removes itself after 60
   seconds: check that SSH and the services still work, then menu `9` and `c` to keep it.
7. Watch the scoreboard for one round. If your service status drops, menu `7` and type `undo`. Then write the
   real patch: blocking only buys time.

### Traffic review in the terminal

Menu `v` (or `python3 defense/traffic_tui.py`) is a full-screen view of your captures: the connection list on the
left, the selected connection on the right. It opens no network port. It refreshes by itself every 5 seconds. From
100 columns wide the panes sit side by side; below that they become tabs.

Keys (also on the bottom line and in tab 5, Help):

| Key | What it does |
|---|---|
| Up / Down or `j` / `k` | Move in the list |
| PgUp / PgDn | Page |
| Tab | Switch between the list and the right pane |
| `1` to `5` | Tabs: Connections, Detail, Network map, Timeline, Help (`n` = map, `?` = help) |
| `f` | Filter: only connections where a flag was sent out |
| `p` | Filter: next service port |
| `a` | Filter: next attack type |
| `t` | Filter: next tag |
| `/` | Filter: search text |
| `c` | Clear all filters |
| `m` | Tag the selected connection (shared with the web console); empty removes all tags |
| `x` | Plain text or hex |
| `d` | Compare with the nearest normal connection |
| `r` | Reload now |
| `Ctrl-L` | Repaint the screen |
| `q` | Quit |

The mouse works too: click a row or a tab, scroll with the wheel. Filters combine: a connection must match all
active ones, and the yellow `filters:` line names the combination.

#### Detail

The default right pane: everything about one connection, and the block command.

![Terminal traffic view filtered to flags sent out: red rows on the left, and on the right the selected connection with FLAG SENT OUT, the request, the response with the flag in red, and the block command](img/term-tui-detail.png)

1. Press `f` to see only connections where a flag was sent out.
2. Move through the list. Red rows (marked `!`) sent a flag out; yellow rows match a known attack pattern; the
   highlighted row is the selected one.
3. On the right, read the verdict line (`[!] FLAG SENT OUT` in red, or `[ ] no flag left`), the attack type, your
   tags, then the request and the response. A line holding a flag is shown in red.
4. Press `d` to compare with the nearest normal connection: lines marked `ONLY HERE` exist only in this request.
   Pick a string from them to block. Press `d` again to go back.
5. Press `m` to tag the connection (for example `svc1-sqli`) so teammates see it in the web console too.
6. Use the command under `-- BLOCK` to block by content.

#### Filters

Filters narrow the list to one kind of traffic. This example shows one attack type across every connection.

![Terminal traffic view filtered to the attack type Path traversal: three yellow rows, the selected one showing a GET request for ../../etc/passwd and a 404 response](img/term-tui-filters.png)

1. Press `c` to clear the filters, then `a` to step through the attack types seen in the captures. Each press
   picks the next type; after the last one the filter turns off.
2. The `filters:` line shows what is active, and after `=>` what the combination means (here "Path traversal
   attempts (not all succeeded)").
3. Add `f` to see only the attempts of that type that actually got a flag. Combine with `p` for one service.

#### Hex view

Press `x` to switch the right pane between plain text and hex, for binary protocols or hidden bytes.

![Terminal traffic view in hex mode: request and response shown as offset, hex bytes and printable characters](img/term-tui-hex.png)

1. Select a connection and press `x`.
2. Each line shows the offset, 16 bytes in hex, and the same bytes as text. Bytes that are not printable are
   shown as `.` (captured bytes are never sent raw to your terminal).
3. Press `x` again for plain text.

#### Network map

Tab `3` (or `n`) shows who reached which service.

![Terminal network map: one block per service port with the client addresses, connection counts, flags received and attack types seen](img/term-tui-map.png)

1. Press `3`.
2. Each service port lists its client addresses with the number of connections, the flags they received and the
   attack types seen. Red = that address received a flag; yellow = it sent a known attack pattern.
3. The checker reads flags too, so a red line is only an attacker if it is not the gameserver. With a single
   address for everything, traffic is NATed and the address identifies nobody.
4. To show names next to addresses, create `defense/hosts.txt` with one `<ip> <name>` per line.

#### Timeline

Tab `4` shows one line per round, newest at the bottom.

![Terminal timeline: one bar per round, with # for connections that sent a flag out and = for the others, plus counts and bytes](img/term-tui-timeline.png)

1. Press `4`.
2. Each line is the round start time, a bar (`#` = connections in which a flag was sent out, `=` = the others),
   then the number of connections, flags and bytes.
3. A round with many `#` or an unusual amount of data is where to look first. Go back to the list with `2` and
   filter with `f`.

## The web console

The web console shows the whole defense console in a browser: the state of the box, alerts, traffic, hardening,
scans and setup. Every page shows the exact command to run in a terminal. It is read-only unless you switch on
action buttons when you start it.

### Opening the web console

1. In the menu, press `w` and Enter.
2. Answer the question "allow action buttons in the browser (run hardening, scans, block, start watchers)?
   [y/N]". Press Enter for a read-only console, or `y` for buttons. Actions that need root only work if you
   started the menu as root (`sudo -E ./lm9edem`).
3. The terminal prints a private address such as `http://127.0.0.1:8765/<token>/`. The token is random and new on
   every start.
4. The console listens on the box's loopback only. From your laptop, open a tunnel and leave it open:
   `ssh -L 8765:127.0.0.1:8765 root@<vulnbox>`
5. Open the printed address in your laptop's browser. Teammates with the same tunnel can open the same address,
   and you can share links to single pages or connections.
6. To close it, press `Ctrl-C` in the terminal, then Enter to return to the menu. It also closes by itself after
   30 minutes without a request.

You can also start it directly: `python3 defense/traffic_ui.py` (read-only) or `python3 defense/traffic_ui.py
--actions`. `--port` changes the port and `--idle` the idle time in minutes.

Every page has the same top bar: the logo (back to Overview), the section links, and on the right three labels:
when the page was loaded or how often it refreshes, `localhost only`, and `actions on` (red) or `read-only`. Red
numbers next to a section are counts that need attention: **Alerts** = critical alerts among the latest,
**Traffic** = connections where a flag was sent out, **Scans** = critical known bugs in installed software.

### Overview

The home page answers "are we losing points right now, and what do I do next?". Keep it open during the game; it
refreshes every 10 seconds.

![Web Overview: the headline "1 of 2 services is not answering", the availability scoreboard for ports 8000 and 8080, a next-step box, six number tiles, and the Services, Watchers and Latest warnings panels](img/web-01-overview.png)

1. Read the headline. Red ("1 of 2 services is not answering") means you are losing availability points every
   round; green means every service answers.
2. Read the **availability scoreboard**: one row per service port, one cell per round for the last 30 rounds.
   Green = answering, amber = answering but failing checks, red = not answering, dark = no data (the monitor was
   not running). The outlined cell is the round in progress. Hover a cell for its time and state. The percentage
   on the right is how often the service was available.
3. Read the **next step** box. It shows the single most urgent thing, in this order: bring a down service back,
   fill in the config, run the hardening, start the watchers, review flags sent out, rotate weak shared secrets,
   finish the hardening items. When nothing is left it says "Nothing needs you right now". With actions on, some
   steps have a button instead of a command.
4. The six **tiles** show services answering, flags sent out, critical alerts, watchers running, hardening items
   left and critical known bugs. The coloured top edge is red for a problem, amber for attention, green when
   fine. Click a tile to open its page.
5. The **panels** below can be folded: click the title (`[-]` / `[+]`). **Services** and **Watchers** show each
   item as `[ answering ]` / `[ running ]` in green, `[ not answering ]` in red or `[ stopped ]` in amber.
   **Safety net** (folded at first) shows backups, the newest backup time, the hardening report and disk use.
   **Latest warnings** shows the six newest alerts with what to run. **Traffic by round** shows the traffic chart.
6. With actions on, **Run the health check** (top right) runs the health check and shows the result on this page.

### Live

The terminal defense screen in the browser: the five watcher panes side by side, refreshed every 3 seconds. There
is deliberately no shell pane.

![Web Live page: five panes (Alerts, Service health, Host watchdog, Flag leaks, Traffic capture), each with a running or stopped label, and Start and Stop the watchers buttons](img/web-02-live.png)

1. Check the label on each pane: green `[ running ]` or amber `[ stopped ]`. A box above the panes says how many
   watchers are stopped.
2. Lines are coloured: red for `CRIT`, `LEAK` and `DOWN`; amber for `WARN` and `MUMBLE`; green for `UP` and `OK`.
   Each pane keeps its newest line in view.
3. With actions on, **Start the watchers** starts every watcher that is not running (the flag-leak watcher and
   the capture need root). **Stop the watchers** asks to confirm, and stops only the watchers this web console
   started; watchers started from a terminal keep running. Without actions, start them in a terminal with
   `sudo -E ./lm9edem up`.
4. Click **Expand** on a pane to see it full width with more lines:

![Web Live page with the Flag leaks pane expanded to full width, showing many LEAK lines in red](img/web-03-live-expanded.png)

5. Click **Back to all panes** to return. For older lines, use the Alerts page; for the traffic itself, Traffic.

### Alerts

The full alert history from every tool, with what each alert means and what to run.

![Web Alerts page: the headline "24 critical alerts in the log", one card per source, a filter bar, and alert entries with an explanation and a command](img/web-04-alerts.png)

1. Read the headline: how many critical alerts are in the log, the time of the newest, and the number of
   warnings.
2. The cards show each source (for example `flag_watch`, `monitor`, `watch_host`) with its critical and warning
   counts. Click a card to see only that source.
3. Use the filter bar: severity (critical and warnings, critical only, warnings only, good news only, information
   only, everything), source, and text to search for. Click **Apply filters**.
4. Each entry has a red left edge (critical) or amber (warning), the time, the source, `[N times]` when repeats
   were collapsed, the message, an explanation, and "What to run". Click the command to select it, then paste it
   into a terminal on the box.

### Traffic

Traffic review: every captured connection to your services, which ones sent a flag out, and the request that did
it. The tabs at the top are All connections, Flags sent out, Network map, Timeline and Suricata alerts.

#### All connections

![Web Traffic page: one card per service with flag and connection counts, a per-round chart, the filter bar, and the connection table with FLAG-OUT rows tinted red](img/web-05-traffic.png)

1. Read the service cards: flags sent out, connections and known attack patterns per port. Click a card to see
   that service's connections with a flag sent out.
2. The chart shows one bar per round: grey = connections, red = connections with a flag sent out, mint line =
   bytes sent out. Click a bar to see only that round.
3. Filter by service, attack type, tag, "a flag was sent out", or search text or an address (a regular
   expression), then click **show**. **clear** removes every filter. **auto-refresh every 5 s** keeps the list
   updating.
4. The line above the table states what is shown and how many connections match.
5. In the table, rows with `FLAG-OUT` are tinted red. The last column shows how the request starts. Click the
   time of a row to open that connection. The newest 500 matches are listed.

#### Flags sent out

The same list with only the connections in which your service sent a flag.

![Web Traffic page on the Flags sent out tab: every row marked FLAG-OUT, with the request start of each](img/web-06-flags-sent-out.png)

1. Click the **Flags sent out** tab (or tick "a flag was sent out").
2. The checker reads flags too, so not every row is an attack. Look for request shapes that differ from the
   checker's.
3. Click a time to open the connection.

#### A connection

One connection in full: the verdict, the request, the response, comparisons, tags and how to block it.

![Web connection page: a red FLAG-OUT banner, facts (attack type, came from, compare with, your tags), and the request and response side by side](img/web-07-connection.png)

1. Read the banner. Red `FLAG-OUT` means your service sent a flag in this connection; if it is not the checker,
   the attack works.
2. **Attack type** names the known pattern, or says it is probably a logic bug. **Came from** is the client
   address (with a note when it is shared or NATed).
3. **Compare with** lists up to six other connections on the same port: normal ones first, the most similar request first, each labelled with its time, client port and the start of its request.
   Click one to compare (see below).
4. **Your tags**: type a label (for example `svc1-sqli`) and click **Add tag**; **Clear tags** removes them.
   Tags are shared with teammates and with the terminal view.
5. **Earlier one** / **later one** step through the flags sent out on this port.
6. Read the request (left, what the client sent) and the response (right, what your service answered).
7. Follow "What to do with this connection". With actions on, **Block from here** takes a string (6 to 200
   characters) and asks you to confirm. **Block commands for a terminal** (below) has the same commands to run
   by hand.

#### Hex view

![Web connection page in Hex mode: request and response as offset, hex bytes and printable characters](img/web-08-connection-hex.png)

1. Click **Hex** next to "Captured data". Each line shows the offset, 16 bytes in hex and the same bytes as text.
2. Click **Plain text** to switch back. Plain text decodes gzip and chunked bodies; hex shows the raw bytes.

#### Compare two connections

![Web compare page: request and response differences between two connections, red lines only in the first, green lines only in the second](img/web-09-compare.png)

1. Open it from **Compare with** on a connection page.
2. Red lines exist only in the first connection (the one you came from), green lines only in the second.
3. What the leaking request has and the normal one lacks is your filter string. Click **first** or **second** to
   open either connection.

#### Network map

![Web network map: one table per service port with each client address, connection count, flags received and attack types seen](img/web-10-network-map.png)

1. Click the **Network map** tab.
2. Each service has a table: address, name, connections, flags received (red when above zero) and attack types
   seen.
3. Click **show connections** to list that address's connections on that port.
4. Red is only an attacker if it is not the gameserver. A single address for everything means traffic is NATed.
   Name addresses in `defense/hosts.txt` (`<ip> <name>` per line).

#### Timeline

![Web timeline: the per-round chart and a table with one row per round showing connections, flags sent out, bytes sent out and connections per service](img/web-11-timeline.png)

1. Click the **Timeline** tab.
2. Each row is a round, newest first, with connections, flags sent out, bytes sent out and connections per
   service. Rows with flags sent out are tinted red.
3. A round with flags sent out and an unusual amount of data is where to look first. Click **show this round**.

#### Suricata alerts

If Suricata runs on the box, this tab shows its alerts and links them to the captured connections. Suricata is
optional.

![Web Suricata alerts tab: two signature cards and a table of alerts with severity, signature, source, destination and a link to the connection](img/web-12-suricata.png)

1. Click the **Suricata alerts** tab. The console reads `/var/log/suricata/eve.json`, or the file named in
   `SURICATA_EVE` when you start the console.
2. The cards group alerts by signature. Severity 1 is the most serious (red edge). Click a card to see only that
   signature.
3. Click **open the connection** to read the captured connection that triggered the alert.

### Hardening

The result of the last full hardening run: what still needs a person, what was done, and what was skipped.

![Web Hardening page on the Needs a person tab: the headline "5 things still need a person" and five items, each with its step and the command to run](img/web-13-hardening.png)

1. Read the headline and the summary line (done, skipped, needs a person, and when the report was written).
2. The **Needs a person** tab lists each open item with an amber edge: what was found, which step found it, and
   the command to run in a terminal. Text in angle brackets is a placeholder to replace.
3. **Audit findings** lists lines the audit scripts flagged: red `[ exposed ]` means reachable or
   over-privileged now, amber `[ check this ]` means it was not declared as a service.
4. **Full report as written by the hardening run** expands the raw report.
5. The **Done**, **Skipped** and **All steps** tabs show the rest:

![Web Hardening page on the All steps tab: the open items first, then every step from 1 of 10 onward with a done label](img/web-14-hardening-all.png)

6. With actions on, **Run the full hardening** (top right) runs it again. It is red-outlined, so it asks to
   confirm first, and it needs root.

### Scans

Three scans, one tab each: known bugs in installed software, code to read first, and shared secrets. With actions
on, the buttons at the top run each scan.

#### Known bugs in installed software

![Web Scans page, Known bugs tab: the headline "1 critical and 3 high known bugs", a target card, filters, and a table of packages with bug id, installed and fixed versions](img/web-15-scans-cve.png)

1. Read the headline. These are public CVEs in the installed software, not the bugs planted in the event's
   services.
2. Filter by severity, target or package / bug id, then click **show**.
3. Tinted rows have a fixed version: updating that package removes the bug. Check the service still works after
   an update.
4. The line under the table says when the scan was written and how to run it again (`tools/cve_scan.sh scan`,
   root). If the scanner is not installed, run `tools/cve_scan.sh update` while you still have internet (menu
   `u`).
5. **Full report as written by the scanner** expands the raw report.

#### Code to read first

![Web Scans page, Code to read first tab: the headline "2 places to read in 1 file(s)", priority cards, and the findings grouped by file with the code line](img/web-16-scans-code.png)

1. Click the **Code to read first** tab.
2. The cards count high, medium and low findings. Filter by priority or by file, reason or code.
3. Findings are grouped by file: `[ high ]` (red) or `[ medium ]` (amber), the line number, what to check, and the
   code.
4. These are places worth reading, not proof of a bug. Run the scan again with menu `5` or the **Scan the service
   code** button.

#### Shared secrets

![Web Scans page, Shared secrets tab: the headline "3 secrets in 1 service, 3 weak", a service card, filters, and a database password finding with its risk note and numbered rotation steps](img/web-17-scans-secrets.png)

1. Click the **Shared secrets** tab.
2. Filter by kind or service.
3. Each finding shows the kind, file and line, why it is weak, `same value in N places` when it repeats, the
   variable name and the masked value.
4. Read the bold sentence first: it says whether rotating is safe and when to leave it alone.
5. Follow the numbered steps. Make the new value in a terminal, not on a shared screen (screens are recorded).

### Setup

The settings and safety net, read-only: Config, Backups, Block rules and Scheduled jobs. With actions on, **Save a
backup now** (top right) takes a backup.

#### Config

![Web Setup page, Config tab: "Config complete", the defense settings table with values and descriptions, and the other settings with secrets shown only as set](img/web-18-setup-config.png)

1. Check each defense setting and its meaning. A box at the top says whether every setting has a value.
2. **Other settings** are used for submitting flags and attacking. Secrets show only as `[ set ]`, never their
   value.
3. This page cannot edit the file. To change a setting, run `./lm9edem` in a terminal and press `g`.

#### Backups

![Web Setup page, Backups tab: newest backup per service, disk use, and every backup with the command to restore it](img/web-19-setup-backups.png)

1. Check **Newest backup per service** and **Disk use**.
2. **All backups, newest first** lists each snapshot with the exact restore command. Run it in a terminal from the
   kit folder. The current folder is kept next to it as `.broken`; nothing is deleted.
3. To take a new backup: `defense/backup.sh save` (or menu `8`).

#### Block rules

![Web Setup page, Block rules tab: the firewall strings and filter proxy patterns, both empty, with the commands to add and undo rules](img/web-20-setup-rules.png)

1. **Firewall strings**: connections containing one of these exact strings are reset. Add one with
   `sudo defense/block.sh '<string>'`.
2. **Filter proxy patterns**: requests whose raw bytes match one of these regular expressions are dropped. Add one
   with `defense/block.sh --proxy '<regex>'`.
3. `defense/block.sh --undo` removes the last line of each file. A rule that also matches the checker costs
   points every round, so watch the scoreboard for one round after adding one.
4. This page shows the rule files only. To see what the firewall is doing now, run `sudo defense/firewall.sh status`.

#### Scheduled jobs

![Web Setup page, Scheduled jobs tab: no jobs installed, a red warning that no cron daemon is running, and the scheduler status](img/web-21-setup-jobs.png)

1. Check whether the kit's two jobs are installed (health check every 2 minutes, backup every 15 minutes keeping
   the newest 40).
2. A red line warns when no cron daemon is running: jobs will not fire until it is started.
3. To install or remove them, run `./lm9edem` in a terminal and press `t`. This page never writes the crontab.

### Actions

Only present when the console was started with action buttons. Every button runs one of the kit's own scripts on
the box. Red-outlined buttons change the box and ask you to confirm first.

![Web Actions page: cards for Watchers on and off, Health check, Service code, Installed software, Shared secrets, Backup and Full hardening, each with a description and a button](img/web-22-actions.png)

1. Find the card for what you want. The groups are **Watchers** (start, stop), **Check** (health check, service
   code, installed software, shared secrets), **Protect** (backup, full hardening), **Firewall** (apply, keep,
   remove) and **Block an attack** (a string in the firewall, a pattern in the filter proxy, remove the last
   rule).
2. Read the card text: what it does and whether it needs root.
3. For the block cards, type a string or pattern of 6 to 200 characters that only the attack sends.
4. Click the button. If the same action is already running, you see that run instead of a second one.
5. **Recently run** at the bottom lists the last runs; click one for its full output.

#### Action result

The result of an action appears at the top of the page you started it from.

![Web Overview with the health check result panel at the top: "finished, the check found 4 problems", the PASS and FAIL lines, and a Full output link](img/web-23-action-result.png)

1. While it runs, the panel says "running for N s" and the page refreshes every 2 seconds.
2. When it ends, it says "finished", or "finished with problems (exit code N)". If the action needed root, it adds
   "it needs root: start the console with sudo -E ./lm9edem".
3. Read the output. **Full output** opens the whole log; a second link opens the matching page (for example the
   hardening report or the block rules).
4. After **Apply the firewall** or a firewall block, a box warns that the firewall removes itself in 60 seconds.
   Check that SSH and your services still work, then click **Keep the firewall rules**.
5. Click **Dismiss** to hide the panel.

#### Confirmation

Red-outlined actions stop on a confirmation page first.

![Confirmation page "Run the full hardening?" explaining what it will do and that it runs as root, with a Yes button and a Cancel link](img/web-24-confirm.png)

1. Read "What this will do", the text to block if there is one, and whether it runs as root.
2. Click **Yes, ...** to run it, or **Cancel** to go back without changing anything.

### Help

"How to read this" explains traffic review in six steps, from a red row to a block rule.

![Web Help page "How to read this": six numbered steps about stolen flags, request and response, attack type, compare, block and patch, next to a waving Moroccan flag](img/web-25-help.png)

1. Click **Help** in the top bar.
2. Read the six steps once before the game; they are the routine for every flag sent out.
3. The line at the bottom explains the words: port, in / out, tag, round.

### Phone layout

On a narrow screen the same pages switch to one column.

![Web Overview on a phone-width screen: section links in a row, the scoreboard stacked per port, and the tiles two per row](img/web-26-phone.png)

1. The section links sit in one row under the logo; swipe sideways to reach the rest.
2. The scoreboard shows each port above its cells, and the tiles sit two per row.
3. Everything else works the same way.

## Troubleshooting

**Watchers are stopped.** The health check shows `FAIL ... is running`, or the web console shows `[ stopped ]`.

1. In a terminal: `sudo -E ./lm9edem up`, or menu `3` (opens the defense screen, which starts them).
2. Or, in the web console with actions on: Live, then **Start the watchers**. The flag-leak watcher and the
   traffic capture need the console started as root.
3. If the defense screen is already open but its panes say "needs root", see the last item below.

**A service is down.** The health check shows `FAIL service port N answers`, the Overview headline is red, the
menu NEXT line says "a service is DOWN".

1. Restart the service the way it normally runs on the box.
2. If a patch broke it, restore the last backup: `defense/backup.sh list`, then
   `defense/backup.sh restore <tgz> <dir>`. This puts back the code and keeps the data, so flags stored since the
   backup are not lost (losing them makes the checker report CORRUPT). Add `--full` only if the service cannot start
   because of its data. The web console's Setup, Backups tab shows the exact restore command for each backup.
3. Watch one full round on the scoreboard.

**The firewall does not work on an nftables-only box.** The preflight says "nft only (no iptables command):
firewall.sh and block.sh need iptables-nft".

1. Install the `iptables` command with the nftables backend: the `iptables-nft` package (on Debian and Ubuntu,
   the `iptables` package provides it).
2. Run `tools/deploy.sh --local` on the box and check that the firewall line now says `OK`.
3. Then apply with menu `9`, `a`, test SSH and the services, and confirm with menu `9`, `c` within 60 seconds.

**`lm9edem up` says "these defense settings are not filled in".** It names them. Run
`sudo -E ./lm9edem quickstart` (or menu `g`), or edit those lines in `config.env`, then run `sudo -E ./lm9edem up`
again. Offense-only settings may stay as `{{...}}`.

**Locked out after applying the firewall.** Wait 60 seconds: unconfirmed rules remove themselves.

**A block rule hurts your own availability.** Run `defense/block.sh --undo` (or menu `7`, then `undo`).

**The web console says "not found".**

1. You are using an old or mistyped address. The token changes every time the console starts, so after a restart
   only the newly printed address works.
2. Open it as `127.0.0.1` or `localhost`, through the tunnel. Any other host name also gets "not found".
3. If the browser cannot connect at all, the console has closed (`Ctrl-C` or 30 idle minutes) or the tunnel is
   down. Press `w` in the menu again, open the tunnel again, and use the new address.

**A page or pane says "needs root".**

1. In the web console, an action result says "it needs root: start the console with sudo -E ./lm9edem". Close the
   console with `Ctrl-C`, quit the menu with `q`, start it again with `sudo -E ./lm9edem`, press `w` and answer
   `y`.
2. In the defense screen, a pane says "needs root: start the dashboard with sudo -E ./dashboard.sh defense". Stop
   the running screen first with `./dashboard.sh stop` (otherwise it just reattaches), then run
   `sudo -E ./dashboard.sh defense`.
