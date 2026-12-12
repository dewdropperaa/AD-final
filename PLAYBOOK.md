# Playbook: GCC Cybersecurity final, Dubai, 12 December 2026

Published format (Rules EN): Attack-Defence CTF, 20 teams + NPC, 6 hours total.
Phases: briefing → **service familiarisation (30 min)** → **preparation (30 min,
SSH to the vulnbox opens)** → **scoring (300 min = 5 h, 300 rounds of 60 s)** →
finish. The Organiser announces the exact clock times at the briefing on the day;
the timeline below is written in minutes from the start of scoring (**P0**).

Flag format `[A-Z0-9]{31}=` (§4.1), lifetime 5 rounds (§4.2), submit JSON array
of ≤100 flags to `/flags` with `X-Team-Token`, body ≤10 KiB, quota 200 flags/s
with burst 400 (§4.3-4.4). `config.env` is pre-filled with these values; only the
site-specific ones (team id, vulnbox IP, gameserver IP, submit URL, token,
service ports and dirs) need filling at the venue.

## How points are lost, and what that means for us

- Availability is a **multiplier** on everything: a round where a service is not OK costs more than a stolen flag (service score ≈ FP × SLA, §5.5).
- Only **OK** earns. **MUMBLE** (answers, but not as the checker expects), **CORRUPT** (works, but old flags are lost) and **DOWN** all lose. Closing a service counts as DOWN.
- CORRUPT is the easy one to cause by accident. Flags live in the service's data, so:
  - patch code, never data; undo with `defense/deploy_patch.sh` (it reverses only the patched files);
  - restore with `defense/backup.sh restore` (code only by default; `--full` rolls data back and loses flags);
  - restart with `docker compose restart <svc>` or `up -d <svc>`; `--build` / `down` recreate containers and lose any data not in a volume; never `down -v` (deletes the volumes; the kit refuses it).

## Roles (5 players + coach)

| Who | Owns | During the game |
|---|---|---|
| **Ops** (1) | the vulnbox: hardening, watchers, every restart and deploy | keeps the web Overview / Live open; nobody else restarts anything |
| **Traffic** (1) | capture and leak watch | `Traffic` → *Flags sent out*, compare, record patch hints; feeds attacks seen to the owners |
| **Service owners** (3) | the 5 services, split 2 / 2 / 1 | read the code, patch (through Ops) and write the exploit for the same bug |
| **Coach** | time, priorities, the scoreboard, the jury | watches every service's status each round; calls "stop and roll back"; files any appeal before 19:30 UTC+4 |

Exploits run from a laptop (`offense/runner.py` + `submitter.py`), never from the vulnbox (§3.6). Each laptop reaches the competition network through the venue's wired connection; no personal VPN or VPS (§3.7, §8.3).

## Timeline (minutes from P0, scoring-phase start)

**Before the day**
- Laptops: SSH key ready, `tools/fetch_offline.sh` done, kit tested once on a Linux VM (`tools/deploy.sh --local`).
- Practice the opening in the lab with a stopwatch: `./dashboard.sh lab` or `python3 lab/lab.py`.

**Briefing + familiarisation phase (SSH to vulnbox is CLOSED, Rules §2.3)**
- Listen, note the exact clock times for familiarisation, preparation, scoring.
- Note the addresses: gameserver, scoreboard, team token, NPC services.
- Note any external-access measure (allowlist, HTTPS inspection, §3.8 + Appendix 2) and, if a CA certificate is distributed, verify its SHA-256 fingerprint through the separately announced channel.

**P-60 — start of the 30-minute preparation phase (SSH opens)**

**Open [PREP-CHECKLIST.md](PREP-CHECKLIST.md) on EVERY laptop before this moment.** It is the minute-by-minute, role-by-role parallel plan for these 30 minutes. The compound math: a patch applied at P-25 saves points across all 300 rounds; the same patch at P+150 saves across only 150. Prep is the only window where you can take aggressive patches without being punished for mistakes (service DOWN during prep = 0 points lost; same DOWN at P+10 = 1 round of SLA lost). Use this window.

Start the countdown on the Ops laptop: `tools/prep_timer.sh` — it shouts at P-25, P-15, P-10, P-5, P-1, P0 so nobody has to watch the clock.

| By | Who | Do |
|---|---|---|
| P-58 | Ops | `tools/deploy.sh root@<vulnbox>` from a laptop (copies the kit, pulls the source to `./service-src/`) |
| P-57 | Ops | `ssh root@<vulnbox>`, install your SSH key (`ssh-copy-id root@<vulnbox>` from the laptop first). **Rotate the root password with `passwd` ONLY IF the briefing confirmed root is your team's account**, not an organiser's (Rules §8.10). If root belongs to the organiser, leave their `authorized_keys` and password untouched; install your key in whatever account they assigned you, and use `sudo -E`. |
| P-50 | Ops | deploy the services as instructed (`docker compose up -d` in each folder), check they answer |
| P-45 | Ops | `sudo -E ./lm9edem quickstart`: fills VULNBOX_IP, GAMESERVER_IP, SERVICE_PORTS, SERVICE_DIRS, TEAM_ID, SUBMIT_URL, SUBMIT_TOKEN, ROUND_START (write it WITH the zone, e.g. `13:00+04:00`) |
| P-40 | Ops | `sudo -E ./lm9edem up`: backup, hardening, watchers, defense screen. **No firewall is applied** (Rules §8.11). |
| P-35 | Ops + owners | hardening report: fix what is marked NEEDS-HUMAN (open databases first); rotate weak shared secrets (Scans → Shared secrets) where the recipe says it is safe |
| P-35 → P-5 | owners | read all 5 services (`defense/code_scan.py` lists where to start); patch obvious bugs now, through Ops, one service at a time, checking it still answers after each patch |
| P-20 | owners | first exploits tested against our own box: `offense/runner.py --test <our box> --only <name>` |
| P-15 | laptop | `./dashboard.sh offense` — starts runner, submitter, **`attack_watch --auto-promote`** and **`sync_pull`** in one tmux session. The auto-exploit chain is live from here on. |
| P-5 | Ops | a fresh backup: `defense/backup.sh save` |
| P-5 | Coach + Ops | one `submitter.py --once` against the NPC service to confirm SUBMIT_HTTP_METHOD and the exact accepted-response wording; tighten `offense/submitter.py` `classify()` if needed |

**P0 — scoring starts (300 rounds of 60 s = 5 hours)**

Every round:
1. Coach: scoreboard, every service OK? Anything else outranks all other work.
2. Traffic: `Traffic` → *Flags sent out*: a new request shape that ends in a flag = a bug to patch and an exploit to write. Compare it with a normal connection, record the attack string as a patch hint with `defense/block.sh "<string>"`, tell the owner. **Also check `logs/patch-proposals/`**: `defense/auto_patch.py` (running in the defense screen) will have already written a full step-by-step proposal for the attack class — Ops/owners read that markdown file top to bottom and follow it.
3. Owner: follow the proposal in `logs/patch-proposals/<svc>-<class>.md`. Step 1 is always "rotate shared secrets" (no coding). Step 2 is "paste this block at the top of this file" with exact vim/nano commands. Rollback block at the bottom. Rules §6.2 compliant (input-format validation in the service code). No iptables, no sidecar proxy — those are refused by the kit on purpose.
4. Farm: `submitter.py --stats`: an exploit whose accepted count stops growing has been patched by others.

When something breaks:
- Service not OK after a patch: Ops runs the undo (deploy_patch does it by itself if the port dies), then `backup.sh restore <tgz> <dir>` (code only). Watch one round.
- CORRUPT: a patch or rebuild lost data. Do not restore data from a snapshot to "fix" it (that loses more flags); fix the code and let new flags be stored.
- Technical pause announced: stop all competition work (exploits included) until the Organiser announces resume (Rules §2.5).

**P+300 — scoring ends.** Appeals: in writing, by the captain, to the technical team, **before 19:30 local time (UTC+4)** on competition day (Rules §9.13). Appendix 3 of the rulebook has the form.

## Rules we work inside (full list in `RULES.md`)

- No attacks from the vulnbox — only from our personal laptops (§3.6).
- No AI except Google AI Mode signed-out in the browser (§7.4). No signed-in external services (§8.3).
- No DoS, no persistence on an opponent, no attacks on the organisers' infrastructure (§8.5-§8.7).
- No iptables / nftables / `/etc/network/*` changes on the vulnbox (§8.11).
- No inbound proxy / WAF, no attack-signature blocking on vulnerable logic (§6.3, §8.9). Patch INSIDE the service code (§6.2).
- Grant inspections on request (§9.6-§9.7) — refusal = team disqualification.
