# Playbook: GCC Cybersecurity final, Dubai, 12 December 2026

Built on the published format (gcc-world.com/format): attack-defense only, 6 hours of play, 20 teams, 5 identical
services per team, a jury server with checker and scoreboard, teams of 5 players and 1 coach. Details still to come
in the rulebook (due 11 December): round length, flag format and lifetime, submission protocol, scoring weights.
Fill `config.env` and adapt `offense/submitter.py` as soon as it is out.

## How points are lost, and what that means for us

- Availability is a **multiplier** on everything: a round where a service is not OK costs more than a stolen flag.
- Only **OK** earns. **MUMBLE** (answers, but not as the checker expects), **CORRUPT** (works, but old flags are
  lost) and **DOWN** all lose. Closing a service counts as DOWN.
- CORRUPT is the easy one to cause by accident. Flags live in the service's data, so:
  - patch code, never data; undo with `defense/deploy_patch.sh` (it reverses only the patched files);
  - restore with `defense/backup.sh restore` (code only by default; `--full` rolls data back and loses flags);
  - restart with `docker compose restart <svc>` or `up -d <svc>`; `--build` / `down` recreate containers and
    lose any data not in a volume; never `down -v` (deletes the volumes; the kit refuses it).

## Roles (5 players + coach)

| Who | Owns | During the game |
|---|---|---|
| **Ops** (1) | the vulnbox: hardening, watchers, every restart and deploy | keeps the web Overview / Live open; nobody else restarts anything |
| **Traffic** (1) | capture and leak watch | `Traffic` → *Flags sent out*, compare, filter rules; feeds attacks seen to the owners |
| **Service owners** (3) | the 5 services, split 2 / 2 / 1 | read the code, patch (through Ops) and write the exploit for the same bug |
| **Coach** | time, priorities, the scoreboard, the jury | watches every service's status each round; calls "stop and roll back" |

Exploits run from a laptop (`offense/runner.py` + `submitter.py`), never from the vulnbox.

## Timeline (Dubai time, GMT+4)

**Before the day**
- Laptops: `ssh` key ready, `tools/fetch_offline.sh` done, kit tested once on a Linux VM (`tools/deploy.sh --local`).
- Practice the opening in the lab with a stopwatch: `./dashboard.sh lab` or `python3 lab/lab.py`.

**11:00 – credentials issued, network opens. Two hours before play: this is where the game is won.**

| By | Who | Do |
|---|---|---|
| 11:05 | Ops | `tools/deploy.sh root@<vulnbox>` from a laptop (copies the kit, pulls the source to `./service-src/`) |
| 11:05 | Ops | `ssh root@<vulnbox>`, `passwd`, install your SSH key |
| 11:15 | Ops | deploy the services as instructed (`docker compose up -d` in each folder), check they answer |
| 11:20 | Ops | `sudo -E ./lm9edem quickstart`: game start **`13:00+04:00`**, flag format and gameserver from the rules |
| 11:25 | Ops | `sudo -E ./lm9edem up`: backup, hardening, watchers, defense screen |
| 11:30 | Ops + owners | hardening report: fix what is marked exposed (open databases first); rotate weak shared secrets (Scans → Shared secrets) where the recipe says it is safe |
| 11:30 → 13:00 | owners | read all 5 services (`defense/code_scan.py` lists where to start); patch the obvious bugs now, through Ops, one service at a time, checking it still answers |
| 12:30 | owners | first exploits tested against our own box: `offense/runner.py --test <our box> --only <name>` |
| 12:45 | laptop | `runner.py` and `submitter.py` running (they wait for the game) |
| 12:55 | Ops | a fresh backup: `defense/backup.sh save` |

**13:00 – play starts (dozens of rounds until 19:00)**

Every round:
1. Coach: scoreboard, every service OK? Anything else outranks all other work.
2. Traffic: `Traffic` → *Flags sent out*: a new request shape that ends in a flag = a bug to patch and an exploit
   to write. Compare it with a normal connection, block the unique string (dry-run first), tell the owner.
3. Farm: `submitter.py --stats`: an exploit whose accepted count stops growing has been patched by others.

When something breaks:
- Service not OK after a patch: Ops runs the undo (deploy_patch does it by itself if the port dies), then
  `backup.sh restore <tgz> <dir>` (code only). Watch one round.
- CORRUPT: a patch or rebuild lost data. Do not restore data from a snapshot to "fix" it (that loses more flags);
  fix the code and let new flags be stored.
- Locked out by the firewall: it removes itself after 60 s unless confirmed.

**19:00 – finish.** Appeals: in writing, in English, by the captain or coach, within 30 minutes of the preliminary
results.

## Rules we work inside

Forbidden by the format page: interfering with the jury server and game infrastructure, overloading the network,
acting outside the range, tampering with other teams' equipment. The kit's runner is throttled per team, exploits
only read flags, and the gameserver is never targeted or filtered. See `RULES.md`.
