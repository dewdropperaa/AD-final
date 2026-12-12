# The 30-minute preparation phase — maximised

**Why prep compounds**: a patch applied at **P-25** (deep in prep) saves flag losses across all 300 scoring rounds. The same patch at **P+150** saves across only 150. A service DOWN during prep costs **zero** points (checker is not scoring); the same DOWN at P+10 costs you a full SLA round. **Prep is the only window where you can take aggressive patches without being punished for mistakes.** `deploy_patch.sh` auto-rolls-back; use that forgiveness here.

**Fixed priority order by compound ROI** (do them in this sequence, even if you only finish half):

1. **Rotate shared secrets** — single biggest multiplier. Pre-written exploits using default framework secrets die instantly on your box. Affects every service, every round.
2. **Kill debug modes** — Werkzeug/Flask/Django/PHP debug consoles = free RCE for whoever asks.
3. **Bind data stores to 127.0.0.1** — exposed Redis / MySQL / MongoDB = direct flag read.
4. **Remove Docker socket mounts** — full host pwn from one bad container.
5. **Update packages with known CVEs** — Trivy already told you which ones.
6. **Patch obvious code bugs** — top entries in `logs/code_scan.txt`.
7. **Set file permissions, run services as non-root** — reduces blast radius.
8. **Install/test one exploit per service against the NPC box** — you can attack NPC during prep (Rules §2.3).

**Hard stop at P-5**: no more risky changes. Take final backup. Switch to monitoring.

---

## Parallel role tracks (5 people, 30 minutes)

Print this, put one copy at each seat. Nobody waits on anyone else.

### Ops (owns the vulnbox — runs everything that changes state)

| Minute | What |
|---|---|
| P-30 → P-28 | `tools/deploy.sh root@<vulnbox>` from laptop. SSH in. `passwd` **only if briefing said root is yours** (Rules §8.10). `ssh-copy-id root@<vulnbox>` from laptop. |
| P-28 → P-25 | `sudo -E ./lm9edem quickstart` — fills config.env from what the box shows. Confirm the gameserver IP, team token, service ports with Coach. |
| P-25 → P-20 | `sudo -E ./lm9edem up` — runs `harden_all.sh`. Backs up every service; audits; applies kernel sysctls and SSH key-only if `ADCTF_SSH_LOCKDOWN=1` is set. Opens the defense dashboard. |
| P-20 → P-15 | Open the Shared Secrets page (`./lm9edem` → `k`): rotate EVERY finding, following the per-item recipe. Database passwords: change them inside the DB first, then update config. Restart each service after its secret rotates. After each: `./lm9edem health` → every line must say PASS. |
| P-15 → P-10 | Open the Hardening report (`./lm9edem` → `r`): fix each NEEDS-HUMAN item in order. Common ones: `DEBUG=1` → set to 0; exposed Redis → bind to 127.0.0.1 in compose; service running as root → add `user:` line in compose; docker socket mount → delete that volume; executables in `/tmp` → delete. For each, back up (auto with `deploy_patch.sh`) → change → restart → probe. |
| P-10 → P-5 | Receive the owners' patches (they drop them in `~/patches/<svc>/`). For each: `defense/deploy_patch.sh <svc> ~/patches/<svc> <port> "docker compose -f <svc>/docker-compose.yml restart"`. Auto-rollback if it breaks. |
| P-5 → P0 | **Hard stop on risky changes.** `defense/backup.sh save` (final snapshot). `./lm9edem health`. `./lm9edem` → `t` (install cron jobs: backup every 15 min, health every 2 min). Keep the defense screen open. Hands off the keyboard except for emergencies. |

### Traffic (owns pcaps, flag leaks, attack-class detection)

| Minute | What |
|---|---|
| P-30 → P-25 | Confirm `pcap_capture.sh` and `flag_watch.sh` panes are running on the defense screen (they start with `./lm9edem up`). If they say "needs root", tell Ops. |
| P-25 → P-15 | Walk through EACH service's UI in a browser from your laptop (Rules §2.3 — services are reachable in familiarisation). Click every link, submit every form. Watch the pcap grow. This builds your intuition for what "normal" traffic looks like. |
| P-15 → P-5 | Open `./lm9edem` → `v` (Traffic TUI). Tag 2-3 normal connections per service with `m` and label them `normal-svc1`, etc. These become comparison baselines for spotting attacks during scoring. |
| P-5 → P0 | Confirm `defense/auto_patch.py --loop` is running in the defense screen. Open `logs/patch-proposals/` in a terminal: `watch -n 5 ls -lt logs/patch-proposals/` so you see new proposals appear the moment auto_patch writes one. |

### Service owner 1 (owns svc1 + svc2)

| Minute | What |
|---|---|
| P-30 → P-25 | On your laptop: `scp -r root@<vulnbox>:/root/svc1 root@<vulnbox>:/root/svc2 ./service-src/` (already done by `deploy.sh --pull`). Open both in your editor. Read the README if there is one. |
| P-25 → P-15 | Run `python3 defense/code_scan.py ~/service-src/svc1 --min med` and the same for svc2. Open `code_scan.txt` for each. Read the top 10 flagged lines of each service — these are where the bugs are. Match them to one of the 11 attack classes `./lm9edem` → press `p` (auto_patch) can detect. |
| P-15 → P-10 | Pick the ONE most obvious bug per service (default creds in code, hardcoded admin bypass, `pickle.loads(user_input)`, `eval(request.json["expr"])`, `os.system(request.args["x"])`, etc.). Write a minimal patch. If it's a 3-line input-validator, use the template from one of auto_patch's proposals as a starting point. |
| P-10 → P-5 | Drop your patch into `~/patches/svc1/` on the vulnbox (as a REPLACEMENT file tree matching the service dir, or a `.diff`). Tell Ops. Watch SLA stay green after their deploy. |
| P-5 → P0 | Open `offense/exploits/_template_http.py`, copy it to `offense/exploits/svc1_<bug>.py`, fill in the exploit that uses THE SAME BUG against another team. Test with `offense/runner.py --test <NPC-ip> --only svc1_<bug>`. If it reads a flag: it's ready to fire at P0. |

### Service owner 2 (owns svc3 + svc4) — identical to owner 1, for svc3+svc4

### Service owner 3 (owns svc5) — same, for svc5

### Coach (watches the scoreboard, times each phase, holds the stopwatch)

| Minute | What |
|---|---|
| P-30 | Announce "prep starts NOW" with the actual wall-clock time. Stopwatch visible to the whole team. |
| P-25, P-15, P-10, P-5 | Shout the time: "P-25, Ops should be on secrets". "P-10, hard stop in 5 minutes." "P-5, no more risky changes." |
| P-30 → P-5 | Keep the scoreboard tab open. Watch the NPC services' statuses — if they go DOWN it's a signal the gameserver has issues. |
| P-30 → P-5 | If Ops asks "should I apply this patch?" — you answer. Ops executes, you hold the clock. |
| P-5 → P0 | On the offense laptop: `./dashboard.sh offense`. Two auto-started panes should spin up: `attack auto-exploit` and `pcap sync from vulnbox`. Confirm both are green. Confirm `runner.py` and `submitter.py` panes are counting. |

---

## The countdown

Run on the Ops laptop (not the vulnbox — keep that clean):

```bash
tools/prep_timer.sh                 # starts a 30-minute countdown, shouts milestones
tools/prep_timer.sh --mins 25       # if you joined late
```

It writes to the terminal every minute and shouts loudly at P-15, P-10, P-5, P-1, P0.

---

## Emergency: you broke a service during prep

```bash
defense/backup.sh list                       # find <svc>-prepatch-<newest>.tgz
defense/backup.sh restore backups/<svc>-prepatch-<ts>.tgz /root/<svc>
docker compose -f /root/<svc>/docker-compose.yml restart
./lm9edem health                             # confirm the port answers again
```

`backup.sh restore` only touches CODE, never data. No stored flag is lost. If a service is still broken, use `backup.sh restore --full` as a last resort (loses flags stored since the backup → CORRUPT for those).

---

## The one thing that is NOT negotiable

**Hard stop at P-5.** Even if an owner has "one more patch almost ready" — NO. Push it to P0 and apply it then. The next 5 minutes are only backup + health check + handoff. Teams who keep patching into P0 go in with a broken state and lose points from round 1.
