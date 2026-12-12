# lm9edem — Situation → Command

**Golden rule:** patch code, never data. Never `down -v`. Never `restore --full` unless the service is already dead to the jury.

**Load env in every shell:**
```bash
set -a; source config.env; set +a     # real game
set -a; source lab/lab.env; set +a    # practice lab
```

---

## 1. First boot

| Situation | Command |
|---|---|
| Deploy kit to vulnbox (from laptop) | `tools/deploy.sh root@<BOX>` |
| Rotate root password | `ssh root@<BOX>; passwd` |
| Install your SSH keys | paste into `~/.ssh/authorized_keys`, `chmod 600` |
| Fill `config.env` | `sudo -E ./lm9edem quickstart` |
| Bring everything up (backup + harden + watchers + tmux) | `sudo -E ./lm9edem up` |
| Fresh pre-game snapshot | `defense/backup.sh save` |

---

## 2. Health & watchers

| Situation | Command |
|---|---|
| Check status | `./lm9edem health` |
| `FAIL defense settings filled in` | placeholders still in `config.env` — rerun `sudo -E ./lm9edem quickstart` |
| `FAIL backup exists for <svc>` | `defense/backup.sh save` |
| `FAIL service monitor` | `nohup python3 defense/monitor.py --ports $SERVICE_PORTS --interval 5 >> logs/monitor.log 2>&1 &` |
| `FAIL host watchdog` | `nohup python3 defense/watch_host.py >> logs/watch_host.log 2>&1 &` |
| `FAIL flag-leak watcher` | `sudo -E nohup bash defense/flag_watch.sh >> logs/flag_watch.log 2>&1 &` |
| `FAIL traffic capture` | `sudo -E nohup bash defense/pcap_capture.sh lo >> logs/pcap_capture.log 2>&1 &` |
| All watchers at once | `sudo -E ./lm9edem up` |
| Stop one watcher | `pkill -f defense/<name>.py` (prepend `sudo` for root-owned) |
| List all kit procs | `ps -ef \| grep -E 'monitor\.py\|watch_host\|flag_watch\|pcap_capture\|runner\|submitter\|lab\.py' \| grep -v grep` |

---

## 3. Service health alerts

| Situation | Command |
|---|---|
| Monitor says **DOWN** after your patch | wait — `deploy_patch.sh` auto-reverts dead ports. If it didn't: `defense/backup.sh restore backups/<svc>-prepatch-*.tgz <svc_dir>` |
| Monitor says **DOWN**, no recent patch | check container: `docker compose -f <svc>/docker-compose.yml logs --tail=100`; restart: `docker compose -f <svc>/docker-compose.yml restart <container>` |
| Monitor says **MUMBLE** | undo last patch: `defense/backup.sh restore ...`; check: `tail logs/checker_probe.log` |
| Checker says **CORRUPT** | **DO NOT restore data.** `tail -n 200 logs/checker_probe.log`, fix code only, let new flags land. Verify: `PROBE=1 python3 defense/checker_probe.py --once --port <port>` |
| flag_watch fires | `defense/pcap_search.py pcaps/*.pcap --flag-out --since 10m --show` |
| watch_host: new listener | `ss -lntup`; `kill -9 <pid>`; `rm -f <path>`; record a patch hint with `defense/block.sh "<string unique to the attack>"` then patch the service |
| watch_host: new cron | `crontab -l; ls /etc/cron.*`; remove entry; `service cron restart` |
| watch_host: changed service file | compare `backups/`; if tampered: `defense/backup.sh restore <tgz> <dir>` |
| watch_host: new login | `last -n 10`; rotate root password if unknown |

---

## 4. Patching

| Situation | Command |
|---|---|
| Deploy a patch (always use this) | `PROBE=1 LOCK=1 defense/deploy_patch.sh <svc_dir> <patch_or_dir> <port> "<restart>"` |
| Patch is a diff file | 2nd arg = `path/to/fix.diff` |
| Patch is a folder of replacement files | 2nd arg = `path/to/dir/` |
| Restart command (keeps data) | `"docker compose -f <svc>/docker-compose.yml restart <container>"` |
| Rollback failed past deploy_patch | `defense/backup.sh restore backups/<svc>-prepatch-*.tgz <svc_dir>` |
| Full emergency restore (LOSES FLAGS) | `defense/backup.sh restore --full <tgz> <svc_dir>` |
| REFUSED / FORBIDDEN | `docker compose down -v`, `volume rm`, `volume prune`, `system prune` |

---

## 5. Patch hints (firewall / sidecar WAF are disabled under Rules §8.11, §6.3, §8.9)

| Situation | Command |
|---|---|
| Record a patch hint for the service owner | `defense/block.sh '<string>'` (appends to `logs/patch-hints.txt`; no iptables, no proxy) |
| Remove the last hint | `defense/block.sh --undo` |
| See all hints | `defense/block.sh --list` |
| Patch the service (where defence actually happens) | see §4 Patching above; validate inputs in the service code (Rules §6.2) |
| Firewall status (read-only) | `sudo defense/firewall.sh status` |
| Remove any leftover ADCTF chains this kit may have added | `sudo defense/firewall.sh flush` |
| Why no live block? | Rules §8.11 forbids iptables changes on the vulnbox; §6.3 and §8.9 forbid a sidecar WAF. Penalty: 10 min team suspension, disqualification if kept after being told. |

---

## 6. Traffic review

| Situation | Command |
|---|---|
| Browser UI | on box: `./lm9edem w`; on laptop: `ssh -L 8765:127.0.0.1:8765 root@<BOX>` then browse printed URL |
| Terminal UI | `./lm9edem v` |
| All flag-stealing flows, last 10 min | `defense/pcap_search.py pcaps/*.pcap --flag-out --since 10m --show` |
| Search by request pattern | `defense/pcap_search.py pcaps/*.pcap --grep '<regex>' --show` |
| Tag a flow (shared with team) | in UI: press `m` |
| Compare with a normal flow | in UI: press `d` |

---

## 7. Backup / restore

| Situation | Command |
|---|---|
| Take snapshot | `defense/backup.sh save` |
| List snapshots | `defense/backup.sh list` |
| Restore code only (keeps flags) | `defense/backup.sh restore <tgz> <svc_dir>` |
| Restore code + data (LOSES FLAGS) | `defense/backup.sh restore --full <tgz> <svc_dir>` |
| Schedule auto-backup every 15 min | `./lm9edem t` (menu) |

---

## 8. Attacking

Run from **laptop**, never from vulnbox.

| Situation | Command |
|---|---|
| Start farm | `python3 offense/runner.py & python3 offense/submitter.py &` |
| One tick vs all teams | `python3 offense/runner.py --once` |
| Test one exploit vs one target | `python3 offense/runner.py --test <ip> --only <name>` |
| Attack one target by hand | `FLAG_IDS='<json>' python3 offense/exploits/<name>.py <ip>` |
| Build exploit from a pcap | `python3 offense/exploit_from_capture.py <pcap> --flag-regex "$FLAG_REGEX" --out offense/exploits/<name>.py` |
| Promote captured attack live | `python3 offense/attack_watch.py --auto-promote` |
| Submitter per-exploit stats | `python3 offense/submitter.py --stats` |
| Farm monitor summary | `python3 offense/farm_monitor.py` |
| Auto-pause dead exploits | `python3 offense/farm_monitor.py --write` |
| See per-team captures | `sqlite3 $FLAGS_DB "select team,count(*) from flags group by 1;"` |
| Pull pcaps from vulnbox to laptop | `tools/sync_pull.sh` |
| Stop farm | `pkill -f offense/runner; pkill -f offense/submitter` |

**Exploit contract:** `argv[1]` = target host, read `FLAG_IDS` env var, print to stdout, runner greps with `FLAG_REGEX`. Templates: `offense/exploits/_template_http.py`, `_template_tcp.py`, `_template.py`. Filename **not** starting with `_` → picked up next tick automatically.

---

## 9. Shared-secret rotation

Pre-game only.

| Situation | Command |
|---|---|
| Find all shared secrets | `python3 defense/secrets_check.py` |
| Flask `SECRET_KEY` | generate: `python3 -c "import secrets;print(secrets.token_hex(32))"`; edit config; `deploy_patch.sh` with restart |
| Django `SECRET_KEY` | same |
| Laravel `APP_KEY` | `php artisan key:generate --show`; edit `.env`; `deploy_patch.sh` |
| JWT secret (checker does NOT carry state) | generate hex, edit config, `deploy_patch.sh` |
| JWT secret (checker DOES carry state) | **do not rotate during play** |
| DB password | **1.** `ALTER USER ... PASSWORD ...` inside DB  **2.** edit service config  **3.** restart service **only** (not DB) |
| Shared root password | `passwd` (only at T−2h, not during play) |

---

## 10. Dashboard

| Situation | Command |
|---|---|
| Open defense tmux | `./dashboard.sh defense` |
| Open offense tmux (laptop) | `./dashboard.sh offense` |
| Open both | `./dashboard.sh all` |
| Open lab practice | `./dashboard.sh lab` |
| Reattach | `tmux attach -t adctf` |
| Stop | `./dashboard.sh stop` |
| Navigate panes | `Ctrl-b <arrow>` |
| Zoom pane | `Ctrl-b z` |
| Next / prev tab | `Ctrl-b n` / `Ctrl-b p` |
| Detach (keep running) | `Ctrl-b d` |

---

## 11. Practice lab (WSL / Linux)

| Situation | Command |
|---|---|
| Start lab | `python3 lab/lab.py --teams 4 --tick 10 --port 9000 &` |
| Scoreboard | `watch -n5 "curl -s 127.0.0.1:9000/scoreboard"` |
| Lab with team 2 & 3 patched | `python3 lab/lab.py --teams 4 --tick 10 --patched 2 3 &` |
| Switch config.env to lab mode | `cp config.env config.env.gamemode.bak; cp lab/lab.env config.env` (adjust missing fields) |
| Switch config.env back to game | `cp config.env.gamemode.bak config.env` |
| Simulate DOWN for our box (15 s) | `sudo iptables -I INPUT -i lo -p tcp -d 127.0.1.1 --dport 8000 -j DROP; sleep 15; sudo iptables -D INPUT -i lo -p tcp -d 127.0.1.1 --dport 8000 -j DROP` |
| Simulate flag-leak | `curl -s 127.0.1.2:8000/note/<id> -H "X-Token: $(curl -s -d '' 127.0.1.2:8000/register \| python3 -c 'import json,sys;print(json.load(sys.stdin)[\"token\"])')"` |
| Panic reset iptables | `sudo iptables -S \| grep 127.0.1.1 \| sed 's/^-A /-D /' \| while read r; do sudo iptables $r; done` |

**Note:** In the lab, all 4 team services are threads in one `lab.py` process. `pkill -f "127.0.1.1 --port 8000"` matches nothing. Use the iptables trick above.

---

## 12. Shutdown

| Situation | Command |
|---|---|
| Stop lab + farm + dashboard | `./dashboard.sh stop; pkill -f lab/lab.py; pkill -f offense/runner; pkill -f offense/submitter` |
| Stop watchers | `pkill -f defense/monitor.py; pkill -f defense/watch_host.py; sudo pkill -f defense/flag_watch; sudo pkill -f defense/pcap_capture; sudo pkill -f tcpdump` |
| Confirm clean | `ps -ef \| grep -E 'lab\.py\|runner\|submitter\|monitor\.py\|watch_host\|flag_watch\|pcap_capture\|tcpdump' \| grep -v grep \|\| echo clean` |
| Save finals logs (19:00) | `tar -czf finals-logs-$(date +%H%M).tgz logs/ pcaps/ backups/` |

---

## 13. `config.env` fields

| Field | Example |
|---|---|
| `TEAM_ID` | your number |
| `VULNBOX_IP` | your own box (runner skips) |
| `GAMESERVER_IP` | never block |
| `ADMIN_IPS` | space-sep, your laptops |
| `SERVICE_PORTS` | `"8080 1337 5000"` |
| `SERVICE_DIRS` | `"/root/svc1 /root/svc2"` |
| `FLAG_REGEX` | `[A-Z0-9]{31}=` |
| `SUBMIT_MODE` | `http` or `tcp` |
| `SUBMIT_URL` / `SUBMIT_TOKEN` | http |
| `SUBMIT_HOST` / `SUBMIT_PORT` | tcp |
| `SUBMIT_BATCH` | from rulebook |
| `SUBMIT_MIN_INTERVAL` | from rulebook |
| `FLAG_LIFETIME_SECONDS` | ticks × `TICK_SECONDS`; `0` = never drop |
| `FLAG_IDS_URL` | gameserver `/flagIds` |
| `NAT_MODE` | `1` if all traffic from one router IP |
| `TICK_SECONDS` | from rulebook |
| `ROUND_START` | `"13:00+04:00"` — **include zone** |

---

## 14. The 9 hard rules

1. Never roll data back (`down -v`, `restore --full`).
2. Never block `$GAMESERVER_IP`.
3. Never run exploits from the vulnbox.
4. Never raise `runner.py --workers` or `--per-team`.
5. Never share flags, exploits, or vulnerabilities outside the team.
6. Freeze patches at 19:00.
7. Every patch via `PROBE=1 LOCK=1 deploy_patch.sh`.
8. Every block starts `--dry`.
9. No AI during the game.

---

## 15. Appeals

By captain or coach, in writing, English, within **30 minutes** of preliminary results. Attach `logs/monitor.log` + `pcaps/`.
