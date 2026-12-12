# Local practice lab

Everything binds to 127.x. One process plays gameserver, checker and N team vulnboxes running
the toy notes service (one deliberate access-control bug, described in `notes_service.py`).

    python3 lab/lab.py --teams 4 --tick 10            # terminal 1
    set -a; source lab/lab.env; set +a                # every other terminal
    python3 offense/runner.py                         # terminal 2
    python3 offense/submitter.py                      # terminal 3
    watch -n5 curl -s 127.0.0.1:9000/scoreboard       # terminal 4

Drills
1. Offense loop: watch attack points grow; `python3 offense/submitter.py --stats`.
2. See a fix work: restart the lab with `--patched 2 3`; those teams stop yielding flags.
3. Monitoring: `python3 defense/monitor.py --host 127.0.1.2 --http 8000=/health=ok`.
4. Code review: `python3 defense/code_scan.py lab/` then find the bug by reading `notes_service.py`.
5. Traffic (needs root): `sudo -E defense/pcap_capture.sh lo`, then
   `python3 defense/pcap_search.py pcaps/*.pcap --flag-out --grep '^GET /note/' --show`.
6. Patch hint: `defense/block.sh "<string the exploit sends>"`; the owner reads `logs/patch-hints.txt` and patches the service code (Rules §6.2). The old filter_proxy sidecar is disabled under GCC Dubai 2026 Rules §6.3/§8.9.

On loopback every client appears as 127.0.0.1, the same as an event that NATs all traffic through
one router: you cannot tell checker from attacker by address, only by request shape.

For a fuller rehearsal with real past services, self-host ForcAD (fetched by
`tools/fetch_offline.sh` into `offline/repos/ForcAD`) on your own machines.
