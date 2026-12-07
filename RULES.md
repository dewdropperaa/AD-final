# Event rules -> what we do about each

| Rule | Consequence for us |
|---|---|
| No attacks outside opponents' designated servers | `offense/teams.txt` holds vulnbox addresses only. Never put the gameserver, router, scoreboard or another team's laptops in it. |
| No DoS, no excessive traffic | `runner.py` caps concurrent runs (`--workers 32`, `--per-team 2`) and runs each exploit once per tick. Do not raise these or add retry loops inside exploits. No fuzzers, directory brute-forcers or port sweeps against other teams. |
| No deleting flags, no disrupting other teams' services | Exploits read flags and nothing else. No writes, deletes, shutdowns, fork bombs, password changes or planted backdoors on other boxes, even when the bug allows it. |
| No sharing flags, exploits or vulnerabilities between teams | Keep `flags.db`, exploits, pcaps and notes on team machines only. No public repo, paste site or shared channel. |
| No unauthorized external help; screens are recorded | Everything here runs offline. Ask the organisers in the Discord ticket BEFORE the event whether prepared tooling like this kit is allowed, and whether any online resource is. AI assistance is out during the game. |
| No interfering with monitoring / the competition | Never block or special-case the checker, never tamper with flags the checker stored, keep every service fully functional. Filter on attack content only; no IP blocks of teams. |

## Questions to send the organisers (answers land by Dec 11: fill config.env from them)

1. Flag format (regex) and flag lifetime in ticks.
2. Tick length and how many flags per service per tick.
3. Submission: URL or host:port, auth token, batch size, rate limit, response strings.
4. Is there a flag-id / attack-info endpoint? URL and JSON shape.
5. Network: team address scheme, VPN type, is traffic NATed through one router (`NAT_MODE=1`)?
6. Vulnbox: access method, services in Docker or on the host, may we reboot / reinstall?
7. Are traffic filters / WAF-style proxies allowed? Is filtering by source IP forbidden?
8. Scoring formula: weight of attack vs defense vs SLA, and what counts as SLA loss.
9. Is bringing prepared scripts allowed, and is internet available during the game?
