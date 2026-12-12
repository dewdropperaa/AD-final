# GCC Cybersecurity Dubai 2026 — rules the kit works inside

Full rulebook (English prevails over any translation): `Global Coding Championship —
Cybersecurity Dubai 2026 Rules EN.pdf`, section numbers quoted below.

The competition is an on-site Attack-Defence CTF: 20 teams + NPC, 6 hours total,
300 scoring rounds of 60 seconds each (§2.1). Flags: `[A-Z0-9]{31}=` (32 chars
including the equals sign), valid for 5 rounds (§4.1-4.2). Submit a JSON array of
up to 100 flags to `/flags` with `X-Team-Token`: quota 200 flags/s per team,
burst 400, per-request body ≤ 10 KiB (§4.3-4.4). Scoreboard `/api/*` endpoints
rate-limit 150 req/s per IP, burst 60 (§4.5). All of this is already encoded in
`config.env`.

## What the kit MUST NOT do (and how we obey each rule)

| Rule | What the kit now does |
|---|---|
| **§3.6** attacks only from personal laptops, never from the vulnbox | `dashboard.sh offense` runs `runner.py` + `submitter.py` on a laptop; `dashboard.sh defense` runs on the vulnbox and has no attacking tools |
| **§3.7** no external computing (VPS, cloud) | Everything in the kit is stdlib Python + bash; no cloud calls. `tools/fetch_offline.sh` runs once before the event, then nothing touches the internet |
| **§6.2** input validation in the service code is allowed; blocking a request shape while leaving the bug is not | `defense/code_scan.py` points owners at risky lines; `defense/deploy_patch.sh` applies the patch with a checker-style probe and auto-rollback |
| **§6.3** / **§8.9** no separate inbound proxy, no WAF | `defense/filter_proxy.py` is **disabled**: it exits with REFUSED. `defense/block.sh` no longer touches a proxy; it only appends a hint to `logs/patch-hints.txt` for the owner to patch in-service |
| **§7.4** / **§8.1-§8.3** no AI except signed-out Google AI Mode; no signed-in external services | The kit uses no AI, no remote APIs. Remote repos and Matrix/Gitea must stay on the **local** competition network (§7.5) |
| **§8.4** no outside help, no cross-team flag/exploit sharing | `flags.db`, exploits, pcaps and notes live on team machines only |
| **§8.5** no DoS, no destructive activity | `runner.py` is throttled (`--workers 32`, `--per-team 2`, one pass per `TICK_SECONDS`); exploits read flags, never write |
| **§8.6** no attacks on the organiser's infrastructure | Scoreboard scraper polls `/api/*` once per 30 s; the gameserver address is never in `offense/teams.txt`; the firewall helper no longer blocks any address |
| **§8.7** no persistence on an opponent's infrastructure | Exploits read flags out, nothing else. Review every new exploit for side effects before it goes into `offense/exploits/` |
| **§8.8** no traffic redirection to an opponent | We run no network address translation of our own |
| **§8.10** no changes to settings on organiser-owned accounts | At the briefing, captain asks which accounts belong to the organiser. `defense/harden.sh --apply` now refuses to flip `PasswordAuthentication no` unless `ADCTF_SSH_LOCKDOWN=1` is set (only set that after you have confirmed root is your account). Never remove entries from any organiser account's `~/.ssh/authorized_keys`. Never run `passwd` on an organiser-owned account. |
| **§8.11** no changes to iptables / nftables / `/etc/network/*` on the vulnbox | `defense/firewall.sh apply` and `confirm` **refuse**; only `status` (read-only) and `flush` (remove any leftover ADCTF chains) still work. `harden_all.sh` no longer calls the firewall |
| **§8.12** no tampering with rsyslog or auditd | We do not change them. `defense/hardening-snippets/auditd-hardening.rules.example` is a reference document, nothing installs it automatically |
| **§8.13** no interference with screen streaming | Nothing in the kit touches the organiser's recording agent |
| **§8.14-§8.17** no personal devices, no unauthorised electronics | Enforced by the players, not the kit |
| **§9.6-§9.7** grant inspection access on request | Captain + Ops answer; refusal = immediate team disqualification |

## Penalties we must avoid at all costs

From Appendix 1:

- **Immediate team disqualification**: using AI outside §7.4, outside help, DoS /
  destructive activity, attacking the organisers' infrastructure or an opponent
  outside the services, persistence on an opponent, refusing an inspection,
  deliberately disabling screen recording.
- **10 min team suspension (30 min on repeat; disqualification if kept after
  being told)**: changing protected settings (iptables/nftables, `/etc/network/*`,
  organiser accounts), blocking traffic with an inbound proxy / WAF, keeping a
  prohibited defence in place after correction.
- **10 min individual suspension**: attacking from the vulnbox, attacking before
  scoring opens, using a prohibited device.
- **Official warning (→ 30 min, → disqualification on repeat)**: breach of the
  device-storage rules.

If the technical team flags a kit behaviour, fix it on the spot under their
supervision. Do not reinstate the previous version — that escalates to
disqualification.

## Open items to confirm at the briefing (fill `config.env` immediately after)

1. **Submission method** on `/flags` — §4.3 names the endpoint but not the verb.
   `SUBMIT_HTTP_METHOD="PUT"` is a guess; verify with a `submitter.py --once`
   during the 30-minute preparation phase.
2. **Accepted response strings** — §4.6 only lists the three failure strings.
   Verify the exact "accepted" wording and tighten `offense/submitter.py`'s
   `classify()` loose-match set once you see the first real reply.
3. **Flag-ids / attack-info endpoint** — the rulebook does not promise one. If
   the Organiser announces one, set `FLAG_IDS_URL`; if not, leave it blank and
   the runner handles it.
4. **Team addressing scheme** — the Organiser gives the opponent addresses at
   scoring time (§3.3). Generate `offense/teams.txt` from the given scheme and
   leave the gameserver and our own vulnbox out of it.
5. **External-access measures** — the Organiser may impose an allowlist and /or
   HTTPS inspection (§3.8, Appendix 2). If HTTPS inspection is on, install the
   Organiser's CA certificate when told, verify the SHA-256 fingerprint through
   the separately announced channel, and never bypass it.

## Where the actual defence happens

Patching the **service's own code** is the only allowed fix (§6.2, §6.3 covers
the proxy that ships *inside* the service bundle such as nginx). Workflow:

1. Traffic finds a flag leaving — `defense/pcap_search.py pcaps/*.pcap --flag-out --show`.
2. Record the attack string for the owner — `defense/block.sh "<string>"` appends
   to `logs/patch-hints.txt` (no iptables, no proxy).
3. Owner patches the service — `defense/deploy_patch.sh DIR PATCH PORT "RESTART"`
   with `checker_probe.py` gating and auto-rollback.
4. Watch the next few rounds on the scoreboard; if SLA drops, deploy_patch has
   already undone the patched files (data is kept so no flags are lost; §4.2).
