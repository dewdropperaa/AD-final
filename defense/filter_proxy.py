#!/usr/bin/env python3
"""Separate-process inbound filter. DISABLED under GCC Dubai 2026 rules.

Rules §6.3 — "Installing a separate inbound proxy to filter traffic is prohibited."
Rules §8.9 — "Participants must not block inbound competition or operational traffic,
             including through an inbound proxy or WAF, or defend services using
             methods outside section 6."

Allowed alternatives (do these instead):
  - Validate inputs in the SERVICE code (regex or parser). Rules §6.2 permits this.
  - Patch the proxy that ships INSIDE the service bundle (nginx, apache, envoy).
    Rules §6.3 permits patching a bundled proxy.
  - See defense/hardening-snippets/ for runtime guards, ModSecurity exclusions, PHP
    hardening, and auditd watches.

Running this file still exits 1 with the reference, so anyone who tries to launch it
from a script, cron or shell shortcut gets a clear message instead of silently binding.
"""
import os
import sys

MSG = (
    "REFUSED: defense/filter_proxy.py is a separate inbound proxy, forbidden by\n"
    "GCC Dubai 2026 Rules §6.3 and §8.9. Patch the service's own code or its\n"
    "bundled proxy instead (see defense/hardening-snippets/ and RULES.md).\n"
    "Penalty: 10 min team suspension, disqualification if kept after being told.\n"
)


def main():
    sys.stderr.write(MSG)
    return 1


if __name__ == "__main__":
    if os.environ.get("ADCTF_ALLOW_FILTER_PROXY") == "offline-selftest":
        # The offline test harness may still import this module; do nothing then.
        sys.exit(0)
    sys.exit(main())
