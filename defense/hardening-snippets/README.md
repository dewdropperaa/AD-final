# Runtime and web hardening snippets

These are reviewed examples, not drop-ins for every host. Confirm paths, listener addresses,
ModSecurity rule IDs, supported directives, and application compatibility before enabling.
Back up the active configuration, run the relevant config test (`nginx -t`, `apachectl configtest`,
`php-fpm -t`, or `augenrules --check`), then gracefully reload and run the service checker.

## Installed software and CVEs

The kit already has an offline package/dependency scan:

1. Before deployment, refresh the scanner and its vulnerability database on a connected prep
   machine: `tools/cve_scan.sh update`.
2. On the box, run `tools/cve_scan.sh scan` and inspect `logs/cve-report.txt`.
3. Update only affected packages to vendor-supported patched versions. Do not blanket-upgrade
   packages during a game: compatibility, repository state, and service availability are host
   specific. Stage application changes through `defense/deploy_patch.sh` with the service's
   `checker_probe.py` configured.

The scanner reports only vulnerabilities present in its local database. Verify the CVE IDs and
vendor advisories independently; the snippets below implement the requested defenses but do not
assert that a cited CVE is real or applicable to a particular host.

`defense/php-hardening.sh` audits by default. `sudo -E bash defense/php-hardening.sh --apply`
backs up each discovered `php.ini` and FPM pool file, creates managed `conf.d` overrides, validates
PHP/FPM/Apache configuration, gracefully reloads active services, and restores the previous files
if validation, reload, or declared `SERVICE_PORTS` checks fail. It does not install or upgrade packages.
Run it in a maintenance window after validating the service's checker flow; a listening port is
not proof that application data or flag storage still works.

## Web server and ModSecurity

- Add `nginx-fastcgi-keep-conn.conf` inside every PHP FastCGI location; do not include it at
  `http` or `server` scope. Test with `nginx -t` before a graceful reload.
- `apache-proxy-fcgi.conf` is an example for `127.0.0.1:9000` and `/var/www/html`. Change both
  values to match the active PHP-FPM endpoint and document root. Check that `mod_proxy_fcgi` is
  enabled, then run `apachectl configtest`.
- Install `REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf` before CRS rules. Ensure request-body
  inspection is enabled and body limits do not silently skip inspection. Select rule IDs that
  are unique in the local ModSecurity configuration.

## Runtime guards

- `json_hardening.py` exposes an explicit `loads_untrusted` helper instead of globally monkey
  patching `json.loads`; callers should use it only at untrusted JSON boundaries. Rejecting this
  key can break legitimate payloads that use it, so test the application schema first.
- The Java filter is intentionally configured per application below. Replace the sample allowlist
  with the exact serialized DTO classes the app requires; do not broaden it to `*`.
- Copy `vips_hardening.rb` to `config/initializers/vips_hardening.rb`. Upgrade the system libvips
  before deploying it: an old library intentionally prevents Rails from booting.

Example `JAVA_TOOL_OPTIONS` value (replace the DTO package and add any strictly necessary JDK
types; the final `!*` rejects everything not explicitly allowed):

```sh
JAVA_TOOL_OPTIONS='-Djdk.serialFilter=!com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl;java.base/java.lang.String;java.base/java.lang.Integer;java.base/java.lang.Long;java.base/java.lang.Boolean;java.base/java.util.ArrayList;java.base/java.util.HashMap;com.example.app.dto.*;!*'
```

Only retain Java native deserialization where required. A filter does not make arbitrary
deserialization a preferred data format.

## Auditd

`auditd-hardening.rules.example` shows directory watches for Python packages, Ruby gems, and a
PHP web root, plus `execve` rules for all child processes under UID 33 (`www-data` on common
Debian/Ubuntu installs), including shells, Python, and netcat. Replace paths and UID with values
discovered on the target. The directories must exist. The process rules can be high-volume; review
audit backlog limits, install as a uniquely named file under `/etc/audit/rules.d/`, run
`augenrules --check`, then load rules during a monitored maintenance window. Check events with
`ausearch -k py-site-packages`, `ausearch -k ruby-gems`, `ausearch -k php-webroot`, and
`ausearch -k webserver-exec`.

The process rules record `execve` activity but do not prevent execution and do not capture shell
built-ins or code run inside an already-running process. They are visibility controls, not a
substitute for restricting the web account's permissions.
