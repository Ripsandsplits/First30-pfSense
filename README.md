**First30 pfSense Toolkit 0.7.0**

Open **menu 17** for [encrypted backups and configuration recovery](RECOVERY.md). Use **1** in that submenu to create an encrypted copy, then **3** to verify it. Existing plaintext backups remain in place.

This kit provides separate commands for an opening audit, local password rotation,
session removal, staged management restrictions, and individual service restarts.
Run it from console menu option 8 on a practice pfSense VM first.

Running `./pf-start.sh` or `sh pf-start.sh` without arguments in a terminal opens
a numbered menu. Choose a tool, follow its prompts, and press Enter after it
finishes to return to the menu. Select `0` to exit. The menu lists every tool,
including a management-access submenu and a browser for saved logs and reports.
`sh pf-start.sh menu` explicitly opens the same menu.

Tools that change credentials, sessions, services, or rules show a preview and
prompt before applying it. Reboot requires typing `REBOOT`. Existing command-line
options still work. With redirected input/output, no arguments retain the audit
default; use an explicit command such as `audit` in scripts or pipelines.

Version 0.6.0 introduced **15: local user access** and **16: SSH key access**. Both
offer numbered multi-selection, previews, disable/re-enable actions and a
configuration fingerprint to reject a selection if the saved configuration
changes while you review it. No entries are selected by default.

**1. Download the kit and run the opening audit**

If Git is already available on the practice firewall, clone this repository:

```sh
cd /root
git clone https://github.com/Ripsandsplits/First30-pfSense.git
cd First30-pfSense
./pf-start.sh
```

For an existing clone, update it with `git pull --ff-only origin main` from
`/root/First30-pfSense`. If you transfer an archive instead, use an approved
transfer method and extract the entire kit under `/root` with `tar -xf FILE`.

Keep the whole directory together. The launcher loads the PHP files under `lib`.
It requires root/UID 0, the pfSense PHP CLI, and current configuration APIs such
as `config_get_path()`. Optional commands also check their native service/session
APIs. A missing API produces an error that identifies the required adaptation.

Choose **1** for the opening audit, or run `sh pf-start.sh audit` directly. It
saves an audit report and a protected configuration backup. Menu actions run
through the same launcher and native checks as their command-line equivalents.
The menu and log browser hold no operation lock while waiting for input, so the
management rollback watchdog can still run. Open a fresh SSH login for the
management confirmation step, as required by the existing workflow.

The account/key selection menus also release the operation lock while waiting.
Each preview/apply child command obtains the normal lock for its own operation.

**Readable console output**

Audit results, account status, service lists, session information, password
rotation previews, connectivity checks, and management plans use labeled tables.
Long values wrap to the console width, with a 78-column default. Set `COLUMNS`
for another width when needed. Keys and filenames are retained in full.

Add `--json` to a command to retain the original JSON sections for scripts.
Status messages still appear as text. Saved JSON reports and action logs keep
their original structure. For example:

```sh
sh pf-start.sh audit
sh pf-start.sh services --json
```

**View saved logs and reports**

Select **11** from the main menu. A numbered list shows the newest files first,
including audit reports, action logs, native-warning diagnostics, management
watchdog logs, transaction state, and other saved JSON/log/text reports under
`/conf/pf-start`. Choose a number to view it. Use `n`/`p` for the next/previous list
page, `r` to refresh, and `0` to return. In the viewer, use arrows or Page Up/Page
Down to scroll and `q` to return. Small files may fit on one screen and return
immediately. If `less` is unavailable, a simple paged viewer is used instead.

The viewer formats saved JSON and JSONL reports as tables without editing the
files. Use `logs --file LOG_KEY --raw` to print the original file bytes. Other
text logs retain their original contents. Malformed JSON and files larger than
8 MiB are shown as text. Credential recovery files such as
`config.xml` and `master.passwd.reference` are excluded; symbolic links and files
owned by another user are skipped. Native system logs outside `/conf/pf-start`
remain available through the pfSense GUI. Log viewing works without loading the
native configuration APIs, including when an audit cannot start.

The same browser and files are available directly:

```sh
sh pf-start.sh logs
sh pf-start.sh logs --list
sh pf-start.sh logs --file LOG_KEY
sh pf-start.sh logs --file LOG_KEY --raw
```

Use a key from `logs --list` for `--file`. When redirected, `logs` lists files and
`logs --file LOG_KEY` prints the readable report without interactive paging;
`--raw` preserves the exact file contents.

The audit includes privileged accounts and why they were selected, effective
local group privileges, SSH key-line digests, management settings, interfaces,
routes, listening sockets, active PF/NAT rules, terminal metadata, and service
status. Configuration review hints identify scheduled jobs, installed packages,
and early/after-boot commands. Inspect those entries in the GUI and compare them
with the approved configuration baseline. Package-specific persistence and arbitrary sudo policies
still need a human review.

Audit reports, backups, transaction state, and a timestamped action log are kept
under `/conf/pf-start`, with root-only permissions. The backup `config.xml`
contains sensitive credentials, hashes, certificates, and keys. Keep it inside
your approved administration environment. GUI session reports show opaque hashes
of session filenames, rather than usable session-cookie identifiers. The saved
session-file list can include anonymous browser sessions.

Version 0.2.1 addresses the audit warnings reported on pfSense CE 2.9.2. The
configuration loads before native authentication indexing, and groups without a
saved member list are handled directly. GUI-session inspection reads the native
PHP configuration without starting or committing a browser session. The launcher
uses `/usr/local/etc/php.ini`, matching the native PHP-FPM startup configuration.

Warnings from native pfSense libraries during startup, configuration refresh, or
service inventory are counted and saved in a private `native-warnings-*.json`
file. The audit records its path in `native_warnings.details_file` and flags the
affected inventory for review. Other commands save those details under
`/conf/pf-start/diagnostics`. These warnings can indicate incomplete inventory;
compare the affected entries with the GUI and application checks. The kit's own
warnings and fatal errors remain visible. No pfSense system files are edited.

Each run also saves `master.passwd.reference` as a protected reference for OS-only
accounts. It contains password hashes. Use the console and native account tools
for recovery; restoring this reference requires rebuilding the OS account databases.

**2. Review and rotate local credentials**

**Enter the provided default when you receive it**

1. Open `./pf-start.sh` and choose **14**, then **1**.
2. Enter the provided initial default password twice. Typing is hidden, including
   the confirmation. Spaces, capitalization, and punctuation are significant.
3. The menu shows only whether a provided default is set. Run **1** for an
   audit; matching accounts have `known_default: true`.
4. Choose **3** to rotate passwords. Answer **y** to the question about limiting
   rotation to known defaults, review the selected accounts, and apply when ready.

The supplied value supplements `pfsense`, each account's username, and empty
passwords. Matching compares local password hashes without attempting a login.
The normal privilege selection still applies, and disabled, expired, or locked
accounts remain excluded from rotation. Entering the default does not change
any account. Each selected account still gets a separate native new-password
prompt, and the usual backup and verification steps still run.

The provided default is kept only in memory for the current menu session.
It is not placed in command arguments or environment variables, added to kit
files, or included in reports/logs. Reports record only the boolean
`competition_default_supplied`. Clearing it with **14**, then **2**, removes it
from later checks. A blank entry or mismatched confirmation keeps the previous
setting. Exiting the menu forgets it; re-enter it after reopening the menu or
using another SSH session. Direct commands outside that menu use the built-in
checks. The input parser limits values to 4096 bytes; your terminal may impose a
shorter line limit. An empty default is already covered by the built-in
empty-password check.

Preview the default selection. It includes local administrators, root-capable GUI
privileges, UID-0/wheel accounts, and shell users because they may have sudo rights.
Disabled, expired, and locked accounts are excluded from rotation.

```sh
sh pf-start.sh rotate
sh pf-start.sh rotate --apply
```

Each selected account receives its own interactive native password prompt. The
built-in administrator updates root's password through pfSense. Passwords are
never passed as command arguments or stored by the kit. The native tools still
operate within the firewall's normal logging and configuration history.

For a smaller scope, use explicit usernames. These select only the named accounts.

```sh
sh pf-start.sh rotate --user admin
sh pf-start.sh rotate --user admin --apply
```

To target only passwords matching the enabled default checks, add
`--defaults-only` (or answer **y** to that question in the menu). A custom password
may still be known to other people, so choose the scope using the approved account
inventory and your administration plan.

The kit verifies that the hash changed, the account's identity/disabled/expiration
state stayed consistent, and managed OS hashes match the configuration. It also
checks root synchronization. Open a NEW login to verify the actual authentication
path. Keep your console available until that succeeds.

Remote GUI authentication and HA synchronization block password rotation until
the handler is adapted for that deployment. LDAP/RADIUS passwords, VPN secrets,
and SSH authorized keys are separate credentials. Review SSH keys through User
Manager. Existing keys can authenticate after a password change.

A failure stops the remaining password sequence and reports the verified changes.
Earlier successful changes remain active. A native tool can change a password
before reporting a failure, so inspect the account whose attempt was interrupted.
Retry using the credentials that are now active. Coordinate with teammates and
avoid concurrent GUI configuration edits during password rotation.

**2a. Select users and SSH keys to disable or re-enable**

Run `sh pf-start.sh`, then select **15** for users or **16** for SSH keys:

1. Choose **1** to disable entries, **2** to re-enable entries, or **3** to list.
2. Read the numbered table. Enter row numbers separated by spaces or commas,
   such as `2 4` or `2,4`. Enter `0` or leave the selection blank to cancel.
3. Review the exact account names or key fingerprints in the preview. The
   key table shows owner, type, OpenSSH SHA256 fingerprint, comment and status.
   Quoted key restrictions are retained; forced-command option values and full
   key bodies are not printed.
4. Confirm the change. Disabling access also asks you to verify that recovery
   console access is available. Applying without that confirmation is refused.
5. Open a fresh login to check the intended result. Existing terminal, GUI and
   VPN sessions are not ended by these operations; revoke sessions separately.

The user list includes configured local users and privileged OS-only accounts.
**UID-0, built-in system and detected operator accounts cannot be disabled.**
OS-only accounts are listed for review and require native administration tools.
The user handler checks the login name, terminal accounting and process ancestry
to protect a non-root login that used `sudo` or `su`. Disabling the last enabled
local administrator is refused. Re-enabling removes the disabled flag without
granting new privileges or clearing an expiration date; an expired or non-shell
account can remain unable to log in to SSH.

SSH key selection applies to entries in **User Manager's authorized-keys field**.
Disabling replaces the selected entry with a tagged, inactive comment containing
the recoverable original line. This persists in `config.xml` and lets the same
menu re-enable it with its original options and comment. Ordinary comments and
unselected entries are retained; line endings are normalized to LF. Key IDs can
change after an edit, so list keys again before re-enabling them. If the same key
material appears elsewhere, the preview reports how many unselected active
copies will remain. A malformed or unsupported key line is visible for review
but is not automatically enabled or disabled.

Both workflows use native configuration and `local_user_set()` synchronization,
with a protected backup before applying. They check saved configuration, native
account identity/lock/shell state and generated `authorized_keys` files. Key
changes also verify that unrelated OS account state and root's password remain
unchanged. HA synchronization, remote GUI authentication, mismatched account
hashes, unexpected key paths, symlinks and runtime keys that differ from User
Manager block automated changes. This avoids silently overwriting OS-only keys
or unrelated account changes. Keys in custom SSH locations and remote directory
identities remain outside this handler.

Direct commands are available too:

```sh
sh pf-start.sh users
sh pf-start.sh users-disable --user oldops
sh pf-start.sh users-disable --user oldops --console-ready --apply
sh pf-start.sh users-enable --user oldops --apply
sh pf-start.sh keys
sh pf-start.sh keys --user admin
sh pf-start.sh keys-disable --key KEY_ID
sh pf-start.sh keys-disable --key KEY_ID --console-ready --apply
sh pf-start.sh keys-enable --key KEY_ID --apply
```

Use real names and a full key ID from the current list; repeat `--user` or `--key`
for multiple selections. The interactive menus supply `--expect-config HASH`
automatically to bind apply to the reviewed configuration. Direct command users
can pass the `config_sha256` from a preview for the same check.

Native account updates can fail after configuration or some OS state has changed.
The handler stops and records `access-change-needs-review` with the backup path;
it does not claim an automatic rollback. Use console access and User Manager to
reconcile the selected accounts before retrying. For an ordinary successful
change, use the matching re-enable action to undo it. Earlier backup files remain
available for native configuration recovery.

**3. Review and remove unwanted sessions**

```sh
sh pf-start.sh sessions
sh pf-start.sh sessions-kill --tty pts/2
sh pf-start.sh sessions-kill --tty pts/2 --apply
```

Choose a terminal that actually appears in your inventory. To signal every other
detected interactive terminal, use `sessions-kill --others`, then add `--apply`
after reviewing the preview. The kit protects the operator's current terminal,
captures before/after metadata, and sends SIGTERM. A process may ignore SIGTERM;
inspect the after-report. Background processes and SSH connections without a
terminal remain visible in the process snapshot and require separate review.

GUI sessions have a separate command. Use an opaque key from `sessions`.

```sh
sh pf-start.sh gui-revoke --session SESSION_KEY
sh pf-start.sh gui-revoke --session SESSION_KEY --apply
sh pf-start.sh gui-revoke --all --apply
```

This briefly stops PHP-FPM, removes the selected saved PHP session files, and
restarts PHP-FPM if it was running. Other browser requests can be interrupted.
All-session revocation affects every file-backed PHP session in that GUI session
directory. Custom session handlers, nested storage layouts, PHP-FPM session
overrides, or included pool configurations require manual verification. An audit
records this limitation in `gui_session_warning`; revocation stops before
disrupting PHP-FPM or deleting sessions.
The kit restores PHP-FPM through the native restart script even if deletion fails.
If the GUI recovery fails, use the console's Restart PHP-FPM option.

**4. Stage management restrictions using your actual topology**

Identify every management ingress interface, the actual GUI/SSH TCP ports, and the
source addresses authorized administrators and support staff will use. Include any
monitoring or support sources that need those management services. A port forward
to an internal web server has a different destination from the firewall itself.
Choose the ports carefully when the firewall also hosts HAProxy or another monitored
application. Only the selected interfaces and TCP ports are restricted.

The address `192.0.2.10` below is a documentation example. Replace it with the
management source address as the firewall sees it. Replace the interface/ports
as needed. Repeat `--allow` and `--interface` for additional sources/interfaces.
IPv6 sources use their IPv6 CIDR. The kit blocks unmatched sources in BOTH IP
families when enforcing the selected ports, including when only IPv4 is allowed.

```sh
sh pf-start.sh management-stage --interface lan --allow 192.0.2.10/32 --ports 443,22 --timeout 300
```

After reviewing that plan and verifying recovery-console access, stage it.

```sh
sh pf-start.sh management-stage --interface lan --allow 192.0.2.10/32 --ports 443,22 --timeout 300 --console-ready --apply
```

Staging adds runtime allow rules while keeping existing restrictions and the
anti-lockout setting intact. It prints a transaction token and arms a watchdog.
The timeout is for the ENTIRE stage/enforce/confirm sequence. It accepts 60 to
600 seconds, with 180 seconds as the default.

Open a fresh allowed management connection, then replace `TOKEN` with the printed
token and enforce the trial.

```sh
sh pf-start.sh management-enforce --token TOKEN --access-tested --apply
```

Enforcement adds quick floating blocks below the explicit source allows, limited
to inbound TCP management ports addressed to the firewall. It disables automatic
LAN anti-lockout in the trial when that protection would override the selected
scope. All business rules are retained. Existing states are left to the native
filter reload behavior; the kit never requests a blanket state-table flush.

Test another NEW GUI/SSH login after enforcement. Existing connections can keep
working through existing PF states even when a new connection would fail. If
confirming over SSH, use a new connection, with SSH connection multiplexing
disabled. The kit rejects confirmation using the same SSH connection tuple as
the enforcement command. When running from the console, `--access-tested` is your
assertion that you tested a fresh remote login.

```sh
sh pf-start.sh management-confirm --token TOKEN --access-tested --apply
```

Confirmation saves the tested rules. Until that point, the trial exists in the
runtime ruleset and is absent from the saved configuration. The watchdog reloads
saved rules when an unconfirmed trial expires. A reboot before confirmation also
loads the saved configuration. Other GUI/package filter reloads may replace a
runtime trial; the kit checks expected rule labels before confirming.

Inspect or roll back a pending trial with these commands.

```sh
sh pf-start.sh management-status
sh pf-start.sh management-rollback --token TOKEN --apply
```

Other mutating kit commands are blocked during a pending trial. The kit detects
saved-configuration edits between staging and confirmation. Rollback preserves
unrelated saved changes, and handles a partial commit by removing this transaction's
tagged rules and restoring the anti-lockout field it changed. Old watchdogs leave
confirmed transactions alone. If a timeout recovery fails, the pending state and
watchdog log remain available. A subsequent kit command retries an expired trial's
rollback. Native reload or boot failure can still require console recovery.

HA synchronization blocks automated management changes. Confirming across peers
requires a topology-specific procedure.

**5. Restart a selected service and verify it**

```sh
sh pf-start.sh services
sh pf-start.sh service-restart --service SERVICE_KEY
sh pf-start.sh service-restart --service SERVICE_KEY --apply
```

Replace `SERVICE_KEY` with the opaque key from the service inventory. Keys include
instance identity so separate OpenVPN instances can be distinguished. The kit
uses pfSense's service controller and checks whether the target reports running.
If it cannot distinguish entries, it stops and directs you to the GUI.

The special key `gui` restarts the GUI web server and PHP-FPM.

```sh
sh pf-start.sh service-restart --service gui --apply
```

Verify application behavior and availability after each restart. A running process
does not establish that the application is working for clients.

**6. Check reachability and keep a change record**

```sh
sh pf-start.sh check --tcp 192.0.2.20:443 --tcp 192.0.2.30:25
```

Use real service endpoints in place of these documentation addresses. IPv6 uses
`--tcp '[2001:db8::20]:443'`. These probes run from the firewall and verify only TCP
reachability. Check content, authentication, DNS behavior, and availability from the
required client network too. The command exits 2 when a target fails.

Review `/conf/pf-start/actions.jsonl` and the run directories after a change. They
record timestamps, selections, attempted changes, and verification outcomes. The
kit retains logs and evidence. Protect backups and reports under your retention policy.

**7. Reboot only when deliberately selected**

```sh
sh pf-start.sh reboot --console-ready --apply
```

This saves a backup, logs the request, and reboots. It interrupts traffic, VPNs,
and your shell session. Password rotation and session revocation do not invoke it.

**8. Encrypt or restore a configuration**

[Menu 17](RECOVERY.md) also encrypts individual config.xml backups from previous runs. Verify the selection before restoring. A full restore changes the saved XML and can reverse changes to administrative credentials, SSH keys and firewall policy. Plan a separate console reboot after verification.

**Validation and scope**

Shell syntax and PHP parsing are checked. Automated regression checks run under
PHP 8.5 in WebAssembly with simulated pfSense account, configuration, service, and
filter APIs. Run `npm ci` then `npm test` from `tests` on Linux or WSL with Node.js;
see [tests/README.md](tests/README.md). The tests cover startup loader behavior,
native-warning capture, session inspection without session creation, fail-safe
handling of ambiguous session storage, privilege inheritance, account selection,
credential verification, CIDR validation, operator-session protection, management previews,
staging, enforcement, confirmation, rollback, concurrent saved-configuration edits,
service targeting, saved-session removal and encrypted configuration recovery.
The access checks cover multi-selection, stale lists, protected accounts,
duplicate key copies, quoted key options, reversible key entries, native disabled
flag normalization, save failures and native account/key verification. Both access
menus keep the watchdog's operation lock free while waiting for input.

The configuration-save checks also recognize pfSense's negative failure return
when confirming or saving a management rollback.

Full integration has not been tested on an actual pfSense CE or Plus firewall.
Native filter generation, watchdog process behavior, account prompts, PHP-FPM
handling, and application availability must be validated on your practice VM.
Retain console access and verify both allowed and denied management sources in
that test. Then practice the sequence with your administrators and the approved
service inventory.

**Sources used for the implementation**

- User Manager shell commands and password handling. https://docs.netgate.com/pfsense/en/latest/usermanager/shell.html
- Management settings and anti-lockout behavior. https://docs.netgate.com/pfsense/en/latest/config/advanced-admin.html
- SSH access, authorized keys, and sudo considerations. https://docs.netgate.com/pfsense/en/latest/recipes/ssh-access.html
- Native service control and PHP shell tooling. https://docs.netgate.com/pfsense/en/latest/development/php-shell.html
- Firewall-rule configuration and the firewall-self destination. https://docs.netgate.com/pfsense/en/latest/firewall/configure.html
- State-table behavior after rule changes. https://docs.netgate.com/pfsense/en/latest/troubleshooting/firewall.html
- Configuration storage and dynamically generated runtime files. https://docs.netgate.com/pfsense/en/latest/config/xml-configuration-file.html
- Native account logic. https://github.com/pfsense/pfsense/blob/master/src/etc/inc/auth.inc
- User disabled flags and SSH key settings. https://docs.netgate.com/pfsense/en/latest/usermanager/users.html
- Native User Manager save/sync sequence. https://github.com/pfsense/pfsense/blob/master/src/usr/local/www/system_usermanager.php
- Native configuration save return values. https://github.com/pfsense/pfsense/blob/master/src/etc/inc/config.lib.inc
- Native session helper, reviewed at a pinned source revision. https://github.com/pfsense/pfsense/blob/9363ac5b8651a1c7a333180425ce7719070f95f9/src/etc/inc/phpsessionmanager.inc
- Native PHP configuration generation and warning levels. https://github.com/pfsense/pfsense/blob/9363ac5b8651a1c7a333180425ce7719070f95f9/src/etc/rc.php_ini_setup
- Native PHP-FPM startup configuration. https://github.com/pfsense/pfsense/blob/9363ac5b8651a1c7a333180425ce7719070f95f9/src/etc/rc.php-fpm_restart
- Native filter reload implementation. https://github.com/pfsense/pfsense/blob/master/src/etc/inc/filter.inc
