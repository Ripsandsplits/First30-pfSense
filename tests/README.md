Run these checks on a Linux workstation (or WSL) with Node.js 20 or newer and Python 3:

```sh
cd tests
npm ci
npm test
```

The pinned PHP WebAssembly runtime supplies PHP 8.5. Host commands and pfSense
APIs are simulated; the tests do not access or change a firewall. Test files and
generated password hashes are disposable fixtures. Regression test directories
are created in the workstation's temporary directory and removed on success.

`check-cli.mjs` executes the whole CLI entry point against modern and legacy
configuration-loader contracts. It checks that authentication initialization sees
the configuration, audit inspection never starts a PHP browser session, session
files survive unchanged, group privileges are retained without missing-member
warnings, and custom session storage prevents destructive revocation. It also
uses actual PHP compile/runtime warnings to check private diagnostic storage,
deduplication, visible kit warnings, and error-handler restoration.

`check-regressions.mjs` covers account targeting and credential verification,
session selection and removal, service identity, management restrictions,
confirmation, rollback, and concurrent saved-configuration edits.
It also checks that a native `write_config()` result of `-1` cannot report a
confirmed trial or successfully saved rollback.

`check-access.mjs` exercises the production user/key handlers with simulated
native account synchronization. It covers numbered multi-selection and menu
previews, whole-selection refusal, operator ancestry, protected recovery users,
last-administrator protection, disabled flag normalization after XML saves,
configuration fingerprints, hash/path mismatches, key fingerprints, quoted
options, duplicate credentials, reversible disabled-key comments and failure
evidence. It checks both native lock and unlock failures rather than trusting a
void account API return. These are contract fixtures, not SSH authentication
tests on FreeBSD.

`check-menu.py` drives the actual shell menu against a recording backend and
checks command arguments, previews, cancellations, errors, and submenu routing.
It also opens the launcher in a pseudo-terminal with simulated host checks to
verify automatic menu startup and operation-lock behavior.

`check-logs.mjs` checks report discovery, newest-first ordering, exclusion of
credential backups and symlinks, file selection, paging, and read-only operation
without any native pfSense libraries present.

`check-passwords.mjs` uses real bcrypt, SHA-512 crypt, and legacy MD5 checks to
verify supplied-default matching, built-in checks, bounded input, clearing,
replacement, and refusal to reuse the competition default after rotation.
The CLI tests also check that the value never appears in generated kit files.
Password transport is simulated in PHP WebAssembly; the shell tests exercise
real pipes and terminal handling with a recording backend.

Passing these tests does not establish compatibility with every pfSense release.
`check-presentation.mjs` checks table layout, readable status labels, narrow
console wrapping, intact selection keys, UTF-8, and terminal-control filtering.
The CLI and log-browser suites check default tables, optional JSON sections,
readable saved reports, and exact raw-file access without changing the files.

Validate native service status, PHP-FPM storage, interactive credential prompts,
filter rules, and application availability on a practice VM with console access.

## Backup recovery

`node check-recovery.mjs` exercises real OpenSSL encryption, independent Node decryption, malformed input, safety copies and the PHP selector. The workstation replaces the terminal reader and native pfSense APIs. Use `PHP_TEST_VERSION=8.3` or `8.4` before the command for additional PHP builds. The simulated API checks cannot establish the behavior of a running firewall. Follow the [menu 17 VM test](../RECOVERY.md#practice-on-a-disposable-clone) for terminal echo, native XML installation, reboot and login checks.
