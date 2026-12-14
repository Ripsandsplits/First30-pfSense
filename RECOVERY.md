# Encrypted backups and recovery on pfSense

Open **menu 17** with `sh pf-start.sh`. Use the full kit with `lib/recovery.php` beside the other PHP helpers. Open a root shell from console option 8.

## Choose an operation

| Option | What happens |
| --- | --- |
| 1 | Encrypt the current saved configuration directly. No additional plaintext export is kept. |
| 2 | Select an existing plaintext backup by number and create an encrypted copy. The original remains in place. |
| 3 | Verify a backup and preview the configuration without displaying secret values or writing a plaintext copy. |
| 4 | Select an encrypted backup and type `DECRYPT` to write a separate private plaintext file. The running system stays unchanged. |
| 5 | Select a plaintext or encrypted configuration. Inspect the preview and enter the exact `RESTORE` phrase shown to replace the configuration. |
| 0 | Return without selecting a backup. |

**Start with 1, then reopen 17 and use 3.** Enter a unique passphrase twice when encrypting. Use at least 12 bytes and at most 512 bytes on one line. Entry is hidden and independent of any login or default-password setting. Store it separately in a password manager. A lost passphrase cannot be reset.

Menu 2 and earlier audits save plaintext `runs/<id>/config.xml` under `/conf/pf-start`. The picker checks the SHA-256 in the matching `metadata.json`. The separate `master.passwd.reference` file is excluded. Never copy it over the live account database.

## Store a copy off the router

First30 writes private files under `/conf/pf-start/recovery/`. Files use mode `0600` and the directory uses `0700`. Encrypted configuration names look like `20261213-170000-ab12cd34.xml.f30` and use UTC. Keep the full filename when copying a backup through your approved secure transfer method. Record the device, release, filename and purpose somewhere separate. To import it, open this menu once to create the directory, then copy it back there as a regular root-owned file with mode `0600`. Reopen the menu and verify it with 3.

**Encryption is opt-in.** Automatic backups, original files, reports and pre-restore safety copies stay on disk in plaintext. Protect those files and manage them under your retention policy. Only transfer the encrypted file when you need an encrypted export. A VM checkpoint and native backup are useful if the router itself becomes unavailable.

The First30 `.f30` format uses AES-256-GCM, a fresh 16-byte salt, PBKDF2-HMAC-SHA256 with 600,000 iterations and a separate authentication tag for each 1 MiB block. The platform, type, length and block order are authenticated. A wrong passphrase, damaged tag, truncation or wrong platform stops recovery. The PHP CLI needs DOM, OpenSSL with AES-GCM and PBKDF2, and a controlling terminal. The configuration limit is 16 MiB. Use this same toolkit to decrypt before importing into a native GUI or CLI.

## Restore safely

Only restore a trusted backup for this device and release. A valid encrypted file can still contain old credentials, permissive rules or unwanted startup commands. The preview summarizes selected sections and cannot prove the configuration is safe. Plaintext files have no authenticated origin. If in doubt, decrypt privately and review the full configuration before continuing.

Keep a working VM or physical console open, pause other configuration writers and take a checkpoint. If you need to cancel, press Enter at the final confirmation. A confirmed restore makes a fresh private backup first. If the operation reports an error, check the console, the safety copy and the saved configuration before attempting any reboot or additional change.

The kit checks the existing management trial, native configuration lock, saved fingerprint, interface assignments, configuration version and local administrator credentials. It checks the output of the native XML validator before replacing the saved XML and invalidates the configuration cache. The original is preserved as a new private run. The operation journal is `/conf/pf-start/actions.jsonl`.

**The saved configuration changes first.** The kit does not request a reboot or reload all services. A later service reload could pick up saved changes. Avoid further edits and reboot from the console in a planned window to bring the whole system into sync. If the current XML is invalid, use option 4 to recover a private copy and follow the platform's native recovery process.

## Practice on a disposable clone

1. Take a VM checkpoint, record the original hostname and verify a spare administrator login.
2. Create an encrypted backup with 1. Try 3 with a wrong passphrase, then verify with the correct one. Check that the failed attempt left no decrypted file.
3. Use 4 to recover a private copy. Compare it locally with the saved configuration. Keep its contents out of screenshots and support logs.
4. Change only the hostname through the native interface and save. Use 5, select the original encrypted file, and cancel. Check that the new hostname still applies.
5. Repeat from the VM console and type the displayed confirmation. Check that the safety copy exists. Reboot from the console after the verified save.
6. Verify the original hostname, a fresh administrator login, management access, DNS, firewall policy and client traffic. Test the safety copy as a second recovery point.

These are VM acceptance steps. Automated tests use real cryptography and simulated router operations.
