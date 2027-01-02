# Crown 👑

A local-first password manager for the Blood ecosystem (formerly OnMySacredHonor). **Development preview: synthetic data only.** Existing native Blood code is an experimental envelope, not the production encryption engine.

## LastPass migration preview

The offline Python host uses the established KeePass KDBX 4 format via PyKeePass 4.2.0; encryption and memory-hard key derivation are provided by that library. Newly created vaults must use AES-256 and Argon2 (at least 64 MiB and three iterations). The current tested template uses Argon2d at 64 MiB and 14 iterations. A new, strong master passphrase is entered privately through a terminal prompt, never in command arguments. The dependency must refresh all four encryption parameters on each save; regression tests compare two independent vaults. Independent KeePass interoperability testing remains required.

The importer preserves URL, username, password, multiline notes, entry name, group and favorite value, including duplicate entries. It rejects unknown columns, encoding/structure errors and unsupported field contents rather than silently dropping data. It creates a new encrypted file, reopens it and compares every record to the source before publishing it without overwriting an existing destination. No account credentials, browser session data, network connection, telemetry, plaintext export or source modification are involved.

To verify with **disposable synthetic** data:
```sh
python -m venv .venv
# Activate the virtual environment using your OS's normal procedure.
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python -m crown synthetic.csv disposable.kdbx
```

LastPass's [official CSV export documentation](https://support.lastpass.com/help/how-do-i-nbsp-export-stored-data-from-lastpass-using-a-generic-csv-file) explains that attachments, TOTP data and custom item types/fields cannot be carried in this export. These require an explicit, separate migration path; no claim of complete account migration is made. A CSV is **plaintext**: never upload it to an agent, GitHub, a server, or this project. Keep the original LastPass account intact until independent recovery and field reconciliation succeed. Keep trial files in a private local folder, not a synchronized or shared directory. No automatic deletion is attempted.

## Local desktop preview

Run `python -m crown.desktop` from the environment described above. The desktop supports creating/opening local KDBX vaults, selecting an exported synthetic LastPass CSV, searching entries by title/username/URL/group, adding and editing logins or notes, version history for edits, deleting entries from the working copy, generating strong random passwords, and explicit and five-minute idle locking.

Select **Apply entry** before **Save new version**. Each save creates a separate encrypted KDBX file, reopens it and verifies its full XML contents and binary attachments without writing plaintext anywhere. It will never replace an old vault. Keep an earlier encrypted version as a recovery copy; open it separately to recover. A failed save leaves the existing file unchanged. This preview only supports explicit new-version saves, not automatic sync or a concurrent shared database. Locking discards unsaved work and clears the interface, but Python/Tk do not guarantee erasure from process memory. There is no network, browser integration, automatic clipboard action or agent access.

The desktop is a Python/Tk host preview, not yet a native Blood GUI. Do not enter real credentials. Native Windows/macOS GUI acceptance, independently verified KDBX interoperability, approved dependencies, secure memory and other security release gates remain required.

## Security release gates

- Standard KDBX interoperability independently verified with a separate implementation and exact-build Windows/macOS/Linux acceptance; dependency provenance, reproducible packaging, signed releases and authenticated updates.
- Threat model, independent security review, secure credential memory and lifecycle, OS-specific file permissions, safe concurrent writes, crash recovery and backup recovery. Python cannot guarantee secret-memory erasure; this host is a migration prototype only.
- Native Blood desktop vault must support unlock/lock and idle lock, login/secure notes/card/identity entries, folders, favorites, search, editing, history, password generator, deliberate clipboard/autofill, domain-bound browser integration and explicit recovery.
- Optional end-to-end encrypted sync and Heritage backup/restore must store only authenticated encrypted vault bytes. Never place decrypted records, passphrases, recovery secrets or plaintext CSV in shared Heritage checkpoints. Verify recovery without changing the active vault.
- No background password extraction, agent access to secrets, automatic upload, or password recovery by bypassing encryption. No claim of commercial-grade assurance until these gates are met.

## Original native Blood experiment

Experimental encrypted record envelope in native Blood.

## Implemented

AES-256-GCM via upstream std.crypto, record identifier as associated data, rejection of modified ciphertext, different key, reused nonce and duplicate record identifier.

## Verify

Blood 0.0.27 (b574eb11):

```sh
blood check
blood lint
blood test --engine vm
```

Three executable VM tests exercise the application-specific API.

## Limits

NOT a usable password manager. For synthetic test data only: upstream Blood crypto is unaudited, keys and random nonces are supplied by the caller, nonce uniqueness only within a single in-memory vault, no KDF, secure memory, key lifecycle, persistence, OS integration, authentication, or audit. Never use real credentials.

Pre-alpha development library. [Ecosystem roadmap](https://github.com/SamiAhmed7777/bloodline/blob/main/ECOSYSTEM.md). MIT software license.
