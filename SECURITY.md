# Crown security policy

Crown is not yet a production password manager. Real credential use is not supported.

Report security concerns privately through GitHub's private vulnerability reporting if enabled, or request a private contact channel from the maintainer. Do not include real credentials, exports or vault files. Reproduce only with synthetic content.

## Trust boundaries

The migration preview reads only an explicitly selected local CSV and creates only a new KDBX file. The local OS, Python runtime, filesystem, packages and vault implementation are trusted for this preview. It does not defend against a compromised OS, keylogger, untrusted local filesystem, memory dumping, swap or hostile same-user process. It must not be run on a shared or remotely managed system using real secrets.

No real credentials in fixtures, CI, diagnostics, logs, support tickets or backups. No agents may unlock a vault. Binary backups must remain encrypted and restore to a separate path before replacing anything. Treat plaintext exports as extremely sensitive. Only synthetic acceptance is authorized until independently reviewed and tested for production.
