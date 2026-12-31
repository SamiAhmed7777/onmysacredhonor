# OnMySacredHonor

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
