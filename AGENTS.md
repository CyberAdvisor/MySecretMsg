# Letterbox Agent Guide

## Project purpose and scope

Letterbox is an experimental, security-sensitive Python application for iPad/Pythonista 3. It exchanges fixed-size one-time-pad (OTP) messages through a shared Posteo IMAP account. The primary target is Pythonista 3 on iPad; macOS is supported only for development and testing.

Treat every change affecting pads, vaults, encrypted data, authentication, protocol framing, randomness, state persistence, or wiping as security-critical. Preserve compatibility with existing v3 vaults unless the change is explicitly a format migration.

Read the relevant design material before changing security behavior:

- `README.md` for the product flow and repository map.
- `TECHNICAL_OVERVIEW.md` for the wire format and module responsibilities.
- `SECURITY.md` and `THREAT_MODEL.md` for intended guarantees and limitations.
- `CHANGELOG.md` for recent security fixes and historical context.
- `core/constants.py` is the executable source of truth for protocol sizes, versions, and KDF settings.

## Layout

- `main.py`: entry point, platform/data-directory selection, top-level UI.
- `credentials_ui.py`, `vault_ui.py`, `messages_ui.py`: interactive workflows.
- `core/`: protocol constants, exceptions, message framing, and pad lifecycle.
- `store/`: vault/config/credentials persistence and data wiping.
- `transport/posteo.py`: Posteo IMAP transport only.
- `util/random.py`: security-sensitive random-data generation; use it instead of adding alternate randomness helpers.
- `test_letterbox.py`: standalone regression/security suite; no external packages or network access are required.

## Development commands

Use Python 3.10+ from the repository root.

```bash
python3 test_letterbox.py
python3 main.py --data data/alice
python3 main.py --data data/bob
```

The test suite creates and removes its own temporary data. It currently covers OTP framing, tamper detection, pad assignment and lifecycle, replay handling, vault encryption, KDF separation, wipe/lockout behavior, rollback detection, and ephemeral-mode erasure.

Do not use `audit_docs.py` as a validation command: it is a stale historical script that imports removed modules and checks superseded protocol values. Update or replace it in a dedicated documentation-audit change before relying on it.

## Security invariants

- One pad is consumed per transmission. Mark a send pad used and persist the vault **before** attempting transport; never permit reuse after failure.
- Receive pads are marked used only after successful authentication/decryption. Reject local send-pad IDs and already-used receive-pad IDs.
- Keep the message size and field layout constant unless performing an intentional protocol migration. Use `core/constants.py`; do not duplicate size or version literals.
- Use `os.urandom` via `util/random.py` for security-sensitive randomness. Do not use `random`, predictable timestamps, or UUIDs for keys, pads, salts, IDs, tokens, or padding.
- Preserve separate key derivation domains for vaults, credentials, and transfer vaults, and authenticate encrypted stored data before accepting it.
- Keep vault writes atomic and preserve the pad bitmap, assignment, subject-token table, and bundle ID across save/load and transfer re-encryption.
- Preserve failed-attempt tracking, lockout, rollback detection, and the optional duress-wipe behavior. Wipe paths should remain best-effort, silent, and exception-safe.
- Do not log or commit passphrases, Posteo credentials, vault contents, generated pads, transfer phrases, or files from a real `--data` directory.

## Change practices

- Prefer small, explicit changes with comments that explain security rationale rather than restating code.
- Keep the standard-library-only dependency model and Pythonista compatibility. Avoid adding packages or OS-specific APIs without a clear cross-platform fallback.
- Use the existing `LetterboxError` hierarchy for expected protocol/persistence failures; do not silently recover from corrupted or unauthenticated security data.
- When changing behavior reflected in user documentation, update the relevant docs in the same change. Reconcile any discrepancy against code and `core/constants.py` before documenting it.
- For changes under `core/`, `store/`, `transport/`, or `util/random.py`, add or update focused coverage in `test_letterbox.py` and run the full suite.
- Avoid broad formatting-only rewrites and do not modify generated `__pycache__/` files.

## Verification expectations

Run `python3 test_letterbox.py` for all code changes; it must exit successfully with zero failures. For UI or data-directory changes, also exercise `python3 main.py --data` with a disposable directory. Network/Posteo actions require explicit credentials and should never be run against a user's account unless requested.
