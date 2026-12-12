# Changelog

All notable changes to My Secret Message (called Letterbox before 4.0.0) are documented here.

---

## [4.0.0] — 2026-12-12

Renamed **My Secret Message**, part of the "My" family of free utilities, with a new vault logo. A security review found that several protections described in the documentation were missing or weaker than claimed. This release fixes them.

**Both correspondents must update together** (see INSTALL.md, "Updating from 3.x to 4.0"). Existing vaults carry over, and no new vault exchange is needed.

### Security fixes
- **Messages are now really authenticated.** Each message carries a one-time HMAC-SHA256 tag keyed with 32 bytes of its pad, checked before decryption. Version 3 used an unkeyed SHA-256 checksum inside the encrypted payload, so anyone who could write to the shared Posteo folder and knew a message's text could replace it with other text. The documentation claimed HMAC authentication.
- **Rollback detection is now enforced.** At every unlock, a vault with fewer used send pads than the send counter (for example one restored from a backup) blocks sending, with an explanation. Version 3 documented this check but never ran it, so a restored vault could reuse pads.
- **Received pads are now erased.** Version 3 erased only send pads, so a later copy of the vault plus its passphrase could decrypt saved copies of received messages.
- **The pad number is no longer sent in the email body.** Version 3 sent it unencrypted in the body, which undid the subject-line hiding.
- **Vault and credentials files use a fresh nonce on every save,** with separate encryption and MAC keys. Version 3 reused the same keystream for every save.
- **Every passphrase prompt now counts failed attempts.** Version 3's prompt in option 2 ignored wrong passphrases, so the delays and the wipe didn't apply there.
- Pad assignment uses `secrets.SystemRandom` instead of the `random` module.
- Each launch starts locked: a passphrase left in memory by an earlier run in Pythonista is cleared.
- The wipe also removes the transfer file and temporary files.

### Bug fixes
- **Updating Posteo details (option 1) no longer breaks messaging.** Version 3 reset the message folder to the setup folder, so messages went where the contact never looked. Updating now needs the current passphrase and keeps the folder.
- **Changing the passphrase now re-saves the vault too.** In version 3 the vault stayed on the old passphrase, and "press Enter to keep the existing one" didn't work. Version 4 recognises a vault left this way and asks for its passphrase once.
- Messages are deleted from Posteo only after the vault is saved. Version 3 deleted them on download, so any failure afterwards lost them.
- Replacing an existing vault (generate or import) now asks you to type REPLACE first.
- A failed save now shows a plain message saying what to do, instead of an error dump.
- Messages that arrive out of order are shown, with a note. Version 3 discarded them as "stale".

### Changed
- Message format 4: 1,013-byte transmissions, up to 985 characters per message (was 1,009). Version 3 messages are recognised and refused with "ask your contact to update".
- File format 4 for `vault.dat`, `credentials.dat` and transfer vaults. v3 files are read and converted at the first unlock, and each save is verified before it replaces the old file.
- New `unlock_ui.py`: one shared passphrase check instead of three copies.
- The main menu no longer decrypts the whole vault every time it is shown.
- The documentation has been corrected against the code (vault layout, authentication, erasure, iCloud Backup, lockout limits), and lists the legacy identifiers that keep the old name.
- The test suite grew from 143 to 189 tests, including the v3 forgery, migration, rollback, erasure, credentials update and delete-after-save cases. The old rollback tests only checked arithmetic and have been replaced.

---

## [3.3.0] — 2026-05-10

### Security fix
- **`lookup_receive_pad_v3` did not reject send pads.** A message crafted with one of the vault's own send pad IDs would have been accepted for decryption. Fixed by adding an explicit send pad check before the bitmap check, matching the behaviour of the original `lookup_receive_pad`. Test 7.1 now covers this.

### Added
- Main menu shows ✓ next to step 1 (credentials) and step 2 (vault) once each is completed
- Vault wipe after 10 consecutive failed passphrase attempts — 3-pass random overwrite of all data files before deletion
- Optional duress passphrase (`DURESS_PASSPHRASE` in `core/constants.py`, top of file) — entering it at any unlock prompt silently wipes all data and returns "Wrong passphrase."
- Escalating lockout delays after failed attempts: 30s / 1m / 5m / 30m for attempts 6–9; delays survive quit-and-restart via `config.dat` timestamp
- Warning after attempts 8 and 9: "N attempt(s) remaining before data wipe"
- `store/wipe.py` — `wipe_all_data()` with 3-pass random overwrite and fsync between passes

### Changed
- `DURESS_PASSPHRASE` placed at top of `core/constants.py` for visibility
- Duress check fires before lockout delay — wipe responds instantly regardless of lockout state
- `record_successful_login()` now called correctly on vault unlock in `messages_ui`
- Test suite updated for v3: removed history dependencies, added wipe/lockout tests (section 12), fixed sections 7, 8, 20, 22 to use `lookup_receive_pad_v3`

### Fixed
- `lookup_receive_pad_v3` missing send pad rejection (security fix above)

---

## [3.2.0] — 2026-05-09

### Added
- Passphrase strength enforcement on all passphrase set and change operations
  - Minimum 10 characters
  - At least one uppercase letter
  - At least one non-alphanumeric character (space does not count)
  - Failed requirements shown individually before retry prompt

---

## [3.1.0] — 2026-05-09 — Baseline Release

First stable release of the v3 architecture. All v3.0.x development changes consolidated.

### Architecture
- Three-module design: `credentials_ui.py`, `vault_ui.py`, `messages_ui.py` called from `main.py`
- `session_store.py` — module-level passphrase cache; passphrase entered once per session regardless of which module is entered first
- Dependency chain enforced: credentials → vault → messages; each module checks prerequisites

### Cryptography
- All v2 proven crypto preserved: PBKDF2-HMAC-SHA256, SHA256 counter-mode keystream, HMAC-SHA256
- **Subject token obfuscation** — `HMAC(subject_key, pad_id)[:8]` in subject line instead of raw pad ID
- **Pre-computed token lookup table** — 40KB table stored in vault; O(1) receive lookup (5µs)
- **Own-message filter** — sender's own messages left on server using token table; never accidentally deleted

### Vault
- Vault version 3: adds `subject_key` (32 bytes) and `token_table` (40KB) to plaintext
- 5,000 total pads per vault — 2,500 per correspondent
- Vault size: ~5MB

### Messaging
- Ephemeral only — no message history
- Send and receive sequence counters tracked independently in config
- Sequence counters reset when new vault generated or imported

### UI
- Version number and vault ID (`vX.Y.Z · bundle_id`) displayed in both main menu and messaging menu
- "Goodbye" displayed on all exit paths
- Session passphrase caching — no re-prompt within a session
- Vault generates without timing messages (removed "This may take 20-30 seconds")

### Bug fixes (v3.0.x series)
- Fixed: own messages being deleted from server when sender checks mail
- Fixed: Bob unable to receive messages (token table searched all 5000 pads including send pads)
- Fixed: sequence counters not reset when new vault generated/imported
- Fixed: messages posted to `Letterbox-Setup` instead of correct vault folder after session
- Fixed: `session_store` import missing in `credentials_ui.py`
- Fixed: `make_subject_token` import missing in `transport/posteo.py`

---

## [2.0.1] — 2026-05-08

Final v2 release. See v2 repository for full v2 changelog.

### Key features carried into v3
- Proven PBKDF2 + SHA256-keystream + HMAC vault encryption
- Physical vault transfer via `letterbox_transfer.txt`
- Rollback detection via sequence counter
- Failed login attempt tracking
- Posteo IMAP dead drop transport

---

## Version Numbering

- **X.Y.Z** format
- **Z** increments with each code change during development
- **Y** increments on stable release; Z resets to 0
- **X** reserved for major architectural changes
