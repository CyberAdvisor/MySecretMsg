# Security

## Cryptographic design

### Message encryption

My Secret Message uses the **one-time pad**, the only cipher proven to be information-theoretically secure. A message encrypted with truly random pad bytes, used once, reveals nothing about its text to an attacker, whatever computing power they have.

Each pad is 1,024 random bytes. The first 992 bytes are XORed with the message payload. Each message uses exactly one pad, and a pad is never used twice.

### Message authentication

The last 32 bytes of each pad are a one-time key for an HMAC-SHA256 tag, truncated to 16 bytes. The tag covers the format byte, the vault ID, the pad number and the whole encrypted payload, including its random padding. The receiver checks the tag in constant time **before** decrypting anything. A message that fails is discarded, and the user is told to ask for it again.

Because the MAC key is secret and used only once, someone who can write to the shared Posteo folder cannot forge or alter a message, even if they know its text.

*Changed in 4.0.0:* version 3 used an unkeyed SHA-256 checksum inside the encrypted payload. Anyone who knew or guessed a message's text could replace it with other text and fix the checksum, without the pad.

### Pad erasure (forward secrecy)

A pad's bytes are overwritten with random data in the vault as soon as the pad is taken: when a message is sent, and when a received message has been authenticated. The vault is saved before the message is transmitted or shown. A copy of the vault taken later can't decrypt any message already sent or received.

*Changed in 4.0.0:* version 3 erased only send pads, so a later copy of the vault plus its passphrase could decrypt saved copies of received messages.

### Stored files (vault and credentials)

`vault.dat` and `credentials.dat` are encrypted at rest:

1. **PBKDF2-HMAC-SHA256** derives a master key from your passphrase and a random salt.
   - Personal vault and credentials: 200,000 iterations
   - Transfer vault: 2,000,000 iterations (a one-time cost during the exchange)
   - Separate purpose labels give the vault and credentials different keys, even with the same passphrase and salt.
2. Separate encryption and MAC keys are derived from the master key.
3. A **SHA-256 counter-mode keystream** using a **fresh random 16-byte nonce on every save** is XORed with the data.
4. **HMAC-SHA256** covers the file tag, salt, nonce and ciphertext. It is checked before anything is decrypted.

Every save is written to a temporary file, read back and verified, and only then moved over the old file.

*Changed in 4.0.0:* version 3 files had no nonce, so every save of the vault reused the same keystream. Someone holding two copies of `vault.dat` could see which pads had changed between them. Version 4 converts v3 files to the new format at the first unlock.

### Subject and body metadata

The email subject is `msg-[vault ID]-[token]`, where the token is `HMAC(subject_key, pad number)[:8]`. The body holds the format byte, the vault ID and the encrypted payload. The pad number appears in neither, so an observer can't tell which pad a message used or the order messages were sent in.

*Changed in 4.0.0:* version 3 carried the pad number unencrypted inside the body, which undid the subject-line hiding.

### Replay protection

The vault keeps a bitmap of used pads. A message for a pad that is already used is treated as a duplicate and removed from Posteo; it is never shown twice. A message using one of your own send pads is never accepted as incoming (your own messages are left in the folder for your contact).

### Rollback detection

Every send that uses a pad raises a send counter in `config.dat`. At every unlock, the number of used send pads in the vault is compared with this counter. If the vault shows fewer, it is an older copy, for example restored from a backup. Some of its "unused" send pads have already been used, so **sending is blocked**, with an explanation. Receiving still works. To send again, generate and exchange a new vault.

*Changed in 4.0.0:* earlier documentation described this check, but version 3 never ran it.

Limitation: if `config.dat` is restored from the same backup as the vault, they agree, and the check can't detect it.

### Randomness

All pads, salts, nonces, keys, vault IDs, padding and the pad assignment come from `os.urandom`, through `util/random.py` or `secrets`. *Changed in 4.0.0:* version 3 shuffled the pad assignment with Python's `random` module.

---

## Threat summary

| Threat | Mitigation |
|---|---|
| Reading messages in transit or on Posteo | One-time pad |
| Altering or forging messages | One-time MAC tag per message |
| Replaying old messages | Pad bitmap |
| Theft of `vault.dat` | PBKDF2 + encryption + HMAC; needs the passphrase |
| Interception of the transfer vault | 2M PBKDF2 iterations + six-word phrase delivered separately |
| Pad reuse | Pad marked used, erased and saved before sending |
| A later copy of the vault | Used pads are erased, for sent and received messages |
| Vault restored from a backup | Rollback check blocks sending |
| Subject and body metadata | HMAC token; no pad number in the email |
| Guessing the passphrase in the app | Escalating delays; wipe after 10 failures |
| Coerced unlock | Optional duress passphrase |

The full threat model is in [THREAT_MODEL.md](THREAT_MODEL.md).

---

## Brute force protection

Failed passphrase attempts trigger escalating delays before the next attempt is accepted. The delay is based on the time of the last failure stored in `config.dat`, so it survives quitting and restarting. Every place in the app that asks for the passphrase applies the same rules.

After 10 consecutive failures, all data files are overwritten with 3 passes of random data and deleted: `vault.dat`, `credentials.dat`, `config.dat`, the transfer file and any temporary files. The message shown is "Wrong passphrase.", the same as any other failure.

**These limits only apply inside the app.** `config.dat` isn't encrypted, so someone with a copy of the files can reset the counter or simply try passphrases offline against `vault.dat`. Against that, only the passphrase strength and the PBKDF2 cost protect you.

---

## Duress passphrase

An optional duress passphrase can be set in `core/constants.py`. Entering it at any unlock prompt silently wipes all data and shows "Wrong passphrase.". The check runs before any delay or key derivation, so it responds instantly. Make sure it can never be the same as your real passphrase.

---

## Known limitations

### Not audited

This app has not been audited by an independent security professional. It may contain implementation errors, design flaws or vulnerabilities not found during development.

### Passphrase strength

Your passphrase is the only thing protecting your vault and Posteo details at rest. The app requires at least 10 characters, an uppercase letter and a symbol (a space doesn't count), but that is a minimum. A long, random passphrase is much stronger.

### The passphrase is visible while you type

Pythonista's console shows the passphrase as you type it. Only enter it when no one can see your screen.

### Physical device security

Use a strong iPad passcode and auto-lock. While the app is running and unlocked, the passphrase is in memory. The app clears it at every launch.

### Backups

The data folder (`This iPad / Pythonista 3 / Documents / letterbox /`) isn't affected by iCloud Drive. However, an **iCloud Backup or computer backup of the iPad may include Pythonista's data**, and with it your encrypted vault. A backup copy is protected by your passphrase. If restored, it would also be an older vault, which the rollback check stops you sending from. [INSTALL.md](INSTALL.md) shows how to leave Pythonista out of iCloud Backup.

### Script files in iCloud Drive

If the script files are kept in iCloud Drive, a duress passphrase in `constants.py` is readable there. Follow the installation steps to move them to local storage before setting one.

### Erasing data on flash storage

Overwriting files and pads is best effort. Flash storage can keep old copies of data in places the app can't reach, so erasure isn't a cryptographic guarantee. iPad storage encryption, protected by your passcode, is the main protection here.

### Transfer vault

The transfer file or upload contains all pad material for both of you. Delete it from every device and transfer medium after import (the app deletes its own copy and the upload). Anyone with both the transfer copy and the phrase can read everything.

### Transport metadata

Posteo, and anyone with access to the account, can see that the shared folder exists, when messages are added and how many there are. Every message is exactly the same size. Use a Posteo account that can't be linked to you if this matters.

### No anonymity

The app protects what you say, not who you are.

---

## Reporting a problem

This is a personal project. If you find a security issue, please open a GitHub issue or contact the maintainer.
