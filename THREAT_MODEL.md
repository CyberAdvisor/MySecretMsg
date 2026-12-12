# Threat Model

My Secret Message (formerly Letterbox), version 4.0.0.

## Assumptions

### What we assume about the adversary

- The adversary can observe all network traffic between the iPad and Posteo
- The adversary can read all email subject lines, headers, and metadata
- The adversary can read message bodies, but they are one-time-pad encrypted
- The adversary can add, change or delete messages in the shared folder (anyone with the Posteo login can), but cannot make a changed or forged message pass its one-time MAC
- The adversary does not have access to the vault, passphrase, or device
- The adversary may have access to one or both Posteo accounts (if credentials are compromised)

### What we assume about the environment

- The iPad is physically secure and not compromised by malware
- iOS filesystem encryption is active (device has a passcode)
- Pythonista 3 is running genuine code from the App Store
- The random number generator (`os.urandom`) is cryptographically secure
- The shared Posteo account credentials are known only to Alice and Bob

---

## Threats and Mitigations

### T1 — Passive interception of message content

**Threat:** Adversary reads message bodies from the IMAP folder or network traffic.

**Mitigation:** Messages are encrypted with a one-time pad. The ciphertext reveals zero information about the plaintext to an adversary without the pad material. This is information-theoretically secure — no computational power can break it.

**Residual risk:** None, provided pads are truly random and never reused.

---

### T2 — Active tampering with messages

**Threat:** Adversary modifies a message in transit.

**Mitigation:** Every message carries a 16-byte HMAC-SHA256 tag keyed with 32 bytes of that message's pad, used once. The tag covers the format byte, vault ID, pad number and the whole encrypted payload, and is checked before anything is decrypted. A changed or forged message fails and is discarded, and the user is told to ask for it again. Knowing the text of a message doesn't help the adversary.

*Fixed in 4.0.0:* version 3 used an unkeyed checksum inside the encrypted payload. An adversary who knew a message's text could replace it with any other text of the same length.

**Residual risk:** The adversary can delete messages (denial of service). A gap in sequence numbers tells the receiver a message may be missing.

---

### T3 — Replay attack

**Threat:** Adversary captures and re-delivers an old message.

**Mitigation:** Each pad is marked used after a single use. A replayed message uses the same pad ID, which is already marked used in the bitmap. The message is rejected as a duplicate.

**Residual risk:** An adversary can cause a duplicate detection warning but cannot successfully deliver the replayed content.

---

### T4 — Pad reuse

**Threat:** The same pad is used twice, revealing the XOR of two plaintexts.

**Mitigation:** A send pad is marked used and its bytes overwritten with random data, and the vault is saved, before the message is transmitted. The vault bitmap prevents any pad from being selected twice.

**Residual risk:** None in normal operation. An older copy of the vault still holds pads that have since been used. See T9 for how the app stops you sending from one.

---

### T5 — Vault file theft

**Threat:** Adversary obtains `vault.dat` from the device.

**Mitigation:** The vault is encrypted with PBKDF2-HMAC-SHA256 (200,000 iterations) using the passphrase and a random salt. Without the passphrase, the vault is computationally infeasible to decrypt with a strong passphrase.

**Residual risk:** A weak passphrase significantly reduces resistance to offline brute force. Use a strong passphrase.

---

### T6 — Transfer vault interception

**Threat:** Adversary intercepts the transfer vault (`letterbox_transfer.txt`, or the upload in the Posteo setup folder) before Bob imports it.

**Mitigation:** The transfer vault is encrypted with PBKDF2-HMAC-SHA256 using 2,000,000 iterations and a six-word protection phrase (~57 bits of entropy). The adversary also needs the protection phrase, which must be delivered separately.

**Residual risk:** If both the file and the phrase are intercepted, the adversary has full vault access. Deliver them through separate channels.

---

### T7 — Credentials compromise

**Threat:** Adversary obtains Posteo credentials.

**Mitigation:** Credentials are encrypted at rest with PBKDF2 + HMAC using the same passphrase as the vault. An adversary with the credentials file but not the passphrase cannot read them.

If the plaintext credentials are compromised (e.g. observed during entry), the adversary can access the Posteo account. They can read message subject lines and metadata, and delete messages (denial of service). They cannot read message content without the vault and passphrase.

**Residual risk:** Use a Posteo app password (not the main account password) so that credential compromise is limited to IMAP access.

---

### T8 — Subject line metadata analysis

**Threat:** Adversary infers information from subject line patterns.

**Mitigation:** Subject tokens are `HMAC(subject_key, pad_id)[:8]`, pseudorandom values that reveal nothing about the pad number or the order of messages to anyone without the subject key. The body carries only the format byte, the vault ID, the encrypted payload and the tag. The pad number isn't in the email at all.

*Fixed in 4.0.0:* version 3 carried the pad number unencrypted in the body, which undid the subject hiding.

**Residual risk:** The adversary can count messages and see when they are added. Every message is the same size.

---

### T9 — Vault restore from backup (rollback)

**Threat:** An older copy of `vault.dat` is restored (for example from an iPad backup). Some of its "unused" send pads have already been used, so sending from it would reuse a pad and expose both messages.

**Mitigation:** Every send that uses a pad raises a counter in `config.dat`. At every unlock, the number of used send pads in the vault is compared with that counter. If the vault shows fewer, sending is blocked and the user is told why and what to do (generate and exchange a new vault). Receiving still works.

*Fixed in 4.0.0:* earlier documentation described this check, but version 3 never ran it.

**Residual risk:** If `config.dat` is restored from the same backup as the vault, the two agree and the check can't detect it. Don't restore this app's data from a backup, and consider leaving Pythonista out of iCloud Backup (INSTALL.md).

---

### T10 — Physical device compromise

**Threat:** Adversary has physical access to an unlocked iPad.

**Mitigation:** The passphrase is never stored on disk. The vault and credentials are encrypted at rest. Every launch of the app starts locked (the in-memory passphrase from an earlier run is cleared). Used pads are erased, so even a later copy of the vault plus the passphrase can't decrypt messages already sent or received.

**Residual risk:** While the app is running and unlocked, the passphrase is in memory (`session_store`). An adversary with access to the unlocked iPad, or a memory dump, could get it.

---

### T11 — iCloud Drive and iCloud Backup

**Threat:** Script files, including `constants.py`, are kept in iCloud Drive, which exposes the duress passphrase if one is set. Separately, an iCloud Backup (or computer backup) of the iPad may include Pythonista's local data, and with it the encrypted vault.

**Mitigation:** The data files are in a local folder (`This iPad / Pythonista 3 / Documents / letterbox /`) that iCloud Drive doesn't sync. The installation steps move the script files to local storage, turn off iCloud Drive for Pythonista, and show how to leave Pythonista out of iCloud Backup. A backed-up vault is still protected by the passphrase, and the rollback check (T9) stops sending from a restored one.

**Residual risk:** If the user skips the local storage migration, script files remain in iCloud. The duress passphrase in `constants.py` would be readable by Apple or anyone with iCloud access. Complete Steps 4 and 5 of the installation before setting `DURESS_PASSPHRASE`.

---

### T12 — Brute force passphrase attempts

**Threat:** Adversary repeatedly tries passphrases against the vault, either at the device or against a copy of `vault.dat`.

**Mitigation:** Each attempt costs 200,000 PBKDF2 iterations. Inside the app, every passphrase prompt applies escalating delays after failed attempts (30s, 1m, 5m, 30m), stored in `config.dat` so they survive restarts, and wipes all data after 10 consecutive failures.

*Fixed in 4.0.0:* version 3's prompt in option 2 never counted failed attempts.

**Residual risk:** An adversary with a copy of `vault.dat` can try passphrases offline, without delays or a wipe (`config.dat` isn't encrypted, so its counter protects only the app itself). Then only the passphrase strength and the PBKDF2 cost stand in the way. A short or guessable passphrase can be found. Use a long, random one.

---

### T13 — Coerced unlock

**Threat:** Adversary compels the user to unlock the vault under duress.

**Mitigation:** An optional duress passphrase can be configured in `core/constants.py`. Entering it at any unlock prompt silently wipes all data (3-pass random overwrite of all data files) and returns "Wrong passphrase." — indistinguishable from a normal failed entry. The check fires instantly before any delay or KDF work.

**Residual risk:** The duress passphrase is stored in plaintext in `constants.py`. An adversary with access to the source files can read it. The duress feature is most effective against an adversary who does not have prior access to the device.

---

### T14 — Lost messages after a failure on the iPad

**Threat:** A message is downloaded, but the app stops or can't save the vault before the message is shown, and the message is lost.

**Mitigation:** Messages are deleted from Posteo only after the vault has been saved with the pad marked used. If saving fails, nothing is deleted or shown, and the next check finds the messages again.

*Fixed in 4.0.0:* version 3 deleted messages from Posteo as soon as they were downloaded.

---

## Out of Scope

The following threats are outside the scope of this project:

- **Compromised iOS / Pythonista** — if the platform is compromised, all bets are off
- **Side channel attacks** — timing, power analysis, etc.
- **Social engineering** — adversary tricks Alice or Bob into revealing passphrase or pads
- **Denial of service** — adversary floods or deletes messages from Posteo
- **Anonymity** — the app protects what is said, not who is saying it
- **Key escrow** — there is no recovery if the passphrase is forgotten
