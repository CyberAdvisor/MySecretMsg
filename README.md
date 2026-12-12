# <img src="images/logo.svg" alt="" width="32" height="32" align="top"> My Secret Message

**Free, private one-time-pad messages for iPad**

My Secret Message lets two people exchange short private messages protected by a one-time pad, the only cipher that can't be broken by any amount of computing power. The two of you share a vault of random pad material and leave encrypted messages for each other in a Posteo mailbox you both use. Every message uses up one pad and is authenticated, so it can't be read or changed by anyone else.

It is part of the "My" family of free utilities from [Michael Lines](https://michaellines.fyi/tools). Unlike most of the others, it is not a hosted web app: it runs in [Pythonista 3](https://apps.apple.com/app/pythonista-3/id1085978097) on your iPad.

Formerly called **Letterbox**. Some file and folder names still use that name so existing vaults keep working (see [Legacy identifiers](TECHNICAL_OVERVIEW.md#legacy-identifiers)).

---

## Overview

- **Platform:** iPad / Pythonista 3
- **Encryption:** One-time pad, with a one-time MAC tag on every message
- **Transport:** A shared Posteo mailbox used as a dead drop: messages are placed in a folder over IMAP, never sent as email
- **Key exchange:** Vault transfer by file (USB, SD card, etc.) or through the Posteo mailbox, protected by a six-word phrase
- **Version:** 4.0.0

---

## Security Properties

| Property | Detail |
|---|---|
| Confidentiality | One-time pad: information-theoretically secure while pads stay secret and are never reused |
| Authentication | One-time HMAC-SHA256 tag per message, keyed with 32 bytes of that message's pad; checked before anything is decrypted |
| Forward secrecy | Each pad's bytes are erased from the vault as soon as it is used, for sent and received messages |
| Stored files | Vault and credentials: PBKDF2-HMAC-SHA256 (200,000 iterations), SHA-256 keystream with a fresh nonce on every save, HMAC-SHA256 |
| Transfer vault | Same, with 2,000,000 PBKDF2 iterations and a six-word phrase (~57 bits) |
| Subject and body metadata | The email shows only the vault ID and an HMAC token; the pad number is not visible in the subject or the body |
| Replay protection | Pad bitmap: a used pad is never accepted again |
| Rollback detection | At every unlock, the vault's used send pads are compared with the send counter; an older vault copy blocks sending |
| Brute force | Escalating delays after failed unlock attempts in the app; all data wiped after 10 failures |
| Duress wipe | Optional duress passphrase silently wipes all data |

What these protections do and don't cover is set out in [SECURITY.md](SECURITY.md) and [THREAT_MODEL.md](THREAT_MODEL.md).

---

## Architecture

```
main.py                 Entry point, UI helpers, top-level menu
credentials_ui.py       Option 1: Posteo details and passphrase
vault_ui.py             Option 2: vault generation and import
messages_ui.py          Option 3: send and receive messages
unlock_ui.py            Passphrase check, lockout, migration, rollback check
session_store.py        In-memory passphrase cache for one run

core/
  constants.py          Protocol constants (single source of truth)
  exceptions.py         Exception hierarchy
  message.py            One-time-pad encryption and message authentication
  pad.py                Pad lifecycle and subject tokens

store/
  vault.py              Vault format, key derivation, encrypted file format
  config.py             Counters, failed attempts, rollback check
  credentials.py        Encrypted Posteo details
  wipe.py               Secure wipe

transport/
  posteo.py             IMAP dead drop

util/
  random.py             All randomness (os.urandom)

images/logo.svg         App logo
```

---

## Using it

The main menu has three steps, in order:

```
  [1] Enter / Update Posteo Credentials  ✓
  [2] Generate / Import OTP Vault        ✓
  [3] Send / Receive Messages
  [4] Exit
```

A ✓ appears once a step is done. Options 2 and 3 tell you if an earlier step is missing.

### First run

1. Launch the app (`main.py`) and agree to the disclaimer.
2. **[1]** Enter the shared Posteo email address and its app password, then set your passphrase. The passphrase protects your vault and your Posteo details on this iPad. There is no way to recover it.
3. **[2]** One of you generates a vault, and the other imports it (see below).
4. **[3]** Send and receive messages.

Option 1 can be used again later to update the Posteo login or to change your passphrase. Both need your current passphrase.

### Vault exchange

**The person who generates (Alice):**
1. Choose Generate, then Posteo Exchange or Digital File Exchange.
2. The vault is uploaded to the Posteo mailbox or saved as `letterbox_transfer.txt`.
3. A six-word protection phrase is shown. Write it down.
4. Give the phrase to Bob separately from the file, ideally in person.

**The person who imports (Bob):**
1. Choose Import, then the same exchange method.
2. For a file: put `letterbox_transfer.txt` in `Pythonista 3 / Documents / letterbox /`.
3. Enter the six-word phrase.
4. Bob's own copy is saved under his passphrase, and the transfer copy is deleted.

Generating or importing when you already have a vault asks you to type REPLACE first. The old vault can't be used afterwards.

### Messages

- Up to 985 characters per message (fewer for non-English text, which takes more bytes).
- Each vault holds 2,500 messages for each of you. The app warns you when pads run low.
- Received messages are shown once, then cleared. They are removed from Posteo only after your vault has been saved.

---

## Message format (version 4)

```
[FORMAT: 1][BUNDLE_ID: 4][ENCRYPTED PAYLOAD: 992][TAG: 16]   = 1,013 bytes, always
Payload: [TYPE: 1][SEQUENCE: 4][CONTENT_LEN: 2][CONTENT: N][RANDOM PADDING]
```

Each 1,024-byte pad provides 992 bytes for the one-time pad and a 32-byte one-time MAC key. Full details are in [TECHNICAL_OVERVIEW.md](TECHNICAL_OVERVIEW.md).

---

## Upgrading from Letterbox 3.x to 4.0

Version 4 changes the message format, so **both of you must update before either of you sends another message**. Your vault, Posteo details and passphrase all carry over. You don't need to exchange a new vault.

### What changes

- A message sent by version 3 can't be read by version 4. You'll see "This message was sent by an older version (3.x)", meaning your contact still needs to update and send it again.
- Version 3 can't read messages from version 4. A contact still on version 3 won't receive them.
- Your data stays where it is (`Pythonista 3 / Documents / letterbox /`). Version 4 converts it to the new file format the first time you unlock.

### Steps (each of you)

1. **Agree a time with your contact.** Before updating, both open option 3 in version 3 and choose **Check Mail**, so no message is left waiting.
2. **Note any duress passphrase.** If you set `DURESS_PASSPHRASE` in the old `core/constants.py`, write it down so you can copy it into the new version.
3. **Get version 4.** Download `MySecretMsg_v4.0.0.zip` from the [latest release](https://github.com/CyberAdvisor/MySecretMsg/releases/latest) and extract it.
4. **Install it.** Put the `MySecretMsg_v4.0.0` folder in `This iPad / Pythonista 3 /`, the same way you installed version 3 (see [INSTALL.md](INSTALL.md), Steps 2–4). **Don't delete or move** the `Documents / letterbox /` data folder.
5. **Copy your duress passphrase** into the new `core/constants.py`, if you had one.
6. **Run `main.py` from the new folder.** Choose **[3] Send / Receive Messages** and enter your usual passphrase. The app shows "Updating your files to the version 4 format..." then "Done." This only happens once.
7. **Check it works.** The send and receive pad counts should be the same as before. Once you have both updated, send each other a short test message.
8. **Delete the old version 3 folder** (the old `letterbox_vX.Y.Z` script folder, not the `Documents / letterbox /` data folder).
9. **Recommended:** leave Pythonista out of iCloud Backup ([INSTALL.md](INSTALL.md), Step 6).

### If something looks wrong

| What you see | What it means | What to do |
|---|---|---|
| "This message was sent by an older version (3.x)…" | Your contact hasn't updated yet | Ask them to update, then send the message again |
| "Your vault is locked with a different passphrase from your Posteo details" | You changed your passphrase with option 1 in version 3, which left the vault on the old one | Enter the other passphrase (usually the earlier one) when asked for "Vault passphrase". The app then switches the vault to your current passphrase |
| "VAULT OUT OF DATE" and sending is blocked | Your vault file is an older copy than the app's record of sent messages, for example restored from a backup | You can still receive. To send again, generate a new vault (option 2) and exchange it with your contact |
| "The vault could not be saved…" during the update | There isn't enough free space on the iPad | Free some space and unlock again. Your files are unchanged until the update succeeds |
| Your contact doesn't receive your messages | They're still on version 3 | Ask them to update. Messages already sent are waiting on Posteo and arrive once they update |

---

## Brute force protection

| Failed attempt | Delay before the next attempt |
|---|---|
| 1–5 | None |
| 6 | 30 seconds |
| 7 | 1 minute |
| 8 | 5 minutes (warning: 2 attempts left) |
| 9 | 30 minutes (warning: 1 attempt left) |
| 10 | All data wiped |

Delays survive quitting and restarting. They protect the app itself. Someone who copies `vault.dat` off the iPad can try passphrases without these limits, so a strong passphrase still matters (see [SECURITY.md](SECURITY.md)).

---

## Duress passphrase

If you set a duress passphrase, entering it at any unlock prompt wipes all data and shows "Wrong passphrase.", the same as a normal failed attempt. To set it, edit the top of `core/constants.py`:

```python
DURESS_PASSPHRASE = "your duress phrase here"
```

- It must differ from your real passphrase.
- It is stored in plain text in `constants.py`. Follow the iCloud steps in [INSTALL.md](INSTALL.md) first.
- Set it to `None` to turn it off (the default).

---

## Development

```bash
python3 test_letterbox.py               # full test suite, no network needed
python3 main.py --data data/alice       # a throwaway data folder per person
python3 main.py --data data/bob
```

Standard library only. Runs on Python 3.9 or later (Pythonista 3 uses 3.10).

---

## Installation

See [INSTALL.md](INSTALL.md).

## Disclaimer

Provided "as is", without warranty of any kind. It has not been independently audited. See [DISCLAIMER.md](DISCLAIMER.md).

## License

See [LICENSE](LICENSE).
