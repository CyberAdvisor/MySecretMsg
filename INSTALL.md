# Installation

## Requirements

- iPad running iOS 16 or later
- [Pythonista 3](https://apps.apple.com/app/pythonista-3/id1085978097) (App Store)
- A shared [Posteo](https://posteo.de) email account

My Secret Message is designed for iPad and Pythonista 3. Running it on other platforms (macOS, Windows, Linux) is possible for development and testing, but it loses the protection of the iPadOS sandbox and passcode-protected storage encryption.

---

## Installing on iPad

### Step 1 — Install Pythonista 3

Purchase and install Pythonista 3 from the App Store. No additional packages are needed: the app uses only Python standard library modules.

### Step 2 — Transfer files via iCloud Drive

iCloud Drive is needed to get the files onto the iPad. You will move them to local storage in Step 4.

1. Enable iCloud Drive for Pythonista: **Settings → [your name] → iCloud → iCloud Drive** → enable Pythonista
2. Download the latest release zip (`MySecretMsg_vX.Y.Z.zip`) and extract it
3. Copy the extracted `MySecretMsg_vX.Y.Z` folder into `iCloud Drive / Pythonista 3 /` using the Files app or Finder
4. On iPad, open Pythonista 3, go to the `MySecretMsg_vX.Y.Z` folder in the iCloud location, and confirm `main.py` is visible

### Step 3 — Confirm the app runs from iCloud

Tap `main.py` to run it once and confirm My Secret Message launches. You do not need to complete setup yet — just confirm it starts.

### Step 4 — Move files to local storage

Keeping script files in iCloud means they are backed up to Apple's servers. If you set a duress passphrase in `constants.py`, it would be readable in iCloud. Move the files to local storage:

1. In the Files app, navigate to `iCloud Drive / Pythonista 3 /`
2. Long-press the `MySecretMsg_vX.Y.Z` folder → **Move**
3. Navigate to **This iPad / Pythonista 3 /** and place it there
4. In Pythonista 3, open `main.py` from the new local location and confirm it still runs
5. Navigate back to `iCloud Drive / Pythonista 3 /` and confirm the folder is no longer there

### Step 5 — Turn off iCloud Drive for Pythonista

1. Go to **Settings → [your name] → iCloud → iCloud Drive**
2. Turn off Pythonista

This stops script files being synced to iCloud Drive. It does not affect the data folder.

### Step 6 — Leave Pythonista out of iCloud Backup (recommended)

An iCloud Backup of your iPad may include Pythonista's local data, and with it your encrypted vault. A backup copy is still protected by your passphrase, but it is an old copy of your pads kept on Apple's servers, and you can't safely send from a restored one.

1. Go to **Settings → [your name] → iCloud → iCloud Backup** (on some iPadOS versions: **iCloud → Manage Account Storage → Backups → This iPad**)
2. In the list of apps, turn off **Pythonista 3**

If you back up the iPad to a computer instead, that backup may include the vault too.

### Step 7 — Complete setup

1. Select **[1] Enter / Update Posteo Credentials** — enter your shared Posteo email and app password, set your passphrase
2. Select **[2] Generate / Import OTP Vault** — generate or import a vault with your correspondent
3. Select **[3] Send / Receive Messages**

---

## Data directory

The app stores all its data in:

```
This iPad / Pythonista 3 / Documents / letterbox /
```

(The folder keeps the app's original name, so data from earlier versions is found.)

This directory contains:
- `vault.dat` — your encrypted vault
- `credentials.dat` — your encrypted Posteo credentials
- `config.dat` — counters and failed-attempt tracking (not encrypted, no secrets)

This location is local to the iPad and is not affected by iCloud Drive (see Step 6 for iCloud Backup). Don't change or delete these files by hand. If you restore the iPad from a backup, the app may find that your vault is older than its records and block sending. It will explain this, and the fix is to generate and exchange a new vault.

---

## Optional: Duress passphrase

To enable a duress passphrase, edit `DURESS_PASSPHRASE` near the top of `core/constants.py`:

```python
DURESS_PASSPHRASE = "your duress phrase here"
```

Entering this passphrase at any unlock prompt silently wipes all data and returns "Wrong passphrase." — indistinguishable from a normal failed entry. See `constants.py` for full instructions and rules.

**Important:** complete Step 4 (move to local storage) and Step 5 (turn off iCloud Drive) before setting a duress passphrase. Otherwise `constants.py`, with the duress passphrase in it, is stored in iCloud Drive.

---

## Updating

To update to a new version:

1. Download the new release zip and extract it
2. In the Files app, move the new folder to `This iPad / Pythonista 3 /`
3. Run `main.py` from the new folder (you can then delete the old folder)
4. Do **not** delete `vault.dat`, `credentials.dat` or `config.dat` in `Documents / letterbox /`

Your vault and Posteo details are kept across updates as long as the data files are not deleted.

### Updating from 3.x to 4.0

Version 4 changes the message format. **Both of you must update before either sends another message.**

1. Agree a time with your contact and both check mail with version 3 first, so nothing is waiting.
2. Both install version 4 (steps above). If you had set a duress passphrase, copy it into the new `core/constants.py`.
3. Open option 3 and unlock. The app says "Updating your files to the version 4 format..." once. Your existing vault keeps working, and there is no new vault to exchange.
4. If you see "This message was sent by an older version (3.x)", your contact hasn't updated yet. Ask them to update and send it again.

If you ever changed your passphrase with option 1 in version 3, your vault may still be locked with the earlier passphrase. Version 4 will ask for it ("Vault passphrase") once, then switch the vault to your current passphrase.

---

## Mac / Development

For development or testing on macOS:

```bash
cd MySecretMsg_vX.Y.Z
python3 test_letterbox.py            # test suite, no network needed
python3 main.py --data data/alice    # Alice's data directory
python3 main.py --data data/bob      # Bob's data directory
```

Python 3.9 or later is required (Pythonista 3 uses 3.10).

---

## Posteo Setup

My Secret Message needs a shared Posteo account. Both of you use the same account, and messages are placed in an IMAP folder in it.

1. Create a Posteo account at [posteo.de](https://posteo.de)
2. In Posteo settings, create an **app password** (Settings → Security → App passwords)
3. Use the app password (not your main Posteo password) in the app

The IMAP folder used for messages is named `Letterbox-[vault ID]` (the app's original name, kept so existing vaults keep working). It is created automatically when the first message is sent.
