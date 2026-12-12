# Technical Overview

`core/constants.py` is the executable source of truth for every size, version and iteration count below.

## Protocol (message format 4)

### Pad split

Each pad is `PAD_SIZE` (1,024) bytes:

```
pad[0:992]      cipher part   XORed with the payload (the one-time pad)
pad[992:1024]   MAC key       one-time key for this message's tag
```

### Wire format

Every transmission is exactly `TRANSMISSION_SIZE` (1,013) bytes:

```
Byte offset  Size   Field
-----------  -----  ----------------------------------------
0            1      FORMAT          MSG_FORMAT_VERSION = 4, plaintext
1            4      BUNDLE_ID       big-endian uint32, plaintext (vault ID)
5            992    PAYLOAD         XOR-encrypted with pad[0:992]
997          16     TAG             HMAC-SHA256(mac_key, FORMAT + BUNDLE_ID + PAD_ID(4) + PAYLOAD)[:16]
```

Payload before encryption (992 bytes):

```
Byte offset  Size   Field
-----------  -----  ----------------------------------------
0            1      MESSAGE_TYPE    0x01 post, 0x02 reply, 0x03 padding
1            4      SEQUENCE        big-endian uint32, per sender, starts at 1
5            2      CONTENT_LEN     big-endian uint16, max 985
7            N      CONTENT         UTF-8 text
7+N          R      PADDING         random bytes (os.urandom)
```

Receiving order (`messages_ui._check_mail`):

1. `check_format`: a 1,032-byte transmission is a v3 message (`LegacyMessageError`), and any other wrong size or format byte is rejected.
2. Find the pad ID from the subject token (`vault.token_table`). The pad ID is not in the body.
3. `lookup_receive_pad_v3`: reject used pads and the receiver's own send pads.
4. `decrypt_message`: verify the tag (constant time), then decrypt and parse.
5. `confirm_pad_used` (marks the pad used and erases it) for every accepted message, then save the vault once.
6. Delete the processed messages from Posteo (`delete_messages`, by UID), then show them in sequence order.

If the save in step 5 fails, nothing is deleted and nothing is shown. The messages stay on Posteo for the next check.

Sending order (`messages_ui._send`):

1. `reserve_send_pad`: pick a random unused send pad, mark it used and erase it in the vault (the bytes are returned as a copy).
2. `encrypt_message`.
3. Save the vault.
4. Raise the send counter in `config.dat`.
5. Append the message to the shared folder.

### Email body and subject

```
Subject:  msg-[bundle_id_hex]-[subject_token_hex]
Body:     MSG4:[base64 transmission]
```

- `bundle_id_hex`: 8 hex characters.
- `subject_token = HMAC-SHA256(subject_key, pack('>I', pad_id))[:8]`, as 16 hex characters.
- Bodies starting `MSG1:` are v3 transmissions. They are recognised so the user can be told the sender needs to update.

---

## Encrypted file format 4 (vault.dat, credentials.dat, transfer vault)

```
Byte offset  Size   Field
-----------  -----  ----------------------------------------
0            4      FILE_TAG        b'MSM\x04'
4            32     SALT            KDF salt, plaintext
36           16     NONCE           fresh os.urandom value for every save
52           32     MAC             HMAC-SHA256(mac_key, FILE_TAG + SALT + NONCE + CIPHERTEXT)
84           N      CIPHERTEXT      plaintext XOR keystream
```

Keys:

```python
master  = PBKDF2-HMAC-SHA256(passphrase, salt + purpose, iterations, dklen=32)
enc_key = HMAC-SHA256(master, b'enc')
mac_key = HMAC-SHA256(master, b'mac')
keystream block i = SHA256(enc_key + nonce + pack('>Q', i))
```

| File | Purpose label | Iterations |
|---|---|---|
| `vault.dat` | `b'letterbox-vault-v1'` | 200,000 |
| transfer vault | `b'letterbox-vault-v1'` | 2,000,000 |
| `credentials.dat` | `b'letterbox-credentials-v1'` | 200,000 |

Saving (`store.vault.write_verified`): write `<name>.tmp`, fsync, read it back, verify the MAC and that the decrypted data matches, then `os.replace` it over the old file. The old file is untouched if any step fails.

### Legacy v3 file format (read only)

```
[SALT: 32][HMAC: 32][CIPHERTEXT]       (credentials.dat: [HMAC: 32][CIPHERTEXT], salt from config.dat)
key = master; keystream block i = SHA256(key + pack('>Q', i)); HMAC with the same key
```

A file that doesn't start with `FILE_TAG` is read as v3. `unlock_ui.unlock` re-saves it in format 4 after the first successful unlock.

### Vault plaintext (vault versions 3 and 4 share this layout)

```
Field            Size        Description
---------------  ----------  ------------------------------------
MAGIC            8           b'LBVAULT2' (personal) or b'LBTRANS2' (transfer)
CHECKSUM         32          SHA-256 of PAD_DATA
VERSION          2           uint16: 4 written; 3 and 4 accepted
PAD_COUNT        4           uint32 = 5,000
PAD_SIZE         4           uint32 = 1,024
BUNDLE_ID        4           uint32
SEND_PADS        5,000       2,500 x uint16 pad IDs (this party's send pads)
INDEX            625         used/unused bitmap, 1 bit per pad
FLAGS            2           uint16, bit 0 = ephemeral
SUBJECT_KEY      32          HMAC key for subject tokens
TOKEN_TABLE      40,000      5,000 x 8-byte tokens
PAD_DATA         5,120,000   5,000 x 1,024 bytes
TOTAL            5,165,713   about 4.9 MB
```

### Token table

Built when a vault is generated: `table[pad_id*8 : pad_id*8+8] = HMAC-SHA256(subject_key, pack('>I', pad_id))[:8]`. It is loaded into a `{token_hex: pad_id}` dictionary, so finding a received message's pad is a single lookup.

### Pad assignment

When a vault is generated, the 5,000 pad IDs are shuffled with `secrets.SystemRandom`. The first 2,500 become the generator's send pads. On import, `reencrypt_vault` gives the importer the other 2,500.

---

## Config file (config.dat, not encrypted)

```
Byte offset  Size   Field
-----------  -----  ----------------------------------------
0            2      VERSION         uint16 = 1
2            32     SALT            salt for the next save (public)
34           2      FAILED_ATTEMPTS uint16
36           8      LAST_FAILED_TS  uint64, unix time
44           8      LAST_SUCCESS_TS uint64, unix time
52           8      VAULT_SEQUENCE  uint64, sends that used a pad (rollback check)
60           1      DISCLAIMER      uint8, 1 = agreed
61           8      RECV_SEQUENCE   uint64, highest sequence received
```

Total: 69 bytes. It contains no secrets, and nothing in it is trusted for confidentiality.

**Rollback check:** `is_rolled_back(config, used_send_pads) = VAULT_SEQUENCE > used send pads in the vault`. It runs at every unlock, and if it's true, sending is blocked.

---

## Legacy identifiers

The app was called **Letterbox** before version 4. These names keep the old name on purpose, because changing them would strand existing data or break messages between existing users:

| Identifier | Where | Why it stays |
|---|---|---|
| `Documents/letterbox/` | data folder (`main.get_data_dir`) | existing vaults live there |
| `letterbox_transfer.txt` | transfer file (`vault_ui.TRANSFER_FILE`) | transfers made by either version are found |
| `Letterbox-[bundle_id]` | Posteo message folder (`make_folder_name`) | both sides of an existing vault use it |
| `Letterbox-Setup`, `letterbox-vault-transfer` | Posteo transfer folder and subject | uploads made by either version are found |
| `letterbox-vault-v1`, `letterbox-credentials-v1` | KDF purpose labels | part of the key derivation for every vault |
| `LBVAULT2`, `LBTRANS2` | vault magic bytes | inside every vault |
| `LetterboxError`, `test_letterbox.py` | code | internal names users never see |

---

## Module responsibilities

| Module | Responsibility |
|---|---|
| `core/constants.py` | All protocol constants: sizes, versions, iteration counts, app name and version |
| `core/exceptions.py` | Exception hierarchy (base `LetterboxError`) |
| `core/message.py` | Message build, one-time-pad encryption, MAC, verification, parsing. Stateless |
| `core/pad.py` | Pad lifecycle (reserve + erase, lookup, confirm + erase) and subject tokens |
| `store/vault.py` | `VaultData`, key derivation, file format 4 (`encrypt_blob`, `decrypt_blob`, `write_verified`), v3 reading, `generate_vault`, `save_vault`, `load_vault`, `reencrypt_vault` |
| `store/credentials.py` | `CredentialsData`, encrypted save and load (format 4, v3 read) |
| `store/config.py` | Config read/write, counters, failed attempts, lockout delay, `is_rolled_back` |
| `store/wipe.py` | `wipe_all_data()`: 3-pass random overwrite and deletion of all data, transfer and temp files |
| `transport/posteo.py` | IMAP: `post_message`, `collect_messages`, `delete_messages`, vault upload, download and delete |
| `util/random.py` | All randomness through `os.urandom` |
| `unlock_ui.py` | The one passphrase check: duress, lockout, wipe, v3 migration, vault/credentials passphrase mismatch, rollback check |
| `session_store.py` | In-memory passphrase, salt, credentials and vault ID for one run; cleared at launch |
| `main.py` | Entry point, `UI` helpers, disclaimer, main menu |
| `credentials_ui.py` | First setup; updating the Posteo login (keeps the message folder); changing the passphrase (re-saves vault and credentials) |
| `vault_ui.py` | Generate or import a vault (confirmation before replacing), transfer by Posteo or file |
| `messages_ui.py` | Send and receive |

---

## Randomness

All randomness comes from `os.urandom`, through `util/random.py` or the `secrets` module. On iPadOS and macOS that is the operating system's cryptographically secure generator. Python's `random` module is not used anywhere in the app.
