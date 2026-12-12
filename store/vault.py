# store/vault.py
#
# Vault file read, write, and pad lifecycle management.
#
# The vault is the most security-critical file in the system.
# It contains the one-time pad data that protects all messages.
# Every function in this file has been written with that in mind.
#
# Responsibilities:
#   - Generate new vault pad data
#   - Encrypt vault to disk using a derived key
#   - Decrypt vault from disk, verifying passphrase and integrity
#   - Track which pads have been used (the index)
#   - Select unused pads for sending
#   - Mark pads as used
#
# Security-critical design decisions:
#
#   1. Pad is marked used BEFORE encryption, never after.
#      If the app crashes between marking and sending, the pad
#      is wasted. This is correct. Reusing a pad is catastrophic.
#      Wasting one is merely unfortunate.
#
#   2. Two checks on load: magic bytes then checksum.
#      Magic bytes confirm the passphrase is correct.
#      Checksum confirms the pad data is intact.
#      These are different failure modes with different messages.
#
#   3. Vault is written atomically via temp file + rename.
#      A crash during write cannot produce a half-written vault.
#
#   4. The vault index (used/unused bitmap) is stored inside
#      the encrypted block. It cannot be tampered with by an
#      attacker who does not have the passphrase.
#
# Encryption (file format 4, also used for credentials.dat):
#   Key derivation: PBKDF2-HMAC-SHA256 (200,000 iterations) -> master key
#   Sub-keys:       enc_key = HMAC(master, 'enc'), mac_key = HMAC(master, 'mac')
#   Encryption:     XOR with a SHA256(enc_key + nonce + counter) keystream,
#                   with a fresh random nonce on every save
#   Authentication: HMAC-SHA256(mac_key, tag + salt + nonce + ciphertext)
#
#   v3 files ([SALT][HMAC][CIPHERTEXT], one key, no nonce) are still read
#   so they can be migrated; they are never written. Without a nonce every
#   v3 save reused the same keystream, so two copies of a v3 vault showed
#   which pads had changed between them.
#
#   The encryption is not AES -- it is a simple XOR keystream
#   derived from the key. This is intentional: it uses only
#   Python stdlib (hashlib, hmac), has no external dependencies,
#   and is simple enough to audit completely in minutes.
#   The security comes from the key derivation, not the cipher.
#
# ---------------------------------------------------------------------------
# Change Control
# 2026-05-09  M.Lines   v3.1.0  Complete rewrite. See README.md, CHANGELOG.md, TECHNICAL_OVERVIEW.md.
# ---------------------------------------------------------------------------
# Date        Author    Description
# ---------------------------------------------------------------------------
# 2026-05-02  M.Lines   Initial version
# 2026-05-08  M.Lines   v3.0:   VaultData.subject_key added; vault format version 3
# 2026-05-09  M.Lines   v3.1.0: subject_key, token_table added; vault format version 3
# 2026-12-12  M.Lines   v4.0.0: file format 4 (nonce, split keys, verify-before-replace);
#                               reads v3 files for migration; pad assignment via
#                               secrets.SystemRandom (was the random module)
# ---------------------------------------------------------------------------

import hashlib
import hmac
import os
import secrets
import struct
from pathlib import Path

from core.constants import (
    PAD_COUNT,
    PAD_SIZE,
    PAD_ASSIGN_SIZE,
    VAULT_MAGIC,
    VAULT_VERSION,
    SUPPORTED_VAULT_VERSIONS,
    FILE_FORMAT_TAG,
    FILE_NONCE_SIZE,
    FILE_MAC_SIZE,
    VAULT_SALT_SIZE,
    VAULT_MAGIC_SIZE,
    VAULT_CHECKSUM_SIZE,
    VAULT_VERSION_SIZE,
    VAULT_COUNT_SIZE,
    VAULT_PADSIZE_SIZE,
    VAULT_BUNDLE_ID_SIZE,
    VAULT_ASSIGN_SIZE,
    VAULT_INDEX_SIZE,
    VAULT_FLAGS_SIZE,
    VAULT_FLAG_EPHEMERAL,
    VAULT_PAD_DATA_SIZE,
    VAULT_HEADER_SIZE,
    SUBJECT_KEY_SIZE,
    SUBJECT_TOKEN_BYTES,
    VAULT_TOKEN_TABLE_SIZE,
    TRANSFER_MAGIC,
    KDF_ITERATIONS,
    KDF_TRANSFER_ITERATIONS,
    KDF_KEY_SIZE,
)
from core.exceptions import (
    WrongPassphraseError,
    VaultCorruptError,
    VaultVersionError,
    VaultNotFoundError,
    VaultSizeError,
    VaultPersistError,
    PadExhaustedError,
    PadAlreadyUsedError,
)
from util.random import random_bytes, generate_pad_data, generate_subject_key


# ---------------------------------------------------------------------------
# Key derivation
# ---------------------------------------------------------------------------

def _derive_key(passphrase: str, salt: bytes, iterations: int = KDF_ITERATIONS) -> bytes:
    """
    Derive a 256-bit encryption key from a passphrase and salt
    using PBKDF2-HMAC-SHA256.

    200,000 iterations makes brute-force attacks expensive.
    The salt ensures that the same passphrase produces a different
    key for each vault -- two vaults with the same passphrase are
    not linked.

    This is the only key derivation function in the system.
    All three protected files (vault, credentials, history) use
    keys derived from the same passphrase and salt via this function,
    with different purpose strings to produce distinct keys.

    Args:
        passphrase: the user's passphrase as a plain string
        salt:       32 random bytes from the config file

    Returns:
        32 bytes (256-bit key)
    """
    return hashlib.pbkdf2_hmac(
        'sha256',
        passphrase.encode('utf-8'),
        salt,
        iterations,
        dklen=KDF_KEY_SIZE,
    )


def derive_vault_key(
    passphrase: str,
    salt:       bytes,
    is_transfer: bool = False,
) -> bytes:
    """
    Derive the key used to encrypt the vault file.
    Transfer vaults use KDF_TRANSFER_ITERATIONS (10x more)
    to make offline cracking significantly harder.
    Personal vaults use KDF_ITERATIONS.
    """
    purpose    = b'letterbox-vault-v1'
    iterations = KDF_TRANSFER_ITERATIONS if is_transfer else KDF_ITERATIONS
    return _derive_key(passphrase, salt + purpose, iterations)


def derive_credentials_key(passphrase: str, salt: bytes) -> bytes:
    """
    Derive the key used to encrypt the credentials file.
    Distinct from the vault key even with the same passphrase.
    """
    purpose = b'letterbox-credentials-v1'
    return _derive_key(passphrase, salt + purpose)


def derive_history_key(passphrase: str, salt: bytes) -> bytes:
    """
    Derive the key used to encrypt the history database.
    Distinct from the vault and credentials keys.
    """
    purpose = b'letterbox-history-v1'
    return _derive_key(passphrase, salt + purpose)


# ---------------------------------------------------------------------------
# Keystream and encryption
# ---------------------------------------------------------------------------

def _split_keys(master_key: bytes) -> tuple:
    """Derive independent encryption and MAC keys from a master key."""
    enc_key = hmac.new(master_key, b'enc', hashlib.sha256).digest()
    mac_key = hmac.new(master_key, b'mac', hashlib.sha256).digest()
    return enc_key, mac_key


def _generate_keystream(key: bytes, length: int, nonce: bytes = b'') -> bytes:
    """
    Generate a keystream of the requested length:
        SHA256(key + nonce + counter) for counter = 0, 1, 2, ...

    It is a stream cipher, not a one-time pad: its security depends on
    the key being secret and the (key, nonce) pair never repeating.
    File format 4 uses a fresh random nonce on every save. (v3 used an
    empty nonce, which is kept only for reading v3 files.)
    """
    stream  = bytearray()
    counter = 0
    prefix  = key + nonce
    while len(stream) < length:
        stream.extend(hashlib.sha256(prefix + counter.to_bytes(8, 'big')).digest())
        counter += 1
    return bytes(stream[:length])


def _xor(data: bytes, keystream: bytes) -> bytes:
    """
    XOR data with keystream. Both must be the same length.
    Encryption and decryption are the same operation.
    Uses one big-integer XOR, which is far faster than a byte loop
    on a 5 MB vault.
    """
    assert len(data) == len(keystream), (
        f"XOR length mismatch: data={len(data)}, "
        f"keystream={len(keystream)}"
    )
    if not data:
        return b''
    return (int.from_bytes(data, 'big') ^ int.from_bytes(keystream, 'big')).to_bytes(len(data), 'big')


def encrypt_blob(plaintext: bytes, master_key: bytes, salt: bytes) -> bytes:
    """
    Encrypt and authenticate data in file format 4.

    Returns:
        FILE_FORMAT_TAG + salt + nonce + mac + ciphertext
    """
    from util.random import random_bytes as _rb
    enc_key, mac_key = _split_keys(master_key)
    nonce      = _rb(FILE_NONCE_SIZE)
    ciphertext = _xor(plaintext, _generate_keystream(enc_key, len(plaintext), nonce))
    mac        = hmac.new(mac_key, FILE_FORMAT_TAG + salt + nonce + ciphertext,
                          hashlib.sha256).digest()
    return FILE_FORMAT_TAG + salt + nonce + mac + ciphertext


def blob_salt(data: bytes) -> bytes:
    """Return the salt stored in a format-4 blob, or None for a v3 file."""
    if data.startswith(FILE_FORMAT_TAG) and len(data) >= len(FILE_FORMAT_TAG) + VAULT_SALT_SIZE:
        return data[len(FILE_FORMAT_TAG):len(FILE_FORMAT_TAG) + VAULT_SALT_SIZE]
    return None


def decrypt_blob(data: bytes, master_key: bytes) -> bytes:
    """
    Verify and decrypt a format-4 blob produced by encrypt_blob().
    The MAC is checked (constant time) before anything is decrypted.

    Returns plaintext, or None if the blob is malformed or the MAC fails
    (wrong passphrase or tampered file).
    """
    t = len(FILE_FORMAT_TAG)
    head = t + VAULT_SALT_SIZE + FILE_NONCE_SIZE + FILE_MAC_SIZE
    if not data.startswith(FILE_FORMAT_TAG) or len(data) < head:
        return None
    salt       = data[t:t + VAULT_SALT_SIZE]
    nonce      = data[t + VAULT_SALT_SIZE:t + VAULT_SALT_SIZE + FILE_NONCE_SIZE]
    mac_stored = data[head - FILE_MAC_SIZE:head]
    ciphertext = data[head:]
    enc_key, mac_key = _split_keys(master_key)
    mac = hmac.new(mac_key, FILE_FORMAT_TAG + salt + nonce + ciphertext,
                   hashlib.sha256).digest()
    if not hmac.compare_digest(mac_stored, mac):
        return None
    return _xor(ciphertext, _generate_keystream(enc_key, len(ciphertext), nonce))


def _encrypt(plaintext: bytes, key: bytes) -> bytes:
    """
    LEGACY v3 format, kept only so tests can build v3 files for the
    migration tests. Never used to write app data.

        [HMAC: 32 bytes][CIPHERTEXT]  (one key, no nonce)
    """
    keystream  = _generate_keystream(key, len(plaintext))
    ciphertext = _xor(plaintext, keystream)
    mac        = hmac.new(key, ciphertext, 'sha256').digest()
    return mac + ciphertext


def _decrypt(ciphertext_with_mac: bytes, key: bytes) -> bytes:
    """
    Decrypt a LEGACY v3 block produced by _encrypt() (read-only, for
    migration). Verifies the HMAC first; returns None if it fails.
    """
    if len(ciphertext_with_mac) < 32:
        return None
    mac_stored   = ciphertext_with_mac[:32]
    ciphertext   = ciphertext_with_mac[32:]
    mac_computed = hmac.new(key, ciphertext, 'sha256').digest()
    if not hmac.compare_digest(mac_stored, mac_computed):
        return None
    return _xor(ciphertext, _generate_keystream(key, len(ciphertext)))


def write_verified(path: Path, data: bytes, verify) -> None:
    """
    Write data atomically and only replace the existing file once the
    new copy has been read back and verified.

    Steps: write path.tmp, flush and fsync, read it back, call
    verify(read_back) -- which must return True -- then rename over path.
    On any failure the temp file is removed and the old file is untouched.

    Raises:
        OSError or ValueError on failure (callers wrap these).
    """
    tmp_path = path.with_suffix('.tmp')
    try:
        with open(tmp_path, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if not verify(tmp_path.read_bytes()):
            raise ValueError("the saved copy did not verify")
        os.replace(str(tmp_path), str(path))
    except Exception:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except Exception:
            pass
        raise


# ---------------------------------------------------------------------------
# Vault index (used/unused bitmap)
# ---------------------------------------------------------------------------

def _index_to_bytes(index: list) -> bytes:
    """
    Pack the pad index (list of booleans) into a compact bitfield.
    Each pad gets one bit. PAD_COUNT pads = PAD_COUNT bits = 1250 bytes.

    Bit 0 of byte 0 = pad 0
    Bit 1 of byte 0 = pad 1
    ...
    Bit 7 of byte 0 = pad 7
    Bit 0 of byte 1 = pad 8
    etc.
    """
    result = bytearray(VAULT_INDEX_SIZE)
    for i, used in enumerate(index):
        if used:
            result[i // 8] |= (1 << (i % 8))
    return bytes(result)


def _bytes_to_index(data: bytes) -> list:
    """
    Unpack a compact bitfield back into a list of booleans.
    Inverse of _index_to_bytes.
    """
    index = []
    for i in range(PAD_COUNT):
        used = bool(data[i // 8] & (1 << (i % 8)))
        index.append(used)
    return index


# ---------------------------------------------------------------------------
# VaultData
# ---------------------------------------------------------------------------

class VaultData:
    """
    In-memory representation of a loaded vault.

    Attributes:
        pads:       raw pad bytes, length PAD_COUNT * PAD_SIZE
        index:      list of PAD_COUNT booleans, True = used
        bundle_id:  4-byte int identifying this vault in message headers
        is_transfer: True if this is a transfer vault (TRANSFER_MAGIC)
        file_format: 3 if loaded from a v3 file (needs migration), else 4
    """

    def __init__(
        self,
        pads:        bytes,
        index:       list,
        bundle_id:   int,
        send_pads:   set,
        subject_key: bytes = None,
        is_transfer: bool = False,
        ephemeral:   bool = False,
    ):
        assert len(pads)  == PAD_COUNT * PAD_SIZE, (
            f"Pads wrong size: {len(pads)}"
        )
        assert len(index) == PAD_COUNT, (
            f"Index wrong length: {len(index)}"
        )
        assert bundle_id != 0, "Bundle ID must not be zero"
        assert len(send_pads) == PAD_ASSIGN_SIZE, (
            f"send_pads wrong size: {len(send_pads)}"
        )

        self.pads        = bytearray(pads)  # mutable so erase_pad() can zero it
        self.index       = index
        self.bundle_id   = bundle_id
        self.send_pads   = send_pads   # set of pad IDs we send with
        self.subject_key  = subject_key if subject_key is not None else random_bytes(SUBJECT_KEY_SIZE)
        # Token lookup table: {token_hex: pad_id} built at generation/load time
        self.token_table  = {}
        self.is_transfer = is_transfer
        self.ephemeral   = ephemeral   # no history, pad erased after use
        self.file_format = 4           # set to 3 by load_vault for a v3 file

    def get_pad(self, pad_id: int) -> bytes:
        """
        Return the raw bytes for a specific pad.
        Does NOT mark the pad as used -- caller must do that.

        Args:
            pad_id: integer 0 to PAD_COUNT-1

        Returns:
            PAD_SIZE bytes (a copy, not a view into the mutable buffer)
        """
        if not (0 <= pad_id < PAD_COUNT):
            raise ValueError(
                f"pad_id {pad_id} out of range 0-{PAD_COUNT - 1}."
            )
        start = pad_id * PAD_SIZE
        return bytes(self.pads[start : start + PAD_SIZE])

    def erase_pad(self, pad_id: int) -> None:
        """
        Overwrite a pad's bytes with fresh random data in-memory.

        Called when a send pad is reserved and when a received
        message is confirmed (core.pad), in every vault.
        The pad is already marked used; this ensures that even if the
        vault file is somehow read back, the original pad material is
        not recoverable from memory or the saved file.

        The vault must be saved to disk after this call so the
        randomised bytes replace the originals on disk as well.

        Args:
            pad_id: integer 0 to PAD_COUNT-1
        """
        if not (0 <= pad_id < PAD_COUNT):
            raise ValueError(
                f"pad_id {pad_id} out of range 0-{PAD_COUNT - 1}."
            )
        start = pad_id * PAD_SIZE
        self.pads[start : start + PAD_SIZE] = os.urandom(PAD_SIZE)

    def pick_unused_send_pad(self) -> int:
        """
        Randomly select an unused pad from this party's send pads.

        Random selection (not sequential) prevents an observer from
        inferring message count from the pad IDs they see in headers.

        Returns the pad_id of the selected pad.

        Raises:
            PadExhaustedError if all send pads have been used.
        """
        unused = [
            i for i in self.send_pads
            if not self.index[i]
        ]

        if not unused:
            raise PadExhaustedError(
                "All send pads are used.\n"
                "A new vault exchange is required to send more messages.\n"
                "You can still receive messages with this vault."
            )

        return secrets.choice(unused)

    def mark_used(self, pad_id: int) -> None:
        """
        Mark a pad as used in the in-memory index.

        This must be called BEFORE the message is encrypted and sent.
        If the app crashes after marking but before sending, the pad
        is wasted. This is correct -- wasting a pad is safe.
        Reusing a pad is catastrophic.

        The caller must call save_vault() after this to persist
        the updated index to disk.

        Raises:
            PadAlreadyUsedError if the pad is already marked used.
        """
        if self.index[pad_id]:
            raise PadAlreadyUsedError(
                f"Pad {pad_id} is already marked as used.\n"
                "This should not happen in normal operation.\n"
                "Do not send messages until this is investigated."
            )
        self.index[pad_id] = True

    def remaining_send_pads(self) -> int:
        """Return the count of unused send pads."""
        return sum(1 for i in self.send_pads if not self.index[i])

    def remaining_receive_pads(self) -> int:
        """Return the count of unused receive pads."""
        recv_pads = set(range(PAD_COUNT)) - self.send_pads
        return sum(1 for i in recv_pads if not self.index[i])


# ---------------------------------------------------------------------------
# Build plaintext block
# ---------------------------------------------------------------------------


def _build_token_table(vault: VaultData) -> bytes:
    """
    Serialise the token lookup table.

    For every pad in the vault, compute HMAC(subject_key, pad_id)
    and store the first SUBJECT_TOKEN_BYTES bytes at position
    pad_id * SUBJECT_TOKEN_BYTES. Result is a flat byte array of
    PAD_COUNT * SUBJECT_TOKEN_BYTES bytes.

    Receiving side deserialises this into a dict for O(1) lookup.
    """
    import hashlib
    import hmac as _hmac
    import struct

    table = bytearray(PAD_COUNT * SUBJECT_TOKEN_BYTES)
    for pad_id in range(PAD_COUNT):
        pad_id_bytes = struct.pack('>I', pad_id)
        tag = _hmac.new(vault.subject_key, pad_id_bytes, hashlib.sha256).digest()
        offset = pad_id * SUBJECT_TOKEN_BYTES
        table[offset:offset + SUBJECT_TOKEN_BYTES] = tag[:SUBJECT_TOKEN_BYTES]
    return bytes(table)


def _load_token_table(table_bytes: bytes) -> dict:
    """
    Deserialise token table bytes into {token_hex: pad_id} dict.
    O(1) lookup on receive.
    """
    result = {}
    for pad_id in range(PAD_COUNT):
        offset = pad_id * SUBJECT_TOKEN_BYTES
        token_bytes = table_bytes[offset:offset + SUBJECT_TOKEN_BYTES]
        result[token_bytes.hex()] = pad_id
    return result


def _build_plaintext(
    vault:      VaultData,
    magic:      bytes,
) -> bytes:
    """
    Assemble the plaintext block that will be encrypted and written
    to disk.

    Layout:
        [MAGIC:     8 bytes]   confirms correct passphrase on load
        [CHECKSUM: 32 bytes]   SHA256 of pad data, confirms integrity
        [VERSION:   2 bytes]   vault format version
        [PAD_COUNT: 4 bytes]   number of pads
        [PAD_SIZE:  4 bytes]   bytes per pad
        [INDEX:   625 bytes]   used/unused bitmap
        [FLAGS:     2 bytes]   feature flags
        [PAD_DATA:   ~5MB]    the actual pads
    """
    checksum    = hashlib.sha256(bytes(vault.pads)).digest()
    index_bytes = _index_to_bytes(vault.index)

    # Encode send_pads assignment as sorted list of uint16 values
    sorted_sends  = sorted(vault.send_pads)
    assign_bytes  = struct.pack(
        f'>{PAD_ASSIGN_SIZE}H', *sorted_sends
    )

    flags = VAULT_FLAG_EPHEMERAL if vault.ephemeral else 0

    header = (
        magic
        + checksum
        + struct.pack('>H', VAULT_VERSION)
        + struct.pack('>I', PAD_COUNT)
        + struct.pack('>I', PAD_SIZE)
        + struct.pack('>I', vault.bundle_id)
        + assign_bytes
        + index_bytes
        + struct.pack('>H', flags)
    )

    subject_key_bytes = vault.subject_key
    token_table_bytes = _build_token_table(vault)

    header = header + subject_key_bytes + token_table_bytes

    assert len(header) == VAULT_HEADER_SIZE, (
        f"Header size mismatch: {len(header)} != {VAULT_HEADER_SIZE}"
    )

    return header + vault.pads


# ---------------------------------------------------------------------------
# Save vault
# ---------------------------------------------------------------------------

def save_vault(
    vault:      VaultData,
    path:       Path,
    passphrase: str,
    salt:       bytes,
) -> None:
    """
    Encrypt and write the vault to disk in file format 4.

    The new file is written to a temp file, read back and fully
    verified (MAC and plaintext match) before it replaces the old one.
    A crash or a bad write cannot leave a damaged or half-written vault.

    The salt is written in plaintext inside the file so the key can be
    re-derived on load.

    Raises:
        VaultPersistError if the file cannot be written or verified.
    """
    magic     = TRANSFER_MAGIC if vault.is_transfer else VAULT_MAGIC
    plaintext = _build_plaintext(vault, magic)
    key       = derive_vault_key(passphrase, salt,
                                  is_transfer=vault.is_transfer)
    file_data = encrypt_blob(plaintext, key, salt)
    digest    = hashlib.sha256(plaintext).digest()

    def _verify(read_back: bytes) -> bool:
        pt = decrypt_blob(read_back, key)
        return pt is not None and hashlib.sha256(pt).digest() == digest

    try:
        write_verified(path, file_data, _verify)
    except Exception as e:
        raise VaultPersistError(
            f"The vault could not be saved ({e}).\n"
            "Nothing was sent or changed. Free some storage space on\n"
            "this iPad, then try again."
        ) from e
    vault.file_format = 4


# ---------------------------------------------------------------------------
# Load vault
# ---------------------------------------------------------------------------

def load_vault(
    path:        Path,
    passphrase:  str,
    is_transfer: bool = False,
) -> VaultData:
    """
    Read, decrypt, and verify a vault file.

    Performs two checks in order:
        1. HMAC verification  -- detects wrong passphrase or tampering
        2. Magic bytes check  -- confirms correct passphrase specifically
        3. Checksum check     -- confirms pad data integrity

    Steps 1 and 2 both catch wrong passphrases. Step 1 catches it
    first (before any decryption work). Step 2 provides a clear
    human-readable error message. Step 3 catches corruption.

    Args:
        path:        vault file path
        passphrase:  user's passphrase
        is_transfer: True if loading a transfer vault

    Returns:
        VaultData ready for use.

    Raises:
        VaultNotFoundError   if the file does not exist
        VaultSizeError       if the file is too small
        WrongPassphraseError if the passphrase is incorrect
        VaultCorruptError    if the pad data checksum fails
        VaultVersionError    if the vault format version is unknown
    """
    if not path.exists():
        raise VaultNotFoundError(
            f"Vault file not found: {path}"
        )

    file_data = path.read_bytes()

    # File format 4 starts with FILE_FORMAT_TAG; anything else is v3.
    salt = blob_salt(file_data)
    file_format = 4 if salt is not None else 3
    overhead = (len(FILE_FORMAT_TAG) + VAULT_SALT_SIZE + FILE_NONCE_SIZE + FILE_MAC_SIZE
                if file_format == 4 else VAULT_SALT_SIZE + 32)
    min_size = overhead + VAULT_HEADER_SIZE
    if len(file_data) < min_size:
        raise VaultSizeError(
            f"Vault file is {len(file_data)} bytes, "
            f"minimum expected is {min_size}.\n"
            "The file is truncated or corrupt."
        )

    if file_format == 4:
        key       = derive_vault_key(passphrase, salt, is_transfer=is_transfer)
        plaintext = decrypt_blob(file_data, key)
    else:
        salt      = file_data[:VAULT_SALT_SIZE]
        key       = derive_vault_key(passphrase, salt, is_transfer=is_transfer)
        plaintext = _decrypt(file_data[VAULT_SALT_SIZE:], key)

    if plaintext is None:
        # HMAC failed -- wrong passphrase or tampered file.
        # We report wrong passphrase because that is by far
        # the more common case. Tampering is addressed in
        # the threat model documentation.
        raise WrongPassphraseError(
            "Incorrect passphrase.\n"
            "The vault could not be decrypted."
        )

    # Check magic bytes to confirm correct passphrase
    # (secondary check after HMAC, provides clear error message)
    expected_magic = TRANSFER_MAGIC if is_transfer else VAULT_MAGIC
    actual_magic   = plaintext[:VAULT_MAGIC_SIZE]

    if actual_magic != expected_magic:
        raise WrongPassphraseError(
            "Incorrect passphrase.\n"
            "The vault could not be decrypted."
        )

    # Parse header fields
    offset   = VAULT_MAGIC_SIZE
    checksum = plaintext[offset : offset + VAULT_CHECKSUM_SIZE]
    offset  += VAULT_CHECKSUM_SIZE

    version  = struct.unpack_from('>H', plaintext, offset)[0]
    offset  += VAULT_VERSION_SIZE

    if version not in SUPPORTED_VAULT_VERSIONS:
        raise VaultVersionError(
            f"Vault format version {version} is not supported.\n"
            f"This version of the app opens vault versions "
            f"{', '.join(str(v) for v in SUPPORTED_VAULT_VERSIONS)}.\n"
            "Update the app to open this vault."
        )

    stored_pad_count = struct.unpack_from('>I', plaintext, offset)[0]
    offset          += VAULT_COUNT_SIZE

    stored_pad_size  = struct.unpack_from('>I', plaintext, offset)[0]
    offset          += VAULT_PADSIZE_SIZE

    # Read bundle_id from header
    stored_bundle_id  = struct.unpack_from('>I', plaintext, offset)[0]
    offset           += VAULT_BUNDLE_ID_SIZE

    # Read send_pads assignment
    assign_values     = struct.unpack_from(
        f'>{PAD_ASSIGN_SIZE}H', plaintext, offset
    )
    send_pads         = set(assign_values)
    offset           += VAULT_ASSIGN_SIZE

    # Validate stored dimensions match our constants
    if stored_pad_count != PAD_COUNT or stored_pad_size != PAD_SIZE:
        raise VaultCorruptError(
            f"Vault dimensions mismatch: "
            f"stored pad_count={stored_pad_count} pad_size={stored_pad_size}, "
            f"expected pad_count={PAD_COUNT} pad_size={PAD_SIZE}.\n"
            "This vault was created with different settings."
        )

    # Parse index
    index_bytes = plaintext[offset : offset + VAULT_INDEX_SIZE]
    offset     += VAULT_INDEX_SIZE

    # Parse flags (v2+ only; v1 vaults have no flags field -- default to 0)
    vault_flags = 0
    if version >= 2:
        if offset + VAULT_FLAGS_SIZE <= len(plaintext):
            vault_flags = struct.unpack_from('>H', plaintext, offset)[0]
            offset     += VAULT_FLAGS_SIZE

    ephemeral = bool(vault_flags & VAULT_FLAG_EPHEMERAL)

    # Parse subject_key (v3+)
    subject_key = None
    token_table_bytes = None
    if version >= 3:
        if offset + SUBJECT_KEY_SIZE <= len(plaintext) - VAULT_PAD_DATA_SIZE:
            subject_key = bytes(plaintext[offset:offset + SUBJECT_KEY_SIZE])
            offset += SUBJECT_KEY_SIZE
        if offset + VAULT_TOKEN_TABLE_SIZE <= len(plaintext) - VAULT_PAD_DATA_SIZE:
            token_table_bytes = bytes(plaintext[offset:offset + VAULT_TOKEN_TABLE_SIZE])
            offset += VAULT_TOKEN_TABLE_SIZE

    # Parse pad data
    pad_data = plaintext[offset:]

    if len(pad_data) != VAULT_PAD_DATA_SIZE:
        raise VaultCorruptError(
            f"Pad data is {len(pad_data)} bytes, "
            f"expected {VAULT_PAD_DATA_SIZE}.\n"
            "The vault file is corrupt."
        )

    # Verify pad data checksum
    computed_checksum = hashlib.sha256(pad_data).digest()
    if not hmac.compare_digest(checksum, computed_checksum):
        raise VaultCorruptError(
            "Vault integrity check failed.\n"
            "The passphrase is correct but the pad data is damaged.\n"
            "Restore from backup if available."
        )

    index = _bytes_to_index(index_bytes)

    vault = VaultData(
        pads        = pad_data,
        index       = index,
        bundle_id   = stored_bundle_id,
        send_pads   = send_pads,
        subject_key = subject_key,
        is_transfer = is_transfer,
        ephemeral   = ephemeral,
    )
    if token_table_bytes is not None:
        vault.token_table = _load_token_table(token_table_bytes)
    else:
        vault.token_table = _load_token_table(_build_token_table(vault))
    vault.file_format = file_format
    return vault


# ---------------------------------------------------------------------------
# Generate new vault
# ---------------------------------------------------------------------------

def generate_vault(bundle_id: int, ephemeral: bool = False) -> VaultData:
    """
    Generate a brand new vault with fresh random pad data.

    This is called once during setup by the initiating party (Alice).
    It produces ~5MB of random bytes and may take 20-30 seconds
    on an iPad. The caller is responsible for showing progress.

    Args:
        bundle_id: random 4-byte int from generate_bundle_id()
        ephemeral: if True, vault operates in ephemeral mode --
                   no message history is saved, and pad bytes are
                   overwritten with random data after each use.
                   The flag is stored in the vault and applies to
                   both parties automatically after vault exchange.

    Returns:
        VaultData with all pads unused.
    """
    pads     = generate_pad_data(PAD_COUNT, PAD_SIZE)
    index    = [False] * PAD_COUNT

    # Randomly assign PAD_ASSIGN_SIZE pad IDs to the initiator.
    # The remaining PAD_ASSIGN_SIZE go to the contact.
    # Random assignment means pad IDs reveal no direction metadata.
    # secrets.SystemRandom draws from os.urandom (v3 used the random module).
    all_ids   = list(range(PAD_COUNT))
    secrets.SystemRandom().shuffle(all_ids)
    send_pads = set(all_ids[:PAD_ASSIGN_SIZE])

    subject_key = generate_subject_key()

    vault = VaultData(
        pads        = pads,
        index       = index,
        bundle_id   = bundle_id,
        send_pads   = send_pads,
        subject_key = subject_key,
        ephemeral   = ephemeral,
    )
    vault.token_table = _load_token_table(_build_token_table(vault))
    return vault


# ---------------------------------------------------------------------------
# Re-encrypt with new passphrase
# ---------------------------------------------------------------------------

def reencrypt_vault(
    vault:          VaultData,
    path:           Path,
    new_passphrase: str,
    salt:           bytes,
) -> None:
    """
    Re-encrypt the vault with a new passphrase.

    Used during the import flow when Bob decrypts the transfer vault
    with Alice's transfer passphrase and then re-encrypts with his
    own personal passphrase.

    The result is always a personal vault (VAULT_MAGIC), never a
    transfer vault -- regardless of what the source vault was.
    This is correct: after import the vault belongs to the user
    personally and is protected by their own passphrase.

    Args:
        vault:          the already-decrypted VaultData
        path:           destination path for re-encrypted vault
        new_passphrase: Bob's personal passphrase
        salt:           Bob's salt from his config file
    """
    # Force personal vault magic regardless of source
    vault.is_transfer = False
    # vault.ephemeral is preserved -- it was set by Alice at generate time
    # and stored in the vault flags, so Bob gets the same mode automatically.

    # Swap send_pads to the complement.
    # The transfer vault contains Alice's send_pads.
    # Bob's send_pads are the remaining pad IDs -- the complement.
    all_ids          = set(range(PAD_COUNT))
    vault.send_pads  = all_ids - vault.send_pads

    save_vault(vault, path, new_passphrase, salt)
