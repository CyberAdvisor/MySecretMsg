# store/credentials.py
#
# Encrypted storage for Posteo shared account credentials.
#
# Stores the IMAP credentials for the shared Posteo account
# used as the message transport dead drop. These credentials
# are encrypted at rest using the same key derivation as the
# vault and history database, but with a distinct purpose string
# so the key is different even with the same passphrase.
#
# Credentials stored:
#   - IMAP host
#   - IMAP port
#   - username (email address)
#   - password (Posteo app password)
#   - folder name for outbound messages (e.g. Letterbox-ab)
#   - folder name for inbound messages  (e.g. Letterbox-ba)
#
# File format:
#   The credentials are serialised as JSON, encrypted with
#   XOR keystream + HMAC (same scheme as vault), and written
#   to disk. The salt comes from the config file.
#
# ---------------------------------------------------------------------------
# Change Control
# 2026-05-09  M.Lines   v3.1.0  Complete rewrite. See README.md, CHANGELOG.md, TECHNICAL_OVERVIEW.md.
# ---------------------------------------------------------------------------
# Date        Author    Description
# ---------------------------------------------------------------------------
# 2026-05-02  M.Lines   Initial version
# 2026-05-09  M.Lines   v3.1.0: v3.1.0 baseline release
# 2026-12-12  M.Lines   v4.0.0: file format 4 with the salt stored in the file;
#                               wrong passphrase raises WrongPassphraseError so it
#                               counts toward the lockout; v3 files read for migration
# ---------------------------------------------------------------------------

import json
from pathlib import Path

from store.vault import (
    derive_credentials_key, encrypt_blob, decrypt_blob, blob_salt,
    _decrypt, write_verified,
)
from core.exceptions import CredentialsError, WrongPassphraseError


# ---------------------------------------------------------------------------
# CredentialsData
# ---------------------------------------------------------------------------

class CredentialsData:
    """
    Holds the Posteo shared account credentials.

    Attributes:
        imap_host:    IMAP server hostname
        imap_port:    IMAP server port (usually 993)
        username:     account email address
        password:     Posteo app password
        folder:       shared folder for all messages
        is_initiator: True if this party generated the vault
    """

    # Posteo IMAP defaults
    DEFAULT_HOST = 'posteo.de'
    DEFAULT_PORT = 993

    def __init__(
        self,
        username:     str,
        password:     str,
        folder:       str,
        is_initiator: bool = True,
        imap_host:    str = DEFAULT_HOST,
        imap_port:    int = DEFAULT_PORT,
    ):
        if not username:
            raise ValueError("Username must not be empty.")
        if not password:
            raise ValueError("Password must not be empty.")
        if not folder:
            raise ValueError("Folder must not be empty.")

        self.imap_host    = imap_host
        self.imap_port    = imap_port
        self.username     = username
        self.password     = password
        self.folder       = folder
        self.is_initiator = is_initiator
        self.file_format  = 4      # set to 3 by load_credentials for a v3 file

    def to_dict(self) -> dict:
        return {
            'imap_host':  self.imap_host,
            'imap_port':  self.imap_port,
            'username':   self.username,
            'password':   self.password,
            'folder':       self.folder,
            'is_initiator': self.is_initiator,
        }

    @classmethod
    def from_dict(cls, d: dict) -> 'CredentialsData':
        return cls(
            username   = d['username'],
            password   = d['password'],
            folder       = d['folder'],
            is_initiator = d.get('is_initiator', True),
            imap_host  = d.get('imap_host', cls.DEFAULT_HOST),
            imap_port  = d.get('imap_port', cls.DEFAULT_PORT),
        )


# ---------------------------------------------------------------------------
# Folder name convention
# ---------------------------------------------------------------------------

def make_folder_name(bundle_id: int) -> str:
    """
    Generate the shared folder name for a given bundle ID.

    Both parties use the same folder -- they post to it and
    read from it. Each message is already encrypted so only
    the intended recipient can decrypt it. The bundle ID in
    the plaintext header identifies which vault to use.

    Args:
        bundle_id: the vault bundle ID as an integer

    Returns:
        folder name string e.g. 'Letterbox-a3f8c291'

    The 'Letterbox-' prefix is the app's original name. It is kept so
    existing Posteo folders keep working (see Legacy identifiers in
    TECHNICAL_OVERVIEW.md).
    """
    return f'Letterbox-{bundle_id:08x}'


# ---------------------------------------------------------------------------
# Save and load
# ---------------------------------------------------------------------------

def save_credentials(
    path:        Path,
    credentials: CredentialsData,
    passphrase:  str,
    salt:        bytes,
) -> None:
    """
    Encrypt and write credentials to disk in file format 4.
    The salt is stored inside the file. The new file is read back and
    verified before it replaces the old one.

    Raises:
        CredentialsError if the file cannot be written.
    """
    key       = derive_credentials_key(passphrase, salt)
    plaintext = json.dumps(credentials.to_dict()).encode('utf-8')
    data      = encrypt_blob(plaintext, key, salt)

    def _verify(read_back: bytes) -> bool:
        return decrypt_blob(read_back, key) == plaintext

    try:
        write_verified(path, data, _verify)
    except Exception as e:
        raise CredentialsError(
            f"Your Posteo details could not be saved ({e}).\n"
            "Free some storage space on this iPad, then try again."
        ) from e
    credentials.file_format = 4


def load_credentials(
    path:       Path,
    passphrase: str,
    salt:       bytes,
) -> CredentialsData:
    """
    Read and decrypt credentials from disk.

    A format-4 file carries its own salt. A v3 file has none, so the
    salt argument (from config.dat) is used for it.

    Raises:
        WrongPassphraseError if the passphrase is wrong (or the file
                             was tampered with)
        CredentialsError     if the file is missing or corrupt
    """
    if not path.exists():
        raise CredentialsError(
            "Your Posteo details are missing.\n"
            "Use option 1 to enter them again."
        )

    try:
        encrypted = path.read_bytes()
    except OSError as e:
        raise CredentialsError(
            f"Could not read your saved Posteo details: {e}"
        ) from e

    file_salt = blob_salt(encrypted)
    if file_salt is not None:
        plaintext   = decrypt_blob(encrypted, derive_credentials_key(passphrase, file_salt))
        file_format = 4
    else:
        plaintext   = _decrypt(encrypted, derive_credentials_key(passphrase, salt))
        file_format = 3

    if plaintext is None:
        raise WrongPassphraseError("Incorrect passphrase.")

    try:
        data  = json.loads(plaintext.decode('utf-8'))
        creds = CredentialsData.from_dict(data)
    except (json.JSONDecodeError, KeyError, ValueError, UnicodeDecodeError) as e:
        raise CredentialsError(
            f"Your saved Posteo details are damaged ({e}).\n"
            "Use option 1 to enter them again."
        ) from e
    creds.file_format = file_format
    return creds


def credentials_exist(path: Path) -> bool:
    """
    Return True if a credentials file exists at the given path.
    """
    return path.exists()
