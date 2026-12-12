# core/pad.py
#
# Pad selection and lifecycle management for sending and receiving.
#
# This module sits between the vault (which stores pad data) and
# the message module (which encrypts content). It is responsible for:
#
#   - Selecting a pad for sending
#   - Marking pads used in the correct order
#   - Handling the receive-side pad lookup
#   - Detecting replay attacks and duplicate delivery
#
# The critical invariant this module enforces:
#
#   A pad is marked used BEFORE the message is encrypted and sent.
#   Never after. If the app crashes between marking and sending,
#   the pad is wasted. This is correct and safe.
#   Reusing a pad is catastrophic and must never happen.
#
#   Pad bytes are erased (overwritten with random data) in the vault
#   as soon as they are taken: when a send pad is reserved, and when a
#   received message is confirmed. A later copy of the vault therefore
#   cannot decrypt any message already sent or received.
#
# Pad assignment is stored in vault.send_pads (a set of pad IDs).
# The assignment is random -- no fixed range split.
# vault.send_pads contains the IDs this party sends with.
#
# ---------------------------------------------------------------------------
# Change Control
# 2026-05-09  M.Lines   v3.1.0  Complete rewrite. See README.md, CHANGELOG.md, TECHNICAL_OVERVIEW.md.
# ---------------------------------------------------------------------------
# Date        Author    Description
# ---------------------------------------------------------------------------
# 2026-05-02  M.Lines   Initial version
# 2026-05-09  M.Lines   v3.1.0: make_subject_token, recover_pad_id, lookup_receive_pad_v3 added for v3
# 2026-12-12  M.Lines   v4.0.0: pads erased on reserve (send) and on confirm (receive);
#                               v3 left received pads intact
# ---------------------------------------------------------------------------

import hashlib
import hmac
import struct
from core.constants import PAD_COUNT, PAD_SIZE, SUBJECT_KEY_SIZE
from core.exceptions import (
    PadExhaustedError,
    PadAlreadyUsedError,
    PadReplayError,
    UnknownBundleError,
)
from store.vault import VaultData


# ---------------------------------------------------------------------------
# Send-side pad operations
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Subject token obfuscation
# ---------------------------------------------------------------------------

def make_subject_token(subject_key: bytes, pad_id: int) -> str:
    """
    Generate an obfuscated subject token for a pad ID.

    Uses HMAC-SHA256(subject_key, pad_id_bytes) truncated to
    SUBJECT_KEY_SIZE // 4 bytes, encoded as hex. Deterministic
    for a given subject_key and pad_id but reveals nothing about
    the sequential pad_id to an observer without the subject_key.

    Args:
        subject_key: shared 32-byte key from the vault
        pad_id:      pad index

    Returns:
        hex string of length 16 (8 bytes as hex)
    """
    pad_id_bytes = struct.pack('>I', pad_id)
    tag = hmac.new(subject_key, pad_id_bytes, hashlib.sha256).digest()
    return tag[:8].hex()


def recover_pad_id(
    subject_key:  bytes,
    token:        str,
    search_from:  int,
    search_count: int = 20,
):
    """
    Recover the pad_id corresponding to a subject token.

    Searches sequentially from search_from for up to search_count
    candidates. Handles small sequence gaps gracefully.

    Args:
        subject_key:  shared 32-byte key from the vault
        token:        hex subject token from the email subject
        search_from:  starting pad_id to try
        search_count: how many candidates to try

    Returns:
        pad_id if found, None if not found in search range
    """
    for pad_id in range(search_from, search_from + search_count):
        if pad_id >= PAD_COUNT:
            break
        if make_subject_token(subject_key, pad_id) == token:
            return pad_id
    return None


def reserve_send_pad(vault: VaultData) -> tuple:
    """
    Select an unused send pad and mark it used immediately.

    This is the first step of sending a message. The pad is
    marked used before any encryption or transmission occurs.
    If anything fails after this point, the pad is wasted --
    that is correct and safe.

    The caller must call save_vault() after this returns to
    persist the updated index to disk. If save_vault() fails,
    the pad is marked used in memory but not on disk. The caller
    must handle VaultPersistError and block sending until the
    vault can be saved.

    Args:
        vault: the loaded VaultData for this contact

    Returns:
        (pad_id, pad_bytes) tuple where:
            pad_id    is the integer index of the selected pad
            pad_bytes is the PAD_SIZE bytes of pad material

    Raises:
        PadExhaustedError if no send pads remain
    """
    pad_id    = vault.pick_unused_send_pad()
    pad_bytes = vault.get_pad(pad_id)      # a copy

    # Mark used and erase BEFORE returning. The caller must save the
    # vault before transmitting, so the stored vault never again holds
    # this pad's bytes.
    vault.mark_used(pad_id)
    vault.erase_pad(pad_id)

    return pad_id, pad_bytes


# ---------------------------------------------------------------------------
# Receive-side pad operations
# ---------------------------------------------------------------------------

def lookup_receive_pad(
    bundle_id:       int,
    pad_id:          int,
    vault:           VaultData,
    message_history, # store.history.MessageHistory -- avoids circular import
) -> bytes:
    """
    Look up the pad for a received message and handle the
    already-used cases correctly.

    Three outcomes are possible:

    1. Pad is unused -- normal case.
       Return pad bytes. Caller will decrypt and then call
       confirm_pad_used() to mark it used.

    2. Pad is already used AND sequence+checksum match history --
       duplicate delivery (transport retried). Raise PadAlreadyUsedError
       with duplicate=True. Caller should discard silently.

    3. Pad is already used AND sequence+checksum do NOT match --
       replay attack or serious error. Raise PadReplayError.
       Caller should warn the user.

    Note: the pad is NOT marked used here. The caller marks it used
    via confirm_pad_used() only after successful decryption and
    history lookup. This keeps the sequence of operations clean:
        1. lookup_receive_pad  -- get pad bytes
        2. decrypt message     -- in core/message.py
        3. confirm_pad_used    -- mark used, save vault

    Args:
        bundle_id:       from the message plaintext header
        pad_id:          from the message plaintext header
        vault:           the VaultData for this contact
        message_history: provides get_by_pad_id() for duplicate check

    Returns:
        pad bytes (PAD_SIZE bytes) if the pad is unused.

    Raises:
        UnknownBundleError   if bundle_id does not match vault
        PadAlreadyUsedError  if duplicate delivery detected
        PadReplayError       if replay or vault corruption detected
    """
    # Confirm the bundle ID matches this vault
    if bundle_id != vault.bundle_id:
        raise UnknownBundleError(
            f"Message bundle ID {bundle_id:#010x} does not match "
            f"vault bundle ID {vault.bundle_id:#010x}.\n"
            "This message was not intended for this vault."
        )

    # Validate pad_id range
    if not (0 <= pad_id < PAD_COUNT):
        raise UnknownBundleError(
            f"Pad ID {pad_id} is out of range 0-{PAD_COUNT - 1}."
        )

    # A pad in our own send_pads set was sent by us, not our contact.
    # The transport layer filters these before downloading, but we
    # check here as a second line of defence against any that slip
    # through -- e.g. messages sent before this fix was in place.
    if pad_id in vault.send_pads:
        err = PadAlreadyUsedError(
            f"Pad {pad_id} is in our send set -- this is our own message."
        )
        err.is_duplicate = True
        raise err

    # Normal case: pad unused -- contact sent this message
    if not vault.index[pad_id]:
        return vault.get_pad(pad_id)

    # Pad already used -- check history to distinguish cases
    existing = message_history.get_by_pad_id(pad_id)

    if existing is not None:
        # Duplicate delivery -- same pad, same message
        # Raise with a flag the caller can check
        err = PadAlreadyUsedError(
            f"Pad {pad_id} already used. "
            "Duplicate delivery detected -- message discarded."
        )
        err.is_duplicate = True
        raise err

    # Pad used but not in history.
    # In ephemeral mode history is never written, so a used pad with
    # no history record is expected on duplicate delivery -- not a replay.
    if vault.ephemeral:
        err = PadAlreadyUsedError(
            f"Pad {pad_id} already used (ephemeral mode -- no history). "
            "Duplicate delivery -- message discarded."
        )
        err.is_duplicate = True
        raise err

    # Standard mode: used pad not in history is a genuine anomaly --
    # possible replay attack or vault corruption.
    err = PadReplayError(
        f"Pad {pad_id} is marked used but the message is not in history.\n"
        "This may indicate a replay attack or vault corruption.\n"
        "Message rejected."
    )
    err.is_duplicate = False
    raise err


def confirm_pad_used(
    pad_id: int,
    vault:  VaultData,
) -> None:
    """
    Mark a receive-side pad as used, and erase its bytes, after
    successful authentication and decryption.

    Called after lookup_receive_pad_v3() returns successfully and
    the message has been verified and decrypted. The vault must
    be saved to disk after this call.

    Args:
        pad_id: the pad ID from the received message header
        vault:  the VaultData for this contact

    Raises:
        PadAlreadyUsedError if the pad was already marked used
        (should not happen if lookup_receive_pad was called first)
    """
    vault.mark_used(pad_id)
    vault.erase_pad(pad_id)


# ---------------------------------------------------------------------------
# Pad exhaustion warning thresholds
# ---------------------------------------------------------------------------

# Warn the user when send pads drop to or below these levels.
# The UI checks remaining_send_pads() against these thresholds
# and shows appropriate warnings.


def lookup_receive_pad_v3(
    pad_id: int,
    vault,
) -> bytes:
    """
    Look up pad bytes for a received message (v3, no history).

    Simplified version of lookup_receive_pad that does not require
    message history. In v3 (ephemeral only) there is no history
    database. Replay detection relies solely on the pad bitmap.

    Args:
        pad_id: pad ID recovered from subject token
        vault:  the VaultData for this contact

    Returns:
        pad bytes if the pad is unused and is a receive pad.

    Raises:
        PadAlreadyUsedError if pad already used or is a send pad
        UnknownBundleError  if pad_id out of range
    """
    from core.exceptions import UnknownBundleError

    if not (0 <= pad_id < PAD_COUNT):
        raise UnknownBundleError(
            f"Pad ID {pad_id} is out of range."
        )

    # Reject our own send pads -- a message using one of our send pads
    # is either our own message reflected back or a crafted attack.
    if pad_id in vault.send_pads:
        err = PadAlreadyUsedError(
            f"Pad {pad_id} is a send pad -- cannot receive with it."
        )
        err.is_duplicate = True
        raise err

    if vault.index[pad_id]:
        err = PadAlreadyUsedError(
            f"Pad {pad_id} is already marked as used."
        )
        err.is_duplicate = True
        raise err

    return vault.get_pad(pad_id)

PAD_WARNING_LEVELS = [
    ( 10, "CRITICAL: Under 10 pads remaining."),
    ( 50, "Under 50 pads remaining. Send a message to arrange exchange."),
    (100, "Under 100 pads remaining. Exchange a new vault urgently."),
    (200, "Under 200 pads remaining. A new vault exchange is needed."),
    (500, "Under 500 pads remaining. Plan a new vault exchange soon."),
]


def check_pad_warning(vault: VaultData) -> str:
    """
    Return a warning message if send pads are running low,
    or None if pads are plentiful.

    The most severe applicable warning is returned.
    Only one warning is returned per call -- the lowest threshold
    that has been crossed.

    Args:
        vault: the loaded VaultData

    Returns:
        warning string, or None if no warning needed
    """
    remaining = vault.remaining_send_pads()

    for threshold, message in PAD_WARNING_LEVELS:
        if remaining <= threshold:
            return f"{message} ({remaining} remaining)"

    return None
