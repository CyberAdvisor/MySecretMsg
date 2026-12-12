# core/message.py
#
# Message encryption, authentication and decryption (message format 4).
#
# Each pad (PAD_SIZE bytes) is split:
#   pad[:PAD_CIPHER_SIZE]  -- XORed with the payload (the one-time pad)
#   pad[PAD_CIPHER_SIZE:]  -- MAC_KEY_SIZE bytes, a one-time MAC key
#
# Transmission (TRANSMISSION_SIZE bytes, always):
#   [FORMAT:    1 byte ]  MSG_FORMAT_VERSION, plaintext
#   [BUNDLE_ID: 4 bytes]  plaintext -- identifies the vault
#   [PAYLOAD:   PAD_CIPHER_SIZE bytes]  XOR-encrypted payload
#   [TAG:       MAC_TAG_SIZE bytes]     HMAC-SHA256 tag, truncated
#
# Tag = HMAC-SHA256(mac_key, FORMAT + BUNDLE_ID + PAD_ID + PAYLOAD)[:16]
#
# Security notes:
#
#   The MAC key is fresh, secret pad material used exactly once, so an
#   attacker who can write to the shared Posteo folder cannot forge or
#   alter a message, even if they know its text. (v3 used an unkeyed
#   SHA-256 checksum inside the encrypted payload; anyone who knew the
#   text could swap it for other text and fix the checksum.)
#
#   The tag is checked BEFORE the payload is decrypted or parsed, using
#   a constant-time comparison. Nothing from an unauthenticated message
#   is ever returned.
#
#   The pad ID is not sent. It is bound into the tag, so a message only
#   verifies against the pad its subject token points to.
#
#   Padding after the content is random bytes, never a fixed pattern.
#
# ---------------------------------------------------------------------------
# Change Control
# ---------------------------------------------------------------------------
# Date        Author    Description
# ---------------------------------------------------------------------------
# 2026-05-02  M.Lines   Initial version
# 2026-05-09  M.Lines   v3.1.0: v3.1.0 baseline release
# 2026-12-12  M.Lines   v4.0.0: message format 4 -- one-time HMAC tag from pad
#                               material replaces the unkeyed checksum; pad ID
#                               no longer sent in the body
# ---------------------------------------------------------------------------

import hashlib
import hmac
import struct

from core.constants import (
    PAD_SIZE,
    PAD_CIPHER_SIZE,
    PAD_ID_BYTES,
    BUNDLE_ID_BYTES,
    HEADER_SIZE,
    MAC_TAG_SIZE,
    MSG_FORMAT_VERSION,
    TRANSMISSION_SIZE,
    LEGACY_V3_TRANSMISSION_SIZE,
    PAYLOAD_HEADER_SIZE,
    PAYLOAD_TYPE_OFFSET,
    PAYLOAD_SEQUENCE_OFFSET,
    PAYLOAD_CONTENT_LEN_OFFSET,
    PAYLOAD_CONTENT_OFFSET,
    MAX_CONTENT_BYTES,
    TYPE_POST,
    KNOWN_TYPES,
)
from core.exceptions import (
    ContentTooLongError,
    TransmissionSizeError,
    PayloadCorruptError,
    UnknownMessageTypeError,
    MessageAuthenticationError,
    LegacyMessageError,
)
from util.random import random_bytes


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def xor_bytes(a: bytes, b: bytes) -> bytes:
    """XOR two equal-length byte strings (fast big-integer form)."""
    if len(a) != len(b):
        raise ValueError(f"XOR length mismatch: {len(a)} != {len(b)}")
    n = len(a)
    if n == 0:
        return b''
    return (int.from_bytes(a, 'big') ^ int.from_bytes(b, 'big')).to_bytes(n, 'big')


def _split_pad(pad_bytes: bytes) -> tuple:
    """Return (cipher_part, mac_key) for one pad."""
    if len(pad_bytes) != PAD_SIZE:
        raise ValueError(
            f"pad_bytes must be {PAD_SIZE} bytes, got {len(pad_bytes)}."
        )
    return pad_bytes[:PAD_CIPHER_SIZE], pad_bytes[PAD_CIPHER_SIZE:]


def _compute_tag(mac_key: bytes, header: bytes, pad_id: int,
                 encrypted: bytes) -> bytes:
    """One-time HMAC tag binding format, bundle, pad ID and ciphertext."""
    data = header + pad_id.to_bytes(PAD_ID_BYTES, 'big') + encrypted
    return hmac.new(mac_key, data, hashlib.sha256).digest()[:MAC_TAG_SIZE]


def _make_header(bundle_id: int) -> bytes:
    return bytes([MSG_FORMAT_VERSION]) + bundle_id.to_bytes(BUNDLE_ID_BYTES, 'big')


# ---------------------------------------------------------------------------
# Build plaintext payload
# ---------------------------------------------------------------------------

def _build_payload(content: str, sequence: int, message_type: int) -> bytes:
    """
    Build the PAD_CIPHER_SIZE-byte plaintext payload. Unused space after
    the content is filled with random bytes.

    Raises:
        ContentTooLongError if content exceeds MAX_CONTENT_BYTES
        ValueError          if sequence or message_type are invalid
    """
    if sequence < 1:
        raise ValueError(f"Sequence must be >= 1, got {sequence}.")
    if message_type not in KNOWN_TYPES:
        raise ValueError(f"Unknown message type {message_type:#04x}.")

    content_bytes = content.encode('utf-8')
    if len(content_bytes) > MAX_CONTENT_BYTES:
        raise ContentTooLongError(
            f"Message is {len(content_bytes)} bytes after encoding, "
            f"maximum is {MAX_CONTENT_BYTES} bytes "
            f"(about {MAX_CONTENT_BYTES // 6} words).\n"
            "Split the message into multiple shorter messages."
        )

    header = (
        bytes([message_type])
        + struct.pack('>I', sequence)
        + struct.pack('>H', len(content_bytes))
    )
    assert len(header) == PAYLOAD_HEADER_SIZE

    padding_size = PAD_CIPHER_SIZE - PAYLOAD_HEADER_SIZE - len(content_bytes)
    padding      = random_bytes(padding_size) if padding_size > 0 else b''

    payload = header + content_bytes + padding
    assert len(payload) == PAD_CIPHER_SIZE
    return payload


# ---------------------------------------------------------------------------
# Encrypt
# ---------------------------------------------------------------------------

def encrypt_message(
    content:      str,
    sequence:     int,
    pad_id:       int,
    pad_bytes:    bytes,
    bundle_id:    int,
    message_type: int = TYPE_POST,
) -> bytes:
    """
    Encrypt and authenticate a message; return the complete transmission.

    The pad must already be reserved, marked used and erased in the vault
    (core.pad.reserve_send_pad) before calling this.

    Returns:
        bytes of length TRANSMISSION_SIZE

    Raises:
        ContentTooLongError if content is too long
        ValueError          if pad_bytes is the wrong length
    """
    cipher_part, mac_key = _split_pad(pad_bytes)
    payload   = _build_payload(content, sequence, message_type)
    encrypted = xor_bytes(payload, cipher_part)     # the one-time pad step
    header    = _make_header(bundle_id)
    tag       = _compute_tag(mac_key, header, pad_id, encrypted)

    transmission = header + encrypted + tag
    assert len(transmission) == TRANSMISSION_SIZE
    return transmission


# ---------------------------------------------------------------------------
# Decrypt
# ---------------------------------------------------------------------------

def check_format(transmission: bytes) -> None:
    """
    Confirm a transmission is in the current format before any pad is
    looked up.

    Raises:
        LegacyMessageError    if it is a v3 message
        TransmissionSizeError if it is any other wrong size or format
    """
    if len(transmission) == LEGACY_V3_TRANSMISSION_SIZE:
        raise LegacyMessageError(
            "This message was sent by an older version (3.x) of the app.\n"
            "Ask your contact to update to version 4, then send it again."
        )
    if len(transmission) != TRANSMISSION_SIZE:
        raise TransmissionSizeError(
            f"Transmission is {len(transmission)} bytes, "
            f"expected {TRANSMISSION_SIZE}."
        )
    if transmission[0] != MSG_FORMAT_VERSION:
        raise TransmissionSizeError(
            f"Unknown message format {transmission[0]}. "
            "Your contact may be using a newer version: update the app."
        )


def decrypt_message(transmission: bytes, pad_bytes: bytes, pad_id: int) -> dict:
    """
    Verify and decrypt a received transmission.

    The caller is responsible for:
        1. Finding pad_id from the subject token (vault.token_table)
        2. Looking up the pad via core.pad.lookup_receive_pad_v3
        3. Calling core.pad.confirm_pad_used after this succeeds

    Returns:
        dict with keys 'type', 'sequence', 'content', 'bundle_id'

    Raises:
        LegacyMessageError         if the message is in the v3 format
        TransmissionSizeError      if the transmission is the wrong size
        MessageAuthenticationError if the MAC tag does not verify
        PayloadCorruptError        if the authenticated payload is malformed
        UnknownMessageTypeError    if the message type is not recognised
    """
    check_format(transmission)
    cipher_part, mac_key = _split_pad(pad_bytes)

    header    = transmission[:HEADER_SIZE]
    encrypted = transmission[HEADER_SIZE:HEADER_SIZE + PAD_CIPHER_SIZE]
    tag       = transmission[HEADER_SIZE + PAD_CIPHER_SIZE:]

    # Authenticate BEFORE decrypting or parsing anything.
    expected = _compute_tag(mac_key, header, pad_id, encrypted)
    if not hmac.compare_digest(tag, expected):
        raise MessageAuthenticationError(
            "This message failed its authenticity check.\n"
            "It was altered, forged or damaged on the way, and was discarded.\n"
            "Ask your contact to send it again."
        )

    payload = xor_bytes(encrypted, cipher_part)

    message_type = payload[PAYLOAD_TYPE_OFFSET]
    if message_type not in KNOWN_TYPES:
        raise UnknownMessageTypeError(
            f"Unknown message type {message_type:#04x}.\n"
            "Your contact may be using a newer version: update the app."
        )

    sequence = struct.unpack_from('>I', payload, PAYLOAD_SEQUENCE_OFFSET)[0]
    if sequence < 1:
        raise PayloadCorruptError(f"Invalid sequence number {sequence}.")

    content_len = struct.unpack_from('>H', payload, PAYLOAD_CONTENT_LEN_OFFSET)[0]
    if content_len > MAX_CONTENT_BYTES:
        raise PayloadCorruptError(
            f"Content length field claims {content_len} bytes, "
            f"maximum is {MAX_CONTENT_BYTES}."
        )

    content_bytes = payload[PAYLOAD_CONTENT_OFFSET:PAYLOAD_CONTENT_OFFSET + content_len]
    try:
        content = content_bytes.decode('utf-8')
    except UnicodeDecodeError as e:
        raise PayloadCorruptError(f"Message content is not valid UTF-8: {e}") from e

    return {
        'type':      message_type,
        'sequence':  sequence,
        'content':   content,
        'bundle_id': parse_header(transmission),
    }


# ---------------------------------------------------------------------------
# Header parsing
# ---------------------------------------------------------------------------

def parse_header(transmission: bytes) -> int:
    """
    Return the bundle_id from a transmission header.

    Raises:
        TransmissionSizeError if the transmission is too short
    """
    if len(transmission) < HEADER_SIZE:
        raise TransmissionSizeError(
            f"Transmission is {len(transmission)} bytes, "
            f"minimum header size is {HEADER_SIZE}."
        )
    return int.from_bytes(transmission[1:HEADER_SIZE], 'big')
