#!/usr/bin/env python3
"""
My Secret Message v4.0.0 — Automated Test Suite
================================================
Focus: vulnerabilities that could arise from miscoding in the
security-critical paths — pad reuse, replay attacks, pad assignment
integrity, message authentication, key separation, file format and
migration, pad erasure, rollback detection, wipe and lockout.

Run from the project folder:
    python3 test_letterbox.py

Requires no network connection. No Posteo credentials needed.
(The file keeps its original name; it is an internal name users never see.)
"""

import hashlib
import hmac
import os
import random
import shutil
import struct
import sys
import tempfile
import time
from pathlib import Path

_here = Path(__file__).resolve().parent
sys.path.insert(0, str(_here))

# ---------------------------------------------------------------------------
# Minimal test harness
# ---------------------------------------------------------------------------

_PASS = 0
_FAIL = 0
_SKIP = 0
_current_section = ""

RESET = "\033[0m"
RED   = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
BOLD  = "\033[1m"


def section(title):
    global _current_section
    _current_section = title
    print(f"\n{BOLD}{'─'*60}{RESET}")
    print(f"{BOLD}{title}{RESET}")
    print(f"{BOLD}{'─'*60}{RESET}")


def check(label, condition, detail=""):
    global _PASS, _FAIL
    if condition:
        print(f"  {GREEN}PASS{RESET}  {label}")
        _PASS += 1
    else:
        msg = f"  {RED}FAIL{RESET}  {label}"
        if detail:
            msg += f"\n        {RED}↳ {detail}{RESET}"
        print(msg)
        _FAIL += 1


def check_raises(label, exc_type, fn, *args, **kwargs):
    """Assert that fn(*args, **kwargs) raises exc_type (or one of a tuple of types)."""
    global _PASS, _FAIL
    if isinstance(exc_type, tuple):
        exc_name = " | ".join(t.__name__ for t in exc_type)
    else:
        exc_name = exc_type.__name__
    try:
        fn(*args, **kwargs)
        print(f"  {RED}FAIL{RESET}  {label}")
        print(f"        {RED}↳ Expected {exc_name} but no exception raised{RESET}")
        _FAIL += 1
        return None
    except exc_type as e:
        print(f"  {GREEN}PASS{RESET}  {label}")
        _PASS += 1
        return e
    except Exception as e:
        print(f"  {RED}FAIL{RESET}  {label}")
        print(f"        {RED}↳ Expected {exc_name}, got {type(e).__name__}: {e}{RESET}")
        _FAIL += 1
        return None


def tmpdir():
    """Return a fresh temp directory Path; caller must clean up."""
    return Path(tempfile.mkdtemp())


# ---------------------------------------------------------------------------
# Imports — fail fast with a clear message
# ---------------------------------------------------------------------------

try:
    from core.constants import (
        PAD_SIZE, PAD_COUNT, PAD_ASSIGN_SIZE, TRANSMISSION_SIZE,
        HEADER_SIZE, MAX_CONTENT_BYTES, TYPE_POST, TYPE_PADDING,
        VAULT_MAGIC, TRANSFER_MAGIC, KDF_ITERATIONS,
        KDF_TRANSFER_ITERATIONS, MSG_FORMAT_VERSION, PAD_CIPHER_SIZE,
        MAC_KEY_SIZE, PAYLOAD_CONTENT_OFFSET, FILE_FORMAT_TAG,
    )
    from core.exceptions import (
        WrongPassphraseError, VaultCorruptError, VaultPersistError,
        PadExhaustedError, PadAlreadyUsedError, PadReplayError,
        ChecksumError, ContentTooLongError, TransmissionSizeError,
        PayloadCorruptError, UnknownBundleError, VaultRollbackError,
        UnknownMessageTypeError, MessageAuthenticationError,
        LegacyMessageError,
    )
    from core.message import encrypt_message, decrypt_message, parse_header
    from core.pad import (
        reserve_send_pad, lookup_receive_pad_v3,
        confirm_pad_used, check_pad_warning, PAD_WARNING_LEVELS,
    )
    from core.constants import VAULT_FLAG_EPHEMERAL
    from store.vault import (
        generate_vault, save_vault, load_vault, reencrypt_vault,
        derive_vault_key, derive_credentials_key,
        _encrypt, _decrypt, _index_to_bytes, _bytes_to_index,
        _generate_keystream, VaultData,
    )
    from store.config import (
        create_config, read_config, write_config, record_failed_attempt,
        record_successful_login, update_vault_sequence, get_vault_sequence,
        failed_attempt_count, lockout_wait_seconds,
        CONFIG_FILE_SIZE,
    )
    from store.wipe import wipe_all_data
    from util.random import (
        random_bytes, generate_salt, generate_bundle_id,
        generate_transfer_passphrase, generate_pad_data,
    )
except ImportError as e:
    print(f"\n{RED}Import failed: {e}{RESET}")
    print("Run from the project folder: python3 test_letterbox.py")
    sys.exit(1)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def make_vault(send_count=50, passphrase="test", data_dir=None):
    """
    Create a minimal in-memory vault for testing.
    Uses generate_vault() so pad assignment is realistic.
    Optionally saves it to data_dir/vault.dat with the given passphrase.
    Returns (vault, salt, passphrase).
    """
    salt = generate_salt()
    bundle_id = generate_bundle_id()
    vault = generate_vault(bundle_id)
    if data_dir:
        save_vault(vault, data_dir / "vault.dat", passphrase, salt)
    return vault, salt, passphrase




def pick_one_receive_pad(vault):
    """Return a pad_id that is in the RECEIVE set (not send_pads)."""
    recv_pads = set(range(PAD_COUNT)) - vault.send_pads
    return next(iter(recv_pads))


def pick_one_send_pad(vault):
    """Return a pad_id that is in vault.send_pads."""
    return next(iter(vault.send_pads))


# ===========================================================================
# SECTION 1 — OTP Encryption Correctness
# ===========================================================================

section("1 · OTP Encryption Correctness")

pad = os.urandom(PAD_SIZE)
content = "Test message for My Secret Message."
bundle_id = generate_bundle_id()

t = encrypt_message(content, 1, 0, pad, bundle_id)
check("1.1  Transmission is exactly TRANSMISSION_SIZE bytes",
      len(t) == TRANSMISSION_SIZE, f"got {len(t)}")

result = decrypt_message(t, pad, 0)
check("1.2  Content survives round-trip",
      result["content"] == content)
check("1.3  Sequence survives round-trip",
      result["sequence"] == 1)
check("1.4  Type is TYPE_POST",
      result["type"] == TYPE_POST)
check("1.5  First byte is the message format version",
      t[0] == MSG_FORMAT_VERSION)

check("1.6  parse_header returns correct bundle_id",
      parse_header(t) == bundle_id)
check("1.7  Pad ID is not carried anywhere in the transmission header",
      len(t[:HEADER_SIZE]) == 5 and HEADER_SIZE == 5)

# Unicode round-trip
unicode_msg = "αβγδ — 你好 — héllo"
t2 = encrypt_message(unicode_msg, 2, 1, pad, bundle_id)
check("1.8  Unicode content round-trips correctly",
      decrypt_message(t2, pad, 1)["content"] == unicode_msg)

# Maximum length boundary
at_limit = "A" * MAX_CONTENT_BYTES
t3 = encrypt_message(at_limit, 3, 2, pad, bundle_id)
check("1.9  Maximum-length content round-trips",
      len(decrypt_message(t3, pad, 2)["content"]) == MAX_CONTENT_BYTES)

check_raises("1.10 One byte over MAX_CONTENT_BYTES raises ContentTooLongError",
             ContentTooLongError,
             encrypt_message, "A" * (MAX_CONTENT_BYTES + 1), 1, 0, pad, bundle_id)

check_raises("1.11 Short transmission raises TransmissionSizeError",
             TransmissionSizeError, decrypt_message, b"short", pad, 0)

check_raises("1.12 Oversized transmission raises TransmissionSizeError",
             TransmissionSizeError,
             decrypt_message, b"x" * (TRANSMISSION_SIZE + 1), pad, 0)

check_raises("1.13 A v3-sized (1,032-byte) message raises LegacyMessageError",
             LegacyMessageError,
             decrypt_message, b"x" * 1032, pad, 0)

check("1.14 The cipher part and MAC key together use exactly one pad",
      PAD_CIPHER_SIZE + MAC_KEY_SIZE == PAD_SIZE)


# ===========================================================================
# SECTION 2 — Message Authentication (one-time MAC)
# ===========================================================================

section("2 · Message Authentication — One-Time MAC  [SECURITY]")

pad = os.urandom(PAD_SIZE)
bid = generate_bundle_id()

# Every byte of the transmission is covered: header, payload (including
# padding -- v3 did not cover padding) and the tag itself.
base_t = encrypt_message("short", 1, 42, pad, bid)
positions = [0, 1, 4, HEADER_SIZE, HEADER_SIZE + 5, HEADER_SIZE + 200,
             HEADER_SIZE + PAD_CIPHER_SIZE - 1, TRANSMISSION_SIZE - 1]
missed = []
for pos in positions:
    tt = bytearray(base_t)
    tt[pos] ^= 0x01
    try:
        decrypt_message(bytes(tt), pad, 42)
        missed.append(pos)
    except (MessageAuthenticationError, TransmissionSizeError):
        pass
check("2.1  A one-bit flip anywhere (header, content, padding, tag) is rejected",
      not missed, f"undetected at offsets {missed}")

# THE v3 ATTACK: knowing the plaintext, rewrite the message without the pad.
known, forged = b"Meet at noon", b"Stay at home"
ft = bytearray(encrypt_message(known.decode(), 1, 7, pad, bid))
for i, (a_, b_) in enumerate(zip(known, forged)):
    ft[HEADER_SIZE + PAYLOAD_CONTENT_OFFSET + i] ^= a_ ^ b_
check_raises("2.2  Known-plaintext forgery (worked against v3) is rejected",
             MessageAuthenticationError, decrypt_message, bytes(ft), pad, 7)

check_raises("2.3  Decryption with the wrong pad is rejected",
             MessageAuthenticationError,
             decrypt_message, encrypt_message("message", 1, 0, pad, bid),
             os.urandom(PAD_SIZE), 0)

check_raises("2.4  A message presented with the wrong pad ID is rejected",
             MessageAuthenticationError,
             decrypt_message, encrypt_message("message", 1, 5, pad, bid), pad, 6)

swapped = bytearray(encrypt_message("message", 1, 0, pad, bid))
swapped[1:5] = (bid ^ 1).to_bytes(4, 'big')
check_raises("2.5  Changing the plaintext bundle ID is rejected",
             MessageAuthenticationError, decrypt_message, bytes(swapped), pad, 0)

wrong_fmt = bytearray(encrypt_message("message", 1, 0, pad, bid))
wrong_fmt[0] = 3
check_raises("2.6  An unknown format byte is rejected before any pad use",
             TransmissionSizeError, decrypt_message, bytes(wrong_fmt), pad, 0)


# ===========================================================================
# SECTION 3 — Random Padding Prevents Known-Plaintext Recovery
# ===========================================================================

section("3 · Random Padding — No Known-Plaintext Leakage  [SECURITY]")

# If padding were zeros, an attacker who knows the payload structure
# (e.g., knows the last N bytes are zero) could XOR those with the
# ciphertext to recover pad bytes. Random padding prevents this.

pad = os.urandom(PAD_SIZE)
content = "short"
t_a = encrypt_message(content, 1, 0, pad, generate_bundle_id())
t_b = encrypt_message(content, 1, 0, pad, generate_bundle_id())

payload_a = t_a[HEADER_SIZE:HEADER_SIZE + PAD_CIPHER_SIZE]
payload_b = t_b[HEADER_SIZE:HEADER_SIZE + PAD_CIPHER_SIZE]

check("3.1  Same content encrypted twice produces different ciphertext (random padding)",
      payload_a != payload_b)

# The difference must be non-trivial — not just header bytes
# XOR the two ciphertexts: if padding were zero both times, the XOR
# of the payload would reveal the structure. With random padding,
# XOR should look random too.
xored = bytes(a ^ b for a, b in zip(payload_a, payload_b))
zero_bytes = xored.count(0)
# Probability of any single byte being zero by chance is 1/256.
# Expect roughly 4 zeros in ~1,000 bytes. Flag if > 50.
check("3.2  XOR of two same-content ciphertexts has no suspicious zero-byte runs",
      zero_bytes < 50, f"found {zero_bytes} zero bytes in XOR (expected ~4)")


# ===========================================================================
# SECTION 4 — Pad Lifecycle: Mark-Before-Send Invariant
# ===========================================================================

section("4 · Pad Lifecycle — Mark-Before-Send Invariant  [SECURITY]")

vault, salt, passphrase = make_vault()

# Count used pads before
used_before = sum(vault.index)

pad_id, pad_bytes = reserve_send_pad(vault)

# The pad must be marked used IN MEMORY before this function returns
check("4.1  Pad is marked used in vault.index immediately after reserve_send_pad()",
      vault.index[pad_id] is True,
      f"vault.index[{pad_id}] = {vault.index[pad_id]}")

check("4.2  Exactly one additional pad is marked used",
      sum(vault.index) == used_before + 1,
      f"before={used_before}, after={sum(vault.index)}")

# pad_bytes must be PAD_SIZE
check("4.3  reserve_send_pad returns PAD_SIZE bytes",
      len(pad_bytes) == PAD_SIZE)

# Calling reserve_send_pad again should return a DIFFERENT pad
pad_id2, _ = reserve_send_pad(vault)
check("4.4  Second reserve returns a different pad_id",
      pad_id2 != pad_id,
      f"both returned {pad_id}")

# Attempting to mark an already-used pad raises PadAlreadyUsedError
check_raises("4.5  mark_used on already-used pad raises PadAlreadyUsedError",
             PadAlreadyUsedError, vault.mark_used, pad_id)

# Verify pad data is correct: XOR ciphertext with pad should produce valid message
content = "lifecycle test"
bundle_id = vault.bundle_id
transmission = encrypt_message(content, 1, pad_id, pad_bytes, bundle_id)
decrypted = decrypt_message(transmission, pad_bytes, pad_id)
check("4.6  pad_bytes returned by reserve_send_pad correctly decrypts the message",
      decrypted["content"] == content)


# ===========================================================================
# SECTION 5 — Pad Exhaustion
# ===========================================================================

section("5 · Pad Exhaustion")

# Build a tiny vault-like object with only 3 unused send pads
tiny_vault, tiny_salt, tiny_pass = make_vault()

# Mark all but 2 send pads as used
send_list = sorted(tiny_vault.send_pads)
for pid in send_list[:-2]:
    tiny_vault.index[pid] = True

check("5.1  remaining_send_pads() reports 2",
      tiny_vault.remaining_send_pads() == 2)

reserve_send_pad(tiny_vault)  # use 1
reserve_send_pad(tiny_vault)  # use last

check_raises("5.2  reserve_send_pad raises PadExhaustedError when all send pads used",
             PadExhaustedError, reserve_send_pad, tiny_vault)


# ===========================================================================
# SECTION 6 — Pad Assignment Integrity
# ===========================================================================

section("6 · Pad Assignment Integrity  [SECURITY]")

vault_a, salt_a, pass_a = make_vault()

d = tmpdir()
try:
    # Save Alice's vault, then simulate Bob importing it
    save_vault(vault_a, d / "alice.dat", pass_a, salt_a)

    # Load as transfer vault (simulating Bob's import path)
    # We must save it first as a transfer vault to test reencrypt_vault
    from store.vault import _build_plaintext, _encrypt as _enc, TRANSFER_MAGIC
    import struct as _struct

    # Use reencrypt_vault to get Bob's vault
    # First: make a copy to act as the "transfer" vault
    transfer_salt = generate_salt()
    transfer_pass = "transfer-pass"

    # Save Alice's vault as a transfer vault
    vault_a.is_transfer = True
    save_vault(vault_a, d / "transfer.dat", transfer_pass, transfer_salt)
    vault_a.is_transfer = False  # restore

    # Bob loads the transfer vault and re-encrypts it
    bob_vault_loaded = load_vault(d / "transfer.dat", transfer_pass, is_transfer=True)
    bob_salt = generate_salt()
    bob_pass = "bob-passphrase"
    reencrypt_vault(bob_vault_loaded, d / "bob.dat", bob_pass, bob_salt)

    # Load Bob's final vault
    bob_vault = load_vault(d / "bob.dat", bob_pass)

    alice_sends = vault_a.send_pads
    bob_sends   = bob_vault.send_pads

    check("6.1  Alice and Bob send_pads have no overlap",
          len(alice_sends & bob_sends) == 0,
          f"overlap: {len(alice_sends & bob_sends)} pads")

    check("6.2  Union of send_pads covers all PAD_COUNT pads",
          len(alice_sends | bob_sends) == PAD_COUNT,
          f"union size: {len(alice_sends | bob_sends)}")

    check("6.3  Each party has exactly PAD_ASSIGN_SIZE send pads",
          len(alice_sends) == PAD_ASSIGN_SIZE and len(bob_sends) == PAD_ASSIGN_SIZE,
          f"alice={len(alice_sends)}, bob={len(bob_sends)}")

    # Pad assignment must be random, not a fixed 0-4999 / 5000-9999 split
    alice_low  = sum(1 for x in alice_sends if x < PAD_COUNT // 2)
    alice_high = len(alice_sends) - alice_low
    # With random shuffle: each count should be near 2500 (PAD_ASSIGN_SIZE/2)
    # Flag if the split is more extreme than 4:1 (i.e., >4000 in one half)
    check("6.4  Pad IDs are randomly distributed (not split at midpoint)",
          alice_low < 4000 and alice_high < 4000,
          f"low={alice_low}, high={alice_high} — expected ~2500 each")

    # Bob's pad data must match Alice's (same underlying vault)
    check("6.5  Bob's pad data matches Alice's original vault",
          bob_vault.pads == vault_a.pads)

    check("6.6  Bundle ID survives transfer and re-encryption",
          bob_vault.bundle_id == vault_a.bundle_id)

    # Bob must NOT be able to use Alice's send pads for sending
    alice_pad = next(iter(alice_sends))
    check("6.7  A pad in Alice's send set is NOT in Bob's send_pads",
          alice_pad not in bob_sends)

finally:
    shutil.rmtree(d)


# ===========================================================================
# SECTION 7 — Own-Message Filtering at the Pad Layer
# ===========================================================================

section("7 · Own-Message Filtering at the Pad Layer  [SECURITY]")

vault, salt, passphrase = make_vault()
d = tmpdir()
try:
    # A pad in vault.send_pads is one WE sent with -- must be rejected
    own_pad_id = pick_one_send_pad(vault)

    err = check_raises(
        "7.1  lookup_receive_pad_v3 with our own send pad raises PadAlreadyUsedError",
        PadAlreadyUsedError,
        lookup_receive_pad_v3, own_pad_id, vault
    )
    if err is not None:
        check("7.2  Error has is_duplicate=True flag",
              getattr(err, "is_duplicate", False) is True)

    # A pad from the receive set should be returned normally
    recv_pad_id = pick_one_receive_pad(vault)
    pad_bytes = lookup_receive_pad_v3(recv_pad_id, vault)
    check("7.3  lookup_receive_pad_v3 returns PAD_SIZE bytes for a valid receive pad",
          len(pad_bytes) == PAD_SIZE)

finally:
    shutil.rmtree(d)


# ===========================================================================
# SECTION 8 — Replay Attack and Duplicate Delivery Detection
# ===========================================================================

section("8 · Replay Attack & Duplicate Delivery  [SECURITY]")

vault, salt, passphrase = make_vault()
d = tmpdir()
try:
    # Get two distinct unused receive pads
    recv_pads = sorted(set(range(PAD_COUNT)) - vault.send_pads)
    recv_pad_id  = recv_pads[0]   # used for normal receive
    recv_pad_id2 = recv_pads[1]   # used for replay simulation

    recv_pad_bytes = vault.get_pad(recv_pad_id)
    content = "Original message"
    bundle_id = vault.bundle_id

    transmission = encrypt_message(content, 1, recv_pad_id, recv_pad_bytes, bundle_id)
    msg = decrypt_message(transmission, recv_pad_bytes, recv_pad_id)

    # Confirm pad used -- exactly as messages_ui does
    confirm_pad_used(recv_pad_id, vault)

    # Now attempt to process the same transmission again (duplicate delivery)
    err = check_raises(
        "8.1  Re-processing same pad_id raises PadAlreadyUsedError (duplicate delivery)",
        PadAlreadyUsedError,
        lookup_receive_pad_v3, recv_pad_id, vault
    )
    if err is not None:
        check("8.2  Duplicate delivery error has is_duplicate=True",
              getattr(err, "is_duplicate", False) is True)

    # Pad marked used -- must raise PadAlreadyUsedError on retry
    vault.mark_used(recv_pad_id2)
    check_raises(
        "8.3  Used pad raises PadAlreadyUsedError",
        PadAlreadyUsedError,
        lookup_receive_pad_v3, recv_pad_id2, vault
    )

    # Out-of-range pad_id
    check_raises(
        "8.4  pad_id == PAD_COUNT raises UnknownBundleError",
        UnknownBundleError,
        lookup_receive_pad_v3, PAD_COUNT, vault
    )

finally:
    shutil.rmtree(d)

# ---------------------------------------------------------------------------
# 8.5: Ephemeral mode -- used pad raises PadAlreadyUsedError
# ---------------------------------------------------------------------------

d = tmpdir()
try:
    eph_vault = generate_vault(generate_bundle_id(), ephemeral=True)

    eph_recv_pads = sorted(set(range(PAD_COUNT)) - eph_vault.send_pads)
    eph_pid = eph_recv_pads[0]
    eph_vault.index[eph_pid] = True  # mark used

    err85 = check_raises(
        "8.5  Ephemeral mode: used pad raises PadAlreadyUsedError",
        PadAlreadyUsedError,
        lookup_receive_pad_v3, eph_pid, eph_vault
    )
    if err85 is not None:
        check("8.6  Ephemeral duplicate delivery error has is_duplicate=True",
              getattr(err85, "is_duplicate", False) is True,
              f"is_duplicate={getattr(err85, 'is_duplicate', 'missing')}")

finally:
    shutil.rmtree(d)


# ===========================================================================
# SECTION 9 — Vault Encryption and Authentication
# ===========================================================================

section("9 · Vault Encryption & Authentication  [SECURITY]")

d = tmpdir()
try:
    vault, salt, passphrase = make_vault(data_dir=d)

    # Wrong passphrase must be rejected
    check_raises(
        "9.1  load_vault with wrong passphrase raises WrongPassphraseError",
        WrongPassphraseError,
        load_vault, d / "vault.dat", "completely-wrong-passphrase"
    )

    # Empty passphrase must be rejected
    check_raises(
        "9.2  load_vault with empty passphrase raises WrongPassphraseError",
        WrongPassphraseError,
        load_vault, d / "vault.dat", ""
    )

    # Flip one byte in the ciphertext region (past the 32-byte salt)
    vault_bytes = bytearray((d / "vault.dat").read_bytes())
    vault_bytes[33] ^= 0x01  # byte in HMAC or ciphertext — either way must fail
    (d / "vault.dat").write_bytes(bytes(vault_bytes))

    check_raises(
        "9.3  Single-byte corruption of vault file raises WrongPassphraseError or VaultCorruptError",
        (WrongPassphraseError, VaultCorruptError),
        load_vault, d / "vault.dat", passphrase
    )

    # Restore the file and corrupt pad data specifically
    vault2, salt2, pass2 = make_vault()
    (d / "vault2.dat")  # fresh path
    save_vault(vault2, d / "vault2.dat", pass2, salt2)
    vault2_bytes = bytearray((d / "vault2.dat").read_bytes())
    # The pad data starts far into the file. Flip a byte near the end.
    vault2_bytes[-100] ^= 0xFF
    (d / "vault2.dat").write_bytes(bytes(vault2_bytes))

    check_raises(
        "9.4  Corruption of pad data region raises WrongPassphraseError or VaultCorruptError",
        (WrongPassphraseError, VaultCorruptError),
        load_vault, d / "vault2.dat", pass2
    )

    # Truncated vault file
    vault3, salt3, pass3 = make_vault()
    save_vault(vault3, d / "vault3.dat", pass3, salt3)
    full = (d / "vault3.dat").read_bytes()
    (d / "vault3.dat").write_bytes(full[:1000])  # truncate to 1KB

    check_raises(
        "9.5  Truncated vault file raises an error on load",
        Exception,  # VaultSizeError or WrongPassphraseError
        load_vault, d / "vault3.dat", pass3
    )

    # Personal vault magic vs transfer magic check
    vault4, salt4, pass4 = make_vault()
    vault4.is_transfer = True  # save as transfer vault
    save_vault(vault4, d / "vault4.dat", pass4, salt4)

    check_raises(
        "9.6  Loading transfer vault as personal vault raises WrongPassphraseError",
        WrongPassphraseError,
        load_vault, d / "vault4.dat", pass4, False  # is_transfer=False
    )

    # And vice versa
    vault5, salt5, pass5 = make_vault()
    save_vault(vault5, d / "vault5.dat", pass5, salt5)  # personal vault

    check_raises(
        "9.7  Loading personal vault as transfer vault raises WrongPassphraseError",
        WrongPassphraseError,
        load_vault, d / "vault5.dat", pass5, True  # is_transfer=True
    )

finally:
    shutil.rmtree(d)


# ===========================================================================
# SECTION 10 — Key Separation
# ===========================================================================

section("10 · Key Separation  [SECURITY]")

passphrase = "shared-passphrase"
salt = generate_salt()

vault_key       = derive_vault_key(passphrase, salt)
creds_key       = derive_credentials_key(passphrase, salt)
transfer_key    = derive_vault_key(passphrase, salt, is_transfer=True)
vault_key2      = derive_vault_key(passphrase, salt)  # same call again

check("10.1 vault_key != credentials_key",
      vault_key != creds_key)
check("10.2 transfer vault key != personal vault key (different iterations)",
      transfer_key != vault_key)
check("10.3 vault_key is deterministic (same passphrase+salt produces same key)",
      vault_key == vault_key2)

# Different salts produce different keys even with same passphrase
salt2 = generate_salt()
vault_key_s2 = derive_vault_key(passphrase, salt2)
check("10.4 Different salt produces different vault key",
      vault_key != vault_key_s2)

# Different passphrases produce different keys with same salt
vault_key_p2 = derive_vault_key("different-passphrase", salt)
check("10.5 Different passphrase produces different vault key",
      vault_key != vault_key_p2)

# Transfer vault uses 10x more iterations — verify via timing
import time as _time
t0 = _time.monotonic()
derive_vault_key("timing-test", salt)
t1 = _time.monotonic()
derive_vault_key("timing-test", salt, is_transfer=True)
t2 = _time.monotonic()
personal_ms  = (t1 - t0) * 1000
transfer_ms  = (t2 - t1) * 1000
ratio = transfer_ms / personal_ms if personal_ms > 0 else 0
check("10.6 Transfer vault KDF takes at least 5x longer than personal vault KDF",
      ratio >= 5.0,
      f"ratio={ratio:.1f}x (personal={personal_ms:.0f}ms, transfer={transfer_ms:.0f}ms)")


# ===========================================================================
# SECTION 11 — HMAC Authentication (Vault and Credentials)
# ===========================================================================

section("11 · HMAC Authentication  [SECURITY]")

key = os.urandom(32)
plaintext = b"secret vault data" * 100

encrypted = _encrypt(plaintext, key)
decrypted = _decrypt(encrypted, key)
check("11.1 _encrypt/_decrypt round-trip produces original plaintext",
      decrypted == plaintext)

# Modify one byte of the ciphertext (after the 32-byte MAC)
bad = bytearray(encrypted)
bad[33] ^= 0x01
result = _decrypt(bytes(bad), key)
check("11.2 One-byte ciphertext modification causes _decrypt to return None",
      result is None)

# Modify the MAC itself
bad2 = bytearray(encrypted)
bad2[0] ^= 0x01
result2 = _decrypt(bytes(bad2), key)
check("11.3 One-byte MAC modification causes _decrypt to return None",
      result2 is None)

# Wrong key
wrong_key = os.urandom(32)
result3 = _decrypt(encrypted, wrong_key)
check("11.4 Wrong key causes _decrypt to return None",
      result3 is None)

# Empty data
result4 = _decrypt(b"", key)
check("11.5 Empty input causes _decrypt to return None",
      result4 is None)

# Confirm hmac.compare_digest is used (not == ) — we can't inspect the
# bytecode trivially, but we can confirm the HMAC check gates decryption
# by trying a timing-oracle approach: both wrong inputs must fail
result5 = _decrypt(b"\x00" * 32 + b"ciphertext", key)
check("11.6 All-zero MAC with random ciphertext is rejected",
      result5 is None)


# ===========================================================================
# ===========================================================================
# SECTION 12 — Wipe and Lockout  [SECURITY]
# ===========================================================================

section("12 · Wipe and Lockout  [SECURITY]")

# 12.1 — wipe_all_data removes all data files
d = tmpdir()
try:
    vault, salt, passphrase = make_vault(data_dir=d)
    cfg_path = d / "config.dat"
    create_config(cfg_path, salt)
    (d / "credentials.dat").write_bytes(b"fake")
    (d / "history.db").write_bytes(b"fake")

    wipe_all_data(d)

    check("12.1 vault.dat deleted after wipe_all_data",
          not (d / "vault.dat").exists())
    check("12.2 credentials.dat deleted after wipe_all_data",
          not (d / "credentials.dat").exists())
    check("12.3 config.dat deleted after wipe_all_data",
          not (d / "config.dat").exists())
    check("12.4 history.db deleted after wipe_all_data",
          not (d / "history.db").exists())
finally:
    shutil.rmtree(d)

# 12.5 — wipe_all_data is silent when files are missing (no exception)
d = tmpdir()
try:
    try:
        wipe_all_data(d)
        check("12.5 wipe_all_data raises no exception when files are absent", True)
    except Exception as e:
        check("12.5 wipe_all_data raises no exception when files are absent",
              False, str(e))
finally:
    shutil.rmtree(d)

# 12.6 — failed attempt counter increments correctly
d = tmpdir()
try:
    salt = generate_salt()
    cfg_path = d / "config.dat"
    create_config(cfg_path, salt)

    for i in range(1, 4):
        record_failed_attempt(cfg_path)
    check("12.6 failed_attempt_count returns 3 after 3 failures",
          failed_attempt_count(cfg_path) == 3)
finally:
    shutil.rmtree(d)

# 12.7 — failed attempts reset after successful login
d = tmpdir()
try:
    salt = generate_salt()
    cfg_path = d / "config.dat"
    create_config(cfg_path, salt)

    record_failed_attempt(cfg_path)
    record_failed_attempt(cfg_path)
    prev = record_successful_login(cfg_path)
    check("12.7 record_successful_login returns previous failure count",
          prev == 2, f"got {prev}")
    check("12.8 failed_attempt_count resets to 0 after successful login",
          failed_attempt_count(cfg_path) == 0)
finally:
    shutil.rmtree(d)

# 12.9 — lockout_wait_seconds returns 0 before threshold
d = tmpdir()
try:
    salt = generate_salt()
    cfg_path = d / "config.dat"
    create_config(cfg_path, salt)

    for _ in range(5):
        record_failed_attempt(cfg_path)
    check("12.9 No lockout delay before attempt 6",
          lockout_wait_seconds(cfg_path) == 0)
finally:
    shutil.rmtree(d)

# 12.10 — lockout_wait_seconds returns positive value at attempt 6
d = tmpdir()
try:
    salt = generate_salt()
    cfg_path = d / "config.dat"
    create_config(cfg_path, salt)

    for _ in range(6):
        record_failed_attempt(cfg_path)
    wait = lockout_wait_seconds(cfg_path)
    check("12.10 Lockout delay enforced at attempt 6",
          wait > 0, f"got {wait}s")
finally:
    shutil.rmtree(d)


# ===========================================================================
# SECTION 13 — Config File: Attempt Tracking and Rollback Detection
# ===========================================================================

section("13 · Config File — Attempt Tracking & Rollback Detection  [SECURITY]")

d = tmpdir()
try:
    salt = generate_salt()
    cfg_path = d / "config.dat"
    config = create_config(cfg_path, salt)

    # File must be exactly CONFIG_FILE_SIZE bytes
    check("13.1 config.dat is exactly CONFIG_FILE_SIZE bytes",
          cfg_path.stat().st_size == CONFIG_FILE_SIZE,
          f"got {cfg_path.stat().st_size}")

    # Salt is preserved
    loaded = read_config(cfg_path)
    check("13.2 Salt round-trips through config file",
          loaded.salt == salt)

    # Failed attempt tracking
    record_failed_attempt(cfg_path)
    record_failed_attempt(cfg_path)
    record_failed_attempt(cfg_path)
    cfg = read_config(cfg_path)
    check("13.3 Failed attempts counted correctly",
          cfg.failed_attempts == 3, f"got {cfg.failed_attempts}")
    check("13.4 last_failed_ts is a recent timestamp",
          cfg.last_failed_ts > 0 and
          abs(cfg.last_failed_ts - int(time.time())) < 5)

    # Successful login resets counter
    prev = record_successful_login(cfg_path)
    cfg2 = read_config(cfg_path)
    check("13.5 record_successful_login returns previous failure count",
          prev == 3, f"got {prev}")
    check("13.6 Failed attempts reset to 0 after successful login",
          cfg2.failed_attempts == 0)

    # Vault sequence is monotonic (rollback detection)
    update_vault_sequence(cfg_path, 5)
    update_vault_sequence(cfg_path, 10)
    update_vault_sequence(cfg_path, 10)  # same value is OK
    check("13.7 Vault sequence updated to 10",
          get_vault_sequence(cfg_path) == 10)

    from core.exceptions import LetterboxError
    check_raises(
        "13.8 update_vault_sequence going backwards raises LetterboxError",
        LetterboxError,
        update_vault_sequence, cfg_path, 9
    )

    # Rollback detection (v4: enforced at every unlock by unlock_ui via
    # store.config.is_rolled_back; v3's tests here only checked arithmetic
    # and the app never ran the check).
    from store.config import is_rolled_back
    from unlock_ui import used_send_pads

    vault_rb, salt_rb, pass_rb = make_vault()
    cfg_rb = d / "config_rb.dat"
    create_config(cfg_rb, salt_rb)
    send_pads_rb = sorted(vault_rb.send_pads)
    for pid in send_pads_rb[:5]:
        vault_rb.index[pid] = True
    update_vault_sequence(cfg_rb, 5)

    check("13.9 No rollback when the counter matches the used send pads",
          not is_rolled_back(cfg_rb, used_send_pads(vault_rb)))

    for pid in send_pads_rb[3:5]:
        vault_rb.index[pid] = False   # an older copy of the vault
    check("13.10 Rollback detected when the vault shows fewer used send pads",
          is_rolled_back(cfg_rb, used_send_pads(vault_rb)))

    for pid in send_pads_rb[:8]:
        vault_rb.index[pid] = True    # vault ahead (e.g. stop before counter saved)
    check("13.11 No false rollback when the vault is ahead of the counter",
          not is_rolled_back(cfg_rb, used_send_pads(vault_rb)))

finally:
    shutil.rmtree(d)


# ===========================================================================
# SECTION 14 — Vault Index Round-Trip (Bitmap Integrity)
# ===========================================================================

section("14 · Vault Index Bitmap Round-Trip")

# A bug here would cause used pads to appear unused after reload —
# the most dangerous possible vault corruption.

index_all_false = [False] * PAD_COUNT
index_all_true  = [True]  * PAD_COUNT
index_mixed     = [bool(i % 7 == 0) for i in range(PAD_COUNT)]  # ~1 in 7 used

for label, index in [
    ("all False", index_all_false),
    ("all True",  index_all_true),
    ("mixed",     index_mixed),
]:
    packed   = _index_to_bytes(index)
    unpacked = _bytes_to_index(packed)
    check(f"14.x  Bitmap round-trip: {label}",
          unpacked == index,
          f"mismatch at first differing position")

# Specifically check that a used pad in position 0 survives
index_pos0 = [False] * PAD_COUNT
index_pos0[0] = True
packed = _index_to_bytes(index_pos0)
unpacked = _bytes_to_index(packed)
check("14.1 Pad 0 marked used survives bitmap round-trip",
      unpacked[0] is True and all(not unpacked[i] for i in range(1, PAD_COUNT)))

# And position PAD_COUNT-1
index_last = [False] * PAD_COUNT
index_last[PAD_COUNT - 1] = True
packed = _index_to_bytes(index_last)
unpacked = _bytes_to_index(packed)
check("14.2 Pad PAD_COUNT-1 marked used survives bitmap round-trip",
      unpacked[PAD_COUNT - 1] is True and all(not unpacked[i] for i in range(PAD_COUNT - 1)))

# Vault index is preserved through save/load cycle
d = tmpdir()
try:
    vault, salt, passphrase = make_vault()
    # Mark some specific pads
    targets = [0, 1, 500, PAD_COUNT // 2, PAD_COUNT - 2, PAD_COUNT - 1]
    for pid in targets:
        vault.index[pid] = True

    save_vault(vault, d / "vault.dat", passphrase, salt)
    loaded = load_vault(d / "vault.dat", passphrase)

    for pid in targets:
        check(f"14.3 Pad {pid} marked used survives save/load",
              loaded.index[pid] is True)

    # Verify unused pads are still false
    check("14.4 Unmodified pads remain unused after save/load",
          all(not loaded.index[i] for i in range(PAD_COUNT)
              if i not in targets))
finally:
    shutil.rmtree(d)


# ===========================================================================
# SECTION 15 — Pad Selection Randomness
# ===========================================================================

section("15 · Pad Selection Randomness  [SECURITY]")

vault, salt, passphrase = make_vault()

# Reserve 100 pads and check for randomness
selected = []
for _ in range(100):
    pid, _ = reserve_send_pad(vault)
    selected.append(pid)

check("15.1 100 consecutive reserved pads are all unique",
      len(set(selected)) == 100)

# Check that selection spans a reasonable range of the send pad space
# With 5000 send pads and 100 draws, we expect to hit various regions
unique_pads = set(selected)
min_pid = min(unique_pads)
max_pid = max(unique_pads)
check("15.2 Selected pad IDs span a wide range (not sequential)",
      max_pid - min_pid > 100,
      f"range is only {max_pid - min_pid}")

# All selected pads must be in vault.send_pads
all_from_send_set = all(pid in vault.send_pads for pid in selected)
check("15.3 All selected pads are from the send_pads set",
      all_from_send_set)

# Verify pick_unused_send_pad (within vault) never returns an already-used pad
vault2, _, _ = make_vault()
for _ in range(50):
    pid = vault2.pick_unused_send_pad()
    check_val = not vault2.index[pid]
    vault2.mark_used(pid)
    if not check_val:
        check("15.4 pick_unused_send_pad never returns an already-used pad", False,
              f"returned used pad {pid}")
        break
else:
    check("15.4 pick_unused_send_pad never returns an already-used pad (50 draws)",
          True)


# ===========================================================================
# SECTION 16 — Atomic Writes (No Partial File States)
# ===========================================================================

section("16 · Atomic Writes — No .tmp Files Left on Disk")

d = tmpdir()
try:
    vault, salt, passphrase = make_vault(data_dir=d)

    # After a normal save, no .tmp files should remain
    tmp_files = list(d.glob("*.tmp"))
    check("16.1 No .tmp files remain after save_vault",
          len(tmp_files) == 0, f"found: {tmp_files}")

    # Config atomic write
    cfg_path = d / "config.dat"
    create_config(cfg_path, salt)
    tmp_files2 = list(d.glob("*.tmp"))
    check("16.2 No .tmp files remain after create_config",
          len(tmp_files2) == 0)

finally:
    shutil.rmtree(d)


# ===========================================================================
# SECTION 17 — Transfer Passphrase
# ===========================================================================

section("17 · Transfer Passphrase Generation")

phrase = generate_transfer_passphrase()
words = phrase.split()
check("17.1 Transfer passphrase contains exactly 6 words",
      len(words) == 6, f"got {len(words)}: {phrase}")

# All 20 generated phrases must be distinct
phrases = [generate_transfer_passphrase() for _ in range(20)]
check("17.2 20 consecutive passphrases are all unique",
      len(set(phrases)) == 20)

# Rough entropy check: words should come from a non-trivial vocabulary
all_words = set(w for p in phrases for w in p.split())
check("17.3 At least 30 distinct words appear across 20 passphrases (non-trivial vocabulary)",
      len(all_words) >= 30, f"only {len(all_words)} distinct words")

# generate_bundle_id must never return zero
ids = [generate_bundle_id() for _ in range(500)]
check("17.4 generate_bundle_id never returns 0",
      all(x != 0 for x in ids))
check("17.5 generate_bundle_id produces varied values (not stuck)",
      len(set(ids)) > 490)


# ===========================================================================
# SECTION 18 — Pad Warning Thresholds
# ===========================================================================

section("18 · Pad Exhaustion Warnings")

vault, salt, passphrase = make_vault()
send_list = sorted(vault.send_pads)

# Mark all but 501 pads used — should be no warning
for pid in send_list[:-501]:
    vault.index[pid] = True
check("18.1 No warning when 501 send pads remain",
      check_pad_warning(vault) is None)

# Mark one more — now 500 remain, threshold crossed
vault.index[send_list[-501]] = True
w = check_pad_warning(vault)
check("18.2 Warning triggered at 500 remaining",
      w is not None and "500" in w, f"got: {w}")

# Mark down to 9 remaining
for pid in send_list[-500:-9]:
    vault.index[pid] = True
w2 = check_pad_warning(vault)
# v1.2.9: PAD_WARNING_LEVELS reversed -- most severe threshold checked first.
# 9 remaining should now return the CRITICAL warning.
check("18.3 CRITICAL warning returned at 9 remaining",
      w2 is not None and "CRITICAL" in w2.upper())


# ===========================================================================
# SECTION 19 — Vault Pad Data Integrity (SHA256 Checksum)
# ===========================================================================

section("19 · Vault Pad Data Integrity — SHA256 Checksum  [SECURITY]")

d = tmpdir()
try:
    vault, salt, passphrase = make_vault()
    save_vault(vault, d / "vault.dat", passphrase, salt)

    # Read raw bytes, find and corrupt the pad data region
    # The checksum inside the vault covers the pad data.
    # We can corrupt the end of the file (pad data) and verify detection.
    raw = bytearray((d / "vault.dat").read_bytes())
    # Pad data is at the very end; corrupt the last 50 bytes
    for i in range(1, 51):
        raw[-i] ^= 0xAA
    (d / "vault.dat").write_bytes(bytes(raw))

    check_raises(
        "19.1 Corruption of pad data detected by SHA256 checksum on load",
        (WrongPassphraseError, VaultCorruptError),
        load_vault, d / "vault.dat", passphrase
    )

finally:
    shutil.rmtree(d)


# ===========================================================================
# SECTION 20 — Receive Flow: Pad Confirmed AFTER Successful Decryption
# ===========================================================================

section("20 · Receive Flow — Pad Confirmed Only After Successful Decryption  [SECURITY]")

# This verifies that a message which fails the checksum does NOT
# consume a receive pad. If it did, a malicious message could
# permanently burn receive pads.

vault, salt, passphrase = make_vault()
d = tmpdir()
try:
    recv_pad_id = pick_one_receive_pad(vault)

    # Verify the pad is unused before the test
    check("20.1 Receive pad starts unused",
          vault.index[recv_pad_id] is False)

    # lookup_receive_pad_v3 returns the pad bytes (doesn't mark used)
    pad_bytes = lookup_receive_pad_v3(recv_pad_id, vault)

    # Verify still unused — lookup alone must not mark it used
    check("20.2 lookup_receive_pad_v3 does NOT mark pad used",
          vault.index[recv_pad_id] is False)

    # Now simulate a failed authentication — pad must remain unused
    # (In messages_ui, confirm_pad_used is only called if decrypt_message succeeds)
    try:
        bad_transmission = bytes([MSG_FORMAT_VERSION]) + os.urandom(TRANSMISSION_SIZE - 1)
        decrypt_message(bad_transmission, pad_bytes, recv_pad_id)
    except (MessageAuthenticationError, TransmissionSizeError):
        pass  # expected

    # Pad should still be unused — confirm_pad_used was never called
    check("20.3 Failed decryption leaves pad unused (confirm_pad_used not called)",
          vault.index[recv_pad_id] is False)

    # Now do a legitimate receive and confirm the pad IS marked used
    recv_pad_bytes = vault.get_pad(recv_pad_id)
    bundle_id = vault.bundle_id
    content = "legitimate message"
    t = encrypt_message(content, 1, recv_pad_id, recv_pad_bytes, bundle_id)
    msg = decrypt_message(t, recv_pad_bytes, recv_pad_id)
    confirm_pad_used(recv_pad_id, vault)

    check("20.4 Legitimate receive: pad marked used after confirm_pad_used()",
          vault.index[recv_pad_id] is True)

finally:
    shutil.rmtree(d)


# ===========================================================================
# SECTION 21 — Vault Pad Data: No Zero Pads
# ===========================================================================

section("21 · Vault Pad Data Quality  [SECURITY]")

# generate_pad_data() is the most security-critical call in the system.
# Every message's confidentiality depends on these bytes being truly random.
# These tests verify that the wrapper produces statistically sound output
# and does not introduce bias or corruption.
#
# NOTE: os.urandom is the underlying source (macOS: kernel CSPRNG,
# iOS: SecRandomCopyBytes via Secure Enclave). We are not testing the OS
# RNG -- we are testing that generate_pad_data() does not corrupt or bias
# the output, and that the output meets basic statistical expectations.
#
# Sample size: full production vault (~5MB) to catch any issue that only
# manifests at scale. Tests run against the same data to avoid re-generating.

import hashlib as _hashlib21

# Generate the full production vault pad data once for all section 21 tests.
# This is the actual call that runs during setup.
_full_pad_data = generate_pad_data(PAD_COUNT, PAD_SIZE)
_sample_size   = len(_full_pad_data)  # PAD_COUNT * PAD_SIZE bytes

# ---------------------------------------------------------------------------
# 21.1 — No all-zero pad blocks
# A zero pad XORed with plaintext produces ciphertext == plaintext.
# ---------------------------------------------------------------------------
all_zero_pad  = bytes(PAD_SIZE)
has_zero_pad  = any(
    _full_pad_data[i * PAD_SIZE : (i + 1) * PAD_SIZE] == all_zero_pad
    for i in range(PAD_COUNT)
)
check("21.1 No all-zero pad blocks in full vault pad data",
      not has_zero_pad)

# ---------------------------------------------------------------------------
# 21.2 — Byte frequency uniformity (chi-squared test)
# With truly random bytes each of the 256 values should appear roughly
# equally. Chi-squared measures deviation from uniformity.
# Threshold: 310 = critical value for 255 df at p=0.001.
# A genuine CSPRNG will score ~245-265 on 5MB; a biased source would
# score much higher.
# ---------------------------------------------------------------------------
_counts   = [0] * 256
for _b in _full_pad_data:
    _counts[_b] += 1
_expected = _sample_size / 256
_chi2     = sum((_c - _expected) ** 2 / _expected for _c in _counts)
check("21.2 Byte frequency is statistically uniform (chi-squared < 310)",
      _chi2 < 310,
      f"chi-squared = {_chi2:.1f}, threshold = 310 (255 df, p=0.001)")

# ---------------------------------------------------------------------------
# 21.3 — Bit balance
# Approximately 50% of bits should be set. A biased generator would
# skew this. Threshold: within 0.5% of 0.5 across 5MB (~40M bits).
# ---------------------------------------------------------------------------
_ones      = sum(bin(_b).count('1') for _b in _full_pad_data)
_bit_ratio = _ones / (_sample_size * 8)
check("21.3 Bit balance is approximately 50% (within 0.5%)",
      abs(_bit_ratio - 0.5) < 0.005,
      f"bit ratio = {_bit_ratio:.4f}, expected 0.5000 ± 0.005")

# ---------------------------------------------------------------------------
# 21.4 — No duplicate pad blocks
# With truly random 1024-byte blocks the probability of any collision
# across 5000 blocks is negligible (~5000² / 2 / 256^1024 ≈ 0).
# Any collision would indicate a catastrophic RNG failure.
# ---------------------------------------------------------------------------
_pad_hashes = [
    _hashlib21.sha256(_full_pad_data[i * PAD_SIZE : (i + 1) * PAD_SIZE]).digest()
    for i in range(PAD_COUNT)
]
_unique_hashes = len(set(_pad_hashes))
check("21.4 No duplicate pad blocks across full vault (collision = RNG failure)",
      _unique_hashes == PAD_COUNT,
      f"{PAD_COUNT - _unique_hashes} duplicate block(s) detected")

# ---------------------------------------------------------------------------
# 21.5 — Consecutive random_bytes calls produce different output
# Confirms os.urandom is live, not a seeded PRNG returning fixed output.
# ---------------------------------------------------------------------------
r1 = random_bytes(32)
r2 = random_bytes(32)
check("21.5 Consecutive random_bytes calls produce different output",
      r1 != r2)


# ===========================================================================
# SECTION 22 — Ephemeral Mode
# ===========================================================================

section("22 · Ephemeral Mode — No History, Pad Erasure  [SECURITY]")

# ---------------------------------------------------------------------------
# 22.1-22.3: Vault flag round-trip
# ---------------------------------------------------------------------------

d = tmpdir()
try:
    salt = generate_salt()

    # Ephemeral flag is False by default
    v_std = generate_vault(generate_bundle_id())
    check("22.1 generate_vault() default: ephemeral=False",
          v_std.ephemeral is False)

    # Ephemeral flag set to True
    v_eph = generate_vault(generate_bundle_id(), ephemeral=True)
    check("22.2 generate_vault(ephemeral=True): ephemeral=True",
          v_eph.ephemeral is True)

    # Flag survives save/load
    save_vault(v_eph, d / "eph.dat", "pass", salt)
    loaded = load_vault(d / "eph.dat", "pass")
    check("22.3 ephemeral=True survives save_vault / load_vault",
          loaded.ephemeral is True)

    # Standard vault: flag survives save/load as False
    save_vault(v_std, d / "std.dat", "pass", salt)
    loaded_std = load_vault(d / "std.dat", "pass")
    check("22.4 ephemeral=False survives save_vault / load_vault",
          loaded_std.ephemeral is False)

finally:
    shutil.rmtree(d)

# ---------------------------------------------------------------------------
# 22.5: Flag propagates to Bob via transfer/reencrypt
# ---------------------------------------------------------------------------

d = tmpdir()
try:
    salt_a = generate_salt()
    salt_b = generate_salt()
    transfer_pass = "transfer-phrase"
    bob_pass = "bob-pass"

    alice_vault = generate_vault(generate_bundle_id(), ephemeral=True)

    # Alice saves as transfer vault
    alice_vault.is_transfer = True
    save_vault(alice_vault, d / "transfer.dat", transfer_pass, salt_a)
    alice_vault.is_transfer = False

    # Bob imports and re-encrypts
    bob_loaded = load_vault(d / "transfer.dat", transfer_pass, is_transfer=True)
    check("22.5a Transfer vault carries ephemeral=True",
          bob_loaded.ephemeral is True)

    from store.vault import reencrypt_vault
    reencrypt_vault(bob_loaded, d / "bob.dat", bob_pass, salt_b)
    bob_final = load_vault(d / "bob.dat", bob_pass)
    check("22.5b Ephemeral flag preserved through reencrypt_vault (Bob's vault)",
          bob_final.ephemeral is True)

    # Non-ephemeral vault: flag stays False through same path
    alice_std = generate_vault(generate_bundle_id(), ephemeral=False)
    alice_std.is_transfer = True
    save_vault(alice_std, d / "transfer_std.dat", transfer_pass, salt_a)
    alice_std.is_transfer = False
    bob_std = load_vault(d / "transfer_std.dat", transfer_pass, is_transfer=True)
    reencrypt_vault(bob_std, d / "bob_std.dat", bob_pass, salt_b)
    bob_std_final = load_vault(d / "bob_std.dat", bob_pass)
    check("22.5c Non-ephemeral flag stays False through reencrypt_vault",
          bob_std_final.ephemeral is False)

finally:
    shutil.rmtree(d)

# ---------------------------------------------------------------------------
# 22.6: erase_pad overwrites with random bytes, not zeros
# ---------------------------------------------------------------------------

vault_e, salt_e, pass_e = make_vault()

send_pid = next(iter(vault_e.send_pads))
original_bytes = vault_e.get_pad(send_pid)

vault_e.erase_pad(send_pid)
erased_bytes = vault_e.get_pad(send_pid)

check("22.6 erase_pad changes the pad bytes",
      erased_bytes != original_bytes)

check("22.7 Erased pad is not all zeros (overwritten with random data)",
      erased_bytes != bytes(PAD_SIZE))

# Run erase_pad twice to confirm it writes new random bytes each time
vault_e.erase_pad(send_pid)
second_erase = vault_e.get_pad(send_pid)
check("22.8 Second erase produces different bytes (truly random, not fixed pattern)",
      second_erase != erased_bytes)

# ---------------------------------------------------------------------------
# 22.9: erase_pad survives save/load — erased bytes are on disk
# ---------------------------------------------------------------------------

d = tmpdir()
try:
    vault_x, salt_x, pass_x = make_vault()
    ep_pid = next(iter(vault_x.send_pads))
    original_x = vault_x.get_pad(ep_pid)

    vault_x.erase_pad(ep_pid)
    after_erase_mem = vault_x.get_pad(ep_pid)

    save_vault(vault_x, d / "vault_x.dat", pass_x, salt_x)
    reloaded = load_vault(d / "vault_x.dat", pass_x)
    after_erase_disk = reloaded.get_pad(ep_pid)

    check("22.9 Erased pad bytes are written to disk on save_vault",
          after_erase_disk != original_x)
    check("22.10 On-disk erased bytes match in-memory erased bytes",
          after_erase_disk == after_erase_mem)

finally:
    shutil.rmtree(d)

# ---------------------------------------------------------------------------
# 22.11-22.14: Send flow — ephemeral vault does not save to history
# ---------------------------------------------------------------------------

d = tmpdir()
try:
    salt_s = generate_salt()
    vault_s = generate_vault(generate_bundle_id(), ephemeral=True)
    save_vault(vault_s, d / "vault_s.dat", "pass", salt_s)

    # Simulate the send flow (ephemeral path -- no history in v3)
    pad_id_s, pad_bytes_s = reserve_send_pad(vault_s)
    save_vault(vault_s, d / "vault_s.dat", "pass", salt_s)

    content_s = "ephemeral send test"
    bundle_id_s = vault_s.bundle_id
    transmission_s = encrypt_message(content_s, 1, pad_id_s, pad_bytes_s, bundle_id_s)

    # Ephemeral: erase pad after send
    vault_s.erase_pad(pad_id_s)
    save_vault(vault_s, d / "vault_s.dat", "pass", salt_s)

    check("22.11 Ephemeral send: pad marked used",
          vault_s.index[pad_id_s] is True)

    reloaded_s = load_vault(d / "vault_s.dat", "pass")
    original_pad = bytes(pad_bytes_s)
    disk_pad = reloaded_s.get_pad(pad_id_s)
    check("22.12 Ephemeral send: pad bytes on disk are erased (differ from original)",
          disk_pad != original_pad)

    check("22.13 Ephemeral send: erased pad on disk is not all zeros",
          disk_pad != bytes(PAD_SIZE))

finally:
    shutil.rmtree(d)

# ---------------------------------------------------------------------------
# 22.15-22.20: Receive flow — ephemeral vault
# ---------------------------------------------------------------------------

d = tmpdir()
try:
    salt_r = generate_salt()
    vault_r = generate_vault(generate_bundle_id(), ephemeral=True)

    recv_pads_r = sorted(set(range(PAD_COUNT)) - vault_r.send_pads)
    recv_pid = recv_pads_r[0]
    recv_pad_bytes = vault_r.get_pad(recv_pid)
    bundle_id_r = vault_r.bundle_id

    content_r = "ephemeral receive test"
    transmission_r = encrypt_message(content_r, 1, recv_pid, recv_pad_bytes, bundle_id_r)
    msg_r = decrypt_message(transmission_r, recv_pad_bytes, recv_pid)

    # Confirm pad used -- v4 erases the pad here too (v3 did not)
    confirm_pad_used(recv_pid, vault_r)

    check("22.15 Ephemeral receive: pad marked used before erasure",
          vault_r.index[recv_pid] is True)

    save_vault(vault_r, d / "vault_r.dat", "pass", salt_r)

    reloaded_r = load_vault(d / "vault_r.dat", "pass")
    check("22.16 Ephemeral receive: pad erased on disk after delete confirmation",
          reloaded_r.get_pad(recv_pid) != bytes(recv_pad_bytes))

    check("22.17 Ephemeral receive: index still shows pad as used after erasure",
          reloaded_r.index[recv_pid] is True)

    check("22.18 Ephemeral receive: erased pad cannot be used again (index=True)",
          reloaded_r.index[recv_pid] is True)

finally:
    shutil.rmtree(d)

check("22.22 VAULT_FLAG_EPHEMERAL constant is 0x0001",
      VAULT_FLAG_EPHEMERAL == 0x0001)

# ---------------------------------------------------------------------------
# 22.23: Ephemeral vault with some used+erased pads still saves/loads cleanly
# ---------------------------------------------------------------------------

d = tmpdir()
try:
    salt_z = generate_salt()
    vault_z = generate_vault(generate_bundle_id(), ephemeral=True)

    # Erase 10 send pads
    erased_pids = sorted(vault_z.send_pads)[:10]
    for pid in erased_pids:
        vault_z.mark_used(pid)
        vault_z.erase_pad(pid)

    save_vault(vault_z, d / "vault_z.dat", "pass", salt_z)
    reloaded_z = load_vault(d / "vault_z.dat", "pass")

    check("22.23 Vault with erased pads saves and loads without error",
          reloaded_z.ephemeral is True and
          all(reloaded_z.index[p] is True for p in erased_pids))

    check("22.24 Remaining send pads are unaffected by erasure of other pads",
          reloaded_z.remaining_send_pads() == PAD_ASSIGN_SIZE - 10)

finally:
    shutil.rmtree(d)


# ===========================================================================
# v4 test helpers
# ===========================================================================

import builtins
import contextlib
import io
import json as _json

class FakeUI:
    """Scripted stand-in for main.UI: no terminal input needed."""
    BOX_WIDTH = 46

    def __init__(self, passphrases=(), menu=()):
        self.passphrases = list(passphrases)
        self.menus = list(menu)
    def box(self, title): pass
    def divider(self): pass
    def press_enter(self, msg=""): pass
    def print_wrapped(self, text, width=60, indent="  "): pass
    def menu(self, options): return self.menus.pop(0)
    def enter_passphrase(self, prompt): return self.passphrases.pop(0)
    def enter_passphrase_with_confirm(self, prompt): return self.passphrases.pop(0)


@contextlib.contextmanager
def scripted_input(answers):
    """Feed builtins.input from a list and silence printing."""
    answers = list(answers)
    real = builtins.input
    builtins.input = lambda prompt="": answers.pop(0) if answers else ""
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            yield
    finally:
        builtins.input = real


def make_v3_vault_file(vault, path, passphrase, salt):
    """Write a vault in the v3 file format ([SALT][HMAC][CT], version 3)."""
    from store.vault import _build_plaintext
    pt = bytearray(_build_plaintext(vault, VAULT_MAGIC))
    struct.pack_into('>H', pt, 8 + 32, 3)           # vault version 3
    path.write_bytes(salt + _encrypt(bytes(pt), derive_vault_key(passphrase, salt)))


def make_v3_credentials_file(creds, path, passphrase, salt):
    data = _json.dumps(creds.to_dict()).encode('utf-8')
    path.write_bytes(_encrypt(data, derive_credentials_key(passphrase, salt)))


def make_app_data(d, passphrase="Correct-Horse1", with_vault=True, folder=None):
    """A complete data folder (config, credentials, vault) as the app makes it."""
    from store.credentials import CredentialsData, save_credentials, make_folder_name
    salt = generate_salt()
    create_config(d / "config.dat", salt)
    vault = generate_vault(generate_bundle_id(), ephemeral=True) if with_vault else None
    creds = CredentialsData("a@posteo.de", "app-pw",
                            folder or (make_folder_name(vault.bundle_id) if vault else "Letterbox-Setup"))
    save_credentials(d / "credentials.dat", creds, passphrase, salt)
    if vault:
        save_vault(vault, d / "vault.dat", passphrase, salt)
    return salt, vault, creds


# ===========================================================================
# SECTION 23 — File Format 4: Nonce, Split Keys, Verify-Before-Replace
# ===========================================================================

section("23 · File Format 4 — Nonce, Split Keys, Verified Saves  [SECURITY]")

from store.vault import encrypt_blob, decrypt_blob, write_verified

key = os.urandom(32)
salt23 = os.urandom(32)
pt23 = b"vault plaintext " * 200
blob1 = encrypt_blob(pt23, key, salt23)
blob2 = encrypt_blob(pt23, key, salt23)
check("23.1 Blob starts with the v4 file tag",
      blob1.startswith(FILE_FORMAT_TAG))
check("23.2 Round-trip returns the plaintext",
      decrypt_blob(blob1, key) == pt23)
head = len(FILE_FORMAT_TAG) + 32 + 16 + 32
ct_x = bytes(a ^ b for a, b in zip(blob1[head:], blob2[head:]))
check("23.3 Same data saved twice: no keystream reuse (fresh nonce each save)",
      ct_x.count(0) < len(ct_x) // 20, f"{ct_x.count(0)} zero bytes of {len(ct_x)}")
bad_at = []
for pos in (0, 5, 4 + 32 + 1, 4 + 32 + 16 + 1, head + 3, len(blob1) - 1):
    bb = bytearray(blob1); bb[pos] ^= 1
    if decrypt_blob(bytes(bb), key) is not None:
        bad_at.append(pos)
check("23.4 Tampering with tag, salt, nonce, MAC or ciphertext is rejected",
      not bad_at, f"accepted at {bad_at}")
check("23.5 Wrong key is rejected",
      decrypt_blob(blob1, os.urandom(32)) is None)

d = tmpdir()
try:
    target = d / "file.dat"
    target.write_bytes(b"old contents")
    try:
        write_verified(target, b"new contents", lambda rb: False)
    except Exception:
        pass
    check("23.6 A save that fails verification leaves the old file untouched",
          target.read_bytes() == b"old contents")
    check("23.7 ...and leaves no temp file behind",
          not (d / "file.tmp").exists())

    v23, s23, p23 = make_vault(passphrase="pw23", data_dir=d)
    raw = (d / "vault.dat").read_bytes()
    check("23.8 save_vault writes the v4 file format",
          raw.startswith(FILE_FORMAT_TAG))
    check("23.9 v4 vault loads back with file_format 4",
          load_vault(d / "vault.dat", "pw23").file_format == 4)
finally:
    shutil.rmtree(d)


# ===========================================================================
# SECTION 24 — Migration of v3 Files
# ===========================================================================

section("24 · Migration of v3 Vault and Credentials  [SECURITY]")

from store.credentials import (
    CredentialsData, save_credentials, load_credentials, make_folder_name,
)

d = tmpdir()
try:
    salt24 = generate_salt()
    v24 = generate_vault(generate_bundle_id(), ephemeral=True)
    sp = sorted(v24.send_pads)[:3]
    for pid in sp:
        v24.mark_used(pid)
    make_v3_vault_file(v24, d / "vault.dat", "pw24", salt24)

    old = load_vault(d / "vault.dat", "pw24")
    check("24.1 A v3 vault file opens and is flagged for migration",
          old.file_format == 3)
    check("24.2 Migrated vault keeps pads, bitmap, assignment, subject key and bundle ID",
          old.pads == v24.pads and old.index == v24.index and
          old.send_pads == v24.send_pads and old.subject_key == v24.subject_key and
          old.bundle_id == v24.bundle_id)
    save_vault(old, d / "vault.dat", "pw24", salt24)
    new = load_vault(d / "vault.dat", "pw24")
    check("24.3 After saving, the vault is in file format 4 and identical",
          new.file_format == 4 and new.pads == v24.pads and new.index == v24.index)
    check_raises("24.4 A v3 vault with the wrong passphrase raises WrongPassphraseError",
                 WrongPassphraseError, load_vault, d / "vault.dat", "nope")

    c24 = CredentialsData("a@posteo.de", "pw", make_folder_name(v24.bundle_id))
    make_v3_credentials_file(c24, d / "credentials.dat", "pw24", salt24)
    lc = load_credentials(d / "credentials.dat", "pw24", salt24)
    check("24.5 v3 credentials open and are flagged for migration",
          lc.file_format == 3 and lc.folder == c24.folder)
    check_raises("24.6 Wrong passphrase on credentials raises WrongPassphraseError (counts toward lockout)",
                 WrongPassphraseError, load_credentials, d / "credentials.dat", "nope", salt24)

    # Full migration through the real unlock
    import unlock_ui, session_store
    create_config(d / "config.dat", salt24)
    make_v3_vault_file(v24, d / "vault.dat", "pw24", salt24)
    session_store.clear()
    with scripted_input([]):
        sess = unlock_ui.unlock(d, FakeUI(passphrases=["pw24"]), need_vault=True)
    check("24.7 Unlock migrates both files to format 4",
          sess is not None and
          (d / "vault.dat").read_bytes().startswith(FILE_FORMAT_TAG) and
          (d / "credentials.dat").read_bytes().startswith(FILE_FORMAT_TAG))
    check("24.8 Credentials keep the vault's message folder through migration",
          load_credentials(d / "credentials.dat", "pw24", salt24).folder == c24.folder)
    session_store.clear()
finally:
    shutil.rmtree(d)


# ===========================================================================
# SECTION 25 — Pad Erasure on Send and Receive
# ===========================================================================

section("25 · Pad Erasure on Send and Receive  [SECURITY]")

v25, s25, p25 = make_vault()
pid_s, bytes_s = reserve_send_pad(v25)
check("25.1 Reserving a send pad erases it in the vault immediately",
      v25.get_pad(pid_s) != bytes_s)
check("25.2 ...and the returned copy still encrypts a valid message",
      decrypt_message(encrypt_message("x", 1, pid_s, bytes_s, v25.bundle_id),
                      bytes_s, pid_s)["content"] == "x")

pid_r = pick_one_receive_pad(v25)
bytes_r = lookup_receive_pad_v3(pid_r, v25)
confirm_pad_used(pid_r, v25)
check("25.3 Confirming a received message erases its pad (v3 did not)",
      v25.get_pad(pid_r) != bytes_r and v25.index[pid_r] is True)

d = tmpdir()
try:
    save_vault(v25, d / "vault.dat", "pw", s25)
    r25 = load_vault(d / "vault.dat", "pw")
    check("25.4 Erased pads stay erased on disk",
          r25.get_pad(pid_s) != bytes_s and r25.get_pad(pid_r) != bytes_r)
finally:
    shutil.rmtree(d)


# ===========================================================================
# SECTION 26 — Pad Assignment Uses the OS Random Source
# ===========================================================================

section("26 · Pad Assignment Randomness Source  [SECURITY]")

import store.vault as _sv
_src = Path(_sv.__file__).read_text()
import re as _re
check("26.1 store/vault.py does not import the random module",
      not _re.search(r"^\s*(import random\b|from random import)", _src, _re.M))
check("26.2 Pad assignment shuffles with secrets.SystemRandom",
      "secrets.SystemRandom().shuffle" in _src)
_va, _vb = generate_vault(generate_bundle_id()), generate_vault(generate_bundle_id())
check("26.3 Two vaults get different send-pad assignments",
      _va.send_pads != _vb.send_pads)


# ===========================================================================
# SECTION 27 — Shared Unlock: Lockout, Mismatch Recovery, Rollback
# ===========================================================================

section("27 · Shared Unlock — Lockout, Recovery, Rollback  [SECURITY]")

import unlock_ui, session_store
from store.config import failed_attempt_count

d = tmpdir()
try:
    salt27, v27, c27 = make_app_data(d, passphrase="Right-Pass1")
    session_store.clear()
    with scripted_input(["q"]):
        r = unlock_ui.unlock(d, FakeUI(passphrases=["Wrong-Pass1"]), need_vault=False)
    check("27.1 A wrong passphrase without the vault (option 2's path) counts as a failed attempt",
          r is None and failed_attempt_count(d / "config.dat") == 1)

    with scripted_input([]):
        r = unlock_ui.unlock(d, FakeUI(passphrases=["Right-Pass1"]), need_vault=True)
    check("27.2 The right passphrase unlocks and resets the count",
          r is not None and failed_attempt_count(d / "config.dat") == 0 and not r.send_blocked)

    # Rollback: counter says 4 sends but the vault shows none used
    update_vault_sequence(d / "config.dat", 4)
    session_store.clear()
    with scripted_input([]):
        r = unlock_ui.unlock(d, FakeUI(passphrases=["Right-Pass1"]), need_vault=True)
    check("27.3 Unlock blocks sending when the vault is older than the counter",
          r is not None and r.send_blocked is True)

    # Vault on a different passphrase from the credentials (v3 option-1 bug)
    save_vault(v27, d / "vault.dat", "Old-Pass1!", salt27)
    session_store.clear()
    with scripted_input([]):
        r = unlock_ui.unlock(d, FakeUI(passphrases=["Right-Pass1", "Old-Pass1!"]), need_vault=True)
    check("27.4 A vault left on an older passphrase is opened and re-saved on the current one",
          r is not None and load_vault(d / "vault.dat", "Right-Pass1").bundle_id == v27.bundle_id)
    session_store.clear()
finally:
    shutil.rmtree(d)

d = tmpdir()
try:
    make_app_data(d, passphrase="Right-Pass1")
    from store.config import read_config as _rc, write_config as _wc
    cfg = _rc(d / "config.dat"); cfg.failed_attempts = 9; _wc(d / "config.dat", cfg)
    session_store.clear()
    with scripted_input([]):
        unlock_ui.unlock(d, FakeUI(passphrases=["Wrong-Pass1"]), need_vault=False)
    check("27.5 The tenth wrong passphrase wipes all data",
          not (d / "vault.dat").exists() and not (d / "config.dat").exists())
finally:
    shutil.rmtree(d)


# ===========================================================================
# SECTION 28 — Credentials Update Keeps the Folder; Passphrase Change
# ===========================================================================

section("28 · Credentials Update and Passphrase Change")

import credentials_ui

d = tmpdir()
try:
    salt28, v28, c28 = make_app_data(d, passphrase="Right-Pass1")
    real_test = credentials_ui.test_connection
    credentials_ui.test_connection = lambda creds: True
    try:
        session_store.clear()
        with scripted_input(["new@posteo.de", "new-app-pw"]):
            credentials_ui.run(d, FakeUI(passphrases=["Right-Pass1"], menu=["1"]))
        c_after = load_credentials(d / "credentials.dat", "Right-Pass1", salt28)
        check("28.1 Updating the Posteo login keeps the vault's message folder (v3 reset it)",
              c_after.folder == c28.folder and c_after.username == "new@posteo.de")

        session_store.clear()
        with scripted_input([]):
            credentials_ui.run(d, FakeUI(passphrases=["Right-Pass1", "Brand-New2!"], menu=["2"]))
        new_salt = read_config(d / "config.dat").salt
        check("28.2 Changing the passphrase re-saves the vault with the new one",
              load_vault(d / "vault.dat", "Brand-New2!").bundle_id == v28.bundle_id)
        check("28.3 ...and the credentials, keeping the folder",
              load_credentials(d / "credentials.dat", "Brand-New2!", new_salt).folder == c28.folder)
        check_raises("28.4 The old passphrase no longer opens the vault",
                     WrongPassphraseError, load_vault, d / "vault.dat", "Right-Pass1")
    finally:
        credentials_ui.test_connection = real_test
        session_store.clear()
finally:
    shutil.rmtree(d)


# ===========================================================================
# SECTION 29 — Wipe Covers Transfer and Temp Files
# ===========================================================================

section("29 · Wipe Covers Transfer and Temp Files  [SECURITY]")

d = tmpdir()
try:
    extras = ["letterbox_transfer.txt", "vault.tmp", "credentials.tmp",
              "transfer_incoming.tmp", "transfer_vault.out", "letterbox_transfer.tmp"]
    for name in extras + ["vault.dat", "credentials.dat", "config.dat"]:
        (d / name).write_bytes(b"secret")
    wipe_all_data(d)
    left = [p.name for p in d.iterdir()]
    check("29.1 wipe_all_data removes the transfer file and every temp file",
          not left, f"left behind: {left}")
finally:
    shutil.rmtree(d)


# ===========================================================================
# SECTION 30 — Transport Encoding
# ===========================================================================

section("30 · Transport Encoding")

from transport.posteo import encode_transmission, decode_transmission
import base64 as _b64

t30 = encrypt_message("hi", 1, 3, os.urandom(PAD_SIZE), generate_bundle_id())
body30 = encode_transmission(t30)
check("30.1 Bodies are written with the MSG4 prefix",
      body30.startswith("MSG4:"))
check("30.2 MSG4 bodies decode back to the transmission",
      decode_transmission(body30) == t30)
legacy_body = "MSG1:" + _b64.b64encode(b"x" * 1032).decode()
check_raises("30.3 A v3 (MSG1) body is recognised as a legacy message",
             LegacyMessageError, decrypt_message,
             decode_transmission(legacy_body), os.urandom(PAD_SIZE), 0)
check("30.4 Non-transmission bodies decode to None",
      decode_transmission("hello there") is None)


# ===========================================================================
# SECTION 31 — Check Mail: Delete Only After Saving
# ===========================================================================

section("31 · Check Mail — Messages Deleted Only After Saving  [SECURITY]")

import messages_ui
from core.pad import make_subject_token

d = tmpdir()
try:
    salt31, v31, c31 = make_app_data(d, passphrase="Right-Pass1")
    # The contact's view of the same vault: their send pads are our receive pads.
    recv31 = sorted(set(range(PAD_COUNT)) - v31.send_pads)
    good_pids = recv31[:2]
    items = []
    for n, pid in enumerate(good_pids, 1):
        tr = encrypt_message(f"message {n}", n, pid, v31.get_pad(pid), v31.bundle_id)
        items.append({'uid': f"{n}".encode(), 'token': make_subject_token(v31.subject_key, pid),
                      'transmission': tr})
    forged = bytearray(items[0]['transmission']); forged[HEADER_SIZE + 9] ^= 1
    fpid = recv31[5]
    items.append({'uid': b"9", 'token': make_subject_token(v31.subject_key, fpid),
                  'transmission': bytes(forged)})
    items.append({'uid': b"10", 'token': 'whatever', 'transmission': b"x" * 1032})

    deleted = []
    real_collect, real_delete = messages_ui.collect_messages, messages_ui.delete_messages
    messages_ui.collect_messages = lambda **kw: list(items)
    messages_ui.delete_messages = lambda creds, uids: deleted.extend(uids)

    # 1) Vault save fails: nothing may be deleted
    real_save = messages_ui.save_vault
    def _fail(*a, **k):
        raise VaultPersistError("disk full")
    messages_ui.save_vault = _fail
    sess = unlock_ui.Session("Right-Pass1", salt31, c31, load_vault(d / "vault.dat", "Right-Pass1"), False)
    with scripted_input([]):
        messages_ui._check_mail(sess, d / "vault.dat", d / "config.dat", FakeUI())
    check("31.1 If the vault cannot be saved, nothing is deleted from Posteo",
          deleted == [])
    messages_ui.save_vault = real_save

    # 2) Normal run
    sess.vault = load_vault(d / "vault.dat", "Right-Pass1")
    out = io.StringIO()
    real_input = builtins.input
    builtins.input = lambda prompt="": ""
    try:
        with contextlib.redirect_stdout(out):
            messages_ui._check_mail(sess, d / "vault.dat", d / "config.dat", FakeUI())
    finally:
        builtins.input = real_input
    shown = out.getvalue()
    check("31.2 Both genuine messages are shown",
          "message 1" in shown and "message 2" in shown)
    check("31.3 The forged message is rejected with a clear reason",
          "authenticity check" in shown)
    check("31.4 The v3 message tells the user to ask their contact to update",
          "older version" in shown)
    check("31.5 Everything dealt with is deleted after saving (2 good, 1 forged, 1 legacy)",
          sorted(deleted) == sorted([b"1", b"2", b"9", b"10"]), f"deleted {deleted}")
    saved = load_vault(d / "vault.dat", "Right-Pass1")
    check("31.6 Received pads are used and erased on disk; the forged one's pad is untouched",
          all(saved.index[p] for p in good_pids) and not saved.index[fpid])
    messages_ui.collect_messages, messages_ui.delete_messages = real_collect, real_delete
finally:
    shutil.rmtree(d)


# ===========================================================================
# SECTION 32 — Launch Starts Locked
# ===========================================================================

section("32 · Launch Starts Locked  [SECURITY]")

import main as _main
session_store.set("left-over-passphrase", b"s" * 32, None)
_real_argv = sys.argv
d = tmpdir()
sys.argv = ["main.py", "--data", str(d)]
try:
    with scripted_input(["no"]):
        try:
            _main.main()
        except SystemExit:
            pass
finally:
    sys.argv = _real_argv
    shutil.rmtree(d)
check("32.1 A new run clears any passphrase left in memory by an earlier run",
      not session_store.is_set())


# ===========================================================================
# SUMMARY
# ===========================================================================

print(f"\n{'='*60}")
print(f"{BOLD}TEST SUMMARY{RESET}")
print(f"{'='*60}")
print(f"  {GREEN}Passed:{RESET} {_PASS}")
print(f"  {RED}Failed:{RESET} {_FAIL}")
total = _PASS + _FAIL
if total > 0:
    pct = (_PASS / total) * 100
    print(f"  Total:  {total}  ({pct:.0f}% pass rate)")

print()
if _FAIL == 0:
    print(f"{GREEN}{BOLD}All tests passed.{RESET}")
    print()
    print("Proceed to Pythonista iPad testing.")
else:
    print(f"{RED}{BOLD}{_FAIL} test(s) FAILED.{RESET}")
    print()
    print("Do not proceed to iPad testing until all failures are resolved.")
    sys.exit(1)
