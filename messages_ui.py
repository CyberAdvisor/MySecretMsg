# ---------------------------------------------------------------------------
# My Secret Message v4.0.0
# messages_ui.py -- Module 3: send and receive messages
# ---------------------------------------------------------------------------
#
# Change Control
# 2026-05-09  M.Lines   v3.1.0  Initial release. See README.md and CHANGELOG.md.
# 2026-12-12  M.Lines   v4.0.0  Shared unlock (lockout, migration, rollback check);
#                               send blocked after a rollback; pads erased on
#                               receive; messages deleted from Posteo only after
#                               they are saved; plain error messages for every
#                               save failure; out-of-order messages shown, not dropped.

from pathlib import Path

import session_store
import unlock_ui
from store.credentials import credentials_exist
from store.vault import load_vault, save_vault
from store.config import (
    get_vault_sequence,
    update_vault_sequence,
    get_recv_sequence,
    update_recv_sequence,
)
from core.constants import MAX_CONTENT_BYTES, APP_NAME, APP_VERSION
from core.exceptions import (
    PadExhaustedError,
    PadAlreadyUsedError,
    VaultPersistError,
    PosteoConnectionError,
    SendError,
    ReceiveError,
    LegacyMessageError,
    MessageAuthenticationError,
    TransmissionSizeError,
)
from core.message import encrypt_message, decrypt_message, check_format
from core.pad import (
    reserve_send_pad,
    confirm_pad_used,
    lookup_receive_pad_v3,
    check_pad_warning,
)
from transport.posteo import post_message, collect_messages, delete_messages


ROLLBACK_TEXT = (
    "  Sending is blocked: your vault file is older than this app's\n"
    "  record of sent messages. It was probably restored from a backup,\n"
    "  and some of its unused pads have already been used. Sending from\n"
    "  it could reuse a pad, which would expose your messages.\n"
    "\n"
    "  You can still receive messages. To send again, generate a new\n"
    "  vault (option 2) and exchange it with your contact."
)


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def run(data_dir: Path, ui) -> None:
    """Send and receive messages."""
    creds_path  = data_dir / "credentials.dat"
    config_path = data_dir / "config.dat"
    vault_path  = data_dir / "vault.dat"

    if not credentials_exist(creds_path):
        print()
        print("  No Posteo details found.")
        print("  Please enter them first (option 1).")
        ui.press_enter()
        return

    if not vault_path.exists():
        print()
        print("  No vault found.")
        print("  Please generate or import a vault first (option 2).")
        ui.press_enter()
        return

    session = unlock_ui.unlock(data_dir, ui, need_vault=True)
    if session is None:
        return

    if session.send_blocked:
        ui.box("VAULT OUT OF DATE")
        print()
        print(ROLLBACK_TEXT)
        ui.press_enter()

    while True:
        vault = session.vault
        ui.box(APP_NAME.upper())
        print(f"  v{APP_VERSION} · {vault.bundle_id:08x}".center(ui.BOX_WIDTH + 2))
        print()
        print(f"  Send pads remaining:    {vault.remaining_send_pads():,}")
        print(f"  Receive pads remaining: {vault.remaining_receive_pads():,}")
        if session.send_blocked:
            print("  Sending is blocked (vault out of date).")
        ui.divider()

        warning = check_pad_warning(vault)
        if warning:
            print()
            print(f"  WARNING: {warning}")

        print()
        choice = ui.menu(["Send Message", "Check Mail", "Back"])

        if choice == "1":
            _send(session, vault_path, config_path, ui)
        elif choice == "2":
            _check_mail(session, vault_path, config_path, ui)
        elif choice == "3":
            return

        # Reload the vault from disk so the screen always shows what is
        # saved, including after a failed save left memory out of step.
        try:
            session.vault = load_vault(vault_path, session.passphrase)
        except Exception as e:
            print(f"\n  ERROR: The vault could not be reopened: {e}")
            ui.press_enter()
            return


# ---------------------------------------------------------------------------
# Send
# ---------------------------------------------------------------------------

def _compose(ui):
    """Let the user write and review a message. Returns the text or None."""
    while True:
        ui.box("SEND MESSAGE")
        print()
        print(f"  Maximum message length: {MAX_CONTENT_BYTES:,} characters")
        print("  Each line ends with Return.")
        print("  Press Return twice when done.")
        print()

        lines          = []
        warned_low     = False
        last_was_blank = False

        try:
            while True:
                line = input("  > ")

                if line == "":
                    if last_was_blank:
                        if lines and lines[-1] == "":
                            lines.pop()
                        break
                    last_was_blank = True
                    lines.append(line)
                    continue
                last_was_blank = False

                candidate     = "\n".join(lines + [line])
                candidate_len = len(candidate.encode("utf-8"))

                if candidate_len > MAX_CONTENT_BYTES:
                    over = candidate_len - MAX_CONTENT_BYTES
                    print()
                    print(f"  Message is {over} character{'s' if over != 1 else ''} over the limit.")
                    print()
                    ch = ui.menu(["Start over", "Truncate to fit", "Cancel"])
                    if ch == "1":
                        lines = None
                        break
                    if ch == "3":
                        return None
                    cb = candidate.encode("utf-8")
                    tr = cb[:MAX_CONTENT_BYTES].decode("utf-8", errors="ignore")
                    lb = max(tr.rfind(" "), tr.rfind("\n"))
                    if lb > 0:
                        tr = tr[:lb]
                    lines = tr.split("\n")
                    break

                lines.append(line)
                remaining = MAX_CONTENT_BYTES - len("\n".join(lines).encode("utf-8"))
                if not warned_low and remaining <= 100:
                    print(f"  [{remaining} characters remaining]")
                    warned_low = True

        except KeyboardInterrupt:
            print("\n\n  Cancelled.")
            return None

        if lines is None:
            continue      # start over

        if not lines or all(ln == "" for ln in lines):
            print()
            print("  Nothing written.")
            ui.press_enter()
            return None

        content = "\n".join(lines)

        ui.box("REVIEW MESSAGE")
        print()
        for ln in content.split("\n"):
            print(f"  {ln}")
        print()
        ui.divider()
        print()
        ch = ui.menu(["Send", "Rewrite", "Cancel"])
        if ch == "3":
            return None
        if ch == "1":
            return content


def _send(session, vault_path, config_path, ui):
    vault = session.vault

    if session.send_blocked:
        ui.box("SEND UNAVAILABLE")
        print()
        print(ROLLBACK_TEXT)
        ui.press_enter()
        return

    if vault.remaining_send_pads() == 0:
        ui.box("SEND UNAVAILABLE")
        print()
        print("  No send pads left: this vault can no longer send.")
        print("  You can still receive. Generate and exchange a new")
        print("  vault (option 2) to keep sending.")
        ui.press_enter()
        return

    content = _compose(ui)
    if content is None:
        return

    print()
    print("  Preparing secure transmission...")

    # 1. Take a pad: marked used and erased in the vault (in memory).
    try:
        pad_id, pad_bytes = reserve_send_pad(vault)
    except PadExhaustedError as e:
        print(f"\n  ERROR: {e}")
        ui.press_enter()
        return

    try:
        send_seq = get_vault_sequence(config_path) + 1
    except Exception as e:
        print(f"\n  ERROR: Your settings file could not be read ({e}).")
        print("  Nothing was sent.")
        ui.press_enter()
        return

    try:
        transmission = encrypt_message(
            content   = content,
            sequence  = send_seq,
            pad_id    = pad_id,
            pad_bytes = pad_bytes,
            bundle_id = vault.bundle_id,
        )
    except Exception as e:
        print(f"\n  ERROR: The message could not be encrypted: {e}")
        print("  Nothing was sent.")
        ui.press_enter()
        return

    # 2. Save the vault BEFORE transmitting, so the pad can never be
    #    used again even if the app stops from here on.
    try:
        save_vault(vault, vault_path, session.passphrase, session.salt)
    except VaultPersistError as e:
        print(f"\n  ERROR: {e}")
        ui.press_enter()
        return

    # 3. Count the send (keeps the rollback check in step with the vault).
    try:
        update_vault_sequence(config_path, send_seq)
    except Exception as e:
        print(f"\n  ERROR: Your settings file could not be updated ({e}).")
        print("  Nothing was sent. Free some storage space and try again.")
        ui.press_enter()
        return

    # 4. Transmit.
    print("  Uploading...")
    try:
        post_message(
            transmission = transmission,
            bundle_id    = vault.bundle_id,
            pad_id       = pad_id,
            subject_key  = vault.subject_key,
            credentials  = session.credentials,
        )
    except (SendError, PosteoConnectionError) as e:
        print()
        print("  The message was NOT delivered.")
        print(f"  {e}")
        print("  Its pad has been used up, for safety. Check your internet")
        print("  connection, then write the message again and send it.")
        ui.press_enter("Press Enter to continue.")
        return

    print("  Transmission complete.")
    ui.press_enter("Press Enter to return.")


# ---------------------------------------------------------------------------
# Check mail
# ---------------------------------------------------------------------------

def _warn(ui, *lines):
    print()
    print("  WARNING:")
    for ln in lines:
        print(f"  {ln}")
    ui.press_enter()


def _check_mail(session, vault_path, config_path, ui):
    vault = session.vault

    print()
    print("  Checking mail...")

    own_tokens = {t for t, pid in vault.token_table.items() if pid in vault.send_pads}
    try:
        items = collect_messages(
            bundle_id       = vault.bundle_id,
            credentials     = session.credentials,
            own_token_table = own_tokens,
        )
    except (PosteoConnectionError, ReceiveError) as e:
        print(f"\n  ERROR: Could not check mail: {e}")
        ui.press_enter()
        return

    if not items:
        print("  No new messages.")
        ui.press_enter()
        return

    finished = []    # UIDs dealt with that need no saving (duplicates, unusable)
    accepted = []    # (uid, pad_id, msg) authenticated and decrypted

    for item in items:
        uid, token, transmission = item['uid'], item['token'], item['transmission']

        if transmission is None:
            finished.append(uid)
            _warn(ui, "A message could not be read and was removed.",
                  "Ask your contact to send it again.")
            continue

        try:
            check_format(transmission)
        except LegacyMessageError as e:
            finished.append(uid)
            _warn(ui, *str(e).split("\n"))
            continue
        except TransmissionSizeError as e:
            finished.append(uid)
            _warn(ui, "A message in an unknown format was removed.", *str(e).split("\n"))
            continue

        pad_id = vault.token_table.get(token)
        if pad_id is None:
            finished.append(uid)
            _warn(ui, "A message did not match any pad in this vault and",
                  "was removed. It may be from an earlier vault.")
            continue

        try:
            pad_bytes = lookup_receive_pad_v3(pad_id, vault)
        except PadAlreadyUsedError:
            finished.append(uid)     # already received (or our own) -- duplicate
            continue
        except Exception:
            finished.append(uid)
            _warn(ui, "A message referred to an unknown pad and was removed.")
            continue

        try:
            msg = decrypt_message(transmission, pad_bytes, pad_id)
        except MessageAuthenticationError as e:
            finished.append(uid)
            _warn(ui, *str(e).split("\n"))
            continue
        except Exception as e:
            finished.append(uid)
            _warn(ui, "A message could not be decrypted and was removed.",
                  str(e).split("\n")[0], "Ask your contact to send it again.")
            continue

        accepted.append((uid, pad_id, msg))

    # Mark every accepted pad used and erased, then save ONCE before
    # showing anything or deleting from Posteo.
    if accepted:
        for _, pad_id, _ in accepted:
            confirm_pad_used(pad_id, vault)
        try:
            save_vault(vault, vault_path, session.passphrase, session.salt)
        except VaultPersistError as e:
            print(f"\n  ERROR: {e}")
            print("  Your new messages are still on Posteo. Check mail again")
            print("  once storage has been freed.")
            ui.press_enter()
            return

    # Remove everything dealt with from Posteo. If this fails the
    # messages are found again next time and skipped as duplicates.
    try:
        delete_messages(session.credentials, finished + [a[0] for a in accepted])
    except (PosteoConnectionError, ReceiveError):
        pass

    if not accepted:
        print("  No new messages.")
        ui.press_enter()
        return

    accepted.sort(key=lambda a: a[2].get('sequence', 0))
    print(f"  {len(accepted)} new message{'s' if len(accepted) > 1 else ''}.")

    try:
        expected_seq = get_recv_sequence(config_path) + 1
    except Exception:
        expected_seq = 1

    for _, _, msg in accepted:
        recv_seq = msg.get('sequence', 0)

        print()
        print("  Authenticated message received.")
        if recv_seq < expected_seq:
            print(f"  (Arrived out of order: message #{recv_seq}.)")
        elif recv_seq > expected_seq:
            print(f"  Note: expected message #{expected_seq}, got #{recv_seq}.")
            print("  A message may be missing, or your contact had a failed send.")
        ui.divider()
        print()
        for ln in msg.get('content', '').split("\n"):
            print(f"  {ln}")
        print()
        ui.divider()
        ui.press_enter("Press Enter to clear message.")
        expected_seq = max(expected_seq, recv_seq + 1)

    try:
        update_recv_sequence(config_path, expected_seq - 1)
    except Exception:
        pass   # only affects the "missing message" note next time
