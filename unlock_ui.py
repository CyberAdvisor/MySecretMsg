# ---------------------------------------------------------------------------
# My Secret Message v4.0.0
# unlock_ui.py -- the one place the passphrase is asked for and checked
# ---------------------------------------------------------------------------
#
# Every option that needs the passphrase calls unlock(). It handles, in
# one place (v3 had three copies, and option 2's copy never counted
# failed attempts):
#
#   - the duress passphrase (wipe, then "Wrong passphrase.")
#   - the failed-attempt delays and the wipe after MAX_PASSPHRASE_ATTEMPTS
#   - migrating v3 files to file format 4 after a successful unlock
#   - a vault left on an older passphrase than the credentials (the v3
#     option-1 passphrase change caused this)
#   - the rollback check: a vault that shows fewer used send pads than
#     the send counter is an older copy, and sending is blocked
#
# Change Control
# 2026-12-12  M.Lines   v4.0.0  Initial version.

import time
from pathlib import Path

import session_store
from core.constants import DURESS_PASSPHRASE, MAX_PASSPHRASE_ATTEMPTS
from core.exceptions import WrongPassphraseError, VaultPersistError, CredentialsError
from store.config import (
    read_config,
    record_failed_attempt,
    record_successful_login,
    failed_attempt_count,
    lockout_wait_seconds,
    is_rolled_back,
)
from store.credentials import load_credentials, save_credentials
from store.vault import load_vault, save_vault
from store.wipe import wipe_all_data


class Session:
    """What a successful unlock returns."""

    def __init__(self, passphrase, salt, credentials, vault, send_blocked):
        self.passphrase   = passphrase
        self.salt         = salt
        self.credentials  = credentials
        self.vault        = vault          # None unless need_vault and a vault exists
        self.send_blocked = send_blocked   # True if the rollback check failed


def used_send_pads(vault) -> int:
    return sum(1 for i in vault.send_pads if vault.index[i])


def _format_wait(wait):
    if wait >= 60:
        return f"{wait // 60}m {wait % 60}s" if wait % 60 else f"{wait // 60}m"
    return f"{wait}s"


def _ask(ui, prompt, config_path):
    """
    Ask for a passphrase with the duress, lockout and delay rules applied.
    Returns the passphrase, or None if data was wiped (the caller returns).
    """
    passphrase = ui.enter_passphrase(prompt)

    # Duress check -- fires instantly, before any delay or KDF work.
    if DURESS_PASSPHRASE and passphrase == DURESS_PASSPHRASE:
        wipe_all_data(config_path.parent)
        session_store.clear()
        print()
        print("  Wrong passphrase.")
        return None

    # Lockout guard -- in case the attempt count is already at the limit.
    if failed_attempt_count(config_path) >= MAX_PASSPHRASE_ATTEMPTS:
        wipe_all_data(config_path.parent)
        session_store.clear()
        print()
        print("  Wrong passphrase.")
        return None

    wait = lockout_wait_seconds(config_path)
    if wait > 0:
        print()
        print(f"  Too many failed attempts. Wait {_format_wait(wait)} before retrying.")
        time.sleep(wait)
    return passphrase


def _record_failure(config_path):
    """Count a failed attempt. Returns True if data was wiped."""
    count = record_failed_attempt(config_path)
    print()
    print("  Wrong passphrase.")
    if count >= MAX_PASSPHRASE_ATTEMPTS:
        wipe_all_data(config_path.parent)
        session_store.clear()
        return True
    remaining = MAX_PASSPHRASE_ATTEMPTS - count
    if remaining <= 2:
        print(f"  WARNING: {remaining} attempt(s) remaining before all data is wiped.")
    return False


def _retry_or_quit():
    print("  Press Enter to retry, or type q to go back.")
    return input("  > ").strip().lower() != "q"


def unlock(data_dir: Path, ui, need_vault: bool = True):
    """
    Unlock credentials (and the vault if need_vault and it exists).

    Returns a Session, or None if the user gave up, data was wiped, or
    a file could not be opened (the reason has been shown).
    """
    creds_path  = data_dir / "credentials.dat"
    config_path = data_dir / "config.dat"
    vault_path  = data_dir / "vault.dat"

    try:
        salt = read_config(config_path).salt
    except Exception as e:
        print()
        print(f"  ERROR: Your settings file could not be read ({e}).")
        print("  Use option 1 to enter your Posteo details again.")
        ui.press_enter()
        return None

    # --- Reuse this run's passphrase if already unlocked ---
    passphrase = session_store.get_passphrase() if session_store.is_set() else None
    credentials = None
    if passphrase is not None:
        try:
            credentials = load_credentials(creds_path, passphrase, salt)
        except Exception:
            session_store.clear()
            passphrase = None

    # --- Ask for the passphrase ---
    while passphrase is None:
        attempt = _ask(ui, "Enter passphrase", config_path)
        if attempt is None:
            return None
        print()
        print("  Unlocking...")
        try:
            credentials = load_credentials(creds_path, attempt, salt)
        except WrongPassphraseError:
            if _record_failure(config_path) or not _retry_or_quit():
                return None
            continue
        except CredentialsError as e:
            print(f"\n  ERROR: {e}")
            ui.press_enter()
            return None
        record_successful_login(config_path)
        passphrase = attempt

    # --- Vault ---
    vault = None
    if need_vault and vault_path.exists():
        vault = _open_vault(vault_path, config_path, passphrase, salt, ui)
        if vault is None:
            return None

    # --- Migrate v3 files to file format 4 ---
    if credentials.file_format == 3 or (vault is not None and vault.file_format == 3):
        print("  Updating your files to the version 4 format...")
        try:
            if credentials.file_format == 3:
                save_credentials(creds_path, credentials, passphrase, salt)
            if vault is not None and vault.file_format == 3:
                save_vault(vault, vault_path, passphrase, salt)
        except Exception as e:
            print(f"\n  ERROR: {e}")
            print("  Your files are unchanged and still work. Try again later.")
            ui.press_enter()
            return None
        print("  Done.")

    # --- Rollback check ---
    send_blocked = vault is not None and is_rolled_back(config_path, used_send_pads(vault))

    session_store.set(passphrase, salt, credentials)
    if vault is not None:
        session_store.set_bundle_id(vault.bundle_id)
    print("  Unlocked.")
    return Session(passphrase, salt, credentials, vault, send_blocked)


def _open_vault(vault_path, config_path, passphrase, salt, ui):
    """Load the vault, handling a vault left on an older passphrase."""
    try:
        return load_vault(vault_path, passphrase)
    except WrongPassphraseError:
        pass
    except Exception as e:
        print(f"\n  ERROR: {e}")
        ui.press_enter()
        return None

    # The credentials opened but the vault did not: the vault is still
    # locked with an earlier passphrase (v3's option 1 changed the
    # credentials passphrase without re-saving the vault). These attempts
    # count toward the lockout like any other.
    print()
    print("  Your vault is locked with a different passphrase from your")
    print("  Posteo details. This happens after a passphrase change made")
    print("  in version 3, or one that did not finish.")
    print("  Enter the other passphrase (old or new) to open the vault.")
    while True:
        old = _ask(ui, "Vault passphrase", config_path)
        if old is None:
            return None
        try:
            vault = load_vault(vault_path, old)
        except WrongPassphraseError:
            if _record_failure(config_path) or not _retry_or_quit():
                return None
            continue
        except Exception as e:
            print(f"\n  ERROR: {e}")
            ui.press_enter()
            return None
        record_successful_login(config_path)
        try:
            save_vault(vault, vault_path, passphrase, salt)
        except VaultPersistError as e:
            print(f"\n  ERROR: {e}")
            ui.press_enter()
            return None
        print("  Vault now uses your current passphrase.")
        return vault
