# ---------------------------------------------------------------------------
# My Secret Message v4.0.0
# vault_ui.py -- Module 2: vault generate and import
# ---------------------------------------------------------------------------
#
# Change Control
# 2026-05-09  M.Lines   v3.1.0  Initial release. See README.md and CHANGELOG.md.
# 2026-12-12  M.Lines   v4.0.0  Shared unlock (v3's copy here never counted failed
#                               attempts); confirmation before replacing a vault;
#                               plain error messages when a save fails.
import sys
from pathlib import Path

import session_store
import unlock_ui
from store.credentials import (
    CredentialsData,
    save_credentials,
    load_credentials,
    credentials_exist,
    make_folder_name,
)
from store.config import (
    read_config,
    write_config,
    config_exists,
    record_disclaimer_agreed,
    record_successful_login,
    record_failed_attempt,
    failed_attempt_count,
)


def _reset_sequences(config_path):
    """Zero send and receive sequence counters for a new vault."""
    config = read_config(config_path)
    config.vault_sequence = 0
    config.recv_sequence  = 0
    write_config(config_path, config)
from store.vault import (
    generate_vault,
    save_vault,
    load_vault,
    reencrypt_vault,
    VaultData,
)
from transport.posteo import (
    upload_vault,
    download_vault,
    delete_transfer_vault,
    test_connection,
    VAULT_FOLDER,
)
from util.random import (
    generate_bundle_id,
    generate_salt,
    generate_transfer_passphrase,
)
from core.exceptions import WrongPassphraseError

# Legacy name, kept so v3 transfer files are still found
# (see Legacy identifiers in TECHNICAL_OVERVIEW.md).
TRANSFER_FILE = "letterbox_transfer.txt"


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def run(data_dir: Path, ui) -> None:
    """
    Generate or import vault.

    Args:
        data_dir: the app's data directory
        ui:       UI helpers object
    """
    creds_path  = data_dir / "credentials.dat"
    config_path = data_dir / "config.dat"
    vault_path  = data_dir / "vault.dat"

    # --- Prerequisite check ---
    if not credentials_exist(creds_path):
        print()
        print("  No credentials found.")
        print("  Please set up Posteo credentials first (option 1).")
        ui.press_enter()
        return

    # --- Unlock credentials ---
    session = unlock_ui.unlock(data_dir, ui, need_vault=False)
    if session is None:
        return
    passphrase, salt, credentials = session.passphrase, session.salt, session.credentials

    # --- Vault already exists? ---
    if vault_path.exists():
        ui.box("VAULT")
        print()
        print("  A vault already exists.")
        print()
        ui.divider()
        print()
        choice = ui.menu([
            "Generate new vault (replaces existing)",
            "Import vault from correspondent",
            "Back",
        ])
        if choice == "3":
            return
        if not _confirm_replace(ui):
            return
        if choice == "1":
            _generate(data_dir, vault_path, config_path, creds_path,
                      credentials, passphrase, salt, ui)
        elif choice == "2":
            _import(data_dir, vault_path, config_path, creds_path,
                    credentials, passphrase, salt, ui)
    else:
        ui.box("VAULT")
        print()
        print("  No vault found.")
        print()
        ui.divider()
        print()
        choice = ui.menu([
            "Generate new vault",
            "Import vault from correspondent",
            "Back",
        ])
        if choice == "3":
            return
        if choice == "1":
            _generate(data_dir, vault_path, config_path, creds_path,
                      credentials, passphrase, salt, ui)
        elif choice == "2":
            _import(data_dir, vault_path, config_path, creds_path,
                    credentials, passphrase, salt, ui)


def _confirm_replace(ui) -> bool:
    """Ask before a new vault replaces the current one."""
    ui.box("REPLACE VAULT?")
    print()
    print("  This permanently replaces your current vault.")
    print("  You will no longer be able to send or receive with it,")
    print("  and your contact must use the new vault too.")
    print()
    answer = input("  Type REPLACE to continue, or press Enter to cancel: ").strip()
    if answer != "REPLACE":
        print()
        print("  Cancelled. Your vault is unchanged.")
        ui.press_enter()
        return False
    return True


def _save_failed(ui, err):
    print()
    print(f"  ERROR: {err}")
    ui.press_enter()


# ---------------------------------------------------------------------------
# Generate vault
# ---------------------------------------------------------------------------

def _generate(data_dir, vault_path, config_path, creds_path,
              credentials, passphrase, salt, ui):

    ui.box("GENERATE NEW VAULT")
    print()
    print(f"  Pads per correspondent: 2,500")
    print(f"  Messages per person:    2,500")
    print()
    ui.divider()
    print()
    choice = ui.menu(["Posteo Exchange", "Digital File Exchange", "Cancel"])
    if choice == "3":
        return

    use_posteo = (choice == "1")

    # --- Generate ---
    ui.box("GENERATING VAULT")
    print()
    print("  Generating vault...")
    print()

    bundle_id       = generate_bundle_id()
    vault           = generate_vault(bundle_id, ephemeral=True)
    transfer_phrase = generate_transfer_passphrase()
    transfer_salt   = generate_salt()

    # --- Transfer vault ---
    if use_posteo:
        credentials.folder = make_folder_name(bundle_id)
        vault.is_transfer  = True
        print()
        print("  Uploading encrypted vault transfer package...")
        tmp_path = data_dir / "transfer_vault.out"
        try:
            save_vault(vault, tmp_path, transfer_phrase, transfer_salt)
            vault_bytes = tmp_path.read_bytes()
            tmp_path.unlink()
        except Exception as e:
            return _save_failed(ui, e)
        finally:
            vault.is_transfer = False
        try:
            upload_vault(vault_bytes, credentials)
            print("  Uploaded.")
        except Exception as e:
            print(f"\n  ERROR: Could not upload vault: {e}")
            print("  Your contact can try importing later.")
    else:
        transfer_path     = data_dir / TRANSFER_FILE
        vault.is_transfer = True
        try:
            save_vault(vault, transfer_path, transfer_phrase, transfer_salt)
        except Exception as e:
            return _save_failed(ui, e)
        finally:
            vault.is_transfer = False
        print()
        print("  Transfer file saved:")
        print(f"  {TRANSFER_FILE}")
        print()
        print("  Copy this file to your contact by any")
        print("  physical means — USB drive, SD card, etc.")
        print("  The file and phrase must travel separately.")
        print()
        print("  Once transferred, delete the file from")
        print("  this device and from the transfer medium.")

    # --- Display protection phrase ---
    print()
    ui.divider()
    print()
    print("  Export protection phrase:")
    print(f"  {transfer_phrase}")
    print()
    print("  Write this phrase down exactly.")
    print("  Give it to your contact separately from the file.")
    ui.press_enter()

    # --- Save personal vault ---
    credentials.folder = make_folder_name(bundle_id)
    try:
        save_vault(vault, vault_path, passphrase, salt)
        _reset_sequences(config_path)
        # Update credentials with correct folder
        save_credentials(creds_path, credentials, passphrase, salt)
    except Exception as e:
        print()
        print("  The new vault could not be fully saved.")
        print("  Generate it again once storage has been freed, and")
        print("  tell your contact not to import the earlier one.")
        return _save_failed(ui, e)
    session_store.set(passphrase, salt, credentials)
    session_store.set_bundle_id(bundle_id)

    print()
    print("  ✦ Vault generated and saved.")
    print("  Your contact can now import it.")
    ui.press_enter()


# ---------------------------------------------------------------------------
# Import vault
# ---------------------------------------------------------------------------

def _import(data_dir, vault_path, config_path, creds_path,
            credentials, passphrase, salt, ui):

    ui.box("IMPORT VAULT")
    print()
    ui.divider()
    print()
    choice = ui.menu(["Posteo Exchange", "Digital File Exchange", "Cancel"])
    if choice == "3":
        return

    use_posteo = (choice == "1")

    if use_posteo:
        print()
        print("  Downloading vault...")
        print("  This may take a minute.")
        try:
            vault_bytes = download_vault(credentials)
        except Exception as e:
            print(f"\n  ERROR: {e}")
            ui.press_enter()
            return
        print("  Downloaded.")
        vault = _decrypt_bytes(vault_bytes, data_dir, ui)

    else:
        transfer_path = data_dir / TRANSFER_FILE
        if not transfer_path.exists():
            ui.box("IMPORT VAULT")
            print()
            print("  Place:")
            print(f"  {TRANSFER_FILE}")
            print()
            print("  into the app's data folder")
            print("  (Pythonista 3 / Documents / letterbox),")
            print("  then select Continue.")
            print()
            ui.divider()
            print()
            choice2 = ui.menu(["Continue", "Cancel"])
            if choice2 == "2":
                return
            if not transfer_path.exists():
                print()
                print("  ERROR: File not found.")
                print(f"  Expected: {TRANSFER_FILE}")
                ui.press_enter()
                return
        vault = _decrypt_file(transfer_path, ui)

    if vault is None:
        return

    bundle_id = vault.bundle_id

    # --- Save personal vault ---
    credentials.folder       = make_folder_name(bundle_id)
    credentials.is_initiator = False
    try:
        reencrypt_vault(vault, vault_path, passphrase, salt)
        _reset_sequences(config_path)
        # Update credentials folder to match vault
        save_credentials(creds_path, credentials, passphrase, salt)
    except Exception as e:
        print()
        print("  The vault could not be fully saved. Free some storage")
        print("  space, then import again (the transfer is still there).")
        return _save_failed(ui, e)
    session_store.set(passphrase, salt, credentials)
    session_store.set_bundle_id(bundle_id)

    if use_posteo:
        print()
        print("  Removing vault from server...")
        try:
            dl_creds = CredentialsData(
                username     = credentials.username,
                password     = credentials.password,
                folder       = VAULT_FOLDER,
                is_initiator = False,
            )
            delete_transfer_vault(dl_creds)
        except Exception:
            pass
    else:
        try:
            (data_dir / TRANSFER_FILE).unlink()
            print()
            print(f"  {TRANSFER_FILE} deleted from this device.")
            print("  Also delete it from the transfer medium.")
        except Exception:
            pass

    print()
    print("  ✦ Vault imported and saved.")
    ui.press_enter()


# ---------------------------------------------------------------------------
# Decrypt helpers
# ---------------------------------------------------------------------------

def _decrypt_bytes(vault_bytes, data_dir, ui):
    """Write to tmp and decrypt."""
    tmp = data_dir / "transfer_incoming.tmp"
    tmp.write_bytes(vault_bytes)
    vault = _decrypt_file(tmp, ui, is_tmp=True)
    return vault


def _decrypt_file(path, ui, is_tmp=False):
    """Prompt for phrase and decrypt vault file. Returns VaultData or None."""
    while True:
        print()
        print("  Transfer package found.")
        phrase = " ".join(input("  Enter protection phrase: ").strip().lower().split())
        print()
        print("  Decrypting vault...")
        print("  Verifying integrity...")
        try:
            vault = load_vault(path, phrase, is_transfer=True)
            if is_tmp:
                try:
                    path.unlink()
                except Exception:
                    pass
            print("  Vault decrypted successfully.")
            ui.press_enter()
            return vault
        except WrongPassphraseError:
            print()
            print("  ERROR: Incorrect protection phrase.")
            print("  Press Enter to retry, or type q to quit.")
            if input("  > ").strip().lower() == "q":
                if is_tmp:
                    try:
                        path.unlink()
                    except Exception:
                        pass
                return None
        except Exception as e:
            print(f"\n  ERROR: Could not decrypt vault: {e}")
            if is_tmp:
                try:
                    path.unlink()
                except Exception:
                    pass
            return None
