# ---------------------------------------------------------------------------
# My Secret Message v4.0.0
# credentials_ui.py -- Module 1: Posteo credentials and passphrase setup
# ---------------------------------------------------------------------------
#
# Change Control
# 2026-05-09  M.Lines   v3.1.0  Initial release. See README.md and CHANGELOG.md.
# 2026-12-12  M.Lines   v4.0.0  Updating now needs the current passphrase; it keeps
#                               the message folder (v3 reset it to the setup
#                               folder, so messages went astray); changing the
#                               passphrase re-saves the vault too (v3 left the
#                               vault on the old passphrase).
from pathlib import Path

import session_store
import unlock_ui
from store.credentials import (
    CredentialsData,
    save_credentials,
    credentials_exist,
)
from store.config import (
    create_config,
    read_config,
    write_config,
    config_exists,
)
from store.vault import save_vault
from transport.posteo import test_connection, VAULT_FOLDER
from util.random import generate_salt


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def run(data_dir: Path, ui) -> None:
    """Enter Posteo credentials and passphrase, or update them."""
    creds_path  = data_dir / "credentials.dat"
    config_path = data_dir / "config.dat"

    if credentials_exist(creds_path):
        _update(data_dir, creds_path, config_path, ui)
    else:
        _first_setup(creds_path, config_path, ui)


# ---------------------------------------------------------------------------
# Shared steps
# ---------------------------------------------------------------------------

def _ask_posteo_login(ui):
    """Ask for and test the Posteo login. Returns (username, password) or None."""
    while True:
        print("  Enter Posteo email address:")
        username = input("  > ").strip()
        if not username:
            print()
            print("  Email address cannot be empty.")
            print()
            continue
        print()
        print("  Enter Posteo app password:")
        password = input("  > ").strip()
        if not password:
            print()
            print("  Password cannot be empty.")
            print()
            continue

        test_creds = CredentialsData(username=username, password=password,
                                     folder=VAULT_FOLDER)
        print()
        print("  Testing connection...")
        if test_connection(test_creds):
            print("  Connected.")
            return username, password

        print()
        print("  Could not connect. Check the email address and app password,")
        print("  and that this iPad is online. (Use a Posteo app password,")
        print("  not your main Posteo password.)")
        print("  Press Enter to try again, or type q to go back.")
        if input("  > ").strip().lower() == "q":
            return None


def _passphrase_notice():
    print("  This passphrase protects your Posteo details")
    print("  and your vault. Never share it.")
    print()
    print("  There is no recovery option. Write it down")
    print("  and keep it somewhere physically safe.")
    print()


# ---------------------------------------------------------------------------
# First setup
# ---------------------------------------------------------------------------

def _first_setup(creds_path, config_path, ui):
    ui.box("POSTEO CREDENTIALS")
    print()
    print("  Set up your Posteo account details.")
    print("  You will also set your passphrase here.")
    print("  The same passphrase protects your vault.")
    print()
    ui.divider()
    print()

    login = _ask_posteo_login(ui)
    if login is None:
        return

    print()
    ui.box("SET PASSPHRASE")
    print()
    _passphrase_notice()
    passphrase = ui.enter_passphrase_with_confirm("Enter passphrase")

    salt  = generate_salt()
    creds = CredentialsData(
        username     = login[0],
        password     = login[1],
        folder       = VAULT_FOLDER,   # replaced when a vault is generated or imported
        is_initiator = True,
    )
    try:
        if not config_exists(config_path):
            create_config(config_path, salt)
        else:
            config = read_config(config_path)
            config.salt = salt
            write_config(config_path, config)
        save_credentials(creds_path, creds, passphrase, salt)
    except Exception as e:
        print()
        print(f"  ERROR: Your details could not be saved: {e}")
        print("  Free some storage space on this iPad, then try again.")
        ui.press_enter()
        return

    session_store.set(passphrase, salt, creds)
    print()
    print("  ✦ Credentials saved.")
    print("  You can now generate or import a vault.")
    ui.press_enter()


# ---------------------------------------------------------------------------
# Update
# ---------------------------------------------------------------------------

def _update(data_dir, creds_path, config_path, ui):
    ui.box("UPDATE CREDENTIALS")
    print()
    print("  Your Posteo details and passphrase are set.")
    print()
    ui.divider()
    print()
    choice = ui.menu(["Update Posteo email / app password",
                      "Change passphrase",
                      "Back"])
    if choice == "3":
        return

    session = unlock_ui.unlock(data_dir, ui, need_vault=(choice == "2"))
    if session is None:
        return

    if choice == "1":
        _update_login(session, creds_path, ui)
    else:
        _change_passphrase(session, data_dir, creds_path, config_path, ui)


def _update_login(session, creds_path, ui):
    print()
    login = _ask_posteo_login(ui)
    if login is None:
        return
    old = session.credentials
    creds = CredentialsData(
        username     = login[0],
        password     = login[1],
        folder       = old.folder,          # keep the vault's message folder
        is_initiator = old.is_initiator,
        imap_host    = old.imap_host,
        imap_port    = old.imap_port,
    )
    try:
        save_credentials(creds_path, creds, session.passphrase, session.salt)
    except Exception as e:
        print(f"\n  ERROR: {e}")
        print("  Your previous Posteo details are still in use.")
        ui.press_enter()
        return
    session_store.set(session.passphrase, session.salt, creds)
    print()
    print("  ✦ Posteo details updated.")
    ui.press_enter()


def _change_passphrase(session, data_dir, creds_path, config_path, ui):
    print()
    ui.box("CHANGE PASSPHRASE")
    print()
    _passphrase_notice()
    new_passphrase = ui.enter_passphrase_with_confirm("Enter new passphrase")
    new_salt = generate_salt()

    # Order: vault, then credentials, then config. Each file stores its
    # own salt, so a stop part-way leaves every file readable; unlock
    # then asks for the earlier passphrase for anything left behind.
    try:
        if session.vault is not None:
            save_vault(session.vault, data_dir / "vault.dat", new_passphrase, new_salt)
        save_credentials(creds_path, session.credentials, new_passphrase, new_salt)
        config = read_config(config_path)
        config.salt = new_salt
        write_config(config_path, config)
    except Exception as e:
        print(f"\n  ERROR: {e}")
        print("  The passphrase change did not finish. Unlock with your current")
        print("  passphrase; if asked for the vault passphrase, enter the new")
        print("  one. Then free some storage space and change it again.")
        session_store.clear()
        ui.press_enter()
        return

    session_store.set(new_passphrase, new_salt, session.credentials)
    print()
    print("  ✦ Passphrase changed. Use the new one from now on.")
    ui.press_enter()
