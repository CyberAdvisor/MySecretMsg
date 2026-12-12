# ---------------------------------------------------------------------------
# My Secret Message v4.0.0
# session_store.py -- in-memory session state (passphrase, salt, credentials)
# ---------------------------------------------------------------------------
#
# Never written to disk. main.py clears it at every launch: Pythonista
# can keep imported modules loaded between runs, so without that a later
# run could start already unlocked.
#
# Change Control
# 2026-05-09  M.Lines   v3.1.0  Initial release.
# 2026-12-12  M.Lines   v4.0.0  bundle_id cached for the main menu; cleared at launch.

_passphrase   = None
_salt         = None
_credentials  = None
_bundle_id    = None


def set(passphrase, salt, credentials=None):
    global _passphrase, _salt, _credentials
    _passphrase  = passphrase
    _salt        = salt
    _credentials = credentials


def get_passphrase():
    return _passphrase


def get_salt():
    return _salt


def get_credentials():
    return _credentials


def set_credentials(credentials):
    global _credentials
    _credentials = credentials


def set_bundle_id(bundle_id):
    global _bundle_id
    _bundle_id = bundle_id


def get_bundle_id():
    return _bundle_id


def is_set():
    return _passphrase is not None


def clear():
    global _passphrase, _salt, _credentials, _bundle_id
    _passphrase  = None
    _salt        = None
    _credentials = None
    _bundle_id   = None
