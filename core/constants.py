# core/constants.py
#
# All protocol constants in one place.
# Every other module imports from here.
#
# Do not change these values after generating
# vaults -- existing vaults will be incompatible
# with any changed values.
#
# ---------------------------------------------------------------------------
# Change Control
# 2026-05-09  M.Lines   v3.1.0  Complete rewrite. See README.md, CHANGELOG.md, TECHNICAL_OVERVIEW.md.
# ---------------------------------------------------------------------------
# Date        Author    Description
# ---------------------------------------------------------------------------
# 2026-05-02  M.Lines   Initial version
# 2026-05-08  M.Lines   v3.0:   APP_VERSION updated to 3.0
# 2026-12-12  M.Lines   v4.0.0: message format 4 (one-time MAC, no pad ID in body);
#                               file format 4 (per-save nonce); APP_NAME added
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# DURESS PASSPHRASE
# ---------------------------------------------------------------------------
# If set to a non-empty string, entering this passphrase at any unlock
# prompt silently wipes all vault data and credentials and resets the
# app to factory state. The response is "Wrong passphrase." --
# indistinguishable from a normal failed entry.
#
# To enable: replace None with a string, e.g.:
#   DURESS_PASSPHRASE = "abandon ship"
#
# To disable: set to None (default).
#
# Rules:
#   - Must differ from your real passphrase
#   - Stored in plaintext in this file
#   - Do not reuse any passphrase used elsewhere
# ---------------------------------------------------------------------------
DURESS_PASSPHRASE = None

# ---------------------------------------------------------------------------
# Pad parameters
# ---------------------------------------------------------------------------

PAD_SIZE        = 1024    # bytes per pad (992 cipher + 32 MAC key)
PAD_COUNT       = 5000    # pads per vault
PAD_ASSIGN_SIZE = 2500    # pads assigned to each party

# ---------------------------------------------------------------------------
# Wire format (message format version 4)
# Every message transmitted is exactly TRANSMISSION_SIZE bytes. Always.
# An observer cannot determine message length from size.
#
# Each 1,024-byte pad is split in two:
#   [CIPHER PART:  992 bytes] -- XORed with the payload (one-time pad)
#   [MAC KEY:       32 bytes] -- one-time key for the message's HMAC tag
#
# Transmission layout:
#   [FORMAT:     1 byte ]  -- MSG_FORMAT_VERSION, plaintext
#   [BUNDLE_ID:  4 bytes]  -- identifies which vault, plaintext
#   [PAYLOAD:  992 bytes]  -- encrypted content
#   [TAG:       16 bytes]  -- HMAC-SHA256(mac_key, header + pad_id + payload)[:16]
#
# The pad ID is NOT carried in the message. The receiver finds the pad
# from the HMAC-obfuscated subject token, so neither the subject nor the
# body tells an observer which pad was used. (v3 sent the pad ID in clear
# in the body, which defeated the subject obfuscation.)
# ---------------------------------------------------------------------------

MSG_FORMAT_VERSION = 4

BUNDLE_ID_BYTES   = 4
PAD_ID_BYTES      = 4                                # used inside the MAC input only
HEADER_SIZE       = 1 + BUNDLE_ID_BYTES              # 5 bytes: format + bundle ID

MAC_KEY_SIZE      = 32                               # last 32 bytes of each pad
MAC_TAG_SIZE      = 16                               # 128-bit tag
PAD_CIPHER_SIZE   = PAD_SIZE - MAC_KEY_SIZE          # 992 bytes

TRANSMISSION_SIZE = HEADER_SIZE + PAD_CIPHER_SIZE + MAC_TAG_SIZE   # 1013 bytes

# Size of a v3 transmission, so a message from an older version can be
# recognised and the user told what to do, instead of "tampered".
LEGACY_V3_TRANSMISSION_SIZE = 1032

# ---------------------------------------------------------------------------
# Encrypted payload internal layout
# The payload is exactly PAD_CIPHER_SIZE bytes before encryption.
#
# Layout:
#   [TYPE:        1 byte ]  -- message type
#   [SEQUENCE:    4 bytes]  -- per-sender counter, starts at 1
#   [CONTENT_LEN: 2 bytes]  -- actual content length in bytes
#   [CONTENT:     variable] -- UTF-8 encoded message text
#   [PADDING:     random  ] -- random bytes filling remainder
#
# Integrity comes from the keyed MAC tag, not from a checksum inside
# the payload (v3's unkeyed SHA-256 checksum let anyone who knew a
# message's text replace it).
# ---------------------------------------------------------------------------

PAYLOAD_TYPE_OFFSET        = 0
PAYLOAD_SEQUENCE_OFFSET    = 1
PAYLOAD_CONTENT_LEN_OFFSET = 5
PAYLOAD_CONTENT_OFFSET     = 7

PAYLOAD_HEADER_SIZE = 7     # 1 + 4 + 2
MAX_CONTENT_BYTES   = PAD_CIPHER_SIZE - PAYLOAD_HEADER_SIZE   # 985 bytes

# ---------------------------------------------------------------------------
# Message types
# ---------------------------------------------------------------------------

TYPE_POST    = 0x01   # a correspondence message
TYPE_REPLY   = 0x02   # a reply
TYPE_PADDING = 0x03   # dummy message -- discard silently

KNOWN_TYPES  = {TYPE_POST, TYPE_REPLY, TYPE_PADDING}

# ---------------------------------------------------------------------------
# Vault file format (file format 4)
#
# On disk:
#   [FILE_TAG: 4 bytes]   -- b'MSM' + 0x04, marks the v4 file format
#   [SALT:    32 bytes]   -- KDF salt, plaintext
#   [NONCE:   16 bytes]   -- fresh random value for every save
#   [MAC:     32 bytes]   -- HMAC-SHA256 over tag, salt, nonce, ciphertext
#   [CIPHERTEXT]          -- the plaintext below, XORed with a keystream
#
# v3 files had no FILE_TAG and no NONCE ([SALT][MAC][CIPHERTEXT]), so
# every save reused the same keystream. v4 reads them and rewrites them.
#
# Plaintext (layout unchanged from vault version 3):
#   [MAGIC:        8 bytes]   confirms correct passphrase
#   [CHECKSUM:    32 bytes]   SHA256 of pad data
#   [VERSION:      2 bytes]   vault version (3 or 4)
#   [PAD_COUNT:    4 bytes]
#   [PAD_SIZE:     4 bytes]
#   [BUNDLE_ID:    4 bytes]
#   [ASSIGN:    5000 bytes]   2,500 uint16 send pad IDs
#   [INDEX:      625 bytes]   used/unused bitmap, 1 bit per pad
#   [FLAGS:        2 bytes]   feature flags (VAULT_FLAG_EPHEMERAL)
#   [SUBJECT_KEY: 32 bytes]
#   [TOKEN_TABLE: 40000 bytes]
#   [PAD_DATA: 5,120,000 bytes]
# ---------------------------------------------------------------------------

FILE_FORMAT_TAG     = b'MSM\x04'   # v4 encrypted-file marker (vault and credentials)
FILE_NONCE_SIZE     = 16
FILE_MAC_SIZE       = 32

VAULT_MAGIC         = b'LBVAULT2'   # 8 bytes, confirms correct passphrase (legacy name, kept)
VAULT_VERSION       = 4            # v4: same plaintext layout as v3, new file format
SUPPORTED_VAULT_VERSIONS = (3, 4)
SUBJECT_KEY_SIZE    = 32           # bytes for subject obfuscation HMAC key
VAULT_SALT_SIZE     = 32
VAULT_MAGIC_SIZE     = 8
VAULT_CHECKSUM_SIZE  = 32
VAULT_VERSION_SIZE   = 2
VAULT_COUNT_SIZE     = 4
VAULT_PADSIZE_SIZE   = 4
VAULT_BUNDLE_ID_SIZE = 4                         # bundle ID
VAULT_ASSIGN_SIZE    = PAD_ASSIGN_SIZE * 2        # assignment list:
                                                   # PAD_ASSIGN_SIZE uint16 values
                                                   # = 5000 bytes
VAULT_INDEX_SIZE     = PAD_COUNT // 8             # 625 bytes
VAULT_FLAGS_SIZE     = 2                          # uint16 feature flags
VAULT_PAD_DATA_SIZE  = PAD_COUNT * PAD_SIZE

# Vault flags (VAULT_FLAGS field, uint16 big-endian)
VAULT_FLAG_EPHEMERAL = 0x0001  # ephemeral mode: no history, pad zeroed after use

SUBJECT_TOKEN_BYTES  = 8               # bytes per token in lookup table
VAULT_TOKEN_TABLE_SIZE = PAD_COUNT * SUBJECT_TOKEN_BYTES  # 40,000 bytes

VAULT_HEADER_SIZE   = (VAULT_MAGIC_SIZE +
                       VAULT_CHECKSUM_SIZE +
                       VAULT_VERSION_SIZE +
                       VAULT_COUNT_SIZE +
                       VAULT_PADSIZE_SIZE +
                       VAULT_BUNDLE_ID_SIZE +
                       VAULT_ASSIGN_SIZE +
                       VAULT_INDEX_SIZE +
                       VAULT_FLAGS_SIZE +
                       SUBJECT_KEY_SIZE +
                       VAULT_TOKEN_TABLE_SIZE)  # v3: token lookup table

# ---------------------------------------------------------------------------
# Key derivation
# PBKDF2-HMAC-SHA256 with a high iteration count to slow brute force.
# ---------------------------------------------------------------------------

KDF_ITERATIONS          = 200000   # personal vault and credentials
KDF_TRANSFER_ITERATIONS = 2000000  # transfer vault -- one-time cost
KDF_KEY_SIZE            = 32       # 256-bit key

# ---------------------------------------------------------------------------
# App identity
# ---------------------------------------------------------------------------

APP_NAME             = 'My Secret Message'
APP_VERSION          = '4.0.0'

DISCLAIMER_TEXT = (
    "This project is an experimental proof of concept and is provided "
    "\"as is,\" without warranty of any kind. The software may contain "
    "latent bugs, design flaws, security vulnerabilities, or other "
    "defects that could result in unexpected behavior, data loss, "
    "security compromise, or system failure. By using this software, "
    "the user acknowledges that they have read and understood the "
    "limitations, assumptions, and threat considerations described in "
    "the documentation, including the README and threat model files, "
    "and accepts all risks associated with its use."
)


# ---------------------------------------------------------------------------
# Config file
# Stored unencrypted -- contains only the KDF salt, counters and
# failed attempt tracking. No sensitive data.
# ---------------------------------------------------------------------------

CONFIG_VERSION          = 1
CONFIG_SALT_SIZE        = VAULT_SALT_SIZE
MAX_PASSPHRASE_ATTEMPTS = 10

# ---------------------------------------------------------------------------
# FAILED ATTEMPT LOCKOUT DELAYS
# ---------------------------------------------------------------------------
# Minimum seconds to wait after a failed attempt before the next attempt
# is accepted. Keyed by attempt number (1-indexed). Attempts not listed
# have no enforced delay. Survives quit-and-restart via config.dat timestamp.
# ---------------------------------------------------------------------------
LOCKOUT_DELAYS = {
    6:  30,       # 30 seconds
    7:  60,       # 1 minute
    8:  300,      # 5 minutes
    9:  1800,     # 30 minutes
    10: None,     # wipe -- no delay, handled separately
}

# History display
HISTORY_PAGE_SIZE       = 5    # messages per page in history view

# ---------------------------------------------------------------------------
# Transfer vault
# A temporary vault file encrypted with a short-lived transfer passphrase
# for exchange between Alice and Bob.
# Same format as the personal vault but distinguished by magic bytes.
# ---------------------------------------------------------------------------

TRANSFER_MAGIC = b'LBTRANS2'   # distinguishes transfer from personal vault

# ---------------------------------------------------------------------------
# Wordlist for transfer passphrase generation
# Six words chosen randomly from this list (~56.7 bits).
# Words are short, common, and unambiguous when spoken aloud.
# ---------------------------------------------------------------------------

WORDLIST = [
    'able', 'acid', 'aged', 'also', 'area', 'army', 'away',
    'back', 'ball', 'band', 'bank', 'base', 'bath', 'bear',
    'beat', 'been', 'bell', 'best', 'bill', 'bird', 'blow',
    'blue', 'boat', 'body', 'bolt', 'bond', 'bone', 'book',
    'born', 'both', 'bowl', 'burn', 'bush', 'busy', 'cafe',
    'cage', 'cake', 'call', 'calm', 'came', 'camp', 'card',
    'care', 'cart', 'case', 'cash', 'cast', 'cave', 'cell',
    'chef', 'chip', 'city', 'clam', 'clan', 'clap', 'clay',
    'clip', 'club', 'clue', 'coal', 'coat', 'code', 'coil',
    'coin', 'cold', 'come', 'cook', 'cool', 'cope', 'copy',
    'core', 'corn', 'cost', 'coup', 'cove', 'crew', 'crop',
    'curb', 'cure', 'curl', 'cute', 'dark', 'data', 'date',
    'dawn', 'days', 'dead', 'deal', 'dear', 'debt', 'deck',
    'deed', 'deep', 'deer', 'deny', 'desk', 'dew',  'diet',
    'dirt', 'dish', 'disk', 'dive', 'dock', 'does', 'dome',
    'door', 'dose', 'dove', 'down', 'draw', 'drew', 'drop',
    'drum', 'dual', 'duck', 'dull', 'dune', 'dusk', 'dust',
    'duty', 'each', 'earl', 'earn', 'ease', 'east', 'easy',
    'edge', 'else', 'emit', 'epic', 'even', 'ever', 'evil',
    'exam', 'exit', 'expo', 'face', 'fact', 'fail', 'fair',
    'fall', 'fame', 'farm', 'fast', 'fate', 'fear', 'feat',
    'feed', 'feel', 'feet', 'fell', 'felt', 'fern', 'file',
    'fill', 'film', 'find', 'fine', 'fire', 'firm', 'fish',
    'fist', 'fits', 'flag', 'flat', 'flew', 'flip', 'flow',
    'foam', 'fold', 'folk', 'fond', 'font', 'food', 'fool',
    'ford', 'fore', 'fork', 'form', 'fort', 'foul', 'four',
    'free', 'from', 'fuel', 'full', 'fund', 'fuse', 'gain',
    'game', 'gate', 'gave', 'gaze', 'gear', 'gene', 'gift',
    'give', 'glad', 'glow', 'glue', 'goal', 'goes', 'gold',
    'golf', 'gone', 'good', 'grab', 'gray', 'grew', 'grid',
    'grip', 'grow', 'gulf', 'gust', 'hair', 'half', 'hall',
    'hand', 'hang', 'hard', 'harm', 'harp', 'have', 'hawk',
    'head', 'heal', 'heap', 'heat', 'heel', 'held', 'helm',
    'help', 'herb', 'herd', 'here', 'hero', 'hide', 'high',
    'hill', 'hint', 'hire', 'hold', 'hole', 'home', 'hook',
    'hope', 'horn', 'hose', 'host', 'hour', 'huge', 'hull',
    'hung', 'hunt', 'hurt', 'icon', 'idea', 'idle', 'inch',
    'into', 'iron', 'isle', 'item', 'jade', 'jail', 'jazz',
    'join', 'joke', 'jolt', 'jump', 'june', 'jury', 'just',
    'keen', 'keep', 'kelp', 'kept', 'kern', 'keys', 'kind',
    'king', 'knot', 'know', 'lack', 'lake', 'lamp', 'land',
    'lane', 'lark', 'last', 'late', 'lava', 'lawn', 'lead',
    'leaf', 'lean', 'leap', 'left', 'lend', 'lens', 'lest',
    'lift', 'like', 'lime', 'line', 'link', 'lion', 'list',
    'live', 'load', 'loan', 'lock', 'loft', 'long', 'look',
    'loom', 'loop', 'lore', 'lose', 'loss', 'lost', 'loud',
    'love', 'luck', 'lull', 'lump', 'lung', 'lure', 'mace',
    'made', 'mail', 'main', 'make', 'mall', 'malt', 'many',
    'mark', 'mars', 'mast', 'math', 'maze', 'meal', 'mean',
    'meet', 'melt', 'memo', 'menu', 'mesh', 'mild', 'mile',
    'milk', 'mill', 'mine', 'mint', 'miss', 'mist', 'mode',
    'mole', 'mood', 'moon', 'more', 'most', 'move', 'much',
    'mule', 'must', 'myth', 'nail', 'name', 'navy', 'near',
    'neck', 'need', 'nest', 'next', 'nice', 'nine', 'node',
    'none', 'noon', 'norm', 'nose', 'note', 'nova', 'null',
    'oath', 'obey', 'odds', 'once', 'only', 'open', 'oval',
    'oven', 'over', 'pace', 'pack', 'page', 'paid', 'pain',
    'pair', 'pale', 'palm', 'park', 'part', 'pass', 'past',
    'path', 'pave', 'peak', 'pear', 'peat', 'peel', 'peer',
    'pick', 'pier', 'pile', 'pine', 'pink', 'pipe', 'plan',
    'play', 'plot', 'plow', 'plug', 'plum', 'plus', 'poem',
    'poet', 'pole', 'poll', 'pond', 'pool', 'poor', 'pore',
    'port', 'pose', 'post', 'pour', 'prey', 'prop', 'pull',
    'pump', 'pure', 'push', 'quit', 'race', 'rack', 'rage',
    'raid', 'rail', 'rain', 'rake', 'ramp', 'rang', 'rank',
    'rare', 'rata', 'rate', 'read', 'real', 'reap', 'reed',
    'reef', 'reel', 'rely', 'rent', 'rest', 'rice', 'rich',
    'ride', 'ring', 'riot', 'rise', 'risk', 'road', 'roam',
    'roar', 'robe', 'rock', 'rode', 'role', 'roll', 'roof',
    'room', 'root', 'rope', 'rose', 'ruin', 'rule', 'rung',
    'rush', 'rust', 'safe', 'sage', 'sail', 'sake', 'salt',
    'same', 'sand', 'sane', 'sang', 'save', 'scan', 'seal',
    'seam', 'seat', 'seed', 'seek', 'seem', 'seen', 'self',
    'sell', 'send', 'sent', 'shed', 'ship', 'shoe', 'shop',
    'show', 'shut', 'sick', 'side', 'sigh', 'sign', 'silk',
    'silo', 'sing', 'sink', 'site', 'size', 'skin', 'skip',
    'slab', 'slam', 'slap', 'slim', 'slip', 'slow', 'slug',
    'snap', 'snow', 'soak', 'soar', 'sock', 'soft', 'soil',
    'sold', 'sole', 'some', 'song', 'soon', 'sort', 'soul',
    'soup', 'span', 'spin', 'spot', 'spur', 'star', 'stay',
    'stem', 'step', 'stew', 'stir', 'stop', 'stub', 'such',
    'suit', 'sung', 'sunk', 'sure', 'surf', 'swan', 'swap',
    'sway', 'swim', 'tail', 'tale', 'tall', 'tang', 'tank',
    'tape', 'task', 'team', 'tear', 'tell', 'tend', 'tent',
    'term', 'test', 'text', 'than', 'that', 'them', 'then',
    'they', 'thin', 'this', 'tide', 'tier', 'till', 'tilt',
    'time', 'tiny', 'tire', 'toad', 'toil', 'told', 'toll',
    'tomb', 'tone', 'tool', 'tops', 'tore', 'torn', 'toss',
    'tour', 'town', 'trap', 'tray', 'trek', 'trim', 'trio',
    'trip', 'trod', 'true', 'tube', 'tuck', 'tuna', 'tune',
    'turf', 'turn', 'tusk', 'twin', 'type', 'upon', 'used',
    'vale', 'vary', 'vast', 'veil', 'vein', 'very', 'view',
    'vine', 'void', 'volt', 'vote', 'wade', 'wage', 'wake',
    'walk', 'wall', 'wand', 'warm', 'wary', 'wave', 'weak',
    'weal', 'weed', 'well', 'went', 'were', 'west', 'what',
    'when', 'whom', 'wide', 'wild', 'will', 'wind', 'wine',
    'wing', 'wire', 'wise', 'wish', 'with', 'woke', 'wolf',
    'wood', 'wool', 'word', 'wore', 'work', 'worm', 'worn',
    'wrap', 'wren', 'yard', 'yarn', 'year', 'your', 'zeal',
    'zero', 'zinc', 'zone',
]

# Confirm wordlist has enough words for adequate entropy.
# 6 words from this list. Checked at import time.
assert len(WORDLIST) >= 256, (
    f"Wordlist too small: {len(WORDLIST)} words. "
    "Need at least 256 for adequate transfer passphrase entropy."
)

# ---------------------------------------------------------------------------
# Platform detection
# Used to set the data directory path.
# ---------------------------------------------------------------------------

def is_pythonista() -> bool:
    """
    Returns True if running inside Pythonista on iPad.
    Returns False if running on Mac or any other platform.

    Detection method: Pythonista includes a 'console' module
    that does not exist in standard Python.
    """
    try:
        import console   # Pythonista-specific module
        return True
    except ImportError:
        return False
