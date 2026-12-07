"""AEAD sealing service with nonce discipline for a shared key.

Stages run in order: parameter compile, nonce check, seal, tag computation,
reuse registry, audit.  Every guarantee in the protocol clause is enforced
here:

* the nonce is exactly a 12-byte (24 hex character) lowercase hex string;
* the configured tag length is in [12, 16] bytes and the key is exactly
  32 bytes (64 hex characters);
* the keystream is derived from *both* the key and the nonce, so the same
  nonce under different keys yields different ciphertext;
* the tag is an HMAC over ciphertext, nonce and an unambiguous, length-prefixed
  encoding of the associated data; tags are compared whole-string with a
  constant-time comparison and any truncated/wrong-width tag is refused;
* the reuse registry is keyed by ``key prefix + nonce`` and accumulates
  across calls (including duplicates inside one batch); a refused call never
  mutates the caller's registry or event tables;
* audit events are reported in acceptance order and the audit digest is
  derived from the emitted tags.
"""

from __future__ import annotations

import hashlib
import hmac
import re

ERROR = "invalid aead request"
STAGES = ("params", "nonce", "seal", "tag", "state", "audit")
MIN_TAG = 12
MAX_TAG = 16
KEY_BYTES = 32
KEY_HEX_LEN = KEY_BYTES * 2
NONCE_BYTES = 12
NONCE_HEX_LEN = NONCE_BYTES * 2
# Number of leading hex characters of the key used in the registry accounting
# key ("key prefix + nonce").  Sixteen hex chars are the first 8 key bytes; the
# fixed width keeps the composite key unambiguous.
KEY_PREFIX_CHARS = 16
MAX_AAD = 3
MAX_AAD_ITEM = 32
MAX_PLAINTEXT_HEX = 256
MAX_MESSAGES = 4
HEX = re.compile(r"^[0-9a-f]+$")
PARAM_KEYS = ("key", "tag_len", "max_messages")
MESSAGE_KEYS = ("nonce", "plaintext", "aad")


def _fail():
    raise ValueError(ERROR)


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _hex(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii() or len(value) % 2:
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    if HEX.match(value) is None:
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "sealed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "sealed": False,
        "reason": reason,
    }


def profile():
    """Report stage order, the nonce width and the tag envelope."""
    return {
        "stages": list(STAGES),
        "nonce": NONCE_BYTES,
        "tag": [MIN_TAG, MAX_TAG],
        "aad": [0, MAX_AAD],
    }


def load_params(document):
    """Compile the AEAD key, tag width and per key message budget."""
    if not isinstance(document, dict) or set(document) != {"aead"}:
        _fail()
    raw = _exact(document["aead"], PARAM_KEYS)
    # Key is fixed at exactly 32 bytes (64 hex characters).
    key = _hex(raw["key"], KEY_HEX_LEN, KEY_HEX_LEN)
    # Tag length must be 12..16 bytes; below 12 is a configuration malformed.
    tag_len = _int(raw["tag_len"], MIN_TAG, MAX_TAG)
    limit = _int(raw["max_messages"], 1, MAX_MESSAGES)
    return {
        "state": "params",
        "stage": "params",
        "stages": list(STAGES[:1]),
        "key": key,
        "tag_len": tag_len,
        "max_messages": limit,
    }


def _canonical(aad):
    """Unambiguous AAD encoding.

    Every item is rendered as ``<decimal length>:<content>`` and the rendered
    items are concatenated.  A bare concatenation ("".join) would make the
    partitions ``["ab", "c"]`` and ``["a", "bc"]`` collapse to the same byte
    string and therefore the same authentication tag; the length prefix makes
    every item boundary recoverable and keeps different partitions distinct.
    """
    return "".join(f"{len(item)}:{item}" for item in aad).encode("ascii")


def _aad(value):
    if not isinstance(value, list) or not 0 <= len(value) <= MAX_AAD:
        _fail()
    parts = []
    for item in value:
        if not isinstance(item, str) or not item.isascii() or not 1 <= len(item) <= MAX_AAD_ITEM:
            _fail()
        parts.append(item)
    return parts


def _nonce(value):
    # A nonce is exactly twelve bytes: twenty-four hex characters.  Any other
    # width is a malformed request and is rejected at the nonce stage.
    return _hex(value, NONCE_HEX_LEN, NONCE_HEX_LEN)


def _keystream(params, nonce, length):
    """Key stream bound to both the key and the nonce.

    Each 32-byte block is SHA-256 over ``key || nonce || counter``, so the
    same nonce under a different key produces a completely different stream
    (and hence different ciphertext), while identical inputs stay deterministic.
    """
    key_material = bytes.fromhex(params["key"])
    nonce_material = bytes.fromhex(nonce)
    blocks = []
    for index in range((length + 31) // 32):
        blocks.append(
            hashlib.sha256(
                key_material + nonce_material + index.to_bytes(4, "big")
            ).digest()
        )
    return b"".join(blocks)[:length]


def _xor(left, right):
    return bytes(one ^ two for one, two in zip(left, right))


def _tag(params, nonce, aad, ciphertext):
    """Authenticate ciphertext together with nonce and canonical AAD."""
    key = bytes.fromhex(params["key"])
    material = (
        ciphertext
        + bytes.fromhex(nonce)
        + _canonical(aad)
    )
    mac = hmac.new(key, material, hashlib.sha256).digest()
    return mac[: params["tag_len"]].hex()


def _read_tag(tag, tag_len):
    """Validate a presented tag: exact configured width and hex alphabet.

    Returns the normalized lowercase hex string, or ``None`` when the tag is
    malformed or truncated.  A truncated tag is an authentication failure and
    must be refused by the tag stage rather than compared on a prefix.
    """
    expected_len = tag_len * 2
    if not isinstance(tag, str) or not tag.isascii() or len(tag) != expected_len:
        return None
    if HEX.match(tag) is None:
        return None
    return tag


def _label(params, nonce):
    """Accounting label for the reuse registry: key prefix plus nonce.

    Using only the nonce would conflate legitimate uses of the same nonce under
    different keys; prefixing key material keeps per-key nonce spaces separate.
    """
    return params["key"][:KEY_PREFIX_CHARS] + ":" + nonce


# Descriptive alias for the registry accounting key.
_registry_key = _label


def seal(params, nonce, plaintext, aad):
    """Seal one plaintext under the key and nonce."""
    if params.get("state") != "params":
        return params
    label = _nonce(nonce)
    payload = _hex(plaintext, MAX_PLAINTEXT_HEX, 0)
    parts = _aad(aad)
    body = bytes.fromhex(payload)
    stream = _keystream(params, label, len(body))
    ciphertext = _xor(body, stream)
    return {
        "state": "sealed",
        "stage": "seal",
        "stages": list(STAGES[:3]),
        "sealed": True,
        "nonce": label,
        "ciphertext": ciphertext.hex(),
        "tag": _tag(params, label, parts, ciphertext),
    }


def open_message(params, nonce, ciphertext, tag, aad):
    """Verify the tag and recover the plaintext."""
    if params.get("state") != "params":
        return params
    label = _nonce(nonce)
    body = bytes.fromhex(_hex(ciphertext, MAX_PLAINTEXT_HEX, 0))
    parts = _aad(aad)
    provided = _read_tag(tag, params["tag_len"])
    expected = _tag(params, label, parts, body)
    # Whole-string, character-by-character comparison.  A prefix that matches
    # (or a truncated tag of a different width) never counts as verification.
    if provided is None or not hmac.compare_digest(provided, expected):
        return _skip("tag", "tag")
    stream = _keystream(params, label, len(body))
    return {
        "state": "opened",
        "stage": "tag",
        "stages": list(STAGES[:4]),
        "sealed": True,
        "plaintext": _xor(body, stream).hex(),
    }


def guard_seal(params, nonce, plaintext, aad, state):
    """Seal one message, refusing a nonce already used under this key.

    ``state`` is the cumulative ``{"used": {registry_key: tag}, "events": [...]}``
    carrier.  All validation and refusal checks happen before the carrier is
    touched, so a rejected call (reuse or budget limit) leaves the caller's
    registry and event tables exactly as they were.  On acceptance the carrier
    is updated in place and returned.
    """
    if params.get("state") != "params":
        return params
    if not isinstance(state, dict) or set(state) != {"used", "events"}:
        _fail()

    # Run the nonce/seal/tag stages first: malformed messages raise before any
    # state-stage decision, and the produced record carries the canonical tag.
    record = seal(params, nonce, plaintext, aad)
    if record["state"] != "sealed":
        return record

    label = _label(params, record["nonce"])

    # Freshness: the same key-prefixed nonce may only be accepted once.  The
    # registry accumulates across calls (and therefore within one batch too).
    if label in state["used"]:
        return _skip("state", "reuse")

    # Per-key message budget; a limit refusal must not write anything.
    if len(state["events"]) >= params["max_messages"]:
        return _skip("state", "limit")

    # Commit only after every refusal condition has been cleared.
    state["used"][label] = record["tag"]
    state["events"].append({"nonce": record["nonce"], "tag": record["tag"]})

    return {
        "state": "sealed",
        "stage": "state",
        "stages": list(STAGES[:5]),
        "sealed": True,
        "record": record,
        "used": state["used"],
        "events": state["events"],
    }


def audit(params, state):
    """Report the sealed messages in the order in which they were accepted."""
    if params.get("state") != "params":
        return params
    if not isinstance(state, dict) or set(state) != {"used", "events"}:
        _fail()
    # Acceptance order is insertion order; never sort by nonce.
    events = list(state["events"])
    return {
        "state": "audited",
        "stage": "audit",
        "stages": list(STAGES),
        "sealed": True,
        "count": len(events),
        "events": [dict(event) for event in events],
        "fingerprint": "aead_" + hashlib.sha256(
            "|".join(event["tag"] for event in events).encode("ascii")
        ).hexdigest()[:20],
    }


def run_seal(document, messages):
    """Drive params, nonce, seal, tag, state and audit for every message."""
    try:
        params = load_params(document)
        batch = list(messages)
        if not 1 <= len(batch) <= MAX_MESSAGES:
            _fail()
    except (ValueError, TypeError):
        return _rejected("params", "malformed_params")
    state = {"used": {}, "events": []}
    for item in batch:
        try:
            message = _exact(item, MESSAGE_KEYS)
            result = guard_seal(
                params, message["nonce"], message["plaintext"], message["aad"], state
            )
        except (ValueError, TypeError, KeyError):
            return _rejected("nonce", "malformed_message")
        if result["state"] != "sealed":
            return result
        # Thread cumulative tables forward as fresh copies for the next item.
        state = {"used": dict(result["used"]), "events": list(result["events"])}
    try:
        return audit(params, state)
    except (ValueError, TypeError, KeyError):
        return _rejected("audit", "malformed_state")
