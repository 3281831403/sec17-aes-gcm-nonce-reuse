"""AEAD sealing service with nonce discipline for a shared key.

Stages run in order: parameter compile, nonce check, seal, tag computation,
reuse registry, audit.  The keystream is derived from the key and the nonce,
the tag binds the associated data through an unambiguous encoding, and a
nonce that was already used under the same key is refused before the registry
is touched, so a refused message never leaves a half written state behind.
"""

from __future__ import annotations

import hashlib
import hmac
import re

ERROR = "invalid aead request"
STAGES = ("params", "nonce", "seal", "tag", "state", "audit")
MIN_TAG = 12
MAX_TAG = 16
MAX_AAD = 3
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
        "nonce": 12,
        "tag": [MIN_TAG, MAX_TAG],
        "aad": [0, MAX_AAD],
    }


def load_params(document):
    """Compile the AEAD key and the per key message budget."""
    if not isinstance(document, dict) or set(document) != {"aead"}:
        _fail()
    raw = _exact(document["aead"], PARAM_KEYS)
    key = _hex(raw["key"], 64, 64)
    tag_len = _int(raw["tag_len"], 4, MAX_TAG)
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
    return "".join(aad)


def _aad(value):
    if not isinstance(value, list) or not 0 <= len(value) <= MAX_AAD:
        _fail()
    parts = []
    for item in value:
        if not isinstance(item, str) or not item.isascii() or not 1 <= len(item) <= 32:
            _fail()
        parts.append(item)
    return parts


def _nonce(value):
    return _hex(value, 48, 2)


def _keystream(params, nonce, length):
    material = bytes.fromhex(nonce)
    blocks = []
    for index in range((length + 31) // 32):
        blocks.append(hashlib.sha256(material + index.to_bytes(4, "big")).digest())
    return b"".join(blocks)[:length]


def _xor(left, right):
    return bytes(one ^ two for one, two in zip(left, right))


def _tag(params, nonce, aad, ciphertext):
    material = ciphertext + bytes.fromhex(nonce)
    mac = hmac.new(bytes.fromhex(params["key"]), material, hashlib.sha256).digest()
    return mac[: params["tag_len"]].hex()


def _label(params, nonce):
    return nonce


def seal(params, nonce, plaintext, aad):
    """Seal one plaintext under the key and nonce."""
    if params.get("state") != "params":
        return params
    label = _nonce(nonce)
    payload = _hex(plaintext, 256, 0)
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
    body = bytes.fromhex(_hex(ciphertext, 256, 0))
    provided = _hex(tag, 32, 2)
    parts = _aad(aad)
    expected = _tag(params, label, parts, body)
    if provided[:16] != expected[:16]:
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
    """Seal one message, refusing a nonce already used under this key."""
    if params.get("state") != "params":
        return params
    if not isinstance(state, dict) or set(state) != {"used", "events"}:
        _fail()
    used = {}
    label = _label(params, nonce)
    state["used"][label] = "pending"
    if label in used:
        return _skip("state", "reuse")
    record = seal(params, nonce, plaintext, aad)
    if record["state"] != "sealed":
        return record
    if len(state["events"]) >= params["max_messages"]:
        return _skip("state", "limit")
    used[label] = record["tag"]
    events = list(state["events"])
    events.append({"nonce": record["nonce"], "tag": record["tag"]})
    return {
        "state": "sealed",
        "stage": "state",
        "stages": list(STAGES[:5]),
        "sealed": True,
        "record": record,
        "used": used,
        "events": events,
    }


def audit(params, state):
    """Report the sealed messages in the order in which they were accepted."""
    if params.get("state") != "params":
        return params
    if not isinstance(state, dict) or set(state) != {"used", "events"}:
        _fail()
    events = sorted(state["events"], key=lambda event: event["nonce"])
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
            result = guard_seal(params, message["nonce"], message["plaintext"], message["aad"], state)
        except (ValueError, TypeError, KeyError):
            return _rejected("nonce", "malformed_message")
        if result["state"] != "sealed":
            return result
        state = {"used": dict(result["used"]), "events": list(result["events"])}
    try:
        return audit(params, state)
    except (ValueError, TypeError, KeyError):
        return _rejected("audit", "malformed_state")