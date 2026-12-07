"""Public acceptance tests for AEAD nonce discipline."""

from __future__ import annotations

import pytest

from gcmseal import (
    STAGES,
    audit,
    guard_seal,
    load_params,
    open_message,
    profile,
    run_seal,
    seal,
)

KEY = "11" * 32
OTHER_KEY = "22" * 32
NONCE = "aabbccddeeff001122334455"
PLAINTEXT = "deadbeef"
AAD = ["x", "y"]


def doc(**over):
    raw = {"key": KEY, "tag_len": 16, "max_messages": 4}
    raw.update(over)
    return {"aead": raw}


def params(**over):
    return load_params(doc(**over))


def empty_state():
    return {"used": {}, "events": []}


def test_round_trip_and_key_separation():
    sealed = seal(params(), NONCE, PLAINTEXT, AAD)
    assert sealed["state"] == "sealed" and sealed["ciphertext"] != PLAINTEXT
    opened = open_message(params(), NONCE, sealed["ciphertext"], sealed["tag"], AAD)
    assert opened["state"] == "opened" and opened["plaintext"] == PLAINTEXT
    assert profile()["stages"] == list(STAGES)

    other = seal(params(key=OTHER_KEY), NONCE, PLAINTEXT, AAD)
    assert other["ciphertext"] != sealed["ciphertext"]


def test_tag_is_compared_in_full():
    sealed = seal(params(), NONCE, PLAINTEXT, AAD)
    tag = sealed["tag"]
    tail = ("0" if tag[-1] != "0" else "1")
    forged = tag[:-1] + tail
    assert forged[:16] == tag[:16]
    assert open_message(params(), NONCE, sealed["ciphertext"], forged, AAD)["state"] == "skipped"


def test_associated_data_is_bound_without_ambiguity():
    sealed = seal(params(), NONCE, PLAINTEXT, AAD)
    changed = open_message(params(), NONCE, sealed["ciphertext"], sealed["tag"], ["x", "z"])
    assert changed["state"] == "skipped" and changed["reason"] == "tag"

    split = seal(params(), NONCE, PLAINTEXT, ["ab", "c"])
    swapped = open_message(params(), NONCE, split["ciphertext"], split["tag"], ["a", "bc"])
    assert swapped["state"] == "skipped" and swapped["reason"] == "tag"


def test_nonce_reuse_is_refused_per_key():
    first = guard_seal(params(), NONCE, PLAINTEXT, AAD, empty_state())
    assert first["state"] == "sealed"
    again = guard_seal(params(), NONCE, PLAINTEXT, AAD, {"used": first["used"], "events": first["events"]})
    assert again["state"] == "skipped" and again["reason"] == "reuse"

    other_key = guard_seal(params(key=OTHER_KEY), NONCE, PLAINTEXT, AAD,
                           {"used": first["used"], "events": first["events"]})
    assert other_key["state"] == "sealed"


def test_parameters_audit_order_and_rollback():
    with pytest.raises(ValueError):
        load_params(doc(tag_len=4))
    with pytest.raises(ValueError):
        seal(params(), "aabbccddeeff", PLAINTEXT, AAD)

    messages = [
        {"nonce": "0f" * 12, "plaintext": "01", "aad": []},
        {"nonce": "0a" * 12, "plaintext": "02", "aad": []},
        {"nonce": "0b" * 12, "plaintext": "03", "aad": []},
    ]
    run = run_seal(doc(), messages)
    assert run["state"] == "audited" and run["count"] == 3
    assert [event["nonce"] for event in run["events"]] == [item["nonce"] for item in messages]

    state = empty_state()
    one = guard_seal(params(max_messages=1), NONCE, PLAINTEXT, AAD, state)
    limit = guard_seal(params(max_messages=1), "0e" * 12, "deadbeee", AAD,
                       {"used": one["used"], "events": one["events"]})
    assert limit["state"] == "skipped" and limit["reason"] == "limit"
    assert limit["stages"] == list(STAGES[:5])