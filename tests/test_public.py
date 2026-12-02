"""Public smoke tests for CMP message handling."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from cmp_pki import (
    classify_status,
    evaluate,
    next_state,
    normalize_entity,
    parse_message,
    verify_protection,
)

SECRET = "s3cr3t"
BODY = "issue certificate"


def signed(pv="2", sender="acme-root", recip="acme-leaf", transid="a1b2c3d4e5f60718",
           status=0, body=BODY, secret=SECRET):
    raw = "|".join([pv, sender, recip, transid.lower(), str(int(status)), body]).encode("ascii")
    digest = hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()
    return "\n".join([
        "pv: " + pv,
        "sender: " + sender,
        "recip: " + recip,
        "transid: " + transid,
        "status: " + str(int(status)),
        "body: " + body,
        "protection: " + digest,
    ])


def flip_tail(text):
    return text[:-1] + ("0" if text[-1] != "0" else "1")


def test_header_fields_identity_and_version() -> None:
    message = parse_message(signed(transid="A1B2C3D4E5F60718"))
    assert message["transid"] == "a1b2c3d4e5f60718"
    assert message["status"] == 0
    assert message["pv"] == "2"
    assert message["fields"][0] == "body"
    assert len(message["protection"]) == 64
    with pytest.raises(ValueError):
        parse_message(signed(pv="1"))
    with pytest.raises(ValueError):
        parse_message(signed(pv="3"))
    with pytest.raises(ValueError):
        parse_message(signed(transid="a1b2c3d4"))
    with pytest.raises(ValueError):
        parse_message(signed(sender="same", recip="same"))
    with pytest.raises(ValueError):
        parse_message(signed() + "\ntransid: ffffffffffffffff")
    with pytest.raises(ValueError):
        parse_message(signed(status=5))


def test_entity_normalisation_and_duplicates() -> None:
    assert normalize_entity("cn=leaf, o=Acme, c=CN") == "CN=leaf,O=Acme,C=CN"
    assert normalize_entity("CN=leaf") == "CN=leaf"
    with pytest.raises(ValueError):
        normalize_entity("CN=leaf,cn=other")
    with pytest.raises(ValueError):
        normalize_entity("O=Acme")
    with pytest.raises(ValueError):
        normalize_entity("CN=leaf,C=Chn")
    with pytest.raises(ValueError):
        normalize_entity("CN=a,OU=b,O=c,C=CN,DC=d,EMAIL=e,CN=f")


def test_protection_covers_the_whole_digest() -> None:
    message = parse_message(signed())
    assert verify_protection(message, SECRET) is True
    assert verify_protection(message, "other") is False
    digest = message["protection"]
    tampered = dict(message, protection=digest[:16] + "0" * 48)
    assert verify_protection(tampered, SECRET) is False
    assert verify_protection(dict(message, protection=digest.upper()), SECRET) is True
    assert verify_protection(dict(message, protection=""), SECRET) is False
    assert verify_protection(parse_message(flip_tail(signed())), SECRET) is False


def test_transaction_machine_rolls_back_on_abort() -> None:
    assert next_state("idle", "request") == "waiting"
    assert next_state("waiting", "accept") == "confirmed"
    assert next_state("waiting", "reject") == "rejected"
    assert next_state("waiting", "abort") == "idle"
    with pytest.raises(ValueError):
        next_state("confirmed", "abort")
    with pytest.raises(ValueError):
        next_state("rejected", "request")
    with pytest.raises(ValueError):
        next_state("idle", "accept")


def test_evaluate_is_ordered_and_atomic() -> None:
    ctx = {"state": "waiting", "event": "accept", "secret": SECRET,
           "entity": "CN=leaf,O=Acme,C=CN"}
    assert evaluate(signed(), ctx) == {
        "verdict": "accepted",
        "stage": "settle",
        "reason": "",
        "status": "accepted",
        "protected": True,
        "state": "confirmed",
    }
    assert evaluate(signed(pv="1"), ctx)["stage"] == "parse"
    assert evaluate(signed(transid="a1b2c3d4"), ctx)["stage"] == "parse"
    out = evaluate(flip_tail(signed()), ctx)
    assert (out["stage"], out["reason"], out["state"]) == ("protection", "bad_protection", "waiting")
    assert out["verdict"] == "none" and out["protected"] is False
    mismatch = evaluate(signed(), {"state": "idle", "event": "accept", "secret": SECRET,
                                  "entity": "CN=leaf"})
    assert (mismatch["stage"], mismatch["reason"], mismatch["state"]) == ("transition", "event_mismatch", "idle")
    assert classify_status(3) == "waiting"
    with pytest.raises(ValueError):
        classify_status(1)