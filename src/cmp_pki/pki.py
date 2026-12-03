"""CMP message parsing, entity normalisation, protection and transaction settling.

A message is a newline separated ``key: value`` list.  The protection tag is an
HMAC-SHA256 over the canonical order ``pv|sender|recip|transid|status|body``.
The transaction machine only leaves ``idle`` through ``request``, only settles
``waiting`` through ``accept`` or ``reject``, and ``abort`` rolls the group back
to ``idle``.  ``evaluate`` runs parse, entity, protection, status, transition and
settle in that order; a failed stage publishes nothing but its own marker.
"""

from __future__ import annotations

import hashlib
import hmac

VERSION = "2"
MAX_BODY = 4096
MAX_ENTITY = 6
STATUS_NAMES = {0: "accepted", 2: "rejection", 3: "waiting"}
STATES = ("idle", "waiting", "confirmed", "rejected")
EVENTS = ("request", "accept", "reject", "abort")
TERMINAL = ("confirmed", "rejected")
_ACTIONS = {
    "accepted": ("waiting", "accept"),
    "rejection": ("waiting", "reject"),
    "waiting": ("idle", "request"),
}
_TRANSITIONS = {
    ("idle", "request"): "waiting",
    ("waiting", "accept"): "confirmed",
    ("waiting", "reject"): "rejected",
    ("waiting", "abort"): "idle",
}
_ATTRS = ("CN", "O", "OU", "C", "DC", "EMAIL")
_NAME_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 .-")
_STATUS_TOKENS = {token: int(token) for token in ("0", "2", "3")}
_HEX = set("0123456789abcdef")
_ERROR = "invalid cmp message"


def canonical(message):
    """Return the byte string that the protection tag authenticates."""
    return "|".join(
        (
            message["pv"],
            message["sender"],
            message["recip"],
            message["transid"],
            str(message["status"]),
            message["body"],
        )
    ).encode("ascii")


def parse_message(text):
    """Parse the header block; duplicates, ranges and identity are enforced."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    fields = {}
    seen = []
    for line in text.split("\n"):
        line = line.strip()
        if not line:
            continue
        key, separator, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if not separator or not key or not value:
            raise ValueError(_ERROR)
        if key in fields:
            raise ValueError(_ERROR)
        fields[key] = value
        seen.append(key)
    for name in ("pv", "sender", "recip", "transid", "status", "body"):
        if name not in fields:
            raise ValueError(_ERROR)
    if fields["pv"] != VERSION:
        raise ValueError(_ERROR)
    if fields["sender"] == fields["recip"]:
        raise ValueError(_ERROR)
    transid = fields["transid"].lower()
    if len(transid) != 16 or not set(transid) <= _HEX:
        raise ValueError(_ERROR)
    if fields["status"] not in _STATUS_TOKENS:
        raise ValueError(_ERROR)
    status = _STATUS_TOKENS[fields["status"]]
    if status not in STATUS_NAMES:
        raise ValueError(_ERROR)
    if not 1 <= len(fields["body"]) <= MAX_BODY:
        raise ValueError(_ERROR)
    protection = fields.get("protection", "").lower()
    if protection and (len(protection) != 64 or not set(protection) <= _HEX):
        raise ValueError(_ERROR)
    return {
        "pv": VERSION,
        "sender": fields["sender"],
        "recip": fields["recip"],
        "transid": transid,
        "status": status,
        "body": fields["body"],
        "protection": protection,
        "fields": tuple(sorted(seen)),
    }


def normalize_entity(name):
    """Return a canonical entity name with upper case attribute types."""
    if not isinstance(name, str):
        raise ValueError(_ERROR)
    parts = [part.strip() for part in name.split(",")]
    if not 1 <= len(parts) <= MAX_ENTITY:
        raise ValueError(_ERROR)
    out = []
    kinds = []
    for part in parts:
        attribute, separator, value = part.partition("=")
        attribute = attribute.strip().upper()
        value = " ".join(value.split())
        if not separator or attribute not in _ATTRS:
            raise ValueError(_ERROR)
        if not 1 <= len(value) <= 64 or not set(value) <= _NAME_CHARS:
            raise ValueError(_ERROR)
        if attribute in kinds:
            raise ValueError(_ERROR)
        kinds.append(attribute)
        out.append(attribute + "=" + value)
    if "CN" not in kinds:
        raise ValueError(_ERROR)
    if "C" in kinds:
        country = out[kinds.index("C")].split("=", 1)[1]
        if len(country) != 2 or not country.isalpha() or not country.isupper():
            raise ValueError(_ERROR)
    return ",".join(out)


def verify_protection(message, secret):
    """Return True when the tag equals the HMAC-SHA256 of the canonical form."""
    if not isinstance(secret, str) or not secret:
        raise ValueError(_ERROR)
    protection = message["protection"].lower()
    if len(protection) != 64 or not set(protection) <= _HEX:
        return False
    expected = hmac.new(secret.encode("utf-8"), canonical(message), hashlib.sha256).hexdigest()
    return hmac.compare_digest(protection, expected)


def classify_status(code):
    """Map a PKIStatus integer onto its name and reject unknown codes."""
    if isinstance(code, bool) or not isinstance(code, int):
        raise ValueError(_ERROR)
    if code not in STATUS_NAMES:
        raise ValueError(_ERROR)
    return STATUS_NAMES[code]


def next_state(state, event):
    """Return the successor state; terminal states and stray events raise."""
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL:
        raise ValueError(_ERROR)
    try:
        return _TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def evaluate(text, ctx):
    """Run the six ordered stages and return an atomic result dictionary."""
    result = {
        "verdict": "none",
        "stage": "parse",
        "reason": "malformed",
        "status": None,
        "protected": False,
        "state": None,
    }
    try:
        message = parse_message(text)
        state = ctx["state"]
        event = ctx["event"]
        secret = ctx["secret"]
    except (ValueError, KeyError, TypeError):
        return result
    if state not in STATES:
        return result
    result["state"] = state
    result["stage"] = "entity"
    result["reason"] = "bad_entity"
    try:
        normalize_entity(ctx["entity"])
    except (ValueError, KeyError, TypeError):
        return result
    result["stage"] = "protection"
    result["reason"] = "unprotected"
    try:
        protected = verify_protection(message, secret)
    except (ValueError, KeyError, TypeError):
        return result
    if not protected:
        result["reason"] = "bad_protection"
        return result
    result["protected"] = True
    result["stage"] = "status"
    result["reason"] = "bad_status"
    try:
        verdict = classify_status(message["status"])
    except ValueError:
        return result
    result["status"] = verdict
    result["stage"] = "transition"
    result["reason"] = "event_mismatch"
    required_state, required_event = _ACTIONS[verdict]
    if state != required_state or event != required_event:
        return result
    result["stage"] = "state"
    result["reason"] = "bad_transition"
    try:
        settled = next_state(state, event)
    except ValueError:
        return result
    result["state"] = settled
    result["stage"] = "settle"
    result["reason"] = ""
    result["verdict"] = verdict
    return result