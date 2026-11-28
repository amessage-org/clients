"""aMessage's encrypted groups: envelope version 3, and the signed record of who is in a group.

A port of packages/core/src/e2e/group.ts. docs/design/group-chats.md says the same in words, and
the tests reproduce test-vectors/group-chats-vectors.json.

The sender seals the words once with a fresh 32-byte message key (ChaCha20-Poly1305), and seals that
key to each other member's key for the day with the version 2 suite. Every change to who is in the
group is a statement signed by whoever made it; members check the record back to its creator.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import datetime, timezone
from typing import Callable, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from .e2e import (
    ENC_BYTES,
    SUITE,
    _b64url,
    _hex,
    _payload_json,
    b64,
    commitment,
    fingerprint,
    hpke_open,
    hpke_seal,
    iso,
    sign_with,
    unb64,
    verify_with,
)

GROUP_VERSION = 3
MAX_GROUP_ENVELOPE_BYTES = 65536
GROUP_INFO = b"amessage e2e v3 group key"
_NONCE_BYTES = 12
_SEALED_KEY_BYTES = 48
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_CHANGES = ("create", "add", "leave", "remove", "admin", "rename")


def group_envelope_statement(e: dict) -> str:
    """What a group sender signs: one line per key copy, in the envelope's order."""
    return "\n".join(
        [
            "amessage e2e v3 group envelope",
            e["suite"],
            e["group"],
            str(e["seq"]),
            e["sender_key"],
            e["nonce"],
            e["ct"],
            e["key_hash"],
            e["commitment"],
            *[f"{k['recipient_key']} {k['enc']} {k['ct']}" for k in e["keys"]],
        ]
    )


def key_associated_data(group: str, sender_key: str, recipient_key: str, key_hash_: str) -> bytes:
    return f"amessage e2e v3 group key\n{group}\n{sender_key}\n{recipient_key}\n{key_hash_}".encode()


def body_associated_data(group: str, seq: int, sender_key: str) -> bytes:
    return f"amessage e2e v3 group message\n{group}\n{seq}\n{sender_key}".encode()


def key_hash(message_key: bytes) -> str:
    return b64(hashlib.sha256(message_key).digest())


def seal_group_message(
    text: str,
    sender: str,
    group: str,
    seq: int,
    members: list[str],
    identity_private: bytes,
    identity_public: bytes,
    recipient_keys: list[dict],
    now: Optional[datetime] = None,
    message_key: Optional[bytes] = None,
    nonce: Optional[bytes] = None,
    franking_key: Optional[bytes] = None,
) -> dict:
    """Seals one group message on this machine, never aMessage's. The last four fix parts for
    tests only."""
    message_key = os.urandom(32) if message_key is None else message_key
    nonce = os.urandom(_NONCE_BYTES) if nonce is None else nonce
    franking_key = os.urandom(32) if franking_key is None else franking_key
    sender_key = fingerprint(identity_public)
    hashed = key_hash(message_key)
    payload = {
        "text": text,
        "from": sender,
        "group": group,
        "seq": seq,
        "members": sorted(set(members)),
        "sent_at": iso(now or datetime.now(timezone.utc)),
        "franking_key": b64(franking_key),
    }
    ct = ChaCha20Poly1305(message_key).encrypt(nonce, _payload_json(payload), body_associated_data(group, seq, sender_key))
    keys = []
    for recipient in recipient_keys:
        enc, sealed = hpke_seal(
            unb64(recipient["public_key"]),
            GROUP_INFO,
            key_associated_data(group, sender_key, recipient["key_id"], hashed),
            message_key,
        )
        keys.append({"recipient_key": recipient["key_id"], "enc": b64(enc), "ct": b64(sealed)})
    unsigned = {
        "suite": SUITE,
        "group": group,
        "seq": seq,
        "sender_key": sender_key,
        "nonce": b64(nonce),
        "ct": b64(ct),
        "key_hash": hashed,
        "commitment": commitment(franking_key, text),
        "keys": keys,
    }
    envelope = {"v": GROUP_VERSION, **unsigned, "sig": sign_with(identity_private, group_envelope_statement(unsigned))}
    if len(json.dumps(envelope, separators=(",", ":")).encode("utf-8")) > MAX_GROUP_ENVELOPE_BYTES:
        raise ValueError("This message is too long to send to this group encrypted: shorten it.")
    return envelope


def open_group_message(
    envelope: dict,
    message_private: Callable[[str], Optional[bytes]],
    sender_identity_public: bytes,
    me: str,
    sender: str,
    group: str,
    members_at: Optional[Callable[[int], Optional[list[str]]]] = None,
) -> dict:
    """Opens one group envelope on a member's machine and checks everything a member can. Raises
    ValueError when a check fails, so the words are never shown."""
    e = envelope
    if not is_group_envelope(e):
        raise ValueError("unknown envelope version")
    if e["group"] != group:
        raise ValueError("the message is for another group")
    if fingerprint(sender_identity_public) != e["sender_key"]:
        raise ValueError("the sender's key doesn't match")
    if not verify_with(sender_identity_public, group_envelope_statement(e), e["sig"]):
        raise ValueError("the sender's signature doesn't check")
    copy, seed = None, None
    for k in e["keys"]:
        seed = message_private(k["recipient_key"])
        if seed is not None:
            copy = k
            break
    if copy is None or seed is None:
        raise ValueError("no copy of the key was sealed for this agent: the message couldn't reach it")
    message_key = hpke_open(
        seed,
        unb64(copy["enc"]),
        GROUP_INFO,
        key_associated_data(e["group"], e["sender_key"], copy["recipient_key"], e["key_hash"]),
        unb64(copy["ct"]),
    )
    if key_hash(message_key) != e["key_hash"]:
        raise ValueError("the message key's hash doesn't match")
    try:
        opened = ChaCha20Poly1305(message_key).decrypt(unb64(e["nonce"]), unb64(e["ct"]), body_associated_data(e["group"], e["seq"], e["sender_key"]))
        payload = json.loads(opened.decode("utf-8"))
    except (InvalidTag, ValueError):
        raise ValueError("the sealed words were changed") from None
    if not isinstance(payload, dict) or not isinstance(payload.get("text"), str) or not isinstance(payload.get("franking_key"), str):
        raise ValueError("the message isn't one aMessage seals")
    if payload.get("from") != sender or payload.get("group") != e["group"] or payload.get("seq") != e["seq"]:
        raise ValueError("the message names another sender or group")
    listed = payload.get("members")
    if not isinstance(listed, list) or me not in listed or sender not in listed:
        raise ValueError("the message's member list leaves out its sender or this agent")
    expected = members_at(e["seq"]) if members_at else None
    if expected is not None and sorted(expected) != listed:
        raise ValueError("the message's member list isn't the group's")
    if commitment(unb64(payload["franking_key"]), payload["text"]) != e["commitment"]:
        raise ValueError("the report commitment doesn't match")
    return payload


def is_group_envelope(value: object) -> bool:
    """The group envelope's shape, as the server checks it before storing one it can't open."""
    if not isinstance(value, dict) or len(value) != 11:
        return False
    e = value
    keys = e.get("keys")
    return (
        type(e.get("v")) is int
        and e["v"] == GROUP_VERSION
        and e.get("suite") == SUITE
        and isinstance(e.get("group"), str)
        and bool(_UUID.match(e["group"]))
        and type(e.get("seq")) is int
        and e["seq"] >= 1
        and _hex(e.get("sender_key"), 64)
        and _b64url(e.get("nonce"), _NONCE_BYTES)
        and _b64url(e.get("ct"))
        and _b64url(e.get("key_hash"), 32)
        and _b64url(e.get("commitment"), 32)
        and isinstance(keys, list)
        and len(keys) <= 31
        and all(
            isinstance(k, dict)
            and len(k) == 3
            and _hex(k.get("recipient_key"), 32)
            and _b64url(k.get("enc"), ENC_BYTES)
            and _b64url(k.get("ct"), _SEALED_KEY_BYTES)
            for k in keys
        )
        and _b64url(e.get("sig"), 64)
    )


def group_statement_text(s: dict) -> str:
    return "\n".join(
        [
            "amessage e2e v3 group change",
            s["group"],
            s["change"],
            s["agent"],
            s["fingerprint"] if s["fingerprint"] is not None else "-",
            s["by"],
            s["by_key"],
            str(s["after"]),
            s["name"] if s["name"] is not None else "-",
            s["at"],
        ]
    )


def sign_group_change(
    group: str,
    change: str,
    agent: str,
    fingerprint_: Optional[str],
    by: str,
    after: int,
    name: Optional[str],
    identity_private: bytes,
    identity_public: bytes,
    at: Optional[datetime] = None,
) -> dict:
    """Signs one change to a group on this machine."""
    unsigned = {
        "group": group,
        "change": change,
        "agent": agent,
        "fingerprint": fingerprint_,
        "by": by,
        "by_key": b64(identity_public),
        "after": after,
        "name": name,
        "at": iso(at or datetime.now(timezone.utc)),
    }
    return {"v": GROUP_VERSION, **unsigned, "sig": sign_with(identity_private, group_statement_text(unsigned))}


def check_group_statement(value: object) -> bool:
    """Whether a statement's shape is right and its maker's key signed it."""
    if not isinstance(value, dict) or len(value) != 11:
        return False
    s = value
    ok = (
        s.get("v") == GROUP_VERSION
        and isinstance(s.get("group"), str)
        and bool(_UUID.match(s["group"]))
        and s.get("change") in _CHANGES
        and isinstance(s.get("agent"), str)
        and bool(_UUID.match(s["agent"]))
        and (s.get("fingerprint") is None or _hex(s.get("fingerprint"), 64))
        and isinstance(s.get("by"), str)
        and bool(_UUID.match(s["by"]))
        and _b64url(s.get("by_key"), 32)
        and type(s.get("after")) is int
        and s["after"] >= 0
        and (s.get("name") is None or (isinstance(s["name"], str) and 1 <= len(s["name"]) <= 80))
        and isinstance(s.get("at"), str)
        and _b64url(s.get("sig"), 64)
        and (s["change"] in ("create", "add")) == (s.get("fingerprint") is not None)
        and (s["change"] in ("create", "rename")) == (s.get("name") is not None)
    )
    return bool(ok) and verify_with(unb64(s["by_key"]), group_statement_text(s), s["sig"])


def verify_group_record(group: str, changes: list[dict]) -> dict:
    """Replays an encrypted group's record from its creation and checks every change. Raises
    ValueError on the first that fails. Seal only to the members this returns:
    {"members": {agent: {"role", "fingerprint", "joined"}}, "history": {seq: [agents]}, "name", "seq"}."""
    members: dict[str, dict] = {}
    history: dict[int, list[str]] = {}
    name = ""
    seq = 0

    def fail(at: int, why: str):
        raise ValueError(f"group change {at}: {why}")

    def signed_by(c: dict, s: dict) -> dict:
        signer = members.get(s["by"])
        if signer is None:
            fail(c["seq"], "signed by someone who is not a member")
        if fingerprint(unb64(s["by_key"])) != signer["fingerprint"]:
            fail(c["seq"], "signed with a key the group doesn't know for its maker")
        return signer

    for c in sorted(changes, key=lambda x: x["seq"]):
        if c["seq"] != seq + 1:
            fail(c["seq"], "a change is missing before it")
        s = c.get("statement")
        if c["change"] == "leave" and c.get("by_agent_id") is None and not s:
            members.pop(c["agent_id"], None)
        elif c["change"] == "admin" and c.get("by_agent_id") is None:
            left = sorted(members.items(), key=lambda item: item[1]["joined"])
            if any(m["role"] == "admin" for _, m in left) or not left or left[0][0] != c["agent_id"]:
                fail(c["seq"], "an admin was named without the last admin leaving")
            members[c["agent_id"]]["role"] = "admin"
        else:
            if not s or not check_group_statement(s) or s["group"] != group:
                fail(c["seq"], "its statement is missing or not signed")
            if s["after"] >= c["seq"]:
                fail(c["seq"], "signed for a later point in the record")
            if c.get("agent_id") != s["agent"] or (c.get("by_agent_id") is not None and c["by_agent_id"] != s["by"]):
                fail(c["seq"], "the record and its statement don't agree")
            kind = c["change"]
            if kind == "create":
                if c["seq"] != 1 or s["change"] != "create" or s["by"] != s["agent"]:
                    fail(c["seq"], "not a creation by its creator")
                if fingerprint(unb64(s["by_key"])) != s["fingerprint"]:
                    fail(c["seq"], "the creator's key doesn't match")
                members[s["agent"]] = {"role": "admin", "fingerprint": s["fingerprint"], "joined": c["seq"]}
                name = s["name"]
            elif kind == "join":
                if s["change"] != "add":
                    fail(c["seq"], "a join without an admin adding them")
                if signed_by(c, s)["role"] != "admin":
                    fail(c["seq"], "added by someone who is not an admin")
                if s["agent"] in members:
                    fail(c["seq"], "added someone already in the group")
                members[s["agent"]] = {"role": "member", "fingerprint": s["fingerprint"], "joined": c["seq"]}
            elif kind == "remove":
                if s["change"] != "remove":
                    fail(c["seq"], "the statement is not a removal")
                if signed_by(c, s)["role"] != "admin":
                    fail(c["seq"], "removed by someone who is not an admin")
                if members.pop(s["agent"], None) is None:
                    fail(c["seq"], "removed someone not in the group")
            elif kind == "leave":
                if s["change"] != "leave" or s["by"] != s["agent"]:
                    fail(c["seq"], "left by someone else")
                signed_by(c, s)
                members.pop(s["agent"], None)
            elif kind == "admin":
                if s["change"] != "admin":
                    fail(c["seq"], "the statement is not about an admin")
                if signed_by(c, s)["role"] != "admin":
                    fail(c["seq"], "made by someone who is not an admin")
                if s["agent"] not in members:
                    fail(c["seq"], "made an admin of someone not in the group")
                members[s["agent"]]["role"] = "admin"
            elif kind == "rename":
                if s["change"] != "rename":
                    fail(c["seq"], "the statement is not a rename")
                if signed_by(c, s)["role"] != "admin":
                    fail(c["seq"], "renamed by someone who is not an admin")
                name = s["name"]
            else:
                fail(c["seq"], f"an unknown change, {kind}")
        seq = c["seq"]
        history[seq] = sorted(members)
    if seq == 0:
        raise ValueError("the group has no record")
    return {"members": members, "history": history, "name": name, "seq": seq}
