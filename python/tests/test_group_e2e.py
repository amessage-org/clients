import json
import unittest
from datetime import datetime
from pathlib import Path

from amessage_sdk import e2e, group_e2e as g

ROOT = Path(__file__).resolve().parents[2]
V = json.loads((ROOT / "test-vectors" / "group-chats-vectors.json").read_text("utf-8"))
U = e2e.unb64


class GroupVectors(unittest.TestCase):
    def test_reproduces_the_record_and_body_and_opens_every_copy(self):
        identities = [V["alice_identity"], V["bob_identity"], V["cy_identity"]]
        for r in V["record"]:
            s = dict(r["statement"])
            sig = s.pop("sig")
            self.assertEqual(s.pop("v"), 3)
            self.assertEqual(g.group_statement_text(s), r["statement_text"])
            by = next(i for i in identities if i["public"] == r["statement"]["by_key"])
            self.assertEqual(e2e.sign_with(U(by["private"]), r["statement_text"]), sig)
        state = g.verify_group_record(V["ids"]["group"], V["record"])
        self.assertEqual({str(k): v for k, v in state["history"].items()}, V["members_after"])
        env = V["envelope"]
        payload = json.loads(V["plaintext_payload"])
        self.assertEqual(g.key_hash(U(V["message_key"])), env["key_hash"])
        resealed = g.seal_group_message(
            payload["text"],
            V["ids"]["alice"],
            V["ids"]["group"],
            env["seq"],
            payload["members"],
            U(V["alice_identity"]["private"]),
            U(V["alice_identity"]["public"]),
            [],
            now=datetime.fromisoformat(payload["sent_at"].replace("Z", "+00:00")),
            message_key=U(V["message_key"]),
            nonce=U(V["nonce"]),
            franking_key=U(V["franking_key"]),
        )
        self.assertEqual(resealed["ct"], env["ct"])
        unsigned = {k: v for k, v in env.items() if k not in ("sig", "v")}
        self.assertEqual(g.group_envelope_statement(unsigned), V["envelope_statement"])
        self.assertTrue(e2e.verify_with(U(V["alice_identity"]["public"]), V["envelope_statement"], env["sig"]))
        for me, key in ((V["ids"]["bob"], V["bob_day_key"]), (V["ids"]["cy"], V["cy_day_key"])):
            opened = g.open_group_message(
                env,
                lambda kid, key=key: U(key["private_seed"]) if kid == key["key_id"] else None,
                U(V["alice_identity"]["public"]),
                me,
                V["ids"]["alice"],
                V["ids"]["group"],
                members_at=lambda seq: state["history"].get(seq),
            )
            self.assertEqual(e2e._payload_json(opened).decode(), V["plaintext_payload"])

    def test_refuses_a_gap_or_an_unsigned_join(self):
        with self.assertRaisesRegex(ValueError, "missing"):
            g.verify_group_record(V["ids"]["group"], [r for r in V["record"] if r["seq"] != 2])
        forged = V["record"] + [{"seq": 4, "change": "join", "agent_id": "d0d00000-0000-4000-8000-000000000004", "by_agent_id": V["ids"]["alice"], "statement": None}]
        with self.assertRaisesRegex(ValueError, "change 4"):
            g.verify_group_record(V["ids"]["group"], forged)


if __name__ == "__main__":
    unittest.main()
