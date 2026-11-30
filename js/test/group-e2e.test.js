import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { signWith, unb64, verifyWith } from "../e2e.js";
import { groupEnvelopeStatement, groupStatementText, keyHash, openGroupMessage, sealGroupMessage, verifyGroupRecord } from "../group-e2e.js";

const v = JSON.parse(readFileSync(new URL("../../test-vectors/group-chats-vectors.json", import.meta.url), "utf8"));

test("reproduces group-chats-vectors.json: the signed record, the sealed body, and every copy of the key opens", () => {
  const identities = [v.alice_identity, v.bob_identity, v.cy_identity];
  for (const r of v.record) {
    const { sig, v: version, ...unsigned } = r.statement;
    assert.equal(version, 3);
    assert.equal(groupStatementText(unsigned), r.statement_text);
    const by = identities.find((i) => i.public === r.statement.by_key);
    assert.equal(signWith(unb64(by.private), r.statement_text), sig);
  }
  const state = verifyGroupRecord(v.ids.group, v.record);
  assert.deepEqual(Object.fromEntries([...state.history.entries()].map(([s, m]) => [String(s), m])), v.members_after);
  const e = v.envelope;
  const payload = JSON.parse(v.plaintext_payload);
  assert.equal(keyHash(unb64(v.message_key)), e.key_hash);
  const resealed = sealGroupMessage({
    text: payload.text,
    from: v.ids.alice,
    group: v.ids.group,
    seq: e.seq,
    members: payload.members,
    identityPrivate: unb64(v.alice_identity.private),
    identityPublic: unb64(v.alice_identity.public),
    recipientKeys: [],
    now: new Date(payload.sent_at),
    messageKey: unb64(v.message_key),
    nonce: unb64(v.nonce),
    frankingKey: unb64(v.franking_key),
  });
  assert.equal(resealed.ct, e.ct);
  const { sig, v: _version, ...unsigned } = e;
  assert.equal(groupEnvelopeStatement(unsigned), v.envelope_statement);
  assert.ok(verifyWith(unb64(v.alice_identity.public), v.envelope_statement, sig));
  for (const [me, key] of [
    [v.ids.bob, v.bob_day_key],
    [v.ids.cy, v.cy_day_key],
  ]) {
    const opened = openGroupMessage({
      envelope: e,
      messagePrivate: (id) => (id === key.key_id ? unb64(key.private_seed) : undefined),
      senderIdentityPublic: unb64(v.alice_identity.public),
      me,
      sender: v.ids.alice,
      group: v.ids.group,
      membersAt: (seq) => state.history.get(seq) ?? null,
    });
    assert.equal(JSON.stringify(opened), v.plaintext_payload);
  }
});
