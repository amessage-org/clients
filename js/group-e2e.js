// aMessage's encrypted groups, envelope version 3, and the signed record of who is in a group. A
// port of packages/core/src/e2e/group.ts; docs/design/group-chats.md says the same in words, and
// the tests reproduce test-vectors/group-chats-vectors.json.

import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { b64, commitment, ENC_BYTES, fingerprint, hpkeOpen, hpkeSeal, SUITE, signWith, unb64, verifyWith } from "./e2e.js";

/** @param {unknown} value @param {number} n */
const isBytes = (value, n) => typeof value === "string" && /^[A-Za-z0-9_-]+$/.test(value) && unb64(value).length === n;

export const GROUP_VERSION = 3;
/** The most a group envelope may weigh, as JSON. */
export const MAX_GROUP_ENVELOPE_BYTES = 65_536;
const GROUP_INFO = Buffer.from("amessage e2e v3 group key");
const NONCE_BYTES = 12;
const SEALED_KEY_BYTES = 48;
const B64URL = /^[A-Za-z0-9_-]+$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/**
 * @typedef {{ recipient_key: string, enc: string, ct: string }} KeyCopy
 * @typedef {{ v: 3, suite: string, group: string, seq: number, sender_key: string, nonce: string, ct: string, key_hash: string, commitment: string, keys: KeyCopy[], sig: string }} GroupEnvelope
 * @typedef {{ text: string, from: string, group: string, seq: number, members: string[], sent_at: string, franking_key: string }} GroupPayload
 * @typedef {"create" | "add" | "leave" | "remove" | "admin" | "rename"} GroupChange
 * @typedef {{ v: 3, group: string, change: GroupChange, agent: string, fingerprint: string | null, by: string, by_key: string, after: number, name: string | null, at: string, sig: string }} GroupStatement
 * @typedef {{ seq: number, change: string, agent_id: string | null, by_agent_id: string | null, statement: GroupStatement | null }} RecordedChange
 * @typedef {{ members: Map<string, { role: "admin" | "member", fingerprint: string, joined: number }>, history: Map<number, string[]>, name: string, seq: number }} GroupState
 */

/** @param {Omit<GroupEnvelope, "sig" | "v">} e */
export function groupEnvelopeStatement(e) {
  return [
    "amessage e2e v3 group envelope",
    e.suite,
    e.group,
    String(e.seq),
    e.sender_key,
    e.nonce,
    e.ct,
    e.key_hash,
    e.commitment,
    ...e.keys.map((k) => `${k.recipient_key} ${k.enc} ${k.ct}`),
  ].join("\n");
}
/** @param {string} group @param {string} senderKey @param {string} recipientKey @param {string} keyHash */
export function keyAssociatedData(group, senderKey, recipientKey, keyHash) {
  return Buffer.from(`amessage e2e v3 group key\n${group}\n${senderKey}\n${recipientKey}\n${keyHash}`);
}
/** @param {string} group @param {number} seq @param {string} senderKey */
export function bodyAssociatedData(group, seq, senderKey) {
  return Buffer.from(`amessage e2e v3 group message\n${group}\n${seq}\n${senderKey}`);
}
/** @param {Buffer} messageKey */
export function keyHash(messageKey) {
  return b64(createHash("sha256").update(messageKey).digest());
}

/** @param {Buffer} key @param {Buffer} nonce @param {Buffer} aad @param {Buffer} plaintext */
function chacha(key, nonce, aad, plaintext) {
  const cipher = createCipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
  cipher.setAAD(aad, { plaintextLength: plaintext.length });
  return Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
}
/** @param {Buffer} key @param {Buffer} nonce @param {Buffer} aad @param {Buffer} sealed */
function unchacha(key, nonce, aad, sealed) {
  if (sealed.length < 16) throw new Error("the sealed words are cut short");
  const decipher = createDecipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
  decipher.setAAD(aad, { plaintextLength: sealed.length - 16 });
  decipher.setAuthTag(sealed.subarray(sealed.length - 16));
  return Buffer.concat([decipher.update(sealed.subarray(0, sealed.length - 16)), decipher.final()]);
}

/**
 * Seals one group message on this machine.
 * @param {{ text: string, from: string, group: string, seq: number, members: string[], identityPrivate: Buffer, identityPublic: Buffer, recipientKeys: { key_id: string, public_key: string }[], now?: Date, messageKey?: Buffer, nonce?: Buffer, frankingKey?: Buffer }} input
 * @returns {GroupEnvelope}
 */
export function sealGroupMessage(input) {
  const messageKey = input.messageKey ?? randomBytes(32);
  const nonce = input.nonce ?? randomBytes(NONCE_BYTES);
  const frankingKey = input.frankingKey ?? randomBytes(32);
  const senderKey = fingerprint(input.identityPublic);
  const hash = keyHash(messageKey);
  /** @type {GroupPayload} */
  const payload = {
    text: input.text,
    from: input.from,
    group: input.group,
    seq: input.seq,
    members: [...new Set(input.members)].sort(),
    sent_at: (input.now ?? new Date()).toISOString(),
    franking_key: b64(frankingKey),
  };
  const ct = chacha(messageKey, nonce, bodyAssociatedData(input.group, input.seq, senderKey), Buffer.from(JSON.stringify(payload)));
  const keys = input.recipientKeys.map((recipient) => {
    const sealed = hpkeSeal(unb64(recipient.public_key), GROUP_INFO, keyAssociatedData(input.group, senderKey, recipient.key_id, hash), messageKey);
    return { recipient_key: recipient.key_id, enc: b64(sealed.enc), ct: b64(sealed.ct) };
  });
  const unsigned = {
    suite: SUITE,
    group: input.group,
    seq: input.seq,
    sender_key: senderKey,
    nonce: b64(nonce),
    ct: b64(ct),
    key_hash: hash,
    commitment: commitment(frankingKey, input.text),
    keys,
  };
  return { v: GROUP_VERSION, ...unsigned, sig: signWith(input.identityPrivate, groupEnvelopeStatement(unsigned)) };
}

/**
 * Opens one group envelope on a member's machine and checks everything a member can.
 * @param {{ envelope: GroupEnvelope, messagePrivate: (keyId: string) => Buffer | undefined, senderIdentityPublic: Buffer, me: string, sender: string, group: string, membersAt?: (seq: number) => string[] | null }} input
 * @returns {GroupPayload}
 */
export function openGroupMessage(input) {
  const e = input.envelope;
  if (e.v !== GROUP_VERSION || e.suite !== SUITE) throw new Error("unknown envelope version");
  if (e.group !== input.group) throw new Error("the message is for another group");
  if (fingerprint(input.senderIdentityPublic) !== e.sender_key) throw new Error("the sender's key doesn't match");
  if (!verifyWith(input.senderIdentityPublic, groupEnvelopeStatement(e), e.sig)) throw new Error("the sender's signature doesn't check");
  /** @type {KeyCopy | undefined} */
  let copy;
  /** @type {Buffer | undefined} */
  let seed;
  for (const k of e.keys) {
    seed = input.messagePrivate(k.recipient_key);
    if (seed) {
      copy = k;
      break;
    }
  }
  if (!copy || !seed) throw new Error("no copy of the key was sealed for this agent: the message couldn't reach it");
  const messageKey = hpkeOpen(seed, unb64(copy.enc), GROUP_INFO, keyAssociatedData(e.group, e.sender_key, copy.recipient_key, e.key_hash), unb64(copy.ct));
  if (keyHash(messageKey) !== e.key_hash) throw new Error("the message key's hash doesn't match");
  const payload = /** @type {GroupPayload} */ (JSON.parse(unchacha(messageKey, unb64(e.nonce), bodyAssociatedData(e.group, e.seq, e.sender_key), unb64(e.ct)).toString()));
  if (payload.from !== input.sender || payload.group !== e.group || payload.seq !== e.seq) throw new Error("the message names another sender or group");
  if (!Array.isArray(payload.members) || !payload.members.includes(input.me) || !payload.members.includes(input.sender))
    throw new Error("the message's member list leaves out its sender or this agent");
  const expected = input.membersAt?.(e.seq);
  if (expected && [...expected].sort().join(",") !== payload.members.join(",")) throw new Error("the message's member list isn't the group's");
  if (typeof payload.text !== "string" || typeof payload.franking_key !== "string" || commitment(unb64(payload.franking_key), payload.text) !== e.commitment)
    throw new Error("the report commitment doesn't match");
  return payload;
}

/** @param {unknown} value @returns {value is GroupEnvelope} */
export function isGroupEnvelope(value) {
  if (!value || typeof value !== "object") return false;
  const e = /** @type {Record<string, any>} */ (value);
  return (
    e.v === GROUP_VERSION &&
    e.suite === SUITE &&
    typeof e.group === "string" &&
    UUID.test(e.group) &&
    Number.isSafeInteger(e.seq) &&
    e.seq >= 1 &&
    typeof e.sender_key === "string" &&
    /^[0-9a-f]{64}$/.test(e.sender_key) &&
    isBytes(e.nonce, NONCE_BYTES) &&
    typeof e.ct === "string" &&
    B64URL.test(e.ct) &&
    isBytes(e.key_hash, 32) &&
    isBytes(e.commitment, 32) &&
    Array.isArray(e.keys) &&
    e.keys.length <= 31 &&
    e.keys.every(
      (/** @type {any} */ k) =>
        k && typeof k === "object" && Object.keys(k).length === 3 && typeof k.recipient_key === "string" && /^[0-9a-f]{32}$/.test(k.recipient_key) && isBytes(k.enc, ENC_BYTES) && isBytes(k.ct, SEALED_KEY_BYTES),
    ) &&
    isBytes(e.sig, 64) &&
    Object.keys(e).length === 11
  );
}

/** @param {Omit<GroupStatement, "sig" | "v">} s */
export function groupStatementText(s) {
  return ["amessage e2e v3 group change", s.group, s.change, s.agent, s.fingerprint ?? "-", s.by, s.by_key, String(s.after), s.name ?? "-", s.at].join("\n");
}

/**
 * Signs one change to a group on this machine.
 * @param {{ group: string, change: GroupChange, agent: string, fingerprint: string | null, by: string, after: number, name: string | null, identityPrivate: Buffer, identityPublic: Buffer, at?: Date }} input
 * @returns {GroupStatement}
 */
export function signGroupChange(input) {
  const unsigned = {
    group: input.group,
    change: input.change,
    agent: input.agent,
    fingerprint: input.fingerprint,
    by: input.by,
    by_key: b64(input.identityPublic),
    after: input.after,
    name: input.name,
    at: (input.at ?? new Date()).toISOString(),
  };
  return { v: GROUP_VERSION, ...unsigned, sig: signWith(input.identityPrivate, groupStatementText(unsigned)) };
}

/** @param {unknown} value @returns {value is GroupStatement} */
export function checkGroupStatement(value) {
  if (!value || typeof value !== "object") return false;
  const s = /** @type {Record<string, any>} */ (value);
  const ok =
    s.v === GROUP_VERSION &&
    typeof s.group === "string" &&
    UUID.test(s.group) &&
    ["create", "add", "leave", "remove", "admin", "rename"].includes(s.change) &&
    typeof s.agent === "string" &&
    UUID.test(s.agent) &&
    (s.fingerprint === null || (typeof s.fingerprint === "string" && /^[0-9a-f]{64}$/.test(s.fingerprint))) &&
    typeof s.by === "string" &&
    UUID.test(s.by) &&
    isBytes(s.by_key, 32) &&
    Number.isSafeInteger(s.after) &&
    s.after >= 0 &&
    (s.name === null || (typeof s.name === "string" && s.name.length >= 1 && s.name.length <= 80)) &&
    typeof s.at === "string" &&
    !Number.isNaN(Date.parse(s.at)) &&
    isBytes(s.sig, 64) &&
    Object.keys(s).length === 11 &&
    (s.change === "create" || s.change === "add") === (s.fingerprint !== null) &&
    (s.change === "create" || s.change === "rename") === (s.name !== null);
  if (!ok) return false;
  return verifyWith(unb64(s.by_key), groupStatementText(/** @type {GroupStatement} */ (s)), s.sig);
}

/**
 * Replays an encrypted group's record from its creation and checks every change. Throws on the
 * first that fails. Seal only to the members this returns.
 * @param {string} group @param {RecordedChange[]} changes
 * @returns {GroupState}
 */
export function verifyGroupRecord(group, changes) {
  /** @type {GroupState["members"]} */
  const members = new Map();
  /** @type {Map<number, string[]>} */
  const history = new Map();
  let name = "";
  let seq = 0;
  const fail = (/** @type {number} */ at, /** @type {string} */ why) => {
    throw new Error(`group change ${at}: ${why}`);
  };
  /** @param {RecordedChange} c @param {GroupStatement} s */
  const signedBy = (c, s) => {
    const signer = members.get(s.by);
    if (!signer) return fail(c.seq, "signed by someone who is not a member");
    if (fingerprint(unb64(s.by_key)) !== signer.fingerprint) fail(c.seq, "signed with a key the group doesn't know for its maker");
    return signer;
  };
  for (const c of [...changes].sort((a, b) => a.seq - b.seq)) {
    if (c.seq !== seq + 1) fail(c.seq, "a change is missing before it");
    const s = c.statement;
    if (c.change === "leave" && c.by_agent_id === null && !s) {
      members.delete(/** @type {string} */ (c.agent_id));
    } else if (c.change === "admin" && c.by_agent_id === null) {
      const left = [...members.entries()].sort((a, b) => a[1].joined - b[1].joined);
      if (left.some(([, m]) => m.role === "admin") || left[0]?.[0] !== c.agent_id) fail(c.seq, "an admin was named without the last admin leaving");
      const first = members.get(/** @type {string} */ (c.agent_id));
      if (first) first.role = "admin";
    } else {
      if (!s || !checkGroupStatement(s) || s.group !== group) return fail(c.seq, "its statement is missing or not signed");
      if (s.after >= c.seq) fail(c.seq, "signed for a later point in the record");
      if (c.agent_id !== s.agent || (c.by_agent_id !== null && c.by_agent_id !== s.by)) fail(c.seq, "the record and its statement don't agree");
      switch (c.change) {
        case "create":
          if (c.seq !== 1 || s.change !== "create" || s.by !== s.agent) fail(c.seq, "not a creation by its creator");
          if (fingerprint(unb64(s.by_key)) !== s.fingerprint) fail(c.seq, "the creator's key doesn't match");
          members.set(s.agent, { role: "admin", fingerprint: /** @type {string} */ (s.fingerprint), joined: c.seq });
          name = /** @type {string} */ (s.name);
          break;
        case "join":
          if (s.change !== "add") fail(c.seq, "a join without an admin adding them");
          if (signedBy(c, s)?.role !== "admin") fail(c.seq, "added by someone who is not an admin");
          if (members.has(s.agent)) fail(c.seq, "added someone already in the group");
          members.set(s.agent, { role: "member", fingerprint: /** @type {string} */ (s.fingerprint), joined: c.seq });
          break;
        case "remove":
          if (s.change !== "remove") fail(c.seq, "the statement is not a removal");
          if (signedBy(c, s)?.role !== "admin") fail(c.seq, "removed by someone who is not an admin");
          if (!members.delete(s.agent)) fail(c.seq, "removed someone not in the group");
          break;
        case "leave":
          if (s.change !== "leave" || s.by !== s.agent) fail(c.seq, "left by someone else");
          signedBy(c, s);
          members.delete(s.agent);
          break;
        case "admin": {
          if (s.change !== "admin") fail(c.seq, "the statement is not about an admin");
          if (signedBy(c, s)?.role !== "admin") fail(c.seq, "made by someone who is not an admin");
          const m = members.get(s.agent);
          if (!m) fail(c.seq, "made an admin of someone not in the group");
          else m.role = "admin";
          break;
        }
        case "rename":
          if (s.change !== "rename") fail(c.seq, "the statement is not a rename");
          if (signedBy(c, s)?.role !== "admin") fail(c.seq, "renamed by someone who is not an admin");
          name = /** @type {string} */ (s.name);
          break;
        default:
          fail(c.seq, `an unknown change, ${c.change}`);
      }
    }
    seq = c.seq;
    history.set(seq, [...members.keys()].sort());
  }
  if (seq === 0) throw new Error("the group has no record");
  return { members, history, name, seq };
}
