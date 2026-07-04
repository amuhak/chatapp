/**
 * P2P sync authentication tests. Runs P2PSync over in-memory connections with
 * a stubbed delivery service. Run with: npx tsx test-p2p.ts
 */

import { P2PSync } from './src/sync/p2p.ts';
import { generateHybridKeyBundle, formatPublicKeysForUpload } from './src/crypto/keys.ts';
import type { HybridKeyBundle } from './src/crypto/keys.ts';

let failed = 0;
function assert(condition: boolean, message: string) {
  if (!condition) failed++;
  console.log(`  ${condition ? '\x1b[32m✔ PASS' : '\x1b[31m✘ FAIL'}:\x1b[0m ${message}`);
}

// ── In-memory stand-ins ──────────────────────────────────────────────────────
class FakeConn {
  peer: string;
  other!: FakeConn;
  closed = false;
  listeners: Record<string, Set<(data?: any) => void>> = {};
  constructor(peer: string) { this.peer = peer; }
  on(event: string, fn: (data?: any) => void) { (this.listeners[event] ??= new Set()).add(fn); }
  off(event: string, fn: (data?: any) => void) { this.listeners[event]?.delete(fn); }
  emit(event: string, data?: any) { for (const fn of [...(this.listeners[event] ?? [])]) fn(data); }
  send(data: any) { const copy = structuredClone(data); setTimeout(() => this.other.emit('data', copy)); }
  close() { this.closed = true; }
}

function connect(requesterId: string, responderId: string): [FakeConn, FakeConn] {
  const a = new FakeConn(responderId);
  const b = new FakeConn(requesterId);
  a.other = b;
  b.other = a;
  return [a, b];
}

const chats = [
  { chatUuid: 'chat-bob', memberUuids: ['alice', 'bob'] },
  { chatUuid: 'chat-carol', memberUuids: ['alice', 'carol'] },
];
const messages = chats.map((c) => ({
  messageUuid: `msg-${c.chatUuid}`,
  chatUuid: c.chatUuid,
  timestamp: 1,
  attachment: new ArrayBuffer(4),
}));
const db = {
  getChats: async () => chats,
  getChat: async (id: string) => chats.find((c) => c.chatUuid === id) ?? null,
  getMessages: async (id: string) => messages.filter((m) => m.chatUuid === id),
  getMessageByUuid: async (id: string) => messages.find((m) => m.messageUuid === id) ?? null,
  getContacts: async () => [],
};

// What the delivery service has registered: user → device → signing key
const registry: Record<string, Record<string, string>> = {};
globalThis.fetch = (async (_url: any, init: any) => {
  const { UUIDs } = JSON.parse(init.body);
  const body = Object.fromEntries(UUIDs.filter((u: string) => registry[u]).map((u: string) => [u, registry[u]]));
  return new Response(JSON.stringify(body), { headers: { 'Content-Type': 'application/json' } });
}) as typeof fetch;

function makeSync(userUuid: string, deviceId: string, keys: HybridKeyBundle): any {
  return new P2PSync({
    deviceId, userUuid, token: 't', db: db as any,
    ecdsaPrivateKey: keys.ecdsaKeyPair.privateKey,
    mldsaSecretKey: keys.mldsaSecretKey,
    dsaLevel: keys.dsaLevel,
    curve: keys.curve,
  });
}

async function newDevice(userUuid: string, deviceId: string): Promise<any> {
  const keys = await generateHybridKeyBundle();
  (registry[userUuid] ??= {})[deviceId] = formatPublicKeysForUpload(keys).publicSignKey;
  return makeSync(userUuid, deviceId, keys);
}

/** Authenticate `requester` to `responder`, then send `request` and return the reply (null if none). */
async function exchange(requester: any, responder: any, target: any, request?: any) {
  const [a, b] = connect(requester.config.deviceId, responder.config.deviceId);
  responder.handleIncomingConnection(b);
  const auth = requester.performClientAuth(a, target);
  b.emit('open');
  const accepted: boolean = await auth;
  if (!request) return { accepted, reply: null };

  // Ask even when rejected, as an attacker would
  const reply = await new Promise<any>((resolve) => {
    a.on('data', resolve);
    a.send(request);
    setTimeout(() => resolve(null), 200);
  });
  return { accepted, reply };
}

const HISTORY = { type: 'history-request', since: 0 };
const attachment = (chat: string) => ({ type: 'attachment-request', messageUuid: `msg-${chat}` });

async function run() {
  const alice1 = await newDevice('alice', 'alice-1');
  const alice2 = await newDevice('alice', 'alice-2');
  const bob = await newDevice('bob', 'bob-1');
  const mallory = await newDevice('mallory', 'mallory-1');
  const strayKeys = await generateHybridKeyBundle();
  const toAlice1 = { userUuid: 'alice', deviceId: 'alice-1' };

  console.log('Own device');
  let r = await exchange(alice2, alice1, toAlice1, HISTORY);
  assert(r.accepted && r.reply?.messages.length === 2, 'gets full history');
  r = await exchange(alice2, alice1, toAlice1, attachment('chat-carol'));
  assert(r.reply?.found === true, 'gets any attachment');

  console.log('Chat member');
  r = await exchange(bob, alice1, toAlice1, HISTORY);
  assert(r.accepted && r.reply === null, 'is refused history');
  r = await exchange(bob, alice1, toAlice1, attachment('chat-bob'));
  assert(r.reply?.found === true, 'gets an attachment from the shared chat');
  r = await exchange(bob, alice1, toAlice1, attachment('chat-carol'));
  assert(r.reply?.found === false, "is refused another chat's attachment");

  console.log('Attackers');
  r = await exchange(mallory, alice1, toAlice1, HISTORY);
  assert(!r.accepted && r.reply === null, 'registered user with no shared chat is rejected');
  r = await exchange(makeSync('alice', 'alice-2', strayKeys), alice1, toAlice1, HISTORY);
  assert(!r.accepted && r.reply === null, "claiming an own device's ID with the wrong key is rejected");
  r = await exchange(makeSync('alice', 'alice-9', strayKeys), alice1, toAlice1, HISTORY);
  assert(!r.accepted && r.reply === null, 'unregistered device is rejected');
  r = await exchange(alice2, makeSync('alice', 'alice-1', strayKeys), toAlice1);
  assert(!r.accepted, 'responder impersonating an own device is rejected');

  // alice-2 thinks it is talking to alice-3, but the challenge comes from alice-1
  await newDevice('alice', 'alice-3');
  r = await exchange(alice2, alice1, { userUuid: 'alice', deviceId: 'alice-3' }, HISTORY);
  assert(!r.accepted && r.reply === null, 'signature relayed to a different device is rejected');

  console.log(failed ? `\n${failed} failed` : '\nAll passed');
  process.exit(failed ? 1 : 0);
}

run();
