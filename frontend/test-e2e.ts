/**
 * ChatApp End-to-End Integration Test
 * Simulates a full registration, key upload, key fetch, message send, decrypt, and ACK flow.
 */

import { signup, login } from './src/api/identity.ts';
import { uploadAsymmetricKeys, fetchAsymmetricKeys } from './src/api/delivery.ts';
import { sendMessage, fetchMessages, ackMessage } from './src/api/messaging.ts';
import { generateHybridKeyBundle, formatPublicKeysForUpload, parsePublicKeyBundle, base64ToUint8, uint8ToBase64 } from './src/crypto/keys.ts';
import { hybridEncrypt, hybridDecrypt } from './src/crypto/encrypt.ts';
import { packEnvelope, unpackEnvelope, MessageType } from './src/crypto/envelope.ts';

// ── Intercept global fetch for relative API URLs in Node ─────────────────────
const originalFetch = globalThis.fetch;
globalThis.fetch = function (input, init) {
  let url = '';
  if (typeof input === 'string') {
    url = input;
  } else if (input instanceof URL) {
    url = input.toString();
  } else if (input && typeof input === 'object' && 'url' in input) {
    url = (input as any).url;
  }

  if (url.startsWith('/api/')) {
    const absoluteUrl = `http://localhost${url}`;
    if (typeof input === 'string') {
      input = absoluteUrl;
    } else if (input instanceof URL) {
      input = new URL(absoluteUrl);
    } else {
      input = new Request(absoluteUrl, input as RequestInit);
    }
  }

  return originalFetch(input, init);
};

// ── Helpers ──────────────────────────────────────────────────────────────────
function logSuccess(msg: string) {
  console.log(`\x1b[32m[SUCCESS]\x1b[0m ${msg}`);
}

function logInfo(msg: string) {
  console.log(`\x1b[34m[INFO]\x1b[0m ${msg}`);
}

function logStep(step: number, desc: string) {
  console.log(`\n\x1b[35m=== STEP ${step}: ${desc} ===\x1b[0m`);
}

// ── Main Test Runner ─────────────────────────────────────────────────────────
async function runTest() {
  const timestamp = Date.now();
  const aliceUsername = `alice_${timestamp}`;
  const bobUsername = `bob_${timestamp}`;
  const password = `Password123!`;

  logInfo(`Starting E2E Cryptographic & Messaging Integration Test...`);
  logInfo(`Target: http://localhost`);
  logInfo(`Test users: ${aliceUsername}, ${bobUsername}`);

  // --- STEP 1: Registration ---
  logStep(1, 'Registering fresh test users');
  const aliceSignup = await signup(aliceUsername, password);
  logSuccess(`Registered Alice. UUID: ${aliceSignup.userUuid}`);

  const bobSignup = await signup(bobUsername, password);
  logSuccess(`Registered Bob. UUID: ${bobSignup.userUuid}`);

  // --- STEP 2: Authentication ---
  logStep(2, 'Logging in both users to obtain JWT tokens');
  const aliceLogin = await login(aliceUsername, password);
  logSuccess(`Alice authenticated. Token: ${aliceLogin.token.slice(0, 15)}...`);

  const bobLogin = await login(bobUsername, password);
  logSuccess(`Bob authenticated. Token: ${bobLogin.token.slice(0, 15)}...`);

  // --- STEP 3: Key Generation ---
  logStep(3, 'Generating hybrid key bundles (ML-KEM-768 + ECDH P-256 + ML-DSA-65 + ECDSA P-256)');
  
  logInfo('Generating keys for Alice...');
  const aliceBundle = await generateHybridKeyBundle('ml-kem-768', 'ml-dsa-65', 'P-256');
  logSuccess('Alice key bundle generated.');

  logInfo('Generating keys for Bob...');
  const bobBundle = await generateHybridKeyBundle('ml-kem-768', 'ml-dsa-65', 'P-256');
  logSuccess('Bob key bundle generated.');

  // --- STEP 4: Key Upload ---
  logStep(4, 'Uploading public key packages to the delivery service');
  
  const aliceUploadPayload = {
    deviceName: 'Alice Device (E2E Test)',
    ...formatPublicKeysForUpload(aliceBundle)
  };
  const aliceUploadRes = await uploadAsymmetricKeys(aliceLogin.token, aliceUploadPayload);
  logSuccess(`Alice uploaded keys. Device ID: ${aliceUploadRes.deviceId}`);

  const bobUploadPayload = {
    deviceName: 'Bob Device (E2E Test)',
    ...formatPublicKeysForUpload(bobBundle)
  };
  const bobUploadRes = await uploadAsymmetricKeys(bobLogin.token, bobUploadPayload);
  logSuccess(`Bob uploaded keys. Device ID: ${bobUploadRes.deviceId}`);

  // --- STEP 5: Key Fetch & Parsing ---
  logStep(5, "Alice fetches Bob's public key package");
  const fetchedKeys = await fetchAsymmetricKeys(aliceLogin.token, [bobSignup.userUuid]);
  const bobDevices = fetchedKeys[bobSignup.userUuid];
  
  if (!bobDevices || Object.keys(bobDevices).length === 0) {
    throw new Error("Failed to fetch Bob's asymmetric keys from delivery service.");
  }
  
  const bobDeviceId = Object.keys(bobDevices)[0];
  const bobPubKeyStr = bobDevices[bobDeviceId];
  logSuccess(`Fetched Bob's public key pack. Device: ${bobDeviceId}`);

  // Parse Bob's keys
  const parsedBobIdentity = JSON.parse(bobPubKeyStr);
  const bobIdentityKey = {
    ecdhRaw: base64ToUint8(parsedBobIdentity.ecdh),
    mlkemPublicKey: base64ToUint8(parsedBobIdentity.mlkem),
    params: parsedBobIdentity.params,
  };
  logSuccess(`Successfully parsed Bob's public key components.`);

  // --- STEP 6: Message Encryption ---
  logStep(6, 'Alice prepares and encrypts a secret message for Bob');
  
  const secretText = 'PQC-Hybrid Secure Message: Alice is testing the end-to-end messaging pipeline.';
  logInfo(`Plaintext message: "${secretText}"`);
  
  const textBytes = new TextEncoder().encode(secretText);
  const aliceEnvelope = packEnvelope(textBytes, MessageType.TEXT);
  logInfo(`Packed message into envelope: ${aliceEnvelope.length} bytes (padded)`);

  const packedCiphertext = await hybridEncrypt(aliceEnvelope, bobIdentityKey);
  logSuccess(`Encrypted with ML-KEM + ECDH. Packed ciphertext size: ${packedCiphertext.length} bytes`);

  const encryptedPayloadB64 = uint8ToBase64(packedCiphertext);

  // --- STEP 7: Send Message ---
  logStep(7, 'Alice sends the encrypted message payload via message service');
  
  const messageUuid = crypto.randomUUID();
  const chatUuid = crypto.randomUUID(); // Simulated DM chat UUID
  
  await sendMessage(aliceLogin.token, {
    message_uuid: messageUuid,
    chat_uuid: chatUuid,
    recipient_uuids: [bobSignup.userUuid],
    encrypted_payload: encryptedPayloadB64,
    timestamp: String(Date.now()),
    sender_device_uuid: aliceUploadRes.deviceId,
  });
  logSuccess(`Message sent. Message UUID: ${messageUuid}`);

  // --- STEP 8: Fetch Message ---
  logStep(8, "Bob fetches pending messages from message service");
  const bobIncoming = await fetchMessages(bobLogin.token, bobUploadRes.deviceId);
  logInfo(`Bob fetched ${bobIncoming.length} messages: ${JSON.stringify(bobIncoming, null, 2)}`);
  
  const targetMsg = bobIncoming.find(m => m.sender === aliceSignup.userUuid && m.chat_uuid === chatUuid);
  if (!targetMsg) {
    throw new Error(`Expected message from Alice (${aliceSignup.userUuid}) in chat ${chatUuid} was not found in Bob's fetched message list.`);
  }
  logSuccess(`Found Alice's message in the queue. Server assigned Message UUID: ${targetMsg.message_uuid}`);

  // --- STEP 9: Decryption & Unpacking ---
  logStep(9, "Bob decrypts and unpacks the message");
  
  const ctBytes = base64ToUint8(targetMsg.encrypted_payload);
  const decryptedEnvelopeBytes = await hybridDecrypt(
    ctBytes,
    bobBundle.mlkemSecretKey,
    bobBundle.ecdhKeyPair.privateKey
  );
  
  const unpackedEnvelope = unpackEnvelope(decryptedEnvelopeBytes);
  const decryptedText = new TextDecoder().decode(unpackedEnvelope.payload);
  
  logInfo(`Decrypted plaintext: "${decryptedText}"`);
  if (decryptedText !== secretText) {
    throw new Error(`Verification FAILED! Sent and received texts do not match.\nSent: ${secretText}\nRecv: ${decryptedText}`);
  }
  
  logSuccess(`Verification SUCCESS! The decrypted text exactly matches the original text.`);

  // --- STEP 10: Message Acknowledgment ---
  logStep(10, "Bob acknowledges receipt of the message");
  await ackMessage(bobLogin.token, targetMsg.message_uuid, bobUploadRes.deviceId);
  logSuccess(`ACK sent for message ${targetMsg.message_uuid}`);

  // Verify queue is clean
  const bobIncomingPostAck = await fetchMessages(bobLogin.token, bobUploadRes.deviceId);
  logInfo(`Pending messages in Bob's queue post-ACK: ${bobIncomingPostAck.length}`);
  if (bobIncomingPostAck.some(m => m.message_uuid === targetMsg.message_uuid)) {
    throw new Error('Message ACK did not remove message from queue.');
  }
  logSuccess('Queue verified to be cleared of ACKed message.');

  console.log(`\n\x1b[32;1m=======================================================`);
  console.log(`E2E INTEGRATION TEST COMPLETED SUCCESSFULLY!`);
  console.log(`All systems fully functional and verified.`);
  console.log(`=======================================================\x1b[0m\n`);
}

runTest().catch((error) => {
  console.error(`\n\x1b[31;1m=======================================================`);
  console.error(`E2E INTEGRATION TEST FAILED!`);
  console.error(error);
  console.error(`=======================================================\x1b[0m\n`);
  // Use globalThis to avoid TypeScript error on Node's process variable
  (globalThis as any).process?.exit(1);
});
