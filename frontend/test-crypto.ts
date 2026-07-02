/**
 * Local Cryptographic & Envelope Unit Test Suite
 * Tests all frontend PQC hybrid crypto and encoding layers locally without network dependencies.
 */

import { generateHybridKeyBundle, formatPublicKeysForUpload, parsePublicKeyBundle } from './src/crypto/keys.ts';
import type { KEMLevel, DSALevel, ECCurve } from './src/crypto/keys.ts';
import { hybridEncrypt, hybridDecrypt, hybridSign, hybridVerify } from './src/crypto/encrypt.ts';
import { packEnvelope, unpackEnvelope, MessageType, MIN_MESSAGE_SIZE } from './src/crypto/envelope.ts';
import { deriveWrappingKey, encryptPQKey, decryptPQKey } from './src/crypto/storage.ts';

// ── Test Helpers ─────────────────────────────────────────────────────────────
let passCount = 0;
let failCount = 0;

function logSection(title: string) {
  console.log(`\n\x1b[35;1m=======================================================`);
  console.log(` ${title.toUpperCase()}`);
  console.log(`=======================================================\x1b[0m`);
}

function logInfo(msg: string) {
  console.log(`  \x1b[34m[INFO]\x1b[0m ${msg}`);
}

function assert(condition: boolean, message: string) {
  if (condition) {
    passCount++;
    console.log(`  \x1b[32m✔ PASS:\x1b[0m ${message}`);
  } else {
    failCount++;
    console.error(`  \x1b[31m✘ FAIL: ${message}\x1b[0m`);
  }
}

// ── Test Cases ───────────────────────────────────────────────────────────────

async function testEnvelopePacking() {
  logSection("1. Envelope Packing & Unpacking Tests");

  // Test Case 1.1: Small message padding
  const shortText = "Hello PQC!";
  const payload = new TextEncoder().encode(shortText);
  const packed = packEnvelope(payload, MessageType.TEXT);
  
  assert(packed.length === MIN_MESSAGE_SIZE, `Padded envelope should be exactly ${MIN_MESSAGE_SIZE} bytes (got ${packed.length} bytes)`);
  
  const unpacked = unpackEnvelope(packed);
  const recoveredText = new TextDecoder().decode(unpacked.payload);
  assert(recoveredText === shortText, `Recovered text should match original ("${recoveredText}")`);
  assert(unpacked.type === MessageType.TEXT, "Recovered message type should be TEXT");
  
  // Test Case 1.2: Large message (larger than MIN_MESSAGE_SIZE)
  const largeText = "A".repeat(300);
  const largePayload = new TextEncoder().encode(largeText);
  const largePacked = packEnvelope(largePayload, MessageType.IMAGE);
  
  assert(largePacked.length > 300, `Large envelope should be larger than payload (got ${largePacked.length} bytes)`);
  
  const largeUnpacked = unpackEnvelope(largePacked);
  const recoveredLargeText = new TextDecoder().decode(largeUnpacked.payload);
  assert(recoveredLargeText === largeText, "Recovered large text should match original");
  assert(largeUnpacked.type === MessageType.IMAGE, "Recovered message type should be IMAGE");
}

async function testKeyGenerationAndSerialization() {
  logSection("2. Key Generation & Serialization Tests");

  logSection("Generating keys for ML-KEM-768...");
  const bundle = await generateHybridKeyBundle('ml-kem-768', 'ml-dsa-65', 'P-256');
  
  assert(bundle.mlkemPublicKey instanceof Uint8Array, "ML-KEM public key should be a Uint8Array");
  assert(bundle.mlkemSecretKey instanceof Uint8Array, "ML-KEM secret key should be a Uint8Array");
  assert(bundle.ecdhPublicRaw instanceof ArrayBuffer, "ECDH public raw key should be an ArrayBuffer");
  
  logSection("Serializing public keys...");
  const uploadPack = formatPublicKeysForUpload(bundle);
  assert(typeof uploadPack.publicIdentityKey === 'string', "Identity upload package should be a JSON string");
  assert(typeof uploadPack.publicSignKey === 'string', "Signing upload package should be a JSON string");

  logSection("Parsing serialized public keys...");
  const parsed = parsePublicKeyBundle(uploadPack.publicIdentityKey, uploadPack.publicSignKey);
  assert(parsed.identity.params.kemLevel === 'ml-kem-768', "Parsed KEM level should be ml-kem-768");
  assert(parsed.signing.params.dsaLevel === 'ml-dsa-65', "Parsed DSA level should be ml-dsa-65");
  assert(parsed.identity.mlkemPublicKey.length === bundle.mlkemPublicKey.length, "Parsed KEM public key size should match");
}

async function testHybridEncryptionDecryption() {
  logSection("3. Hybrid Encryption & Decryption Tests");

  // Step A: Generate key bundles
  const senderBundle = await generateHybridKeyBundle('ml-kem-768', 'ml-dsa-65', 'P-256');
  const recipientBundle = await generateHybridKeyBundle('ml-kem-768', 'ml-dsa-65', 'P-256');

  // Serialize recipient public identity keys for the sender
  const recipientUploadPack = formatPublicKeysForUpload(recipientBundle);
  const parsedRecipientKeys = parsePublicKeyBundle(recipientUploadPack.publicIdentityKey, recipientUploadPack.publicSignKey);

  // Step B: Encrypt
  const plaintext = new TextEncoder().encode("Top Secret: PQC Cryptographic validation.");
  const ciphertext = await hybridEncrypt(plaintext, parsedRecipientKeys.identity);
  assert(ciphertext instanceof Uint8Array, "Ciphertext should be a packed Uint8Array");
  assert(ciphertext.length > plaintext.length, "Ciphertext should be larger than plaintext");

  // Step C: Decrypt
  const decrypted = await hybridDecrypt(
    ciphertext,
    recipientBundle.mlkemSecretKey,
    recipientBundle.ecdhKeyPair.privateKey
  );
  const decryptedText = new TextDecoder().decode(decrypted);
  assert(decryptedText === "Top Secret: PQC Cryptographic validation.", "Decrypted plaintext should match original text");
}

async function testHybridSigningVerification() {
  logSection("4. Hybrid Dual Signature Tests");

  const bundle = await generateHybridKeyBundle('ml-kem-768', 'ml-dsa-65', 'P-256');
  const message = new TextEncoder().encode("Verify this statement under dual classical-quantum signatures.");

  // Sign message
  const signaturePackage = await hybridSign(
    message,
    bundle.ecdsaKeyPair.privateKey,
    bundle.mldsaSecretKey,
    'ml-dsa-65',
    'P-256'
  );
  assert(typeof signaturePackage === 'string', "Signature package should be a serialized JSON string");

  // Verify signature (Valid Case)
  const isVerified = await hybridVerify(
    message,
    signaturePackage,
    bundle.ecdsaKeyPair.publicKey,
    bundle.mldsaPublicKey,
    'ml-dsa-65',
    'P-256'
  );
  assert(isVerified === true, "Valid signature package should verify successfully");

  // Verify signature (Corrupted Message Case)
  const corruptedMessage = new TextEncoder().encode("Verify this statement under dual classical-quantum signatures!");
  const isCorruptedVerified = await hybridVerify(
    corruptedMessage,
    signaturePackage,
    bundle.ecdsaKeyPair.publicKey,
    bundle.mldsaPublicKey,
    'ml-dsa-65',
    'P-256'
  );
  assert(isCorruptedVerified === false, "Corrupted message should fail verification");
}

async function testKeyWrappingStorage() {
  logSection("5. Key Wrapping & PBKDF2 Storage Tests");

  const password = "SuperSecretPassword123!";
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const rawKeyData = new TextEncoder().encode("ml-kem-secret-key-bytes-test");

  // Derive wrapping key from password
  const wrappingKey = await deriveWrappingKey(password, salt);
  assert(wrappingKey instanceof CryptoKey, "Wrapping key should be a valid CryptoKey object");

  // Encrypt PQ key data
  const { encrypted, iv } = await encryptPQKey(rawKeyData, wrappingKey);
  assert(encrypted instanceof ArrayBuffer, "Encrypted payload should be an ArrayBuffer");
  assert(iv.length === 12, "Initialization vector should be 12 bytes");

  // Decrypt PQ key data
  const decrypted = await decryptPQKey(encrypted, iv, wrappingKey);
  const decryptedText = new TextDecoder().decode(decrypted);
  assert(decryptedText === "ml-kem-secret-key-bytes-test", "Decrypted key bytes should match original");

  // Verify wrapping key with incorrect password
  try {
    const badWrappingKey = await deriveWrappingKey("WrongPassword!", salt);
    await decryptPQKey(encrypted, iv, badWrappingKey);
    assert(false, "Decryption with incorrect password should throw an error");
  } catch (e) {
    assert(true, "Decryption failed as expected with invalid password");
  }
}

async function testParameterSweeps() {
  logSection("6. Cryptographic Parameter Sweep Tests");

  const testCases: { kem: KEMLevel; dsa: DSALevel; curve: ECCurve }[] = [
    { kem: 'ml-kem-512', dsa: 'ml-dsa-44', curve: 'P-256' },
    { kem: 'ml-kem-768', dsa: 'ml-dsa-65', curve: 'P-256' },
    { kem: 'ml-kem-1024', dsa: 'ml-dsa-87', curve: 'P-256' },
    { kem: 'ml-kem-768', dsa: 'ml-dsa-65', curve: 'P-384' },
    { kem: 'ml-kem-1024', dsa: 'ml-dsa-87', curve: 'P-384' }
  ];

  for (const tc of testCases) {
    logInfo(`Testing sweep config: KEM=${tc.kem}, DSA=${tc.dsa}, Curve=${tc.curve}...`);
    
    // 1. Generate key bundle
    const bundle = await generateHybridKeyBundle(tc.kem, tc.dsa, tc.curve);
    assert(bundle.kemLevel === tc.kem && bundle.dsaLevel === tc.dsa && bundle.curve === tc.curve, 
      `Generated key bundle parameters should match KEM=${tc.kem}, DSA=${tc.dsa}, Curve=${tc.curve}`);

    // 2. Format & Parse
    const uploadPack = formatPublicKeysForUpload(bundle);
    const parsed = parsePublicKeyBundle(uploadPack.publicIdentityKey, uploadPack.publicSignKey);

    // 3. Encrypt & Decrypt
    const plaintext = new TextEncoder().encode(`Secure message with config ${tc.kem}-${tc.dsa}-${tc.curve}`);
    const ciphertext = await hybridEncrypt(plaintext, parsed.identity);
    const decrypted = await hybridDecrypt(
      ciphertext,
      bundle.mlkemSecretKey,
      bundle.ecdhKeyPair.privateKey
    );
    const decryptedText = new TextDecoder().decode(decrypted);
    assert(decryptedText === `Secure message with config ${tc.kem}-${tc.dsa}-${tc.curve}`, 
      `Decrypted plaintext should match original under config ${tc.kem}-${tc.dsa}-${tc.curve}`);

    // 4. Sign & Verify
    const message = new TextEncoder().encode(`Sign message with config ${tc.kem}-${tc.dsa}-${tc.curve}`);
    const signaturePackage = await hybridSign(
      message,
      bundle.ecdsaKeyPair.privateKey,
      bundle.mldsaSecretKey,
      tc.dsa,
      tc.curve
    );
    const isVerified = await hybridVerify(
      message,
      signaturePackage,
      bundle.ecdsaKeyPair.publicKey,
      bundle.mldsaPublicKey,
      tc.dsa,
      tc.curve
    );
    assert(isVerified === true, `Signature should verify under config ${tc.kem}-${tc.dsa}-${tc.curve}`);
  }
}

// ── Runner ───────────────────────────────────────────────────────────────────

async function runAll() {
  console.log("\x1b[36;1mStarting Cryptographic & Envelope Unit Tests...\x1b[0m");
  const startTime = Date.now();

  try {
    await testEnvelopePacking();
    await testKeyGenerationAndSerialization();
    await testHybridEncryptionDecryption();
    await testHybridSigningVerification();
    await testKeyWrappingStorage();
    await testParameterSweeps();
  } catch (e) {
    console.error("\x1b[31;1mUnexpected test suite failure:\x1b[0m", e);
    failCount++;
  }

  const duration = ((Date.now() - startTime) / 1000).toFixed(2);
  console.log(`\n\x1b[35;1m=======================================================`);
  console.log(` SUMMARY: Execution completed in ${duration}s`);
  console.log(`=======================================================\x1b[0m`);
  console.log(`  Passed:  \x1b[32m${passCount}\x1b[0m`);
  console.log(`  Failed:  \x1b[31m${failCount}\x1b[0m`);

  if (failCount > 0) {
    console.error("\n\x1b[31;1mTEST SUITE FAILED!\x1b[0m\n");
    (globalThis as any).process?.exit(1);
  } else {
    console.log("\n\x1b[32;1mALL CRYPTO UNIT TESTS PASSED SUCCESSFULLY!\x1b[0m\n");
  }
}

runAll();
