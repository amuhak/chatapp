/**
 * @module crypto/encrypt
 * @description Hybrid post-quantum encryption, decryption, signing, and
 * verification.
 *
 * Encryption:  ML-KEM encapsulate + ECDH derive → HKDF → AES-256-GCM
 * Signing:     ECDSA (Web Crypto) + ML-DSA (liboqs) dual signatures
 *
 * Both classical and post-quantum algorithms must succeed for security —
 * an attacker must break BOTH to compromise a message.
 */

import type {
  KEMLevel,
  DSALevel,
  ECCurve,
  ParsedPublicIdentityKey,
} from './keys.js';
import {
  createKEMInstance,
  createSIGInstance,
  uint8ToBase64,
  base64ToUint8,
} from './keys.js';

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const HKDF_INFO = new TextEncoder().encode('chatapp-hybrid-v1');
const AES_KEY_BITS = 256;
const IV_BYTES = 12; // 96-bit IV for AES-GCM (NIST recommended)

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/** Import a raw ECDH public key for use with deriveBits. */
async function importEcdhPublicKey(
  rawKey: Uint8Array,
  curve: ECCurve,
): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    'raw',
    rawKey as BufferSource,
    { name: 'ECDH', namedCurve: curve },
    false,
    [],
  );
}

/** Derive shared bits via ECDH. Returns raw shared secret bytes. */
async function ecdhDeriveBits(
  privateKey: CryptoKey,
  publicKey: CryptoKey,
  curve: ECCurve,
): Promise<Uint8Array> {
  const bitLength = curve === 'P-256' ? 256 : 384;
  const bits = await crypto.subtle.deriveBits(
    { name: 'ECDH', public: publicKey },
    privateKey,
    bitLength,
  );
  return new Uint8Array(bits);
}

/**
 * HKDF: derive a 256-bit AES key from the combined secret.
 *
 * IKM  = pqSharedSecret || ecdhSharedSecret
 * salt = empty (zero-length)
 * info = "chatapp-hybrid-v1"
 */
async function deriveHybridKey(
  pqSharedSecret: Uint8Array,
  ecdhSharedSecret: Uint8Array,
): Promise<CryptoKey> {
  // Concatenate: PQ secret first, then classical
  const ikm = new Uint8Array(pqSharedSecret.length + ecdhSharedSecret.length);
  ikm.set(pqSharedSecret, 0);
  ikm.set(ecdhSharedSecret, pqSharedSecret.length);

  // Import as raw key material for HKDF
  const baseKey = await crypto.subtle.importKey(
    'raw',
    ikm as BufferSource,
    'HKDF',
    false,
    ['deriveKey'],
  );

  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: new Uint8Array(0) as BufferSource, // empty salt
      info: HKDF_INFO as BufferSource,
    },
    baseKey,
    { name: 'AES-GCM', length: AES_KEY_BITS },
    false, // non-extractable
    ['encrypt', 'decrypt'],
  );
}

// ---------------------------------------------------------------------------
// Hybrid encryption
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Binary Packing Helpers
// ---------------------------------------------------------------------------

function packParams(kemLevel: KEMLevel, curve: ECCurve): number {
  let k = 0;
  if (kemLevel === 'ml-kem-768') k = 1;
  else if (kemLevel === 'ml-kem-1024') k = 2;

  let c = 0;
  if (curve === 'P-384') c = 1;

  return (k << 4) | c;
}

function unpackParams(byte: number): { kemLevel: KEMLevel; curve: ECCurve } {
  const k = byte >> 4;
  const c = byte & 0x0f;

  const kemLevel: KEMLevel = k === 0 ? 'ml-kem-512' : k === 1 ? 'ml-kem-768' : 'ml-kem-1024';
  const curve: ECCurve = c === 0 ? 'P-256' : 'P-384';

  return { kemLevel, curve };
}

// ---------------------------------------------------------------------------
// Hybrid encryption
// ---------------------------------------------------------------------------

/**
 * Encrypt `plaintext` using hybrid PQ + classical crypto.
 *
 * 1. Generate ephemeral ECDH key pair
 * 2. ECDH derive with recipient's classical public key
 * 3. ML-KEM encapsulate with recipient's PQ public key
 * 4. HKDF(pqSecret || ecdhSecret) → AES-256-GCM key
 * 5. AES-256-GCM encrypt (random 12-byte IV)
 * 6. Pack into a single compact binary payload:
 *    [1 byte params][12 bytes IV][1 byte ecdhLen][ecdhBytes][2 bytes pqLen][pqBytes][aesCiphertext]
 *
 * @returns Packed binary payload
 */
export async function hybridEncrypt(
  plaintext: Uint8Array,
  recipientIdentityKey: ParsedPublicIdentityKey,
): Promise<Uint8Array> {
  const curve = recipientIdentityKey.params.curve;
  const kemLevel = recipientIdentityKey.params.kemLevel;

  // 1. Ephemeral ECDH key pair
  const ephemeralEcdh = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: curve },
    true, // extractable — we need to send the public key
    ['deriveBits'],
  );

  // 2. ECDH shared secret
  const recipientEcdhPub = await importEcdhPublicKey(recipientIdentityKey.ecdhRaw, curve);
  const ecdhSharedSecret = await ecdhDeriveBits(ephemeralEcdh.privateKey, recipientEcdhPub, curve);

  // 3. ML-KEM encapsulate
  const kemInstance = await createKEMInstance(kemLevel);
  const { ciphertext: pqCiphertext, sharedSecret: pqSharedSecret } = kemInstance.encapsulate(recipientIdentityKey.mlkemPublicKey);
  kemInstance.destroy();

  // 4. HKDF → AES key
  const aesKey = await deriveHybridKey(pqSharedSecret, ecdhSharedSecret);

  // 5. AES-256-GCM encrypt
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv as BufferSource },
    aesKey,
    plaintext as BufferSource,
  );

  // 6. Pack into binary buffer
  const ephPubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', ephemeralEcdh.publicKey));
  const aesBytes = new Uint8Array(encrypted);

  const totalLen = 1 + IV_BYTES + 1 + ephPubRaw.length + 2 + pqCiphertext.length + aesBytes.length;
  const packed = new Uint8Array(totalLen);
  let offset = 0;

  // Params (1)
  packed[offset++] = packParams(kemLevel, curve);
  // IV (12)
  packed.set(iv, offset);
  offset += IV_BYTES;
  // ECDH len (1)
  packed[offset++] = ephPubRaw.length;
  // ECDH bytes
  packed.set(ephPubRaw, offset);
  offset += ephPubRaw.length;
  // PQ len (2)
  packed[offset++] = (pqCiphertext.length >> 8) & 0xff;
  packed[offset++] = pqCiphertext.length & 0xff;
  // PQ bytes
  packed.set(pqCiphertext, offset);
  offset += pqCiphertext.length;
  // AES bytes
  packed.set(aesBytes, offset);

  return packed;
}

// ---------------------------------------------------------------------------
// Symmetric encryption (Sender Keys)
// ---------------------------------------------------------------------------

export async function generateSymmetricKey(): Promise<CryptoKey> {
  return crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    true, // extractable so we can share it via hybrid encryption
    ['encrypt', 'decrypt']
  );
}

export async function importSymmetricKey(raw: ArrayBuffer): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    'raw',
    raw,
    'AES-GCM',
    false,
    ['encrypt', 'decrypt']
  );
}

export async function exportSymmetricKey(key: CryptoKey): Promise<ArrayBuffer> {
  return crypto.subtle.exportKey('raw', key);
}

export async function symmetricEncrypt(
  plaintext: Uint8Array,
  key: CryptoKey
): Promise<Uint8Array> {
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv as BufferSource },
    key,
    plaintext as BufferSource
  );
  const aesBytes = new Uint8Array(encrypted);
  const packed = new Uint8Array(IV_BYTES + aesBytes.length);
  packed.set(iv, 0);
  packed.set(aesBytes, IV_BYTES);
  return packed;
}

export async function symmetricDecrypt(
  packed: Uint8Array,
  key: CryptoKey
): Promise<Uint8Array> {
  const iv = packed.slice(0, IV_BYTES);
  const ciphertext = packed.slice(IV_BYTES);
  const decrypted = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: iv as BufferSource },
    key,
    ciphertext as BufferSource
  );
  return new Uint8Array(decrypted);
}

// ---------------------------------------------------------------------------
// Hybrid decryption
// ---------------------------------------------------------------------------

/**
 * Decrypt a packed binary message produced by `hybridEncrypt`.
 */
export async function hybridDecrypt(
  packed: Uint8Array,
  recipientMlkemSecretKey: Uint8Array,
  recipientEcdhPrivateKey: CryptoKey,
): Promise<Uint8Array> {
  let offset = 0;

  // Parse params
  const { kemLevel, curve } = unpackParams(packed[offset++]);
  
  // Parse IV
  const iv = packed.slice(offset, offset + IV_BYTES);
  offset += IV_BYTES;

  // Parse ECDH
  const ecdhLen = packed[offset++];
  const ephemeralPubRaw = packed.slice(offset, offset + ecdhLen);
  offset += ecdhLen;

  // Parse PQ
  const pqLen = (packed[offset] << 8) | packed[offset + 1];
  offset += 2;
  const pqCiphertext = packed.slice(offset, offset + pqLen);
  offset += pqLen;

  // Parse AES
  const ciphertext = packed.slice(offset);

  // 2. ECDH derive
  const ephemeralPubKey = await importEcdhPublicKey(ephemeralPubRaw, curve);
  const ecdhSharedSecret = await ecdhDeriveBits(recipientEcdhPrivateKey, ephemeralPubKey, curve);

  // 3. ML-KEM decapsulate
  const kemInstance = await createKEMInstance(kemLevel);
  const pqSharedSecret = kemInstance.decapsulate(pqCiphertext, recipientMlkemSecretKey);
  kemInstance.destroy();

  // 4. HKDF → AES key
  const aesKey = await deriveHybridKey(pqSharedSecret, ecdhSharedSecret);

  // 5. AES-256-GCM decrypt
  const decrypted = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: iv as BufferSource },
    aesKey,
    ciphertext as BufferSource,
  );

  return new Uint8Array(decrypted);
}

// ---------------------------------------------------------------------------
// Hybrid signing
// ---------------------------------------------------------------------------

/** JSON structure serialized as signature package. */
interface SignaturePackage {
  ecdsa: string;   // base64 DER-encoded ECDSA signature
  mldsa: string;   // base64 ML-DSA signature
  dsaLevel: DSALevel;
}

/**
 * Produce a dual signature over `message`:
 *   1. ECDSA via Web Crypto
 *   2. ML-DSA via liboqs
 *
 * Both must verify for the message to be considered authentic.
 */
export async function hybridSign(
  message: Uint8Array,
  ecdsaPrivateKey: CryptoKey,
  mldsaSecretKey: Uint8Array,
  dsaLevel: DSALevel,
  curve: ECCurve = 'P-256',
): Promise<string> {
  // Determine hash algorithm based on curve strength
  const hash = curve === 'P-384' ? 'SHA-384' : 'SHA-256';

  // 1. ECDSA sign
  const ecdsaSig = await crypto.subtle.sign(
    { name: 'ECDSA', hash },
    ecdsaPrivateKey,
    message as BufferSource,
  );

  // 2. ML-DSA sign
  const sigInstance = await createSIGInstance(dsaLevel);
  const mldsaSig = sigInstance.sign(message, mldsaSecretKey);
  sigInstance.destroy();

  const pkg: SignaturePackage = {
    ecdsa: uint8ToBase64(new Uint8Array(ecdsaSig)),
    mldsa: uint8ToBase64(mldsaSig),
    dsaLevel,
  };

  return JSON.stringify(pkg);
}

// ---------------------------------------------------------------------------
// Hybrid verification
// ---------------------------------------------------------------------------

/**
 * Verify a dual signature produced by `hybridSign`.
 *
 * BOTH ECDSA and ML-DSA signatures must be valid — if either fails,
 * the function returns `false`.
 *
 * @param ecdsaPublicKey - Either a CryptoKey or raw bytes to import.
 */
export async function hybridVerify(
  message: Uint8Array,
  signaturePackage: string,
  ecdsaPublicKey: CryptoKey | Uint8Array,
  mldsaPublicKey: Uint8Array,
  dsaLevel: DSALevel,
  curve: ECCurve,
): Promise<boolean> {
  const pkg = JSON.parse(signaturePackage) as SignaturePackage;
  const ecdsaSig = base64ToUint8(pkg.ecdsa);
  const mldsaSig = base64ToUint8(pkg.mldsa);
  const hash = curve === 'P-384' ? 'SHA-384' : 'SHA-256';

  // Import raw ECDSA public key if needed
  let ecdsaKey: CryptoKey;
  if (ecdsaPublicKey instanceof Uint8Array) {
    ecdsaKey = await crypto.subtle.importKey(
      'raw',
      ecdsaPublicKey as BufferSource,
      { name: 'ECDSA', namedCurve: curve },
      false,
      ['verify'],
    );
  } else {
    ecdsaKey = ecdsaPublicKey;
  }

  // Run both verifications in parallel
  const sigInstance = await createSIGInstance(dsaLevel);

  const [ecdsaValid, mldsaValid] = await Promise.all([
    crypto.subtle.verify(
      { name: 'ECDSA', hash },
      ecdsaKey,
      ecdsaSig as BufferSource,
      message as BufferSource,
    ),
    Promise.resolve(sigInstance.verify(message, mldsaSig, mldsaPublicKey)),
  ]);

  sigInstance.destroy();

  // BOTH must pass — this is AND-composition for hybrid security
  return ecdsaValid && mldsaValid;
}

// ---------------------------------------------------------------------------
// Signed Envelope Packing
// ---------------------------------------------------------------------------

export function packSignedMessage(plaintext: Uint8Array, signatureStr: string): Uint8Array {
  const sigBytes = new TextEncoder().encode(signatureStr);
  const packed = new Uint8Array(2 + sigBytes.length + plaintext.length);
  packed[0] = (sigBytes.length >> 8) & 0xff;
  packed[1] = sigBytes.length & 0xff;
  packed.set(sigBytes, 2);
  packed.set(plaintext, 2 + sigBytes.length);
  return packed;
}

export function unpackSignedMessage(packed: Uint8Array): { plaintext: Uint8Array; signatureStr: string } {
  const sigLen = (packed[0] << 8) | packed[1];
  const sigBytes = packed.slice(2, 2 + sigLen);
  const signatureStr = new TextDecoder().decode(sigBytes);
  const plaintext = packed.slice(2 + sigLen);
  return { plaintext, signatureStr };
}
