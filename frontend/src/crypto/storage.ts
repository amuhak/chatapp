/**
 * @module crypto/storage
 * @description Secure key storage: PBKDF2 key derivation and
 * AES-256-GCM encryption of PQ secret keys for IndexedDB persistence.
 *
 * Classical CryptoKey objects (non-extractable) are stored directly
 * via structured cloning. PQ keys (raw Uint8Arrays from liboqs) are
 * encrypted with a password-derived wrapping key before storage.
 */

import type { KEMLevel, DSALevel, ECCurve } from './keys';
import type { DB } from '../db/indexeddb';

// Re-export so pages can import HybridKeyBundle from here
export type { HybridKeyBundle } from './keys';
export type { KEMLevel, DSALevel, ECCurve } from './keys';

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const PBKDF2_ITERATIONS = 600_000;
const PBKDF2_HASH = 'SHA-256';
const AES_KEY_BITS = 256;
const SALT_BYTES = 16;
const IV_BYTES = 12;

// Key names in IndexedDB
const KEY_NAMES = {
  ECDH_PRIVATE: 'ecdh-private',
  ECDH_PUBLIC: 'ecdh-public-pair',
  ECDSA_PRIVATE: 'ecdsa-private',
  ECDSA_PUBLIC: 'ecdsa-public-pair',
  ECDH_PUBLIC_RAW: 'ecdh-public-raw',
  ECDSA_PUBLIC_RAW: 'ecdsa-public-raw',
  MLKEM_PUBLIC: 'mlkem-public',
  MLKEM_SECRET_ENCRYPTED: 'mlkem-secret-encrypted',
  MLDSA_PUBLIC: 'mldsa-public',
  MLDSA_SECRET_ENCRYPTED: 'mldsa-secret-encrypted',
  PBKDF2_SALT: 'pbkdf2-salt',
} as const;

// ---------------------------------------------------------------------------
// PBKDF2 wrapping key derivation
// ---------------------------------------------------------------------------

export async function deriveWrappingKey(
  password: string,
  salt: Uint8Array,
): Promise<CryptoKey> {
  const encoder = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    encoder.encode(password) as BufferSource,
    'PBKDF2',
    false,
    ['deriveKey'],
  );

  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt as BufferSource,
      iterations: PBKDF2_ITERATIONS,
      hash: PBKDF2_HASH,
    },
    keyMaterial,
    { name: 'AES-GCM', length: AES_KEY_BITS },
    false,
    ['encrypt', 'decrypt'],
  );
}

// ---------------------------------------------------------------------------
// PQ key encryption/decryption
// ---------------------------------------------------------------------------

export async function encryptPQKey(
  secretKey: Uint8Array,
  wrappingKey: CryptoKey,
): Promise<{ encrypted: ArrayBuffer; iv: Uint8Array }> {
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv as BufferSource },
    wrappingKey,
    secretKey as BufferSource,
  );
  return { encrypted, iv };
}

export async function decryptPQKey(
  encrypted: ArrayBuffer,
  iv: Uint8Array,
  wrappingKey: CryptoKey,
): Promise<Uint8Array> {
  const decrypted = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: iv as BufferSource },
    wrappingKey,
    encrypted,
  );
  return new Uint8Array(decrypted);
}

// ---------------------------------------------------------------------------
// Full bundle store/load
// ---------------------------------------------------------------------------

// We need the runtime type so use a regular import for the interface
import type { HybridKeyBundle } from './keys';

export async function storeKeyBundle(
  bundle: HybridKeyBundle,
  password: string,
  db: DB,
): Promise<void> {
  const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
  const wrappingKey = await deriveWrappingKey(password, salt);

  const [mlkemEncrypted, mldsaEncrypted] = await Promise.all([
    encryptPQKey(bundle.mlkemSecretKey, wrappingKey),
    encryptPQKey(bundle.mldsaSecretKey, wrappingKey),
  ]);

  await Promise.all([
    db.setKey(KEY_NAMES.ECDH_PUBLIC, bundle.ecdhKeyPair),
    db.setKey(KEY_NAMES.ECDSA_PUBLIC, bundle.ecdsaKeyPair),
    db.setKey(KEY_NAMES.ECDH_PUBLIC_RAW, bundle.ecdhPublicRaw),
    db.setKey(KEY_NAMES.ECDSA_PUBLIC_RAW, bundle.ecdsaPublicRaw),
    db.setKey(KEY_NAMES.MLKEM_PUBLIC, bundle.mlkemPublicKey),
    db.setKey(KEY_NAMES.MLDSA_PUBLIC, bundle.mldsaPublicKey),
    db.setKey(KEY_NAMES.MLKEM_SECRET_ENCRYPTED, {
      encrypted: mlkemEncrypted.encrypted,
      iv: mlkemEncrypted.iv,
    }),
    db.setKey(KEY_NAMES.MLDSA_SECRET_ENCRYPTED, {
      encrypted: mldsaEncrypted.encrypted,
      iv: mldsaEncrypted.iv,
    }),
    db.setKey(KEY_NAMES.PBKDF2_SALT, salt),
  ]);
}

export async function loadKeyBundle(
  password: string,
  db: DB,
): Promise<HybridKeyBundle | null> {
  const [
    ecdhPairRaw,
    ecdsaPairRaw,
    ecdhPubRaw,
    ecdsaPubRaw,
    mlkemPub,
    mldsaPub,
    mlkemSecEnc,
    mldsaSecEnc,
    saltRaw,
  ] = await Promise.all([
    db.getKey(KEY_NAMES.ECDH_PUBLIC),
    db.getKey(KEY_NAMES.ECDSA_PUBLIC),
    db.getKey(KEY_NAMES.ECDH_PUBLIC_RAW),
    db.getKey(KEY_NAMES.ECDSA_PUBLIC_RAW),
    db.getKey(KEY_NAMES.MLKEM_PUBLIC),
    db.getKey(KEY_NAMES.MLDSA_PUBLIC),
    db.getKey(KEY_NAMES.MLKEM_SECRET_ENCRYPTED),
    db.getKey(KEY_NAMES.MLDSA_SECRET_ENCRYPTED),
    db.getKey(KEY_NAMES.PBKDF2_SALT),
  ]);

  if (!ecdhPairRaw || !ecdsaPairRaw || !saltRaw) {
    return null;
  }

  const salt = saltRaw as Uint8Array;
  const wrappingKey = await deriveWrappingKey(password, salt);

  const mlkemSecData = mlkemSecEnc as { encrypted: ArrayBuffer; iv: Uint8Array };
  const mldsaSecData = mldsaSecEnc as { encrypted: ArrayBuffer; iv: Uint8Array };

  const [mlkemSecretKey, mldsaSecretKey] = await Promise.all([
    decryptPQKey(mlkemSecData.encrypted, mlkemSecData.iv, wrappingKey),
    decryptPQKey(mldsaSecData.encrypted, mldsaSecData.iv, wrappingKey),
  ]);

  const device = await db.getDevice();

  return {
    ecdhKeyPair: ecdhPairRaw as CryptoKeyPair,
    ecdsaKeyPair: ecdsaPairRaw as CryptoKeyPair,
    ecdhPublicRaw: ecdhPubRaw as ArrayBuffer,
    ecdsaPublicRaw: ecdsaPubRaw as ArrayBuffer,
    mlkemPublicKey: mlkemPub as Uint8Array,
    mlkemSecretKey,
    mldsaPublicKey: mldsaPub as Uint8Array,
    mldsaSecretKey,
    kemLevel: (device?.kemLevel ?? 'ml-kem-768') as KEMLevel,
    dsaLevel: (device?.dsaLevel ?? 'ml-dsa-65') as DSALevel,
    curve: (device?.curve ?? 'P-256') as ECCurve,
  };
}
