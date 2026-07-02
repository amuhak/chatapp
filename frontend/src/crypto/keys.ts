/**
 * @module crypto/keys
 * @description Hybrid post-quantum key generation and serialization.
 *
 * Generates paired classical (ECDH + ECDSA via Web Crypto API) and
 * post-quantum (ML-KEM + ML-DSA via liboqs WASM) key bundles.
 *
 * Classical private keys are non-extractable CryptoKey objects.
 * PQ secret keys are raw Uint8Arrays — encrypt before persisting.
 */

import { createMLKEM512, createMLKEM768, createMLKEM1024 } from '@oqs/liboqs-js/kem';
import { createMLDSA44, createMLDSA65, createMLDSA87 } from '@oqs/liboqs-js/sig';
import type { KEMInstance, SIGInstance } from '@oqs/liboqs-js';

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export type KEMLevel = 'ml-kem-512' | 'ml-kem-768' | 'ml-kem-1024';
export type DSALevel = 'ml-dsa-44' | 'ml-dsa-65' | 'ml-dsa-87';
export type ECCurve = 'P-256' | 'P-384';

export interface HybridKeyBundle {
  /** ECDH key pair – private key is non-extractable */
  ecdhKeyPair: CryptoKeyPair;
  /** ECDSA key pair – private key is non-extractable */
  ecdsaKeyPair: CryptoKeyPair;
  /** Exported raw ECDH public key */
  ecdhPublicRaw: ArrayBuffer;
  /** Exported raw ECDSA public key */
  ecdsaPublicRaw: ArrayBuffer;

  /** ML-KEM public key (liboqs) */
  mlkemPublicKey: Uint8Array;
  /** ML-KEM secret key (liboqs) – encrypt before storage */
  mlkemSecretKey: Uint8Array;
  /** ML-DSA public key (liboqs) */
  mldsaPublicKey: Uint8Array;
  /** ML-DSA secret key (liboqs) – encrypt before storage */
  mldsaSecretKey: Uint8Array;

  kemLevel: KEMLevel;
  dsaLevel: DSALevel;
  curve: ECCurve;
}

/** Parsed public identity key (encryption half) received from a peer. */
export interface ParsedPublicIdentityKey {
  ecdhRaw: Uint8Array;
  mlkemPublicKey: Uint8Array;
  params: { curve: ECCurve; kemLevel: KEMLevel };
}

/** Parsed public signing key received from a peer. */
export interface ParsedPublicSignKey {
  ecdsaRaw: Uint8Array;
  mldsaPublicKey: Uint8Array;
  params: { curve: ECCurve; dsaLevel: DSALevel };
}

/** Both parsed public key halves together. */
export interface ParsedPublicKeyBundle {
  identity: ParsedPublicIdentityKey;
  signing: ParsedPublicSignKey;
}

// ---------------------------------------------------------------------------
// Base-64 helpers (standard alphabet, uses btoa/atob)
// ---------------------------------------------------------------------------

export function uint8ToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function base64ToUint8(b64: string): Uint8Array {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function arrayBufferToBase64(buf: ArrayBuffer): string {
  return uint8ToBase64(new Uint8Array(buf));
}

// ---------------------------------------------------------------------------
// PQ factory helpers
// ---------------------------------------------------------------------------

async function createKEMInstance(level: KEMLevel): Promise<KEMInstance> {
  switch (level) {
    case 'ml-kem-512':
      return createMLKEM512();
    case 'ml-kem-768':
      return createMLKEM768();
    case 'ml-kem-1024':
      return createMLKEM1024();
    default: {
      const _exhaustive: never = level;
      throw new Error(`Unknown KEM level: ${_exhaustive}`);
    }
  }
}

async function createSIGInstance(level: DSALevel): Promise<SIGInstance> {
  switch (level) {
    case 'ml-dsa-44':
      return createMLDSA44();
    case 'ml-dsa-65':
      return createMLDSA65();
    case 'ml-dsa-87':
      return createMLDSA87();
    default: {
      const _exhaustive: never = level;
      throw new Error(`Unknown DSA level: ${_exhaustive}`);
    }
  }
}

// Re-export so other modules can use these without importing liboqs directly
export { createKEMInstance, createSIGInstance };

// ---------------------------------------------------------------------------
// Key generation
// ---------------------------------------------------------------------------

/**
 * Generate a complete hybrid key bundle:
 *   - ECDH + ML-KEM for key exchange
 *   - ECDSA + ML-DSA for signing
 *
 * Classical private keys are non-extractable; PQ secret keys must be
 * encrypted before persisting to IndexedDB (see `storage.ts`).
 */
export async function generateHybridKeyBundle(
  kemLevel: KEMLevel = 'ml-kem-768',
  dsaLevel: DSALevel = 'ml-dsa-65',
  curve: ECCurve = 'P-256',
): Promise<HybridKeyBundle> {
  // 1. Generate all four key pairs in parallel
  const [ecdhKeyPair, ecdsaKeyPair, kemInstance, sigInstance] = await Promise.all([
    crypto.subtle.generateKey(
      { name: 'ECDH', namedCurve: curve },
      false, // non-extractable private key
      ['deriveBits'],
    ),
    crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: curve },
      false, // non-extractable private key
      ['sign', 'verify'],
    ),
    createKEMInstance(kemLevel),
    createSIGInstance(dsaLevel),
  ]);

  // 2. Generate PQ key pairs
  const mlkemKeys = kemInstance.generateKeyPair();
  const mldsaKeys = sigInstance.generateKeyPair();

  // 3. Clean up WASM instances
  kemInstance.destroy();
  sigInstance.destroy();

  // 4. Export classical public keys as raw bytes
  const [ecdhPublicRaw, ecdsaPublicRaw] = await Promise.all([
    crypto.subtle.exportKey('raw', ecdhKeyPair.publicKey),
    crypto.subtle.exportKey('raw', ecdsaKeyPair.publicKey),
  ]);

  return {
    ecdhKeyPair,
    ecdsaKeyPair,
    ecdhPublicRaw,
    ecdsaPublicRaw,
    mlkemPublicKey: mlkemKeys.publicKey,
    mlkemSecretKey: mlkemKeys.secretKey,
    mldsaPublicKey: mldsaKeys.publicKey,
    mldsaSecretKey: mldsaKeys.secretKey,
    kemLevel,
    dsaLevel,
    curve,
  };
}

// ---------------------------------------------------------------------------
// Serialization for upload to delivery service
// ---------------------------------------------------------------------------

/**
 * Serialize a bundle's public keys into the JSON format expected by the
 * delivery service for key upload.
 */
export function formatPublicKeysForUpload(bundle: HybridKeyBundle): {
  publicIdentityKey: string;
  publicSignKey: string;
} {
  const publicIdentityKey = JSON.stringify({
    ecdh: arrayBufferToBase64(bundle.ecdhPublicRaw),
    mlkem: uint8ToBase64(bundle.mlkemPublicKey),
    params: { curve: bundle.curve, kemLevel: bundle.kemLevel },
  });

  const publicSignKey = JSON.stringify({
    ecdsa: arrayBufferToBase64(bundle.ecdsaPublicRaw),
    mldsa: uint8ToBase64(bundle.mldsaPublicKey),
    params: { curve: bundle.curve, dsaLevel: bundle.dsaLevel },
  });

  return { publicIdentityKey, publicSignKey };
}

// ---------------------------------------------------------------------------
// Parsing received public keys
// ---------------------------------------------------------------------------

/**
 * Parse the JSON-encoded public key strings received from a peer (via the
 * delivery service) into typed objects with raw byte arrays.
 */
export function parsePublicKeyBundle(
  publicIdentityKeyStr: string,
  publicSignKeyStr: string,
): ParsedPublicKeyBundle {
  const id = JSON.parse(publicIdentityKeyStr) as {
    ecdh: string;
    mlkem: string;
    params: { curve: ECCurve; kemLevel: KEMLevel };
  };

  const sign = JSON.parse(publicSignKeyStr) as {
    ecdsa: string;
    mldsa: string;
    params: { curve: ECCurve; dsaLevel: DSALevel };
  };

  return {
    identity: {
      ecdhRaw: base64ToUint8(id.ecdh),
      mlkemPublicKey: base64ToUint8(id.mlkem),
      params: id.params,
    },
    signing: {
      ecdsaRaw: base64ToUint8(sign.ecdsa),
      mldsaPublicKey: base64ToUint8(sign.mldsa),
      params: sign.params,
    },
  };
}
