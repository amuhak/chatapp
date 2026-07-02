/**
 * Global type augmentations to work around TypeScript 5.7+
 * Uint8Array<ArrayBufferLike> vs BufferSource incompatibility.
 */

// Tell TypeScript that Uint8Array is always backed by ArrayBuffer
// (not SharedArrayBuffer) in our codebase. This is safe because
// all our Uint8Arrays come from crypto.getRandomValues, liboqs WASM,
// or new Uint8Array() — none use SharedArrayBuffer.
declare global {
  interface Uint8Array {
    readonly buffer: ArrayBuffer;
  }
}

export {};
