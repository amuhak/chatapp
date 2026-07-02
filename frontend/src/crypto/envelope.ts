/**
 * @module crypto/envelope
 * @description Binary message envelope with header for forward-compatibility.
 *
 * Format (before encryption):
 * | Bits  | Field           | Values                                          |
 * |-------|-----------------|-------------------------------------------------|
 * | 0-2   | Version         | 3 bits (0b000 = v1)                             |
 * | 3-5   | Compression     | 3 bits (0b000 = none, 0b001 = gzip)             |
 * | 6-7   | Message Type    | 2 bits (00=text, 01=image, 10=file, 11=system)  |
 * | 8-15  | Padding Length  | 8 bits (0-255 padding bytes appended)           |
 * | 16+   | Payload+Padding | Variable length                                 |
 *
 * Minimum message size: 255 bytes (padded with random data).
 */

// ---------------------------------------------------------------------------
// Enums
// ---------------------------------------------------------------------------

export const MessageVersion = {
  V1: 0,
} as const;
export type MessageVersion = (typeof MessageVersion)[keyof typeof MessageVersion];

export const Compression = {
  NONE: 0,
  GZ: 1,
  ZSTD: 2,
  BROTLI: 3,
  JXL: 6,
  AVIF: 7,
} as const;
export type Compression = (typeof Compression)[keyof typeof Compression];

export const MessageType = {
  TEXT: 0,
  IMAGE: 1,
  FILE: 2,
  SYSTEM: 3,
} as const;
export type MessageType = (typeof MessageType)[keyof typeof MessageType];

export const MIN_MESSAGE_SIZE = 255;

const HEADER_SIZE = 2; // bytes

// ---------------------------------------------------------------------------
// Pack
// ---------------------------------------------------------------------------

/**
 * Pack a payload into a binary envelope with a 2-byte header and random padding.
 *
 * - Messages smaller than MIN_MESSAGE_SIZE bytes (including header) are padded.
 * - Padding bytes are cryptographically random for traffic-analysis resistance.
 */
export function packEnvelope(
  payload: Uint8Array,
  type: MessageType = MessageType.TEXT,
  version: MessageVersion = MessageVersion.V1,
  compression: Compression = Compression.NONE,
): Uint8Array {
  // Calculate padding
  const totalWithoutPadding = HEADER_SIZE + payload.length;
  let paddingLength = 0;

  if (totalWithoutPadding < MIN_MESSAGE_SIZE) {
    paddingLength = MIN_MESSAGE_SIZE - totalWithoutPadding;
  }

  // Clamp to 255 (max representable in 8 bits)
  if (paddingLength > 255) paddingLength = 255;

  // Build header byte 0: version(3) | compression(3) | type(2)
  const byte0 = ((version & 0x07) << 5) | ((compression & 0x07) << 2) | (type & 0x03);

  // Header byte 1: padding length
  const byte1 = paddingLength & 0xff;

  // Allocate result
  const result = new Uint8Array(HEADER_SIZE + payload.length + paddingLength);

  // Write header
  result[0] = byte0;
  result[1] = byte1;

  // Write payload
  result.set(payload, HEADER_SIZE);

  // Write random padding
  if (paddingLength > 0) {
    const padding = new Uint8Array(paddingLength);
    crypto.getRandomValues(padding);
    result.set(padding, HEADER_SIZE + payload.length);
  }

  return result;
}

// ---------------------------------------------------------------------------
// Unpack
// ---------------------------------------------------------------------------

export interface UnpackedEnvelope {
  version: number;
  compression: number;
  type: number;
  payload: Uint8Array;
}

/**
 * Unpack a binary envelope, stripping the header and padding.
 */
export function unpackEnvelope(data: Uint8Array): UnpackedEnvelope {
  if (data.length < HEADER_SIZE) {
    throw new Error(`Envelope too short: ${data.length} bytes (need at least ${HEADER_SIZE})`);
  }

  const byte0 = data[0];
  const byte1 = data[1];

  const version = (byte0 >> 5) & 0x07;
  const compression = (byte0 >> 2) & 0x07;
  const type = byte0 & 0x03;
  const paddingLength = byte1;

  const payloadEnd = data.length - paddingLength;
  if (payloadEnd < HEADER_SIZE) {
    throw new Error('Invalid envelope: padding length exceeds data size');
  }

  const payload = data.slice(HEADER_SIZE, payloadEnd);

  return { version, compression, type, payload };
}
