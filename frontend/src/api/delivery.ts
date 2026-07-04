/**
 * Delivery Service API Client
 *
 * Manages key distribution: asymmetric identity keys and
 * encrypted symmetric sender keys via /api/delivery.
 */

import { ApiError } from './identity';

const BASE_URL = '/api/delivery';

// ── Types ─────────────────────────────────────────────────────

export interface KeyUploadPayload {
  deviceName: string;
  publicIdentityKey: string;
  publicSignKey: string;
}

export interface KeyUploadResponse {
  message: string;
  deviceId: string;
}

// ── Internal helpers ──────────────────────────────────────────

function authHeader(token: string): Record<string, string> {
  return { Authorization: `Bearer ${token}` };
}

async function handleResponse<T>(response: Response): Promise<T> {
  let body: unknown;
  const contentType = response.headers.get('Content-Type') ?? '';

  if (contentType.includes('application/json')) {
    body = await response.json();
  } else {
    body = await response.text();
  }

  if (!response.ok) {
    const message =
      typeof body === 'object' && body !== null && 'error' in body
        ? String((body as Record<string, unknown>).error)
        : typeof body === 'object' && body !== null && 'message' in body
          ? String((body as Record<string, unknown>).message)
          : `Request failed with status ${response.status}`;
    throw new ApiError(response.status, message, body);
  }

  return body as T;
}

// ── API Functions ─────────────────────────────────────────────

/**
 * Upload this device's public asymmetric keys (identity + signing).
 * POST /asymmetric/upload
 */
export async function uploadAsymmetricKeys(
  token: string,
  payload: KeyUploadPayload,
): Promise<KeyUploadResponse> {
  const response = await fetch(`${BASE_URL}/asymmetric/upload`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...authHeader(token),
    },
    body: JSON.stringify(payload),
  });
  return handleResponse<KeyUploadResponse>(response);
}

/**
 * Fetch public asymmetric keys for a list of user UUIDs.
 * POST /asymmetric/fetch  body: { UUIDs: [...] }
 * Returns: { userUuid: { deviceId: publicIdentityKey, ... }, ... }
 */
export async function fetchAsymmetricKeys(
  token: string,
  uuids: string[],
): Promise<Record<string, Record<string, string>>> {
  const response = await fetch(`${BASE_URL}/asymmetric/fetch`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...authHeader(token),
    },
    body: JSON.stringify({ UUIDs: uuids }),
  });
  return handleResponse<Record<string, Record<string, string>>>(response);
}

/**
 * Fetch the registered public signing keys for a list of user UUIDs.
 * POST /asymmetric/fetch-signing  body: { UUIDs: [...] }
 * Returns: { userUuid: { deviceId: publicSignKey, ... }, ... }
 */
export async function fetchSigningKeys(
  token: string,
  uuids: string[],
): Promise<Record<string, Record<string, string>>> {
  const response = await fetch(`${BASE_URL}/asymmetric/fetch-signing`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...authHeader(token),
    },
    body: JSON.stringify({ UUIDs: uuids }),
  });
  return handleResponse<Record<string, Record<string, string>>>(response);
}

/**
 * Upload encrypted symmetric sender keys for recipient devices.
 * POST /symmetric/upload  body: { keys: { recipientUuid: { deviceId: encryptedKey } } }
 */
export async function uploadSymmetricKeys(
  token: string,
  keys: Record<string, Record<string, string>>,
): Promise<void> {
  const response = await fetch(`${BASE_URL}/symmetric/upload`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...authHeader(token),
    },
    body: JSON.stringify({ keys }),
  });
  await handleResponse<unknown>(response);
}

/**
 * Fetch symmetric keys addressed to this device.
 * GET /symmetric/fetch?deviceId=X
 */
export async function fetchSymmetricKeys(
  token: string,
  deviceId: string,
): Promise<any[]> {
  const response = await fetch(
    `${BASE_URL}/symmetric/fetch?deviceId=${encodeURIComponent(deviceId)}`,
    {
      method: 'GET',
      headers: authHeader(token),
    },
  );
  return handleResponse<any[]>(response);
}

/**
 * Acknowledge receipt of a symmetric key.
 * POST /ack  body: { deviceId, keyUuid }
 */
export async function ackSymmetricKey(
  token: string,
  deviceId: string,
  keyUuid: string,
): Promise<void> {
  const response = await fetch(`${BASE_URL}/ack`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...authHeader(token),
    },
    body: JSON.stringify({ deviceId, keyUuid }),
  });
  await handleResponse<unknown>(response);
}
