/**
 * Message Service API Client
 *
 * Handles sending and receiving encrypted messages via /api/message.
 */

import { ApiError } from './identity';

const BASE_URL = '/api/message';

// ── Types ─────────────────────────────────────────────────────

export interface SendMessagePayload {
  message_uuid: string;
  chat_uuid: string;
  recipient_uuids: string[];
  encrypted_payload: string;
  timestamp: string; // string of unix epoch millis
  sender_device_uuid: string;
}

export interface FetchedMessage {
  message_uuid: string;
  chat_uuid: string;
  sender: string;
  recipient_device: string;
  timestamp: number;
  encrypted_payload: string;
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
 * Send an encrypted message.
 * POST / (root of message service)
 */
export async function sendMessage(
  token: string,
  payload: SendMessagePayload,
): Promise<void> {
  const response = await fetch(`${BASE_URL}/`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...authHeader(token),
    },
    body: JSON.stringify(payload),
  });
  await handleResponse<unknown>(response);
}

/**
 * Fetch all pending messages for a device.
 * GET /fetch?deviceId=X
 * Returns { messages: [...] }
 */
export async function fetchMessages(
  token: string,
  deviceId: string,
): Promise<FetchedMessage[]> {
  const response = await fetch(
    `${BASE_URL}/fetch?deviceId=${encodeURIComponent(deviceId)}`,
    {
      method: 'GET',
      headers: authHeader(token),
    },
  );
  const result = await handleResponse<{ messages: FetchedMessage[] }>(response);
  return result.messages;
}

/**
 * Acknowledge receipt of a message.
 * POST /ack  body: { message_uuid, recipientDeviceUuid }
 */
export async function ackMessage(
  token: string,
  messageUuid: string,
  recipientDeviceUuid: string,
): Promise<void> {
  const response = await fetch(`${BASE_URL}/ack`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...authHeader(token),
    },
    body: JSON.stringify({
      message_uuid: messageUuid,
      recipientDeviceUuid,
    }),
  });
  await handleResponse<unknown>(response);
}
