/**
 * Identity Service API Client
 *
 * Handles authentication and user lookup against /api/identity.
 */

const BASE_URL = '/api/identity';

// ── Types ─────────────────────────────────────────────────────

export interface LoginResponse {
  message: string;
  token: string;
  username: string;
  userUuid: string;
}

export interface SignupResponse {
  message: string;
  userUuid: string;
}

export interface ValidateResponse {
  valid: boolean;
  username?: string;
  userUuid?: string;
}

// ── Error class ───────────────────────────────────────────────

export class ApiError extends Error {
  readonly status: number;
  readonly body: unknown;

  constructor(
    status: number,
    message: string,
    body: unknown = null,
  ) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.body = body;
  }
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
    const message = typeof body === 'object' && body !== null && 'message' in body
      ? String((body as Record<string, unknown>).message)
      : `Request failed with status ${response.status}`;
    throw new ApiError(response.status, message, body);
  }

  return body as T;
}

// ── API Functions ─────────────────────────────────────────────

export async function login(name: string, password: string): Promise<LoginResponse> {
  const response = await fetch(`${BASE_URL}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name, password }),
  });
  return handleResponse<LoginResponse>(response);
}

export async function signup(name: string, password: string): Promise<SignupResponse> {
  const response = await fetch(`${BASE_URL}/signup`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name, password }),
  });
  return handleResponse<SignupResponse>(response);
}

export async function logout(token: string): Promise<void> {
  const response = await fetch(`${BASE_URL}/logout`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...authHeader(token),
    },
  });
  await handleResponse<unknown>(response);
}

export async function validate(token: string): Promise<ValidateResponse> {
  const response = await fetch(`${BASE_URL}/validate`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...authHeader(token),
    },
  });
  return handleResponse<ValidateResponse>(response);
}

export async function userExists(uuid: string, token: string): Promise<boolean> {
  const response = await fetch(`${BASE_URL}/user/${encodeURIComponent(uuid)}/exists`, {
    method: 'GET',
    headers: authHeader(token),
  });
  const result = await handleResponse<{ exists: boolean }>(response);
  return result.exists;
}

export async function usersExist(
  uuids: string[],
  token: string,
): Promise<Record<string, boolean>> {
  const response = await fetch(`${BASE_URL}/users/exist`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...authHeader(token),
    },
    body: JSON.stringify(uuids),
  });
  return handleResponse<Record<string, boolean>>(response);
}
