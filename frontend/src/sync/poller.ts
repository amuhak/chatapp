/**
 * Adaptive polling for new messages and symmetric keys.
 *
 * - 3s interval when document is visible
 * - 30s interval when document is hidden
 * - Automatically adapts on visibilitychange
 */

import { fetchMessages, ackMessage, type FetchedMessage } from '../api/messaging';
import { fetchSymmetricKeys, ackSymmetricKey } from '../api/delivery';
import type { DB } from '../db/indexeddb';

const ACTIVE_INTERVAL = 3000;
const BACKGROUND_INTERVAL = 30000;

export class Poller {
  private db: DB;
  private token: string;
  private deviceId: string;
  private timerId: ReturnType<typeof setTimeout> | null = null;
  private running = false;
  private messageCallbacks: Array<(msgs: FetchedMessage[]) => void> = [];
  private keyCallbacks: Array<(keys: any[]) => void> = [];

  constructor(db: DB, token: string, deviceId: string) {
    this.db = db;
    this.token = token;
    this.deviceId = deviceId;
  }

  start(): void {
    if (this.running) return;
    this.running = true;

    document.addEventListener('visibilitychange', this.onVisibilityChange);
    this.scheduleNext();
  }

  stop(): void {
    this.running = false;
    if (this.timerId !== null) {
      clearTimeout(this.timerId);
      this.timerId = null;
    }
    document.removeEventListener('visibilitychange', this.onVisibilityChange);
  }

  onNewMessages(callback: (msgs: FetchedMessage[]) => void): void {
    this.messageCallbacks.push(callback);
  }

  onNewKeys(callback: (keys: any[]) => void): void {
    this.keyCallbacks.push(callback);
  }

  async pollNow(): Promise<void> {
    await this.poll();
  }

  // ── Internal ──────────────────────────────────────────────

  private onVisibilityChange = (): void => {
    // Reschedule with new interval
    if (this.timerId !== null) {
      clearTimeout(this.timerId);
    }
    this.scheduleNext();
  };

  private getInterval(): number {
    return document.hidden ? BACKGROUND_INTERVAL : ACTIVE_INTERVAL;
  }

  private scheduleNext(): void {
    if (!this.running) return;
    this.timerId = setTimeout(async () => {
      await this.poll();
      this.scheduleNext();
    }, this.getInterval());
  }

  private async poll(): Promise<void> {
    try {
      // Poll for new symmetric keys
      const keys = await fetchSymmetricKeys(this.token, this.deviceId);
      if (keys && keys.length > 0) {
        for (const cb of this.keyCallbacks) {
          try { cb(keys); } catch { /* noop */ }
        }
      }

      // Poll for new messages
      const messages = await fetchMessages(this.token, this.deviceId);
      if (messages && messages.length > 0) {
        for (const cb of this.messageCallbacks) {
          try { cb(messages); } catch { /* noop */ }
        }
      }
    } catch (err) {
      // Silently handle polling errors (network issues, token expiry, etc.)
      console.warn('[Poller] Poll error:', err);
    }
  }
}
