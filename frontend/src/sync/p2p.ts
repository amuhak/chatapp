/**
 * P2P History Sync via PeerJS/WebRTC
 *
 * Flow:
 * 1. On login, register with PeerJS server using deviceId as peer ID
 * 2. Discover other devices via delivery service's device list
 * 3. Connect to each online device
 * 4. Mutual challenge-response authentication (ML-DSA + ECDSA):
 *    - Each side signs both nonces plus both user and device IDs, so a
 *      signature can't be relayed to another device
 *    - Each side verifies against the signing key registered with the delivery
 *      service, never a key supplied by the peer
 * 5. Transfer message history (own devices only) or a single attachment
 *    (own devices and members of that message's chat)
 * 6. Merge into local IndexedDB (dedup by messageUuid)
 */

import Peer, { type DataConnection } from 'peerjs';
import type { DB, StoredMessage, Chat, Contact } from '../db/indexeddb';
import { hybridSign, hybridVerify } from '../crypto/encrypt';
import { fetchSigningKeys } from '../api/delivery';
import type { DSALevel, ECCurve } from '../crypto/keys';

interface P2PSyncConfig {
  deviceId: string;
  userUuid: string;
  token: string;
  ecdsaPrivateKey: CryptoKey;
  mldsaSecretKey: Uint8Array;
  dsaLevel: DSALevel;
  curve: ECCurve;
  db: DB;
}

interface ChallengeMessage {
  type: 'challenge';
  nonce: string; // base64
}

interface ChallengeResponse {
  type: 'challenge-response';
  signaturePackage: string;
  userUuid: string;
  deviceId: string;
  nonce: string; // base64, signed by the responder in return
}

interface VerificationResult {
  type: 'verification-result';
  accepted: boolean;
  signaturePackage?: string; // responder's signature, present when accepted
}

interface PeerIdentity {
  userUuid: string;
  deviceId: string;
}

interface Handshake {
  requester: PeerIdentity;
  responder: PeerIdentity;
  requesterNonce: string;
  responderNonce: string;
}

interface HistoryRequest {
  type: 'history-request';
  since: number; // timestamp - only get messages after this
}

interface HistoryResponse {
  type: 'history-response';
  messages: StoredMessage[];
  chats?: Chat[];
  contacts?: Contact[];
  done: boolean;
}

interface AttachmentRequest {
  type: 'attachment-request';
  messageUuid: string;
}

interface AttachmentResponse {
  type: 'attachment-response';
  messageUuid: string;
  found: boolean;
  attachment?: ArrayBuffer;
  fileName?: string;
  mimeType?: string;
}

type P2PMessage =
  | ChallengeMessage
  | ChallengeResponse
  | VerificationResult
  | HistoryRequest
  | HistoryResponse
  | AttachmentRequest
  | AttachmentResponse;

export class P2PSync {
  private peer: Peer | null = null;
  private config: P2PSyncConfig;
  private onSyncComplete: ((count: number) => void) | null = null;

  constructor(config: P2PSyncConfig) {
    this.config = config;
  }

  /** Register a callback for when sync completes */
  onSync(callback: (syncedMessageCount: number) => void): void {
    this.onSyncComplete = callback;
  }

  /** Start the PeerJS connection and listen for incoming connections */
  async start(): Promise<void> {
    return new Promise<void>((resolve, reject) => {
      this.peer = new Peer(this.config.deviceId, {
        host: window.location.hostname,
        port: window.location.port ? parseInt(window.location.port) : (window.location.protocol === 'https:' ? 443 : 80),
        path: '/peerjs',
        secure: window.location.protocol === 'https:',
      });

      this.peer.on('open', () => {
        console.log('[P2P] Connected to PeerJS server as', this.config.deviceId);
        resolve();
      });

      this.peer.on('connection', (conn) => {
        this.handleIncomingConnection(conn);
      });

      this.peer.on('error', (err) => {
        console.error('[P2P] PeerJS error:', err);
        // Don't reject on non-fatal errors after initial connect
        if (!this.peer?.open) {
          reject(err);
        }
      });
    });
  }

  /** Connect to another device and sync history */
  async syncWithDevice(targetDeviceId: string): Promise<number> {
    if (!this.peer || !this.peer.open) {
      throw new Error('P2P not started');
    }

    return new Promise<number>((resolve, reject) => {
      const conn = this.peer!.connect(targetDeviceId, { reliable: true });
      let timeoutId: ReturnType<typeof setTimeout>;

      const cleanup = () => {
        clearTimeout(timeoutId);
        conn.close();
      };

      timeoutId = setTimeout(() => {
        cleanup();
        reject(new Error('Connection timeout'));
      }, 30000);

      conn.on('open', () => {
        this.performClientAuth(conn, { userUuid: this.config.userUuid, deviceId: targetDeviceId })
          .then(async (accepted) => {
            if (!accepted) {
              cleanup();
              reject(new Error('Authentication rejected'));
              return;
            }

            const count = await this.requestHistory(conn);
            cleanup();
            resolve(count);
          })
          .catch((err) => {
            cleanup();
            reject(err);
          });
      });

      conn.on('error', (err) => {
        cleanup();
        reject(err);
      });
    });
  }

  /** Auto-sync with all other devices of this user */
  async autoSync(otherDeviceIds: string[]): Promise<void> {
    let totalSynced = 0;

    for (const deviceId of otherDeviceIds) {
      if (deviceId === this.config.deviceId) continue;

      try {
        const count = await this.syncWithDevice(deviceId);
        totalSynced += count;
        console.log(`[P2P] Synced ${count} messages from device ${deviceId}`);
      } catch (err) {
        // Device might be offline, that's fine
        console.log(`[P2P] Could not sync with device ${deviceId}:`, err);
      }
    }

    if (this.onSyncComplete) {
      this.onSyncComplete(totalSynced);
    }
  }

  /** Handle an incoming connection (we are the responder / verifier) */
  private handleIncomingConnection(conn: DataConnection): void {
    console.log('[P2P] Incoming connection from', conn.peer);

    const timeoutId = setTimeout(() => {
      conn.close();
    }, 30000);

    conn.on('open', () => {
      this.performServerAuth(conn)
        .then((peer) => {
          clearTimeout(timeoutId);
          if (!peer) {
            conn.close();
            return;
          }

          this.handleHistoryRequests(conn, peer);
        })
        .catch(() => {
          clearTimeout(timeoutId);
          conn.close();
        });
    });
  }

  private get self(): PeerIdentity {
    return { userUuid: this.config.userUuid, deviceId: this.config.deviceId };
  }

  private signHandshake(role: 'requester' | 'responder', handshake: Handshake): Promise<string> {
    return hybridSign(
      handshakeBytes(role, handshake),
      this.config.ecdsaPrivateKey,
      this.config.mldsaSecretKey,
      this.config.dsaLevel,
      this.config.curve
    );
  }

  /** Verify a peer's signature against the key registered for that user's device */
  private async verifyHandshake(
    role: 'requester' | 'responder',
    handshake: Handshake,
    signaturePackage: string,
  ): Promise<boolean> {
    const { userUuid, deviceId } = handshake[role];
    const keys = await fetchSigningKeys(this.config.token, [userUuid]);
    const registered = keys[userUuid]?.[deviceId];
    if (!registered) return false;

    const { ecdsa, mldsa, params } = JSON.parse(registered);
    return hybridVerify(
      handshakeBytes(role, handshake),
      signaturePackage,
      base64ToUint8(ecdsa),
      base64ToUint8(mldsa),
      params.dsaLevel as DSALevel,
      params.curve as ECCurve
    );
  }

  /** Whether we share any chat with this user */
  private async sharesChatWith(userUuid: string): Promise<boolean> {
    const chats = await this.config.db.getChats();
    return chats.some((chat) => chat.memberUuids.includes(userUuid));
  }

  /**
   * Server-side auth: send challenge, verify response, prove our own identity.
   * Resolves to the verified peer, or null if rejected.
   */
  private async performServerAuth(conn: DataConnection): Promise<PeerIdentity | null> {
    return new Promise<PeerIdentity | null>((resolve) => {
      const responderNonce = randomNonce();

      const handler = async (data: unknown) => {
        const msg = data as P2PMessage;
        if (msg.type !== 'challenge-response') return;

        conn.off('data', handler);
        const response = msg as ChallengeResponse;
        const requester: PeerIdentity = { userUuid: response.userUuid, deviceId: response.deviceId };
        const handshake: Handshake = {
          requester,
          responder: this.self,
          requesterNonce: response.nonce,
          responderNonce,
        };

        try {
          const allowed =
            requester.deviceId === conn.peer &&
            (requester.userUuid === this.config.userUuid || await this.sharesChatWith(requester.userUuid)) &&
            await this.verifyHandshake('requester', handshake, response.signaturePackage);

          const result: VerificationResult = allowed
            ? {
                type: 'verification-result',
                accepted: true,
                signaturePackage: await this.signHandshake('responder', handshake),
              }
            : { type: 'verification-result', accepted: false };
          conn.send(result);
          resolve(allowed ? requester : null);
        } catch (err) {
          console.error('[P2P] Auth verification error:', err);
          const result: VerificationResult = {
            type: 'verification-result',
            accepted: false,
          };
          conn.send(result);
          resolve(null);
        }
      };

      conn.on('data', handler);

      const challenge: ChallengeMessage = {
        type: 'challenge',
        nonce: responderNonce,
      };
      conn.send(challenge);
    });
  }

  /**
   * Client-side auth: sign the challenge, then verify that the responder
   * really is `target`
   */
  private async performClientAuth(conn: DataConnection, target: PeerIdentity): Promise<boolean> {
    return new Promise<boolean>((resolve) => {
      const handler = async (data: unknown) => {
        const msg = data as P2PMessage;

        if (msg.type === 'challenge') {
          conn.off('data', handler);
          const handshake: Handshake = {
            requester: this.self,
            responder: target,
            requesterNonce: randomNonce(),
            responderNonce: (msg as ChallengeMessage).nonce,
          };

          try {
            const signaturePackage = await this.signHandshake('requester', handshake);

            // Wait for verification result
            const resultHandler = async (resultData: unknown) => {
              const result = resultData as P2PMessage;
              if (result.type !== 'verification-result') return;

              conn.off('data', resultHandler);
              const { accepted, signaturePackage: proof } = result as VerificationResult;
              try {
                resolve(accepted && !!proof && await this.verifyHandshake('responder', handshake, proof));
              } catch (err) {
                console.error('[P2P] Auth verification error:', err);
                resolve(false);
              }
            };
            conn.on('data', resultHandler);

            const response: ChallengeResponse = {
              type: 'challenge-response',
              signaturePackage,
              ...handshake.requester,
              nonce: handshake.requesterNonce,
            };
            conn.send(response);
          } catch (err) {
            console.error('[P2P] Auth signing error:', err);
            resolve(false);
          }
        }
      };

      conn.on('data', handler);
    });
  }

  /** Handle history and attachment requests from an authenticated peer */
  private handleHistoryRequests(conn: DataConnection, peer: PeerIdentity): void {
    const isOwnDevice = peer.userUuid === this.config.userUuid;

    conn.on('data', async (data: unknown) => {
      const msg = data as P2PMessage;
      if (msg.type === 'attachment-request') {
        const req = msg as AttachmentRequest;
        try {
          const m = await this.config.db.getMessageByUuid(req.messageUuid);
          const chat = m && await this.config.db.getChat(m.chatUuid);
          const allowed = isOwnDevice || !!chat?.memberUuids.includes(peer.userUuid);
          if (m && m.attachment && allowed) {
            conn.send({
              type: 'attachment-response',
              messageUuid: req.messageUuid,
              found: true,
              attachment: m.attachment,
              fileName: m.fileName,
              mimeType: m.mimeType,
            } as AttachmentResponse);
          } else {
            conn.send({
              type: 'attachment-response',
              messageUuid: req.messageUuid,
              found: false,
            } as AttachmentResponse);
          }
        } catch (err) {
          console.error('[P2P] Error fetching attachment:', err);
        }
        return;
      }

      if (msg.type !== 'history-request') return;
      if (!isOwnDevice) {
        console.warn('[P2P] Refused history request from another user:', peer.userUuid);
        conn.close();
        return;
      }

      const request = msg as HistoryRequest;

      try {
        // Get all chats and their messages
        const chats = await this.config.db.getChats();
        const allMessages: StoredMessage[] = [];

        for (const chat of chats) {
          const messages = await this.config.db.getMessages(chat.chatUuid);
          for (const m of messages) {
            if (m.timestamp >= request.since) {
              // Strip attachment payload for history sync
              const messageWithoutAttachment = { ...m };
              delete messageWithoutAttachment.attachment;
              allMessages.push(messageWithoutAttachment);
            }
          }
        }

        const contacts = await this.config.db.getContacts();
        
        // Send in chunks of 100
        const chunkSize = 100;
        if (allMessages.length === 0) {
          const response: HistoryResponse = {
            type: 'history-response',
            messages: [],
            chats,
            contacts,
            done: true,
          };
          conn.send(response);
          return;
        }

        for (let i = 0; i < allMessages.length; i += chunkSize) {
          const chunk = allMessages.slice(i, i + chunkSize);
          const isLast = i + chunkSize >= allMessages.length;

          const response: HistoryResponse = {
            type: 'history-response',
            messages: chunk,
            chats: i === 0 ? chats : undefined,
            contacts: i === 0 ? contacts : undefined,
            done: isLast,
          };
          conn.send(response);
        }

        // Handled above
      } catch (err) {
        console.error('[P2P] Error sending history:', err);
      }
    });
  }

  /** Request history from authenticated peer */
  private async requestHistory(conn: DataConnection): Promise<number> {
    return new Promise<number>((resolve) => {
      // Find the latest local message timestamp to only sync newer messages
      let since = 0;

      const request: HistoryRequest = {
        type: 'history-request',
        since,
      };
      conn.send(request);

      let totalSynced = 0;

      const handler = async (data: unknown) => {
        const msg = data as P2PMessage;
        if (msg.type !== 'history-response') return;

        const response = msg as HistoryResponse;

        // Sync chats
        if (response.chats) {
          for (const chat of response.chats) {
            await this.config.db.upsertChat(chat);
          }
        }
        
        // Sync contacts
        if (response.contacts) {
          for (const contact of response.contacts) {
            const existing = await this.config.db.getContact(contact.uuid);
            if (!existing) {
              await this.config.db.addContact(contact);
            }
          }
        }

        // Dedup and store messages
        for (const message of response.messages) {
          try {
            const existing = await this.config.db.getMessageByUuid(message.messageUuid);
            if (!existing) {
              await this.config.db.addMessage({
                messageUuid: message.messageUuid,
                chatUuid: message.chatUuid,
                senderUuid: message.senderUuid,
                text: message.text,
                timestamp: message.timestamp,
                status: message.status || 'delivered',
                type: message.type,
                hasAttachment: message.hasAttachment,
                fileName: message.fileName,
                mimeType: message.mimeType,
              });
              totalSynced++;
            }
          } catch {
            // Skip duplicates
          }
        }

        if (response.done) {
          conn.off('data', handler);
          resolve(totalSynced);
        }
      };

      conn.on('data', handler);
    });
  }

  /** Request a specific attachment from a device */
  async requestAttachment(targetUserUuid: string, targetDeviceId: string, messageUuid: string): Promise<AttachmentResponse> {
    if (!this.peer || !this.peer.open) {
      throw new Error('P2P not started');
    }

    return new Promise((resolve, reject) => {
      const conn = this.peer!.connect(targetDeviceId, { reliable: true });
      let timeoutId: ReturnType<typeof setTimeout>;

      const cleanup = () => {
        clearTimeout(timeoutId);
        conn.close();
      };

      timeoutId = setTimeout(() => {
        cleanup();
        reject(new Error('Connection timeout fetching attachment'));
      }, 60000); // 60s timeout for large files

      conn.on('open', () => {
        this.performClientAuth(conn, { userUuid: targetUserUuid, deviceId: targetDeviceId })
          .then((accepted) => {
            if (!accepted) {
              cleanup();
              reject(new Error('Authentication rejected'));
              return;
            }

            // Send attachment request
            const req: AttachmentRequest = { type: 'attachment-request', messageUuid };
            conn.send(req);

            const handler = (data: unknown) => {
              const msg = data as P2PMessage;
              if (msg.type === 'attachment-response') {
                conn.off('data', handler);
                cleanup();
                resolve(msg as AttachmentResponse);
              }
            };
            conn.on('data', handler);
          })
          .catch(err => {
            cleanup();
            reject(err);
          });
      });

      conn.on('error', err => {
        cleanup();
        reject(err);
      });
    });
  }

  /** Disconnect and clean up */
  destroy(): void {
    if (this.peer) {
      this.peer.destroy();
      this.peer = null;
    }
  }
}

// Helpers

/** The exact bytes each side signs. The prefix keeps these distinct from message signatures. */
function handshakeBytes(role: 'requester' | 'responder', h: Handshake): Uint8Array {
  return new TextEncoder().encode(JSON.stringify([
    'chatapp-p2p-auth-v1',
    role,
    h.requester.userUuid,
    h.requester.deviceId,
    h.responder.userUuid,
    h.responder.deviceId,
    h.requesterNonce,
    h.responderNonce,
  ]));
}

function randomNonce(): string {
  return uint8ToBase64(crypto.getRandomValues(new Uint8Array(32)));
}

function uint8ToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToUint8(b64: string): Uint8Array {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}
