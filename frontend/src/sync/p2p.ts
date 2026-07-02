/**
 * P2P History Sync via PeerJS/WebRTC
 *
 * Flow:
 * 1. On login, register with PeerJS server using deviceId as peer ID
 * 2. Discover other devices via delivery service's device list
 * 3. Connect to each online device
 * 4. Challenge-response authentication:
 *    - Responder sends random 32-byte challenge
 *    - Requester signs with ML-DSA + ECDSA
 *    - Responder verifies both signatures
 * 5. Transfer encrypted message history
 * 6. Merge into local IndexedDB (dedup by messageUuid)
 */

import Peer, { type DataConnection } from 'peerjs';
import type { DB, StoredMessage, Chat, Contact } from '../db/indexeddb';
import { hybridSign, hybridVerify } from '../crypto/encrypt';
import type { DSALevel, ECCurve } from '../crypto/keys';

interface P2PSyncConfig {
  deviceId: string;
  userUuid: string;
  token: string;
  ecdsaPrivateKey: CryptoKey;
  mldsaSecretKey: Uint8Array;
  ecdsaPublicRaw: ArrayBuffer;
  mldsaPublicKey: Uint8Array;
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
  deviceId: string;
  publicSignKey: string; // JSON bundle for verification
}

interface VerificationResult {
  type: 'verification-result';
  accepted: boolean;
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
  private authenticatedPeers: Set<string> = new Set();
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
        this.performClientAuth(conn)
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
        .then(async (accepted) => {
          clearTimeout(timeoutId);
          if (!accepted) {
            conn.close();
            return;
          }

          // Listen for history requests
          this.handleHistoryRequests(conn);
        })
        .catch(() => {
          clearTimeout(timeoutId);
          conn.close();
        });
    });
  }

  /**
   * Server-side auth: send challenge, verify response
   */
  private async performServerAuth(conn: DataConnection): Promise<boolean> {
    return new Promise<boolean>((resolve) => {
      // Generate challenge
      const nonce = new Uint8Array(32);
      crypto.getRandomValues(nonce);
      const nonceB64 = uint8ToBase64(nonce);

      const challenge: ChallengeMessage = {
        type: 'challenge',
        nonce: nonceB64,
      };
      conn.send(challenge);

      // Wait for response
      const handler = async (data: unknown) => {
        const msg = data as P2PMessage;
        if (msg.type !== 'challenge-response') return;

        conn.off('data', handler);
        const response = msg as ChallengeResponse;

        try {
          // Parse the responder's public sign key
          const pubBundle = JSON.parse(response.publicSignKey);
          const ecdsaPubRaw = base64ToUint8(pubBundle.ecdsa);
          const mldsaPubKey = base64ToUint8(pubBundle.mldsa);
          const curve = pubBundle.params.curve as ECCurve;
          const dsaLevel = pubBundle.params.dsaLevel as DSALevel;

          // Import ECDSA public key
          const ecdsaPubKey = await crypto.subtle.importKey(
            'raw',
            ecdsaPubRaw as BufferSource,
            { name: 'ECDSA', namedCurve: curve },
            false,
            ['verify']
          );

          // Verify the signature
          const verified = await hybridVerify(
            nonce,
            response.signaturePackage,
            ecdsaPubKey,
            mldsaPubKey,
            dsaLevel,
            curve
          );

          const result: VerificationResult = {
            type: 'verification-result',
            accepted: verified,
          };
          conn.send(result);

          if (verified) {
            this.authenticatedPeers.add(response.deviceId);
          }

          resolve(verified);
        } catch (err) {
          console.error('[P2P] Auth verification error:', err);
          const result: VerificationResult = {
            type: 'verification-result',
            accepted: false,
          };
          conn.send(result);
          resolve(false);
        }
      };

      conn.on('data', handler);
    });
  }

  /**
   * Client-side auth: receive challenge, sign and respond
   */
  private async performClientAuth(conn: DataConnection): Promise<boolean> {
    return new Promise<boolean>((resolve) => {
      const handler = async (data: unknown) => {
        const msg = data as P2PMessage;

        if (msg.type === 'challenge') {
          conn.off('data', handler);
          const challenge = msg as ChallengeMessage;
          const nonce = base64ToUint8(challenge.nonce);

          try {
            // Sign the challenge
            const signaturePackage = await hybridSign(
              nonce,
              this.config.ecdsaPrivateKey,
              this.config.mldsaSecretKey,
              this.config.dsaLevel,
              this.config.curve
            );

            // Build public sign key bundle for verification
            const pubSignKey = JSON.stringify({
              ecdsa: uint8ToBase64(new Uint8Array(this.config.ecdsaPublicRaw)),
              mldsa: uint8ToBase64(this.config.mldsaPublicKey),
              params: {
                curve: this.config.curve,
                dsaLevel: this.config.dsaLevel,
              },
            });

            const response: ChallengeResponse = {
              type: 'challenge-response',
              signaturePackage,
              deviceId: this.config.deviceId,
              publicSignKey: pubSignKey,
            };
            conn.send(response);

            // Wait for verification result
            const resultHandler = (resultData: unknown) => {
              const resultMsg = resultData as P2PMessage;
              if (resultMsg.type === 'verification-result') {
                conn.off('data', resultHandler);
                resolve((resultMsg as VerificationResult).accepted);
              }
            };
            conn.on('data', resultHandler);
          } catch (err) {
            console.error('[P2P] Auth signing error:', err);
            resolve(false);
          }
        }
      };

      conn.on('data', handler);
    });
  }

  /** Handle history requests from an authenticated peer */
  private handleHistoryRequests(conn: DataConnection): void {
    conn.on('data', async (data: unknown) => {
      const msg = data as P2PMessage;
      if (msg.type === 'attachment-request') {
        const req = msg as AttachmentRequest;
        try {
          const m = await this.config.db.getMessageByUuid(req.messageUuid);
          if (m && m.attachment) {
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
  async requestAttachment(targetDeviceId: string, messageUuid: string): Promise<AttachmentResponse> {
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
        this.performClientAuth(conn)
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
    this.authenticatedPeers.clear();
    if (this.peer) {
      this.peer.destroy();
      this.peer = null;
    }
  }
}

// Helpers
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
