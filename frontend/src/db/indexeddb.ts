/**
 * IndexedDB Database Layer
 *
 * Manages all local persistent storage for the chat application.
 * Database: "chatapp", version 1.
 */

// ── Types ─────────────────────────────────────────────────────

export interface AuthSession {
  token: string;
  username: string;
  userUuid: string;
}

export type KemLevel = 'ml-kem-512' | 'ml-kem-768' | 'ml-kem-1024';
export type DsaLevel = 'ml-dsa-44' | 'ml-dsa-65' | 'ml-dsa-87';
export type EcCurve = 'P-256' | 'P-384';

export interface DeviceInfo {
  deviceId: string;
  deviceName: string;
  kemLevel: KemLevel;
  dsaLevel: DsaLevel;
  curve: EcCurve;
}

export interface Contact {
  uuid: string;
  nickname: string;
  addedAt: number;
}

export interface Chat {
  chatUuid: string;
  type: 'dm' | 'group';
  name: string;
  memberUuids: string[];
  createdAt: number;
  lastMessageAt: number;
  lastMessagePreview: string;
}

export interface StoredMessage {
  id?: number;
  messageUuid: string;
  chatUuid: string;
  senderUuid: string;
  text: string;
  timestamp: number;
  status: 'sent' | 'delivered' | 'failed';
  type?: number; // matches MessageType (0=TEXT, 1=IMAGE, 2=FILE)
  hasAttachment?: boolean;
  attachment?: ArrayBuffer;
  fileName?: string;
  mimeType?: string;
}

export interface SenderKeyEntry {
  id: string; // `chat_${chatUuid}_${senderUuid}`
  sharedSecret: ArrayBuffer;
  signKeyPkg?: any;
  establishedAt: number;
}

export interface StoredKey {
  name: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  value: any;
}

// ── Internal constants ────────────────────────────────────────

const DB_NAME = 'chatapp';
const DB_VERSION = 1;

const STORE = {
  AUTH: 'auth',
  DEVICE: 'device',
  CONTACTS: 'contacts',
  CHATS: 'chats',
  MESSAGES: 'messages',
  SENDER_KEYS: 'senderKeys',
  KEYS: 'keys',
} as const;

const AUTH_KEY = 'session';
const DEVICE_KEY = 'info';

// ── Database class ────────────────────────────────────────────

export class DB {
  private dbPromise: Promise<IDBDatabase>;

  constructor() {
    this.dbPromise = this.open();
  }

  // ── Open / Upgrade ──────────────────────────────────────────

  private open(): Promise<IDBDatabase> {
    return new Promise((resolve, reject) => {
      const request = indexedDB.open(DB_NAME, DB_VERSION);

      request.onerror = () => {
        reject(new Error(`Failed to open IndexedDB: ${request.error?.message ?? 'unknown error'}`));
      };

      request.onsuccess = () => {
        resolve(request.result);
      };

      request.onupgradeneeded = (event) => {
        const db = (event.target as IDBOpenDBRequest).result;

        // auth: single-row store
        if (!db.objectStoreNames.contains(STORE.AUTH)) {
          db.createObjectStore(STORE.AUTH, { keyPath: 'key' });
        }

        // device: single-row store
        if (!db.objectStoreNames.contains(STORE.DEVICE)) {
          db.createObjectStore(STORE.DEVICE, { keyPath: 'key' });
        }

        // contacts
        if (!db.objectStoreNames.contains(STORE.CONTACTS)) {
          db.createObjectStore(STORE.CONTACTS, { keyPath: 'uuid' });
        }

        // chats
        if (!db.objectStoreNames.contains(STORE.CHATS)) {
          const chatStore = db.createObjectStore(STORE.CHATS, { keyPath: 'chatUuid' });
          chatStore.createIndex('lastMessageAt', 'lastMessageAt', { unique: false });
        }

        // messages
        if (!db.objectStoreNames.contains(STORE.MESSAGES)) {
          const msgStore = db.createObjectStore(STORE.MESSAGES, {
            keyPath: 'id',
            autoIncrement: true,
          });
          msgStore.createIndex('chatTimestamp', ['chatUuid', 'timestamp'], { unique: false });
          msgStore.createIndex('messageUuid', 'messageUuid', { unique: true });
        }

        // senderKeys
        if (!db.objectStoreNames.contains(STORE.SENDER_KEYS)) {
          db.createObjectStore(STORE.SENDER_KEYS, { keyPath: 'id' });
        }

        // keys (crypto material)
        if (!db.objectStoreNames.contains(STORE.KEYS)) {
          db.createObjectStore(STORE.KEYS, { keyPath: 'name' });
        }
      };
    });
  }

  private async getDB(): Promise<IDBDatabase> {
    return this.dbPromise;
  }

  // ── Transaction helpers ─────────────────────────────────────

  private async tx(
    storeName: string,
    mode: IDBTransactionMode,
  ): Promise<IDBObjectStore> {
    const db = await this.getDB();
    const transaction = db.transaction(storeName, mode);
    return transaction.objectStore(storeName);
  }

  private request<T>(req: IDBRequest<T>): Promise<T> {
    return new Promise((resolve, reject) => {
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(new Error(`IndexedDB request failed: ${req.error?.message ?? 'unknown'}`));
    });
  }

  private transactionComplete(store: IDBObjectStore): Promise<void> {
    return new Promise((resolve, reject) => {
      store.transaction.oncomplete = () => resolve();
      store.transaction.onerror = () => reject(
        new Error(`Transaction failed: ${store.transaction.error?.message ?? 'unknown'}`),
      );
    });
  }

  // ── Auth Session ────────────────────────────────────────────

  async getSession(): Promise<AuthSession | null> {
    const store = await this.tx(STORE.AUTH, 'readonly');
    const result = await this.request(store.get(AUTH_KEY));
    if (!result) return null;
    const { token, username, userUuid } = result as AuthSession & { key: string };
    return { token, username, userUuid };
  }

  async setSession(session: AuthSession): Promise<void> {
    const store = await this.tx(STORE.AUTH, 'readwrite');
    await this.request(store.put({ key: AUTH_KEY, ...session }));
  }

  async clearSession(): Promise<void> {
    const store = await this.tx(STORE.AUTH, 'readwrite');
    await this.request(store.delete(AUTH_KEY));
  }

  // ── Device Info ─────────────────────────────────────────────

  async getDevice(): Promise<DeviceInfo | null> {
    const store = await this.tx(STORE.DEVICE, 'readonly');
    const result = await this.request(store.get(DEVICE_KEY));
    if (!result) return null;
    const { deviceId, deviceName, kemLevel, dsaLevel, curve } = result as DeviceInfo & { key: string };
    return { deviceId, deviceName, kemLevel, dsaLevel, curve };
  }

  async setDevice(device: DeviceInfo): Promise<void> {
    const store = await this.tx(STORE.DEVICE, 'readwrite');
    await this.request(store.put({ key: DEVICE_KEY, ...device }));
  }

  async clearDevice(): Promise<void> {
    const store = await this.tx(STORE.DEVICE, 'readwrite');
    await this.request(store.delete(DEVICE_KEY));
  }

  // ── Contacts ────────────────────────────────────────────────

  async getContacts(): Promise<Contact[]> {
    const store = await this.tx(STORE.CONTACTS, 'readonly');
    return this.request(store.getAll()) as Promise<Contact[]>;
  }

  async getContact(uuid: string): Promise<Contact | null> {
    const store = await this.tx(STORE.CONTACTS, 'readonly');
    const result = await this.request(store.get(uuid));
    return (result as Contact) ?? null;
  }

  async addContact(contact: Contact): Promise<void> {
    const store = await this.tx(STORE.CONTACTS, 'readwrite');
    await this.request(store.put(contact));
  }

  async removeContact(uuid: string): Promise<void> {
    const store = await this.tx(STORE.CONTACTS, 'readwrite');
    await this.request(store.delete(uuid));
  }

  // ── Chats ───────────────────────────────────────────────────

  async getChats(): Promise<Chat[]> {
    const store = await this.tx(STORE.CHATS, 'readonly');
    const index = store.index('lastMessageAt');

    return new Promise((resolve, reject) => {
      const results: Chat[] = [];
      const cursor = index.openCursor(null, 'prev'); // newest first

      cursor.onsuccess = () => {
        const c = cursor.result;
        if (c) {
          results.push(c.value as Chat);
          c.continue();
        } else {
          resolve(results);
        }
      };
      cursor.onerror = () => reject(
        new Error(`Failed to read chats: ${cursor.error?.message ?? 'unknown'}`),
      );
    });
  }

  async getChat(chatUuid: string): Promise<Chat | null> {
    const store = await this.tx(STORE.CHATS, 'readonly');
    const result = await this.request(store.get(chatUuid));
    return (result as Chat) ?? null;
  }

  async upsertChat(chat: Chat): Promise<void> {
    const store = await this.tx(STORE.CHATS, 'readwrite');
    await this.request(store.put(chat));
  }

  async deleteChat(chatUuid: string): Promise<void> {
    const store = await this.tx(STORE.CHATS, 'readwrite');
    await this.request(store.delete(chatUuid));
  }

  // ── Messages ────────────────────────────────────────────────

  /**
   * Get messages for a chat, ordered by timestamp descending.
   * @param chatUuid - Chat to fetch messages for
   * @param limit - Max number of messages to return (default 50)
   * @param before - Only return messages with timestamp before this value (for pagination)
   */
  async getMessages(chatUuid: string, limit = 50, before?: number): Promise<StoredMessage[]> {
    const store = await this.tx(STORE.MESSAGES, 'readonly');
    const index = store.index('chatTimestamp');

    const upper = [chatUuid, before ?? Number.MAX_SAFE_INTEGER];
    const lower = [chatUuid, 0];
    const range = IDBKeyRange.bound(lower, upper, false, before !== undefined);

    return new Promise((resolve, reject) => {
      const results: StoredMessage[] = [];
      const cursor = index.openCursor(range, 'prev');

      cursor.onsuccess = () => {
        const c = cursor.result;
        if (c && results.length < limit) {
          results.push(c.value as StoredMessage);
          c.continue();
        } else {
          resolve(results.reverse()); // return in chronological order
        }
      };
      cursor.onerror = () => reject(
        new Error(`Failed to read messages: ${cursor.error?.message ?? 'unknown'}`),
      );
    });
  }

  async addMessage(message: StoredMessage): Promise<number> {
    const store = await this.tx(STORE.MESSAGES, 'readwrite');
    const id = await this.request(store.add(message));
    return id as number;
  }

  async updateMessage(message: StoredMessage): Promise<number> {
    const store = await this.tx(STORE.MESSAGES, 'readwrite');
    const id = await this.request(store.put(message));
    return id as number;
  }

  async addMessages(messages: StoredMessage[]): Promise<void> {
    const db = await this.getDB();
    const tx = db.transaction(STORE.MESSAGES, 'readwrite');
    const store = tx.objectStore(STORE.MESSAGES);

    for (const msg of messages) {
      store.add(msg);
    }

    return new Promise((resolve, reject) => {
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(
        new Error(`Failed to add messages batch: ${tx.error?.message ?? 'unknown'}`),
      );
    });
  }

  async getMessageByUuid(messageUuid: string): Promise<StoredMessage | null> {
    const store = await this.tx(STORE.MESSAGES, 'readonly');
    const index = store.index('messageUuid');
    const result = await this.request(index.get(messageUuid));
    return (result as StoredMessage) ?? null;
  }

  async getLatestMessagesByChat(chatUuid: string, count: number): Promise<StoredMessage[]> {
    return this.getMessages(chatUuid, count);
  }

  // ── Sender Keys ─────────────────────────────────────────────

  async getSenderKey(id: string): Promise<SenderKeyEntry | null> {
    const store = await this.tx(STORE.SENDER_KEYS, 'readonly');
    const result = await this.request(store.get(id));
    return (result as SenderKeyEntry) ?? null;
  }

  async setSenderKey(entry: SenderKeyEntry): Promise<void> {
    const store = await this.tx(STORE.SENDER_KEYS, 'readwrite');
    await this.request(store.put(entry));
  }

  async removeSenderKey(id: string): Promise<void> {
    const store = await this.tx(STORE.SENDER_KEYS, 'readwrite');
    await this.request(store.delete(id));
  }

  // ── Keys (Crypto material) ─────────────────────────────────

  async getKey(name: string): Promise<StoredKey['value'] | null> {
    const store = await this.tx(STORE.KEYS, 'readonly');
    const result = await this.request(store.get(name));
    if (!result) return null;
    return (result as StoredKey).value;
  }

  async setKey(name: string, value: StoredKey['value']): Promise<void> {
    const store = await this.tx(STORE.KEYS, 'readwrite');
    await this.request(store.put({ name, value }));
  }

  async getAllKeys(): Promise<StoredKey[]> {
    const store = await this.tx(STORE.KEYS, 'readonly');
    return this.request(store.getAll()) as Promise<StoredKey[]>;
  }

  // ── Nuclear option ──────────────────────────────────────────

  async clearAll(): Promise<void> {
    const db = await this.getDB();
    const storeNames = Array.from(db.objectStoreNames);
    const tx = db.transaction(storeNames, 'readwrite');

    for (const name of storeNames) {
      tx.objectStore(name).clear();
    }

    return new Promise((resolve, reject) => {
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(
        new Error(`Failed to clear all stores: ${tx.error?.message ?? 'unknown'}`),
      );
    });
  }
}

// ── Singleton ──────────────────────────────────────────────────

let instance: DB | null = null;

export function getDB(): DB {
  if (!instance) {
    instance = new DB();
  }
  return instance;
}
