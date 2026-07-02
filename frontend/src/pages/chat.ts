/**
 * Chat Page — Main messaging UI
 *
 * Single-panel mobile-first layout:
 * - Conversation list (default view)
 * - Chat view (slides in when a conversation is selected)
 * - Settings modal
 * - New chat modal (DM + Group)
 */

import { sendMessage, ackMessage, type FetchedMessage } from '../api/messaging';
import { fetchAsymmetricKeys, ackSymmetricKey, uploadSymmetricKeys } from '../api/delivery';
import { userExists } from '../api/identity';
import { logout as apiLogout } from '../api/identity';
import { hybridEncrypt, hybridDecrypt, symmetricEncrypt, symmetricDecrypt, generateSymmetricKey, importSymmetricKey, exportSymmetricKey, hybridSign, hybridVerify, packSignedMessage, unpackSignedMessage } from '../crypto/encrypt';
import { MessageType, Compression, MessageVersion, packEnvelope, unpackEnvelope } from '../crypto/envelope';
import encodeAvif from '@jsquash/avif/encode';
import decodeAvif from '@jsquash/avif/decode';
import encodeJxl from '@jsquash/jxl/encode';
import decodeJxl from '@jsquash/jxl/decode';
import { initCompression, gzipCompress, gzipDecompress, brotliCompress, brotliDecompress, zstdCompress, zstdDecompress } from '../crypto/compress';
import { loadKeyBundle } from '../crypto/storage';
import type { HybridKeyBundle } from '../crypto/keys';
import { uint8ToBase64, base64ToUint8 } from '../crypto/keys';
import { Poller } from '../sync/poller';
import { P2PSync } from '../sync/p2p';
import { showToast } from '../components/toast';
import type { DB, Chat, StoredMessage, AuthSession, DeviceInfo } from '../db/indexeddb';
import type { Router } from '../components/router';

// ── SVG Icons ─────────────────────────────────────────────────
const BACK_SVG = `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M19 12H5M12 19l-7-7 7-7"/></svg>`;
const PLUS_SVG = `<svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>`;
const GEAR_SVG = `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.68 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 9 4.68a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>`;
const SEND_SVG = `<svg width="20" height="20" viewBox="0 0 24 24" fill="currentColor"><path d="M2.01 21L23 12 2.01 3 2 10l15 2-15 2z"/></svg>`;

// ── Helpers ───────────────────────────────────────────────────

function avatarHue(str: string): number {
  let hash = 0;
  for (let i = 0; i < str.length; i++) hash = str.charCodeAt(i) + ((hash << 5) - hash);
  return Math.abs(hash) % 8;
}

function formatTime(ts: number): string {
  const d = new Date(ts);
  const now = new Date();
  const isToday = d.toDateString() === now.toDateString();
  if (isToday) {
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  }
  return d.toLocaleDateString([], { month: 'short', day: 'numeric' });
}

function escapeHtml(text: string): string {
  const div = document.createElement('div');
  div.textContent = text;
  return div.innerHTML;
}

/** Deterministic chat UUID for DMs: SHA-256(sorted UUIDs) */
async function dmChatUuid(uuid1: string, uuid2: string): Promise<string> {
  const sorted = [uuid1, uuid2].sort();
  const data = new TextEncoder().encode(sorted.join(':'));
  const hash = await crypto.subtle.digest('SHA-256', data);
  const bytes = new Uint8Array(hash);
  // Format as UUID-like string
  const hex = Array.from(bytes.slice(0, 16))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

// ── Main Render ───────────────────────────────────────────────

export function renderChatPage(container: HTMLElement, db: DB, router: Router): void {
  let compSettings = { algo: 'none', level: 3 };
  try {
    const saved = localStorage.getItem('compressionSettings');
    if (saved) compSettings = JSON.parse(saved);
  } catch(e) {}
  initCompression();

  let session: AuthSession;
  let device: DeviceInfo;
  let keyBundle: HybridKeyBundle | null = null;
  let chats: Chat[] = [];
  let activeChat: Chat | null = null;
  let messages: StoredMessage[] = [];
  let poller: Poller | null = null;
  let p2pSync: P2PSync | null = null;

  async function init() {
    const s = await db.getSession();
    const d = await db.getDevice();
    if (!s || !d) { router.navigate('auth'); return; }
    session = s;
    device = d;

    // Load keys
    const pw = sessionStorage.getItem('_chatapp_pw') || '';
    try {
      keyBundle = await loadKeyBundle(pw, db);
    } catch {
      keyBundle = null;
    }

    chats = await db.getChats();

    renderSidebar();
    startPolling();

    if (keyBundle) {
      startP2PSync();
    }
  }

  async function startP2PSync() {
    if (!keyBundle) return;
    p2pSync = new P2PSync({
      deviceId: device.deviceId,
      userUuid: session.userUuid,
      token: session.token,
      ecdsaPrivateKey: keyBundle.ecdsaKeyPair.privateKey,
      mldsaSecretKey: keyBundle.mldsaSecretKey,
      ecdsaPublicRaw: keyBundle.ecdsaPublicRaw,
      mldsaPublicKey: keyBundle.mldsaPublicKey,
      dsaLevel: keyBundle.dsaLevel,
      curve: keyBundle.curve,
      db: db
    });

    p2pSync.onSync(async (count) => {
      showToast(`Synced ${count} past messages from your other devices!`, 'success');
      chats = await db.getChats();
      if (activeChat) {
        messages = await db.getMessages(activeChat.chatUuid, 100);
        renderChatView();
      }
      renderChatList();
    });

    try {
      await p2pSync.start();
      // Discover our other devices to sync from
      const keysResponse = await fetchAsymmetricKeys(session.token, [session.userUuid]);
      const myDevices = keysResponse[session.userUuid];
      if (myDevices) {
        await p2pSync.autoSync(Object.keys(myDevices));
      }
    } catch (e) {
      console.warn('[P2P] Failed to start P2P Sync:', e);
    }
  }

  function startPolling() {
    if (poller) poller.stop();
    poller = new Poller(db, session.token, device.deviceId);
    poller.onNewKeys(handleIncomingKeys);
    poller.onNewMessages(handleIncomingMessages);
    poller.start();
  }

  async function handleIncomingKeys(keys: any[]) {
    if (!keyBundle) return;
    for (const keyObj of keys) {
      try {
        const encryptedKey = keyObj.senderKey;
        const decryptedPayloadBytes = await hybridDecrypt(
          base64ToUint8(encryptedKey),
          keyBundle.mlkemSecretKey,
          keyBundle.ecdhKeyPair.privateKey
        );
        const unpacked = unpackEnvelope(decryptedPayloadBytes);
        const payloadStr = new TextDecoder().decode(unpacked.payload);
        const payload = JSON.parse(payloadStr);

        const senderKeyId = `chat_${payload.chatUuid}_${keyObj.keySenderUserUuid}`;
        await db.setSenderKey({
          id: senderKeyId,
          sharedSecret: base64ToUint8(payload.key).buffer as ArrayBuffer,
          signKeyPkg: payload.signKey,
          establishedAt: Date.now()
        });
        await ackSymmetricKey(session.token, device.deviceId, keyObj.uuid).catch(() => {});
      } catch (e) {
        console.warn('Failed to process incoming symmetric key:', e);
      }
    }
  }

  async function handleIncomingMessages(incoming: FetchedMessage[]) {
    for (const msg of incoming) {
      try {
        // Decrypt
        let plaintext = msg.encrypted_payload;
        let text = plaintext;
        let storedMsgData: any = {};

        try {
          if (keyBundle) {
            const senderKeyId = `chat_${msg.chat_uuid}_${msg.sender}`;
            const chatKeyInfo = await db.getSenderKey(senderKeyId);

            if (!chatKeyInfo) {
              text = '[Symmetric key not received yet - unable to decrypt]';
            } else {
              const aesKey = await importSymmetricKey(chatKeyInfo.sharedSecret);
              const signedMessage = await symmetricDecrypt(base64ToUint8(msg.encrypted_payload), aesKey);
              const { plaintext: envelopeBytes, signatureStr } = unpackSignedMessage(signedMessage);

              const signKeyPkg = chatKeyInfo.signKeyPkg;
              if (signKeyPkg) {
                const isValid = await hybridVerify(
                  envelopeBytes,
                  signatureStr,
                  base64ToUint8(signKeyPkg.ecdsa),
                  base64ToUint8(signKeyPkg.mldsa),
                  signKeyPkg.params.dsaLevel,
                  signKeyPkg.params.curve
                );
                if (!isValid) throw new Error('Signature verification failed');
              }

              const envelope = unpackEnvelope(envelopeBytes);
              let payload = envelope.payload;
              try {
                if (envelope.compression === Compression.GZ) payload = await gzipDecompress(payload);
                else if (envelope.compression === Compression.ZSTD) payload = await zstdDecompress(payload);
                else if (envelope.compression === Compression.BROTLI) payload = await brotliDecompress(payload);
              } catch (e) {
                console.error('Decompression failed:', e);
              }

              if (envelope.type === MessageType.TEXT || envelope.type === MessageType.SYSTEM) {
                text = new TextDecoder().decode(payload);
              } else if (envelope.type === MessageType.IMAGE || envelope.type === MessageType.FILE) {
                // Parse metadata prefix
                const metaLen = (payload[0] << 8) | payload[1];
                const metaBytes = payload.slice(2, 2 + metaLen);
                const metaStr = new TextDecoder().decode(metaBytes);
                const metadata = JSON.parse(metaStr);
                
                const buffer = payload.slice(2 + metaLen).buffer as ArrayBuffer;
                
                text = envelope.type === MessageType.IMAGE ? '[Image]' : `[File: ${metadata.name}]`;
                
                storedMsgData = {
                  type: envelope.type,
                  hasAttachment: true,
                  attachment: buffer,
                  fileName: metadata.name,
                  mimeType: metadata.type
                };
              }
            }
          } else {
            text = '[Local keys not loaded - unable to decrypt]';
          }
        } catch (e) {
          console.error(e);
          text = '[Encrypted message - unable to decrypt or verify]';
        }

        // Store locally
        const stored: StoredMessage = {
          messageUuid: msg.message_uuid,
          chatUuid: msg.chat_uuid,
          senderUuid: msg.sender,
          text,
          timestamp: msg.timestamp,
          status: 'delivered',
          ...storedMsgData
        };

        const existing = await db.getMessageByUuid(msg.message_uuid);
        if (!existing) {
          await db.addMessage(stored);

          // Ensure chat exists
          let chat = await db.getChat(msg.chat_uuid);
          if (!chat) {
            chat = {
              chatUuid: msg.chat_uuid,
              type: 'dm',
              name: msg.sender.slice(0, 8) + '…',
              memberUuids: [session.userUuid, msg.sender],
              createdAt: msg.timestamp,
              lastMessageAt: msg.timestamp,
              lastMessagePreview: text.slice(0, 50),
            };
          } else {
            chat.lastMessageAt = msg.timestamp;
            chat.lastMessagePreview = text.slice(0, 50);
          }
          await db.upsertChat(chat);
        }

        // ACK
        await ackMessage(session.token, msg.message_uuid, device.deviceId).catch(() => {});

        // Update UI
        chats = await db.getChats();
        if (activeChat && activeChat.chatUuid === msg.chat_uuid) {
          messages = await db.getMessages(msg.chat_uuid, 100);
          renderChatView();
        }
        renderChatList();
      } catch (err) {
        console.warn('[Chat] Error processing message:', err);
      }
    }
  }

  // ── Sidebar ──────────────────────────────────────────────

  function renderSidebar() {
    container.innerHTML = `
      <div class="app-layout" id="app-layout">
        <div class="app-layout__sidebar">
          <div class="sidebar-header">
            <button class="sidebar-header__menu-btn" id="settings-btn" title="Settings">${GEAR_SVG}</button>
            <input class="sidebar-header__search" placeholder="Search chats…" id="search-input" />
            <button class="btn btn--icon btn--ghost" id="new-chat-btn" title="New chat">${PLUS_SVG}</button>
          </div>
          <div class="conversation-list" id="chat-list"></div>
          <div style="padding:var(--sp-2) var(--sp-4);border-top:1px solid var(--border);">
            <div class="u-text-muted u-font-sm u-truncate" title="${session.userUuid}" style="cursor:pointer" id="copy-uuid">
              UUID: ${session.userUuid}
            </div>
          </div>
        </div>
        <div class="app-layout__main" id="chat-main">
          <div class="empty-state">
            <div class="empty-state__icon">💬</div>
            <div class="empty-state__title">Select a conversation</div>
            <div class="empty-state__desc">Choose a chat from the sidebar or start a new one.</div>
          </div>
        </div>
      </div>
    `;

    document.getElementById('new-chat-btn')!.addEventListener('click', showNewChatModal);
    document.getElementById('settings-btn')!.addEventListener('click', showSettingsModal);
    document.getElementById('copy-uuid')!.addEventListener('click', () => {
      navigator.clipboard.writeText(session.userUuid);
      showToast('UUID copied to clipboard', 'info');
    });

    renderChatList();
  }

  function renderChatList() {
    const listEl = document.getElementById('chat-list');
    if (!listEl) return;

    if (chats.length === 0) {
      listEl.innerHTML = `
        <div class="empty-state">
          <div class="empty-state__icon">📭</div>
          <div class="empty-state__title">No conversations yet</div>
          <div class="empty-state__desc">Tap + to start a new chat</div>
        </div>
      `;
      return;
    }

    listEl.innerHTML = chats
      .map((chat) => {
        const isActive = activeChat?.chatUuid === chat.chatUuid;
        const letter = chat.name.charAt(0).toUpperCase();
        const hue = avatarHue(chat.chatUuid);
        return `
          <div class="conversation-item ${isActive ? 'conversation-item--active' : ''}"
               data-chat-uuid="${chat.chatUuid}">
            <div class="avatar" data-hue="${hue}">${letter}</div>
            <div class="conversation-item__body">
              <div class="conversation-item__top-row">
                <span class="conversation-item__name">${escapeHtml(chat.name)}</span>
                <span class="conversation-item__time">${formatTime(chat.lastMessageAt)}</span>
              </div>
              <div class="conversation-item__preview">${escapeHtml(chat.lastMessagePreview || 'No messages yet')}</div>
            </div>
          </div>
        `;
      })
      .join('');

    listEl.querySelectorAll('.conversation-item').forEach((el) => {
      el.addEventListener('click', () => {
        const uuid = (el as HTMLElement).dataset.chatUuid!;
        openChat(uuid);
      });
    });
  }

  async function openChat(chatUuid: string) {
    const chat = await db.getChat(chatUuid);
    if (!chat) return;

    activeChat = chat;
    messages = await db.getMessages(chatUuid, 100);

    const layout = document.getElementById('app-layout');
    if (layout) layout.classList.add('app-layout--chat-open');

    renderChatView();
    renderChatList();
  }

  function closeChat() {
    activeChat = null;
    messages = [];
    const layout = document.getElementById('app-layout');
    if (layout) layout.classList.remove('app-layout--chat-open');
    renderChatList();
  }

  function renderChatView() {
    const main = document.getElementById('chat-main');
    if (!main || !activeChat) return;

    const letter = activeChat.name.charAt(0).toUpperCase();
    const hue = avatarHue(activeChat.chatUuid);

    main.innerHTML = `
      <div class="chat-header">
        <button class="chat-header__back-btn" id="chat-back">${BACK_SVG}</button>
        <div class="avatar avatar--sm" data-hue="${hue}">${letter}</div>
        <div class="chat-header__info">
          <div class="chat-header__name">${escapeHtml(activeChat.name)}</div>
          <div class="chat-header__status">${activeChat.type === 'group' ? `${activeChat.memberUuids.length} members` : 'encrypted'}</div>
        </div>
        <button class="btn btn--icon" id="chat-sync-media" title="Sync Missing Media" style="margin-left: auto;">🔄</button>
      </div>
      <div class="message-area" id="message-area">
        ${messages.length === 0
          ? `<div class="empty-state"><div class="empty-state__icon">🔒</div><div class="empty-state__title">End-to-end encrypted</div><div class="empty-state__desc">Messages are secured with post-quantum cryptography.</div></div>`
          : messages.map(renderMessageBubble).join('')
        }
      </div>
      <div class="message-input">
        <label class="message-input__attach-btn" for="img-attach" title="Attach Image">
          📷
        </label>
        <input type="file" id="img-attach" accept="image/*" style="display: none;" />
        <label class="message-input__attach-btn" for="file-attach" title="Attach File" style="margin-left: 5px;">
          📎
        </label>
        <input type="file" id="file-attach" style="display: none;" />
        <textarea class="message-input__field" id="msg-input" placeholder="Type a message…" rows="1"></textarea>
        <button class="message-input__send-btn" id="msg-send">${SEND_SVG}</button>
      </div>
    `;

    // Scroll to bottom
    const area = document.getElementById('message-area');
    if (area) area.scrollTop = area.scrollHeight;

    // Events
    document.getElementById('chat-back')!.addEventListener('click', closeChat);
    document.getElementById('msg-send')!.addEventListener('click', handleSend);

    const imgAttach = document.getElementById('img-attach') as HTMLInputElement;
    imgAttach.addEventListener('change', handleSendImage);

    const fileAttach = document.getElementById('file-attach') as HTMLInputElement;
    fileAttach.addEventListener('change', handleSendFile);

    // Sync media bulk button
    document.getElementById('chat-sync-media')?.addEventListener('click', async (e) => {
      const btn = e.currentTarget as HTMLButtonElement;
      if (!p2pSync || !activeChat) return;
      btn.disabled = true;
      btn.style.opacity = '0.5';
      showToast('Syncing media...', 'info');

      try {
        const msgs = await db.getMessages(activeChat.chatUuid);
        const missing = msgs.filter(m => {
          if ((m.type === MessageType.IMAGE || m.type === MessageType.FILE) && !m.attachment) return true;
          // Support for older synced messages that lost their type metadata
          if (m.text === '[Image]' && !m.attachment) return true;
          if (m.text.startsWith('[File:') && !m.attachment) return true;
          return false;
        });
        
        if (missing.length === 0) {
          showToast('All media is already synced!', 'success');
          btn.disabled = false;
          btn.style.opacity = '1';
          return;
        }

        let successCount = 0;
        const participants = activeChat.memberUuids;
        const keysResponse = await fetchAsymmetricKeys(session.token, participants);

        for (const msg of missing) {
          let found = false;
          for (const uuid of participants) {
            const devices = keysResponse[uuid];
            if (!devices) continue;
            for (const otherDeviceId of Object.keys(devices)) {
              if (otherDeviceId === device.deviceId) continue;
              try {
                const res = await p2pSync.requestAttachment(otherDeviceId, msg.messageUuid);
                if (res.found && res.attachment) {
                  const m = await db.getMessageByUuid(msg.messageUuid);
                  if (m) {
                    m.attachment = res.attachment;
                    m.fileName = res.fileName;
                    m.mimeType = res.mimeType;
                    m.hasAttachment = true;
                    if (res.mimeType?.startsWith('image/')) {
                      m.type = MessageType.IMAGE;
                    } else if (res.mimeType) {
                      m.type = MessageType.FILE;
                    }
                    await db.updateMessage(m);
                  }
                  found = true;
                  successCount++;
                  break;
                }
              } catch {}
            }
            if (found) break;
          }
        }

        messages = await db.getMessages(activeChat.chatUuid, 100);
        renderChatView();
        showToast(`Synced ${successCount}/${missing.length} missing media files.`, 'success');
      } catch (err) {
        showToast('Sync failed', 'error');
        btn.disabled = false;
        btn.style.opacity = '1';
      }
    });

    // Download attachment clicks
    const downloadBtns = main.querySelectorAll('.download-attachment-btn');
    downloadBtns.forEach(btn => {
      btn.addEventListener('click', async (e) => {
        const target = e.currentTarget as HTMLButtonElement;
        const msgUuid = target.dataset.uuid;
        if (!msgUuid || !p2pSync) return;
        
        target.textContent = 'Downloading...';
        target.disabled = true;

        try {
          // Ask the Delivery Service for the original sender's devices (or other participants)
          const participants = activeChat!.memberUuids;
          const keysResponse = await fetchAsymmetricKeys(session.token, participants);
          
          let found = false;
          // Try to request from any active device in the chat
          for (const uuid of participants) {
             const devices = keysResponse[uuid];
             if (!devices) continue;
             for (const otherDeviceId of Object.keys(devices)) {
               if (otherDeviceId === device.deviceId) continue;
               
               try {
                 const res = await p2pSync.requestAttachment(otherDeviceId, msgUuid);
                 if (res.found && res.attachment) {
                   // Save to db
                   const m = await db.getMessageByUuid(msgUuid);
                   if (m) {
                     m.attachment = res.attachment;
                     m.fileName = res.fileName;
                     m.mimeType = res.mimeType;
                     await db.updateMessage(m);
                   }
                   found = true;
                   break;
                 }
               } catch {
                 // Try next device
               }
             }
             if (found) break;
          }

          if (found) {
            messages = await db.getMessages(activeChat!.chatUuid, 100);
            renderChatView();
          } else {
            target.textContent = 'Not found online';
          }
        } catch (err) {
          target.textContent = 'Failed';
        }
      });
    });

    const textarea = document.getElementById('msg-input') as HTMLTextAreaElement;
    textarea.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault();
        handleSend();
      }
    });
    textarea.addEventListener('input', () => {
      textarea.style.height = 'auto';
      textarea.style.height = Math.min(textarea.scrollHeight, 120) + 'px';
    });
    textarea.focus();
  }

  function renderMessageBubble(msg: StoredMessage): string {
    const isSent = msg.senderUuid === session.userUuid;
    const time = new Date(msg.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

    let contentHtml = `<div class="message-bubble__text">${escapeHtml(msg.text)}</div>`;

    if (msg.type === MessageType.IMAGE || msg.type === MessageType.FILE) {
      if (msg.attachment) {
        // We have the attachment locally
        if (msg.type === MessageType.IMAGE) {
          if (msg.mimeType === 'image/avif' || msg.mimeType === 'image/jxl') {
            contentHtml = `<canvas id="img-canvas-${msg.messageUuid}" class="message-bubble__image" style="max-width: 100%; border-radius: 8px;"></canvas>` + contentHtml;
            setTimeout(() => renderDecodedImage(msg.attachment!, msg.mimeType!, `img-canvas-${msg.messageUuid}`), 10);
          } else {
            const blob = new Blob([msg.attachment], { type: msg.mimeType || 'image/png' });
            const url = URL.createObjectURL(blob);
            contentHtml = `<img src="${url}" class="message-bubble__image" style="max-width: 100%; border-radius: 8px;" alt="Image" />` + contentHtml;
          }
        } else {
          contentHtml = `<div class="message-bubble__file">📎 ${escapeHtml(msg.fileName || 'File')}</div>` + contentHtml;
        }
      } else {
        // Attachment is missing (stripped during sync)
        contentHtml = `
          <div class="message-bubble__attachment-placeholder" style="padding: 10px; background: rgba(0,0,0,0.2); border-radius: 8px; margin-bottom: 5px; text-align: center;">
            <div>📎 ${escapeHtml(msg.fileName || 'Attachment')}</div>
            <button class="btn btn--sm btn--primary download-attachment-btn" data-uuid="${msg.messageUuid}" style="margin-top: 5px;">Download</button>
          </div>
        ` + contentHtml;
      }
    }

    return `
      <div class="message-row message-row--${isSent ? 'sent' : 'received'}">
        <div class="message-bubble">
          ${contentHtml}
          <div class="message-bubble__meta">
            <span class="message-bubble__time">${time}</span>
            ${isSent ? `<span class="message-bubble__status">${msg.status === 'sent' ? '✓' : '✓✓'}</span>` : ''}
          </div>
        </div>
      </div>
    `;
  }

  async function handleSend() {
    if (!activeChat) return;
    const textarea = document.getElementById('msg-input') as HTMLTextAreaElement;
    const text = textarea.value.trim();
    if (!text) return;

    textarea.value = '';
    textarea.style.height = 'auto';

    const now = Date.now();
    const messageUuid = crypto.randomUUID();

    // Store locally first (optimistic)
    const localMsg: StoredMessage = {
      messageUuid,
      chatUuid: activeChat.chatUuid,
      senderUuid: session.userUuid,
      text,
      timestamp: now,
      status: 'sent',
    };
    await db.addMessage(localMsg);

    // Update chat metadata
    activeChat.lastMessageAt = now;
    activeChat.lastMessagePreview = text.slice(0, 50);
    await db.upsertChat(activeChat);

    messages = await db.getMessages(activeChat.chatUuid, 100);
    renderChatView();
    chats = await db.getChats();
    renderChatList();

    // Send encrypted message to server
    try {
      if (!keyBundle) throw new Error('Local keys not loaded. Cannot send message securely.');

      let payload: Uint8Array = new TextEncoder().encode(text) as unknown as Uint8Array;
      let compression: Compression = Compression.NONE;

      if (compSettings.algo === 'gz') {
        payload = await gzipCompress(payload);
        compression = Compression.GZ;
      } else if (compSettings.algo === 'zstd') {
        payload = await zstdCompress(payload, compSettings.level);
        compression = Compression.ZSTD;
      } else if (compSettings.algo === 'brotli') {
        payload = await brotliCompress(payload, compSettings.level);
        compression = Compression.BROTLI;
      }

      const envelopeBytes = packEnvelope(payload, MessageType.TEXT, MessageVersion.V1, compression);

      const senderKeyId = `chat_${activeChat.chatUuid}_${session.userUuid}`;
      let chatKeyInfo = await db.getSenderKey(senderKeyId);

      if (!chatKeyInfo) {
        const aesKey = await generateSymmetricKey();
        const rawKey = await exportSymmetricKey(aesKey);
        
        chatKeyInfo = {
          id: senderKeyId,
          sharedSecret: rawKey,
          establishedAt: Date.now()
        };
        await db.setSenderKey(chatKeyInfo);

        const recipientUuids = activeChat.memberUuids.filter((u) => u !== session.userUuid);
        const recipientKeys = await fetchAsymmetricKeys(session.token, recipientUuids);
        const payloadKeys: Record<string, Record<string, string>> = {};
        
        const keyPayloadStr = JSON.stringify({
          chatUuid: activeChat.chatUuid,
          key: uint8ToBase64(new Uint8Array(rawKey)),
          signKey: {
            ecdsa: uint8ToBase64(new Uint8Array(keyBundle.ecdsaPublicRaw)),
            mldsa: uint8ToBase64(keyBundle.mldsaPublicKey),
            params: { curve: keyBundle.curve, dsaLevel: keyBundle.dsaLevel }
          }
        });
        const keyPayloadBytes = packEnvelope(
          new TextEncoder().encode(keyPayloadStr),
          MessageType.SYSTEM
        );

        for (const uuid of recipientUuids) {
          const devices = recipientKeys[uuid];
          if (!devices) continue;
          payloadKeys[uuid] = {};
          for (const _deviceId of Object.keys(devices)) {
            const pubKeyStr = devices[_deviceId];
            try {
              const parsed = JSON.parse(pubKeyStr);
              const identityKey = {
                ecdhRaw: base64ToUint8(parsed.ecdh),
                mlkemPublicKey: base64ToUint8(parsed.mlkem),
                params: parsed.params,
              };
              
              const encryptedKey = await hybridEncrypt(keyPayloadBytes, identityKey);
              payloadKeys[uuid][_deviceId] = uint8ToBase64(encryptedKey);
            } catch (e) { console.warn('Failed to encrypt for device:', _deviceId, e); }
          }
        }

        if (Object.keys(payloadKeys).length > 0) {
          await uploadSymmetricKeys(session.token, payloadKeys);
        }
      }

      const aesKey = await importSymmetricKey(chatKeyInfo.sharedSecret);
      const signature = await hybridSign(envelopeBytes, keyBundle.ecdsaKeyPair.privateKey, keyBundle.mldsaSecretKey, keyBundle.dsaLevel, keyBundle.curve);
      const signedMessage = packSignedMessage(envelopeBytes, signature);
      const packedCiphertext = await symmetricEncrypt(signedMessage, aesKey);
      const encryptedPayload = uint8ToBase64(packedCiphertext);

      await sendMessage(session.token, {
        message_uuid: messageUuid,
        chat_uuid: activeChat.chatUuid,
        recipient_uuids: activeChat.memberUuids.filter((u) => u !== session.userUuid),
        encrypted_payload: encryptedPayload,
        timestamp: String(now),
        sender_device_uuid: device.deviceId,
      });
    } catch (err: any) {
      showToast('Failed to send message: ' + (err?.message || 'unknown error'), 'error');
    }
  }

  async function renderDecodedImage(buffer: ArrayBuffer, mimeType: string, canvasId: string) {
    const canvas = document.getElementById(canvasId) as HTMLCanvasElement;
    if (!canvas) return;
    try {
      let imageData;
      if (mimeType === 'image/avif') {
        imageData = await decodeAvif(buffer);
      } else if (mimeType === 'image/jxl') {
        imageData = await decodeJxl(buffer);
      }
      if (imageData) {
        canvas.width = imageData.width;
        canvas.height = imageData.height;
        const ctx = canvas.getContext('2d')!;
        ctx.putImageData(imageData, 0, 0);
      }
    } catch (err) {
      console.error('Decode failed', err);
    }
  }

  async function showImageCompressionModal(file: File, callback: (buffer: ArrayBuffer, mimeType: string) => void) {
    const url = URL.createObjectURL(file);
    const img = new Image();
    img.src = url;
    await new Promise((r) => (img.onload = r));

    const canvas = document.createElement('canvas');
    canvas.width = img.width;
    canvas.height = img.height;
    const ctx = canvas.getContext('2d')!;
    ctx.drawImage(img, 0, 0);
    const imageData = ctx.getImageData(0, 0, img.width, img.height);
    URL.revokeObjectURL(url);

    const backdrop = document.createElement('div');
    backdrop.className = 'modal-backdrop';
    
    const modal = document.createElement('div');
    modal.className = 'modal';
    modal.innerHTML = `
      <div class="modal__header">
        <h3 class="modal__title">Compress Image</h3>
        <button class="modal__close-btn" id="compress-close">✕</button>
      </div>
      <div class="modal__body">
        <div class="field-group">
          <label class="field-label">Format</label>
          <select id="compress-format" class="select-field">
            <option value="avif">AVIF (Lossy)</option>
            <option value="jxl">JPEG XL (Lossless)</option>
          </select>
        </div>
        <div class="field-group" style="margin-top: 15px;">
          <label class="field-label">Compression Effort (<span id="effort-val">4</span>)</label>
          <input type="range" id="compress-effort" min="0" max="9" value="4" style="width:100%" />
        </div>
        <div id="compress-progress" style="margin-top: 15px; display: none; color: var(--accent);">
          Compressing... this may take a few seconds.
        </div>
      </div>
      <div class="modal__footer">
        <button class="btn btn--secondary" id="compress-cancel">Cancel</button>
        <button class="btn btn--primary" id="compress-confirm">Compress & Send</button>
      </div>
    `;

    document.body.appendChild(backdrop);
    document.body.appendChild(modal);

    const close = () => {
      backdrop.remove();
      modal.remove();
    };

    document.getElementById('compress-close')!.onclick = close;
    document.getElementById('compress-cancel')!.onclick = close;

    const effortInput = document.getElementById('compress-effort') as HTMLInputElement;
    const formatSelect = document.getElementById('compress-format') as HTMLSelectElement;
    effortInput.oninput = () => {
      document.getElementById('effort-val')!.textContent = effortInput.value;
    };

    document.getElementById('compress-confirm')!.onclick = async () => {
      const format = formatSelect.value;
      const effort = parseInt(effortInput.value, 10);
      document.getElementById('compress-progress')!.style.display = 'block';
      (document.getElementById('compress-confirm') as HTMLButtonElement).disabled = true;

      setTimeout(async () => {
        try {
          let buffer: ArrayBuffer;
          let mimeType: string;
          if (format === 'avif') {
            buffer = await encodeAvif(imageData, { speed: Math.max(0, 9 - effort), quality: 50 });
            mimeType = 'image/avif';
          } else {
            buffer = await encodeJxl(imageData, { effort, quality: 100 });
            mimeType = 'image/jxl';
          }
          close();
          callback(buffer, mimeType);
        } catch (e) {
          console.error(e);
          showToast('Compression failed', 'error');
          close();
        }
      }, 50);
    };
  }

  async function handleSendImage(event: Event) {
    if (!activeChat) return;
    const input = event.target as HTMLInputElement;
    if (!input.files || input.files.length === 0) return;
    const file = input.files[0];
    const origSize = file.size;
    input.value = '';

    showImageCompressionModal(file, async (buffer, mimeType) => {
      const newName = file.name.replace(/\.[^/.]+$/, "") + (mimeType === 'image/avif' ? '.avif' : '.jxl');
      await sendAttachmentBuffer(buffer, MessageType.IMAGE, mimeType, newName, origSize);
    });
  }

  async function handleSendFile(event: Event) {
    if (!activeChat) return;
    const input = event.target as HTMLInputElement;
    if (!input.files || input.files.length === 0) return;
    const file = input.files[0];
    input.value = '';

    const buffer = await file.arrayBuffer();
    await sendAttachmentBuffer(buffer, MessageType.FILE, file.type, file.name);
  }

  async function sendAttachmentBuffer(buffer: ArrayBuffer, type: typeof MessageType[keyof typeof MessageType], mimeType: string, fileName: string, origMediaSize?: number) {
    if (!activeChat) return;
    const now = Date.now();
    const messageUuid = crypto.randomUUID();

    // Store locally
    const localMsg: StoredMessage = {
      messageUuid,
      chatUuid: activeChat.chatUuid,
      senderUuid: session.userUuid,
      text: type === MessageType.IMAGE ? '[Image]' : `[File: ${fileName}]`,
      timestamp: now,
      status: 'sent',
      type: type,
      hasAttachment: true,
      attachment: buffer,
      fileName: fileName,
      mimeType: mimeType
    };
    await db.addMessage(localMsg);

    activeChat.lastMessageAt = now;
    activeChat.lastMessagePreview = localMsg.text;
    await db.upsertChat(activeChat);

    messages = await db.getMessages(activeChat.chatUuid, 100);
    renderChatView();
    chats = await db.getChats();
    renderChatList();

    // Send encrypted message
    try {
      if (!keyBundle) throw new Error('No keys');
      
      const metadata = JSON.stringify({ name: fileName, type: mimeType });
      const metaBytes = new TextEncoder().encode(metadata);
      const combined = new Uint8Array(2 + metaBytes.length + buffer.byteLength);
      combined[0] = metaBytes.length >> 8;
      combined[1] = metaBytes.length & 0xff;
      combined.set(metaBytes, 2);
      combined.set(new Uint8Array(buffer), 2 + metaBytes.length);

      let compression: Compression = Compression.NONE;
      let payload: Uint8Array = combined;
      
      let initialTotalSize = combined.byteLength;
      if (origMediaSize) {
        initialTotalSize = 2 + metaBytes.length + origMediaSize;
      }

      if (mimeType === 'image/avif') {
        compression = Compression.AVIF;
      } else if (mimeType === 'image/jxl') {
        compression = Compression.JXL;
      } else {
        if (compSettings.algo === 'gz') {
          payload = await gzipCompress(combined);
          compression = Compression.GZ;
        } else if (compSettings.algo === 'zstd') {
          payload = await zstdCompress(combined, compSettings.level);
          compression = Compression.ZSTD;
        } else if (compSettings.algo === 'brotli') {
          payload = await brotliCompress(combined, compSettings.level);
          compression = Compression.BROTLI;
        }
      }

      if (compression !== Compression.NONE && (type === MessageType.FILE || type === MessageType.IMAGE)) {
        const finalSize = payload.byteLength;
        if (initialTotalSize > finalSize) {
          showCompressionStatsModal(initialTotalSize, finalSize);
        }
      }

      const envelopeBytes = packEnvelope(payload, type, MessageVersion.V1, compression);
      const signature = await hybridSign(envelopeBytes, keyBundle.ecdsaKeyPair.privateKey, keyBundle.mldsaSecretKey, keyBundle.dsaLevel, keyBundle.curve);
      const packedSigned = packSignedMessage(envelopeBytes, signature);

      const senderKeyId = `chat_${activeChat.chatUuid}_${session.userUuid}`;
      const chatKeyInfo = await db.getSenderKey(senderKeyId);
      if (!chatKeyInfo) {
         // Should have been created by handleSend, but just in case
         showToast('Please send a text message first to establish keys', 'warning');
         return;
      }

      const aesKey = await importSymmetricKey(chatKeyInfo.sharedSecret);
      const ciphertext = await symmetricEncrypt(packedSigned, aesKey);
      const encryptedPayload = uint8ToBase64(ciphertext);

      await sendMessage(session.token, {
        message_uuid: messageUuid,
        chat_uuid: activeChat.chatUuid,
        recipient_uuids: activeChat.memberUuids,
        encrypted_payload: encryptedPayload,
        timestamp: now.toString(),
        sender_device_uuid: device.deviceId,
      });

    } catch (e) {
      console.error('Failed to send attachment:', e);
    }
  }

  // ── Modals ───────────────────────────────────────────────

  function showCompressionStatsModal(origBytes: number, newBytes: number) {
    const savedBytes = origBytes - newBytes;
    const origKB = (origBytes / 1024).toFixed(1);
    const newKB = (newBytes / 1024).toFixed(1);
    const savedKB = (savedBytes / 1024).toFixed(1);
    const percent = Math.round((savedBytes / origBytes) * 100);

    const backdrop = document.createElement('div');
    backdrop.className = 'modal-backdrop';
    const modal = document.createElement('div');
    modal.className = 'modal';
    modal.innerHTML = `
      <div class="modal__header">
        <h3 class="modal__title">Compression Results</h3>
        <button class="modal__close-btn" id="stats-close">✕</button>
      </div>
      <div class="modal__body" style="text-align: center; padding: 20px 0;">
        <div style="font-size: 3rem; margin-bottom: 10px;">📉</div>
        <div style="font-size: 1.5rem; font-weight: bold; color: var(--success); margin-bottom: 5px;">
          Saved ${savedKB} KB
        </div>
        <div style="color: var(--text-secondary); margin-bottom: 20px;">
          Reduced file size by ${percent}%
        </div>
        <div style="display: flex; justify-content: space-around; background: var(--surface-hover); padding: 15px; border-radius: 8px;">
          <div>
            <div style="font-size: 0.8rem; color: var(--text-muted);">Original</div>
            <div style="font-weight: bold;">${origKB} KB</div>
          </div>
          <div>
            <div style="font-size: 0.8rem; color: var(--text-muted);">Compressed</div>
            <div style="font-weight: bold;">${newKB} KB</div>
          </div>
        </div>
      </div>
      <div class="modal__footer">
        <button class="btn btn--primary" id="stats-ok" style="width: 100%;">Awesome!</button>
      </div>
    `;

    document.body.appendChild(backdrop);
    document.body.appendChild(modal);

    const close = () => { backdrop.remove(); modal.remove(); };
    document.getElementById('stats-close')!.onclick = close;
    document.getElementById('stats-ok')!.onclick = close;
  }


  function showNewChatModal() {
    let isDM = true;
    let groupUuids: Array<{ uuid: string; nickname: string }> = [];

    function renderModal() {
      // Remove existing modal
      document.querySelectorAll('.modal-backdrop, .modal').forEach((el) => el.remove());

      const backdrop = document.createElement('div');
      backdrop.className = 'modal-backdrop';
      backdrop.addEventListener('click', closeModal);

      const modal = document.createElement('div');
      modal.className = 'modal';
      modal.innerHTML = `
        <div class="modal__header">
          <span class="modal__title">New Chat</span>
          <button class="modal__close-btn" id="modal-close">✕</button>
        </div>
        <div class="modal__body">
          <div style="display:flex;gap:0;margin-bottom:var(--sp-4);border-bottom:1px solid var(--border);">
            <button class="btn btn--ghost" style="flex:1;border-radius:0;border-bottom:2px solid ${isDM ? 'var(--accent)' : 'transparent'}" id="tab-dm">Direct Message</button>
            <button class="btn btn--ghost" style="flex:1;border-radius:0;border-bottom:2px solid ${!isDM ? 'var(--accent)' : 'transparent'}" id="tab-group">New Group</button>
          </div>

          ${isDM ? `
            <div class="input-field u-mb-4">
              <label class="input-field__label">Recipient UUID</label>
              <input class="input-field__input" id="dm-uuid" placeholder="Paste user UUID" />
            </div>
            <div class="input-field u-mb-4">
              <label class="input-field__label">Nickname</label>
              <input class="input-field__input" id="dm-nickname" placeholder="Display name for this contact" />
            </div>
          ` : `
            <div class="input-field u-mb-4">
              <label class="input-field__label">Group Name</label>
              <input class="input-field__input" id="group-name" placeholder="My group" />
            </div>
            <div class="input-field u-mb-4">
              <label class="input-field__label">Add Member UUID</label>
              <div style="display:flex;gap:var(--sp-2)">
                <input class="input-field__input" id="group-uuid" placeholder="Paste UUID" style="flex:1" />
                <input class="input-field__input" id="group-nick" placeholder="Nickname" style="flex:1" />
                <button class="btn btn--secondary btn--sm" id="add-member">Add</button>
              </div>
            </div>
            <div id="member-list" style="display:flex;flex-direction:column;gap:var(--sp-2);">
              ${groupUuids.map((m, i) => `
                <div class="chip" style="justify-content:space-between">
                  <span>${escapeHtml(m.nickname)} (${m.uuid.slice(0, 8)}…)</span>
                  <button class="btn btn--ghost btn--sm remove-member" data-idx="${i}" style="padding:0 var(--sp-1)">✕</button>
                </div>
              `).join('')}
            </div>
          `}
        </div>
        <div class="modal__footer">
          <button class="btn btn--secondary" id="modal-cancel">Cancel</button>
          <button class="btn btn--primary" id="modal-create">${isDM ? 'Start Chat' : 'Create Group'}</button>
        </div>
      `;

      document.body.appendChild(backdrop);
      document.body.appendChild(modal);

      modal.querySelector('#modal-close')!.addEventListener('click', closeModal);
      modal.querySelector('#modal-cancel')!.addEventListener('click', closeModal);
      modal.querySelector('#tab-dm')!.addEventListener('click', () => { isDM = true; renderModal(); });
      modal.querySelector('#tab-group')!.addEventListener('click', () => { isDM = false; renderModal(); });
      modal.querySelector('#modal-create')!.addEventListener('click', () => isDM ? createDM() : createGroup());

      if (!isDM) {
        modal.querySelector('#add-member')?.addEventListener('click', () => {
          const uuidInput = document.getElementById('group-uuid') as HTMLInputElement;
          const nickInput = document.getElementById('group-nick') as HTMLInputElement;
          if (uuidInput.value.trim() && nickInput.value.trim()) {
            groupUuids.push({ uuid: uuidInput.value.trim(), nickname: nickInput.value.trim() });
            renderModal();
          }
        });
        modal.querySelectorAll('.remove-member').forEach((btn) => {
          btn.addEventListener('click', () => {
            const idx = parseInt((btn as HTMLElement).dataset.idx!);
            groupUuids.splice(idx, 1);
            renderModal();
          });
        });
      }
    }

    async function createDM() {
      const uuid = (document.getElementById('dm-uuid') as HTMLInputElement).value.trim();
      const nickname = (document.getElementById('dm-nickname') as HTMLInputElement).value.trim();
      if (!uuid || !nickname) { showToast('Please fill in all fields', 'warning'); return; }

      try {
        const exists = await userExists(uuid, session.token);
        if (!exists) { showToast('User not found', 'error'); return; }
      } catch { showToast('Could not verify user', 'error'); return; }

      const chatUuid = await dmChatUuid(session.userUuid, uuid);

      // Save contact
      await db.addContact({ uuid, nickname, addedAt: Date.now() });

      // Create or get chat
      let chat = await db.getChat(chatUuid);
      if (!chat) {
        chat = {
          chatUuid,
          type: 'dm',
          name: nickname,
          memberUuids: [session.userUuid, uuid],
          createdAt: Date.now(),
          lastMessageAt: Date.now(),
          lastMessagePreview: '',
        };
        await db.upsertChat(chat);
      }

      chats = await db.getChats();
      closeModal();
      openChat(chatUuid);
    }

    async function createGroup() {
      const name = (document.getElementById('group-name') as HTMLInputElement).value.trim();
      if (!name || groupUuids.length === 0) { showToast('Name and at least one member required', 'warning'); return; }

      const chatUuid = crypto.randomUUID();
      const memberUuids = [session.userUuid, ...groupUuids.map((m) => m.uuid)];

      // Save contacts
      for (const m of groupUuids) {
        await db.addContact({ uuid: m.uuid, nickname: m.nickname, addedAt: Date.now() });
      }

      const chat: Chat = {
        chatUuid,
        type: 'group',
        name,
        memberUuids,
        createdAt: Date.now(),
        lastMessageAt: Date.now(),
        lastMessagePreview: '',
      };
      await db.upsertChat(chat);

      chats = await db.getChats();
      closeModal();
      openChat(chatUuid);
    }

    renderModal();
  }

  function showSettingsModal() {
    const backdrop = document.createElement('div');
    backdrop.className = 'modal-backdrop';
    backdrop.addEventListener('click', closeModal);

    const modal = document.createElement('div');
    modal.className = 'modal';
    modal.innerHTML = `
      <div class="modal__header">
        <span class="modal__title">Settings</span>
        <button class="modal__close-btn" id="modal-close">✕</button>
      </div>
      <div class="modal__body" style="display:flex;flex-direction:column;gap:var(--sp-4);">
        <div>
          <div class="u-font-sm u-text-muted u-mb-2">Account</div>
          <div class="u-font-bold">${escapeHtml(session.username)}</div>
          <div class="u-font-sm u-text-secondary u-font-mono" style="cursor:pointer" id="settings-uuid" title="Click to copy">${session.userUuid}</div>
        </div>
        <div style="border-top:1px solid var(--border);padding-top:var(--sp-4)">
          <div class="u-font-sm u-text-muted u-mb-2">Device</div>
          <div>${escapeHtml(device.deviceName)}</div>
          <div class="u-font-sm u-text-secondary u-font-mono">${device.deviceId}</div>
        </div>
        <div style="border-top:1px solid var(--border);padding-top:var(--sp-4)">
          <div class="u-font-sm u-text-muted u-mb-2">Cryptography</div>
          <div style="display:flex;gap:var(--sp-2);flex-wrap:wrap">
            <span class="chip chip--accent">${device.kemLevel}</span>
            <span class="chip chip--accent">${device.dsaLevel}</span>
            <span class="chip chip--accent">${device.curve}</span>
          </div>
        </div>
        <div style="border-top:1px solid var(--border);padding-top:var(--sp-4)">
          <div class="u-font-sm u-text-muted u-mb-2">Message & File Compression</div>
          <div class="field-group u-mb-4">
            <select id="settings-algo" class="select-field">
              <option value="none">None</option>
              <option value="gz">Gzip (Fastest)</option>
              <option value="zstd">Zstandard (Balanced)</option>
              <option value="brotli">Brotli (Best)</option>
            </select>
          </div>
          <div class="field-group">
            <label class="field-label">Compression Level (<span id="settings-lvl-val"></span>)</label>
            <input type="range" id="settings-lvl" min="1" max="11" style="width:100%" />
          </div>
        </div>
      </div>
      <div class="modal__footer">
        <button class="btn btn--danger" id="logout-btn">Log out</button>
        <button class="btn btn--primary" id="settings-save">Save Settings</button>
      </div>
    `;

    document.body.appendChild(backdrop);
    document.body.appendChild(modal);

    modal.querySelector('#modal-close')!.addEventListener('click', closeModal);
    modal.querySelector('#settings-uuid')!.addEventListener('click', () => {
      navigator.clipboard.writeText(session.userUuid);
      showToast('UUID copied', 'info');
    });
    modal.querySelector('#logout-btn')!.addEventListener('click', async () => {
      try {
        await apiLogout(session.token);
      } catch (e) {
        console.warn('Logout API failed:', e);
      }
      await db.clearSession();
      await db.clearDevice();
      window.location.reload();
    });

    const algoSelect = document.getElementById('settings-algo') as HTMLSelectElement;
    const lvlInput = document.getElementById('settings-lvl') as HTMLInputElement;
    const lvlVal = document.getElementById('settings-lvl-val') as HTMLSpanElement;

    algoSelect.value = compSettings.algo;
    lvlInput.value = compSettings.level.toString();
    lvlVal.textContent = compSettings.level.toString();

    lvlInput.oninput = () => { lvlVal.textContent = lvlInput.value; };

    document.getElementById('settings-save')!.onclick = () => {
      compSettings.algo = algoSelect.value;
      compSettings.level = parseInt(lvlInput.value, 10);
      localStorage.setItem('compressionSettings', JSON.stringify(compSettings));
      closeModal();
      showToast('Settings saved successfully', 'success');
    };
  }

  function closeModal() {
    document.querySelectorAll('.modal-backdrop, .modal').forEach((el) => {
      el.classList.add(el.classList.contains('modal') ? 'modal--closing' : 'modal-backdrop--closing');
      el.addEventListener('animationend', () => el.remove());
      setTimeout(() => el.remove(), 200);
    });
  }

  // Start
  init();
}
