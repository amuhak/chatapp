# ChatApp Frontend

The ChatApp frontend is a modern, single-page application (SPA) built with vanilla TypeScript and Vite. It implements a fully secure, end-to-end encrypted messaging pipeline combining classical elliptic curve cryptography with post-quantum cryptography.

## 🚀 Technology Stack

- **Core**: HTML5, Vanilla TypeScript, CSS
- **Build Tool**: Vite
- **Storage**: IndexedDB (via native API)
- **Cryptography**: 
  - **Classical**: Web Crypto API (ECDH, ECDSA, AES-256-GCM, HKDF, PBKDF2)
  - **Post-Quantum**: `@oqs/liboqs-js` (WASM compiled liboqs for ML-KEM and ML-DSA)
- **P2P Networking**: WebRTC (via PeerJS)
- **Media Codecs**: WebAssembly (`@jsquash/avif`, `@jsquash/jxl`)
- **Layout**: CSS Flexbox/Grid, Mobile-first Responsive Design

## 🔐 Cryptographic Architecture

The application uses a **Hybrid Cryptographic approach** to secure all communications against both classical and future quantum computer attacks.

### Key Generation & Storage
- When a user logs in, the app generates a **Hybrid Key Bundle**:
  - **Identity/Encryption**: ECDH (P-256/P-384) + ML-KEM (512/768/1024)
  - **Signing/Verification**: ECDSA (P-256/P-384) + ML-DSA (44/65/87)
- Classical private keys are marked as `non-extractable` and stored directly in IndexedDB.
- Post-Quantum secret keys (raw bytes) are encrypted at rest using AES-256-GCM. The encryption key is derived from the user's login password via PBKDF2.

### Messaging Pipeline (Sender Keys Protocol)
To optimize performance and payload size, the app implements a simplified Sender Key (Double Ratchet inspired) symmetric protocol:

1. **Symmetric Handshake**: 
   When Alice sends her first message to a chat, she generates a random 32-byte (256-bit) AES-GCM symmetric key. She encrypts this key for every recipient's device using full Asymmetric Hybrid Encapsulation (ML-KEM + ECDH) and uploads it to the Delivery Service.
2. **Message Signing**: 
   Every chat message is wrapped in a binary envelope and signed using a **Dual Signature** (Classical ECDSA + Post-Quantum ML-DSA).
3. **Symmetric Encryption**: 
   The signed envelope is encrypted symmetrically using the AES-256-GCM Sender Key. This ensures high throughput and small message sizes (~700 bytes) while retaining post-quantum security.
4. **Verification**: 
   The recipient symmetrically decrypts the message, extracts the dual signature, and verifies it against the sender's public keys.

### Binary Envelope Format
All plaintext messages and attachments are padded to a minimum of 255 bytes to prevent length-based traffic analysis. The envelope header includes:
- 3 bits: Version
- 3 bits: Compression (0=None, 1=GZ, 2=ZSTD, 3=BROTLI, 6=JXL, 7=AVIF)
- 2 bits: Message Type (Text, Image, File, System)
- 8 bits: Padding Length

## 📡 P2P History & Attachment Sync

To reduce the load on the central delivery service and to enable seamless multi-device experiences, the frontend implements a WebRTC-based Peer-to-Peer synchronization engine.

### History Sync
When a user logs in on a new device, it opens a secure, direct WebRTC data channel with their existing online devices. The existing device streams the full chat history directly to the new device over the P2P connection, bypassing the server entirely.

### On-Demand Attachments
To prevent history syncs from freezing the browser or consuming excessive bandwidth, large file attachments and images are **stripped** from the initial history payload. 
When the user wants to view a historical attachment, they click "Download," which triggers an **On-Demand P2P Fetch**. The client opens a targeted WebRTC connection to a peer device and requests just that specific binary payload.

## 🖼️ Media Compression (WebAssembly)

Before sending images, the frontend leverages WebAssembly to compress media natively in the browser into next-generation formats, dramatically reducing bandwidth without sacrificing quality:
- **Lossy Compression**: AVIF (via libavif WASM)
- **Lossless Compression**: JPEG XL (via libjxl WASM)

Because native browser support for these formats is still evolving, the frontend also uses WASM to seamlessly **decode** received AVIF/JXL images on-the-fly and paints them directly to a `<canvas>` element for playback on any browser.

## 📂 Directory Structure

```text
src/
├── api/             # API clients (identity, delivery, messaging)
├── components/      # Reusable UI components & SPA Router
├── crypto/          # Cryptographic primitives and binary packing
│   ├── keys.ts      # Generation of classical and PQ keys
│   ├── encrypt.ts   # Hybrid & Symmetric encryption logic
│   ├── envelope.ts  # Binary message packing & padding
│   └── storage.ts   # IndexedDB key wrapping & persistence
├── db/              # IndexedDB wrapper and schemas
├── pages/           # Application views (Auth, Keygen, Chat)
├── styles/          # Design system and CSS variables
└── sync/            # Background polling and WebRTC P2P sync
    ├── poller.ts    # Long-polling delivery service
    └── p2p.ts       # PeerJS history and attachment sync
```

## 🎨 UI & Design System

The application features a premium, responsive, dark-mode-first aesthetic inspired by modern messengers like Telegram. 
- **Responsive Layout**: Operates as a single-panel slider on mobile devices and expands into a split-pane view on desktop screens.
- **CSS Variables**: Extensive use of CSS custom properties for easy theming and consistent styling.
- **Dynamic Interactions**: Micro-animations, slide transitions, and toast notifications create a dynamic and alive user experience.

## 🛠️ Development

1. Install dependencies:
   ```bash
   npm install
   ```
2. Start the development server:
   ```bash
   npm run dev
   ```
3. Run End-to-End Cryptography tests:
   ```bash
   npm run test:e2e
   ```
