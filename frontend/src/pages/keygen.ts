/**
 * Key Generation Page
 *
 * Wizard-style page for first-time device setup:
 * 1. Device name (auto-suggested from user-agent)
 * 2. ML-KEM level selection
 * 3. ML-DSA level selection
 * 4. ECC curve selection
 * 5. Generate keys → upload → store → navigate to chat
 */

import { generateHybridKeyBundle, formatPublicKeysForUpload, type KEMLevel, type DSALevel, type ECCurve } from '../crypto/keys';
import { storeKeyBundle } from '../crypto/storage';
import { uploadAsymmetricKeys } from '../api/delivery';
import { showToast } from '../components/toast';
import type { DB } from '../db/indexeddb';
import type { Router } from '../components/router';

const KEY_SVG = `<svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>`;

function guessDeviceName(): string {
  const ua = navigator.userAgent;
  let browser = 'Browser';
  let os = 'Device';

  if (ua.includes('Firefox/')) browser = 'Firefox';
  else if (ua.includes('Edg/')) browser = 'Edge';
  else if (ua.includes('Chrome/')) browser = 'Chrome';
  else if (ua.includes('Safari/')) browser = 'Safari';

  if (ua.includes('Windows')) os = 'Windows';
  else if (ua.includes('Mac OS')) os = 'macOS';
  else if (ua.includes('Linux')) os = 'Linux';
  else if (ua.includes('Android')) os = 'Android';
  else if (ua.includes('iPhone') || ua.includes('iPad')) os = 'iOS';

  return `${browser} on ${os}`;
}

interface AlgoOption<T extends string> {
  value: T;
  name: string;
  desc: string;
  recommended?: boolean;
}

const KEM_OPTIONS: AlgoOption<KEMLevel>[] = [
  { value: 'ml-kem-512', name: 'ML-KEM-512', desc: 'NIST Level 1 · Fastest' },
  { value: 'ml-kem-768', name: 'ML-KEM-768', desc: 'NIST Level 3 · Balanced', recommended: true },
  { value: 'ml-kem-1024', name: 'ML-KEM-1024', desc: 'NIST Level 5 · Strongest' },
];

const DSA_OPTIONS: AlgoOption<DSALevel>[] = [
  { value: 'ml-dsa-44', name: 'ML-DSA-44', desc: 'NIST Level 2 · Fastest' },
  { value: 'ml-dsa-65', name: 'ML-DSA-65', desc: 'NIST Level 3 · Balanced', recommended: true },
  { value: 'ml-dsa-87', name: 'ML-DSA-87', desc: 'NIST Level 5 · Strongest' },
];

const CURVE_OPTIONS: AlgoOption<ECCurve>[] = [
  { value: 'P-256', name: 'P-256', desc: 'AES-128 equivalent · Faster', recommended: true },
  { value: 'P-384', name: 'P-384', desc: 'AES-192 equivalent · Stronger' },
];

export function renderKeygenPage(container: HTMLElement, db: DB, router: Router): void {
  let selectedKem: KEMLevel = 'ml-kem-768';
  let selectedDsa: DSALevel = 'ml-dsa-65';
  let selectedCurve: ECCurve = 'P-256';
  let generating = false;
  let deviceName = guessDeviceName();

  function render() {
    container.innerHTML = `
      <div class="keygen-page">
        <div class="keygen-card">
          <div class="auth-card__logo">
            <div class="auth-card__logo-icon">${KEY_SVG}</div>
          </div>
          <h1 class="keygen-card__title">Set up this device</h1>
          <p class="keygen-card__subtitle">Generate cryptographic keys for end-to-end encryption</p>

          <div class="keygen-card__form" id="keygen-form">
            <!-- Device Name -->
            <div class="input-field">
              <label class="input-field__label" for="device-name">Device Name</label>
              <input class="input-field__input" id="device-name" type="text"
                     value="${escapeHtml(deviceName)}" placeholder="My Device" />
            </div>

            <!-- KEM Level -->
            <div>
              <div class="keygen-card__section-label">Key Encapsulation (Encryption)</div>
              <div class="keygen-card__options" id="kem-options">
                ${KEM_OPTIONS.map(o => optionHtml(o, selectedKem, 'kem')).join('')}
              </div>
            </div>

            <!-- DSA Level -->
            <div>
              <div class="keygen-card__section-label">Digital Signature (Signing)</div>
              <div class="keygen-card__options" id="dsa-options">
                ${DSA_OPTIONS.map(o => optionHtml(o, selectedDsa, 'dsa')).join('')}
              </div>
            </div>

            <!-- Curve -->
            <div>
              <div class="keygen-card__section-label">Elliptic Curve (Classical)</div>
              <div class="keygen-card__options" id="curve-options">
                ${CURVE_OPTIONS.map(o => optionHtml(o, selectedCurve, 'curve')).join('')}
              </div>
            </div>

            <!-- Generate Button -->
            <button id="keygen-btn" class="btn btn--primary btn--lg btn--full u-mt-4">
              🔐 Generate Keys
            </button>

            <!-- Progress -->
            <div id="keygen-progress" class="keygen-card__progress u-hidden">
              <div class="keygen-card__progress-bar">
                <div class="keygen-card__progress-fill" id="progress-fill" style="width: 0%"></div>
              </div>
              <div class="keygen-card__progress-text" id="progress-text">Initializing…</div>
            </div>
          </div>
        </div>
      </div>
    `;

    // Bind inputs
    const nameInput = document.getElementById('device-name') as HTMLInputElement;
    nameInput.addEventListener('input', () => { deviceName = nameInput.value; });

    // Bind option clicks
    bindOptions('kem-options', (v) => { selectedKem = v as KEMLevel; });
    bindOptions('dsa-options', (v) => { selectedDsa = v as DSALevel; });
    bindOptions('curve-options', (v) => { selectedCurve = v as ECCurve; });

    // Generate button
    document.getElementById('keygen-btn')!.addEventListener('click', handleGenerate);
  }

  function optionHtml<T extends string>(opt: AlgoOption<T>, selected: T, group: string): string {
    const isSelected = opt.value === selected;
    return `
      <div class="keygen-option ${isSelected ? 'keygen-option--selected' : ''}"
           data-group="${group}" data-value="${opt.value}">
        <span class="keygen-option__name">${opt.name}</span>
        <span class="keygen-option__desc">${opt.desc}${opt.recommended ? ' ★' : ''}</span>
      </div>
    `;
  }

  function bindOptions(
    containerId: string,
    onSelect: (value: string) => void,
  ) {
    const el = document.getElementById(containerId);
    if (!el) return;
    el.querySelectorAll('.keygen-option').forEach((optEl) => {
      optEl.addEventListener('click', () => {
        if (generating) return;
        el.querySelectorAll('.keygen-option').forEach(e => e.classList.remove('keygen-option--selected'));
        optEl.classList.add('keygen-option--selected');
        onSelect((optEl as HTMLElement).dataset.value!);
      });
    });
  }

  function setProgress(percent: number, text: string) {
    const fill = document.getElementById('progress-fill');
    const textEl = document.getElementById('progress-text');
    if (fill) fill.style.width = `${percent}%`;
    if (textEl) textEl.textContent = text;
  }

  function escapeHtml(text: string): string {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
  }

  async function handleGenerate() {
    if (generating) return;
    generating = true;
    
    // Update UI directly instead of full re-render
    const btn = document.getElementById('keygen-btn') as HTMLButtonElement;
    btn.disabled = true;
    btn.innerHTML = '<div class="loading-spinner loading-spinner--sm loading-spinner--inline"></div> Generating keys…';
    document.getElementById('keygen-progress')!.classList.remove('u-hidden');

    const finalDeviceName = deviceName.trim() || guessDeviceName();

    try {
      // Step 1: Generate keys
      setProgress(15, 'Generating post-quantum key pairs…');
      const bundle = await generateHybridKeyBundle(selectedKem, selectedDsa, selectedCurve);
      setProgress(50, 'Formatting keys for upload…');

      // Step 2: Format for upload
      const { publicIdentityKey, publicSignKey } = formatPublicKeysForUpload(bundle);
      setProgress(60, 'Uploading public keys…');

      // Step 3: Upload to delivery service
      const session = await db.getSession();
      if (!session) throw new Error('No session found');

      const uploadResult = await uploadAsymmetricKeys(session.token, {
        deviceName: finalDeviceName,
        publicIdentityKey,
        publicSignKey,
      });
      setProgress(75, 'Encrypting and storing private keys…');

      // Step 4: Store keys in IndexedDB
      const password = sessionStorage.getItem('_chatapp_pw') || '';
      await storeKeyBundle(bundle, password, db);
      setProgress(90, 'Saving device info…');

      // Step 5: Store device info
      await db.setDevice({
        deviceId: uploadResult.deviceId,
        deviceName: finalDeviceName,
        kemLevel: selectedKem,
        dsaLevel: selectedDsa,
        curve: selectedCurve,
      });
      setProgress(100, 'Done!');

      showToast('Device set up successfully!', 'success');

      // Navigate to chat
      setTimeout(() => router.navigate('chat'), 500);
    } catch (err: any) {
      generating = false;
      btn.disabled = false;
      btn.innerHTML = '🔐 Generate Keys';
      document.getElementById('keygen-progress')!.classList.add('u-hidden');
      showToast(err?.message || 'Key generation failed', 'error');
    }
  }

  render();
}
