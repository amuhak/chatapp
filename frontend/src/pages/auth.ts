/**
 * Auth Page — Login / Signup
 *
 * Centered dark card with tab toggle between login and signup forms.
 * On success, stores session and navigates to keygen or chat.
 */

import { login, signup } from '../api/identity';
import { showToast } from '../components/toast';
import type { DB } from '../db/indexeddb';
import type { Router } from '../components/router';

const LOCK_SVG = `<svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>`;

export function renderAuthPage(container: HTMLElement, db: DB, router: Router): void {
  let isLogin = true;

  function render() {
    container.innerHTML = `
      <div class="auth-page">
        <div class="auth-card">
          <div class="auth-card__logo">
            <div class="auth-card__logo-icon">${LOCK_SVG}</div>
          </div>
          <h1 class="auth-card__title">ChatApp</h1>
          <p class="auth-card__subtitle">End-to-end encrypted messaging</p>

          <div class="auth-tabs" style="display:flex;gap:0;margin-bottom:var(--sp-6);border-bottom:1px solid var(--border);">
            <button id="tab-login" class="btn btn--ghost" style="flex:1;border-radius:0;border-bottom:2px solid ${isLogin ? 'var(--accent)' : 'transparent'};color:${isLogin ? 'var(--accent)' : 'var(--text-secondary)'};">Log in</button>
            <button id="tab-signup" class="btn btn--ghost" style="flex:1;border-radius:0;border-bottom:2px solid ${!isLogin ? 'var(--accent)' : 'transparent'};color:${!isLogin ? 'var(--accent)' : 'var(--text-secondary)'};">Sign up</button>
          </div>

          <form id="auth-form" class="auth-card__form">
            <div id="auth-error" class="auth-card__error u-hidden"></div>

            <div class="input-field">
              <label class="input-field__label" for="auth-username">Username</label>
              <input class="input-field__input" id="auth-username" type="text"
                     placeholder="Enter username" autocomplete="username" required />
            </div>

            <div class="input-field">
              <label class="input-field__label" for="auth-password">Password</label>
              <input class="input-field__input" id="auth-password" type="password"
                     placeholder="Enter password" autocomplete="${isLogin ? 'current-password' : 'new-password'}" required />
            </div>

            <button type="submit" id="auth-submit" class="btn btn--primary btn--lg btn--full">
              ${isLogin ? 'Log in' : 'Create account'}
            </button>
          </form>

          <div class="auth-card__footer">
            ${isLogin ? "Don't have an account?" : 'Already have an account?'}
            <a href="#" id="auth-toggle">${isLogin ? 'Sign up' : 'Log in'}</a>
          </div>
        </div>
      </div>
    `;

    // Bind events
    document.getElementById('tab-login')!.addEventListener('click', () => {
      isLogin = true;
      render();
    });
    document.getElementById('tab-signup')!.addEventListener('click', () => {
      isLogin = false;
      render();
    });
    document.getElementById('auth-toggle')!.addEventListener('click', (e) => {
      e.preventDefault();
      isLogin = !isLogin;
      render();
    });

    const form = document.getElementById('auth-form') as HTMLFormElement;
    form.addEventListener('submit', handleSubmit);
  }

  async function handleSubmit(e: Event) {
    e.preventDefault();

    const usernameInput = document.getElementById('auth-username') as HTMLInputElement;
    const passwordInput = document.getElementById('auth-password') as HTMLInputElement;
    const submitBtn = document.getElementById('auth-submit') as HTMLButtonElement;
    const errorDiv = document.getElementById('auth-error')!;

    const name = usernameInput.value.trim();
    const password = passwordInput.value;

    if (!name || !password) {
      showError(errorDiv, 'Please enter both username and password.');
      return;
    }

    submitBtn.disabled = true;
    submitBtn.innerHTML = `<div class="loading-spinner loading-spinner--sm loading-spinner--inline"></div> ${isLogin ? 'Logging in…' : 'Creating account…'}`;
    errorDiv.classList.add('u-hidden');

    try {
      if (isLogin) {
        const result = await login(name, password);
        await db.setSession({
          token: result.token,
          username: result.username,
          userUuid: result.userUuid,
        });
        // Store password temporarily for keygen PBKDF2
        sessionStorage.setItem('_chatapp_pw', password);
        showToast('Logged in successfully', 'success');
      } else {
        await signup(name, password);
        // Auto-login after signup
        const result = await login(name, password);
        await db.setSession({
          token: result.token,
          username: result.username,
          userUuid: result.userUuid,
        });
        sessionStorage.setItem('_chatapp_pw', password);
        showToast('Account created!', 'success');
      }

      // Check if device keys exist
      const device = await db.getDevice();
      if (device) {
        await router.navigate('chat');
      } else {
        await router.navigate('keygen');
      }
    } catch (err: any) {
      const message = err?.message || 'Something went wrong. Please try again.';
      showError(errorDiv, message);
      submitBtn.disabled = false;
      submitBtn.textContent = isLogin ? 'Log in' : 'Create account';
    }
  }

  function showError(el: HTMLElement, msg: string) {
    el.textContent = msg;
    el.classList.remove('u-hidden');
  }

  render();
}
