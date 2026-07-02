/**
 * Toast notification system.
 * Appends toast elements to a fixed container at top-right.
 */

let container: HTMLElement | null = null;

function getContainer(): HTMLElement {
  if (!container || !document.body.contains(container)) {
    container = document.createElement('div');
    container.className = 'toast-container';
    document.body.appendChild(container);
  }
  return container;
}

const ICONS: Record<string, string> = {
  success: '✓',
  error: '✕',
  info: 'ℹ',
  warning: '⚠',
};

export function showToast(
  message: string,
  type: 'success' | 'error' | 'info' | 'warning' = 'info',
  duration = 3000,
): void {
  const c = getContainer();

  const toast = document.createElement('div');
  toast.className = `toast toast--${type}`;
  toast.innerHTML = `
    <span class="toast__icon">${ICONS[type]}</span>
    <span class="toast__message">${escapeHtml(message)}</span>
    <span class="toast__close">✕</span>
  `;

  const close = toast.querySelector('.toast__close')!;
  close.addEventListener('click', () => dismiss(toast));

  c.appendChild(toast);

  if (duration > 0) {
    setTimeout(() => dismiss(toast), duration);
  }
}

function dismiss(toast: HTMLElement): void {
  toast.classList.add('toast--closing');
  toast.addEventListener('animationend', () => {
    toast.remove();
  });
  // Safety fallback
  setTimeout(() => toast.remove(), 300);
}

function escapeHtml(text: string): string {
  const div = document.createElement('div');
  div.textContent = text;
  return div.innerHTML;
}
