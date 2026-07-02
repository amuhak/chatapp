/**
 * Hash-based SPA Router
 *
 * Provides navigation between views using window.location.hash.
 * Supports route guards, animated transitions, and navigation listeners.
 */

export type RenderFn = (container: HTMLElement) => void | Promise<void>;
export type GuardFn = (from: string, to: string) => boolean | Promise<boolean>;
export type NavigateCallback = (route: string, previous: string) => void;

interface RouteEntry {
  render: RenderFn;
  guard?: GuardFn;
}

export class Router {
  private routes = new Map<string, RouteEntry>();
  private listeners: NavigateCallback[] = [];
  private currentRoute = '';
  private container: HTMLElement | null = null;
  private defaultRoute = '';
  private fallbackRoute = '';
  private transitioning = false;

  /**
   * Register a route.
   * @param hash - The hash path (without '#'), e.g. 'login', 'chat'
   * @param render - Function called with the #app container to render the view
   * @param guard - Optional guard that must return true for navigation to proceed
   */
  register(hash: string, render: RenderFn, guard?: GuardFn): this {
    this.routes.set(hash, { render, guard });
    return this;
  }

  /**
   * Set the default route when hash is empty.
   */
  setDefault(hash: string): this {
    this.defaultRoute = hash;
    return this;
  }

  /**
   * Set a fallback route for unrecognized hashes.
   */
  setFallback(hash: string): this {
    this.fallbackRoute = hash;
    return this;
  }

  /**
   * Listen for route changes.
   */
  onNavigate(callback: NavigateCallback): () => void {
    this.listeners.push(callback);
    return () => {
      const idx = this.listeners.indexOf(callback);
      if (idx !== -1) this.listeners.splice(idx, 1);
    };
  }

  /**
   * Get the current active route hash (without '#').
   */
  getCurrentRoute(): string {
    return this.currentRoute;
  }

  /**
   * Navigate to a route.
   * Updates the hash and triggers rendering with an animated transition.
   */
  async navigate(hash: string): Promise<void> {
    if (this.transitioning) return;

    const route = this.routes.get(hash);
    if (!route) {
      if (this.fallbackRoute && this.routes.has(this.fallbackRoute)) {
        await this.navigate(this.fallbackRoute);
      }
      return;
    }

    // Run guard
    if (route.guard) {
      const allowed = await route.guard(this.currentRoute, hash);
      if (!allowed) return;
    }

    const previous = this.currentRoute;

    // Update hash without re-triggering hashchange handler
    // (we handle rendering here directly)
    if (this.getHashRoute() !== hash) {
      window.history.replaceState(null, '', `#${hash}`);
    }

    await this.renderRoute(hash, route.render, previous);
  }

  /**
   * Start the router: listen for hash changes and render the initial route.
   * Must be called after all routes are registered.
   */
  start(): void {
    this.container = document.getElementById('app');
    if (!this.container) {
      throw new Error('Router: #app container not found in DOM');
    }

    window.addEventListener('hashchange', () => {
      void this.handleHashChange();
    });

    void this.handleHashChange();
  }

  // ── Internal ──────────────────────────────────────────────

  private getHashRoute(): string {
    const hash = window.location.hash.replace(/^#\/?/, '');
    return hash || this.defaultRoute;
  }

  private async handleHashChange(): Promise<void> {
    const hash = this.getHashRoute();
    if (hash === this.currentRoute) return;
    await this.navigate(hash);
  }

  private async renderRoute(
    hash: string,
    render: RenderFn,
    previous: string,
  ): Promise<void> {
    if (!this.container) return;
    this.transitioning = true;

    try {
      // Animate out current content
      if (this.container.children.length > 0) {
        await this.animateOut(this.container);
      }

      // Clear and render new content
      this.container.innerHTML = '';
      await render(this.container);

      // Animate in new content
      this.animateIn(this.container);

      // Update state
      this.currentRoute = hash;

      // Notify listeners
      for (const listener of this.listeners) {
        try {
          listener(hash, previous);
        } catch {
          // Don't let a bad listener break navigation
        }
      }
    } finally {
      this.transitioning = false;
    }
  }

  private animateOut(container: HTMLElement): Promise<void> {
    return new Promise((resolve) => {
      const firstChild = container.firstElementChild as HTMLElement | null;
      if (!firstChild) {
        resolve();
        return;
      }

      firstChild.classList.add('route-exit');

      const onEnd = () => {
        firstChild.removeEventListener('animationend', onEnd);
        resolve();
      };

      firstChild.addEventListener('animationend', onEnd);

      // Safety timeout in case animationend doesn't fire
      setTimeout(resolve, 200);
    });
  }

  private animateIn(container: HTMLElement): void {
    const firstChild = container.firstElementChild as HTMLElement | null;
    if (firstChild) {
      firstChild.classList.add('route-enter');
    }
  }
}

// ── Singleton ─────────────────────────────────────────────────
let routerInstance: Router | null = null;

/**
 * Get or create the singleton router instance.
 */
export function getRouter(): Router {
  if (!routerInstance) {
    routerInstance = new Router();
  }
  return routerInstance;
}

/**
 * Convenience: navigate to a route.
 */
export function navigate(hash: string): Promise<void> {
  return getRouter().navigate(hash);
}

/**
 * Convenience: get the current route.
 */
export function getCurrentRoute(): string {
  return getRouter().getCurrentRoute();
}
