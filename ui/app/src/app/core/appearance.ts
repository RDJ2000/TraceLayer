import { Injectable, computed, effect, signal } from '@angular/core';
import { lsGet, lsSet } from './fmt';

export type ThemeMode = 'system' | 'light' | 'dark';
const KEY = 'tl.appearance';
const ORDER: ThemeMode[] = ['system', 'light', 'dark'];

interface Saved {
  mode: ThemeMode;
}

function load(): Saved {
  try {
    const s = JSON.parse(lsGet(KEY, '{}')) as Partial<Saved>;
    return { mode: s.mode === 'light' || s.mode === 'dark' ? s.mode : 'system' };
  } catch {
    return { mode: 'system' };
  }
}

/**
 * Theme (System / Light / Dark).
 * "System" follows the OS live. The theme-init.js script applies the saved choice before first paint;
 * this service keeps the document attributes in sync afterwards and saves the choice.
 */
@Injectable({ providedIn: 'root' })
export class Appearance {
  private saved = load();
  private osDark = signal(false);
  private first = true;
  private fadeTimer: ReturnType<typeof setTimeout> | undefined;

  mode = signal<ThemeMode>(this.saved.mode);
  effective = computed<'dark' | 'light'>(() => (this.mode() === 'system' ? (this.osDark() ? 'dark' : 'light') : (this.mode() as 'dark' | 'light')));

  constructor() {
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    this.osDark.set(mq.matches);
    mq.addEventListener('change', (e) => this.osDark.set(e.matches));

    effect(() => {
      const theme = this.effective();
      const root = document.documentElement;
      const changed = root.getAttribute('data-theme') !== theme;
      // Cross-fade surfaces and text, but never on first paint and never when the OS asks for reduced motion.
      if (changed && !this.first && !window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
        root.classList.add('theme-anim');
        clearTimeout(this.fadeTimer);
        this.fadeTimer = setTimeout(() => root.classList.remove('theme-anim'), 320);
      }
      root.setAttribute('data-theme', theme);
      this.first = false;
    });
    effect(() => lsSet(KEY, JSON.stringify({ mode: this.mode() } satisfies Saved)));
  }

  setMode(m: ThemeMode): void {
    this.mode.set(m);
  }

  /** Ctrl+Shift+L: System -> Light -> Dark -> System. */
  cycle(): void {
    this.mode.update((m) => ORDER[(ORDER.indexOf(m) + 1) % ORDER.length]);
  }
}
