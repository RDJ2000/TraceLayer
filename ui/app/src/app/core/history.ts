/**
 * Which in-app history entries exist before/after the current one.
 * Uses the browser Navigation API (Chromium/WebView2). Entries from another origin are ignored, so Back can
 * never leave the app. Where the API is missing this reports false and callers fall back to the screen hierarchy.
 */
interface NavEntry {
  url: string | null;
  index: number;
}
interface NavApi extends EventTarget {
  currentEntry: NavEntry | null;
  entries(): NavEntry[];
}

const api = (): NavApi | undefined => (window as unknown as { navigation?: NavApi }).navigation;

export function canGo(direction: -1 | 1): boolean {
  const nav = api();
  const here = nav?.currentEntry;
  if (!nav || !here) return false;
  const target = nav.entries()[here.index + direction];
  if (!target?.url) return false;
  try {
    return new URL(target.url).origin === location.origin;
  } catch {
    return false;
  }
}

/** The "#/route?query" part of the previous same-origin history entry, or null. */
export function previousHash(): string | null {
  const nav = api();
  const here = nav?.currentEntry;
  const prev = here ? nav!.entries()[here.index - 1] : undefined;
  if (!prev?.url) return null;
  try {
    const u = new URL(prev.url);
    return u.origin === location.origin ? u.hash : null;
  } catch {
    return null;
  }
}

/** Calls `fn` whenever the current history entry changes (including Back/Forward from the window). */
export function onHistoryChange(fn: () => void): void {
  api()?.addEventListener('currententrychange', fn);
}
