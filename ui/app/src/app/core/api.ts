import { Injectable } from '@angular/core';

declare global {
  interface Window {
    __TAURI__?: { core: { invoke: (cmd: string, args?: unknown) => Promise<unknown> } };
  }
}

/** Calls the Rust engine. In the desktop app this is a Tauri command; in a plain browser (development only) it goes to `tl dev-serve`. */
@Injectable({ providedIn: 'root' })
export class Api {
  readonly desktop = typeof window !== 'undefined' && !!window.__TAURI__;

  /** Desktop app only: relaunch with administrator rights (shows the Windows UAC prompt). Rejects if declined. */
  async restartAsAdmin(): Promise<void> {
    await window.__TAURI__!.core.invoke('restart_as_admin');
  }

  async call<T>(cmd: string, args: Record<string, unknown> = {}): Promise<T> {
    if (window.__TAURI__) {
      return (await window.__TAURI__.core.invoke('tl', { cmd, args })) as T;
    }
    const res = await fetch('http://127.0.0.1:7878/', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ cmd, args }),
    });
    const body = (await res.json()) as { ok?: T; error?: string };
    if (body.error) throw new Error(body.error);
    return body.ok as T;
  }
}
