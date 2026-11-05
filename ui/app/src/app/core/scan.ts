import { Injectable, computed, inject, signal } from '@angular/core';
import { Api } from './api';
import { ScanMode, ScanStatus } from './models';
import { Store } from './store';

export type ScanPhase = 'idle' | 'running' | 'analyzing' | 'ready' | 'failed';

export interface ScanResult {
  db: string;
  findings: number;
  events: number;
  items: number;
}

const POLL_MS = 700;
const MAX_SAMPLES = 900;

/** Owns one scan from start to results: starts it, polls live progress, then analyzes the finished case. */
@Injectable({ providedIn: 'root' })
export class ScanService {
  private api = inject(Api);
  private store = inject(Store);

  readonly mode = signal<ScanMode>('full');
  readonly phase = signal<ScanPhase>('idle');
  readonly status = signal<ScanStatus | null>(null);
  readonly series = signal<{ t: number; bytes: number }[]>([]);
  readonly result = signal<ScanResult | null>(null);
  readonly error = signal('');
  readonly caseDir = signal<string | null>(null);

  readonly steps = computed(() => this.status()?.progress?.steps ?? []);
  readonly finished = computed(() => this.steps().filter((s) => ['done', 'failed', 'skipped', 'cancelled'].includes(s.state)).length);
  /** True while a scan is running or being analyzed (used by the sidebar and the banner). */
  readonly active = computed(() => this.phase() === 'running' || this.phase() === 'analyzing');
  /** 0..1. The last 6% is held back for sealing and analysis so it never reads 100% while work remains. */
  readonly fraction = computed(() => {
    const p = this.phase();
    if (p === 'ready') return 1;
    const n = this.steps().length;
    if (!n) return 0;
    return p === 'analyzing' ? 0.97 : Math.min((this.finished() / n) * 0.94, 0.94);
  });

  private timer: ReturnType<typeof setInterval> | undefined;
  private polling = false;

  async start() {
    this.reset();
    this.phase.set('running');
    try {
      const r = await this.api.call<{ caseDir: string }>('scan_start', { root: this.store.root(), mode: this.mode() });
      this.caseDir.set(r.caseDir);
      this.timer = setInterval(() => void this.poll(), POLL_MS);
      void this.poll();
    } catch (e) {
      this.fail(e);
    }
  }

  async cancel() {
    const dir = this.caseDir();
    if (!dir) return;
    try {
      await this.api.call('scan_cancel', { caseDir: dir });
    } catch (e) {
      this.error.set(String(e instanceof Error ? e.message : e));
    }
  }

  /** Opens the analyzed case in the main views. */
  async openResults() {
    const r = this.result();
    const dir = this.caseDir();
    if (!r) return;
    const name = (dir ?? '').split(/[\\/]/).pop() ?? 'scan';
    await this.store.open(r.db, `${name}_analysis`);
    await this.store.loadAnalyses();
    this.reset();
  }

  reset() {
    this.stop();
    this.phase.set('idle');
    this.status.set(null);
    this.series.set([]);
    this.result.set(null);
    this.error.set('');
    this.caseDir.set(null);
  }

  private stop() {
    if (this.timer) clearInterval(this.timer);
    this.timer = undefined;
  }

  private fail(e: unknown) {
    this.stop();
    this.error.set(String(e instanceof Error ? e.message : e));
    this.phase.set('failed');
  }

  private async poll() {
    const dir = this.caseDir();
    if (!dir || this.polling) return;
    this.polling = true;
    try {
      const st = await this.api.call<ScanStatus>('scan_status', { caseDir: dir });
      this.status.set(st);
      this.series.update((s) => [...s.slice(-(MAX_SAMPLES - 1)), { t: st.nowMs, bytes: st.bytes }]);
      if (st.state === 'done' || st.state === 'cancelled') {
        this.stop();
        await this.analyze(dir);
      } else if (st.state === 'failed_to_start' || st.state === 'interrupted') {
        this.stop();
        this.error.set(st.error ?? (st.state === 'failed_to_start' ? 'The scan did not start.' : 'The scan stopped before it finished.'));
        this.phase.set('failed');
      }
    } catch (e) {
      this.fail(e);
    } finally {
      this.polling = false;
    }
  }

  private async analyze(dir: string) {
    this.phase.set('analyzing');
    try {
      const r = await this.api.call<ScanResult>('build_analysis', { caseDir: dir });
      this.result.set(r);
      this.phase.set('ready');
      await this.api.call('scan_forget', { caseDir: dir });
    } catch (e) {
      this.fail(e);
    }
  }
}
