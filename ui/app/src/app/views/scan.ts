import { Component, computed, inject } from '@angular/core';
import { fmtBytes, fmtDuration } from '../core/fmt';
import { ScanStep } from '../core/models';
import { ScanService } from '../core/scan';
import { Store } from '../core/store';
import { Icon } from '../shared/icon';

const RING = 2 * Math.PI * 52;

@Component({
  selector: 'tl-scan',
  host: { class: 'fill' },
  imports: [Icon],
  template: `
    <div class="page">
      <header class="page-head">
        <div>
          <h1>{{ scan.phase() === 'idle' ? 'New scan' : 'Scan in progress' }}</h1>
          <p class="sub">
            {{ scan.phase() === 'idle'
              ? 'A read-only snapshot: what is running, what it talks to, what starts automatically, and the history Windows keeps.'
              : 'Collection is read-only. Nothing is changed or sent anywhere.' }}
          </p>
        </div>
      </header>

      @if (scan.phase() === 'idle') {
        <div class="modes" role="radiogroup" aria-label="Scan type">
          <label class="mode">
            <input type="radio" name="mode" value="full" [checked]="scan.mode() === 'full'" (change)="scan.mode.set('full')" />
            <span class="t">Full scan <span class="badge ok">Recommended</span></span>
            <span class="d">Includes event logs, Prefetch, registry hives and network-usage history (SRUM): the evidence that shows what ran and when. Windows will ask for administrator permission.</span>
          </label>
          <label class="mode">
            <input type="radio" name="mode" value="quick" [checked]="scan.mode() === 'quick'" (change)="scan.mode.set('quick')" />
            <span class="t">Quick scan</span>
            <span class="d">No permission prompt. Skips the five history steps that need administrator rights, so findings about the past will be limited.</span>
          </label>
        </div>

        <section class="card">
          <div class="card-body stack">
            <label for="root" class="label">Save scans in</label>
            <div class="row">
              <input id="root" class="input grow mono" [value]="store.root()" (input)="store.root.set($any($event.target).value)" />
              <button class="btn primary" (click)="scan.start()"><tl-icon name="play" [size]="14" /> Start {{ scan.mode() === 'full' ? 'full' : 'quick' }} scan</button>
            </div>
            <p class="faint">Usually 2 to 5 minutes. Passwords and cookies are never read. The scan folder contains details about this computer, so keep it somewhere you trust.</p>
          </div>
        </section>
      } @else {
        <section class="card progress">
          <svg class="ring" viewBox="0 0 120 120" role="img" [attr.aria-label]="pctText() + ' complete'">
            <circle cx="60" cy="60" r="52" class="ring-bg"></circle>
            <circle cx="60" cy="60" r="52" class="ring-fg" [class.fail]="scan.phase() === 'failed'" [attr.stroke-dasharray]="ring" [attr.stroke-dashoffset]="ring * (1 - pct())"></circle>
            <text x="60" y="60" text-anchor="middle" dominant-baseline="central" class="ring-text">{{ pctText() }}</text>
          </svg>
          <div class="grow stack" style="gap: var(--s1)">
            <h2 style="font-size: var(--fs-xl)">{{ headline() }}</h2>
            <p class="muted">{{ subline() }}</p>
            <div class="row" style="margin-top: var(--s3); flex-wrap: wrap">
              @if (scan.phase() === 'running') {
                <button class="btn" (click)="scan.cancel()" [disabled]="cancelling()"><tl-icon name="stop" [size]="14" /> {{ cancelling() ? 'Stopping after this step…' : 'Cancel scan' }}</button>
              }
              @if (scan.phase() === 'ready') {
                <button class="btn primary" (click)="scan.openResults()">Open results</button>
                <span class="muted">{{ scan.result()?.findings }} findings · {{ scan.result()?.events }} timeline events · {{ scan.result()?.items }} inventory items</span>
              }
              @if (scan.phase() === 'failed') {
                <button class="btn primary" (click)="scan.reset()">Back</button>
                @if (scan.mode() === 'full') { <button class="btn" (click)="quickInstead()">Run a quick scan instead</button> }
              }
            </div>
          </div>
        </section>

        @if (scan.phase() === 'failed') { <div class="callout error" role="alert">{{ scan.error() }}</div> }

        <div class="stats">
          <div class="stat"><span class="k">Evidence collected</span><span class="v">{{ bytes() }}</span></div>
          <div class="stat"><span class="k">Files written</span><span class="v">{{ scan.status()?.files ?? 0 }}</span></div>
          <div class="stat"><span class="k">Steps finished</span><span class="v">{{ finished() }}<span class="faint" style="font-size: var(--fs-xl)"> / {{ steps().length }}</span></span></div>
          <div class="stat"><span class="k"><span class="dot" [attr.data-sev]="gaps() ? 2 : 0"></span>Skipped or failed</span><span class="v" [class.zero]="!gaps()">{{ gaps() }}</span></div>
        </div>

        <div class="grid-2 fill-grid">
          <section class="card fill-card">
            <div class="card-head"><h2>Collection steps</h2></div>
            <div class="card-body pane" tabindex="0" role="region" aria-label="Collection steps">
              @for (g of groups(); track g.name) {
                <div class="grp">
                  <div class="label grp-name">{{ g.name }}</div>
                  @for (s of g.steps; track s.id) {
                    <div class="step" [attr.data-state]="s.state">
                      <span class="ico" aria-hidden="true">{{ icon(s) }}</span>
                      <span class="clip" style="white-space: normal">
                        {{ s.label }}
                        @if (s.admin) { <span class="badge" style="margin-left: 6px" title="Needs administrator rights">admin</span> }
                        @if (s.note) { <span class="note"> · {{ s.note }}</span> }
                      </span>
                      <span class="mono faint num">{{ dur(s) }}</span>
                      <span class="sr-only">{{ s.state }}</span>
                    </div>
                  }
                </div>
              }
            </div>
          </section>

          <div class="fill-col">
            <section class="card">
              <div class="card-head"><h2>Evidence collected over time</h2></div>
              <div class="card-body">
                @if (spark(); as sp) {
                  <svg class="spark" viewBox="0 0 300 70" preserveAspectRatio="none" role="img" aria-label="Evidence size growing over time">
                    <path [attr.d]="sp.area" class="spark-area"></path>
                    <path [attr.d]="sp.line" class="spark-line"></path>
                  </svg>
                  <div class="axis"><span>0 s</span><span>{{ elapsed() }}</span></div>
                } @else { <div class="faint">Waiting for the first data…</div> }
              </div>
            </section>
            <section class="card fill-card">
              <div class="card-head"><h2>Activity</h2></div>
              <div class="card-body pane" tabindex="0" role="region" aria-label="Scan activity">
                <div class="feed" aria-live="polite">
                  @for (l of tail(); track $index) { <div [class.warn]="l.includes(' FAIL') || l.includes(' SKIP')">{{ l }}</div> }
                  @empty { <div class="faint">Starting…</div> }
                </div>
              </div>
            </section>
          </div>
        </div>
      }
    </div>
  `,
})
export class ScanView {
  scan = inject(ScanService);
  store = inject(Store);
  ring = RING;

  steps = this.scan.steps;
  finished = this.scan.finished;
  gaps = computed(() => this.steps().filter((s) => ['failed', 'skipped', 'cancelled'].includes(s.state)).length);
  cancelling = computed(() => this.scan.status()?.state === 'collecting' && this.steps().some((s) => s.state === 'cancelled'));

  pct = this.scan.fraction;
  pctText = computed(() => `${Math.round(this.pct() * 100)}%`);

  groups = computed(() => {
    const order: string[] = [];
    const by = new Map<string, ScanStep[]>();
    for (const s of this.steps()) {
      if (!by.has(s.group)) { by.set(s.group, []); order.push(s.group); }
      by.get(s.group)!.push(s);
    }
    return order.map((name) => ({ name, steps: by.get(name)! }));
  });

  bytes = computed(() => fmtBytes(this.scan.status()?.bytes ?? 0));

  /** Newest line first, so the latest activity is always visible without scrolling. */
  tail = computed(() => [...(this.scan.status()?.tail ?? [])].reverse());

  elapsed = computed(() => {
    const st = this.scan.status();
    const p = st?.progress;
    if (!st || !p) return '';
    return fmtDuration((p.endedMs ?? st.nowMs) - p.startedMs);
  });

  headline = computed(() => {
    switch (this.scan.phase()) {
      case 'ready': return this.scan.status()?.state === 'cancelled' ? 'Scan stopped early. Partial results are ready.' : 'Scan complete';
      case 'failed': return 'The scan did not finish';
      case 'analyzing': return 'Analyzing the evidence…';
      default: {
        const st = this.scan.status();
        if (!st || st.state === 'starting') return this.scan.mode() === 'full' ? 'Waiting for administrator approval…' : 'Starting…';
        if (st.state === 'sealing') return 'Sealing the evidence…';
        const cur = this.steps().find((s) => s.state === 'running');
        return cur ? cur.label : 'Collecting…';
      }
    }
  });

  subline = computed(() => {
    const el = this.elapsed();
    switch (this.scan.phase()) {
      case 'analyzing': return `Reading ${this.scan.status()?.files ?? 0} files and building the timeline. ${el}`;
      case 'ready': return `Took ${el}. ${this.gaps() ? this.gaps() + ' step(s) were skipped; see the list below.' : 'Every step completed.'}`;
      case 'failed': return 'Nothing was changed on your computer.';
      default: {
        const st = this.scan.status();
        if (st?.state === 'sealing') return 'Computing a SHA-256 fingerprint of every file so later changes can be detected.';
        return el ? `Elapsed ${el}.` : 'Approve the Windows prompt to continue.';
      }
    }
  });

  spark = computed(() => {
    const s = this.scan.series();
    if (s.length < 2) return null;
    const t0 = s[0].t;
    const span = Math.max(1, s[s.length - 1].t - t0);
    const max = Math.max(1, ...s.map((p) => p.bytes));
    const pts = s.map((p) => [((p.t - t0) / span) * 300, 66 - (p.bytes / max) * 60] as const);
    const line = pts.map(([x, y], i) => `${i ? 'L' : 'M'}${x.toFixed(1)} ${y.toFixed(1)}`).join(' ');
    return { line, area: `${line} L300 70 L0 70 Z` };
  });

  icon(s: ScanStep) {
    return { pending: '○', running: '◌', done: '✓', failed: '✕', skipped: '–', cancelled: '⊘' }[s.state];
  }

  dur(s: ScanStep) {
    if (s.state === 'running' && s.startedMs) return fmtDuration((this.scan.status()?.nowMs ?? s.startedMs) - s.startedMs);
    return s.startedMs && s.endedMs ? fmtDuration(s.endedMs - s.startedMs) : '';
  }

  quickInstead() {
    this.scan.reset();
    this.scan.mode.set('quick');
    void this.scan.start();
  }
}
