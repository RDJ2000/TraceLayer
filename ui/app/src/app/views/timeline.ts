import { Component, computed, effect, inject, signal, untracked } from '@angular/core';
import { Api } from '../core/api';
import { SEVERITIES, catLabel, fmtDay, fmtShort, fmtTime } from '../core/fmt';
import { EventRow, Hist, TimelinePage, TimelinePreset } from '../core/models';
import { Store } from '../core/store';
import { Icon } from '../shared/icon';

const PAGE = 200;

@Component({
  selector: 'tl-timeline',
  host: { class: 'fill' },
  imports: [Icon],
  template: `
    <div class="page" style="max-width: none">
      <header class="page-head">
        <div>
          <h1>Timeline</h1>
          <p class="sub">{{ total() }} events{{ range() ? ' in the selected range' : '' }}. Routine background activity is hidden unless you show it.</p>
        </div>
      </header>

      <div class="toolbar">
        <div class="field grow" style="max-width: 460px">
          <tl-icon name="search" [size]="16" />
          <input class="input" placeholder="Search service, path, user, address…" aria-label="Search events" [value]="textInput()" (input)="onText($any($event.target).value)" />
        </div>
        <select class="input" aria-label="Minimum severity" [value]="minSev()" (change)="minSev.set(+$any($event.target).value)">
          <option value="0">All severities</option><option value="1">Low and above</option>
          <option value="2">Medium and above</option><option value="3">High only</option>
        </select>
        <label class="check"><input type="checkbox" [checked]="noise()" (change)="noise.set($any($event.target).checked)" /> Show routine activity</label>
        <div class="seg" role="group" aria-label="Sort order" style="margin-left: auto">
          <button [attr.aria-pressed]="order() === 'desc'" (click)="order.set('desc')">Newest first</button>
          <button [attr.aria-pressed]="order() === 'asc'" (click)="order.set('asc')">Oldest first</button>
        </div>
      </div>

      <div class="chips scrollx" role="group" aria-label="Filter by category">
        @for (c of categories(); track c.category) {
          <button class="chip" [attr.aria-pressed]="cats().includes(c.category)" (click)="toggleCat(c.category)">{{ cat(c.category) }}<span class="n">{{ c.n }}</span></button>
        }
        @if (cats().length) { <button class="chip" (click)="cats.set([])">Clear filters</button> }
      </div>

      <section class="card">
        <div class="card-head">
          <h2>Activity over time</h2>
          <span class="hint">{{ rangeText() }}</span>
          @if (range()) { <button class="btn sm" (click)="range.set(null)">Clear range</button> }
        </div>
        <div class="card-body hist" style="padding-bottom: var(--s4)">
          <svg #svg viewBox="0 0 1000 96" preserveAspectRatio="none" role="img" aria-label="Event density over time. Drag to select a time range."
               (pointerdown)="down($event, svg)" (pointermove)="move($event, svg)" (pointerup)="up()" (pointerleave)="up()">
            @for (b of bars(); track b.i) {
              <rect class="bar-rect" [attr.data-sev]="b.sev" [attr.x]="b.x" [attr.y]="96 - b.h" [attr.width]="b.w" [attr.height]="b.h" rx="1.5"></rect>
            }
            @if (selection(); as s) { <rect class="sel" [attr.x]="s.x" y="0" [attr.width]="s.w" height="96"></rect> }
          </svg>
          <div class="axis"><span>{{ short(hist()?.from) }}</span><span>{{ short(hist()?.to) }}</span></div>
        </div>
      </section>

      <section class="card fill-card">
        <div class="pane" tabindex="0" role="region" aria-label="Events" (scroll)="onScroll($event)">
          @for (d of days(); track d.label) {
            <div class="day">{{ d.label }}</div>
            @for (r of d.rows; track r.id) {
              <button class="ev" [attr.aria-current]="store.eventId() === r.id" (click)="store.openEvent(r.id)">
                <span class="mono faint num">{{ clock(r.ts) }}</span>
                <span class="cat" [attr.data-cat]="r.category">{{ cat(r.category) }}</span>
                <span class="clip" [title]="r.title">{{ r.title }}</span>
                @if (r.severity > 0) { <span class="badge" [attr.data-sev]="r.severity">{{ sev(r.severity) }}</span> } @else { <span></span> }
              </button>
            }
          } @empty {
            <div class="empty">{{ loading() ? 'Loading…' : 'No events match these filters.' }}</div>
          }
          @if (rows().length < total()) {
            <div style="padding: var(--s4); text-align: center">
              <button class="btn" (click)="more()">Load more ({{ rows().length }} of {{ total() }})</button>
            </div>
          }
        </div>
      </section>
    </div>
  `,
})
export class Timeline {
  store = inject(Store);
  private api = inject(Api);

  textInput = signal('');
  text = signal('');
  cats = signal<string[]>([]);
  minSev = signal(0);
  noise = signal(false);
  order = signal<'asc' | 'desc'>('desc');
  range = signal<{ from: number; to: number } | null>(null);

  rows = signal<EventRow[]>([]);
  total = signal(0);
  hist = signal<Hist | null>(null);
  loading = signal(false);
  drag = signal<{ a: number; b: number } | null>(null);

  categories = computed(() => this.store.overview()?.categories ?? []);

  days = computed(() => {
    const tz = this.store.tz();
    const out: { label: string; rows: EventRow[] }[] = [];
    for (const r of this.rows()) {
      const label = fmtDay(r.ts, tz);
      const last = out[out.length - 1];
      if (last && last.label === label) last.rows.push(r);
      else out.push({ label, rows: [r] });
    }
    return out;
  });

  bars = computed(() => {
    const h = this.hist();
    if (!h) return [];
    const n = Math.max(1, Math.ceil((h.to - h.from) / h.bucketMs));
    const max = Math.max(1, ...h.buckets.map((b) => b.count));
    return h.buckets
      .filter((b) => b.i >= 0 && b.i <= n)
      .map((b) => ({ i: b.i, x: (b.i / (n + 1)) * 1000, w: Math.max(2, 1000 / (n + 1) - 1.5), h: 6 + (84 * Math.log(1 + b.count)) / Math.log(1 + max), sev: b.severity }));
  });

  selection = computed(() => {
    const h = this.hist();
    const d = this.drag();
    let a: number | null = null;
    let b: number | null = null;
    if (d) { a = Math.min(d.a, d.b); b = Math.max(d.a, d.b); }
    else if (h && this.range()) {
      const r = this.range()!;
      a = (r.from - h.from) / (h.to - h.from);
      b = (r.to - h.from) / (h.to - h.from);
    }
    if (a == null || b == null) return null;
    a = Math.max(0, a); b = Math.min(1, b);
    return { x: a * 1000, w: Math.max(2, (b - a) * 1000) };
  });

  rangeText = computed(() => {
    const r = this.range();
    return r ? `${this.short(r.from)} → ${this.short(r.to)}` : 'Drag across the chart to focus on a time range';
  });

  private seq = 0;
  private timer: ReturnType<typeof setTimeout> | undefined;

  constructor() {
    effect(() => {
      const p = this.store.preset();
      if (p) untracked(() => { this.applyPreset(p); this.store.preset.set(null); });
    });
    effect(() => {
      const db = this.store.db();
      this.text(); this.cats(); this.minSev(); this.noise(); this.order(); this.range();
      if (db) untracked(() => void this.reload(0));
    });
  }

  private applyPreset(p: TimelinePreset) {
    this.textInput.set(p.text ?? '');
    this.text.set(p.text ?? '');
    this.cats.set(p.categories ?? []);
    this.minSev.set(p.minSeverity ?? 0);
    this.noise.set(p.includeNoise ?? false);
    this.range.set(p.from != null && p.to != null ? { from: p.from, to: p.to } : null);
  }

  private params() {
    const r = this.range();
    return { text: this.text(), categories: this.cats(), minSeverity: this.minSev(), includeNoise: this.noise(), order: this.order(), from: r?.from, to: r?.to };
  }

  async reload(offset: number) {
    const db = this.store.db();
    if (!db) return;
    const id = ++this.seq;
    this.loading.set(true);
    try {
      const p = this.params();
      const page = await this.api.call<TimelinePage>('timeline', { db, ...p, limit: PAGE, offset });
      if (id !== this.seq) return;
      this.rows.set(offset === 0 ? page.rows : [...this.rows(), ...page.rows]);
      this.total.set(page.total);
      if (offset === 0) {
        const { from, to, ...rest } = p;
        void from; void to;
        const h = await this.api.call<Hist>('histogram', { db, ...rest, buckets: 120 });
        if (id === this.seq) this.hist.set(h);
      }
    } catch (e) {
      this.store.error.set(String(e instanceof Error ? e.message : e));
    } finally {
      if (id === this.seq) this.loading.set(false);
    }
  }

  more() {
    void this.reload(this.rows().length);
  }

  /** Infinite scroll: fetch the next page when the reader is near the bottom of the list. */
  onScroll(e: Event) {
    const el = e.target as HTMLElement;
    if (!this.loading() && this.rows().length < this.total() && el.scrollHeight - el.scrollTop - el.clientHeight < 240) this.more();
  }

  onText(v: string) {
    this.textInput.set(v);
    clearTimeout(this.timer);
    this.timer = setTimeout(() => this.text.set(v.trim()), 250);
  }

  toggleCat(c: string) {
    this.cats.update((a) => (a.includes(c) ? a.filter((x) => x !== c) : [...a, c]));
  }

  private frac(e: PointerEvent, svg: Element) {
    const r = svg.getBoundingClientRect();
    return Math.min(1, Math.max(0, (e.clientX - r.left) / r.width));
  }
  down(e: PointerEvent, svg: Element) {
    const x = this.frac(e, svg);
    this.drag.set({ a: x, b: x });
  }
  move(e: PointerEvent, svg: Element) {
    const d = this.drag();
    if (d) this.drag.set({ a: d.a, b: this.frac(e, svg) });
  }
  up() {
    const d = this.drag();
    const h = this.hist();
    this.drag.set(null);
    if (!d || !h || Math.abs(d.b - d.a) < 0.01) return;
    const span = h.to - h.from;
    this.range.set({ from: Math.round(h.from + Math.min(d.a, d.b) * span), to: Math.round(h.from + Math.max(d.a, d.b) * span) });
  }

  clock(ms: number) {
    return fmtTime(ms, this.store.tz(), false);
  }
  short(ms: number | null | undefined) {
    return fmtShort(ms ?? null, this.store.tz());
  }
  cat(c: string) {
    return catLabel(c);
  }
  sev(n: number) {
    return SEVERITIES[n];
  }
}
