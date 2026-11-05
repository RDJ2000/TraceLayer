import { Component, computed, inject } from '@angular/core';
import { KIND_LABEL, SEVERITIES, catLabel, fmtDate, fmtShort, fmtSpan, friendlyGap, localizeText, sourceLabel } from '../core/fmt';
import { Store } from '../core/store';

@Component({
  selector: 'tl-overview',
  template: `
    @if (ov(); as o) {
      <div class="page">
        <header class="page-head">
          <div>
            <h1>Overview</h1>
            <p class="sub">{{ o.meta['host'] }} · collected {{ collected() }} · evidence spans {{ span() }}</p>
          </div>
          <div class="page-actions">
            @if (o.meta['elevated'] === 'true') {
              <span class="badge ok">Collected as administrator</span>
            } @else {
              <span class="badge warn" title="Event logs, Prefetch, registry hives and SRUM could not be collected">Collected without admin: history is incomplete</span>
            }
          </div>
        </header>

        <div class="stats">
          @for (s of [3, 2, 1, 0]; track s) {
            <button class="stat" (click)="store.go('/case/findings')">
              <span class="k"><span class="dot" [attr.data-sev]="s"></span>{{ sev(s) }}</span>
              <span class="v" [class.zero]="countSev(s) === 0">{{ countSev(s) }}</span>
            </button>
          }
        </div>

        <section class="card">
          <div class="card-head">
            <h2>What this case can speak for</h2>
            <span class="hint">Time range each source covers</span>
          </div>
          <div class="card-body cov-list">
            @for (c of cov(); track c.name) {
              <div class="cov" [class.est]="c.weak">
                <div class="clip" [title]="c.name + ' · ' + c.basis">{{ c.label }}</div>
                <div class="lane"><div class="seg-bar" [style.left.%]="c.left" [style.width.%]="c.width"></div></div>
                <div class="range">{{ c.range }}</div>
              </div>
            } @empty {
              <div class="empty" style="padding: var(--s5) 0">No event logs were collected, so there is no history to examine. A full scan (as administrator) collects them.</div>
            }
            @if (cov().length) {
              <p class="faint" style="margin-top: var(--s3)">
                Anything outside a bar cannot be examined.{{ cov().some(x => x.weak) ? ' Dashed bars are estimates from sampled events, not exact log coverage.' : '' }}
              </p>
            }
          </div>
        </section>

        <div class="grid-2">
          <section class="card">
            <div class="card-head"><h2>Findings to review</h2><button class="btn ghost sm" style="margin-left: auto" (click)="store.go('/case/findings')">View all</button></div>
            <div class="list capped" tabindex="0" role="region" aria-label="Findings to review">
              @for (f of top(); track f.id) {
                <button class="item" style="align-items: flex-start" (click)="store.showFinding(f.id)">
                  <span class="badge" [attr.data-sev]="f.severity" style="margin-top: 2px">{{ sev(f.severity) }}</span>
                  <span class="grow">
                    <span class="row" style="gap: var(--s2)"><b>{{ f.kind }}</b><span class="badge" [attr.data-prov]="f.provenance">{{ f.provenance }}</span></span>
                    <span class="muted" style="display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden">{{ loc(f.summary) }}</span>
                  </span>
                </button>
              } @empty { <div class="empty">No findings above informational level.</div> }
            </div>
          </section>

          <section class="card">
            <div class="card-head"><h2>What we cannot see</h2></div>
            <div class="list capped" tabindex="0" role="region" aria-label="What we cannot see">
              @for (f of missing(); track f.id) {
                <button class="item" style="align-items: flex-start" (click)="store.showFinding(f.id)">
                  <span class="badge" data-prov="Missing" style="margin-top: 2px">Missing</span>
                  <span class="grow muted">{{ loc(f.summary) }}</span>
                </button>
              }
              @for (g of o.gaps; track g.text) {
                <div class="item muted" [title]="g.text" style="align-items: flex-start"><span class="faint">•</span><span class="grow">{{ gap(g.text) }}</span></div>
              }
            </div>
          </section>
        </div>

        <div class="grid-2">
          <section class="card">
            <div class="card-head"><h2>Activity by category</h2><button class="btn ghost sm" style="margin-left: auto" (click)="store.go('/case/timeline')">View all{{ moreCats() ? ' (' + (o.categories.length) + ')' : '' }}</button></div>
            <div class="card-body bars">
              @for (c of topCats(); track c.category) {
                <button class="bar" (click)="store.showTimeline({ categories: [c.category] })">
                  <span>{{ cat(c.category) }}</span>
                  <span class="track"><span class="fill" [style.width.%]="(100 * c.n) / maxCat()"></span></span>
                  <span class="n">{{ c.n }}</span>
                </button>
              }
            </div>
          </section>
          <section class="card">
            <div class="card-head"><h2>Inventory snapshot</h2><button class="btn ghost sm" style="margin-left: auto" (click)="store.go('/case/inventory')">View all{{ moreKinds() ? ' (' + (o.items.length) + ')' : '' }}</button></div>
            <div class="card-body bars">
              @for (i of topKinds(); track i.kind) {
                <button class="bar" (click)="openInv(i.kind)">
                  <span>{{ kind(i.kind) }}</span>
                  <span class="track"><span class="fill alt" [style.width.%]="(100 * i.n) / maxItem()"></span></span>
                  <span class="n">{{ i.n }}</span>
                </button>
              }
            </div>
          </section>
        </div>
      </div>
    }
  `,
})
export class Overview {
  loc = localizeText;
  store = inject(Store);
  ov = this.store.overview;

  span = computed(() => fmtSpan(this.ov()?.span.first ?? null, this.ov()?.span.last ?? null));
  collected = computed(() => {
    const ms = Date.parse(this.ov()?.meta['collected_utc'] ?? '');
    return Number.isFinite(ms) ? fmtShort(ms, this.store.tz()) : 'unknown';
  });
  top = computed(() => this.store.openFindings().filter((f) => f.severity >= 1).slice(0, 5));
  missing = computed(() => this.store.openFindings().filter((f) => f.provenance === 'Missing').slice(0, 4));
  /** The two bottom cards show the same number of rows, so they stay the same height; "View all" has the rest. */
  private static readonly TOP = 6;
  topCats = computed(() => (this.ov()?.categories ?? []).slice(0, Overview.TOP));
  topKinds = computed(() => (this.ov()?.items ?? []).slice(0, Overview.TOP));
  moreCats = computed(() => (this.ov()?.categories.length ?? 0) > Overview.TOP);
  moreKinds = computed(() => (this.ov()?.items.length ?? 0) > Overview.TOP);
  maxCat = computed(() => Math.max(1, ...(this.ov()?.categories.map((c) => c.n) ?? [1])));
  maxItem = computed(() => Math.max(1, ...(this.ov()?.items.map((c) => c.n) ?? [1])));

  private axis = computed(() => {
    const src = this.ov()?.sources ?? [];
    const a = Math.min(...src.map((s) => s.first_ts ?? Infinity));
    const b = Math.max(...src.map((s) => s.last_ts ?? -Infinity));
    return Number.isFinite(a) && Number.isFinite(b) && b > a ? { a, b } : { a: 0, b: 1 };
  });

  cov = computed(() => {
    const { a, b } = this.axis();
    const tz = this.store.tz();
    return (this.ov()?.sources ?? [])
      .filter((s) => s.first_ts != null && s.last_ts != null)
      .map((s) => ({
        name: s.name,
        label: sourceLabel(s.name),
        basis: s.basis,
        weak: s.basis.startsWith('lower bound'),
        left: (100 * (s.first_ts! - a)) / (b - a),
        width: Math.max(1.2, (100 * (s.last_ts! - s.first_ts!)) / (b - a)),
        range: `${fmtDate(s.first_ts, tz)} → ${fmtDate(s.last_ts, tz)}`,
      }));
  });

  countSev(s: number) {
    return this.store.openFindings().filter((f) => f.severity === s).length;
  }
  sev(n: number) {
    return SEVERITIES[n];
  }
  cat(c: string) {
    return catLabel(c);
  }
  kind(k: string) {
    return KIND_LABEL[k] ?? k;
  }
  gap(t: string) {
    return friendlyGap(t);
  }
  openInv(kind: string) {
    this.store.inventoryKind.set(kind);
    this.store.go('/case/inventory');
  }
}
