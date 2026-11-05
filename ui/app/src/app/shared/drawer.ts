import { Component, HostListener, effect, inject, signal, untracked } from '@angular/core';
import { Api } from '../core/api';
import { SEVERITIES, catLabel, fmtTime, localizeText } from '../core/fmt';
import { EventDetail } from '../core/models';
import { Store } from '../core/store';

@Component({
  selector: 'tl-drawer',
  template: `
    @if (d(); as x) {
      <aside class="drawer" aria-label="Event details">
        <div class="head">
          <div class="grow stack" style="gap: var(--s2)">
            <span class="cat" [attr.data-cat]="x.event.category">{{ cat(x.event.category) }} · {{ x.event.action }}</span>
            <h2 style="font-size: var(--fs-xl); line-height: 1.3">{{ x.event.title }}</h2>
          </div>
          @if (x.event.severity > 0) { <span class="badge" [attr.data-sev]="x.event.severity">{{ sev(x.event.severity) }}</span> }
          <button class="btn ghost sm" (click)="store.closeEvent()" aria-label="Close details">Close</button>
        </div>

        <dl class="kv">
          <dt>Time</dt><dd class="num">{{ time(x.event.ts, 'local') }}</dd>
          <dt>Source</dt><dd>{{ x.event.source }}</dd>
          @if (x.event.entity) { <dt>Entity</dt><dd class="mono">{{ x.event.entity }}</dd> }
          <dt>Evidence</dt><dd class="mono">{{ x.event.ev_source }} <span class="faint">{{ x.event.ev_record }}</span></dd>
        </dl>

        @if (x.event.detail) { <div><h3 style="margin-bottom: var(--s2)">Record</h3><pre class="block">{{ x.event.detail }}</pre></div> }

        @if (x.findings.length) {
          <div>
            <h3 style="margin-bottom: var(--s2)">Cited by findings</h3>
            <div class="list" style="border: 1px solid var(--line); border-radius: var(--r-md); overflow: hidden">
              @for (f of x.findings; track f.id) {
                <button class="frow" [attr.data-sev]="f.severity" (click)="store.showFinding(f.id)">
                  <span class="t"><b class="grow">{{ f.kind }}</b><span class="badge" [attr.data-prov]="f.provenance">{{ f.provenance }}</span></span>
                  <span class="sum">{{ loc(f.summary) }}</span>
                </button>
              }
            </div>
          </div>
        }

        <div>
          <h3 style="margin-bottom: var(--s2)">Within 5 minutes of this event</h3>
          @for (n of x.around; track n.id) {
            <button class="near" (click)="store.openEvent(n.id)">
              <span class="mono faint num">{{ time(n.ts, store.tz(), false) }}</span><span class="clip">{{ n.title }}</span>
            </button>
          } @empty { <div class="faint">No other routine events nearby.</div> }
        </div>
      </aside>
    }
  `,
})
export class Drawer {
  loc = localizeText;
  store = inject(Store);
  private api = inject(Api);
  d = signal<EventDetail | null>(null);

  @HostListener("document:keydown.escape")
  close() {
    this.store.closeEvent();
  }

  constructor() {
    effect(() => {
      const id = this.store.eventId();
      const db = this.store.db();
      untracked(() => void this.load(db, id));
    });
  }

  private async load(db: string | null, id: number | null) {
    if (!db || id == null) {
      this.d.set(null);
      return;
    }
    try {
      this.d.set(await this.api.call<EventDetail>('event', { db, id }));
    } catch (e) {
      this.store.error.set(String(e instanceof Error ? e.message : e));
    }
  }

  time(ms: number, tz: 'utc' | 'local', dateToo = true) {
    return fmtTime(ms, tz, dateToo);
  }
  cat(c: string) {
    return catLabel(c);
  }
  sev(n: number) {
    return SEVERITIES[n];
  }
}
