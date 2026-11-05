import { Component, computed, effect, inject, signal, untracked } from '@angular/core';
import { PROVENANCE_HELP, SEVERITIES, STATUS_HELP, STATUS_LABEL, fmtShort, localizeText } from '../core/fmt';
import { Finding, FindingStatus } from '../core/models';
import { Store } from '../core/store';

@Component({
  selector: 'tl-findings',
  host: { class: 'fill' },
  template: `
    <div class="page">
      <header class="page-head">
        <div>
          <h1>Findings</h1>
          <p class="sub">Each finding says how well it is supported and cites the records behind it.</p>
        </div>
        <div class="page-actions"><span class="faint num">Showing {{ shown().length }} of {{ store.findings().length }}</span></div>
      </header>

      <div class="toolbar">
        <div class="chips" role="group" aria-label="Filter by severity">
          @for (s of [3, 2, 1, 0]; track s) {
            <button class="chip" [attr.aria-pressed]="sevs().includes(s)" (click)="toggleSev(s)">
              <span class="dot" [attr.data-sev]="s"></span>{{ sevName(s) }}<span class="n">{{ countSev(s) }}</span>
            </button>
          }
        </div>
        <div class="chips" role="group" aria-label="Filter by how well supported">
          @for (p of provs; track p) {
            <button class="chip" [attr.aria-pressed]="activeProv().includes(p)" (click)="toggleProv(p)">{{ p }}</button>
          }
        </div>
        <div class="chips" role="group" aria-label="Filter by review status">
          @for (st of statuses; track st) {
            <button class="chip" [attr.aria-pressed]="activeStatus().includes(st)" (click)="toggleStatus(st)">{{ label(st) }}<span class="n">{{ countStatus(st) }}</span></button>
          }
        </div>
      </div>

      <div class="split fill-split">
        <section class="card fill-card">
          <div class="list pane stagger" tabindex="0" role="region" aria-label="Findings list">
            @for (f of shown(); track f.id) {
              <button class="frow" [attr.data-sev]="f.severity" [attr.aria-current]="store.findingId() === f.id" (click)="store.findingId.set(f.id)">
                <span class="t">
                  <b class="grow clip">{{ f.kind }}</b>
                  <span class="faint num">{{ f.ts ? shortTime(f.ts) : '' }}</span>
                </span>
                <span class="sum">{{ loc(f.summary) }}</span>
                <span class="row" style="gap: var(--s2)">
                  <span class="badge" [attr.data-sev]="f.severity">{{ sevName(f.severity) }}</span>
                  <span class="badge" [attr.data-prov]="f.provenance">{{ f.provenance }}</span>
                  @if (f.status !== 'open') { <span class="badge" [attr.data-status]="f.status">{{ label(f.status) }}</span> }
                  <span class="faint mono">{{ f.id }}</span>
                </span>
              </button>
            } @empty { <div class="empty">No findings match these filters.</div> }
          </div>
        </section>

        @if (sel(); as f) {
          <section class="card fill-card">
            <div class="card-head" style="flex-wrap: wrap">
              <span class="badge" [attr.data-sev]="f.severity">{{ sevName(f.severity) }}</span>
              <h2>{{ f.kind }}</h2>
              <span class="badge" [attr.data-prov]="f.provenance">{{ f.provenance }}</span>
              <span class="hint mono">{{ f.id }}</span>
            </div>
            <div class="card-body stack pane" style="gap: var(--s5)" tabindex="0" role="region" aria-label="Finding details">
              <p class="lead">{{ loc(f.summary) }}</p>
              <div class="callout">{{ help(f) }}</div>

              <section class="review" aria-label="Your review of this finding">
                <h3>Your review</h3>
                <div class="seg" role="group" aria-label="Review status">
                  @for (st of statuses; track st) {
                    <button [attr.aria-pressed]="draftStatus() === st" [title]="help(st)" (click)="draftStatus.set(st)">{{ label(st) }}</button>
                  }
                </div>
                <textarea class="input textarea" aria-label="Note" placeholder="What did you find out? For example: IObit Driver Booster, confirmed by the owner." [value]="draftNote()" (input)="draftNote.set($any($event.target).value)"></textarea>
                <div class="row">
                  <button class="btn primary sm" (click)="save(f)">{{ saving() ? 'Saving…' : 'Save review' }}</button>
                  @if (f.noteAt) { <span class="faint">Last saved {{ time(f.noteAt) }}{{ f.noteBy ? ' by ' + f.noteBy : '' }}</span> }
                  @else { <span class="faint">Reviews are kept next to the analysis and survive a new analysis of this case.</span> }
                </div>
              </section>

              <dl class="kv">
                <dt>Time</dt><dd>{{ f.ts ? time(f.ts) : 'Not recorded' }}</dd>
                <dt>Rule</dt><dd class="mono">{{ f.rule }}</dd>
                @if (f.tags) {
                  <dt>Tags</dt>
                  <dd><span class="chips">@for (t of tags(f); track t) { <span class="badge">{{ t }}</span> }</span></dd>
                }
              </dl>

              <div>
                <h3 style="margin-bottom: var(--s2)">Evidence</h3>
                <div class="list" style="border: 1px solid var(--line); border-radius: var(--r-md)">
                  @for (e of f.evidence; track e.source + e.record) {
                    <div class="row" style="padding: var(--s3) var(--s4)">
                      <span class="mono grow clip" [title]="e.source">{{ e.source }} <span class="faint">{{ e.record }}</span></span>
                      @if (e.eventId) { <button class="btn sm" (click)="store.openEvent(e.eventId)">View record</button> }
                      @else { <span class="faint">snapshot record</span> }
                    </div>
                  } @empty { <div class="empty" style="padding: var(--s4)">No records, because this finding describes missing evidence.</div> }
                </div>
              </div>

              @if (f.ts) {
                <div><button class="btn" (click)="around(f)">What else happened around this time</button></div>
              }
            </div>
          </section>
        } @else { <section class="card empty">Select a finding to see its evidence.</section> }
      </div>
    </div>
  `,
})
export class Findings {
  loc = localizeText;
  store = inject(Store);
  provs = ['Observed', 'Inferred', 'Missing'];
  statuses: FindingStatus[] = ['open', 'needs_action', 'explained', 'benign'];
  activeStatus = signal<FindingStatus[]>(['open', 'needs_action', 'explained', 'benign']);
  draftStatus = signal<FindingStatus>('open');
  draftNote = signal('');
  saving = signal(false);

  constructor() {
    // Whenever another finding is selected (or its saved review changes), the editor shows that finding's review.
    effect(() => {
      const f = this.sel();
      untracked(() => {
        this.draftStatus.set(f?.status ?? 'open');
        this.draftNote.set(f?.note ?? '');
      });
    });
  }
  sevs = signal<number[]>([3, 2, 1, 0]);
  activeProv = signal<string[]>(['Observed', 'Inferred', 'Missing']);

  shown = computed(() => this.store.findings().filter((f) => this.sevs().includes(f.severity) && this.activeProv().includes(f.provenance) && this.activeStatus().includes(f.status)));
  sel = computed(() => this.store.findings().find((f) => f.id === this.store.findingId()) ?? null);

  sevName(n: number) {
    return SEVERITIES[n];
  }
  countSev(n: number) {
    return this.store.findings().filter((f) => f.severity === n).length;
  }
  toggleSev(s: number) {
    this.sevs.update((a) => (a.includes(s) ? a.filter((x) => x !== s) : [...a, s]));
  }
  toggleProv(p: string) {
    this.activeProv.update((a) => (a.includes(p) ? a.filter((x) => x !== p) : [...a, p]));
  }
  help(arg: Finding | FindingStatus) {
    return typeof arg === 'string' ? STATUS_HELP[arg] : PROVENANCE_HELP[arg.provenance];
  }
  label(st: string) {
    return STATUS_LABEL[st] ?? st;
  }
  countStatus(st: FindingStatus) {
    return this.store.findings().filter((f) => f.status === st).length;
  }
  toggleStatus(st: FindingStatus) {
    this.activeStatus.update((a) => (a.includes(st) ? a.filter((x) => x !== st) : [...a, st]));
  }
  async save(f: Finding) {
    this.saving.set(true);
    await this.store.annotate(f.id, this.draftStatus(), this.draftNote());
    this.saving.set(false);
  }
  tags(f: Finding) {
    return f.tags.split(',').filter(Boolean);
  }
  time(ms: number) {
    return fmtShort(ms, this.store.tz());
  }
  shortTime(ms: number) {
    return fmtShort(ms, this.store.tz());
  }
  around(f: Finding) {
    if (f.ts) this.store.showTimeline({ from: f.ts - 600_000, to: f.ts + 600_000, includeNoise: false });
  }
}
