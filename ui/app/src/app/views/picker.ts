import { Component, inject } from '@angular/core';
import { RouterLink } from '@angular/router';
import { Api } from '../core/api';
import { caseTitle, fmtShort } from '../core/fmt';
import { Analysis } from '../core/models';
import { Store } from '../core/store';
import { Icon } from '../shared/icon';

const DEFAULT_ROOT = 'C:\\cases';

/** Home screen. It is a top-level destination, so it has no Back button; the sidebar always leads here. */
@Component({
  selector: 'tl-picker',
  host: { class: 'fill' },
  imports: [Icon, RouterLink],
  template: `
    <div class="page narrow">
      <header class="page-head">
        <div>
          <h1>Cases</h1>
          <p class="sub">Open an earlier scan, or take a new one. Everything stays on this computer.</p>
        </div>
      </header>

      <div class="actions">
        <a class="action" routerLink="/scan">
          <span class="ico"><tl-icon name="scan" [size]="22" /></span>
          <h2>New scan</h2>
          <p class="muted">Take a read-only snapshot of this computer, then analyze it.</p>
        </a>
        <div class="action">
          <span class="ico"><tl-icon name="folder" [size]="22" /></span>
          <h2>Cases folder</h2>
          <div class="row" style="width: 100%; margin-top: 2px">
            <input class="input grow mono" [value]="store.root()" (input)="store.root.set($any($event.target).value)"
                   (keydown.enter)="store.loadAnalyses()" aria-label="Cases folder" />
            <button class="btn" (click)="store.loadAnalyses()">Refresh</button>
          </div>
        </div>
      </div>

      @if (store.error()) {
        <div class="callout error row" role="alert">
          <span class="grow">{{ store.error() }}</span>
          @if (store.root() !== defaultRoot) { <button class="btn sm" (click)="reset()">Use {{ defaultRoot }}</button> }
        </div>
      }

      <section class="card fill-card">
        <div class="card-head"><h2>Saved cases</h2><span class="hint">{{ store.analyses().length }}</span></div>
        <div class="list pane" tabindex="0" role="region" aria-label="Saved cases">
          @for (a of store.analyses(); track a.path) {
            <div class="item">
              <div class="grow">
                <div class="clip"><b>{{ title(a.name).host }}</b></div>
                <div class="muted">{{ when(a.name) }}</div>
              </div>
              @if (a.kind === 'analysis') {
                @if (isOpen(a)) {
                  <span class="badge" data-prov="Observed">Open now</span>
                  <a class="btn primary sm" routerLink="/case/overview">Resume</a>
                } @else {
                  <span class="badge ok">Analyzed</span>
                  <button class="btn primary sm" (click)="store.open(a.db!, a.name)">Open</button>
                }
              } @else {
                <span class="badge warn">Not analyzed</span>
                <button class="btn sm" (click)="store.analyze(a)">Analyze</button>
              }
            </div>
          } @empty {
            <div class="empty">No cases in this folder yet. Start a new scan to create one.</div>
          }
        </div>
      </section>

      @if (!api.desktop) { <p class="faint">Browser preview: using the development bridge on 127.0.0.1:7878.</p> }
    </div>
  `,
})
export class Picker {
  store = inject(Store);
  api = inject(Api);
  defaultRoot = DEFAULT_ROOT;

  constructor() {
    void this.store.loadAnalyses();
  }

  title(name: string) {
    return caseTitle(name);
  }

  when(name: string) {
    const w = caseTitle(name).when;
    return w ? `Scanned ${fmtShort(w, 'local')}` : name;
  }

  /** The case currently loaded in the sidebar. */
  isOpen(a: Analysis) {
    return !!this.store.db() && a.db === this.store.db();
  }

  reset() {
    this.store.root.set(DEFAULT_ROOT);
    void this.store.loadAnalyses();
  }
}
