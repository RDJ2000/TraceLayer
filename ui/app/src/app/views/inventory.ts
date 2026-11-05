import { Component, effect, inject, signal, untracked } from '@angular/core';
import { Api } from '../core/api';
import { KIND_LABEL, fmtShort, shortSigner } from '../core/fmt';
import { Item } from '../core/models';
import { Store } from '../core/store';
import { Icon } from '../shared/icon';

@Component({
  selector: 'tl-inventory',
  host: { class: 'fill' },
  imports: [Icon],
  template: `
    <div class="page" style="max-width: none">
      <header class="page-head">
        <div>
          <h1>Inventory</h1>
          <p class="sub">What was present on this computer when the scan ran.</p>
        </div>
      </header>

      <div class="chips scrollx" role="group" aria-label="Inventory type">
        @for (k of store.overview()?.items ?? []; track k.kind) {
          <button class="chip" [attr.aria-pressed]="store.inventoryKind() === k.kind" (click)="store.inventoryKind.set(k.kind)">
            {{ label(k.kind) }}<span class="n">{{ k.n }}</span>
          </button>
        }
      </div>

      <div class="toolbar">
        <div class="field grow" style="max-width: 460px">
          <tl-icon name="search" [size]="16" />
          <input class="input" placeholder="Filter by name, path, signer…" aria-label="Filter inventory" (input)="onText($any($event.target).value)" />
        </div>
        <label class="check"><input type="checkbox" (change)="unsigned.set($any($event.target).checked)" /> Only not validly signed</label>
        <span class="faint" style="margin-left: auto">{{ items().length }} shown{{ items().length >= 500 ? ' (first 500)' : '' }}</span>
      </div>

      <section class="card fill-card">
        <div class="pane" tabindex="0" role="region" aria-label="Inventory">
          <table class="table">
            <colgroup><col style="width: 21%" /><col style="width: 35%" /><col style="width: 9%" /><col style="width: 21%" /><col style="width: 14%" /></colgroup>
            <thead><tr><th>Name</th><th>Path or target</th><th>State</th><th>Signature</th><th>Time</th></tr></thead>
            <tbody>
              @for (i of items(); track i.id) {
                <tr class="click" [class.open]="open() === i.id" (click)="open.set(open() === i.id ? null : i.id)">
                  <td [title]="i.name"><b>{{ i.name }}</b></td>
                  <td class="mono muted" [title]="i.path">{{ i.path }}</td>
                  <td class="muted">{{ i.state }}</td>
                  <td [title]="i.signer">
                    @if (i.signature) {
                      <span class="badge" [class.ok]="i.signature === 'Valid'" [class.warn]="i.signature !== 'Valid'">{{ i.signature === 'Valid' ? 'Signed' : i.signature }}</span>
                      <span class="muted"> {{ signer(i.signer) }}</span>
                    }
                  </td>
                  <td class="faint num">{{ i.ts ? short(i.ts) : '' }}</td>
                </tr>
                @if (open() === i.id) {
                  <tr class="detail"><td colspan="5">
                    <dl class="kv">
                      <dt>Detail</dt><dd class="mono">{{ i.detail }}</dd>
                      @if (i.path) { <dt>Path</dt><dd class="mono">{{ i.path }}</dd> }
                      @if (i.signer) { <dt>Signer</dt><dd>{{ i.signer }}</dd> }
                      @if (i.sha256) { <dt>SHA-256</dt><dd class="mono">{{ i.sha256 }}</dd> }
                    </dl>
                  </td></tr>
                }
              } @empty { <tr><td colspan="5"><div class="empty">Nothing in this category.</div></td></tr> }
            </tbody>
          </table>
        </div>
      </section>
    </div>
  `,
})
export class Inventory {
  store = inject(Store);
  private api = inject(Api);
  items = signal<Item[]>([]);
  text = signal('');
  unsigned = signal(false);
  open = signal<number | null>(null);
  private timer: ReturnType<typeof setTimeout> | undefined;

  constructor() {
    effect(() => {
      const db = this.store.db();
      const kind = this.store.inventoryKind();
      const text = this.text();
      const unsignedOnly = this.unsigned();
      if (db) untracked(() => void this.load(db, kind, text, unsignedOnly));
    });
  }

  private async load(db: string, kind: string, text: string, unsignedOnly: boolean) {
    try {
      this.items.set(await this.api.call<Item[]>('items', { db, kind, text, unsignedOnly }));
      this.open.set(null);
    } catch (e) {
      this.store.error.set(String(e instanceof Error ? e.message : e));
    }
  }

  onText(v: string) {
    clearTimeout(this.timer);
    this.timer = setTimeout(() => this.text.set(v.trim()), 250);
  }
  label(k: string) {
    return KIND_LABEL[k] ?? k;
  }
  signer(s: string) {
    return shortSigner(s);
  }
  short(ms: number) {
    return fmtShort(ms, this.store.tz());
  }
}
