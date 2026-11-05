import { Component, afterNextRender, computed, inject, signal } from '@angular/core';
import { NavigationEnd, Router, RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';
import { filter } from 'rxjs';
import { Api } from './core/api';
import { Appearance } from './core/appearance';
import { fmtShort } from './core/fmt';
import { Nav } from './core/nav';
import { ScanService } from './core/scan';
import { Store } from './core/store';
import { Drawer } from './shared/drawer';
import { Icon } from './shared/icon';

interface NavItem {
  path: string;
  label: string;
  icon: string;
}

@Component({
  selector: 'app-root',
  host: { '(document:keydown)': 'onKey($event)' },
  imports: [RouterOutlet, RouterLink, RouterLinkActive, Drawer, Icon],
  template: `
    <div class="app">
      <aside class="side">
        <a class="brand" routerLink="/cases" aria-label="TraceLayer home"><tl-icon name="logo" [size]="22" /> TraceLayer</a>

        <nav class="nav" aria-label="Workspace">
          @for (n of workspace; track n.path) {
            <a class="nav-item" [routerLink]="n.path" routerLinkActive ariaCurrentWhenActive="page">
              <tl-icon [name]="n.icon" />
              {{ n.label }}
              @if (n.path === '/scan' && scan.active()) { <span class="live" title="A scan is running">{{ pct() }}%</span> }
            </a>
          }
        </nav>

        @if (store.db()) {
          <div class="nav-section">
            <span class="label">Current case</span>
            <div class="casecard">
              <span class="name">{{ host() }}</span>
              <span class="meta">Collected {{ collected() }} · {{ store.overview()?.meta?.['elevated'] === 'true' ? 'admin scan' : 'no admin' }}</span>
              <button class="btn ghost sm close" (click)="store.close()">Close case</button>
            </div>
            <nav class="nav" aria-label="Current case">
              @for (n of caseNav; track n.path) {
                <a class="nav-item" [routerLink]="n.path" routerLinkActive ariaCurrentWhenActive="page">
                  <tl-icon [name]="n.icon" />
                  {{ n.label }}
                  @if (n.path === '/case/findings') { <span class="count">{{ store.openFindings().length }}</span> }
                </a>
              }
            </nav>
          </div>
        }

        <div class="side-foot">
          @if (api.desktop && admin() === false) {
            <div class="admin-note">
              <span class="label">Not running as administrator</span>
              <span class="muted">Some evidence, such as Defender exclusions and the Security log, cannot be read.</span>
              <button class="btn sm block" (click)="restartAsAdmin()" [disabled]="restarting()">
                <tl-icon name="findings" [size]="16" /> {{ restarting() ? 'Waiting for Windows…' : 'Restart as administrator' }}
              </button>
              @if (adminError()) { <span class="note-error" role="alert">{{ adminError() }}</span> }
            </div>
          }
          <div class="appearance">
            <span class="label">Theme</span>
            <div class="seg sm" role="group" aria-label="Theme" style="display: flex">
              @for (m of modes; track m.id) {
                <button style="flex: 1" [attr.aria-pressed]="appearance.mode() === m.id" (click)="appearance.setMode(m.id)">{{ m.label }}</button>
              }
            </div>
          </div>
        </div>
      </aside>

      <main class="main" id="main" tabindex="-1">
        <header class="topbar">
          @if (nav.showBack()) {
            <button class="btn ghost sm back" (click)="nav.back()" title="Back (Alt+Left)"><tl-icon name="back" [size]="16" /> Back</button>
          }
          <nav class="crumbs" aria-label="Breadcrumb">
            <ol>
              @for (c of nav.crumbs(); track $index; let last = $last) {
                <li>
                  @if (c.closePanel) { <button class="crumb-link" (click)="store.closeEvent()">{{ c.label }}</button> }
                  @else if (c.path) { <a class="crumb-link" [routerLink]="c.path">{{ c.label }}</a> }
                  @else { <span class="crumb-current" [attr.aria-current]="last ? 'page' : null">{{ c.label }}</span> }
                </li>
              }
            </ol>
          </nav>
        </header>
        @if (banner(); as b) {
          <div class="banner" [attr.data-kind]="b.kind" role="status">
            <span class="grow">{{ b.text }}</span>
            @switch (b.kind) {
              @case ('ready') {
                <button class="btn primary sm" (click)="scan.openResults()">Open results</button>
                <button class="btn ghost sm" (click)="scan.reset()">Dismiss</button>
              }
              @case ('failed') {
                <a class="btn sm" routerLink="/scan">Details</a>
                <button class="btn ghost sm" (click)="scan.reset()">Dismiss</button>
              }
              @default { <a class="btn sm" routerLink="/scan">View progress</a> }
            }
          </div>
        }
        @if (store.error() && store.db()) { <div class="page" style="padding-bottom: 0"><div class="callout error" role="alert">{{ store.error() }}</div></div> }
        <router-outlet />
      </main>
    </div>
    @if (store.db()) { <tl-drawer /> }
    @if (store.busy()) { <div class="toast" role="status">{{ store.busy() }}</div> }
  `,
})
export class App {
  store = inject(Store);
  scan = inject(ScanService);
  nav = inject(Nav);
  appearance = inject(Appearance);
  api = inject(Api);
  /** null until checked (and in the browser preview); desktop app only. */
  admin = signal<boolean | null>(null);
  restarting = signal(false);
  adminError = signal('');
  private router = inject(Router);

  modes: { id: 'system' | 'light' | 'dark'; label: string }[] = [
    { id: 'system', label: 'System' },
    { id: 'light', label: 'Light' },
    { id: 'dark', label: 'Dark' },
  ];

  workspace: NavItem[] = [
    { path: '/cases', label: 'Cases', icon: 'folder' },
    { path: '/scan', label: 'New scan', icon: 'scan' },
  ];
  caseNav: NavItem[] = [
    { path: '/case/overview', label: 'Overview', icon: 'overview' },
    { path: '/case/findings', label: 'Findings', icon: 'findings' },
    { path: '/case/timeline', label: 'Timeline', icon: 'timeline' },
    { path: '/case/inventory', label: 'Inventory', icon: 'inventory' },
  ];

  host = computed(() => this.store.overview()?.meta?.['host'] ?? this.store.dbName());
  collected = computed(() => {
    const ms = Date.parse(this.store.overview()?.meta?.['collected_utc'] ?? '');
    return Number.isFinite(ms) ? fmtShort(ms, this.store.tz()) : 'unknown';
  });
  pct = computed(() => Math.round(this.scan.fraction() * 100));

  /** Scan status stays visible while you work elsewhere. */
  banner = computed(() => {
    if (this.store.view() === 'scan') return null;
    const cur = this.scan.steps().find((s) => s.state === 'running')?.label;
    switch (this.scan.phase()) {
      case 'running': return { kind: 'running', text: `Scan in progress · ${this.pct()}%${cur ? ' · ' + cur : ''}` };
      case 'analyzing': return { kind: 'running', text: 'Scan finished collecting. Analyzing the evidence…' };
      case 'ready': return { kind: 'ready', text: `Scan finished: ${this.scan.result()?.findings ?? 0} findings are ready to review.` };
      case 'failed': return { kind: 'failed', text: 'The scan did not finish.' };
      default: return null;
    }
  });

  /** Ctrl+Shift+L cycles System / Light / Dark. */
  onKey(e: KeyboardEvent) {
    if (e.ctrlKey && e.shiftKey && e.key.toLowerCase() === 'l') {
      e.preventDefault();
      this.appearance.cycle();
    }
  }

  /** Moves the sliding selection bar of each sidebar nav to its current item. The first placement does not animate. */
  private placeIndicators() {
    document.querySelectorAll<HTMLElement>('.side .nav').forEach((nav) => {
      const cur = nav.querySelector<HTMLElement>('[aria-current="page"]');
      if (!cur) return nav.style.setProperty('--ind-o', '0');
      const first = !nav.dataset['ind'];
      if (first) nav.style.setProperty('--ind-dur', '0ms');
      nav.style.setProperty('--ind-y', cur.offsetTop + 'px');
      nav.style.setProperty('--ind-h', cur.offsetHeight + 'px');
      nav.style.setProperty('--ind-o', '1');
      nav.dataset['ind'] = '1';
      if (first) requestAnimationFrame(() => requestAnimationFrame(() => nav.style.removeProperty('--ind-dur')));
    });
  }

  async restartAsAdmin() {
    this.restarting.set(true);
    this.adminError.set('');
    try {
      await this.api.restartAsAdmin(); // this window closes itself once the elevated copy has started
    } catch (e) {
      this.adminError.set(typeof e === 'string' ? e : e instanceof Error ? e.message : 'The administrator restart did not start.');
      this.restarting.set(false);
    }
  }

  constructor() {
    if (this.api.desktop) {
      this.api.call<{ admin: boolean }>('is_admin').then(
        (r) => this.admin.set(r.admin),
        () => this.admin.set(null),
      );
    }
    afterNextRender(() => {
      let queued = false;
      const place = () => {
        if (queued) return;
        queued = true;
        requestAnimationFrame(() => { queued = false; this.placeIndicators(); });
      };
      const side = document.querySelector('.side');
      if (side) new MutationObserver(place).observe(side, { subtree: true, childList: true, attributes: true, attributeFilter: ['aria-current'] });
      place();
    });
    // After every navigation, start the new screen at the top and move keyboard focus into it.
    this.router.events.pipe(filter((e) => e instanceof NavigationEnd)).subscribe(() => {
      const main = document.getElementById('main');
      // The routed screen is the scroll container now, not <main>.
      (main?.querySelector(':scope > router-outlet + *') as HTMLElement | null)?.scrollTo(0, 0);
      main?.focus({ preventScroll: true });
    });
  }
}
