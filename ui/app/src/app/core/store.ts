import { Injectable, computed, inject, signal } from '@angular/core';
import { toSignal } from '@angular/core/rxjs-interop';
import { NavigationEnd, Router } from '@angular/router';
import { filter, map } from 'rxjs';
import { Api } from './api';
import { previousHash } from './history';
import { Tz, lsGet, lsSet } from './fmt';
import { Analysis, Finding, FindingStatus, Overview, TimelinePreset, View } from './models';

const CASE_VIEWS: View[] = ['overview', 'findings', 'timeline', 'inventory'];
const LAST_CASE = 'tl.lastCase';

/**
 * Application state and navigation.
 *
 * Navigation is URL-based (hash routes, so reloads and the window's Back/Forward buttons just work):
 *   #/cases                 home: saved cases
 *   #/scan                  new scan / scan progress
 *   #/case/<screen>         overview | findings | timeline | inventory (needs an open case)
 * Screens never set "the current view"; they call go() or use a routerLink.
 */
@Injectable({ providedIn: 'root' })
export class Store {
  private api = inject(Api);
  private router = inject(Router);

  readonly root = signal(lsGet('tl.root', 'C:\\cases'));
  readonly analyses = signal<Analysis[]>([]);
  readonly db = signal<string | null>(null);
  readonly dbName = signal('');
  readonly overview = signal<Overview | null>(null);
  readonly findings = signal<Finding[]>([]);
  /** Times are always shown in this computer's local time zone (stored as UTC in the case database). */
  readonly tz: () => Tz = () => 'local';
  /** Findings that nobody has marked explained, benign or needs-action yet. Dashboards count only these. */
  readonly openFindings = computed(() => this.findings().filter((f) => f.status === 'open'));
  readonly findingId = signal<string | null>(null);
  readonly preset = signal<TimelinePreset | null>(null);
  readonly inventoryKind = signal('process');
  readonly busy = signal('');
  readonly error = signal('');

  private url = toSignal(
    this.router.events.pipe(
      filter((e): e is NavigationEnd => e instanceof NavigationEnd),
      map((e) => e.urlAfterRedirects),
    ),
    { initialValue: this.router.url },
  );

  /** Which screen is showing, derived from the URL. */
  readonly view = computed<View>(() => {
    const path = this.url().split(/[?#]/)[0];
    if (path.startsWith('/case/')) {
      const v = path.split('/')[2] as View;
      return CASE_VIEWS.includes(v) ? v : 'overview';
    }
    return path === '/scan' ? 'scan' : 'home';
  });

  /**
   * The event detail panel is a level of the hierarchy, so it lives in the URL (?event=ID): Back closes it,
   * a reload restores it, and it can never be left open over another screen (other paths drop the parameter).
   */
  readonly eventId = computed<number | null>(() => {
    const v = this.router.parseUrl(this.url()).queryParams['event'];
    const n = v == null ? NaN : Number(v);
    return Number.isFinite(n) ? n : null;
  });

  go(path: string) {
    void this.router.navigateByUrl(path);
  }

  /** Opens the detail panel. Switching between events inside the panel replaces the entry, so one Back closes it. */
  openEvent(id: number) {
    if (this.eventId() === id) return;
    this.setEventParam(id, this.eventId() !== null);
  }

  /**
   * Closes the panel. If the previous history entry is this same screen without the panel (the normal case), go
   * Back so no duplicate entry is left behind. After a reload or a deep link there is nothing to pop: replace.
   */
  closeEvent() {
    if (this.eventId() === null) return;
    const tree = this.router.parseUrl(this.router.url);
    delete tree.queryParams['event'];
    if (previousHash() === '#' + this.router.serializeUrl(tree)) history.back();
    else void this.router.navigateByUrl(tree, { replaceUrl: true });
  }

  private setEventParam(id: number | null, replaceUrl: boolean) {
    const tree = this.router.parseUrl(this.router.url);
    if (id === null) delete tree.queryParams['event'];
    else tree.queryParams['event'] = String(id);
    void this.router.navigateByUrl(tree, { replaceUrl });
  }

  /** Saves a review (status and note) for one finding. It lives in notes.json beside the database and survives re-analysis. */
  async annotate(id: string, status: FindingStatus, note: string): Promise<boolean> {
    const db = this.db();
    if (!db) return false;
    try {
      const r = await this.api.call<{ status: FindingStatus; note: string; noteBy: string; noteAt: number }>('annotate', { db, id, status, note });
      this.findings.update((all) => all.map((f) => (f.id === id ? { ...f, status: r.status, note: r.note, noteBy: r.noteBy, noteAt: r.noteAt } : f)));
      return true;
    } catch (e) {
      this.error.set(typeof e === 'string' ? e : e instanceof Error ? e.message : 'Could not save the review.');
      return false;
    }
  }

  async loadAnalyses() {
    this.error.set('');
    lsSet('tl.root', this.root());
    try {
      this.analyses.set(await this.api.call<Analysis[]>('list_analyses', { root: this.root() }));
    } catch (e) {
      this.analyses.set([]);
      this.error.set(String(e instanceof Error ? e.message : e));
    }
  }

  async analyze(a: Analysis) {
    this.busy.set(`Analyzing ${a.name}…`);
    this.error.set('');
    try {
      const r = await this.api.call<{ db: string }>('build_analysis', { caseDir: a.path });
      await this.open(r.db, a.name);
      await this.loadAnalyses();
    } catch (e) {
      this.error.set(String(e instanceof Error ? e.message : e));
    } finally {
      this.busy.set('');
    }
  }

  /** Loads a case and (unless told otherwise) goes to its overview. Returns false if it could not be opened. */
  async open(db: string, name: string, opts: { navigate?: boolean } = {}): Promise<boolean> {
    this.busy.set('Opening…');
    this.error.set('');
    try {
      // An analysis made by an older version is refreshed first (reviews need it); failure here is not fatal.
      await this.api.call('prepare', { db }).catch(() => undefined);
      const [overview, findings] = await Promise.all([
        this.api.call<Overview>('overview', { db }),
        this.api.call<Finding[]>('findings', { db }),
      ]);
      this.db.set(db);
      this.dbName.set(name.replace(/_analysis$/, ''));
      this.overview.set(overview);
      this.findings.set(findings);
      this.findingId.set(findings[0]?.id ?? null);
      lsSet(LAST_CASE, JSON.stringify({ db, name }));
      if (opts.navigate !== false) this.go('/case/overview');
      return true;
    } catch (e) {
      this.error.set(String(e instanceof Error ? e.message : e));
      return false;
    } finally {
      this.busy.set('');
    }
  }

  /** After a reload the open case is gone from memory; bring back the last one if it still exists. */
  async restore(): Promise<boolean> {
    if (this.db()) return true;
    try {
      const last = JSON.parse(lsGet(LAST_CASE, '')) as { db?: string; name?: string };
      if (last.db && (await this.open(last.db, last.name ?? '', { navigate: false }))) return true;
    } catch {
      /* nothing remembered */
    }
    lsSet(LAST_CASE, '');
    this.error.set('');
    return false;
  }

  close() {
    this.db.set(null);
    this.overview.set(null);
    this.findings.set([]);
    lsSet(LAST_CASE, '');
    this.go('/cases');
  }

  showTimeline(preset: TimelinePreset) {
    this.preset.set(preset);
    this.go('/case/timeline');
  }

  showFinding(id: string) {
    this.findingId.set(id);
    this.go('/case/findings');
  }
}
