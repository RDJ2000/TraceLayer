import { Injectable, computed, inject, signal } from '@angular/core';
import { NavigationEnd, Router } from '@angular/router';
import { filter } from 'rxjs';
import { canGo, onHistoryChange } from './history';
import { Store } from './store';

export interface Crumb {
  label: string;
  /** Link target. Missing on the current (last) crumb. */
  path?: string;
  /** True for the crumb that stands for the screen underneath an open detail panel: clicking it closes the panel. */
  closePanel?: boolean;
}

const SCREEN_LABEL: Record<string, string> = { findings: 'Findings', timeline: 'Timeline', inventory: 'Inventory' };

/**
 * Back and the breadcrumb trail (there is deliberately no Forward button; Alt+Right still works in the window).
 *
 * Hierarchy:  Cases  >  New scan
 *             Cases  >  <case>  >  Findings | Timeline | Inventory  >  Event details
 * Back goes to the previous place you were (real history), closes an open detail panel first, and when there is
 * no history (a reload or a deep link) climbs to the parent screen. Home is the top level: it has no Back.
 */
@Injectable({ providedIn: 'root' })
export class Nav {
  private router = inject(Router);
  private store = inject(Store);

  private hasHistory = signal(false);

  readonly showBack = computed(() => this.store.view() !== 'home');

  readonly parent = computed<string | null>(() => {
    switch (this.store.view()) {
      case 'home': return null;
      case 'scan':
      case 'overview': return '/cases';
      default: return '/case/overview';
    }
  });

  readonly crumbs = computed<Crumb[]>(() => {
    const view = this.store.view();
    const host = this.store.overview()?.meta['host'] ?? this.store.dbName();
    const cases: Crumb = { label: 'Cases', path: '/cases' };
    const panel = this.store.eventId() !== null;
    switch (view) {
      case 'home': return [{ label: 'Cases' }];
      case 'scan': return [cases, { label: 'New scan' }];
      case 'overview': return [cases, panel ? { label: host, closePanel: true } : { label: host }, ...(panel ? [{ label: 'Event details' }] : [])];
      default: {
        const screen: Crumb = panel ? { label: SCREEN_LABEL[view], closePanel: true } : { label: SCREEN_LABEL[view] };
        return [cases, { label: host, path: '/case/overview' }, screen, ...(panel ? [{ label: 'Event details' }] : [])];
      }
    }
  });

  constructor() {
    const refresh = () => this.hasHistory.set(canGo(-1));
    this.router.events.pipe(filter((e) => e instanceof NavigationEnd)).subscribe(() => queueMicrotask(refresh));
    onHistoryChange(refresh);
    refresh();
  }

  back() {
    if (this.store.eventId() !== null) {
      this.store.closeEvent();
    } else if (this.hasHistory()) {
      history.back();
    } else if (this.parent()) {
      void this.router.navigateByUrl(this.parent()!, { replaceUrl: true });
    }
  }
}
