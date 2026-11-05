import { Component, computed, input } from '@angular/core';

const PATHS: Record<string, string> = {
  folder: 'M3 7.5A2.5 2.5 0 0 1 5.5 5H9l2 2.2h7.5A2.5 2.5 0 0 1 21 9.7v7.8a2.5 2.5 0 0 1-2.5 2.5h-13A2.5 2.5 0 0 1 3 17.5v-10z',
  overview: 'M4 4h6.5v6.5H4zM13.5 4H20v3.5h-6.5zM13.5 10.5H20V20h-6.5zM4 13.5h6.5V20H4z',
  findings: 'M12 3.2l7.5 2.8v5.6c0 4.6-3.2 7.6-7.5 9.2-4.3-1.6-7.5-4.6-7.5-9.2V6L12 3.2zM12 8.5v4.2M12 15.8v.4',
  timeline: 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 7v5.2l3.4 2',
  inventory: 'M4 6.5h16M4 12h16M4 17.5h10',
  scan: 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 16a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM12 12l5.5-5.5',
  play: 'M8 5.5v13l10.5-6.5z',
  stop: 'M6.5 6.5h11v11h-11z',
  search: 'M10.5 17a6.5 6.5 0 1 0 0-13 6.5 6.5 0 0 0 0 13zM20 20l-4.8-4.8',
  check: 'M5 12.5l4.5 4.5L19 7.5',
  alert: 'M12 4.2l9 15.6H3L12 4.2zM12 10v4.2M12 17v.4',
  swap: 'M4 8h13m0 0l-3.5-3.5M17 8l-3.5 3.5M20 16H7m0 0l3.5-3.5M7 16l3.5 3.5',
  logo: 'M3 14h4l3-8 4 12 3-7h4',
  back: 'M11 6l-6 6 6 6M5 12h14',
};

/** Inline line icons: one stroke style everywhere so they read as a set. */
@Component({
  selector: 'tl-icon',
  template: `<svg [attr.width]="size()" [attr.height]="size()" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path [attr.d]="d()" /></svg>`,
  styles: [':host { display: inline-flex; flex: none; }'],
})
export class Icon {
  name = input.required<string>();
  size = input(18);
  d = computed(() => PATHS[this.name()] ?? '');
}
