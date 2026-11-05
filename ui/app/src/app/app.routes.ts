import { Routes } from '@angular/router';
import { caseGuard } from './core/guards';
import { Findings } from './views/findings';
import { Inventory } from './views/inventory';
import { Overview } from './views/overview';
import { Picker } from './views/picker';
import { ScanView } from './views/scan';
import { Timeline } from './views/timeline';

const suffix = ' · TraceLayer';

export const routes: Routes = [
  { path: '', pathMatch: 'full', redirectTo: 'cases' },
  { path: 'cases', component: Picker, title: 'Cases' + suffix },
  { path: 'scan', component: ScanView, title: 'New scan' + suffix },
  {
    path: 'case',
    canActivate: [caseGuard],
    children: [
      { path: '', pathMatch: 'full', redirectTo: 'overview' },
      { path: 'overview', component: Overview, title: 'Overview' + suffix },
      { path: 'findings', component: Findings, title: 'Findings' + suffix },
      { path: 'timeline', component: Timeline, title: 'Timeline' + suffix },
      { path: 'inventory', component: Inventory, title: 'Inventory' + suffix },
    ],
  },
  { path: '**', redirectTo: 'cases' },
];
