export interface Analysis {
  kind: 'analysis' | 'case';
  name: string;
  path: string;
  db?: string;
  modified: number;
}

export interface Overview {
  meta: Record<string, string>;
  span: { first: number | null; last: number | null };
  events: number;
  eventsVisible: number;
  findingsBySeverity: { severity: number; n: number }[];
  findingsByProvenance: { provenance: string; n: number }[];
  categories: { category: string; n: number }[];
  sources: { name: string; first_ts: number | null; last_ts: number | null; basis: string }[];
  gaps: { text: string }[];
  items: { kind: string; n: number }[];
}

export interface Evidence {
  source: string;
  record: string;
  eventId: number | null;
}

export type Provenance = 'Observed' | 'Inferred' | 'Missing';

export type FindingStatus = 'open' | 'explained' | 'benign' | 'needs_action';

export interface Finding {
  id: string;
  rule: string;
  kind: string;
  severity: number;
  provenance: Provenance;
  summary: string;
  ts: number | null;
  tags: string;
  evidence: Evidence[];
  /** Analyst review, kept in notes.json beside the database. */
  status: FindingStatus;
  note: string;
  noteBy: string;
  noteAt: number | null;
}

export interface EventRow {
  id: number;
  ts: number;
  source: string;
  category: string;
  action: string;
  severity: number;
  noise: number;
  title: string;
  entity: string | null;
}

export interface TimelinePage {
  total: number;
  rows: EventRow[];
}

export interface Hist {
  from: number;
  to: number;
  bucketMs: number;
  buckets: { i: number; count: number; severity: number }[];
}

export interface EventDetail {
  event: EventRow & { detail: string | null; ev_source: string; ev_record: string };
  findings: { id: string; severity: number; kind: string; provenance: string; summary: string }[];
  around: { id: number; ts: number; category: string; severity: number; title: string }[];
}

export interface Item {
  id: number;
  kind: string;
  name: string;
  path: string;
  state: string;
  signer: string;
  signature: string;
  sha256: string;
  ts: number | null;
  detail: string;
}

export interface TimelinePreset {
  from?: number;
  to?: number;
  text?: string;
  categories?: string[];
  minSeverity?: number;
  includeNoise?: boolean;
}

export type View = 'home' | 'scan' | 'overview' | 'findings' | 'timeline' | 'inventory';

export type StepState = 'pending' | 'running' | 'done' | 'failed' | 'skipped' | 'cancelled';

export interface ScanStep {
  id: string;
  label: string;
  group: string;
  admin: boolean;
  state: StepState;
  startedMs: number | null;
  endedMs: number | null;
  note: string;
}

export interface ScanProgress {
  phase: string;
  host: string;
  caseDir: string;
  elevated: boolean;
  startedMs: number;
  endedMs: number | null;
  gaps: number;
  steps: ScanStep[];
}

export type ScanState = 'starting' | 'collecting' | 'sealing' | 'done' | 'cancelled' | 'failed_to_start' | 'interrupted';

export interface ScanStatus {
  state: ScanState;
  caseDir: string;
  progress: ScanProgress | null;
  launcher: { running: boolean; exitCode?: number | null };
  bytes: number;
  files: number;
  tail: string[];
  error: string | null;
  nowMs: number;
}

export type ScanMode = 'full' | 'quick';
