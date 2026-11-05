export type Tz = 'utc' | 'local';

const pad = (n: number) => String(n).padStart(2, '0');

export function fmtTime(ms: number | null | undefined, tz: Tz, dateToo = true): string {
  if (ms == null) return '—';
  const d = new Date(ms);
  const get =
    tz === 'utc'
      ? [d.getUTCFullYear(), d.getUTCMonth() + 1, d.getUTCDate(), d.getUTCHours(), d.getUTCMinutes(), d.getUTCSeconds()]
      : [d.getFullYear(), d.getMonth() + 1, d.getDate(), d.getHours(), d.getMinutes(), d.getSeconds()];
  const date = `${get[0]}-${pad(get[1])}-${pad(get[2])}`;
  const time = `${pad(get[3])}:${pad(get[4])}:${pad(get[5])}`;
  return dateToo ? `${date} ${time}` : time;
}

export function fmtSpan(a: number | null, b: number | null): string {
  if (a == null || b == null) return '—';
  const days = (b - a) / 86_400_000;
  return days >= 1 ? `${days.toFixed(1)} days` : `${((b - a) / 3_600_000).toFixed(1)} hours`;
}

export function fmtDuration(ms: number | null | undefined): string {
  if (ms == null || ms < 0) return '';
  const s = Math.floor(ms / 1000);
  return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${pad(s % 60)}s`;
}

export function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1_048_576) return `${(n / 1024).toFixed(0)} KB`;
  return `${(n / 1_048_576).toFixed(1)} MB`;
}

export const SEVERITIES = ['Info', 'Low', 'Medium', 'High'];
export const sevName = (n: number) => SEVERITIES[n] ?? 'Info';

export const PROVENANCE_HELP: Record<string, string> = {
  Observed: 'Directly recorded in a log or snapshot. The evidence below is the record itself.',
  Inferred: 'Derived from other records by a rule. Check the cited evidence before relying on it.',
  Missing: 'Evidence that should exist but does not. This describes what cannot be known, not an attack.',
};

export const CATEGORY_LABEL: Record<string, string> = {
  service: 'Service',
  system: 'System',
  logon: 'Logon',
  defender: 'Defender',
  powershell: 'PowerShell',
  wmi: 'WMI',
  process: 'Process',
  network: 'Network',
  file: 'File',
  task: 'Task',
  account: 'Account',
  defense: 'Defense',
  device: 'Devices',
  other: 'Other',
};

export const catLabel = (c: string) => CATEGORY_LABEL[c] ?? c;

export const KIND_LABEL: Record<string, string> = {
  process: 'Processes',
  service: 'Services',
  driver: 'Drivers',
  task: 'Scheduled tasks',
  autorun: 'Startup entries',
  connection: 'Connections',
  extension: 'Browser extensions',
  software: 'Installed software',
  defender_exclusion: 'Defender exclusions',
  prefetch: 'Program runs (Prefetch)',
  amcache: 'Application inventory (Amcache)',
  usb: 'USB storage history',
  bam: 'Program runs (BAM)',
  userassist: 'Program launches (UserAssist)',
  wifi: 'Network profiles',
  srum: 'Network use per program (SRUM)',
  download: 'Browser downloads',
  history: 'Visited sites',
};

export const STATUS_LABEL: Record<string, string> = {
  open: 'Open',
  explained: 'Explained',
  benign: 'Benign',
  needs_action: 'Needs action',
};
export const STATUS_HELP: Record<string, string> = {
  open: 'Not reviewed yet.',
  explained: 'You know what caused this and it is accounted for.',
  benign: 'Not a problem, for example expected software.',
  needs_action: 'Something should be done about this.',
};

export function lsGet(key: string, fallback: string): string {
  try {
    return localStorage.getItem(key) ?? fallback;
  } catch {
    return fallback;
  }
}

export function lsSet(key: string, value: string): void {
  try {
    localStorage.setItem(key, value);
  } catch {
    /* storage unavailable: setting just won't persist */
  }
}

/** "CN=Microsoft Windows, O=Microsoft Corporation, ..." -> "Microsoft Windows". */
export function shortSigner(subject: string | null | undefined): string {
  if (!subject) return '';
  const m = /CN=("([^"]+)"|[^,]+)/.exec(subject);
  return (m ? (m[2] ?? m[1]) : subject).trim();
}

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];

function parts(ms: number, tz: Tz) {
  const d = new Date(ms);
  return tz === 'utc'
    ? { y: d.getUTCFullYear(), mo: d.getUTCMonth(), d: d.getUTCDate(), wd: d.getUTCDay(), h: d.getUTCHours(), mi: d.getUTCMinutes() }
    : { y: d.getFullYear(), mo: d.getMonth(), d: d.getDate(), wd: d.getDay(), h: d.getHours(), mi: d.getMinutes() };
}

/** "Wed 22 Oct 2026" */
export function fmtDay(ms: number, tz: Tz): string {
  const p = parts(ms, tz);
  return `${DAYS[p.wd]} ${p.d} ${MONTHS[p.mo]} ${p.y}`;
}

/** "22 Oct, 11:09" */
export function fmtShort(ms: number | null | undefined, tz: Tz): string {
  if (ms == null) return '—';
  const p = parts(ms, tz);
  return `${p.d} ${MONTHS[p.mo]}, ${pad(p.h)}:${pad(p.mi)}`;
}

/** "22 Oct" */
export function fmtDate(ms: number | null | undefined, tz: Tz): string {
  if (ms == null) return '—';
  const p = parts(ms, tz);
  return `${p.d} ${MONTHS[p.mo]}`;
}

/** Case folders are named HOST_YYYYMMDD_HHMMSS (+ _analysis); turn that into something readable. */
export function caseTitle(name: string): { host: string; when: number | null } {
  const m = /^(.*)_(\d{4})(\d{2})(\d{2})_(\d{2})(\d{2})(\d{2})(?:_analysis)?$/.exec(name);
  if (!m) return { host: name.replace(/_analysis$/, ''), when: null };
  return { host: m[1], when: new Date(+m[2], +m[3] - 1, +m[4], +m[5], +m[6], +m[7]).getTime() };
}

/** "Microsoft-Windows-Windows Defender/Operational" -> "Defender log". */
export function sourceLabel(name: string): string {
  const n = name.replace(/^Microsoft-Windows-/, '').replace(/\/Operational$/, '');
  const map: Record<string, string> = {
    'Windows Defender': 'Defender',
    PowerShell: 'PowerShell',
    'WMI-Activity': 'WMI activity',
    TaskScheduler: 'Task Scheduler',
    Security: 'Security',
    System: 'System',
    Application: 'Application',
    'TerminalServices-LocalSessionManager': 'Remote Desktop sessions',
    'TerminalServices LocalSessionManager': 'Remote Desktop sessions',
    'Windows Firewall With Advanced Security/Firewall': 'Windows Firewall',
    'Windows Firewall With Advanced Security': 'Windows Firewall',
  };
  const hit = map[n] ?? map[n.replace(/-/g, ' ')];
  if (hit) return hit;
  if (/^Windows Firewall With Advanced Security/i.test(n)) return 'Windows Firewall';
  return n.replace(/-/g, ' ');
}

const STEP_LABEL: Record<string, string> = {
  eventlog_export: 'exporting event logs',
  eventlog_highlights: 'summarizing important events',
  eventlog_coverage: 'measuring log coverage',
  prefetch: 'Prefetch (what ran)',
  hives_amcache_srum: 'registry hives, Amcache and SRUM',
};

/** Collector messages are technical; show people a plain-language version (the original stays available as a tooltip). */
export function friendlyGap(text: string): string {
  const t = text.replace(/^collector:\s*/, '').trim();
  let m: RegExpExecArray | null;
  if (/quser\.exe/i.test(t)) return 'The list of logged-on sessions is not available on this edition of Windows.';
  if (/Sysmon.*not exported/i.test(t)) return 'No Sysmon log was found (Sysmon is not installed).';
  if (/eventlog_coverage.*null-valued/i.test(t)) return 'Log coverage could not be measured for this scan.';
  if ((m = /^(\w+): skipped, not elevated/i.exec(t))) return `Skipped because the scan was not run as administrator: ${STEP_LABEL[m[1]] ?? m[1]}.`;
  if ((m = /^evtx (.+): not exported/i.exec(t))) return `Event log not available: ${sourceLabel(m[1])}.`;
  if ((m = /stopped early in (.+) \(time budget\)/i.exec(t))) return `Stopped searching ${m[1]} early to keep the scan quick.`;
  if ((m = /^data\/(\w+)\.json is missing/i.exec(t))) return `Some checks were skipped because "${m[1].replace(/_/g, ' ')}" was not collected.`;
  return t;
}

const MONTH_INDEX: Record<string, number> = Object.fromEntries(MONTHS.map((m, i) => [m, i]));

/** Backend sentences carry UTC times ("10 Oct 2026 17:06 UTC"); show them in this computer's local time instead. */
export function localizeText(text: string | null | undefined): string {
  return (text ?? '').replace(/(\d{1,2}) ([A-Z][a-z]{2}) (\d{4}) (\d{2}):(\d{2}) UTC/g, (whole, d, mon, y, h, mi) => {
    const m = MONTH_INDEX[mon];
    if (m === undefined) return whole;
    const t = new Date(Date.UTC(+y, m, +d, +h, +mi));
    return `${t.getDate()} ${MONTHS[t.getMonth()]} ${t.getFullYear()} ${pad(t.getHours())}:${pad(t.getMinutes())}`;
  });
}
