<#
.SYNOPSIS
  TraceLayer Phase 0 triage collector (Windows PowerShell 5.1+, no installs needed).
.DESCRIPTION
  Read-only snapshot of execution, network, persistence, logging and account state, plus
  copies of key forensic artifacts. Writes a case folder with a SHA-256 manifest and a
  collection log that records every gap (skipped/failed step).
  Run from an ELEVATED PowerShell for full coverage. Non-elevated runs still work but
  skip admin-only steps and say so in gaps.txt.
  Does not read or copy passwords, cookies or credential stores.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Collect-TraceLayer.ps1 -OutRoot E:\cases
#>
[CmdletBinding()]
param(
  [string]$OutRoot = (Join-Path $PSScriptRoot '..\cases'),
  [string]$CaseDir,          # explicit case folder (the app passes this so it can watch progress)
  [int]$RecentDays = 14,
  [switch]$SkipHashing,
  [switch]$Quiet             # no console output (used when started from the app)
)

$ErrorActionPreference = 'Continue'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$ts = Get-Date -Format 'yyyyMMdd_HHmmss'
if (-not (Test-Path $OutRoot)) { New-Item -ItemType Directory -Force -Path $OutRoot | Out-Null }
if ($CaseDir) { $case = $CaseDir } else { $case = Join-Path (Resolve-Path $OutRoot).Path "$($env:COMPUTERNAME)_$ts" }
foreach ($d in '', 'raw', 'evtx', 'data') { New-Item -ItemType Directory -Force -Path (Join-Path $case $d) | Out-Null }
$logPath = Join-Path $case 'collection_log.txt'
$gaps = New-Object System.Collections.Generic.List[string]
$sigCache = @{}

# Live progress lives OUTSIDE the case folder so it never ends up in (or breaks) the SHA-256 manifest.
$caseName = Split-Path $case -Leaf
$progPath = Join-Path (Split-Path $case -Parent) ".scan_$caseName.json"
$cancelPath = Join-Path (Split-Path $case -Parent) ".scan_$caseName.cancel"
$script:cancelled = $false
$script:stepNote = ''

function NowMs { [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() }

$planSteps = @(
  @{ id = 'system'; label = 'System and accounts'; group = 'System'; admin = $false },
  @{ id = 'installed_software'; label = 'Installed software'; group = 'System'; admin = $false },
  @{ id = 'processes'; label = 'Running processes and signatures'; group = 'Activity'; admin = $false },
  @{ id = 'network'; label = 'Network connections and DNS'; group = 'Activity'; admin = $false },
  @{ id = 'persistence_registry'; label = 'Startup registry keys'; group = 'Persistence'; admin = $false },
  @{ id = 'persistence_services'; label = 'Services'; group = 'Persistence'; admin = $false },
  @{ id = 'persistence_tasks'; label = 'Scheduled tasks'; group = 'Persistence'; admin = $false },
  @{ id = 'persistence_wmi_startup'; label = 'WMI and startup folders'; group = 'Persistence'; admin = $false },
  @{ id = 'logging_config'; label = 'Audit and logging settings'; group = 'Security'; admin = $false },
  @{ id = 'defender'; label = 'Defender state and exclusions'; group = 'Security'; admin = $false },
  @{ id = 'eventlog_export'; label = 'Export event logs'; group = 'History'; admin = $true },
  @{ id = 'eventlog_highlights'; label = 'Summarize important events'; group = 'History'; admin = $true },
  @{ id = 'eventlog_coverage'; label = 'Measure log coverage'; group = 'History'; admin = $true },
  @{ id = 'kernel_drivers'; label = 'Kernel drivers'; group = 'Persistence'; admin = $false },
  @{ id = 'prefetch'; label = 'Prefetch (what ran)'; group = 'History'; admin = $true },
  @{ id = 'hives_amcache_srum'; label = 'Registry hives, Amcache, SRUM'; group = 'History'; admin = $true },
  @{ id = 'user_artifacts'; label = 'User artifacts'; group = 'Files'; admin = $false },
  @{ id = 'browsers'; label = 'Browser extensions and history'; group = 'Files'; admin = $false },
  @{ id = 'recent_files'; label = 'Recently created programs and scripts'; group = 'Files'; admin = $false }
)
$prog = [ordered]@{ phase = 'collecting'; host = $env:COMPUTERNAME; caseDir = $case; elevated = $isAdmin; pid = $PID; startedMs = (NowMs); endedMs = $null; gaps = 0; steps = @() }
foreach ($s in $planSteps) {
  $prog.steps += [ordered]@{ id = $s.id; label = $s.label; group = $s.group; admin = $s.admin; state = 'pending'; startedMs = $null; endedMs = $null; note = '' }
}
function Write-Prog {
  try {
    $tmp = "$progPath.tmp"
    Set-Content -Path $tmp -Value ($prog | ConvertTo-Json -Depth 6) -Encoding UTF8
    Move-Item -Path $tmp -Destination $progPath -Force
  } catch { }  # progress is best-effort; never let it stop a collection
}
function Note([string]$t) { $script:stepNote = $t }

function Log($m) {
  $l = '[{0}] {1}' -f (Get-Date -Format 'o'), $m
  Add-Content -Path $logPath -Value $l -Encoding UTF8
  if (-not $Quiet) { Write-Host $l }
}
function Step([string]$name, [scriptblock]$body, [switch]$NeedAdmin) {
  $st = $prog.steps | Where-Object { $_.id -eq $name } | Select-Object -First 1
  if ($script:cancelled -or (Test-Path $cancelPath)) {
    $script:cancelled = $true; $st.state = 'cancelled'; $gaps.Add("${name}: cancelled by user"); Write-Prog; return
  }
  if ($NeedAdmin -and -not $isAdmin) {
    Log "SKIP  $name (needs admin)"; $gaps.Add("${name}: skipped, not elevated")
    $st.state = 'skipped'; $st.note = 'needs administrator'; $prog.gaps = $gaps.Count; Write-Prog; return
  }
  Log "START $name"
  $st.state = 'running'; $st.startedMs = (NowMs); $script:stepNote = ''; Write-Prog
  try { & $body; Log "OK    $name"; $st.state = 'done'; $st.note = $script:stepNote }
  catch { Log "FAIL  $name : $($_.Exception.Message)"; $gaps.Add("${name}: $($_.Exception.Message)"); $st.state = 'failed'; $st.note = $_.Exception.Message }
  $st.endedMs = (NowMs); $prog.gaps = $gaps.Count; Write-Prog
}
function Save([string]$name, $obj) {
  $arr = @($obj | Where-Object { $null -ne $_ })
  $json = if ($arr.Count -eq 0) { '[]' } else { ConvertTo-Json -InputObject $arr -Depth 5 }
  Set-Content -Path (Join-Path $case "data\$name.json") -Value $json -Encoding UTF8
}
function SaveText([string]$name, $text) { Set-Content -Path (Join-Path $case "raw\$name") -Value $text -Encoding UTF8 }
function Get-ExePath($cmd) {
  if (-not $cmd) { return $null }
  $c = [Environment]::ExpandEnvironmentVariables($cmd.Trim())
  if ($c.StartsWith('"')) { $e = $c.IndexOf('"', 1); if ($e -gt 0) { return $c.Substring(1, $e - 1) } }
  $m = [regex]::Match($c, '^(.+?\.(exe|sys|dll|bat|cmd|ps1|vbs|js))', 'IgnoreCase')
  if ($m.Success) { return $m.Groups[1].Value }
  return $c
}
function Get-FileInfoRich($p, [switch]$NoSignature) {
  if (-not $p -or -not (Test-Path -LiteralPath $p -PathType Leaf -ErrorAction SilentlyContinue)) { return [pscustomobject]@{ Path = $p; Exists = $false } }
  if ($sigCache.ContainsKey($p)) { return $sigCache[$p] }
  $h = $null
  if (-not $SkipHashing) { $h = (Get-FileHash -LiteralPath $p -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash }
  $s = $null
  if (-not $NoSignature) { $s = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction SilentlyContinue }
  $i = Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
  $o = [pscustomobject]@{
    Path = $p; Exists = $true; SHA256 = $h; SigStatus = $(if ($NoSignature) { "NotChecked" } else { "$($s.Status)" }); Signer = $s.SignerCertificate.Subject
    CreatedUtc = $i.CreationTimeUtc; ModifiedUtc = $i.LastWriteTimeUtc; Size = $i.Length
  }
  $sigCache[$p] = $o
  return $o
}
function Copy-Locked([string]$src, [string]$dst) {
  # Try a normal copy first; fall back to a VSS-backed copy for locked files (admin only).
  try { Copy-Item -LiteralPath $src -Destination $dst -Force -ErrorAction Stop; return }
  catch {
    if (-not $isAdmin) { throw }
    $out = & esentutl.exe /y $src /vss /d $dst 2>&1
    if (-not (Test-Path $dst)) { throw "VSS copy failed for ${src}: $($out -join ' ')" }
  }
}

Log "TraceLayer collector start. Host=$($env:COMPUTERNAME) User=$($env:USERNAME) Elevated=$isAdmin Case=$case"
if (-not $isAdmin) { Log 'WARNING: not elevated. Security log, SRUM, Prefetch, hives and VSS copies will be skipped.' }

# ---------------------------------------------------------------- system & accounts
Step 'system' {
  $os = Get-CimInstance Win32_OperatingSystem
  Save 'system' ([pscustomobject]@{
      Host = $env:COMPUTERNAME; User = $env:USERNAME; Elevated = $isAdmin
      CollectedUtc = (Get-Date).ToUniversalTime().ToString('o'); BootTime = $os.LastBootUpTime
      OS = $os.Caption; Build = $os.BuildNumber; TimeZone = (Get-TimeZone).Id; PSVersion = "$($PSVersionTable.PSVersion)"
    })
  Save 'local_users' (Get-LocalUser | Select-Object Name, Enabled, LastLogon, PasswordLastSet, Description)
  Save 'local_admins' (Get-LocalGroupMember -Group 'Administrators' | Select-Object Name, ObjectClass, PrincipalSource)
  $quser = Join-Path $env:SystemRoot 'System32\quser.exe'
  if (Test-Path $quser) { SaveText 'quser.txt' ((& $quser 2>&1) -join "`n") } else { $gaps.Add('quser.exe not present on this edition; logged-on sessions not captured') }
}

Step 'installed_software' {
  $paths = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
  Save 'installed_software' (Get-ItemProperty $paths -ErrorAction SilentlyContinue | Where-Object DisplayName |
      Select-Object DisplayName, DisplayVersion, Publisher, InstallDate, InstallLocation | Sort-Object InstallDate -Descending)
}

# ---------------------------------------------------------------- processes & network
Step 'processes' {
  $procs = Get-CimInstance Win32_Process
  $byId = @{}; foreach ($p in $procs) { $byId[[int]$p.ProcessId] = $p }
  $rows = foreach ($p in $procs) {
    $f = Get-FileInfoRich $p.ExecutablePath
    $par = $byId[[int]$p.ParentProcessId]
    [pscustomobject]@{
      PID = $p.ProcessId; Name = $p.Name; ParentPID = $p.ParentProcessId; ParentName = $par.Name
      Created = $p.CreationDate; Path = $p.ExecutablePath; CommandLine = $p.CommandLine
      SHA256 = $f.SHA256; Signature = $f.SigStatus; Signer = $f.Signer
    }
  }
  Save 'processes' $rows
  Note ("{0} processes, {1} not validly signed" -f @($rows).Count, @($rows | Where-Object { $_.Path -and $_.Signature -ne "Valid" }).Count)
}

Step 'network' {
  $names = @{}; Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $names[[int]$_.Id] = $_.ProcessName }
  Save 'tcp_connections' (Get-NetTCPConnection -ErrorAction SilentlyContinue | Select-Object State, LocalAddress, LocalPort, RemoteAddress, RemotePort, OwningProcess, @{n = 'Process'; e = { $names[[int]$_.OwningProcess] } }, CreationTime)
  Save 'udp_endpoints' (Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Select-Object LocalAddress, LocalPort, OwningProcess, @{n = 'Process'; e = { $names[[int]$_.OwningProcess] } })
  Save 'dns_cache' (Get-DnsClientCache -ErrorAction SilentlyContinue | Select-Object Entry, Name, Type, Data, TimeToLive)
  Copy-Item "$env:SystemRoot\System32\drivers\etc\hosts" (Join-Path $case 'raw\hosts.txt') -ErrorAction SilentlyContinue
  SaveText 'ipconfig.txt' ((ipconfig /all) -join "`n")
  SaveText 'arp.txt' ((arp -a) -join "`n")
  SaveText 'routes.txt' ((route print) -join "`n")
  SaveText 'winhttp_proxy.txt' ((netsh winhttp show proxy) -join "`n")
  SaveText 'firewall_profiles.txt' ((netsh advfirewall show allprofiles) -join "`n")
  Save 'smb_shares' (Get-SmbShare -ErrorAction SilentlyContinue | Select-Object Name, Path, Description)
  Note ("{0} TCP connections" -f @(Get-NetTCPConnection -ErrorAction SilentlyContinue).Count)
}

# ---------------------------------------------------------------- persistence
Step 'persistence_registry' {
  $keys = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
    'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon', 'HKCU:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon',
    'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'HKCU:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows',
    'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager', 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
  )
  $rows = foreach ($k in $keys) {
    $item = Get-ItemProperty -Path $k -ErrorAction SilentlyContinue
    if (-not $item) { continue }
    foreach ($prop in $item.PSObject.Properties) {
      if ($prop.Name -like 'PS*') { continue }
      [pscustomobject]@{ Key = $k; Name = $prop.Name; Value = "$($prop.Value)" }
    }
  }
  Save 'autorun_registry' $rows
  Note ("{0} startup entries" -f @($rows).Count)
  $ifeo = Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue |
    ForEach-Object { $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue; if ($p.Debugger -or $p.GlobalFlag -or $p.VerifierDlls) { [pscustomobject]@{ Image = $_.PSChildName; Debugger = $p.Debugger; GlobalFlag = $p.GlobalFlag; VerifierDlls = $p.VerifierDlls } } }
  Save 'ifeo' $ifeo
}

Step 'persistence_services' {
  $rows = foreach ($s in Get-CimInstance Win32_Service) {
    $exe = Get-ExePath $s.PathName
    $f = Get-FileInfoRich $exe
    [pscustomobject]@{
      Name = $s.Name; DisplayName = $s.DisplayName; State = $s.State; StartMode = $s.StartMode; Account = $s.StartName
      PathName = $s.PathName; ExePath = $exe; SHA256 = $f.SHA256; Signature = $f.SigStatus; Signer = $f.Signer; FileCreatedUtc = $f.CreatedUtc
    }
  }
  Save 'services' $rows
  Note ("{0} services" -f @($rows).Count)
}

Step 'persistence_tasks' {
  $rows = foreach ($t in Get-ScheduledTask -ErrorAction SilentlyContinue) {
    $info = Get-ScheduledTaskInfo -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction SilentlyContinue
    [pscustomobject]@{
      Path = $t.TaskPath + $t.TaskName; State = "$($t.State)"; Author = $t.Author; RunAs = $t.Principal.UserId
      Actions = (($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join ' ; ')
      Triggers = (($t.Triggers | ForEach-Object { $_.CimClass.CimClassName }) -join ',')
      LastRun = $info.LastRunTime; NextRun = $info.NextRunTime; Registered = $t.Date
    }
  }
  Save 'scheduled_tasks' $rows
  Note ("{0} scheduled tasks" -f @($rows).Count)
}

Step 'persistence_wmi_startup' {
  foreach ($c in '__EventFilter', '__EventConsumer', '__FilterToConsumerBinding') {
    Save "wmi_$c" (Get-CimInstance -Namespace root\subscription -ClassName $c -ErrorAction SilentlyContinue | Select-Object *)
  }
  $dirs = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp")
  $dirs += (Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object { Join-Path $_.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' })
  $rows = foreach ($d in $dirs) { Get-ChildItem $d -Force -ErrorAction SilentlyContinue | Select-Object FullName, CreationTimeUtc, LastWriteTimeUtc, Length }
  Save 'startup_folders' $rows
}

# ---------------------------------------------------------------- logging config & defender
Step 'logging_config' {
  SaveText 'auditpol.txt' ((auditpol /get /category:* 2>&1) -join "`n")
  $p = foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit',
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging',
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging',
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription') {
    $i = Get-ItemProperty $k -ErrorAction SilentlyContinue
    if ($i) { foreach ($x in $i.PSObject.Properties) { if ($x.Name -notlike 'PS*') { [pscustomobject]@{ Key = $k; Name = $x.Name; Value = "$($x.Value)" } } } }
    else { [pscustomobject]@{ Key = $k; Name = '(not configured)'; Value = '' } }
  }
  Save 'logging_policy' $p
  Save 'eventlog_sizes' (Get-WinEvent -ListLog Security, System, Application, 'Microsoft-Windows-PowerShell/Operational', 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue |
      Select-Object LogName, IsEnabled, RecordCount, FileSize, MaximumSizeInBytes, LogMode, LastWriteTime, OldestRecordNumber)
}

Step 'defender' {
  Save 'defender_status' (Get-MpComputerStatus -ErrorAction SilentlyContinue | Select-Object *)
  $pref = Get-MpPreference -ErrorAction SilentlyContinue
  Save 'defender_exclusions' ([pscustomobject]@{ Paths = $pref.ExclusionPath; Extensions = $pref.ExclusionExtension; Processes = $pref.ExclusionProcess; DisableRealtime = $pref.DisableRealtimeMonitoring })
  Save 'defender_detections' (Get-MpThreatDetection -ErrorAction SilentlyContinue | Select-Object *)
  Save 'defender_threats' (Get-MpThreat -ErrorAction SilentlyContinue | Select-Object *)
  Note ("{0} exclusion(s) configured" -f (@($pref.ExclusionPath | Where-Object { $_ }).Count + @($pref.ExclusionExtension | Where-Object { $_ }).Count + @($pref.ExclusionProcess | Where-Object { $_ }).Count))
}

# ---------------------------------------------------------------- event logs
Step 'eventlog_export' -NeedAdmin {
  $channels = 'Security', 'System', 'Application', 'Microsoft-Windows-PowerShell/Operational', 'Windows PowerShell',
  'Microsoft-Windows-TaskScheduler/Operational', 'Microsoft-Windows-Windows Defender/Operational',
  'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational', 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational',
  'Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational', 'Microsoft-Windows-WMI-Activity/Operational',
  'Microsoft-Windows-Sysmon/Operational', 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall',
  'Microsoft-Windows-DNS-Client/Operational', 'Microsoft-Windows-Bits-Client/Operational', 'Microsoft-Windows-WinRM/Operational',
  'Microsoft-Windows-SMBServer/Security', 'Microsoft-Windows-AppLocker/EXE and DLL', 'Microsoft-Windows-CodeIntegrity/Operational'
  $exported = 0
  foreach ($c in $channels) {
    $dst = Join-Path $case ('evtx\' + ($c -replace '/', '%4') + '.evtx')
    $out = & wevtutil.exe epl $c $dst /ow:true 2>&1
    if ($LASTEXITCODE -ne 0) { Log "  evtx '$c' not exported: $($out -join ' ')"; $gaps.Add("evtx ${c}: not exported") } else { $exported++ }
    Note ("{0} of {1} logs exported" -f $exported, $channels.Count)
    $st = $prog.steps | Where-Object { $_.id -eq 'eventlog_export' } | Select-Object -First 1; $st.note = $script:stepNote; Write-Prog
  }
}

Step 'eventlog_highlights' -NeedAdmin {
  $start = (Get-Date).AddDays(-30)
  $q = @(
    @{ Log = 'Security'; Id = 1102, 4720, 4722, 4724, 4728, 4732, 4756, 4698, 4699, 4702, 4697, 4719, 4740, 4672 },
    @{ Log = 'System'; Id = 1, 12, 13, 104, 7045, 7040, 7036, 6005, 6006, 41, 1074 },
    @{ Log = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1006, 1007, 1008, 1116, 1117, 1118, 1119, 5001, 5007, 5010, 5012 },
    @{ Log = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104 },
    @{ Log = 'Microsoft-Windows-WMI-Activity/Operational'; Id = 5857, 5858, 5859, 5860, 5861 },
    @{ Log = 'Microsoft-Windows-TaskScheduler/Operational'; Id = 106, 140, 141, 200, 201 }
  )
  $all = foreach ($f in $q) {
    Get-WinEvent -FilterHashtable @{ LogName = $f.Log; Id = $f.Id; StartTime = $start } -MaxEvents 3000 -ErrorAction SilentlyContinue |
      Select-Object TimeCreated, LogName, Id, ProviderName, @{n = 'Message'; e = { ($_.Message -split "`n")[0..6] -join ' | ' } }
  }
  Save 'event_highlights_30d' ($all | Sort-Object TimeCreated)
  $logons = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624, 4625; StartTime = $start } -MaxEvents 8000 -ErrorAction SilentlyContinue | ForEach-Object {
    $x = [xml]$_.ToXml(); $d = @{}; foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
    [pscustomobject]@{ Time = $_.TimeCreated; Id = $_.Id; User = $d['TargetUserName']; Domain = $d['TargetDomainName']; LogonType = $d['LogonType']; SourceIP = $d['IpAddress']; Process = $d['ProcessName']; Workstation = $d['WorkstationName'] }
  } | Where-Object { $_.LogonType -in '3', '10', '2', '7', '9', '11' -or $_.Id -eq 4625 }
  Save 'logons_30d' $logons
  Note ("{0} events, {1} logons summarized" -f @($all).Count, @($logons).Count)
}

Step 'eventlog_coverage' -NeedAdmin {
  # First/last record of every exported log, so the analyzer knows exactly which time range each log can speak for.
  $rows = foreach ($f in Get-ChildItem (Join-Path $case 'evtx') -Filter *.evtx) {
    $first = Get-WinEvent -Path $f.FullName -Oldest -MaxEvents 1 -ErrorAction SilentlyContinue
    $last = Get-WinEvent -Path $f.FullName -MaxEvents 1 -ErrorAction SilentlyContinue
    $fu = $null; $lu = $null
    if ($first) { $fu = $first.TimeCreated.ToUniversalTime() }
    if ($last) { $lu = $last.TimeCreated.ToUniversalTime() }
    [pscustomobject]@{ Log = ($f.BaseName -replace '%4', '/'); FirstUtc = $fu; LastUtc = $lu; SizeBytes = $f.Length; Empty = (-not $first) }
  }
  Save 'eventlog_coverage' $rows
  Note ("{0} logs measured" -f @($rows).Count)
}

Step 'kernel_drivers' {
  # Snapshot of every driver and whether its file exists now (drivers dropped in Temp are often deleted afterwards).
  $rows = foreach ($d in Get-CimInstance Win32_SystemDriver) {
    $exe = Get-ExePath $d.PathName
    if ($exe) { $exe = $exe -replace '^\\\?\?\\', '' }
    if ($exe -and $exe -notmatch '^[A-Za-z]:\\') { $exe = Join-Path $env:SystemRoot ($exe -replace '^\\SystemRoot\\', '' -replace '^system32\\', 'System32\') }
    $f = Get-FileInfoRich $exe
    [pscustomobject]@{ Name = $d.Name; DisplayName = $d.DisplayName; State = $d.State; StartMode = $d.StartMode; PathName = $d.PathName; ResolvedPath = $exe; FileExists = $f.Exists; SHA256 = $f.SHA256; Signature = $f.SigStatus; Signer = $f.Signer }
  }
  Save 'kernel_drivers' $rows
  Note ("{0} drivers" -f @($rows).Count)
}

# ---------------------------------------------------------------- execution artifacts
Step 'prefetch' -NeedAdmin {
  $dst = Join-Path $case 'raw\Prefetch'; New-Item -ItemType Directory -Force -Path $dst | Out-Null
  Copy-Item "$env:SystemRoot\Prefetch\*.pf" $dst -Force -ErrorAction Stop
  Note ("{0} prefetch files" -f @(Get-ChildItem $dst -Filter *.pf).Count)
}
Step 'hives_amcache_srum' -NeedAdmin {
  foreach ($h in 'SYSTEM', 'SOFTWARE') { & reg.exe save "HKLM\$h" (Join-Path $case "raw\$h.hiv") /y | Out-Null }
  & reg.exe save 'HKCU' (Join-Path $case 'raw\HKCU_current_user.hiv') /y | Out-Null
  & reg.exe save 'HKCU\Software\Classes' (Join-Path $case 'raw\HKCU_Classes_usrclass.hiv') /y | Out-Null
  Copy-Locked "$env:SystemRoot\appcompat\Programs\Amcache.hve" (Join-Path $case 'raw\Amcache.hve')
  Copy-Locked "$env:SystemRoot\System32\sru\SRUDB.dat" (Join-Path $case 'raw\SRUDB.dat')
  SaveText 'usn_journal_C.txt' ((fsutil usn queryjournal C:) -join "`n")
}

Step 'user_artifacts' {
  $rows = foreach ($u in Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue) {
    $h = Join-Path $u.FullName 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
    if (Test-Path -LiteralPath $h) {
      Copy-Item -LiteralPath $h (Join-Path $case "raw\pshistory_$($u.Name).txt") -ErrorAction SilentlyContinue
      [pscustomobject]@{ User = $u.Name; Artifact = 'PowerShell history'; Path = $h }
    }
    $recent = Join-Path $u.FullName 'AppData\Roaming\Microsoft\Windows\Recent'
    Get-ChildItem $recent -Force -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-$RecentDays) } |
      ForEach-Object { [pscustomobject]@{ User = $u.Name; Artifact = 'Recent item'; Path = $_.FullName; Modified = $_.LastWriteTimeUtc } }
  }
  Save 'user_artifacts' $rows
  Note ("{0} items" -f @($rows).Count)
}

Step 'browsers' {
  $roots = @{ Chrome = "$env:LOCALAPPDATA\Google\Chrome\User Data"; Edge = "$env:LOCALAPPDATA\Microsoft\Edge\User Data"; Brave = "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data"; Opera = "$env:APPDATA\Opera Software\Opera Stable" }
  $ext = foreach ($b in $roots.Keys) {
    $root = $roots[$b]; if (-not (Test-Path $root)) { continue }
    foreach ($prof in Get-ChildItem $root -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'Default' -or $_.Name -like 'Profile *' }) {
      foreach ($m in Get-ChildItem (Join-Path $prof.FullName 'Extensions') -Recurse -Filter manifest.json -Depth 2 -ErrorAction SilentlyContinue) {
        $j = Get-Content -LiteralPath $m.FullName -Raw -ErrorAction SilentlyContinue | ConvertFrom-Json -ErrorAction SilentlyContinue
        $id = $m.Directory.Parent.Name
        [pscustomobject]@{ Browser = $b; Profile = $prof.Name; ExtensionId = $id; Name = $j.name; Version = $j.version; Permissions = ($j.permissions -join ','); HostPermissions = ($j.host_permissions -join ','); Installed = $m.Directory.CreationTimeUtc }
      }
      # History DB has the download table; copy only History (no cookies / passwords / tokens)
      $hist = Join-Path $prof.FullName 'History'
      if (Test-Path -LiteralPath $hist) {
        try { Copy-Locked $hist (Join-Path $case "raw\${b}_$($prof.Name -replace ' ','_')_History.sqlite") } catch { $gaps.Add("browser history ${b}/$($prof.Name): $($_.Exception.Message)") }
      }
    }
  }
  Save 'browser_extensions' $ext
  Note ("{0} extensions" -f @($ext).Count)
}

Step 'recent_files' {
  $since = (Get-Date).AddDays(-$RecentDays)
  $roots = @("$env:USERPROFILE\Downloads", "$env:USERPROFILE\Desktop", "$env:USERPROFILE\Documents", "$env:APPDATA", "$env:LOCALAPPDATA\Temp", "$env:LOCALAPPDATA\Programs", "$env:ProgramData", 'C:\Users\Public', "$env:SystemRoot\Temp")
  $ext = '.exe', '.dll', '.scr', '.bat', '.cmd', '.ps1', '.vbs', '.vbe', '.js', '.jse', '.hta', '.lnk', '.msi', '.jar', '.iso', '.img', '.zip', '.7z', '.rar', '.sys', '.cpl', '.wsf'
  # Signature checks cost ~0.15 s each, so only run them on real binaries; scripts, links and archives are still hashed.
  $binaryExt = ".exe", ".dll", ".sys", ".scr", ".msi", ".cpl", ".jar"
  # Walk folders ourselves so big dependency/cache trees are skipped instead of traversed, and give each
  # root a time budget so one huge folder cannot stall the whole scan.
  $skipDirs = 'node_modules', '.git', '.angular', 'target', '__pycache__', 'Cache', 'Code Cache', 'GPUCache', 'CachedData', 'Crashpad', 'IndexedDB', 'Service Worker', 'blob_storage', 'Packages', '.cargo', '.rustup', 'WinGet'
  $truncated = New-Object System.Collections.Generic.List[string]
  $hits = foreach ($r in $roots) {
    if (-not (Test-Path $r)) { continue }
    $deadline = [DateTime]::UtcNow.AddSeconds(40)
    $stack = New-Object System.Collections.Generic.Stack[string]; $stack.Push($r); $found = 0
    while ($stack.Count -gt 0 -and $found -lt 400) {
      if ([DateTime]::UtcNow -gt $deadline) { $truncated.Add($r); break }
      foreach ($i in (Get-ChildItem -LiteralPath $stack.Pop() -Force -ErrorAction SilentlyContinue)) {
        if ($i.PSIsContainer) {
          if (($skipDirs -notcontains $i.Name) -and -not ($i.Attributes -band [IO.FileAttributes]::ReparsePoint)) { $stack.Push($i.FullName) }
        } elseif (($ext -contains $i.Extension.ToLower()) -and ($i.CreationTime -gt $since -or $i.LastWriteTime -gt $since)) { $found++; $i }
      }
    }
  }
  foreach ($t in $truncated) { $gaps.Add("recent_files: stopped early in $t (time budget)") }
  $rows = foreach ($f in ($hits | Select-Object -First 800)) {
    $info = if ($binaryExt -contains $f.Extension.ToLower()) { Get-FileInfoRich $f.FullName } else { Get-FileInfoRich $f.FullName -NoSignature }
    $zone = $null; try { $zone = (Get-Content -LiteralPath $f.FullName -Stream Zone.Identifier -ErrorAction Stop) -join ' ; ' } catch {}
    [pscustomobject]@{ Path = $f.FullName; CreatedUtc = $f.CreationTimeUtc; ModifiedUtc = $f.LastWriteTimeUtc; Size = $f.Length; SHA256 = $info.SHA256; Signature = $info.SigStatus; Signer = $info.Signer; ZoneIdentifier = $zone }
  }
  Save "recent_executable_like_files_${RecentDays}d" $rows
  Note ("{0} files" -f @($rows).Count)
}

# ---------------------------------------------------------------- manifest
$gapText = if ($gaps.Count -eq 0) { 'No gaps recorded.' } else { $gaps -join "`n" }
Set-Content -Path (Join-Path $case 'gaps.txt') -Value $gapText -Encoding UTF8
Log "Collection finished. Gaps: $($gaps.Count). Writing manifest."
$prog.phase = 'sealing'; $prog.gaps = $gaps.Count; Write-Prog
# Per-step timings travel with the case as evidence of what the collector did and when.
$endedMs = NowMs
Set-Content -Path (Join-Path $case 'scan_summary.json') -Value ([ordered]@{ startedMs = $prog.startedMs; endedMs = $endedMs; elevated = $isAdmin; cancelled = $script:cancelled; steps = $prog.steps } | ConvertTo-Json -Depth 6) -Encoding UTF8
$manifest = Join-Path $case 'manifest.sha256'
$root = $case.TrimEnd('\') + '\'
Get-ChildItem $case -Recurse -File | Where-Object { $_.FullName -ne $manifest } | ForEach-Object {
  $h = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
  '{0} *{1}' -f $h, $_.FullName.Substring($root.Length)
} | Set-Content -Path $manifest -Encoding ASCII
$prog.phase = if ($script:cancelled) { 'cancelled' } else { 'done' }; $prog.endedMs = (NowMs); Write-Prog
if (-not $Quiet) {
  Write-Host ''
  Write-Host "Case folder: $case"
  Write-Host "Gaps: $($gaps.Count) (see gaps.txt)"
  Write-Host "Verify later with: .\Verify-Case.ps1 -Case `"$case`""
}
