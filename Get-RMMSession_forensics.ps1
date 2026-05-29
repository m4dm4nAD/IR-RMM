<#
.SYNOPSIS
    Deep forensics for the "fake service desk talks user into installing a
    remote-access tool" vishing scenario (AnyDesk / TeamViewer / LogMeIn /
    Quick Assist / ScreenConnect).
 
.DESCRIPTION
    Generic "is it installed" detection is weak here because these are legit,
    signed tools. The evidence that the attack actually happened lives in each
    tool's INCOMING-CONNECTION log: it records the remote side's tool ID and the
    session timestamps. This script parses those logs, flags UNATTENDED-ACCESS
    config (the attacker's way back in), surfaces Quick Assist usage, and pulls
    the post-session timeline events (account creation, etc.) so you can see what
    the attacker did once connected.
 
    Read-only. Preserve evidence before remediating. Run elevated.
 
.NOTES
    Defensive IR use only. PowerShell 5.1+ / 7.x.
#>
 
[CmdletBinding()]
param(
    [int]$RecentDays = 14,
    [string]$ReportPath = "$env:USERPROFILE\Desktop\rmm_session_forensics.txt"
)
 
$ErrorActionPreference = 'SilentlyContinue'
$cutoff = (Get-Date).AddDays(-$RecentDays)
$out = New-Object System.Text.StringBuilder
function W { param($s) [void]$out.AppendLine($s); Write-Host $s }
 
W "================================================================"
W " RMM / REMOTE-ACCESS SESSION FORENSICS"
W " Host: $env:COMPUTERNAME   Generated: $(Get-Date)   Window: ${RecentDays}d"
W "================================================================`n"
 
# ---------------------------------------------------------------------------
# 1. ANYDESK  — connection_trace.txt logs every Incoming/Outgoing session
# ---------------------------------------------------------------------------
W "--- AnyDesk -----------------------------------------------------"
$adTraces = @(
    "$env:ProgramData\AnyDesk\connection_trace.txt"
) + (Get-ChildItem "C:\Users\*\AppData\Roaming\AnyDesk\connection_trace.txt").FullName
 
$adFound = $false
foreach ($t in ($adTraces | Where-Object { $_ -and (Test-Path $_) })) {
    $adFound = $true
    W "  Connection log: $t"
    Get-Content $t | Where-Object { $_ -match '\S' } | ForEach-Object {
        $line = $_.Trim()
        # Incoming sessions are the ones that matter for a vishing victim
        if ($line -match '(?i)incoming') {
            W "    [INCOMING] $line"
        } else {
            W "    [other]    $line"
        }
    }
}
# Unattended access = a set access password => attacker can return without prompt
$adConfs = @("$env:ProgramData\AnyDesk\system.conf") +
           (Get-ChildItem "C:\Users\*\AppData\Roaming\AnyDesk\system.conf").FullName +
           (Get-ChildItem "C:\Users\*\AppData\Roaming\AnyDesk\user.conf").FullName
foreach ($c in ($adConfs | Where-Object { $_ -and (Test-Path $_) })) {
    $hit = Select-String -Path $c -Pattern 'pwd_hash|pwd_salt|token_salt|ad.security' -ErrorAction SilentlyContinue
    if ($hit) {
        W "  [!!] UNATTENDED-ACCESS likely configured in $c"
        W "       (an access password/token is set — attacker may be able to reconnect)"
    }
}
if (-not $adFound) { W "  not present" }
W ""
 
# ---------------------------------------------------------------------------
# 2. TEAMVIEWER — Connections_incoming.txt is the smoking gun for vishing
#    cols: TeamViewerID  DisplayName  Start  End  LocalUser  Type  GUID
# ---------------------------------------------------------------------------
W "--- TeamViewer --------------------------------------------------"
$tvIncoming = @(
    "$env:ProgramFiles\TeamViewer\Connections_incoming.txt",
    "${env:ProgramFiles(x86)}\TeamViewer\Connections_incoming.txt"
) | Where-Object { Test-Path $_ }
 
$tvFound = $false
foreach ($f in $tvIncoming) {
    $tvFound = $true
    W "  Incoming connections log: $f"
    Get-Content $f | Where-Object { $_ -match '\S' } | ForEach-Object {
        $p = $_ -split "`t" | Where-Object { $_ -ne '' }
        if ($p.Count -ge 4) {
            W "    [INCOMING] ID=$($p[0])  name='$($p[1])'  start=$($p[2])  end=$($p[3])  user=$($p[4])  type=$($p[5])"
        } else {
            W "    [INCOMING] $_"
        }
    }
}
# Unattended personal password set?
foreach ($rk in @('HKLM:\SOFTWARE\TeamViewer','HKLM:\SOFTWARE\WOW6432Node\TeamViewer')) {
    $tv = Get-ItemProperty $rk
    if ($tv -and ($tv.SecurityPasswordAES -or $tv.SecurityPasswordExported -or $tv.OptionsPasswordAES)) {
        W "  [!!] TeamViewer UNATTENDED password appears set ($rk) — possible attacker re-entry path"
    }
}
if (-not $tvFound) { W "  not present" }
W ""
 
# ---------------------------------------------------------------------------
# 3. LOGMEIN / GoToAssist / Rescue — often a one-time applet, not an install
# ---------------------------------------------------------------------------
W "--- LogMeIn / GoToAssist / Rescue -------------------------------"
$lmiFound = $false
# Installed footprint
if (Test-Path "$env:ProgramData\LogMeIn") { $lmiFound = $true; W "  Install dir present: $env:ProgramData\LogMeIn (logs under \Logs)" }
# The Rescue/applet pattern: LMIR*.exe, Support-LogMeInRescue.exe, GoToAssist downloaded recently
$appletDirs = @("$env:USERPROFILE\Downloads") + (Get-ChildItem "C:\Users\*\Downloads").FullName + @($env:TEMP)
foreach ($d in ($appletDirs | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique)) {
    Get-ChildItem $d -File | Where-Object {
        $_.Name -match '(?i)(LMIR|LogMeIn|Rescue|GoToAssist|Support-LogMeIn|getsupport)' -and $_.LastWriteTime -gt $cutoff
    } | ForEach-Object {
        $lmiFound = $true
        W "  [!!] One-time remote-support applet: $($_.FullName)  (downloaded $($_.LastWriteTime))"
    }
}
if (-not $lmiFound) { W "  not present" }
W ""
 
# ---------------------------------------------------------------------------
# 4. SCREENCONNECT / CONNECTWISE CONTROL — service name carries the relay ID
# ---------------------------------------------------------------------------
W "--- ScreenConnect / ConnectWise Control -------------------------"
$scFound = $false
Get-CimInstance Win32_Service | Where-Object { $_.Name -match '(?i)screenconnect' -or $_.PathName -match '(?i)screenconnect' } | ForEach-Object {
    $scFound = $true
    W "  [!!] Service: $($_.Name)  state=$($_.State)"
    W "       path: $($_.PathName)"
    W "       (the instance/relay token in the name maps to the operator — record it)"
}
Get-ChildItem "C:\Program Files (x86)\ScreenConnect Client*" -Directory | ForEach-Object {
    $scFound = $true; W "  Client dir: $($_.FullName)"
}
if (-not $scFound) { W "  not present" }
W ""
 
# ---------------------------------------------------------------------------
# 5. QUICK ASSIST — Microsoft-native, the current top vishing vector
# ---------------------------------------------------------------------------
W "--- Quick Assist (Microsoft) ------------------------------------"
$qa = Get-AppxPackage -Name 'MicrosoftCorporationII.QuickAssist'
if ($qa) {
    W "  Quick Assist installed: $($qa.PackageFullName)"
    # process-creation events for quickassist.exe (needs Audit Process Creation / 4688 logging)
    $ev = Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4688; StartTime=$cutoff } |
          Where-Object { $_.Message -match '(?i)quickassist' }
    if ($ev) {
        W "  [!!] quickassist.exe execution(s) in window (Security 4688):"
        $ev | Select-Object -First 20 | ForEach-Object { W "       $($_.TimeCreated)" }
    } else {
        W "  (no 4688 process-creation hits — enable Audit Process Creation for this signal)"
    }
    W "  Also review:  Microsoft-Windows-RemoteAssistance/Operational  log for session activity."
} else {
    W "  not present"
}
W ""
 
# ---------------------------------------------------------------------------
# 6. POST-SESSION TIMELINE — what the operator did once connected
#    Correlate these against the connection timestamps above.
# ---------------------------------------------------------------------------
W "--- Post-session activity (correlate with connection times) -----"
$timelineIds = @{
    4720 = 'Local account CREATED'
    4732 = 'Member added to a security-enabled local group (e.g. Administrators)'
    4728 = 'Member added to a security-enabled GLOBAL group'
    4724 = 'Password reset attempt'
    7045 = 'New service installed (System log)'
    4697 = 'Service installed (Security log)'
    1102 = 'Security log CLEARED (anti-forensics)'
}
foreach ($id in $timelineIds.Keys) {
    $log = if ($id -eq 7045) { 'System' } else { 'Security' }
    $evs = Get-WinEvent -FilterHashtable @{ LogName=$log; Id=$id; StartTime=$cutoff }
    if ($evs) {
        W "  [Event $id] $($timelineIds[$id]) — $($evs.Count) hit(s):"
        $evs | Select-Object -First 10 | ForEach-Object {
            $who = ($_.Message -split "`n" | Select-String 'Account Name|Service Name' | Select-Object -First 1)
            W "       $($_.TimeCreated)   $($who -replace '\s+',' ')"
        }
    }
}
W ""
 
# ---------------------------------------------------------------------------
W "----------------------------------------------------------------"
W " REMEDIATION (review evidence first)"
W "----------------------------------------------------------------"
W @"
 1. Record the remote tool ID(s) and session timestamps from the INCOMING logs
    above — that is your reportable attacker identifier and your timeline pivot.
 2. Kill any live session, then uninstall the tool through its own uninstaller;
    for ScreenConnect also: Stop-Service <svc>; sc.exe delete <svc>.
 3. If UNATTENDED ACCESS was flagged: that is a re-entry path. Remove it
    explicitly (clear the AnyDesk access password / TeamViewer unattended
    password) even after uninstall, and assume the host is reachable until you do.
 4. Walk the post-session timeline: disable/delete any account in event 4720,
    reverse group adds (4732/4728), reset passwords touched (4724), remove any
    service from 7045/4697. A 1102 (log cleared) means treat scope as larger.
 5. Rotate the victim user's credentials + any creds typed during the session;
    revoke tokens/sessions centrally; check the IdP for added MFA methods.
 6. Re-run to confirm the tool, the unattended-access config, and the rogue
    account are all gone.
"@
 
$out.ToString() | Set-Content -Path $ReportPath -Encoding UTF8
Write-Host "`n[+] Report written to: $ReportPath`n" -ForegroundColor Green
 