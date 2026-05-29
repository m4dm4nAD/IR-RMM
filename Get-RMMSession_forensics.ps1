<#
.SYNOPSIS
    Personal-laptop triage module for ClickFix / fake-service-desk fallout:
    the ClickFix execution trail, remote-access/RMM abuse, persistence,
    dropped payloads, Defender tampering, browser artifacts (infostealer
    target), and hosts/DNS/proxy hijacks.

.DESCRIPTION
    On a personal machine the attacker's prize is the browser (saved passwords,
    cookies/session tokens) and the user's web accounts, but the fake-IT angle
    also drops payloads, installs remote-access tooling, and disables defenses.
    This module:
      - copies the credential/cookie/autofill SQLite DBs to an evidence folder
        (they're locked while the browser runs) and flags recent modification,
      - parses each Chromium profile's Preferences JSON for push-notification
        grants and NON-webstore (sideloaded) extensions,
      - scans browser history + downloads (if sqlite3.exe is available) for
        scam-lure keywords and recently dropped payloads,
      - checks the hosts file, DNS servers, and WinINET proxy/PAC for hijacks,
      - recovers the ClickFix execution trail (Win+R RunMRU, PSReadLine history,
        PowerShell 4104 script-block logs),
      - detects remote-access / RMM tools (AnyDesk, TeamViewer, ScreenConnect,
        Quick Assist, NetSupport, ...) and preserves their connection logs,
      - reviews persistence (Run keys, startup, scheduled tasks, services),
        recently dropped executables (with Mark-of-the-Web source URL),
        Microsoft Defender exclusions / disabled state,
      - checks browser force-install policies + shortcut (.lnk) arg tampering,
        recently-issued rogue root certificates, new local users / admins,
        RDP state, remote-access firewall allows, and live RMM connections.

    Read-only against evidence. Defensive personal-IR use. PowerShell 5.1+/7.x.
    Several checks (event logs, Defender state, scheduled tasks) want an
    elevated session for complete results.
#>
 
[CmdletBinding()]
param(
    [int]$RecentDays = 14,
    [string]$EvidenceDir = "$env:USERPROFILE\Desktop\triage_evidence",
    [string]$ReportPath  = "$env:USERPROFILE\Desktop\personal_browser_triage.txt"
)
 
$ErrorActionPreference = 'SilentlyContinue'
$cutoff = (Get-Date).AddDays(-$RecentDays)
New-Item -ItemType Directory -Force -Path $EvidenceDir | Out-Null
$out = New-Object System.Text.StringBuilder
$script:alertCount = 0

# Emit one line to BOTH the report file (plain text) and the console (colored by level).
function Emit {
    param(
        [string]$Text = '',
        [ValidateSet('plain','head','alert','warn','ok','info')]$Level = 'plain'
    )
    [void]$out.AppendLine($Text)
    $color = switch ($Level) {
        'head'  { 'Cyan' }
        'alert' { 'Red' }
        'warn'  { 'Yellow' }
        'ok'    { 'DarkGray' }
        'info'  { 'Gray' }
        default { $null }
    }
    if ($color) { Write-Host $Text -ForegroundColor $color } else { Write-Host $Text }
}

# Backward-compatible plain writer.
function W { param($s) Emit $s }

# A tagged finding, indented and prefixed with a fixed-width severity tag so columns align.
function Finding {
    param(
        [ValidateSet('alert','warn','ok','info')]$Level,
        [string]$Msg,
        [int]$Indent = 4
    )
    if ($Level -eq 'alert') { $script:alertCount++ }
    $tag = switch ($Level) {
        'alert' { '[ALERT]' }
        'warn'  { '[WARN] ' }
        'ok'    { '[ OK  ]' }
        'info'  { '[INFO] ' }
    }
    Emit ((' ' * $Indent) + "$tag $Msg") $Level
}

# A section divider header.
function Section { param([string]$Title) Emit ''; Emit ("--- $Title ").PadRight(64,'-') 'head' }
 
# scam-lure keywords seen in ClickFix / tech-support-scam URLs & titles
$lureWords = 'captcha|verify.?you.?are.?human|cloudflare|ray.?id|not.?a.?robot|' +
             'windows.?defender.?alert|your.?computer.?is.?infected|microsoft.?support|' +
             'call.?(now|this.?number|toll.?free)|virus.?detected|firewall.?blocked|' +
             'gift.?card|gofile|anonfiles|transfer\.sh|mega\.nz|' +
             # refund / invoice tech-support-scam lures
             'geek.?squad|norton|mcafee|paypal|subscription.?renew|your.?refund|' +
             'do.?not.?(turn.?off|shut.?down)|call.?to.?cancel|auto.?renewal|' +
             # remote-access tools pushed by fake "support"
             'anydesk|teamviewer|ultraviewer|quick.?assist|getscreen|rustdesk|supremo|' +
             # modern payload / tunnel hosts
             'trycloudflare\.com|ngrok|discord(app)?\.com/.+/attachments|pastebin|' +
             'raw\.githubusercontent|catbox\.moe|file\.io|bit\.ly|tinyurl'

# Suspicious command-line tokens - used to grade RunMRU, PowerShell history,
# script-block logs, Run keys, scheduled tasks, services and shortcuts.
$execIOC = 'powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|' +
           'curl|wget|certutil|bitsadmin|msiexec|-enc\b|-encodedcommand|frombase64string|' +
           'iex\b|invoke-expression|invoke-webrequest|downloadstring|downloadfile|' +
           'webclient|start-process|add-mppreference|-w\s+h(idden)?|-windowstyle\s+hidden|schtasks'

# Known remote-access / RMM products abused by fake-service-desk operators.
$rmmNames = @(
    'anydesk','teamviewer','connectwise','screenconnect','splashtop','atera','netsupport',
    'zohoassist','rustdesk','ultraviewer','supremo','action1','syncro','dwagent','dwservice',
    'pulseway','logmein','remoteutilities','gotoassist','getscreen','quickassist','dameware'
)
$rmmPattern = ($rmmNames -join '|')

# Executable / archive payload extensions for download + dropped-file checks.
$payloadExt = '\.(exe|msi|bat|cmd|ps1|psm1|vbs|js|jse|hta|scr|com|pif|lnk|zip|7z|rar|iso|img)(\b|$)'

# ClickFix lure "tells" - the fake-verification text padded into the pasted
# command so the victim trusts it. The green-check glyphs are built from char
# codes at runtime so this file stays pure ASCII (PS 5.1 / older consoles).
$checkGlyphs = -join ([char]0x2705, [char]0x2713, [char]0x2714)   # green-check marks
$clickfixTell = "[$checkGlyphs]|not\s*a\s*robot|i\s*am\s*(not\s*a\s*robot|human)|" +
                'verification\s*(id|code)|ray\s*id|cloudflare|captcha|turnstile|' +
                'press\s*win(dows)?\s*\+?\s*r|hold\s*the\s*windows'

# Chromium crypto-wallet / token extension IDs - the prize an infostealer wants.
$walletIds = @{
    'nkbihfbeogaeaoehlefnkodbefgpgknn' = 'MetaMask'
    'bfnaelmomeimhlpmgjnjophhpkkoljpa' = 'Phantom'
    'hnfanknocfeofbddgcijnmhnfnkdnaad' = 'Coinbase Wallet'
    'fhbohimaelbohpjbbldcngcnapndodjp' = 'Binance Wallet'
    'egjidjbpglichdcondbcbdnbeeppgdph' = 'Trust Wallet'
    'ibnejdfjmmkpcnlpebklmnkoeoihofec' = 'TronLink'
}
 
Emit ('=' * 64) 'head'
Emit ' PERSONAL-LAPTOP BROWSER & NETWORK-HIJACK TRIAGE' 'head'
Emit ('=' * 64) 'head'
Emit (' Host      : {0}' -f $env:COMPUTERNAME)
Emit (' Generated : {0}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'))
Emit (' Window    : last {0} day(s)' -f $RecentDays)
Emit (' Evidence  : {0}' -f $EvidenceDir)
Emit ('=' * 64) 'head'
 
$sqlite = (Get-Command sqlite3.exe -ErrorAction SilentlyContinue).Source
 
# Chromium-family browsers
$chromium = @(
    @{ Name='Chrome'; Root="$env:LOCALAPPDATA\Google\Chrome\User Data" },
    @{ Name='Edge';   Root="$env:LOCALAPPDATA\Microsoft\Edge\User Data" },
    @{ Name='Brave';  Root="$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data" }
)
 
foreach ($b in $chromium) {
    if (-not (Test-Path $b.Root)) { continue }
    Section $b.Name
    # "Local State" (browser root) holds the DPAPI-wrapped AES key that decrypts
    # the cookie/password DBs - without it the copied DBs cannot be decrypted.
    $localState = Join-Path $b.Root 'Local State'
    if (Test-Path $localState) {
        Copy-Item $localState (Join-Path $EvidenceDir "$($b.Name)_Local_State.json") -Force
        Finding info "Local State copied (holds cookie/password decryption key)" 4
    }
    # each profile dir (Default, Profile 1, ...)
    Get-ChildItem $b.Root -Directory | Where-Object {
        $_.Name -eq 'Default' -or $_.Name -match '^Profile \d+$'
    } | ForEach-Object {
        $prof = $_.FullName
        Emit "  Profile: $($_.Name)"

        # 1. credential / cookie / autofill DBs -> infostealer target
        foreach ($db in @('Login Data','Cookies','Web Data','History')) {
            $p = Join-Path $prof $db
            if (Test-Path $p) {
                $lw = (Get-Item $p).LastWriteTime
                $ts = $lw.ToString('yyyy-MM-dd HH:mm')
                $recent = $lw -gt $cutoff -and $db -in @('Login Data','Cookies','Web Data')
                if ($recent) {
                    Finding alert ("{0} modified {1}  (recent - possible infostealer access)" -f $db.PadRight(11), $ts) 6
                } else {
                    Finding info ("{0} modified {1}" -f $db.PadRight(11), $ts) 6
                }
                # preserve a copy for offline analysis
                Copy-Item $p (Join-Path $EvidenceDir "$($b.Name)_$($_.Name)_$($db -replace ' ','').sqlite") -Force
            }
        }
 
        # 2. push-notification grants + sideloaded extensions (Preferences JSON)
        foreach ($pf in @('Preferences','Secure Preferences')) {
            $pp = Join-Path $prof $pf
            if (-not (Test-Path $pp)) { continue }
            $json = Get-Content $pp -Raw | ConvertFrom-Json
            # notifications allowed for which sites?
            $notif = $json.profile.content_settings.exceptions.notifications
            if ($notif) {
                $notif.PSObject.Properties | ForEach-Object {
                    if ($_.Value.setting -eq 1) {
                        $site = ($_.Name -split ',')[0]
                        if ($site -imatch $lureWords) {
                            Finding alert "push-notifications ALLOWED: $site" 6
                        } else {
                            Finding ok "push-notifications allowed: $site" 6
                        }
                    }
                }
            }
            # extensions not from the webstore = sideloaded (suspect)
            $exts = $json.extensions.settings
            if ($exts) {
                $exts.PSObject.Properties | ForEach-Object {
                    $e = $_.Value
                    $name = $e.manifest.name
                    if ($e.from_webstore -eq $false -and $name) {
                        Finding alert "SIDELOADED extension: '$name'  (id=$($_.Name))" 6
                    }
                    if ($walletIds.ContainsKey($_.Name)) {
                        Finding warn ("crypto-wallet extension present: {0} (id={1}) - high-value target" -f $walletIds[$_.Name], $_.Name) 6
                    }
                }
            }
        }

        # 3. history + downloads keyword scan (needs sqlite3.exe; DB is copied above)
        if ($sqlite) {
            $hcopy = Join-Path $EvidenceDir "$($b.Name)_$($_.Name)_History.sqlite"
            if (Test-Path $hcopy) {
                $epoch = [int][double]::Parse((Get-Date $cutoff -UFormat %s))
                # recent visits matching a scam lure
                & $sqlite $hcopy "SELECT url FROM urls WHERE last_visit_time/1000000-11644473600 > $epoch;" 2>$null |
                    Where-Object { $_ -imatch $lureWords } | Select-Object -First 25 | ForEach-Object {
                        Finding alert "lure-keyword in recent history: $_" 6
                    }
                # recent downloads - the dropped-payload source URL is high value
                & $sqlite $hcopy "SELECT target_path||' <- '||tab_url FROM downloads WHERE start_time/1000000-11644473600 > $epoch;" 2>$null |
                    Where-Object { $_ -match '\S' } | Select-Object -First 25 | ForEach-Object {
                        if ($_ -imatch $payloadExt -or $_ -imatch $lureWords) {
                            Finding alert "recent download (payload/lure): $_" 6
                        } else {
                            Finding info "recent download: $_" 6
                        }
                    }
            }
        }
    }
}
 
# Firefox (places/logins/permissions)
$ffRoot = "$env:APPDATA\Mozilla\Firefox\Profiles"
if (Test-Path $ffRoot) {
    Section 'Firefox'
    Get-ChildItem $ffRoot -Directory | ForEach-Object {
        $prof = $_.FullName
        Emit "  Profile: $($_.Name)"
        foreach ($db in @('logins.json','cookies.sqlite','places.sqlite','permissions.sqlite')) {
            $p = Join-Path $prof $db
            if (Test-Path $p) {
                $lw = (Get-Item $p).LastWriteTime
                $ts = $lw.ToString('yyyy-MM-dd HH:mm')
                if ($lw -gt $cutoff -and $db -in @('logins.json','cookies.sqlite')) {
                    Finding alert ("{0} modified {1}  (recently modified)" -f $db.PadRight(18), $ts) 6
                } else {
                    Finding info ("{0} modified {1}" -f $db.PadRight(18), $ts) 6
                }
                Copy-Item $p (Join-Path $EvidenceDir "Firefox_$($_.Name)_$db") -Force
            }
        }
    }
}
 
# --- infostealer credential targets ----------------------------------------
# Not proof of compromise, but the assets a stealer exfiltrates - their presence
# raises the stakes and tells you what to rotate first.
Section 'Infostealer credential targets'
$credHit = $false
foreach ($c in @("$env:USERPROFILE\.ssh\id_rsa", "$env:USERPROFILE\.ssh\id_ed25519",
                 "$env:USERPROFILE\.aws\credentials", "$env:APPDATA\gcloud\credentials.db",
                 "$env:USERPROFILE\.azure\accessTokens.json")) {
    if (Test-Path $c) { Finding warn "credential file present: $c"; $credHit = $true }
}
foreach ($wp in @("$env:APPDATA\Exodus", "$env:APPDATA\Electrum", "$env:APPDATA\Ledger Live",
                  "$env:APPDATA\com.liberty.jaxx", "$env:APPDATA\atomic")) {
    if (Test-Path $wp) { Finding warn "desktop crypto wallet present: $(Split-Path $wp -Leaf)"; $credHit = $true }
}
if (Test-Path "$env:APPDATA\Telegram Desktop\tdata")            { Finding warn "Telegram tdata present (session-token target)"; $credHit = $true }
if (Test-Path "$env:APPDATA\discord\Local Storage\leveldb")     { Finding warn "Discord token store present (Local Storage/leveldb)"; $credHit = $true }
if (Test-Path "$env:APPDATA\FileZilla\sitemanager.xml")         { Finding warn "FileZilla saved sites present (sitemanager.xml)"; $credHit = $true }
if (Test-Path "HKCU:\Software\Martin Prikryl\WinSCP 2\Sessions") { Finding warn "WinSCP saved sessions present (registry)"; $credHit = $true }
if (-not $credHit) { Finding ok "no common credential/wallet/token stores found" }

# --- hosts / DNS / proxy hijacks --------------------------------------------
Section 'Network hijacks (hosts / DNS / proxy)'
$hosts = "$env:WINDIR\System32\drivers\etc\hosts"
Get-Content $hosts | Where-Object { $_ -match '\S' -and $_ -notmatch '^\s*#' } | ForEach-Object {
    # any non-loopback redirect is worth a hard look on a personal box
    if ($_ -notmatch '^\s*(127\.0\.0\.1|::1|0\.0\.0\.0)\s') {
        Finding alert "hosts entry (non-loopback redirect): $($_.Trim())"
    } else {
        Finding info "hosts entry: $($_.Trim())"
    }
}
Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses } | ForEach-Object {
    Finding info ("DNS ({0}): {1}" -f $_.InterfaceAlias, ($_.ServerAddresses -join ', '))
}
$ie = Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
if ($ie.ProxyEnable -eq 1 -and $ie.ProxyServer) { Finding alert "system proxy ENABLED: $($ie.ProxyServer)" }
if ($ie.AutoConfigURL) { Finding alert "proxy auto-config (PAC) URL set: $($ie.AutoConfigURL)" }

# ===========================================================================
#  TIER 1 - ClickFix execution trail + remote-access (the smoking guns)
# ===========================================================================

# --- Run dialog (Win+R) + PowerShell history -------------------------------
Section 'ClickFix execution trail (Run dialog / PowerShell history)'
# RunMRU records exactly what the victim typed into Win+R - ClickFix's core step.
$runMru = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU"
if (Test-Path $runMru) {
    $rk = Get-ItemProperty $runMru
    $any = $false
    foreach ($pr in $rk.PSObject.Properties) {
        if ($pr.Name -notmatch '^[a-z]$') { continue }   # single-letter slots; skip MRUList + PS* props
        $cmd = ("$($pr.Value)" -replace '\\1$','').Trim()
        if (-not $cmd) { continue }
        $any = $true
        if ($cmd -imatch $execIOC -or $cmd -imatch $clickfixTell) { Finding alert "Run dialog (Win+R): $cmd" }
        else                                                      { Finding info  "Run dialog (Win+R): $cmd" }
    }
    if (-not $any) { Finding info "RunMRU present but empty" }
} else {
    Finding info "no RunMRU history present"
}
# TypedPaths records what was pasted into the File Explorer address bar - the
# "FileFix" ClickFix variant uses it instead of Win+R.
$typed = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths"
if (Test-Path $typed) {
    $tp = Get-ItemProperty $typed
    foreach ($pr in $tp.PSObject.Properties) {
        if ($pr.Name -notmatch '^url\d+$') { continue }
        $val = "$($pr.Value)".Trim()
        if (-not $val) { continue }
        if ($val -imatch $execIOC -or $val -imatch $clickfixTell -or $val -match '^(https?:|\\\\)') {
            Finding alert "Explorer address-bar (TypedPaths): $val"
        } else {
            Finding info  "Explorer address-bar (TypedPaths): $val"
        }
    }
}
# Clipboard history store (if the user enabled Win+V) - ClickFix stages the
# command on the clipboard; worth a manual look.
if (Test-Path "$env:LOCALAPPDATA\Microsoft\Windows\Clipboard") {
    Finding info "Windows Clipboard history store present - inspect for staged commands"
}
# PSReadLine persists pasted PowerShell across sessions.
$psh = "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
if (Test-Path $psh) {
    Copy-Item $psh (Join-Path $EvidenceDir 'PSReadLine_ConsoleHost_history.txt') -Force
    $hits = @(Get-Content $psh | Where-Object { $_ -imatch $execIOC -or $_ -imatch $clickfixTell } | Select-Object -Last 25)
    if ($hits.Count) { foreach ($h in $hits) { Finding alert "PowerShell history: $($h.Trim())" } }
    else { Finding info "PowerShell history present, no suspicious commands matched" }
} else {
    Finding info "no PSReadLine PowerShell history present"
}

# --- remote-access / RMM tools ---------------------------------------------
Section 'Remote-access / RMM tools'
$rmmFound = $false
# running processes
foreach ($p in @(Get-Process | Where-Object { $_.ProcessName -imatch $rmmPattern })) {
    Finding alert ("running process: {0} (pid {1})" -f $p.ProcessName, $p.Id); $rmmFound = $true
}
# services
foreach ($svc in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -imatch $rmmPattern -or $_.DisplayName -imatch $rmmPattern -or $_.PathName -imatch $rmmPattern })) {
    Finding alert ("service: {0} [{1}] -> {2}" -f $svc.DisplayName, $svc.State, $svc.PathName); $rmmFound = $true
}
# installed (uninstall registry)
$uninst = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
foreach ($app in @(Get-ItemProperty $uninst -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -imatch $rmmPattern })) {
    Finding alert ("installed: {0} {1} (publisher: {2})" -f $app.DisplayName, $app.DisplayVersion, $app.Publisher); $rmmFound = $true
}
# connection logs name the attacker's side - preserve them
$rmmLogs = @(
    "$env:PROGRAMDATA\AnyDesk\connection_trace.txt", "$env:APPDATA\AnyDesk\connection_trace.txt",
    "$env:PROGRAMDATA\TeamViewer\Connections_incoming.txt", "$env:APPDATA\TeamViewer\Connections_incoming.txt"
)
foreach ($lg in $rmmLogs) {
    if (-not (Test-Path $lg)) { continue }
    $rmmFound = $true
    Copy-Item $lg (Join-Path $EvidenceDir ("RMMlog_" + (Split-Path $lg -Leaf))) -Force
    Finding alert ("connection log: {0} (modified {1})" -f $lg, (Get-Item $lg).LastWriteTime.ToString('yyyy-MM-dd HH:mm'))
    foreach ($ln in @(Get-Content $lg -Tail 5 | Where-Object { $_ -match '\S' })) { Finding info $ln.Trim() 8 }
}
if (-not $rmmFound) { Finding ok "no known remote-access/RMM tools detected" }

# --- PowerShell script-block logs (event 4104) -----------------------------
Section 'PowerShell script-block logs (event 4104)'
$sb = Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-PowerShell/Operational'; Id=4104; StartTime=$cutoff } -ErrorAction SilentlyContinue
if ($sb) {
    $susp = @($sb | Where-Object { $_.Message -imatch $execIOC } | Select-Object -First 15)
    if ($susp.Count) {
        foreach ($e in $susp) {
            $first = (($e.Message -split "`r?`n") | Where-Object { $_ -match '\S' } | Select-Object -First 1)
            Finding alert ("{0}  {1}" -f $e.TimeCreated.ToString('yyyy-MM-dd HH:mm'), $first.Trim())
        }
    } else { Finding info "script-block logging on; no suspicious blocks in window" }
} else {
    Finding info "no script-block (4104) events - logging likely disabled"
}

# --- process-creation logs (event 4688) ------------------------------------
# Catches mshta/rundll32/curl/powershell spawned by the ClickFix paste, IF
# command-line process auditing is enabled (Audit Process Creation + the
# "Include command line" GPO). Often off on personal boxes - the else explains.
Section 'Process creation with command line (event 4688)'
$pc = Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4688; StartTime=$cutoff } -ErrorAction SilentlyContinue
if ($pc) {
    $susp = @($pc | Where-Object { $_.Message -imatch $execIOC -or $_.Message -imatch $clickfixTell } | Select-Object -First 15)
    if ($susp.Count) {
        foreach ($e in $susp) {
            $cl = (($e.Message -split "`r?`n") | Where-Object { $_ -match 'Process Command Line:' } | Select-Object -First 1)
            if ($cl) { $cl = ($cl -replace '.*Process Command Line:\s*', '').Trim() }
            else     { $cl = (($e.Message -split "`r?`n") | Where-Object { $_ -match '\S' } | Select-Object -First 1).Trim() }
            Finding alert ("{0}  {1}" -f $e.TimeCreated.ToString('yyyy-MM-dd HH:mm'), $cl)
        }
    } else { Finding info "4688 auditing on; no suspicious command lines in window" }
} else {
    Finding info "no 4688 events - command-line process auditing likely disabled"
}

# ===========================================================================
#  TIER 2 - persistence, dropped payloads, Defender tampering
# ===========================================================================

# --- persistence (Run keys / startup / tasks / services) -------------------
Section 'Persistence (Run keys / startup / tasks / services)'
$runKeys = @(
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
)
foreach ($rk in $runKeys) {
    if (-not (Test-Path $rk)) { continue }
    $props = Get-ItemProperty $rk
    foreach ($pr in $props.PSObject.Properties) {
        if ($pr.Name -like 'PS*') { continue }
        $val = "$($pr.Value)"
        $leaf = Split-Path $rk -Leaf
        if ($val -imatch $execIOC) { Finding alert ("Run key [{0}] {1} = {2}" -f $leaf, $pr.Name, $val) }
        else                       { Finding info  ("Run key [{0}] {1} = {2}" -f $leaf, $pr.Name, $val) }
    }
}
# startup folders - flag recently-written items
foreach ($sf in @("$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup",
                  "$env:PROGRAMDATA\Microsoft\Windows\Start Menu\Programs\Startup")) {
    if (-not (Test-Path $sf)) { continue }
    foreach ($f in @(Get-ChildItem $sf -File -ErrorAction SilentlyContinue)) {
        $lvl = if ($f.LastWriteTime -gt $cutoff) { 'alert' } else { 'info' }
        Finding $lvl ("startup item: {0} (modified {1})" -f $f.Name, $f.LastWriteTime.ToString('yyyy-MM-dd HH:mm'))
    }
}
# scheduled tasks with suspicious actions, outside the Microsoft namespace
foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\Microsoft\*' })) {
    $act = (@($t.Actions | ForEach-Object { ("$($_.Execute) $($_.Arguments)").Trim() }) -join ' ; ')
    if ($act -imatch $execIOC -or $act -imatch $payloadExt) {
        Finding alert ("scheduled task: {0}{1} -> {2}" -f $t.TaskPath, $t.TaskName, $act)
    }
}
# services running from non-Windows paths with suspicious command lines
foreach ($svc in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue |
        Where-Object { $_.PathName -and $_.PathName -notmatch '\\Windows\\' -and $_.PathName -imatch $execIOC })) {
    Finding alert ("service: {0} [{1}/{2}] -> {3}" -f $svc.Name, $svc.State, $svc.StartMode, $svc.PathName)
}

# --- recently dropped files ------------------------------------------------
Section 'Recently dropped files (Downloads / Temp / AppData)'
# Depth-bounded to keep AppData/LocalAppData sweeps fast.
$dropDirs = @("$env:USERPROFILE\Downloads", "$env:TEMP", "$env:APPDATA", "$env:LOCALAPPDATA")
$dropFound = $false
foreach ($d in $dropDirs) {
    if (-not (Test-Path $d)) { continue }
    $files = @(Get-ChildItem $d -Recurse -Depth 2 -File -ErrorAction SilentlyContinue |
               Where-Object { $_.LastWriteTime -gt $cutoff -and $_.Name -imatch $payloadExt } |
               Sort-Object LastWriteTime -Descending | Select-Object -First 25)
    foreach ($f in $files) {
        $dropFound = $true
        # Mark-of-the-Web: the download's source URL, if the file carries one
        $zone = Get-Content -LiteralPath $f.FullName -Stream Zone.Identifier -ErrorAction SilentlyContinue
        $src  = (@($zone | Where-Object { $_ -match 'HostUrl=' }) -replace '.*HostUrl=', '').Trim()
        $tail = if ($src) { "  [from: $src]" } else { '' }
        $lvl  = if ($src -or $d -like '*\Downloads') { 'alert' } else { 'warn' }
        Finding $lvl ("{0}  {1}{2}" -f $f.LastWriteTime.ToString('yyyy-MM-dd HH:mm'), $f.FullName, $tail)
    }
}
if (-not $dropFound) { Finding ok "no recent executable/archive drops in scanned paths" }
# BITS jobs - a stealthy background download channel used to stage payloads.
$bitsSeen = $false
foreach ($job in @(Get-BitsTransfer -AllUsers -ErrorAction SilentlyContinue)) {
    $urls = (@($job.FileList | ForEach-Object { $_.RemoteName }) | Where-Object { $_ }) -join ' ; '
    if ($urls) { Finding alert ("BITS job '{0}' [{1}] <- {2}" -f $job.DisplayName, $job.JobState, $urls); $bitsSeen = $true }
}
if (-not $bitsSeen) { Finding ok "no pending BITS download jobs" }

# --- Microsoft Defender tampering ------------------------------------------
Section 'Microsoft Defender tampering ("turn off your AV" step)'
$mp = Get-MpPreference -ErrorAction SilentlyContinue
$ms = Get-MpComputerStatus -ErrorAction SilentlyContinue
if ($mp) {
    foreach ($x in @($mp.ExclusionPath      | Where-Object { $_ })) { Finding alert "exclusion (path): $x" }
    foreach ($x in @($mp.ExclusionProcess   | Where-Object { $_ })) { Finding alert "exclusion (process): $x" }
    foreach ($x in @($mp.ExclusionExtension | Where-Object { $_ })) { Finding alert "exclusion (extension): $x" }
    if ($mp.DisableRealtimeMonitoring)        { Finding alert "real-time monitoring DISABLED via policy" }
    if (-not ($mp.ExclusionPath -or $mp.ExclusionProcess -or $mp.ExclusionExtension)) {
        Finding ok "no Defender exclusions configured"
    }
}
if ($ms) {
    if (-not $ms.RealTimeProtectionEnabled) { Finding alert "RealTimeProtection reports OFF" }
    if (-not $ms.AntivirusEnabled)          { Finding alert "Antivirus engine reports OFF" }
    if ($ms.IsTamperProtected -eq $false)   { Finding warn  "Tamper Protection is OFF" }
}
if (-not $mp -and -not $ms) { Finding info "Defender cmdlets unavailable (3rd-party AV or non-Windows host)" }
foreach ($t in @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -gt $cutoff })) {
    Finding alert ("recent detection {0}: {1}" -f $t.InitialDetectionTime.ToString('yyyy-MM-dd HH:mm'), ($t.Resources -join '; '))
}

# ===========================================================================
#  TIER 3 - config hijacks, rogue certs, local accounts / RDP / firewall
# ===========================================================================

# --- browser policy & shortcut hijacks -------------------------------------
Section 'Browser policy & shortcut hijacks'
$forcelists = @(
    'HKLM:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist',
    'HKCU:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist',
    'HKLM:\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist',
    'HKCU:\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist'
)
foreach ($fk in $forcelists) {
    if (-not (Test-Path $fk)) { continue }
    $vals = Get-ItemProperty $fk
    foreach ($pr in $vals.PSObject.Properties) {
        if ($pr.Name -match '^\d+$') { Finding alert ("force-installed extension policy: {0}" -f $pr.Value) }
    }
}
foreach ($hp in @('HKLM:\SOFTWARE\Policies\Google\Chrome','HKCU:\SOFTWARE\Policies\Google\Chrome',
                  'HKLM:\SOFTWARE\Policies\Microsoft\Edge','HKCU:\SOFTWARE\Policies\Microsoft\Edge')) {
    if (-not (Test-Path $hp)) { continue }
    $v = Get-ItemProperty $hp
    foreach ($name in 'HomepageLocation','NewTabPageLocation','ProxyServer','ProxyPacUrl') {
        if ($v.$name) { Finding alert ("browser policy {0} = {1}" -f $name, $v.$name) }
    }
}
# shortcut (.lnk) argument tampering - invisible from inside the browser
$wsh = New-Object -ComObject WScript.Shell
foreach ($ld in @("$env:APPDATA\Microsoft\Windows\Start Menu\Programs",
                  "$env:PROGRAMDATA\Microsoft\Windows\Start Menu\Programs",
                  "$env:USERPROFILE\Desktop", "$env:PUBLIC\Desktop")) {
    if (-not (Test-Path $ld)) { continue }
    foreach ($lnk in @(Get-ChildItem $ld -Recurse -Filter *.lnk -ErrorAction SilentlyContinue)) {
        $sc = $wsh.CreateShortcut($lnk.FullName)
        if ($sc.TargetPath -imatch '(chrome|msedge|brave|firefox)\.exe$') {
            if ($sc.Arguments -imatch 'load-extension|--proxy-server|--proxy-pac-url|--app=|https?://|--disable-web-security') {
                Finding alert ("shortcut '{0}' has injected browser args: {1}" -f $lnk.Name, $sc.Arguments.Trim())
            }
        } elseif ($sc.TargetPath -imatch $payloadExt -or $sc.Arguments -imatch $execIOC) {
            Finding warn ("shortcut '{0}' -> {1} {2}" -f $lnk.Name, $sc.TargetPath, $sc.Arguments.Trim())
        }
    }
}

# --- rogue root certificates -----------------------------------------------
Section 'Rogue root certificates (recently issued)'
$certFound = $false
foreach ($store in 'Cert:\CurrentUser\Root','Cert:\LocalMachine\Root') {
    foreach ($c in @(Get-ChildItem $store -ErrorAction SilentlyContinue | Where-Object { $_.NotBefore -gt $cutoff })) {
        $certFound = $true
        Finding alert ("{0} root cert valid-from {1}: {2}" -f ($store -replace 'Cert:\\',''), $c.NotBefore.ToString('yyyy-MM-dd'), $c.Subject)
    }
}
if (-not $certFound) { Finding ok "no recently-issued root certificates" }

# --- local accounts / RDP / firewall / connections -------------------------
Section 'Local accounts / RDP / firewall / connections'
foreach ($u in @(Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -and $_.PasswordLastSet -gt $cutoff })) {
    Finding warn ("local user '{0}' password set recently: {1}" -f $u.Name, $u.PasswordLastSet.ToString('yyyy-MM-dd HH:mm'))
}
foreach ($m in @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue)) {
    Finding info ("Administrators member: {0}" -f $m.Name)
}
$rdp = Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue
if ($rdp -and $rdp.fDenyTSConnections -eq 0) { Finding alert "RDP is ENABLED (fDenyTSConnections=0)" }
foreach ($fr in @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction SilentlyContinue)) {
    $app = ($fr | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue).Program
    if ($app -and ($app -imatch $rmmPattern -or $app -imatch $execIOC)) {
        Finding alert ("inbound firewall allow: {0} -> {1}" -f $fr.DisplayName, $app)
    }
}
foreach ($conn in @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue |
        Where-Object { $_.RemoteAddress -notmatch '^(127\.|::1|0\.0\.0\.0|169\.254\.|fe80)' })) {
    $pname = (Get-Process -Id $conn.OwningProcess -ErrorAction SilentlyContinue).ProcessName
    if ($pname -imatch $rmmPattern) {
        Finding alert ("active connection by {0}: {1}:{2}" -f $pname, $conn.RemoteAddress, $conn.RemotePort)
    }
}

# --- summary ----------------------------------------------------------------
Emit ''
Emit ('=' * 64) 'head'
if ($script:alertCount -gt 0) {
    Emit (" SUMMARY: {0} alert(s) flagged [ALERT] - review the items above." -f $script:alertCount) 'alert'
} else {
    Emit ' SUMMARY: no alerts flagged. Still review the [INFO] items above.' 'ok'
}
Emit ('=' * 64) 'head'

Section 'REMEDIATION (personal laptop)'
Emit @"
 1. ACCOUNTS FIRST, from a DIFFERENT clean device: the attacker may still hold a
    live browser session even after the laptop is clean. Change passwords for
    email, bank, and any account whose saved password lived in the browser.
    Then sign out all sessions and check each account's recent-security-activity,
    forwarding rules / filters, connected apps, and MFA methods for anything new.
 2. CUT REMOTE ACCESS: uninstall any flagged remote-access/RMM tool (AnyDesk,
    TeamViewer, ScreenConnect, Quick Assist, NetSupport, ...). The connection
    logs were copied to evidence - note the remote IDs before removal. Until the
    box is confirmed clean, keep it OFF the network.
 3. KILL PERSISTENCE: remove suspicious Run/RunOnce keys, startup items,
    scheduled tasks, and services flagged above so nothing re-runs at logon.
 4. Re-enable Microsoft Defender and DELETE attacker-added exclusions; turn
    Tamper Protection back on. Treat any excluded path as a malware location.
 5. Remove SIDELOADED + force-installed extensions, revoke scam push-notification
    grants (Settings -> Site settings -> Notifications), and reset any hijacked
    homepage/new-tab/search. Inspect browser .lnk shortcuts for injected args.
 6. Clear malicious hosts entries; reset DNS to automatic / a trusted resolver;
    disable any unexpected proxy or PAC URL; remove any rogue root certificate.
 7. Delete the recently-dropped payloads listed above (keep evidence copies);
    review the Mark-of-the-Web source URLs to learn the delivery site.
 8. Assume browser-stored passwords AND active cookies/tokens are compromised -
    rotation + full sign-out covers the token theft that a password change alone
    does not. Also rotate anything in the non-browser stores flagged above
    (SSH/cloud keys, FileZilla/WinSCP sites, Discord/Telegram tokens) and, if a
    crypto wallet was present, treat its seed as exposed and move funds.
 9. The copied DBs/Local State/logs in the evidence folder are for offline
    review; do not work off the live profile. If unsure the box is clean,
    reinstall the OS.
"@
 
$out.ToString() | Set-Content -Path $ReportPath -Encoding UTF8
Write-Host ''
Write-Host "[+] Report:   $ReportPath" -ForegroundColor Green
Write-Host "[+] Evidence: $EvidenceDir" -ForegroundColor Green
Write-Host ''
 