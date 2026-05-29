#!/usr/bin/env bash
#
# personal_browser_triage.sh
# Personal-laptop triage for ClickFix / fake-service-desk fallout on Linux/macOS:
# browser artifacts (infostealer target), push-notification scam subscriptions,
# sideloaded extensions, hosts/DNS/proxy hijacks, and — on macOS — the post-
# compromise foothold: downloaded-file sources, dropped payloads, credential/
# wallet targets, LaunchAgent/Daemon + login-item persistence, shell-rc/cron,
# configuration profiles, remote-access/RMM (incl. native Screen Sharing/SSH),
# rogue trusted certs, and Gatekeeper/SIP state.
#
# Copies locked credential/cookie DBs + Local State (decryption key) and the
# login keychain to an evidence folder, parses Chromium Preferences JSON for
# push grants + sideloaded/wallet extensions, scans history + the LaunchServices
# quarantine DB for lure keywords and payload sources (uses sqlite3 if present).
# Read-only against evidence. Defensive personal-IR use.
#
# Usage: ./personal_browser_triage.sh [recent_days] [report_path]

set -uo pipefail
RECENT_DAYS="${1:-14}"
REPORT="${2:-$HOME/personal_browser_triage.txt}"
EVID="$HOME/triage_evidence"
OS="$(uname -s)"
mkdir -p "$EVID"
: > "$REPORT"

# --- output helpers ----------------------------------------------------------
# Color is applied to the terminal only; the report file always gets plain text.
if [ -t 1 ]; then
    C_RST=$'\033[0m'; C_HDR=$'\033[1;36m'; C_ALERT=$'\033[1;31m'
    C_WARN=$'\033[1;33m'; C_OK=$'\033[0;32m'; C_INFO=$'\033[0;90m'
else
    C_RST=''; C_HDR=''; C_ALERT=''; C_WARN=''; C_OK=''; C_INFO=''
fi

# w(): plain line to both screen and report.
w() { printf '%s\n' "$*"; printf '%s\n' "$*" >> "$REPORT"; }

# emit(): colored to screen, plain to report.
emit() { printf '%s%s%s\n' "$1" "$2" "$C_RST"; printf '%s\n' "$2" >> "$REPORT"; }

# Section header with surrounding spacing and a fixed-width rule.
# Repeat the em-dash with printf (tr would corrupt the multibyte char).
sec() {
    local n=$(( 60 - ${#1} )); [ "$n" -lt 1 ] && n=1
    local rule; rule=$(printf '─%.0s' $(seq 1 "$n"))
    w ""; emit "$C_HDR" "── $1 $rule"
}

# Aligned, fixed-width severity tags so findings line up in a column.
alert() { emit "$C_ALERT" "  [ALERT] $*"; }
warn()  { emit "$C_WARN" "  [WARN] $*"; }
ok()    { emit "$C_OK"   "  [ OK  ] $*"; }
info()  { emit "$C_INFO" "  [INFO] $*"; }
item()  { w "         $*"; }   # plain detail line, indented under a heading

HAVE_JQ=0;     command -v jq      >/dev/null 2>&1 && HAVE_JQ=1
HAVE_SQLITE=0; command -v sqlite3 >/dev/null 2>&1 && HAVE_SQLITE=1

# scam-lure keywords seen in ClickFix / tech-support-scam URLs & titles, plus
# stealer dead-drop / tunnel hosts used for payload delivery and C2.
LURE='captcha|verify.?you.?are.?human|cloudflare|turnstile|ray.?id|not.?a.?robot|clickfix|filefix|'\
'your.?computer.?is.?infected|microsoft.?support|apple.?support|call.?(now|this.?number|toll.?free)|'\
'virus.?detected|gift.?card|geek.?squad|norton|mcafee|paypal|your.?refund|subscription.?renew|'\
'gofile|anonfiles|transfer\.sh|mega\.nz|trycloudflare\.com|ngrok|telegra\.ph|paste\.ee|0x0\.st|'\
'rentry\.co|catbox\.moe|file\.io|bit\.ly|tinyurl|steamcommunity|discord(app)?\.com/.+/attachments|raw\.githubusercontent'

# Suspicious tokens in launch agents / cron / shell-rc / process args.
EXEC_IOC='osascript|curl |wget |base64|/bin/sh|bash -c|zsh -c|sh -c|python[0-9.]*|perl |ruby |'\
'\bnc\b|ncat|launchctl (load|bootstrap|submit)|chflags|xattr -d|/tmp/|/var/tmp/|/private/tmp/|'\
'eval |\bdo shell script\b|hidden answer|defaults write|chmod \+?x'

# Known remote-access / RMM products abused by fake-service-desk operators.
RMM_NAMES='anydesk|teamviewer|connectwise|screenconnect|splashtop|atera|netsupport|zohoassist|'\
'rustdesk|ultraviewer|supremo|action1|syncro|dwagent|dwservice|pulseway|logmein|remoteutilities|'\
'gotoassist|getscreen|dameware|realvnc|tightvnc|jumpdesktop'

# Executable / archive / script payload extensions for download + drop checks.
PAYLOAD_EXT='\.(dmg|pkg|mpkg|app|sh|command|scpt|js|jar|zip|tar|gz|tgz|iso|pkg)$'

# --- banner ------------------------------------------------------------------
emit "$C_HDR" "╔════════════════════════════════════════════════════════════════╗"
emit "$C_HDR" "║   PERSONAL-LAPTOP BROWSER & NETWORK-HIJACK TRIAGE              ║"
emit "$C_HDR" "╚════════════════════════════════════════════════════════════════╝"
w "  Host:     $(hostname)"
w "  OS:       $OS"
w "  Window:   ${RECENT_DAYS} days"
w "  Report:   $REPORT"
w "  Evidence: $EVID"
w "  Generated: $(date)"
[ "$HAVE_JQ" -eq 0 ]     && info "jq not found — extension/push JSON parsing limited"
[ "$HAVE_SQLITE" -eq 0 ] && info "sqlite3 not found — history keyword scan skipped"

# Chromium profile roots per OS
if [ "$OS" = "Darwin" ]; then
    CHROME_ROOTS=( "$HOME/Library/Application Support/Google/Chrome"
                   "$HOME/Library/Application Support/Microsoft Edge"
                   "$HOME/Library/Application Support/BraveSoftware/Brave-Browser" )
    FF_ROOT="$HOME/Library/Application Support/Firefox/Profiles"
else
    CHROME_ROOTS=( "$HOME/.config/google-chrome" "$HOME/.config/chromium"
                   "$HOME/.config/microsoft-edge"
                   "$HOME/.config/BraveSoftware/Brave-Browser" )
    FF_ROOT="$HOME/.mozilla/firefox"
fi

scan_chromium_profile() {
    local prof="$1" tag="$2"
    w ""
    w "  Profile: $(basename "$prof")"
    # credential / cookie / autofill / history DBs
    for db in "Login Data" "Cookies" "Web Data" "History"; do
        local p="$prof/$db"
        [ -f "$p" ] || continue
        local mt; mt=$(date -r "$p" 2>/dev/null)
        if [ -n "$(find "$p" -mtime "-${RECENT_DAYS}" 2>/dev/null)" ] && [ "$db" != "History" ]; then
            alert "$db modified $mt — possible infostealer access"
        else
            item "$db (modified $mt)"
        fi
        cp -f "$p" "$EVID/${tag}_$(basename "$prof")_${db// /}.sqlite" 2>/dev/null
    done
    # push notifications + sideloaded extensions from Preferences
    local pref="$prof/Preferences"
    if [ -f "$pref" ] && [ "$HAVE_JQ" -eq 1 ]; then
        jq -r '.profile.content_settings.exceptions.notifications // {} | to_entries[] | select(.value.setting==1) | .key' "$pref" 2>/dev/null \
          | sed 's/,.*//' | while read -r site; do
            [ -z "$site" ] && continue
            if echo "$site" | grep -Eqi "$LURE"; then alert "push-notifications allowed (lure match): $site"
            else ok "push-notifications allowed: $site"; fi
        done
        jq -r '.extensions.settings // {} | to_entries[] | select(.value.from_webstore==false) | "\(.value.manifest.name) :: \(.key)"' "$pref" 2>/dev/null \
          | while read -r ext; do
            [ "$ext" = " :: " ] && continue
            alert "sideloaded extension: $ext"
        done
    fi
    # crypto-wallet extensions present = high-value infostealer target
    if [ -d "$prof/Extensions" ]; then
        echo "$WALLET_IDS" | tr '|' '\n' | while IFS='=' read -r id name; do
            [ -z "$id" ] && continue
            [ -d "$prof/Extensions/$id" ] && warn "crypto-wallet extension present: $name ($id) — high-value target"
        done
    fi
    # history keyword scan
    if [ "$HAVE_SQLITE" -eq 1 ] && [ -f "$EVID/${tag}_$(basename "$prof")_History.sqlite" ]; then
        sqlite3 "$EVID/${tag}_$(basename "$prof")_History.sqlite" \
            "SELECT url FROM urls;" 2>/dev/null | grep -Ei "$LURE" | head -n 25 | while read -r u; do
            alert "lure-keyword in history: $u"
        done
    fi
}

# Chromium crypto-wallet / token extension IDs — not malicious themselves, but
# the prize an infostealer is after; their presence raises the stakes.
WALLET_IDS='nkbihfbeogaeaoehlefnkodbefgpgknn=MetaMask|bfnaelmomeimhlpmgjnjophhpkkoljpa=Phantom|'\
'hnfanknocfeofbddgcijnmhnfnkdnaad=Coinbase|fhbohimaelbohpjbbldcngcnapndodjp=BinanceChain|'\
'egjidjbpglichdcondbcbdnbeeppgdph=TrustWallet|ibnejdfjmmkpcnlpebklmnkoeoihofec=TronLink'

for root in "${CHROME_ROOTS[@]}"; do
    [ -d "$root" ] || continue
    sec "$(basename "$root")"
    # "Local State" holds the (DPAPI/Keychain-wrapped) AES key used to decrypt
    # the cookie/password DBs — without it the copied DBs can't be decrypted.
    if [ -f "$root/Local State" ]; then
        cp -f "$root/Local State" "$EVID/$(basename "$root" | tr ' ' '_')_Local_State.json" 2>/dev/null
        item "Local State copied (holds cookie/password decryption key)"
    fi
    for prof in "$root"/Default "$root"/Profile\ * ; do
        [ -d "$prof" ] || continue
        scan_chromium_profile "$prof" "$(basename "$root" | tr ' ' '_')"
    done
done

# Firefox
if [ -d "$FF_ROOT" ]; then
    sec "Firefox"
    for prof in "$FF_ROOT"/*.default* "$FF_ROOT"/*default-release*; do
        [ -d "$prof" ] || continue
        w ""
        w "  Profile: $(basename "$prof")"
        for db in logins.json cookies.sqlite places.sqlite permissions.sqlite; do
            p="$prof/$db"; [ -f "$p" ] || continue
            mt=$(date -r "$p" 2>/dev/null)
            if { [ "$db" = "logins.json" ] || [ "$db" = "cookies.sqlite" ]; } && \
               [ -n "$(find "$p" -mtime "-${RECENT_DAYS}" 2>/dev/null)" ]; then
                alert "$db modified $mt — recently modified"
            else
                item "$db (modified $mt)"
            fi
            cp -f "$p" "$EVID/Firefox_$(basename "$prof")_$db" 2>/dev/null
        done
        # desktop-notification permissions
        if [ "$HAVE_SQLITE" -eq 1 ] && [ -f "$prof/permissions.sqlite" ]; then
            sqlite3 "$prof/permissions.sqlite" \
              "SELECT origin FROM moz_perms WHERE type='desktop-notification' AND permission=1;" 2>/dev/null \
              | while read -r o; do ok "push-notifications allowed: $o"; done
        fi
    done
fi

# Safari (macOS)
if [ "$OS" = "Darwin" ] && [ -d "$HOME/Library/Safari" ]; then
    sec "Safari"
    for f in History.db; do
        p="$HOME/Library/Safari/$f"; [ -f "$p" ] || continue
        item "$f (modified $(date -r "$p" 2>/dev/null))"
        cp -f "$p" "$EVID/Safari_$f" 2>/dev/null
    done
fi

# --- hosts / DNS / proxy -----------------------------------------------------
sec "Network hijacks (hosts / DNS / proxy)"
while IFS= read -r line; do
    [ -z "${line// }" ] && continue
    case "$line" in \#*) continue ;; esac
    if ! echo "$line" | grep -Eq '^\s*(127\.0\.0\.1|::1|0\.0\.0\.0)\s'; then
        alert "hosts entry (non-loopback redirect): $line"
    else
        info "hosts entry: $line"
    fi
done < /etc/hosts
[ -f /etc/resolv.conf ] && grep -E '^nameserver' /etc/resolv.conf | while read -r ns; do info "DNS: $ns"; done
# proxy env / macOS scutil
[ -n "${http_proxy:-}${https_proxy:-}${HTTP_PROXY:-}${HTTPS_PROXY:-}" ] && alert "proxy env var set: ${http_proxy:-}${https_proxy:-}"
if [ "$OS" = "Darwin" ]; then
    scutil --proxy 2>/dev/null | grep -Ei 'ProxyEnable|ProxyAutoConfig|Server' | while read -r l; do
        echo "$l" | grep -q ' 1$' && alert "macOS proxy setting active: $l"
    done
fi

# --- downloaded-file sources (LaunchServices quarantine) --------------------
# The macOS equivalent of Windows Mark-of-the-Web: records each downloaded file
# and the URL it came from — the highest-value "where did the payload originate".
if [ "$OS" = "Darwin" ]; then
    sec "Downloaded-file sources (LaunchServices quarantine)"
    QDB="$HOME/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2"
    if [ "$HAVE_SQLITE" -eq 1 ] && [ -f "$QDB" ]; then
        cp -f "$QDB" "$EVID/QuarantineEventsV2.sqlite" 2>/dev/null
        cutoff_epoch=$(( $(date +%s) - RECENT_DAYS * 86400 ))   # CFAbsoluteTime epoch offset = 978307200
        while IFS='|' read -r when agent url; do
            [ -z "$url$agent" ] && continue
            if echo "$url $agent" | grep -Eqi "$LURE"; then
                alert "download from lure source: $when  [$agent]  $url"
            elif echo "$url" | grep -Eqi '\.(dmg|pkg|mpkg|app|sh|command|scpt|js|jar|zip|iso)([?#]|$)'; then
                alert "downloaded payload: $when  [$agent]  $url"
            else
                info "download: $when  [$agent]  $url"
            fi
        done < <(sqlite3 -separator '|' "$QDB" \
            "SELECT datetime(LSQuarantineTimeStamp+978307200,'unixepoch','localtime'),
                    COALESCE(LSQuarantineAgentName,''), COALESCE(LSQuarantineDataURLString,'')
             FROM LSQuarantineEvent
             WHERE LSQuarantineTimeStamp+978307200 > $cutoff_epoch
             ORDER BY LSQuarantineTimeStamp DESC LIMIT 50;" 2>/dev/null)
    else
        info "quarantine DB unavailable (sqlite3 missing or no download history)"
    fi
fi

# --- recently dropped payloads ----------------------------------------------
sec "Recently dropped files (Downloads / Desktop / tmp)"
DROP_DIRS=( "$HOME/Downloads" "$HOME/Desktop" /tmp /private/tmp /var/tmp )
drop_found=0
for d in "${DROP_DIRS[@]}"; do
    [ -d "$d" ] || continue
    while IFS= read -r f; do
        [ -z "$f" ] && continue
        drop_found=1
        mt=$(date -r "$f" '+%Y-%m-%d %H:%M' 2>/dev/null)
        case "$d" in *tmp*) warn "$mt  $f" ;; *) alert "$mt  $f" ;; esac
    done < <(find "$d" -maxdepth 3 -type f -mtime "-${RECENT_DAYS}" 2>/dev/null | grep -Ei "$PAYLOAD_EXT" | head -n 25)
done
[ "$drop_found" -eq 0 ] && ok "no recent executable/archive/script drops in scanned paths"

# --- infostealer credential targets -----------------------------------------
# Not findings of compromise per se, but the assets a stealer exfiltrates — and
# the osascript fake-password-prompt is the AMOS/Atomic Stealer hallmark.
sec "Infostealer credential targets"
if [ "$OS" = "Darwin" ] && [ -f "$HOME/Library/Keychains/login.keychain-db" ]; then
    cp -f "$HOME/Library/Keychains/login.keychain-db" "$EVID/login.keychain-db" 2>/dev/null
    warn "login keychain present — primary stealer target (copied to evidence)"
fi
for c in "$HOME/.ssh/id_rsa" "$HOME/.ssh/id_ed25519" "$HOME/.aws/credentials" \
         "$HOME/.config/gcloud/credentials.db" "$HOME/.azure/accessTokens.json"; do
    [ -f "$c" ] && warn "credential file present: $c"
done
for wdir in "$HOME/Library/Application Support/Exodus" \
            "$HOME/Library/Application Support/Electrum" \
            "$HOME/Library/Application Support/Ledger Live" \
            "$HOME/Library/Application Support/Coinomi"; do
    [ -d "$wdir" ] && warn "desktop crypto wallet present: $(basename "$wdir")"
done
[ -d "$HOME/Library/Application Support/Telegram Desktop/tdata" ] && warn "Telegram tdata present (session-token target)"
[ -d "$HOME/Library/Application Support/discord/Local Storage/leveldb" ] && warn "Discord token store present (Local Storage/leveldb)"
osascript_hit=0
for h in "$HOME/.zsh_history" "$HOME/.bash_history"; do
    [ -f "$h" ] || continue
    while IFS= read -r ln; do
        osascript_hit=1
        alert "osascript password-prompt in shell history: $ln"
    done < <(grep -Ei 'osascript.*(display dialog|hidden answer|password)' "$h" 2>/dev/null | head -n 10)
done
[ "$osascript_hit" -eq 0 ] && ok "no osascript password-prompt pattern in shell history"

# --- persistence (LaunchAgents / LaunchDaemons / login items) ---------------
if [ "$OS" = "Darwin" ]; then
    sec "Persistence (LaunchAgents / LaunchDaemons / login items)"
    persist_found=0
    for d in "$HOME/Library/LaunchAgents" /Library/LaunchAgents /Library/LaunchDaemons; do
        [ -d "$d" ] || continue
        for plist in "$d"/*.plist; do
            [ -f "$plist" ] || continue
            body="$(plutil -convert xml1 -o - "$plist" 2>/dev/null)"
            recent=""; [ -n "$(find "$plist" -mtime "-${RECENT_DAYS}" 2>/dev/null)" ] && recent=" (recently modified)"
            if echo "$body" | grep -Eqi "$EXEC_IOC"; then
                persist_found=1
                prog="$(echo "$body" | grep '<string>' | sed -E 's/.*<string>(.*)<\/string>.*/\1/' | grep -Ei "$EXEC_IOC" | head -n1)"
                alert "launchd item: $(basename "$plist")$recent -> ${prog:-see plist}"
            elif [ -n "$recent" ]; then
                persist_found=1
                warn "launchd item recently modified: $(basename "$plist")"
            fi
        done
    done
    if command -v sfltool >/dev/null 2>&1; then
        while IFS= read -r ln; do
            persist_found=1
            alert "background/login item (btm): $(echo "$ln" | sed 's/^[[:space:]]*//')"
        done < <(sfltool dumpbtm 2>/dev/null | grep -Ei 'Path:|Executable Path:|URL:' | grep -Ei "$EXEC_IOC" | head -n 20)
    fi
    [ "$persist_found" -eq 0 ] && ok "no suspicious launchd / background items"
fi

# --- shell start-up & scheduled jobs ----------------------------------------
sec "Shell start-up & scheduled jobs"
shellrc_found=0
for rc in "$HOME/.zshrc" "$HOME/.zprofile" "$HOME/.zlogin" "$HOME/.bash_profile" "$HOME/.bashrc" "$HOME/.profile"; do
    [ -f "$rc" ] || continue
    while IFS= read -r ln; do
        shellrc_found=1
        warn "shell-rc command ($(basename "$rc")): $(echo "$ln" | sed 's/^[[:space:]]*//')"
    done < <(grep -Ev '^\s*#' "$rc" 2>/dev/null | grep -Ei "$EXEC_IOC")
done
if crontab -l >/dev/null 2>&1; then
    while IFS= read -r ln; do
        [ -z "$ln" ] && continue
        case "$ln" in \#*) continue ;; esac
        if echo "$ln" | grep -Eqi "$EXEC_IOC"; then alert "crontab entry: $ln"; else info "crontab entry: $ln"; fi
    done < <(crontab -l 2>/dev/null)
fi
[ "$shellrc_found" -eq 0 ] && ok "no suspicious shell-rc commands"

# --- configuration profiles --------------------------------------------------
if [ "$OS" = "Darwin" ] && command -v profiles >/dev/null 2>&1; then
    sec "Configuration profiles"
    prof_out="$(profiles list -all 2>&1; profiles -P 2>&1)"
    if echo "$prof_out" | grep -qi 'run as root'; then
        info "config-profile check needs sudo — re-run elevated for complete results"
    elif echo "$prof_out" | grep -qiE 'there are no configuration profiles|no profiles'; then
        ok "no configuration profiles installed"
    else
        echo "$prof_out" | grep -Ei 'name:|profileIdentifier|attribute:' | head -n 20 | while read -r ln; do
            warn "config profile: $(echo "$ln" | sed 's/^[[:space:]]*//')"
        done
    fi
    { [ -d "/Library/Managed Preferences" ] && [ -n "$(ls -A "/Library/Managed Preferences" 2>/dev/null)" ]; } \
        && warn "Managed Preferences present (/Library/Managed Preferences)"
fi

# --- remote-access / RMM tools ----------------------------------------------
sec "Remote-access / RMM tools"
rmm_found=0
while IFS= read -r ln; do
    [ -z "$ln" ] && continue
    rmm_found=1
    alert "running process: $(echo "$ln" | sed 's/^[[:space:]]*//')"
done < <(ps axo pid,comm 2>/dev/null | grep -Ei "$RMM_NAMES")
if [ "$OS" = "Darwin" ]; then
    if launchctl print-disabled system 2>/dev/null | grep -i 'screensharing' | grep -q 'false'; then
        rmm_found=1; alert "macOS Screen Sharing service is enabled"
    fi
    pgrep -x ARDAgent >/dev/null 2>&1 && { rmm_found=1; alert "Apple Remote Desktop agent (ARDAgent) running"; }
    if systemsetup -getremotelogin 2>/dev/null | grep -qi 'On'; then
        rmm_found=1; alert "Remote Login (SSH) is ON"
    fi
fi
for lg in "$HOME/.anydesk/connection_trace.txt" \
          "$HOME/Library/Application Support/AnyDesk/connection_trace.txt" \
          "$HOME/Library/Application Support/TeamViewer/Connections_incoming.txt"; do
    [ -f "$lg" ] || continue
    rmm_found=1
    cp -f "$lg" "$EVID/RMMlog_$(basename "$lg")" 2>/dev/null
    alert "connection log: $lg (modified $(date -r "$lg" '+%Y-%m-%d %H:%M' 2>/dev/null))"
done
[ "$rmm_found" -eq 0 ] && ok "no known remote-access/RMM tools detected"

# --- rogue trusted certificates ---------------------------------------------
if [ "$OS" = "Darwin" ]; then
    sec "Rogue trusted certificates (manual trust overrides)"
    ts="$(security dump-trust-settings 2>/dev/null; security dump-trust-settings -d 2>/dev/null)"
    if echo "$ts" | grep -qi 'Cert '; then
        echo "$ts" | grep -i 'Cert ' | head -n 20 | while read -r ln; do
            warn "manual trust-setting: $(echo "$ln" | sed 's/^[[:space:]]*//')"
        done
    else
        ok "no user/admin manual cert trust-settings"
    fi
fi

# --- Gatekeeper / SIP --------------------------------------------------------
if [ "$OS" = "Darwin" ]; then
    sec "Gatekeeper / SIP state"
    gk="$(spctl --status 2>/dev/null)"
    case "$gk" in
        *disabled*) alert "Gatekeeper assessments DISABLED — unsigned apps allowed to run" ;;
        *enabled*)  ok "Gatekeeper enabled" ;;
        *)          info "Gatekeeper state unknown" ;;
    esac
    sip="$(csrutil status 2>/dev/null)"
    if echo "$sip" | grep -qi 'disabled'; then alert "System Integrity Protection (SIP) DISABLED"
    elif echo "$sip" | grep -qi 'enabled'; then ok "SIP enabled"; fi
fi

# --- remediation -------------------------------------------------------------
sec "Remediation (personal laptop)"
cat >> "$REPORT" <<'EOF'
 1. ACCOUNTS FIRST, from a DIFFERENT clean device: the attacker may still hold a
    live browser session even after the laptop is clean. Change passwords for
    email, bank, and any account saved in the browser; sign out ALL sessions;
    review each account's recent-security-activity, forwarding rules, connected
    apps, and MFA methods for anything unfamiliar.
 2. CUT REMOTE ACCESS: quit/uninstall any flagged RMM tool; disable Screen
    Sharing, Apple Remote Desktop, and Remote Login (SSH) in System Settings
    > General > Sharing. Keep the box OFF the network until confirmed clean.
 3. KILL PERSISTENCE: remove suspicious LaunchAgents/LaunchDaemons, background/
    login items, crontab entries, and shell-rc commands flagged above.
 4. Remove any attacker-installed configuration profile (System Settings >
    Privacy & Security > Profiles) and any manually-trusted root certificate.
 5. Remove sideloaded extensions; revoke scam push-notification grants; reset
    any hijacked homepage/search. Clear malicious hosts entries; reset DNS to
    automatic / a trusted resolver; disable any unexpected proxy/PAC.
 6. Re-enable Gatekeeper (`sudo spctl --master-enable`) and SIP if disabled.
 7. Change the macOS login password and rotate anything stored in the login
    keychain; treat saved crypto-wallet seeds as compromised and move funds.
 8. Treat browser-stored passwords AND active cookies/tokens as compromised —
    full sign-out covers the token theft a password change alone does not.
 9. Copied DBs/logs/keychain in the evidence folder are for offline review only.
    If unsure the box is clean, back up data and reinstall macOS.
EOF
tail -n 22 "$REPORT"

# --- summary -----------------------------------------------------------------
sec "Summary"
# Count from the report file: alert() runs inside `... | while read` pipelines
# (subshells), so a shell counter would miss those increments.
ALERTS=$(grep -c '\[ALERT\]' "$REPORT")
if [ "$ALERTS" -eq 0 ]; then
    ok "No alerts raised. Review INFO lines above and confirm the evidence copies."
else
    emit "$C_ALERT" "  [ALERT] $ALERTS alert(s) raised above — review each [ALERT] line."
fi
w ""
w "  Report:   $REPORT"
w "  Evidence: $EVID"
