#!/usr/bin/env bash
#
# personal_browser_triage.sh
# Personal-laptop triage for ClickFix / fake-service-desk fallout on Linux/macOS:
# browser artifacts (infostealer target), push-notification scam subscriptions,
# sideloaded extensions, and hosts/DNS/proxy hijacks.
#
# Copies locked credential/cookie DBs to an evidence folder, parses Chromium
# Preferences JSON for push grants + sideloaded extensions, scans history for
# scam-lure keywords (uses sqlite3 if present), checks hosts/DNS/proxy.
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
    C_OK=$'\033[0;32m'; C_INFO=$'\033[0;90m'
else
    C_RST=''; C_HDR=''; C_ALERT=''; C_OK=''; C_INFO=''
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
ok()    { emit "$C_OK"   "  [ OK  ] $*"; }
info()  { emit "$C_INFO" "  [INFO] $*"; }
item()  { w "         $*"; }   # plain detail line, indented under a heading

HAVE_JQ=0;     command -v jq      >/dev/null 2>&1 && HAVE_JQ=1
HAVE_SQLITE=0; command -v sqlite3 >/dev/null 2>&1 && HAVE_SQLITE=1

LURE='captcha|verify.?you.?are.?human|cloudflare|ray.?id|not.?a.?robot|your.?computer.?is.?infected|microsoft.?support|call.?(now|this.?number|toll.?free)|virus.?detected|gift.?card|gofile|anonfiles|transfer\.sh|mega\.nz'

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
    # history keyword scan
    if [ "$HAVE_SQLITE" -eq 1 ] && [ -f "$EVID/${tag}_$(basename "$prof")_History.sqlite" ]; then
        sqlite3 "$EVID/${tag}_$(basename "$prof")_History.sqlite" \
            "SELECT url FROM urls;" 2>/dev/null | grep -Ei "$LURE" | head -n 25 | while read -r u; do
            alert "lure-keyword in history: $u"
        done
    fi
}

for root in "${CHROME_ROOTS[@]}"; do
    [ -d "$root" ] || continue
    sec "$(basename "$root")"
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

# --- remediation -------------------------------------------------------------
sec "Remediation (personal laptop)"
cat >> "$REPORT" <<'EOF'
 1. ACCOUNTS FIRST, from a DIFFERENT clean device: the attacker may still hold a
    live browser session even after the laptop is clean. Change passwords for
    email, bank, and any account saved in the browser; sign out ALL sessions;
    review each account's recent-security-activity, forwarding rules, connected
    apps, and MFA methods for anything unfamiliar.
 2. Remove sideloaded extensions; revoke scam push-notification grants.
 3. Clear malicious hosts entries; reset DNS to automatic / trusted resolver;
    disable any unexpected proxy/PAC.
 4. Treat browser-stored passwords AND active cookies/tokens as compromised —
    full sign-out covers the token theft a password change alone does not.
 5. Copied DBs in the evidence folder are for offline review only.
EOF
tail -n 13 "$REPORT"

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
