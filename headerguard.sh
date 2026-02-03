#!/usr/bin/env bash
# HeaderGuard ULTRA PRO - Nuclear Grade Security Header Scanner
# Author: MR.Thugh
# Version: 5.2 - 2026 FIXED EDITION
# Usage: ./headerguard.sh example.com [--insecure] [--json] [--verbose]

set -uo pipefail

# COLORS
r=$(tput setaf 1 2>/dev/null || printf '\e[31m')
g=$(tput setaf 2 2>/dev/null || printf '\e[32m')
y=$(tput setaf 3 2>/dev/null || printf '\e[33m')
b=$(tput setaf 4 2>/dev/null || printf '\e[34m')
m=$(tput setaf 5 2>/dev/null || printf '\e[35m')
c=$(tput setaf 6 2>/dev/null || printf '\e[36m')
w=$(tput setaf 7 2>/dev/null || printf '\e[37m')
B=$(tput bold 2>/dev/null || printf '\e[1m')
blink=$(tput blink 2>/dev/null || printf '\e[5m')
R=$(tput sgr0 2>/dev/null || printf '\e[0m')

banner() {
    clear 2>/dev/null || true
    echo -e ""
    echo -e "${B}${r}"
    echo "  ███╗   ███╗██████╗     ████████╗██╗  ██╗██╗   ██╗ ██████╗ ██╗  ██╗"
    echo "  ████╗ ████║██╔══██╗    ╚══██╔══╝██║  ██║██║   ██║██╔═══██╗██║  ██║"
    echo "  ██╔████╔██║██████╔╝       ██║   ███████║██║   ██║██║   ██║███████║"
    echo "  ██║╚██╔╝██║██╔══██╗       ██║   ██╔══██║██║   ██║██║   ██║╚════██║"
    echo "  ██║ ╚═╝ ██║██║  ██║       ██║   ██║  ██║╚██████╔╝╚██████╔╝     ██║"
    echo "  ╚═╝     ╚═╝╚═╝  ╚═╝       ╚═╝   ╚═╝  ╚═╝ ╚═════╝  ╚═════╝      ╚═╝"
    echo -e "${R}"
    echo -e "                  ${m}${B}${blink}MR.Thugh${R} ${c}- NUCLEAR GRADE 2026${R}"
    echo -e "${r}██████████████████████████████████████████████████████████████${R}\n"
}

# SECURITY HEADERS (points|severity|strong_regex|weak_regex)
declare -A sec=(
    ["Strict-Transport-Security"]="40|HIGH|max-age=[3-9][0-9]{5,}|1[0-9]{6,}|2[0-9]{6,}(; includeSubDomains)?(; preload)?|max-age=[0-9]{1,5}(?!\s*;\s*includeSubDomains)"
    ["Content-Security-Policy"]="45|HIGH|(default-src\s+[^;]*'self'|script-src\s+[^;]*('self'|'nonce-|sha[256|384|512]-)|frame-ancestors\s+'(self|none)'|object-src\s+'none'|base-uri\s+'self')|unsafe-inline|unsafe-eval|data:|blob:"
    ["Permissions-Policy"]="35|HIGH|(camera\s*=\s*(),|microphone\s*=\s*(),|geolocation\s*=\s*(),|gyroscope\s*=\s*(),|magnetometer\s*=\s*(),|payment\s*=\s*(),|usb\s*=\s*(),|fullscreen\s*=\s*(self|\*))"
    ["X-Content-Type-Options"]="25|MEDIUM|^nosniff$|^nosniff\s*$"
    ["X-Frame-Options"]="25|MEDIUM|^(DENY|SAMEORIGIN)$"
    ["Referrer-Policy"]="22|MEDIUM|^(no-referrer|same-origin|strict-origin(-when-cross-origin)?)$"
    ["Cross-Origin-Opener-Policy"]="20|MEDIUM|^same-origin$"
    ["Cross-Origin-Resource-Policy"]="18|MEDIUM|^(same-origin|same-site)$"
    ["Cross-Origin-Embedder-Policy"]="15|LOW|^require-corp$"
)

max_score=0
for v in "${sec[@]}"; do
    max_score=$((max_score + $(echo "$v" | cut -d'|' -f1)))
done

domain=""
insec=false
json=false
verbose=false

while [[ $# -gt 0 ]]; do
    case $1 in
        --insecure) insec=true; shift ;;
        --json)     json=true; shift ;;
        --verbose)  verbose=true; shift ;;
        *)          domain="$1"; shift ;;
    esac
done

[[ -z "$domain" ]] && {
    echo -e "${r}Usage:${R} $0 <domain> [--insecure] [--json] [--verbose]"
    exit 1
}

co="-sIL --max-redirs 12 --max-time 12 -A 'HeaderGuard-NUCLEAR/5.2 (MR.Thugh)'"
$insec && co="$co -k"

hd=$(curl $co "https://$domain" 2>/dev/null)

if [[ -z "$hd" ]]; then
    hd=$(curl $co "http://$domain" 2>/dev/null)
    proto="http"
    [[ -z "$hd" ]] && { echo -e "\n ${r}[-] TARGET UNREACHABLE${R}\n"; exit 1; }
else
    proto="https"
fi

server_leak=$(echo "$hd" | grep -iE "^(Server|X-Powered-By|X-AspNet|X-AspNetMvc):" | head -1 | sed 's/^[ \t]*//')

get_val() {
    echo "$hd" | grep -i "^$1:" | head -1 | cut -d: -f2- | sed 's/^[ \t]*//;s/[ \t]*$//'
}

check_header() {
    local key="$1"
    local data
    # Prevent unbound variable error
    if [[ -z "${sec[$key]+x}" ]]; then
        echo "  ${y}[!] Skipped unknown header: $key${R}" >&2
        return 0
    fi
    data="${sec[$key]}"

    local sc sev strong weak v st em cl warn=""
    IFS='|' read sc sev strong weak <<< "$data"
    v=$(get_val "$key")

    if [[ -z "$v" ]]; then
        st="ABSENT" em="☠" cl="$r"
    elif [[ "$v" =~ $strong ]]; then
        st="STRONG" em="☢" cl="$g"
        if [[ -n "$weak" && "$v" =~ $weak ]]; then
            st="WEAK" cl="$y" warn="(bad config)"
        fi
    else
        st="WEAK" em="⚡" cl="$y" warn="(invalid)"
    fi

    if $json; then
        printf '"%s":{"status":"%s","value":"%s","points":%d,"warn":"%s"},' \
            "$key" "$st" "${v//\"/\\\"}" "$sc" "$warn"
    else
        printf " ${cl}${B}[${em}]${R} %-36s ${B}%7s${R}  %s ${y}%s${R}\n" \
            "$key" "$st" "${v:--}" "$warn"
        $verbose && [[ -n "$warn" ]] && echo -e "      ${y}→ Suggestion: stricter value needed${R}"
    fi

    [[ "$st" == "STRONG" ]] && tot=$((tot + sc))
}

banner

tot=0

if $json; then
    echo -n "{"
    for h in "${!sec[@]}"; do check_header "$h"; done
    echo "\"score\":$tot,\"max\":$max_score,\"target\":\"$domain\",\"proto\":\"$proto\",\"leak\":\"${server_leak//\"/\\\"}\"}"
    exit 0
fi

echo -e " ${c}${B}TARGET${R} → ${w}${B}$domain${R}"
echo -e " ${c}${B}PROTOCOL${R} → ${w}$proto${R}"
echo -e " ${c}${B}DATE${R}    → ${w}$(date '+%Y-%m-%d %H:%M:%S UTC')${R}\n"

echo -e " ${m}██████████████████████████████████████████████████████████████${R}\n"

for header in "${!sec[@]}"; do
    check_header "$header"
done

if [[ -n "$server_leak" ]]; then
    echo -e "\n ${y}${B}[!] INFORMATION DISCLOSURE${R}"
    echo -e "    ${y}$server_leak${R}"
    echo -e "    ${y}→ Recommendation: Remove or obfuscate these headers${R}"
fi

echo -e "\n ${m}██████████████████████████████████████████████████████████████${R}"

perc=$((tot * 100 / max_score))

if   ((perc >= 95)); then gr="${blink}NUCLEAR${R}"   col="$g"
elif ((perc >= 88)); then gr="GODMODE" col="$g"
elif ((perc >= 75)); then gr="ELITE"   col="$g"
elif ((perc >= 60)); then gr="PRO"     col="$y"
else                      gr="VULNERABLE" col="$r"
fi

echo -e "\n ${w}${B}SECURITY RATING${R} → ${col}${B}${tot}/${max_score} (${gr}) ${perc}%${R}"
echo -e " ${m}██████████████████████████████████████████████████████████████${R}\n"

echo -e " ${y}TIPS:${R}"
echo -e "   • ${c}--insecure${R}   → for SSL issues"
echo -e "   • ${c}--verbose${R}    → detailed advice"
echo -e "   • Check also: https://securityheaders.com/?q=$domain\n"

echo -e "         ${m}${B}MR.Thugh${R} ${r}SCAN COMPLETE${R}  ☠  ${blink}2026${R}\n"
echo -e " ${r}██████████████████████████████████████████████████████████████${R}\n"
