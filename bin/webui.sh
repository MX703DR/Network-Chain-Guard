#!/system/bin/sh
# Private, finite interface to the KSU WebView. No arbitrary shell arguments,
# config dumps, raw logcat, destination addresses or subscription URLs.
set -u
umask 077
export PATH=/system/bin:/system/xbin
bin=${0%/*}
mod=${bin%/*}
. "$bin/policy.sh"
. "$bin/transport.sh"
state=$ncg
bridge=/data/adb/box-adguard-bridge
cfg=$box/run/state/config/startup-config
[ "$(id -u)" = 0 ] || exit 9
read_policy

line() { printf '%s=%s\n' "$1" "$2"; }
process_id() (
    id=$(cat "$1" 2>/dev/null)
    case "$id" in ''|*[!0-9]*|0|1) return ;; esac
    tr '\000' ' ' 2>/dev/null < "/proc/$id/cmdline" | grep -Fq "$2" && printf '%s' "$id"
)
count() { awk 'NF {n++} END {print n+0}' "$1" 2>/dev/null || echo 0; }
journal() {
    [ -f "$ncg/events" ] || return 0
    tail -n "$1" "$ncg/events" | awk -F'|' 'NF==5 && $1~/^[0-9: -]+$/ && $2~/^(info|warn)$/ &&
        $3~/^[a-z]+$/ && $4~/^[a-z_]+$/ && $5~/^[a-zA-Z0-9_.:-]*$/ {print "ev=" $0}'
}

firewall() {
    "$1" -c 2>/dev/null | awk -v af="$2" -v p="$port" -v chosen="$tun" '
        /^\*/ {table=substr($1,2); seen=1; next}
        function packets(   a) {split(substr($1,2),a,":"); return a[1]+0}
        / -A OUTPUT -j ADGUARD_OUTPUT/ && table!="filter" {hook=1}
        / -A ADGUARD_OUTPUT .* -j REDIRECT / && / -p tcp / {
            if (p!="" && $NF==p) portmatch=1
            redir=1
        }
        / -A ADGUARD_OUTPUT .* -j TPROXY / {redir=1}
        / -A ADGUARD_OUTPUT .* -j RETURN/ {
            if (/box-tun-owned-tcp/ && index($0," -o "chosen" ")) tunnel=1
            if (/--uid-owner 0 --gid-owner 3005/ && / -p tcp /) core=1
            if (/--uid-owner 0 --gid-owner 3005/ && / -p udp /) udp=1
            if (/ncg-user-tcp/ && /--uid-owner [0-9]+-[0-9]+ / && / -p tcp /) clone++
            if (/ncg-active-vpn/) vpn++
        }
        / -A OUTPUT .*box-adguard-selected-exit/ && / -j REDIRECT / && $NF==p {hits=packets(); bridge=1}
        / -A OUTPUT .*box-adguard-selected-exit/ && / -j REJECT/ {secure++}
        /adguard-listener-unavailable/ {bypass=1}
        / -A OUTPUT -j NCG_BOX_DNS/ {dns=1}
        / -A NCG_BOX_DNS / && /--dport 53/ && / -j MARK / {marks++; queries+=packets()}
        END {
            printf "fw%s=%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d\n",af,seen,hook,redir,portmatch,tunnel,core,udp,clone,vpn,bridge,hits,secure,bypass,(dns&&marks>=4),queries
        }'
}

routes() {
    ip "-$1" rule show 2>/dev/null | awk -v af="$1" -v uid="$aguid" '
        /^900[23]:.*lookup 2022([[:space:]]|$)/ {tun=1}
        /^8988:.*uidrange .*lookup / {vpn++}
        /^8989:.*fwmark 0x20000\/0x20000 .*goto 11000/ {protected++}
        /^8990:.*fwmark 0x2000000\/0x2000000 lookup 2022/ {dns=1}
        /^8991:.*iif lo uidrange / && $7==uid"-"uid && $9==11000 {direct=1}
        END {printf "route%s=%d,%d,%d,%d,%d,%d\n",af,(NR>0),tun,vpn,protected,dns,direct}'
}

owns_controller() {
    [ -n "$boxpid" ] && printf '%s\n' "$sockets" |
        grep -F '127.0.0.1:9090 ' | grep -Fq "pid=$boxpid,"
}

open_box() {
    # Never load dashboard content in the privileged manager WebView.
    boxpid=$(process_id "$box/run/box.pid" 'mihomo')
    sockets=$(ss -lntp 2>/dev/null)
    owns_controller || return 6
    url=http://127.0.0.1:9090/ui/
    [ "$(/system/bin/curl --noproxy '*' -s --max-time 2 -o /dev/null -w '%{http_code}' "$url")" = 200 ] || return 6
    open_url "$url"
}

open_url() {
    result=$(/system/bin/am start --user 0 -a android.intent.action.VIEW \
        -c android.intent.category.BROWSABLE -d "$1" 2>&1) || return 7
    case "$result" in *Error:*|*Exception*) return 7 ;; esac
    echo opened=1
}

controller() {
    owns_controller || return 0
    line controller 1
    /system/bin/curl -fsS --noproxy '*' --max-time 2 http://127.0.0.1:9090/configs 2>/dev/null |
        tr ',' '\n' | awk -F'"' '
            $2=="mode" && $4~/^(direct|global|rule)$/ {print "mode=" $4}
            $2=="interface-name" && $4~/^[A-Za-z0-9_.-]*$/ && !seen++ {print "live_if=" $4}
        '
    /system/bin/curl -fsS --noproxy '*' --max-time 2 http://127.0.0.1:9090/providers/rules 2>/dev/null |
        tr '}' '\n' | awk '
        /"adguard-bridge-ready"/ {key="live_ready"}
        /"adguard-app-exclusions"/ {key="live_apps"}
        /"adguard-app-filtering-exceptions"/ {key="live_exceptions"}
        key && match($0,/"ruleCount":[[:space:]]*[0-9]+/) {
            v=substr($0,RSTART,RLENGTH); sub(/.*:/,"",v); print key "=" (v+0)
        }
        {key=""}'
}

status() {
    line schema 3
    line version "$(sed -n 's/^version=//p' "$mod/module.prop")"
    line version_code "$(sed -n 's/^versionCode=//p' "$mod/module.prop")"
    read_users
    line users "$users"
    line excluded "$excluded"
    [ ! -e "$ncg/manual-only" ] || line locked 1
    [ ! -s "$ncg/resolver-policy.json" ] || line local_resolvers 1
    line time "$(date '+%H:%M:%S')"
    print_policy
    [ -s "$state/box-profile" ] && line has_profile 1
    if [ -e "$mod/disable" ] || [ -e "$mod/remove" ]; then line disabled 1; fi
    line init "$(getprop init.svc.ksu_network_chain)"
    line supervisor "$(process_id "$state/supervisor.pid" "$bin/supervisor.sh")"
    line worker "$(process_id "$state/vpn.pid" "$bin/vpn-coexist.sh --watch")"
    line watcher "$(process_id "$bridge/watcher.pid" "$bin/box_adguard_bridge.sh --watch")"
    boxpid=$(process_id "$box/run/box.pid" 'mihomo')
    line box "$boxpid"
    link=$(physical_link)
    link=${link#underlay }
    line link "$link"
    line network "$(link_class "$link")"
    line bound "$(cat "$state/vpn-underlay" 2>/dev/null)"
    if [ -e "$state/reload-needed" ]; then line pending 1; fi
    tun=$(awk '/^tun:/ {f=1;next} /^[^ ]/ {f=0} f && $1=="device:" && $2~/^[a-zA-Z0-9_.-]+$/ {print $2;exit}' "$cfg" 2>/dev/null)
    line tun "$tun"
    if [ -n "$tun" ] && [ -f "/sys/class/net/$tun/tun_flags" ]; then line tun_up 1; fi
    awk '
        /^dns:/ {d=1;next} /^[^ ]/ {d=0}
        d && $1=="enable:" && $2=="true" {print "dns_on=1"}
        d && $1=="enhanced-mode:" && $2~/^(redir-host|fake-ip)$/ {print "dns_mode=" $2}
        d && $1=="listen:" && $2~/^[0-9.:]+$/ {print "dns_addr=" $2}
        d && $1=="fallback-lazy-query:" && $2=="true" {lazy=1}
        d && $1=="geoip:" && $2=="true" {geo=1}
        d && $1=="geoip-code:" && $2~/^[A-Za-z][A-Za-z]$/ {region=toupper($2)}
        /^interface-name:/ && $2~/^[a-zA-Z0-9_.-]+$/ {print "cfg_if=" $2}
        $1=="proxy:" && $2=="NCG-Provider-Direct" {n++}
        $1=="adguard-bridge-ready:" {print "override=1"}
        END {
            if (lazy && geo && region!="") print "dns_region=" region
            print "direct_subs=" n+0
        }
    ' "$cfg" 2>/dev/null
    line user_providers "$(grep -cE '^  - UID,[0-9]+-[0-9]+$' "$box/mihomo/adguard-app-exclusions.yaml" 2>/dev/null)"
    line apps "$(grep -cE '^ +- ' "$box/mihomo/adguard-app-exclusions.yaml" 2>/dev/null)"
    line exceptions "$(grep -cE '^ +- ' "$box/mihomo/adguard-app-filtering-exceptions.yaml" 2>/dev/null)"
    line vpn_expected "$(count "$state/vpn-routes")"
    line vpn_protected "$(count "$state/vpn-protected")"
    line vpn_dns "$(count "$state/vpn-dns")"
    awk 'NF==2 && $1~/^[a-zA-Z0-9_.-]+$/ && $2~/^[0-9]+$/ {print "tunnel=" $1}' "$state/vpn-owners" 2>/dev/null
    awk '$1=="package" && $3~/^[a-zA-Z0-9_.]+$/ {print "vpn_app=" $3}' "$state/vpn-snapshot" 2>/dev/null
    aguid=$(awk '$1=="com.adguard.android" {print $2;exit}' /data/system/packages.list)
    if [ -n "$aguid" ]; then line installed_ag 1; fi
    [ -x "$box/bin/boxctl" ] && line installed_box 1
    port=$(cat "$bridge/redirect-port" 2>/dev/null)
    case "$port" in ''|*[!0-9]*) port='' ;; esac
    line port "$port"
    sockets=$(ss -lntp 2>/dev/null)
    if [ -n "$port" ] && printf '%s\n' "$sockets" | grep -F ":$port " | grep -qi adguard; then line listener 1; fi
    if printf '%s\n' "$sockets" | grep -F '127.0.0.1:39100 ' | grep -q '"bridge"'; then line bridge 1; fi
    if grep -q 'NETWORK,tcp' /dev/ksu-network-chain-adguard.yaml 2>/dev/null; then line provider 1; fi
    routes 4
    routes 6
    firewall iptables-save 4
    firewall ip6tables-save 6
    controller
    journal 3
    line complete 1
}

case "${1:-}" in
    status) [ "$#" = 1 ] || exit 2; status ;;
    events) [ "$#" = 1 ] || exit 2; journal 160; echo complete=1 ;;
    set) [ "$#" = 3 ] || exit 2; change_setting "$2" "$3" || exit $?; echo saved=1 ;;
    user) [ "$#" = 3 ] || exit 2; change_user "$2" "$3" || exit $?; echo saved=1 ;;
    homes) [ "$#" = 1 ] || exit 2; list_homes ;;
    home) [ "$#" = 3 ] || exit 2; change_home "$2" "$3" || exit $?; echo saved=1 ;;
    open-box) [ "$#" = 1 ] || exit 2; open_box ;;
    update)
        [ "$#" = 1 ] || exit 2
        url=$(sed -n 's/^updateJson=//p' "$mod/module.prop")
        [ "$url" = https://raw.githubusercontent.com/MX703DR/Network-Chain-Guard/main/update.json ] || exit 8
        result=$(/system/bin/curl -q --noproxy '*' -fsS --max-time 8 --max-filesize 8192 "$url" 2>/dev/null) || exit 8
        printf '%s\n' "$result" | awk -F'"' '
            $2=="version" && $4~/^[0-9]+\.[0-9]+\.[0-9]+$/ {v=$4}
            $2=="versionCode" && $3~/^: *[0-9]+,?$/ {c=substr($3,2)+0}
            END {if(v==""||c<1) exit 8; print "latest="v"\ncode="c"\ncomplete=1"}'
        ;;
    releases) [ "$#" = 1 ] || exit 2; open_url https://github.com/MX703DR/Network-Chain-Guard/releases/latest ;;
    *) exit 2 ;;
esac
