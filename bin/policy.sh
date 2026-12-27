#!/system/bin/sh
# Settings live outside the module so upgrades preserve this device's choices.
# No executable configuration, no profile override by the UI.
ncg=/data/adb/network-chain-module
ksubb=/data/adb/ksu/bin/busybox
users_root=/data/system/users

valid_user() {
    case "$1" in ''|0*|*[!0-9]*) return 1 ;; esac
    [ "${#1}" -le 5 ] && [ "$1" -le 21473 ] && [ -d "$users_root/$1" ]
}

read_users() {
    users='' excluded='' user_ranges=''
    for entry in "$users_root"/[1-9]*; do
        num=${entry##*/}
        valid_user "$num" || continue
        users="${users:+$users }$num"
        [ -f "$ncg/bypass-$num" ] || continue
        excluded="${excluded:+$excluded }$num"
        first=$((num * 100000))
        last=$(((num + 1) * 100000 - 1))
        user_ranges="${user_ranges:+$user_ranges }$first-$last"
    done
}

change_user() (
    valid_user "$1" || exit 2
    case "$2" in
        1) umask 077; : > "$ncg/bypass-$1" || exit 5 ;;
        0) rm -f "$ncg/bypass-$1" || exit 5 ;;
        *) exit 2 ;;
    esac
    event info settings user_bypass "$2"
)

allowed_key() {
    case "$1" in
        automation|auto_cell|auto_wifi|home_off) [ ! -e "$ncg/manual-only" ] ;;
        wifi_only|vpn_default|split_dns|profile_fix|box_dns|redir_host|sniff_web) return 0 ;;
        *) return 1 ;;
    esac
}

read_policy() {
    # No hardware detection or device-specific presets. Only explicit choices
    # can enable an option. An optional local lock is independent of Wi-Fi.
    automation=0 wifi_only=0 auto_cell=0 auto_wifi=0 home_off=0
    vpn_default=0 split_dns=0 profile_fix=0 box_dns=0 redir_host=0 sniff_web=0
    if [ -f "$ncg/settings" ]; then
        while IFS='=' read -r opt val; do
            case "$val" in 0|1) ;; *) continue ;; esac
            allowed_key "$opt" || continue
            case "$opt" in
                automation) automation=$val ;;
                wifi_only) wifi_only=$val ;;
                auto_cell) auto_cell=$val ;;
                auto_wifi) auto_wifi=$val ;;
                home_off) home_off=$val ;;
                vpn_default) vpn_default=$val ;;
                split_dns) split_dns=$val ;;
                profile_fix) profile_fix=$val ;;
                box_dns) box_dns=$val ;;
                redir_host) redir_host=$val ;;
                sniff_web) sniff_web=$val ;;
            esac
        done < "$ncg/settings"
    fi
    return 0
}

print_policy() {
    printf 'automation=%s\nwifi_only=%s\nauto_cell=%s\nauto_wifi=%s\nhome_off=%s\n' \
        "$automation" "$wifi_only" "$auto_cell" "$auto_wifi" "$home_off"
    printf 'vpn_default=%s\nsplit_dns=%s\nprofile_fix=%s\nbox_dns=%s\nredir_host=%s\nsniff_web=%s\n' \
        "$vpn_default" "$split_dns" "$profile_fix" "$box_dns" "$redir_host" "$sniff_web"
}

# Exact SSIDs are exposed only to the local settings page, never to the journal.
wifi_name() {
    "$ksubb" timeout 2 /system/bin/cmd wifi status 2>/dev/null |
        sed -n 's/^Wifi is connected to "\(.*\)"$/\1/p' | head -1
}

# Log only fixed event codes and safe scalar values. Bound the journal, and
# serialize writers from the supervisor, both workers and the WebUI.
event() (
    set +e
    umask 077
    [ -d "$ncg" ] || exit 0
    exec 7>"$ncg/journal.lock"
    "$ksubb" flock 0 <&7 || exit 0
    f=$ncg/events
    if [ -f "$f" ] && [ "$(stat -c %s "$f")" -gt 24576 ]; then
        tail -n 160 "$f" > "$f.next" && mv -f "$f.next" "$f"
    fi
    case "${4:-}" in *[!a-zA-Z0-9_.:-]*) exit 0 ;; esac
    printf '%s|%s|%s|%s|%s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$1" "$2" "$3" "${4:-}" >> "$f"
    exit 0
)

change_setting() (
    [ "$#" = 2 ] || exit 2
    case "$2" in 0|1) ;; *) exit 2 ;; esac
    allowed_key "$1" || exit 3
    exec 6>"$ncg/settings.lock"
    "$ksubb" flock -n 0 <&6 || exit 4
    read_policy
    tmp=$(mktemp "$ncg/.settings.XXXXXXXX") || exit 5
    trap 'rm -f "$tmp"' EXIT
    print_policy | awk -F= -v k="$1" -v v="$2" '{if ($1==k) print k "=" v; else print $0}' > "$tmp" &&
        mv -f "$tmp" "$ncg/settings" || exit 5
    event info settings "$1" "$2"
)

home_file() {
    if [ -f "$ncg/home-ssids" ]; then printf '%s\n' "$ncg/home-ssids"
    else printf '%s\n' "$ncg/home-ssid"; fi
}

is_home() {
    grep -Fqx -e "$1" "$(home_file)" 2>/dev/null
}

ssid_hex() { printf '%s' "$1" | xxd -p -c 64; }

list_homes() (
    case "$(physical_link)" in
        'underlay wlan'*)
            current=$(wifi_name)
            case "$current" in ''|'<unknown ssid>') ;; *) printf 'current=%s\n' "$(ssid_hex "$current")" ;; esac ;;
    esac
    file=$(home_file)
    if [ -f "$file" ]; then
        while IFS= read -r item || [ -n "$item" ]; do
            [ -n "$item" ] && printf 'ssid=%s\n' "$(ssid_hex "$item")"
        done < "$file"
    fi
    echo complete=1
)

# WebUI arguments are lower-case hex, never shell-quoted SSID strings.
# One entry per line. Keep an empty file after removing the last network.
change_home() (
    case "$1" in add|remove) ;; *) exit 2 ;; esac
    case "$2" in ''|*[!a-f0-9]*) exit 2 ;; esac
    [ "${#2}" -le 64 ] && [ $((${#2} % 2)) -eq 0 ] || exit 2
    printf '%s' "$2" | grep -Eq '^([0-9a-f]{2})*([01][0-9a-f]|7f)' && exit 2
    ssid=$(printf '%s' "$2" | xxd -r -p) || exit 2
    [ "$(ssid_hex "$ssid")" = "$2" ] && [ "$ssid" != '<unknown ssid>' ] || exit 2
    exec 6>"$ncg/settings.lock"
    "$ksubb" flock -n 0 <&6 || exit 4
    file=$(home_file)
    tmp=$(mktemp "$ncg/.home.XXXXXXXX") || exit 5
    trap 'rm -f "$tmp"' EXIT
    if [ -f "$file" ]; then
        SSID="$ssid" awk 'length && ("x" $0) != ("x" ENVIRON["SSID"]) && !seen[$0]++' "$file" > "$tmp" || exit 5
    fi
    if [ "$1" = add ]; then
        if is_home "$ssid"; then exit 0; fi
        printf '%s\n' "$ssid" >> "$tmp" || exit 5
    fi
    mv -f "$tmp" "$ncg/home-ssids" || exit 5
    event info settings home "$1"
)
