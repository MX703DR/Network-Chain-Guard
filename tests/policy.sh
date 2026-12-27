#!/system/bin/sh
# Test on an Android device with KSU. No changes to active settings or routes.
bin=/data/adb/modules/network_chain_guard/bin
work=$(mktemp -d /data/local/tmp/ncg-policy.XXXXXXXX) || exit 1
trap 'rm -f "$work/home-ssid" "$work/home-ssids" "$work/settings" "$work/settings.lock" "$work/journal.lock" "$work/events" "$work/manual-only" "$work/bypass-10" "$work/bypass-21"; rmdir "$work/10" "$work/21" "$work"' EXIT
set -eu
umask 077
. "$bin/policy.sh"
. "$bin/transport.sh"
ncg="$work"
state="$work"
mkdir -p "$work"
users_root="$work"
mkdir "$work/10" "$work/21"
read_policy
if print_policy | grep -qv '=0$'; then exit 10; fi
read_users
[ "$users" = '10 21' ] && [ -z "$excluded" ] || exit 11
if change_user 0 1 || change_user 7 1 || change_user ../21 1; then exit 30; fi
change_user 10 1
change_user 21 1
read_users
[ "$user_ranges" = "1000000-$((1100000-1)) 2100000-$((2200000-1))" ] || exit 31
change_user 10 0
read_users
[ "$user_ranges" = "2100000-$((2200000-1))" ] || exit 32
[ "$(transition wifi cellular)" = none ] || exit 33
for opt in auto_wifi home_off auto_cell; do change_setting "$opt" 1; done
read_policy
[ "$(transition wifi home)" = none ] || exit 34
change_setting automation 1
read_policy
[ "$(transition wifi cellular)" = up ] || exit 35
change_setting wifi_only 1
read_policy
[ "$(transition wifi cellular)" = none ] || exit 36
echo opt-in-ok
printf 'legacy\n' > "$work/home-ssid"
n=0
for value in '测试 5G' '-option like' '  edge spaces  ' '$(id);$HOME|*' 'a\b$" x' '123' '00123' '12345678901234567890123456789012'; do
    n=$((n+1))
    hex=$(ssid_hex "$value")
    change_home add "$hex"
    change_home add "$hex"
    is_home "$value" || exit 12
    [ "$(wc -l < "$work/home-ssids")" -eq $((n+1)) ] || exit 13
done
echo add-ok
change_home remove 313233
is_home 00123 || exit 14
if is_home 123; then exit 15; fi
for bad in '' 0 00 0a 0d 200a11 7f 123 202020202020202020202020202020202020202020202020202020202020202020 'a;id'; do
    if change_home add "$bad"; then exit 16; fi
done
wifi_name() { echo legacy; }
[ "$(link_class wlan0)" = home ] || exit 17
[ "$(transition wifi home)" = down ] || exit 18
[ "$(transition home wifi)" = up ] || exit 19
[ "$(transition home home)" = none ] || exit 20
[ "$(transition '' home)" = none ] || exit 21
while IFS= read -r n; do change_home remove "$(ssid_hex "$n")"; done < "$work/home-ssids"
[ ! -s "$work/home-ssids" ] && [ "$(link_class wlan0)" = wifi ] || exit 22
echo remove-validate-ok
touch "$work/manual-only"
read_policy
[ "$automation$auto_wifi$home_off$auto_cell" = 0000 ] || exit 24
for key in automation auto_wifi home_off auto_cell; do
    if change_setting "$key" 1; then exit 25; fi
done
automation=1 auto_cell=1 auto_wifi=1 home_off=1
for old in '' home wifi cellular ethernet; do
    for next in home wifi cellular ethernet; do
        [ "$(transition "$old" "$next")" = none ] || exit 27
    done
done
echo local-lock-ok
