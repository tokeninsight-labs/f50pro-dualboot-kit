#!/bin/sh
# Feed the plugin on stdin on an OpenWrt test guest. Only a temporary UCI tree is touched.
set -eu
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
mkdir "$d/delta"
sed "s|uci.cursor()|uci.cursor('$d', '$d/delta')|; /system('(sleep 1; wifi reload)/d" > "$d/plugin"
grep -q "uci.cursor('$d'" "$d/plugin" && ! grep -q 'wifi reload' "$d/plugin" || exit 1
cd "$d"
cat >wireless <<'CONFIG'
config wifi-iface 'sta'
 option device 'radio0'
 option mode 'sta'
 option ssid 'uplink'
config wifi-iface 'guest'
 option device 'radio0'
 option mode 'ap'
 option network 'guest'
 option ssid 'guest'
CONFIG
call() { echo "${2:-}" | ucode plugin call "$1"; }
[ "$(call status | jsonfilter -e '@.ok')" = 0 ]
ap() {
    printf "config wifi-iface '%s'\n option mode 'ap'\n option device 'radio0'\n option network 'lan'\n option ssid '%s'\n option key 'unchanged'\n" "$1" "$1" >> wireless
}
ap local1
[ "$(call status | jsonfilter -e '@.ssid')" = local1 ]
ap local2
[ "$(call status | jsonfilter -e '@.ok')" = 0 ]
ap default_radio0
[ "$(call update '{"expected_ssid":"local1","ssid":"new"}' | jsonfilter -e '@.ok')" = 0 ]
[ "$(call update '{"expected_ssid":"default_radio0","ssid":"new"}' | jsonfilter -e '@.ok')" = 1 ]
get() { uci -c "$d" -P "$d/delta" get "wireless.$1"; }
[ "$(get default_radio0.ssid)" = new ] && [ "$(get default_radio0.key)" = unchanged ] || exit 1
[ "$(call update '{"expected_ssid":"new","ssid":"new","key":"changed123"}' | jsonfilter -e '@.ok')" = 1 ]
[ "$(get default_radio0.key)" = changed123 ]
[ "$(get sta.ssid)" = uplink ]
[ "$(get guest.ssid)" = guest ]
[ "$(get local1.ssid)" = local1 ]
echo WIFI_OK
