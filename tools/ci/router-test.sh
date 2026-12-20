#!/bin/sh
# Runs inside an OpenWrt rootfs container (openwrt/rootfs:armsr-armv8-*) on an
# arm64 runner: installs the package, registers a WARP account through the
# LuCI backend, scans MASQUE, brings the warp interface up through netifd and
# checks that traffic bound to it comes out of WARP.
#
#   router-test.sh /pkgs
set -u
PKGS="${1:-/pkgs}"
FAILED=0
fail() { echo "FAIL: $*"; FAILED=1; }
step() { echo; echo "=== $*"; }

dump_logs() {
	step "netifd log"
	tail -n 80 /tmp/netifd.log 2>/dev/null
	step "registration log"
	cat /tmp/rrws-state/register.log 2>/dev/null | tail -n 40
}

step "install"
mkdir -p /var/lock /var/run/ubus /tmp/run
if command -v apk >/dev/null 2>&1; then
	apk update >/dev/null
	# kmod-tun's own postinst cannot load a module in a container; the host
	# kernel already has TUN, so its failure is expected and ignored.
	apk add --allow-untrusted "$PKGS"/luci-app-rrws-*.apk curl 2>&1 | tail -n 5
else
	opkg update >/dev/null
	opkg install "$PKGS"/luci-app-rrws_*.ipk curl 2>&1 | tail -n 5
fi
for f in /usr/bin/rrws /usr/share/rpcd/ucode/luci.rrws /lib/netifd/proto/masque.sh \
	/lib/netifd/rrws-masque-up /usr/share/licenses/luci-app-rrws/NOTICE; do
	[ -e "$f" ] || fail "not installed: $f"
done
[ -x /lib/netifd/proto/masque.sh ] || fail "masque.sh is not executable"
/usr/bin/rrws version || fail "engine does not run"
[ "$FAILED" = 0 ] || exit 1

step "services (ubusd, netifd, rpcd)"
# Only loopback: netifd must leave the container's own eth0 alone.
cat > /etc/config/network <<'EOF'
config interface 'loopback'
	option device 'lo'
	option proto 'static'
	option ipaddr '127.0.0.1'
	option netmask '255.0.0.0'
EOF
touch /etc/config/firewall
/sbin/ubusd &
sleep 1
/sbin/netifd -S > /tmp/netifd.log 2>&1 &
/sbin/rpcd &
sleep 3
ubus list | grep -q '^luci.rrws$' || { ubus list; fail "rpcd did not load luci.rrws"; exit 1; }
ubus call network get_proto_handlers | grep -q '"masque"' || fail "netifd does not know proto masque"
ubus call luci.rrws version

step "register through the LuCI backend (the package's own ladder)"
ubus call luci.rrws register
i=0
while [ $i -lt 150 ]; do
	st=$(ubus call luci.rrws accountStatus)
	echo "$st" | grep -q '"registering": false' && echo "$st" | grep -q '"registered": true' && break
	sleep 2
	i=$((i + 2))
done
echo "$st"
echo "$st" | grep -q '"registered": true' || { dump_logs; fail "no account after ${i}s"; exit 1; }
echo "$st" | grep -q '"masque": true' || { dump_logs; fail "the account has no MASQUE device"; exit 1; }

step "MASQUE scan (engine, as the backend runs it)"
/usr/bin/rrws scan -a /etc/rrws-account.json --json -p masque -t 5 -jt 8 -P \
	> /tmp/scan.json 2> /tmp/scan.log
tail -n 15 /tmp/scan.log
grep -q '"proto": "masque"' /tmp/scan.json || fail "scan report does not name the protocol"
working=$(sed -n 's/^  "working": \([0-9]*\),*/\1/p' /tmp/scan.json)
echo "working MASQUE endpoints: ${working:-0}"
[ "${working:-0}" -gt 0 ] || fail "the MASQUE scan found nothing"
best=$(sed -n 's/^ *"endpoint": "\(.*\)",*/\1/p' /tmp/scan.json | head -n 1)
[ -n "$best" ] || best=162.159.198.1:443
echo "best: $best"

# Waits until a line matching $1 shows up in the netifd log after line $2.
wait_log() {
	pat="$1"; from="$2"; limit="${3:-60}"
	i=0
	while [ $i -lt "$limit" ]; do
		tail -n +"$((from + 1))" /tmp/netifd.log | grep -q -- "$pat" && return 0
		sleep 2
		i=$((i + 2))
	done
	return 1
}
mark() { wc -l < /tmp/netifd.log; }

check_iface() {
	label="$1"
	wait="${2:-60}"
	i=0
	while [ $i -lt "$wait" ]; do
		ubus call network.interface.warp status 2>/dev/null | grep -q '"up": true' && break
		sleep 2
		i=$((i + 2))
	done
	ubus call network.interface.warp status | grep -E '"up"|"l3_device"|"address"' | head -n 5
	ubus call network.interface.warp status | grep -q '"up": true' || { fail "$label: warp did not come up"; return; }
	ubus call network.interface.warp status | grep -q '"address": "172\.16\.' || fail "$label: no WARP address on the interface"
	[ -d /sys/class/net/warp ] || fail "$label: no warp device"
	trace=$(curl -s --interface warp --max-time 25 https://www.cloudflare.com/cdn-cgi/trace)
	echo "$trace" | grep -E '^(ip|colo|warp)='
	echo "$trace" | grep -q '^warp=on' || fail "$label: traffic through warp does not come out of WARP"
	ubus call luci.rrws masqueStatus | grep -E '"up"|"endpoint"|"transport"'
}

step "interface warp over HTTP/3 through the backend ($best)"
ubus call luci.rrws masqueApply "{\"endpoint\":\"$best\",\"transport\":\"h3\",\"sni\":\"\"}"
uci show network.warp
uci show firewall | grep -E "name='warp'|network='warp'|dest='warp'" || fail "no firewall zone for warp"
check_iface h3

step "interface warp over HTTP/2"
ubus call luci.rrws masqueApply '{"endpoint":"162.159.198.2:443","transport":"h2","sni":""}'
sleep 3
check_iface h2

step "post-quantum key exchange and IPv6 through the backend"
m=$(mark)
ubus call luci.rrws masqueApply "{\"endpoint\":\"$best\",\"transport\":\"h3\",\"sni\":\"\",\"pq\":true,\"ipv6\":true}"
[ "$(uci -q get network.warp.pq)" = 1 ] || fail "pq is not set on the interface"
[ "$(uci -q get network.warp.ipv6)" = 1 ] || fail "ipv6 is not set on the interface"
wait_log 'Connected to MASQUE server' "$m" 60 || fail "pq: no connection"
check_iface pq
ubus call network.interface.warp status | grep -q '"address": "2606:' || fail "pq: no IPv6 address with ipv6=1"
# The GitHub runner's network passes the post-quantum handshake, so it must
# connect with it; a fall back here would mean the option does nothing.
tail -n +"$((m + 1))" /tmp/netifd.log | grep -q 'post-quantum key exchange)' \
	|| fail "pq: the engine did not connect with the post-quantum key exchange"

step "fall back from post-quantum to P-256 (two dead endpoints first)"
m=$(mark)
uci set network.warp.endpoint='192.0.2.1:443,192.0.2.2:443,162.159.198.1:443'
uci set network.warp.pq=1
uci set network.warp.ipv6=0
uci commit network
ubus call network reload
wait_log '(P-256 key exchange)' "$m" 150 || fail "fallback: no P-256 connection in the log"
tail -n +"$((m + 1))" /tmp/netifd.log | grep -q 'falling back to P-256 for this session' \
	|| fail "fallback: no switch to P-256 in the log"
tail -n +"$((m + 1))" /tmp/netifd.log | grep -E 'connect|falling|Connected' | tail -n 8
check_iface fallback

step "switch it off"
ubus call luci.rrws masqueDown
sleep 3
ubus call network.interface.warp status | grep -q '"up": false' || fail "warp is still up after masqueDown"
[ "$(uci -q get network.warp.auto)" = 0 ] || fail "auto is not 0 after masqueDown"

dump_logs
[ "$FAILED" = 0 ] && echo "ALL OK"
exit "$FAILED"
