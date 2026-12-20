#!/bin/sh
# Registration ladder of luci-app-warp-masque, the same as RR WARP Scanner's:
# standard attempt, then zeroblock, then opera-proxy as the last resort.
# Launched detached by luci.warpmasque; stdout and stderr land in the
# registration log, so every line here is visible on the page.

BIN=/usr/bin/warp-masque
ACCOUNT=/etc/warp-masque.json
MARK=/tmp/warp-masque-state/registering
ZB=127.0.0.2:19999
OP=127.0.0.1:18080
EXTRA="$1"

trap 'rm -f "$MARK"' EXIT

stamp() { date '+%Y-%m-%d %H:%M:%S'; }
log() { echo "$(stamp) ladder  $*"; }

listening() { netstat -tln 2>/dev/null | grep -q "$1"; }

# The engine bounds itself; this only guards against a hang.
run_engine() {
	"$BIN" register "$@" &
	epid=$!
	i=0
	while [ "$i" -lt 300 ] && kill -0 "$epid" 2>/dev/null; do
		sleep 1
		i=$((i + 1))
	done
	if kill -0 "$epid" 2>/dev/null; then
		log "engine still running after ${i}s, killing"
		kill "$epid" 2>/dev/null
	fi
	wait "$epid" 2>/dev/null
}

# The account counts only with its MASQUE device: that is what this package is
# for. The outer WireGuard device is not registered at all (-no-outer).
ok() { [ "$1" -eq 0 ] && [ -s "$ACCOUNT" ] && grep -q '"masque"' "$ACCOUNT"; }

log "stage 1: standard registration"
run_engine $EXTRA -no-outer -a "$ACCOUNT"
rc=$?
if ok "$rc"; then
	log "account registered (standard path)"
	exit 0
fi
log "stage 1 failed (engine rc=$rc)"

if listening "$ZB"; then
	log "stage 2: registering through zeroblock ($ZB)"
	run_engine $EXTRA -no-outer -x "http://$ZB" -a "$ACCOUNT"
	rc=$?
	if ok "$rc"; then
		log "account registered (zeroblock)"
		exit 0
	fi
	log "stage 2 failed (engine rc=$rc)"
else
	log "stage 2: zeroblock not detected on $ZB, skipping"
fi

log "stage 3: opera-proxy as the last resort"
# MASQUE fork: OpenWrt 25.12 installs with apk, 24.10 with opkg.
if [ -x /etc/init.d/opera-proxy ]; then
	log "opera-proxy already installed"
elif command -v apk >/dev/null 2>&1; then
	log "installing opera-proxy from the feed (apk)"
	{ apk update && apk add opera-proxy; } || log "opera-proxy install failed"
else
	log "installing opera-proxy from the feed"
	{ opkg update && opkg install opera-proxy; } || log "opera-proxy install failed"
fi
/etc/init.d/opera-proxy start 2>/dev/null
i=0
while [ "$i" -lt 20 ] && ! listening "$OP"; do
	sleep 1
	i=$((i + 1))
done
if listening "$OP"; then
	log "registering through opera-proxy ($OP)"
	run_engine $EXTRA -no-outer -x "http://$OP" -a "$ACCOUNT"
	rc=$?
	if ok "$rc"; then
		log "account registered (opera-proxy)"
		exit 0
	fi
	log "stage 3 failed (engine rc=$rc)"
else
	log "opera-proxy did not come up on $OP"
fi

log "registration failed: all paths exhausted"
exit 1
