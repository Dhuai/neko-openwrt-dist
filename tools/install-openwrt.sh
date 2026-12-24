#!/bin/sh
# Universal OpenWrt installer/upgrader for Neko .ipk packages.
# Supports both classic opkg (OpenWrt <= 24.10) and apk-based firmware (OpenWrt 25.12+).
set -eu

usage() {
	echo "Usage: sh $0 <neko_*.ipk> [--sha256 <expected_sha256>]" >&2
	exit 2
}

[ $# -ge 1 ] || usage
IPK_PATH="$1"
shift

EXPECTED_SHA=""
while [ $# -gt 0 ]; do
	case "$1" in
		--sha256)
			[ $# -ge 2 ] || usage
			EXPECTED_SHA="$2"
			shift 2
			;;
		*)
			usage
			;;
	esac
done

[ -f "$IPK_PATH" ] || {
	echo "ERROR: package not found: $IPK_PATH" >&2
	exit 1
}

if [ -z "$EXPECTED_SHA" ] && [ -f "${IPK_PATH}.sha256" ]; then
	EXPECTED_SHA=$(awk 'NR==1 {print $1}' "${IPK_PATH}.sha256")
fi

if [ -n "$EXPECTED_SHA" ]; then
	ACTUAL_SHA=$(sha256sum "$IPK_PATH" | awk '{print $1}')
	if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
		echo "ERROR: SHA-256 mismatch for $IPK_PATH" >&2
		echo "  expected: $EXPECTED_SHA" >&2
		echo "  actual:   $ACTUAL_SHA" >&2
		exit 1
	fi
	echo "[ok] SHA-256 verified: $ACTUAL_SHA"
fi

if command -v opkg >/dev/null 2>&1; then
	echo "[info] opkg detected; installing via opkg..."
	opkg install --force-reinstall "$IPK_PATH"
	/etc/init.d/neko enable 2>/dev/null || true
	/etc/init.d/neko restart
	echo "[ok] Neko installed via opkg."
	exit 0
fi

echo "[info] opkg not found (OpenWrt 25.12+ / apk firmware detected); unpacking .ipk payload safely..."

TMP_DIR="/tmp/neko-ipk-install.$$"
OLD_PORT=""
cleanup() {
	rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

mkdir -p "$TMP_DIR/control" "$TMP_DIR/verify"
tar -xzf "$IPK_PATH" -C "$TMP_DIR"

for req in debian-binary control.tar.gz data.tar.gz; do
	if [ ! -f "$TMP_DIR/$req" ]; then
		echo "ERROR: invalid .ipk archive (missing $req)" >&2
		exit 1
	fi
done

tar -xzf "$TMP_DIR/control.tar.gz" -C "$TMP_DIR/control"
# Dry-extract data.tar.gz into temp directory first to ensure archive integrity before touching /
tar -xzf "$TMP_DIR/data.tar.gz" -C "$TMP_DIR/verify"
if [ ! -f "$TMP_DIR/verify/usr/bin/neko" ]; then
	echo "ERROR: invalid .ipk payload (missing usr/bin/neko)" >&2
	exit 1
fi

if [ -s /etc/neko/port ]; then
	OLD_PORT=$(cat /etc/neko/port)
fi

if [ -x /etc/init.d/neko ]; then
	echo "[info] Stopping existing neko service before binary replacement..."
	/etc/init.d/neko stop 2>/dev/null || true
	sleep 1
fi

# Unlink running-target binary first to avoid ETXTBSY on BusyBox tar
rm -f /usr/bin/neko
tar -xzf "$TMP_DIR/data.tar.gz" -C /

if [ -n "$OLD_PORT" ]; then
	printf '%s\n' "$OLD_PORT" > /etc/neko/port
fi

chmod 0755 /usr/bin/neko /etc/init.d/neko /usr/libexec/rpcd/luci.neko 2>/dev/null || true
if [ -f /usr/share/neko/bin/sing-box ]; then
	chmod 0755 /usr/share/neko/bin/sing-box 2>/dev/null || true
fi

if [ -f "$TMP_DIR/control/postinst" ]; then
	echo "[info] Running package postinst..."
	IPKG_INSTROOT="" sh "$TMP_DIR/control/postinst"
else
	rm -rf /tmp/luci-indexcache /tmp/luci-modulecache/ 2>/dev/null || true
	/etc/init.d/rpcd reload 2>/dev/null || true
	/etc/init.d/neko enable 2>/dev/null || true
	/etc/init.d/neko restart
fi

echo "[ok] Neko installed/upgraded successfully."
