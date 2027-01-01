#!/bin/sh
set -eu
umask 077
PATH=/opt/bin:/opt/sbin:/bin:/sbin:/usr/bin:/usr/sbin
export PATH
fail() { echo "$*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || fail 'Run as root'
[ "$(uname -m)" = aarch64 ] || fail 'This build is for aarch64'
cd "$(dirname "$0")"
sha256sum -c SHA256SUMS
[ -d /opt/etc/init.d ] || fail 'Entware init.d is unavailable'
for p in /opt/knd /opt/bin/kndctl /opt/bin/knd-web /opt/etc/init.d/S99knd; do
    [ ! -e "$p" ] && [ ! -L "$p" ] || fail "$p already exists; refusing overwrite"
done
[ ! -e /opt/prism-diag/active ] || fail 'Stop Prism Diagnostic first'
# Only clean files owned by this fresh install, and never delete raw diagnostics.
created=0
cleanup() {
    rc=$?
    if [ "$rc" -ne 0 ] && [ "$created" = 1 ]; then
        if [ -f /opt/etc/init.d/S99knd ]; then
            sh /opt/etc/init.d/S99knd stop || { echo 'Web service may still be running; inspect before retrying' >&2; return; }
        fi
        if [ ! -e /opt/knd/session ]; then
            rm -f /opt/etc/init.d/S99knd /opt/bin/knd-web
            /opt/bin/kndctl uninstall --yes || :
        fi
    fi
}
trap cleanup EXIT
sh ./kndctl.sh install
created=1
cp knd-web /opt/bin/knd-web
chmod 700 /opt/bin/knd-web
/opt/bin/kndctl _setup-lan "$@"
cp S99knd /opt/etc/init.d/S99knd
chmod 700 /opt/etc/init.d/S99knd
sh /opt/etc/init.d/S99knd start
printf '\nOnly the web panel starts automatically. Capture is OFF.\nChange password: kndctl password\nUninstall: kndctl uninstall --yes (stops capture and deletes all KND data)\n'
