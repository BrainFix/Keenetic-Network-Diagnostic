#!/bin/sh
set -eu
umask 077
[ "$(id -u)" = 0 ] || { echo 'Run as root'; exit 1; }
[ "$(uname -m)" = aarch64 ] || { echo 'This build is for aarch64'; exit 1; }
cd "$(dirname "$0")"
sha256sum -c SHA256SUMS
[ ! -e /opt/bin/knd-web ] && [ ! -L /opt/bin/knd-web ] || { echo 'knd-web already exists'; exit 1; }
[ ! -e /opt/prism-diag/active ] || { echo 'Stop Prism Diagnostic first'; exit 1; }
sh ./kndctl.sh install
# Move only onto a previously absent path (installer is run manually as root).
if ! cp knd-web /opt/bin/knd-web || ! chmod 700 /opt/bin/knd-web; then
 echo 'Web install failed; inspect /opt/bin/knd-web and /opt/knd. Core was installed.'; exit 1
fi
printf '%s\n' 'Next: /opt/bin/knd-web init-token'
