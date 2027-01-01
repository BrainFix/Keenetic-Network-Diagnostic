"""Generate one self-extracting installer from verified package files."""
import base64, hashlib, io, pathlib, sys, tarfile
package = pathlib.Path(sys.argv[1])
output = pathlib.Path(sys.argv[2])
buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode='w:gz') as tar:
    for name in ('kndctl.sh', 'knd-web', 'install.sh', 'S99knd', 'SHA256SUMS'):
        tar.add(package / name, arcname=name, recursive=False)
payload = buf.getvalue()
digest = hashlib.sha256(payload).hexdigest()
header = """#!/bin/sh
# KND self-extracting Linux ARM64 development installer
set -eu
umask 077
PATH=/opt/bin:/opt/sbin:/bin:/sbin:/usr/bin:/usr/sbin
export PATH
[ "$(id -u)" = 0 ] || { echo 'Run as root'; exit 1; }
[ "$(uname -m)" = aarch64 ] || { echo 'This build is for aarch64'; exit 1; }
tmp=$(mktemp -d /opt/.knd-install.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
base64 -d > "$tmp/payload.tar.gz" <<'KND_PAYLOAD'
"""
tail = """KND_PAYLOAD
(cd "$tmp"; printf '%s  payload.tar.gz\\n' '""" + digest + """' | sha256sum -c -; tar -xzf payload.tar.gz)
sh "$tmp/install.sh" "$@"
"""
output.write_text(header + base64.encodebytes(payload).decode("ascii") + tail)
output.chmod(0o700)
