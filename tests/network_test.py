"""Synthetic regressions for automatic interfaces and actual 512 KiB issue."""
import pathlib, subprocess, tempfile, re, json, os

source=(pathlib.Path(__file__).resolve().parents[1]/'core/kndctl.sh').read_text()
functions=source.rsplit('\nroot\ncase',1)[0]
with tempfile.TemporaryDirectory(prefix='knd-network-test-') as td:
    r=pathlib.Path(td)
    bin=r/'bin';bin.mkdir()
    data=r/'data';data.mkdir()
    (data/'lan.json').write_text('{"Interface":"br0"}')
    fake=r/'conntrack'
    def mock(name,content):
        p=bin/name;p.write_text(content);p.chmod(0o755)
    mock('ip','''#!/bin/sh
case "$*" in
 "route show")
  printf '%s\\n' 'default via 192.0.2.1 dev eth3 metric 1000'
  if [ "${AMBIG:-0}" = 1 ]; then printf '%s\\n' 'default via 192.0.2.2 dev eth2 metric 1000'; else printf '%s\\n' 'default via 192.0.2.2 dev eth2 metric 2000'; fi ;;
 "route get 192.0.2.10") echo '192.0.2.10 dev br1 src 192.0.2.1' ;;
 "route get 192.0.2.11") echo '192.0.2.11 via 192.0.2.1 dev eth3' ;;
 "link show dev br0") exit 0 ;;
 *) exit 1 ;;
esac
''')
    mock('curl','''#!/bin/sh
while [ "$#" -gt 0 ]; do if [ "$1" = -o ]; then shift; printf '%s\\n' '{"connections":[]}' > "$1"; exit 0; fi; shift; done
exit 1
''')
    prefix=functions.replace('PATH=/opt/bin:/opt/sbin:',f'PATH={bin}:').replace('BASE=/opt/knd',f'BASE={data}').replace('/proc/net/nf_conntrack',str(fake))
    def run(body,expected=0,env=None):
        p=subprocess.run(['dash','-c',prefix+'\n'+body],text=True,capture_output=True,env={**os.environ,**(env or {})})
        assert p.returncode==expected,(p.returncode,p.stdout,p.stderr)
        return p.stdout
    assert run('settings all 0 5 auto auto; echo "$LAN $WAN"').strip()=='br0 eth3'
    assert run('settings 192.0.2.10 0 5 auto auto; echo "$LAN $WAN"').strip()=='br1 eth3'
    run('settings all 0 5 auto auto',expected=1,env={'AMBIG':'1'})
    run('settings 192.0.2.11 0 5 auto auto',expected=1)
    assert run('settings all 0 5 br0 eth2; echo "$LAN $WAN"').strip()=='br0 eth2'

    def fake_table(count):
        fake.write_text(''.join(f'ipv4 2 tcp 6 1200 ESTABLISHED src=192.0.2.10 dst=198.51.100.1 sport={10000+i} dport=443 '+('packets=123 bytes=456789 '+ 'assured '*24)+'[ASSURED]\n' for i in range(count)))
    # 500 entries × 6 snapshots was enough to hit the previous 512 KiB segment cap.
    fake_table(500)
    d=data/'seg';d.mkdir()
    run(f'd={d}; TV=all; for i in 1 2 3 4 5 6; do sample || exit 1; done')
    ct=d/'conntrack.log';text=ct.read_text()
    assert ct.stat().st_size>524288
    assert len(re.findall(r'# CONNTRACK matched=500 written=500 omitted=0',text))==6
    assert len(re.findall(r'^ipv4 ',text,re.M))==3000
    assert not (d/'sample-errors.log').exists()
    assert len([json.loads(l) for l in (d/'mihomo.jsonl').read_text().splitlines()])==6
    assert not list(d.glob('*.tmp'))
    # Oversized sample is explicitly truncated, and repeated capped snapshots cannot exceed file cap.
    fake_table(3000)
    run(f'd={d}; TV=all; for i in 1 2 3 4 5 6 7 8; do sample || exit 1; done')
    text=ct.read_text()
    assert ct.stat().st_size<=4194304
    stats=re.findall(r'# CONNTRACK matched=(\d+) written=(\d+) omitted=(\d+)',text)
    assert any(int(a)==3000 and int(c)>0 and int(b)+int(c)==3000 for a,b,c in stats)
    assert 'CONNTRACK_SNAPSHOT_TRUNCATED' in (d/'sample-errors.log').read_text()
    assert 'CONNTRACK_SEGMENT_LIMIT' in (d/'sample-errors.log').read_text()
    assert text.endswith('\n')
    assert all(l.endswith('[ASSURED]') for l in text.splitlines() if l.startswith('ipv4'))
    assert not list(d.glob('*.tmp'))
    # Sample actual target path at 2 second cadence uses its own cap.
    d2=data/'seg-target';d2.mkdir()
    fake_table(500)
    run(f'd={d2}; TV=192.0.2.10; for i in 1 2 3 4 5 6; do sample || exit 1; done')
    assert len(re.findall(r'# CONNTRACK matched=500 written=500 omitted=0',(d2/'conntrack.log').read_text()))==6
print('PASS: auto LAN/WAN; 512 KiB regression; bounded complete snapshots and explicit truncation')
