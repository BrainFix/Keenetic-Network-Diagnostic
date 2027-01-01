import os, tempfile, pathlib, subprocess, time, tarfile, json, glob
src=(pathlib.Path(__file__).resolve().parents[1]/'core/kndctl.sh').read_text()
with tempfile.TemporaryDirectory(prefix='knd-test-') as td:
    r=pathlib.Path(td); b=r/'bin'; b.mkdir(); fake=r/'conntrack'
    fake.write_text('ipv4 2 tcp 6 1200 ESTABLISHED src=192.0.2.10 dst=1.2.3.4 packets=10\nother src=192.0.2.100\n')
    def mock(name, code):
        p=b/name;p.write_text(code);p.chmod(0o755)
    mock('tcpdump','''#!/usr/bin/env python3
import sys,time,signal,struct,os
if '-d' in sys.argv or '--version' in sys.argv: print('mock tcpdump');sys.exit(0)
f=sys.argv[sys.argv.index('-w')+1]
signal.signal(signal.SIGTERM,lambda *a:sys.exit(0))
with open(f,'wb') as h:
 h.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,160,1));h.flush()
 open(f+'.pid','w').write(str(os.getpid()))
 while True: time.sleep(.1)
''')
    mock('curl','''#!/usr/bin/env python3
import sys,json
v={"version":"v1.19.36"} if any(x.endswith("/version") for x in sys.argv) else {"connections":[{"id":"tv","metadata":{"sourceIP":"192.0.2.10","host":"video.test"},"chains":["DIRECT"],"download":123},{"id":"other","metadata":{"sourceIP":"192.0.2.11","host":"private.test"}}]}
out=json.dumps(v)
if '-o' in sys.argv: open(sys.argv[sys.argv.index('-o')+1],'w').write(out)
else: print(out)
''')
    for c in ('ip','iptables','netstat'):
        mock(c,'#!/bin/sh\necho mock '+c+'\n')
    # Only the test copy uses fake interfaces, proc file, root bypass and accelerated timings.
    s=src.replace('PATH=/opt/bin:/opt/sbin:',f'PATH={b}:').replace('BASE=/opt/knd',f'BASE={r}/data').replace('BIN=/opt/bin/kndctl',f'BIN={b}/kndctl').replace('/opt/bin/.kndctl.',str(b/'temp.')).replace('[ -d /opt/bin ]','[ -d "'+str(b)+'" ]').replace('/proc/net/nf_conntrack',str(fake)).replace('[ -d "/sys/class/net/$LAN" ] && [ -d "/sys/class/net/$WAN" ]','[ 1 = 1 ]').replace('LAN=br0','LAN=lo').replace('[ "$(id -u)" = 0 ]','[ 1 = 1 ]').replace('SEG=30','SEG=1').replace('sleep "$POLL"','sleep 0.15').replace('if [ "$busy" -ge 95 ]','if [ "$busy" -ge 101 ]')
    install=r/'installer.sh';install.write_text(s);install.chmod(0o755)
    def run(*a, checked=True):
        p=subprocess.run(list(map(str,a)), text=True, capture_output=True, timeout=100)
        print(' '.join(map(str,a)),p.returncode,p.stdout,p.stderr,flush=True)
        if checked: assert p.returncode==0
        return p
    run('dash',install)
    cli=b/'kndctl';data=r/'data'
    run(cli,'start','192.0.2.10','1','5','lo','eth3')
    assert run(cli,'start',checked=False).returncode
    time.sleep(14)
    run(cli,'status')
    segs=list((data/'session/segments').glob('seg-*'))
    assert 6<=len(segs)<=12, len(segs)
    assert min(int(p.name[4:]) for p in segs)>1
    assert 'incident #1' in run(cli,'mark').stdout
    first=(data/'session/mark.first').read_text()
    kept={p.name for p in (data/'session/segments').glob('seg-*')}
    assert run(cli,'mark','restart',checked=False).returncode
    time.sleep(3)
    # Concurrent requests (e.g. SSH and UI) must both be numbered once.
    ps=[subprocess.Popen([str(cli),'mark'],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True) for _ in range(2)]
    results=[p.communicate(timeout=30) for p in ps]
    assert all(p.returncode==0 for p in ps), results
    assert {out.split('incident #')[1].split()[0] for out,err in results}=={'2','3'}, results
    assert (data/'session/mark.first').read_text()==first
    # Cross the old 90 MiB threshold with the default 512 MiB limit.
    with (data/'session/segments/pressure-test.bin').open('wb') as f:
        for _ in range(96): f.write(b'0'*(1024*1024))
    time.sleep(6)
    assert kept <= {p.name for p in (data/'session/segments').glob('seg-*')}
    live=run(cli,'status').stdout
    assert 'Incidents: 3' in live and 'Last incident:' in live and 'Budget KiB: 524288' in live
    assert (data/'active').exists(), 'marked capture unexpectedly stopped'
    assert not (data/'knd-incident.tar.gz').exists()
    run(cli,'stop','--async')
    a=data/'knd-incident.tar.gz'
    for _ in range(60):
        if a.exists() and not (data/'active').exists(): break
        time.sleep(1)
    assert a.exists() and not (data/'active').exists()
    with tarfile.open(a) as t:
        names=t.getnames()
        events=t.extractfile('session/events.log').read().decode()
        print(events)
        marks=t.extractfile('session/incidents.log').read().decode().splitlines()
        assert len(marks)==3 and [m.split('incident=')[1] for m in marks]==['1','2','3'], marks
        assert all(m in events for m in marks), events
        assert t.extractfile('session/mark.first').read().decode()==first
        assert 'MARK incident' in events and 'END reason=STOP_REQUEST' in events and 'POST_WINDOW_COMPLETE' not in events
        assert any(n.endswith('lan.pcap') for n in names)
        assert any(n.endswith('wan.pcap') for n in names)
        js=[n for n in names if n.endswith('mihomo.jsonl')]
        assert js
        for n in js:
            for row in t.extractfile(n):
                assert [c['id'] for c in json.loads(row)['connections']]==['tv']
        for n in names:
            if n.endswith('conntrack.log'):
                assert b'192.0.2.100' not in t.extractfile(n).read()
    assert not (data/'session').exists()
    assert 'Incidents: 3' in run(cli,'status').stdout
    assert run(cli,'mark',checked=False).returncode
    assert run(cli,'start',checked=False).returncode
    assert run(cli,'uninstall',checked=False).returncode
    a.unlink()
    run(cli,'start','all','0','5','lo','eth3')
    time.sleep(2)
    assert 'Incidents: 0' in run(cli,'status').stdout
    run(cli,'stop')
    with tarfile.open(a) as t:
        assert b'STOP_REQUEST' in t.extractfile('session/events.log').read()
        assert not any(n.endswith('.pcap') for n in t.getnames())
        rows=[json.loads(row) for n in t.getnames() if n.endswith('mihomo.jsonl') for row in t.extractfile(n)]
        assert rows and {c['id'] for c in rows[0]['connections']}=={'tv','other'}
    assert not (data/'active').exists()
    a.unlink()
    run(cli,'start','192.0.2.10','0','5','lo','eth3','256')
    assert 'Budget KiB: 262144' in run(cli,'status').stdout
    run(cli,'mark')
    with (data/'session/segments/pressure-test.bin').open('wb') as f:
        for _ in range(257): f.write(b'0'*(1024*1024))
    for _ in range(60):
        if a.exists() and not (data/'active').exists(): break
        time.sleep(1)
    assert a.exists() and not (data/'active').exists()
    with tarfile.open(a) as t:
        assert t.extractfile('session/result.txt').read().strip()==b'MARKED_STORAGE_LIMIT'
        assert t.extractfile('session/budget.kib').read().strip()==b'262144'
    assert 'Last stop reason: MARKED_STORAGE_LIMIT' in run(cli,'status').stdout
    a.unlink()
    # Simulate reboot with raw files and a stale active flag; web stop
    # must start a detached packer using the recorded session limit.
    (data/'session/segments').mkdir(parents=True)
    (data/'session/budget.kib').write_text('1048576\n')
    (data/'session/segments/recovered.txt').write_text('recover me')
    (data/'active').write_text('old-boot-id\n')
    run(cli,'stop','--async')
    for _ in range(60):
        if a.exists() and not (data/'active').exists(): break
        time.sleep(1)
    assert a.exists() and not (data/'active').exists()
    with tarfile.open(a) as t:
        assert t.extractfile('session/budget.kib').read().strip()==b'1048576'
        assert t.extractfile('session/result.txt').read().strip()==b'INTERRUPTED_BY_REBOOT'
        assert t.extractfile('session/segments/recovered.txt').read()==b'recover me'
    a.unlink()
    run(cli,'start','192.0.2.10','1','5','lo','eth3')
    time.sleep(2)
    assert (data/'active').exists()
    pids=[int(p.read_text()) for p in (data/'session/segments').glob('seg-*/*.pcap.pid')]
    assert pids
    run(cli,'uninstall','--yes')
    assert not data.exists() and not cli.exists()
    for pid in pids:
        stat=pathlib.Path(f'/proc/{pid}/stat')
        try: state=stat.read_text().split(') ')[1].split()[0]
        except FileNotFoundError: continue
        assert state=='Z', (pid,state)

    print('PASS: install/start/rotation/multiple-concurrent-marks/manual-stop/archive/filter/active-uninstall')
