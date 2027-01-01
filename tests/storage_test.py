"""Disk-budget arithmetic and archive regression with real data above the old cap."""
import pathlib, subprocess, tempfile, tarfile, os
source=(pathlib.Path(__file__).resolve().parents[1]/'core/kndctl.sh').read_text()
functions=source.rsplit('\nroot\ncase',1)[0]
with tempfile.TemporaryDirectory(prefix='knd-storage-test-') as td:
    base=pathlib.Path(td)
    sess=base/'session'; sess.mkdir(); (sess/'segments').mkdir()
    prefix=functions.replace('BASE=/opt/knd',f'BASE={base}')
    def run(body,expected=0):
        p=subprocess.run(['dash','-c',prefix+'\n'+body],text=True,capture_output=True,timeout=100)
        assert p.returncode==expected,(p.returncode,p.stdout,p.stderr)
        return p.stdout
    for mib,want in [(256,848),(512,1360),(1024,2384)]:
        assert run(f'set_budget {mib}; echo "$BUDGET $(start_required)"').strip()==f'{mib*1024} {want*1024}'
    run('set_budget 90',1)
    # Exact disk reserve boundary, independent of the selected limit.
    run('disk_free(){ echo 900000; }; sizek(){ echo 500000; }; recording_disk_ok')
    run('disk_free(){ echo 800000; }; sizek(){ echo 500000; }; recording_disk_ok',1)
    run('disk_free(){ echo bogus; }; recording_disk_ok',1)
    (sess/'budget.kib').write_text('262144\n')
    assert run('session_budget').strip()=='262144'
    (sess/'result.txt').write_text('STOP_REQUEST\n')
    # Real >120000 KiB raw input and incompressible archive. Avoid sparse files.
    payload=sess/'segments'/'large.pcap'
    with payload.open('wb') as f:
        for _ in range(132): f.write(os.urandom(1024*1024))
    used=int(run('sizek "$WORK"').strip()); assert used>120000
    run('disk_free(){ echo 300000; }; archive',1)
    assert payload.exists() and not (base/'.archive.partial').exists()
    run('archive')
    archive=base/'knd-incident.tar.gz'
    assert archive.stat().st_size>120000*1024
    with tarfile.open(archive) as t:
        assert t.getmember('session/segments/large.pcap').size==132*1024*1024
        assert t.extractfile('session/budget.kib').read()==b'262144\n'
    assert not sess.exists() and not (base/'.archive.partial').exists()
    assert f'Raw KiB: {used}' in (base/'last-storage.txt').read_text()
    assert 'Budget KiB: 262144' in (base/'last-storage.txt').read_text()
print('PASS: all storage limits, preflight reserve arithmetic, low-disk preservation, >120000 KiB archive')
