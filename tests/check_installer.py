import base64, hashlib, io, pathlib, sys, tarfile
p=pathlib.Path(sys.argv[1])
s=pathlib.Path(sys.argv[2]).read_text()
raw=base64.b64decode(s.split("<<'KND_PAYLOAD'\n",1)[1].split('\nKND_PAYLOAD\n',1)[0])
assert hashlib.sha256(raw).hexdigest() in s
with tarfile.open(fileobj=io.BytesIO(raw)) as t:
    assert {m.name for m in t.getmembers()} == {'kndctl.sh','knd-web','install.sh','S99knd','SHA256SUMS'}
    for m in t.getmembers():
        assert m.isfile() and t.extractfile(m).read() == (p/m.name).read_bytes()
print("PASS: self-extracting installer payload and checksums")
