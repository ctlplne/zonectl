"""Assemble local management tools only. This never contacts a package registry."""
import datetime
import gzip
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tarfile

root = Path(__file__).resolve().parent.parent
out = root / 'build' / 'package'
out.mkdir(parents=True, exist_ok=True)
docs = 'usr/share/zonectl/'
files = {}

def call(*args):
    return subprocess.check_output(args, cwd=root, text=True).strip()

def digest(data):
    return hashlib.sha256(data).hexdigest()

def encode(obj):
    return (json.dumps(obj, indent=2, sort_keys=True) + '\n').encode()

def module_folder(path, version):
    return cache / ''.join('!' + c.lower() if c.isupper() else c for c in path + '@' + version)

revision = call('git', 'rev-parse', 'HEAD')
epoch = int(call('git', 'show', '-s', '--format=%ct', revision))
stamp = datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc)
cache = Path(call('go', 'env', 'GOMODCACHE'))
goroot = Path(call('go', 'env', 'GOROOT'))
dirty = bool(call('git', 'status', '--porcelain', '--untracked-files=normal'))
components = []
deps = {}
arch = call('go', 'env', 'GOARCH')
if arch not in ('arm64', 'amd64'):
    raise SystemExit('local packaging requires native Linux arm64 or amd64 binaries')
version = '0.1.0~dev' + stamp.strftime('%Y%m%d%H%M%S') + '+' + revision[:12]
if dirty:
    version += '.modified'
meta = dict(source=revision, modified=dirty, epoch=epoch, arch=arch, version=version)
for name in ('zonectl', 'zoneproof'):
    binary = root / 'build' / (name + '-linux')
    info = json.loads(call('go', 'version', '-m', '-json', str(binary)))
    settings = {item['Key']: item['Value'] for item in info['Settings']}
    required = {'GOOS':'linux', 'GOARCH':arch, 'CGO_ENABLED':'0', '-trimpath':'true',
                'vcs.revision':revision, 'vcs.modified':str(dirty).lower()}
    if info['Path'] != 'zonectl/cmd/' + name or any(settings.get(k)!=v for k,v in required.items()):
        raise SystemExit('Rebuild both tools from the same checkout with make bundle')
    if info['GoVersion'] != call('go', 'env', 'GOVERSION'):
        raise SystemExit('Go toolchain changed since compilation')
    data = binary.read_bytes()
    files['usr/bin/' + name] = data
    components.append({'type':'application','name':name,'version':version,'bom-ref':name,
                       'licenses':[{'license':{'id':'BUSL-1.1'}}],
                       'hashes':[{'alg':'SHA-256','content':digest(data)}]})
    for mod in info.get('Deps', []):
        if 'Replace' in mod or not mod.get('Sum'):
            raise SystemExit('review replaced or unpinned module before packaging')
        deps[mod['Path']] = mod

for path,mod in sorted(deps.items()):
    folder = module_folder(path, mod['Version'])
    files[docs+'licenses/'+path+'/LICENSE'] = (folder/'LICENSE').read_bytes()
    # Apache-2.0 requires the notices of a module to travel with it.
    for notice in ('NOTICE', 'NOTICE.txt', 'NOTICE.md'):
        if (folder/notice).exists():
            files[docs+'licenses/'+path+'/'+notice] = (folder/notice).read_bytes()
    components.append({'type':'library','name':path,'version':mod['Version'],
                       'purl':'pkg:golang/'+path+'@'+mod['Version'],
                       'properties':[{'name':'go:module:sum','value':mod['Sum']}]})
go_license = goroot/'LICENSE'
if not go_license.exists():
    go_license = goroot.parent/'LICENSE'
files[docs+'licenses/go/LICENSE'] = go_license.read_bytes()
components.append({'type':'library','name':'Go standard library','version':info['GoVersion']})
npm = json.loads((root/'web/package-lock.json').read_text())
meta['build_inputs'] = {key: {f:value[f] for f in ('version','integrity','license')}
                        for key,value in npm['packages'].items() if key}
meta['go'] = info['GoVersion']
for path in ('go.sum','go.mod','web/package-lock.json','web/dist/app.js','internal/store/schema.sql','internal/store/subnet.sql'):
    meta.setdefault('input_sha256',{})[path] = digest((root/path).read_bytes())
sbom = {'bomFormat':'CycloneDX', 'specVersion':'1.6', 'version':1, 'components':components}
files[docs+'sbom.cdx.json'] = encode(sbom)
files[docs+'build.json'] = encode(meta)
# Every copy shows its license, also where Debian looks for it.
files['usr/share/doc/zonectl/copyright'] = (root/'NOTICE').read_bytes() + b'\n' + (root/'LICENSE').read_bytes()
for dest,src in {'LICENSE':'LICENSE', 'NOTICE':'NOTICE', 'README.md':'README.md', 'zoneproof.md':'cmd/zoneproof/README.md',
                 'openapi.yaml':'api/openapi.yaml', 'site.json':'examples/site.json', 'site-windows.json':'examples/site-windows.json',
                 'networks.csv':'examples/networks.csv', 'records.csv':'examples/records.csv',
                 'prometheus.yml':'examples/prometheus.yml', 'prometheus-alerts.yml':'examples/prometheus-alerts.yml',
                 'install.md':'packaging/README.md', 'helm/README.md':'packaging/helm/README.md', 'boundaries.md':'lab/BOUNDARIES.md'}.items():
    files[docs+dest] = (root/src).read_bytes()
files[docs+'SHA256SUMS'] = ''.join(digest(data)+'  '+name+'\n' for name,data in sorted(files.items())).encode()
archive = out/'zonectl-linux.tar.gz'
with archive.open('wb') as raw, gzip.GzipFile(filename='', mode='wb', fileobj=raw, mtime=epoch) as stream:
    with tarfile.open(fileobj=stream,mode='w',format=tarfile.USTAR_FORMAT) as tar:
        for name,data in sorted(files.items()):
            entry = tarfile.TarInfo(name)
            entry.mode = 0o755 if name.startswith('usr/bin/') else 0o644
            entry.size = len(data)
            entry.mtime = epoch
            entry.uname = entry.gname = 'root'
            tar.addfile(entry,io.BytesIO(data))
(out/'build.json').write_bytes(encode(meta))
(out/'sbom.cdx.json').write_bytes(encode(sbom))
(out/'SHA256SUMS').write_text(''.join(digest((out/f).read_bytes())+'  '+f+'\n'
    for f in ('build.json','sbom.cdx.json',archive.name)))
print('Built local evaluation bundle', version, arch, digest(archive.read_bytes()))
