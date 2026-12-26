"""Assemble local management tools only. This never contacts a package registry."""
import datetime
import gzip
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import links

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

def license_id(name, text):
    """Name the license of a dependency. An unknown one needs a person."""
    text = ' '.join(text.split())
    if 'Apache License' in text and 'Version 2.0' in text:
        return 'Apache-2.0'
    if 'Mozilla Public License' in text and '2.0' in text:
        return 'MPL-2.0'
    if 'Permission is hereby granted, free of charge' in text:
        return 'MIT'
    if 'Permission to use, copy, modify, and/or distribute this software' in text or 'Permission to use, copy, modify, and distribute this software' in text:
        return 'ISC'
    if 'Redistribution and use in source and binary forms' in text:
        return 'BSD-3-Clause' if 'Neither the name' in text else 'BSD-2-Clause'
    raise SystemExit('Read the license of ' + name + ' and add it to packaging/bundle.py')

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
    terms = (folder/'LICENSE').read_bytes()
    files[docs+'licenses/'+path+'/LICENSE'] = terms
    # Apache-2.0 requires the notices of a module to travel with it.
    for notice in ('NOTICE', 'NOTICE.txt', 'NOTICE.md'):
        if (folder/notice).exists():
            files[docs+'licenses/'+path+'/'+notice] = (folder/notice).read_bytes()
    components.append({'type':'library','name':path,'version':mod['Version'],
                       'bom-ref':path, 'purl':'pkg:golang/'+path+'@'+mod['Version'],
                       'licenses':[{'license':{'id':license_id(path, terms.decode())}}],
                       'properties':[{'name':'go:module:sum','value':mod['Sum']}]})
go_license = goroot/'LICENSE'
if not go_license.exists():
    go_license = goroot.parent/'LICENSE'
files[docs+'licenses/go/LICENSE'] = go_license.read_bytes()
components.append({'type':'library','name':'Go standard library','version':info['GoVersion'],
                   'bom-ref':'stdlib', 'purl':'pkg:golang/stdlib@'+info['GoVersion'].removeprefix('go'),
                   'licenses':[{'license':{'id':license_id('Go', go_license.read_text())}}]})
npm = json.loads((root/'web/package-lock.json').read_text())
meta['build_inputs'] = {key: {f:value[f] for f in ('version','integrity','license')}
                        for key,value in npm['packages'].items() if key}
meta['go'] = info['GoVersion']
for path in ('go.sum','go.mod','web/package-lock.json','web/dist/app.js','internal/store/schema.sql','internal/store/subnet.sql'):
    meta.setdefault('input_sha256',{})[path] = digest((root/path).read_bytes())
# Which module needs which, as far as the binaries contain them.
needs = {name: {'stdlib'} for name in ['zonectl', 'zoneproof', *deps]}
for line in call('go', 'mod', 'graph').splitlines():
    source, target = (part.split('@')[0] for part in line.split())
    if source in needs and target in deps:
        needs[source].add(target)
needs['zoneproof'] = {'stdlib'}
sbom = {'bomFormat':'CycloneDX', 'specVersion':'1.6', 'version':1,
        'serialNumber':'urn:uuid:' + str(uuid.uuid5(uuid.NAMESPACE_URL, 'zonectl ' + version + ' ' + arch)),
        'metadata':{'timestamp':stamp.strftime('%Y-%m-%dT%H:%M:%SZ'),
                    'component':{'type':'application', 'bom-ref':'package', 'name':'zonectl package for ' + arch, 'version':version,
                                 'licenses':[{'license':{'id':'BUSL-1.1'}}]}},
        'components':components,
        'dependencies':[{'ref':'package', 'dependsOn':['zonectl', 'zoneproof']}, {'ref':'stdlib', 'dependsOn':[]}]
                       + [{'ref':name, 'dependsOn':sorted(needs[name])} for name in sorted(needs)]}
files[docs+'sbom.cdx.json'] = encode(sbom)
files[docs+'build.json'] = encode(meta)
# Every copy shows its license, also where Debian looks for it.
files['usr/share/doc/zonectl/copyright'] = (root/'NOTICE').read_bytes() + b'\n' + (root/'LICENSE').read_bytes()
# The documents keep their places, so that they find each other.
for name in ['LICENSE', 'NOTICE', 'README.md', 'api/openapi.yaml', 'cmd/zoneproof/README.md', 'lab/BOUNDARIES.md', 'lab/EXERCISE.md', 'lab/LOAD.md', 'lab/plan.csv', 'lab/guard.py',
             'packaging/README.md', 'packaging/LINUX.md', 'packaging/OFFLINE.md', 'packaging/helm/README.md', 'terraform/README.md', 'terraform/LICENSE',
             *('examples/'+p.name for p in sorted((root/'examples').iterdir()) if not p.name.startswith('.'))]:
    files[docs+name] = (root/name).read_bytes()
broken = links.broken({name.removeprefix(docs): data for name, data in files.items() if name.startswith(docs)})
if broken:
    raise SystemExit('Links that lead nowhere in the package:\n' + '\n'.join(broken))
# Nothing starts by itself. LINUX.md says how to turn a service on.
for name in ('zonectl.service', 'zonectl-worker.service'):
    files['usr/lib/systemd/system/'+name] = (root/'packaging/systemd'/name).read_bytes()
for name in ('server', 'README.txt'):
    files[docs+'stack/'+name] = (root/'internal/stack/files'/name).read_bytes()
files['usr/lib/sysusers.d/zonectl.conf'] = (root/'packaging/systemd/zonectl.sysusers').read_bytes()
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
