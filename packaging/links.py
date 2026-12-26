"""Find links between our own documents that lead nowhere."""
import posixpath
import re
import subprocess
import sys
from pathlib import Path


def anchors(text):
    """The names that GitHub gives to the headings of a document."""
    out = set()
    fenced = False
    for line in text.splitlines():
        if line.lstrip().startswith('```'):
            fenced = not fenced
        if fenced or not re.match(r'#{1,6} ', line):
            continue
        title = re.sub(r'\[([^\]]*)\]\([^)]*\)', r'\1', line.lstrip('#').strip()).lower()
        name = re.sub(r'[^\w\- ]', '', title).replace(' ', '-')
        n, plain = 0, name
        while name in out:
            n += 1
            name = f'{plain}-{n}'
        out.add(name)
    return out


def broken(files):
    """files maps each path to its content. Links to other sites are not checked."""
    out = []
    folders = {parent for name in files for parent in map(str, Path(name).parents)}
    for name, data in sorted(files.items()):
        if not name.endswith('.md'):
            continue
        text = data.decode()
        for target in re.findall(r'\]\(([^)\s]+)\)', re.sub(r'```.*?```', '', text, flags=re.S)):
            if re.match(r'[a-z]+:', target):
                continue
            path, _, anchor = target.partition('#')
            place = posixpath.normpath(posixpath.join(posixpath.dirname(name), path)) if path else name
            if place not in files and place not in folders:
                out.append(f'{name} links to {target}')
            elif anchor and anchor not in anchors(files[place].decode()):
                out.append(f'{name} links to {target}, which has no such heading')
    return out


def listed(root):
    """All files of this tree, without what builds and downloads leave there."""
    try:
        return subprocess.check_output(['git', '-C', root, 'ls-files', '-co', '--exclude-standard'], text=True, stderr=subprocess.DEVNULL).splitlines()
    except (OSError, subprocess.CalledProcessError):
        # The source archive has no Git folder.
        skip = {'.git', 'build', 'dist', 'node_modules'}
        found = (path.relative_to(root) for path in root.rglob('*') if path.is_file())
        return [path.as_posix() for path in found if not skip.intersection(path.parts)]


if __name__ == '__main__':
    root = Path(sys.argv[1]).resolve()
    names = listed(root)
    files = {name: (root / name).read_bytes() if name.endswith('.md') else b'' for name in names if (root / name).is_file()}
    if found := broken(files):
        sys.exit('\n'.join(found))
    print('PASS every link between the documents leads somewhere')
