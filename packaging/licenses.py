"""Make sure that every Go file names the license of the tree it sits in."""
from pathlib import Path
import sys

root = Path(sys.argv[1]).resolve()
wrong = []
for file in sorted(root.rglob('*.go')):
    parts = file.relative_to(root).parts
    if 'node_modules' in parts or parts[0] == 'build':
        continue
    want = 'MPL-2.0' if parts[0] == 'terraform' else 'BUSL-1.1'
    if file.read_text(encoding='utf-8').split('\n', 1)[0] != '// SPDX-License-Identifier: ' + want:
        wrong.append(f'{"/".join(parts)} must begin with // SPDX-License-Identifier: {want}')
if wrong:
    sys.exit('\n'.join(wrong))
print('PASS every Go file names its license')
