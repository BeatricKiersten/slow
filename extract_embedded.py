#!/usr/bin/env python3
"""Ekstrak semua heredoc embedded dari setup-autoscript-compat.sh.

Hasil: extracted/<path-ternormalisasi> berisi komponen asli
(unit systemd, config nginx/haproxy/xray, api.js, ssh-ws.js, dll.)
plus extracted/INDEX.tsv berisi baris asal -> path tujuan.
"""
import os
import re
import sys

SRC = sys.argv[1] if len(sys.argv) > 1 else 'setup-autoscript-compat.sh'
OUT = sys.argv[2] if len(sys.argv) > 2 else 'extracted'

VAR_MAP = {
    'APP_DIR': 'usr/local/lib/sc-1forcr',
    'BUILD_ROOT': 'tmp/sc-build',
    'work': 'tmp/sc-work',
}

open_re = re.compile(
    r"""^\s*(?:cat|tee)\s*(>>?)\s*(\S.*?)\s*<<-?\s*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\3\s*$"""
)

lines = open(SRC, encoding='utf-8', errors='replace').read().splitlines()
os.makedirs(OUT, exist_ok=True)
index = []
i = 0
n = 0
while i < len(lines):
    m = open_re.match(lines[i])
    if not m:
        i += 1
        continue
    append, raw_path, _, marker = m.groups()
    body = []
    j = i + 1
    while j < len(lines) and lines[j] != marker:
        body.append(lines[j])
        j += 1
    if j >= len(lines):
        i += 1
        continue  # heredoc tidak tertutup, lewati
    path = raw_path.strip().strip('"').strip("'")
    for var, repl in VAR_MAP.items():
        path = path.replace('${%s}' % var, repl).replace('$%s' % var, repl)
    path = re.sub(r'\$\{?[A-Za-z_][A-Za-z0-9_]*\}?', lambda mm: 'VAR_' + mm.group(0).strip('${}'), path)
    path = path.lstrip('/').replace('..', '_')
    if not path or path.endswith('/'):
        path = 'unnamed_%d' % (i + 1)
    dest = os.path.join(OUT, path)
    os.makedirs(os.path.dirname(dest) or OUT, exist_ok=True)
    mode = 'a' if append == '>>' else 'w'
    with open(dest, mode, encoding='utf-8', errors='replace') as fh:
        fh.write('\n'.join(body) + ('\n' if body else ''))
    index.append((i + 1, j + 1, append, raw_path.strip(), dest))
    n += 1
    i = j + 1

with open(os.path.join(OUT, 'INDEX.tsv'), 'w', encoding='utf-8') as fh:
    fh.write('start_line\tend_line\tmode\tdeclared_path\textracted_path\n')
    for row in index:
        fh.write('\t'.join(str(x) for x in row) + '\n')
print('heredoc diekstrak:', n)
