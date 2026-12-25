"""Compare the measurements of lab/load with the targets in lab/LOAD.md.

usage: load-report.py FOLDER MINUTES
A missed target ends with an error. Every figure is printed, also the bad ones.
"""
import json
from pathlib import Path
import sys

folder, minutes = Path(sys.argv[1]), int(sys.argv[2])
read = lambda name: json.loads((folder / (name + '.json')).read_text())
times = dict(line.split() for line in (folder / 'times').read_text().splitlines())
missed = 0


def check(what, value, target, unit='', best=''):
    global missed
    good = value <= target
    missed += not good
    print(f"{'met   ' if good else 'MISSED'} {what}: {value:g}{unit} (at most {target:g}{unit}{best})")


wires = {'still-0': 'management has nothing to do, at the start', 'busy': 'management publishes and answers', 'still-1': 'management has nothing to do again',
         'silent': 'the control interfaces hang', 'still-2': 'management has nothing to do again', 'still-3': 'management has nothing to do again',
         'gone': 'management and its database are off', 'still-4': 'management has nothing to do again', 'long': f'{minutes} minutes of a quiet day'}
# The two quiet measurements right before and after each situation.
around = {'busy': (0, 1), 'silent': (1, 2), 'gone': (3, 4)}
for name, text in wires.items():
    data = read('wire-' + name)
    print(f'\nNames and leases while {text}')
    for kind in ('authority', 'resolver', 'leases'):
        d = data[kind]
        print(f"  {kind:<10} {d['answers']:>7} answers, {d['per_second']:.0f}/s, p50 {d['p50_ms']} ms, p95 {d['p95_ms']} ms, p99 {d['p99_ms']} ms, max {d['max_ms']} ms, {d['failed']} failed {d['errors'] or ''} {d['late']} late")
        check(f'{kind} failed, in 10,000', round(10000 * d['failed'] / max(1, d['answers'] + d['failed']), 2), 10)
        if name in around:
            usual = max(read(f'wire-still-{n}')[kind]['p99_ms'] for n in around[name])
            check(f'{kind} p99', d['p99_ms'], max(50, 3 * usual), ' ms', ', which is 50 or three times the usual')

for name, text, strict in (('busy', '20 readers while 80 devices are published', True), ('silent', '20 readers while the control interfaces hang', True),
                           ('long', f'10 readers for {minutes} minutes', True), ('outage', '20 readers while the database is away for 30 seconds', False)):
    data = read('http-' + name)
    print(f'\nThe API with {text}')
    for path, d in sorted((k, v) for k, v in data.items() if isinstance(v, dict)):
        print(f"  {path:<10} {d['answers']:>7} answers, p50 {d['p50_ms']} ms, p95 {d['p95_ms']} ms, p99 {d['p99_ms']} ms, max {d['max_ms']} ms, {d['failed']} failed {d['errors'] or ''}")
        if strict:
            whole = path in ('overview', 'find', 'metrics')
            check(f'{path} failed', d['failed'], 0)
            check(f'{path} p95', d['p95_ms'], 2000 if whole else 500, ' ms')
            check(f'{path} p99', d['p99_ms'], 4000 if whole else 1000, ' ms')

print('\nChanges and recovery')
seconds = lambda key: round(int(times[key]) / 1000, 1)
check('80 devices from the request to both records', seconds('batch_ms'), 480, ' s')
print(f"       {80 / (seconds('batch_ms') / 60):.0f} devices each minute")
check('answer about a change while the servers do not listen', seconds('refused_ms'), 60, ' s')
check('20 waiting changes after the servers listen again', seconds('backlog_ms'), 300, ' s')
check('management after the database is back', seconds('database_ms'), 30, ' s')
check('management and database from a stop', seconds('start_ms'), 30, ' s')

lines = (folder / 'batch').read_text().split('\n')
(size, events), (after, later) = map(int, lines[0].split()), map(int, lines[2].split())
check('database for each published device', round((after - size) / 80 / 1024, 1), 64, ' KiB')
print(f'       {(later - events) / 80:.1f} events for each device')
memory = [list(map(int, line.split())) for line in (folder / 'memory').read_text().splitlines()]
warm = next((m for t, m, *_ in memory if t >= 600), memory[0][1])
most, last = max(m for _, m, *_ in memory), memory[-1][1]
print(f'       memory of management: {memory[0][1] // 1024} MiB at the start, {warm // 1024} MiB after 10 minutes, {last // 1024} MiB at the end')
check('memory at the end', round(last / 1024), round(warm * 1.25 / 1024) + 32, ' MiB', ', a quarter more than after 10 minutes and 32')
check('most memory', round(most / 1024), 512, ' MiB')
print(f'       the database grew by {(memory[-1][2] - memory[0][2]) // 1024} KiB during the long run')
if missed:
    sys.exit(f'{missed} targets missed')
print('\nPASS every target of lab/LOAD.md was met')
