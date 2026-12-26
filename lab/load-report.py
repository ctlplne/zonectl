"""Compare the measurements of lab/load with the targets in lab/LOAD.md.

usage: load-report.py FOLDER MINUTES
A missed target ends with an error. Every figure is printed, also the bad ones.
"""
import json
import math
from pathlib import Path
import sys

folder, minutes = Path(sys.argv[1]), int(sys.argv[2])
if minutes <= 0:
    sys.exit('A positive number of minutes is required')
entries = [line.split() for line in (folder / 'times').read_text().splitlines()]
times = dict(entries)
if len(entries) != len(times) or set(times) != {'batch_ms', 'refused_ms', 'backlog_ms', 'database_ms', 'start_ms'}:
    sys.exit('Expected exactly one timing for each change and recovery')
missed = 0


def read(name):
    kind, phase = name.split('-', 1)
    data = json.loads((folder / (name + '.json')).read_text())
    seconds = {'busy': 300, 'silent': 120, 'outage': 70, 'long': minutes*60}.get(phase, 60)
    paths = ('authority resolver leases' if kind == 'wire' else
             'inventory changes search windows overview find metrics').split()
    if kind == 'wire':
        expected = dict(dns=100, dhcp=10, clients=40) if phase == 'long' else dict(dns=400, dhcp=40, clients=40)
    else:
        expected = dict(readers=10, pause_ns=500000000) if phase == 'long' else dict(readers=20, pause_ns=100000000)
        if data.get('checked_responses') is not True:
            sys.exit(f'{name}: no evidence of checking response contents')
        if type(data.get('elapsed_ns')) is not int or data['elapsed_ns'] < seconds*10**9:
            sys.exit(f'{name}: incomplete reader duration')
    if any(type(data.get(k)) is not int or data[k] != v for k, v in expected.items()):
        sys.exit(f'{name}: expected workload {expected}')
    if type(data.get('seconds')) is not int or data['seconds'] != seconds:
        sys.exit(f'{name}: expected {seconds} seconds of measurements')
    for path in paths:
        d = data.get(path)
        if not isinstance(d, dict) or any(type(d.get(k)) is not int or d[k] < 0
                                         for k in ('answers', 'failed', 'late')):
            sys.exit(f'{name}: missing or invalid counts for {path}')
        if not d['answers'] and not d['failed']:
            sys.exit(f'{name}: no measurements for {path}')
        if kind == 'wire':
            rate = expected['dhcp'] if path == 'leases' else expected['dns']//2
            # Each paced loop starts after the clock starts. Allow one second
            # for startup, and one send exactly at the end of the interval.
            if not (seconds-1)*rate <= d['answers'] + d['failed'] <= seconds*rate+1:
                sys.exit(f'{name}: sample count inconsistent with {rate}/s for {path}')
        errors = {} if d['errors'] is None else d['errors']
        if (not isinstance(errors, dict) or any(type(v) is not int or v < 0 for v in errors.values())
                or sum(errors.values()) != d['failed']):
            sys.exit(f'{name}: inconsistent failure count for {path}')
        if any(type(d.get(k)) not in (int, float) or not math.isfinite(d[k]) or d[k] < 0
               for k in ('p50_ms', 'p95_ms', 'p99_ms', 'max_ms', 'per_second')):
            sys.exit(f'{name}: invalid measurements for {path}')
        if (d['late'] > d['answers'] + d['failed']
                or not (d['p50_ms'] <= d['p95_ms'] <= d['p99_ms'] <= d['max_ms'])
                or not math.isclose(d['per_second'], d['answers'] / seconds)):
            sys.exit(f'{name}: inconsistent measurements for {path}')
    return data


def check(what, value, target, unit='', best=''):
    global missed
    good = value <= target
    missed += not good
    print(f"{'met   ' if good else 'MISSED'} {what}: {value:.12g}{unit} (at most {target:.12g}{unit}{best})")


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
        check(f'{kind} failed, in 10,000', 10000 * d['failed'] / (d['answers'] + d['failed']), 0 if name == 'long' else 10)
        wrong = d['failed'] - (d['errors'] or {}).get('no answer', 0)
        if wrong:
            check(f'{kind} unexpected answers or client errors', wrong, 0)
        if name in around:
            usual = max(read(f'wire-still-{n}')[kind]['p99_ms'] for n in around[name])
            check(f'{kind} p99', d['p99_ms'], max(50, 3 * usual), ' ms', ', which is 50 or three times the usual')

for name, text, strict in (('busy', '20 readers while 80 devices are published', True), ('silent', '20 readers while the control interfaces hang', True),
                           ('long', f'10 readers for {minutes} minutes', True), ('outage', '20 readers while the database is away for 30 seconds', False)):
    data = read('http-' + name)
    print(f'\nThe API with {text}')
    for path, d in sorted((k, v) for k, v in data.items() if isinstance(v, dict)):
        print(f"  {path:<10} {d['answers']:>7} answers, {d['per_second']:.2f}/s, p50 {d['p50_ms']} ms, p95 {d['p95_ms']} ms, p99 {d['p99_ms']} ms, max {d['max_ms']} ms, {d['failed']} failed {d['errors'] or ''}")
        if strict:
            whole = path in ('overview', 'find', 'metrics')
            check(f'{path} failed', d['failed'], 0)
            check(f'{path} p95', d['p95_ms'], 2000 if whole else 500, ' ms')
            check(f'{path} p99', d['p99_ms'], 4000 if whole else 1000, ' ms')

print('\nChanges and recovery')
if any(int(value) < 0 for value in times.values()) or int(times['batch_ms']) == 0:
    sys.exit('Invalid change timing')
seconds = lambda key: int(times[key]) / 1000
check('80 devices from the request to both records', seconds('batch_ms'), 480, ' s')
print(f"       {80 / (seconds('batch_ms') / 60):.0f} devices each minute")
check('answer about a change while the servers do not listen', seconds('refused_ms'), 60, ' s')
check('20 waiting changes after the servers listen again', seconds('backlog_ms'), 300, ' s')
check('management after the database is back', seconds('database_ms'), 30, ' s')
check('management and database from a stop', seconds('start_ms'), 30, ' s')

lines = (folder / 'batch').read_text().split('\n')
(size, events), (after, later) = map(int, lines[0].split()), map(int, lines[2].split())
if size <= 0 or after <= 0 or later <= events or int(lines[1]) != int(times['batch_ms']):
    sys.exit('Incomplete batch measurements')
check('database for each published device', (after - size) / 80 / 1024, 64, ' KiB')
print(f'       {(later - events) / 80:.1f} events for each device')
memory = [list(map(int, line.split())) for line in (folder / 'memory').read_text().splitlines()]
if ([row[0] for row in memory if row] != list(range(0, minutes*60+1, 30)) or
        any(len(row) != 4 or min(row[1:]) <= 0 for row in memory)):
    sys.exit('Expected memory, database size and event count every 30 seconds')
most, last = max(m for _, m, *_ in memory), memory[-1][1]
print(f'       memory of management: {memory[0][1] / 1024:g} MiB at the start, {last / 1024:g} MiB at the end')
if minutes >= 10:
    warm = memory[20][1]
    print(f'       {warm / 1024:g} MiB after 10 minutes')
    check('memory at the end', last / 1024, warm * 1.25 / 1024 + 32, ' MiB', ', a quarter more than after 10 minutes and 32')
check('most memory', most / 1024, 512, ' MiB')
print(f'       the database grew by {(memory[-1][2] - memory[0][2]) // 1024} KiB during the long run')
if missed:
    sys.exit(f'{missed} targets missed')
if minutes < 60:
    print(f'\nShort rehearsal of {minutes} minutes. The one-hour target is untested.')
else:
    print('\nPASS every target measured by lab/load was met')
