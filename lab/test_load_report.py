"""Exercise the load verdict with synthetic measurements, without a network."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class LoadReport(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.fixture(60)

    def fixture(self, minutes):
        sample = dict(answers=1000, failed=0, errors=None, late=0, per_second=10,
                      p50_ms=2, p95_ms=3, p99_ms=4, max_ms=5)
        for kind, paths, phases in [
            ('wire', 'authority resolver leases', dict(busy=300, silent=120, gone=60,
                long=minutes*60, **{f'still-{i}': 60 for i in range(5)})),
            ('http', 'changes find inventory metrics overview search windows',
                dict(busy=300, silent=120, outage=70, long=minutes*60)),
        ]:
            for phase, seconds in phases.items():
                data = {path: dict(sample, per_second=sample['answers']/seconds) for path in paths.split()}
                if kind == 'wire':
                    dns, dhcp = (100, 10) if phase == 'long' else (400, 40)
                    for path in paths.split():
                        rate = dhcp if path == 'leases' else dns//2
                        data[path].update(answers=seconds*rate, per_second=rate)
                    data.update(dns=dns, dhcp=dhcp, clients=40)
                else:
                    data.update(checked_responses=True, elapsed_ns=seconds*10**9, readers=10 if phase=='long' else 20,
                                pause_ns=500000000 if phase=='long' else 100000000)
                data.update(begin='2026-01-01T00:00:00Z', seconds=seconds)
                (self.root / f'{kind}-{phase}.json').write_text(json.dumps(data))
        (self.root / 'times').write_text(
            'batch_ms 480000\nrefused_ms 60000\nbacklog_ms 300000\ndatabase_ms 30000\nstart_ms 30000\n')
        (self.root / 'batch').write_text('1048576 50\n480000\n6291456 1570\n')
        (self.root / 'memory').write_text(''.join(
            f'{i} 524288 6291456 1570\n' for i in range(0, minutes*60+1, 30)))

    def change(self, name, fn):
        path = self.root / (name+'.json')
        data = json.loads(path.read_text())
        fn(data)
        path.write_text(json.dumps(data))

    def report(self, minutes=60):
        return subprocess.run([sys.executable, '-B', Path(__file__).with_name('load-report.py'),
                               self.root, str(minutes)], text=True, capture_output=True)

    def test_limits_are_inclusive(self):
        self.change('wire-busy', lambda d: d['leases'].update(
            answers=11988, per_second=11988/300, failed=12, errors={'no answer': 12}))
        run = self.report()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn('PASS every target', run.stdout)

    def test_incomplete_or_failed_measurements(self):
        for phase, change in [
            ('http-busy', lambda d: d.pop('find')),
            ('http-busy', lambda d: d.pop('checked_responses')),
            ('http-silent', lambda d: d.update(checked_responses=1)),
            ('http-long', lambda d: d.update(elapsed_ns=3599999999999)),
            ('http-long', lambda d: d.update(readers=20)),
            ('http-long', lambda d: d.update(pause_ns=100000000)),
            ('wire-long', lambda d: d.update(dns=400)),
            ('wire-long', lambda d: d.pop('clients')),
            ('wire-long', lambda d: d['leases'].update(answers=3600, per_second=1)),
            ('wire-long', lambda d: d['resolver'].update(answers=720000, per_second=200)),
            ('http-long', lambda d: d.update(seconds=60)),
            ('http-long', lambda d: d['changes'].update(late=1001)),
            ('http-long', lambda d: d['inventory'].update(p50_ms=5)),
            ('wire-long', lambda d: d['authority'].update(per_second=0)),
            ('wire-long', lambda d: d['resolver'].update(errors=[])),
            ('wire-long', lambda d: d['authority'].update(answers=0, per_second=0)),
            ('wire-still-2', lambda d: d['resolver'].update(p99_ms=float('nan'))),
            ('wire-long', lambda d: d['leases'].update(failed=1, errors={'no answer': 1})),
            ('wire-busy', lambda d: d['resolver'].update(failed=1, errors={'wrong DNS answer': 1})),
            ('wire-gone', lambda d: d['leases'].update(answers=2397, per_second=2397/60, failed=3, errors={'no answer': 3})),
        ]:
            with self.subTest(phase=phase):
                self.fixture(60)
                self.change(phase, change)
                self.assertNotEqual(self.report().returncode, 0)

    def test_do_not_round_away_misses(self):
        for name, old, new in [('times', '30000', '30001'),
                               ('times', 'batch_ms 480000', 'batch_ms 480001\nbatch_ms 480000'), ('batch', '6291456', '6291457'),
                               ('memory', '524288', '524289'), ('memory', '3600 524288 6291456 1570\n', '')]:
            with self.subTest(file=name, value=new):
                self.fixture(60)
                path = self.root / name
                path.write_text(path.read_text().replace(old, new, 1))
                self.assertNotEqual(self.report().returncode, 0)

    def test_rehearsal_does_not_claim_an_hour(self):
        self.fixture(5)
        run = self.report(5)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertNotIn('PASS every target', run.stdout)
        self.assertNotIn('after 10 minutes', run.stdout)
        self.assertIn('rehearsal', run.stdout)
