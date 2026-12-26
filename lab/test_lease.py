"""Test client evidence parsing without opening a socket."""
from pathlib import Path
import subprocess
import unittest


class Lease(unittest.TestCase):
    first = 'BOUND 192.0.2.50 192.0.2.10 lab.test 30 1798267250'
    cached = 'RENEW 192.0.2.50 192.0.2.10 lab.test 23 1798267257'
    full = 'RENEW 192.0.2.50 192.0.2.10 lab.test 30 1798267264'

    def valid(self, *lines):
        result = subprocess.run(['awk', '-v', 'address=192.0.2.50', '-v', 'resolvers=192.0.2.10',
                                 '-v', 'domain=lab.test', '-f', Path(__file__).with_name('check-lease.awk')],
                                input='\n'.join(lines)+'\n', text=True)
        return result.returncode == 0

    def test_complete(self):
        self.assertTrue(self.valid(self.first, self.full))
        self.assertTrue(self.valid(self.first, self.cached, self.full))

    def test_incomplete(self):
        for lines in [(), (self.full,), (self.first,), (self.first, self.cached),
                      (self.first, self.first, self.full), (self.first, self.full, self.cached),
                      (self.first, self.full.replace('7264', '7280'))]:
            with self.subTest(lines=lines):
                self.assertFalse(self.valid(*lines))

    def test_changed_early_reply(self):
        for a, b in [('23 ', '20 '), ('23 ', '31 '), ('23 ', 'bad '), ('.10 ', '.11 '),
                     ('.50 ', '.51 '), ('lab.test', 'other.test'), ('RENEW', 'REBIND')]:
            with self.subTest(change=b):
                self.assertFalse(self.valid(self.first, self.cached.replace(a, b), self.full))
