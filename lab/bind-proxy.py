"""Pass BIND updates through and inject faults. No keys or payloads are recorded."""
import os
from pathlib import Path
import signal
import socket
import socketserver
import struct
import subprocess

UPSTREAM = ('192.0.2.10', 5300)

def trace(value):
    with open('/run/read-trace', 'a') as out:
        print(value, file=out)

def message(sock):
    def exact(n):
        data = b''
        while len(data) < n:
            part = sock.recv(n - len(data))
            if not part:
                raise EOFError
            data += part
        return data
    head = exact(2)
    return head + exact(struct.unpack('!H', head)[0])

def zone(raw):
    labels, i = [], 14
    while raw[i]:
        labels.append(raw[i + 1:i + 1 + raw[i]].decode().lower())
        i += raw[i] + 1
    return '.'.join(labels)

class Update(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        try:
            query = message(self.request)
        except (EOFError, OSError):
            return
        opcode = (query[4] >> 3) & 15
        if opcode == 0:
            # zonectl compares both keys' copies of the zone before it writes.
            with socket.create_connection(UPSTREAM, timeout=5) as up:
                up.sendall(query)
                self.request.sendall(message(up))
            return
        if opcode != 5:
            trace('DENIED')
            return
        typ = {'lab.test': 'A', '2.0.192.in-addr.arpa': 'PTR'}.get(zone(query), 'further zone')
        if typ == 'PTR' and Path('/run/fail-ptr').exists():
            return
        race = Path('/run/race-A')
        if typ == 'A' and race.exists():
            race.unlink()
            subprocess.run(['sh', '/lab/foreign', 'add', 'lab.test', 'printer-07', 'A', '20', '192.0.2.77'], check=True)
        with socket.create_connection(UPSTREAM, timeout=5) as up:
            up.sendall(query)
            reply = message(up)
        code = reply[5] & 15
        if code:
            trace(f'refused {typ} {code}')
        else:
            trace('accepted ' + typ)
            fault = Path('/run/interrupt-after-A')
            if typ == 'A' and fault.exists():
                fault.unlink()
                parent = int(Path('/run/api.pid').read_text())
                for child in Path(f'/proc/{parent}/task/{parent}/children').read_text().split():
                    if Path(f'/proc/{child}/comm').read_text().strip() == 'zonectl':
                        os.kill(int(child), signal.SIGKILL)
                return
        self.request.sendall(reply)

socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer(('127.0.0.1', 8091), Update).serve_forever()
