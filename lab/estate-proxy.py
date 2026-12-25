"""Site-scoped lab access for a second subnet. Separate from the bench proxies
so that a test can stall one site without touching the other. Arguments: the Kea
subnet ID and the reverse zone. Without them it serves the annex site."""
import http.client
import http.server
import json
import os
import socket
import socketserver
import sys
import threading

SUBNET, REVERSE = (int(sys.argv[1]), sys.argv[2]) if len(sys.argv) == 3 else (8, '18.198.in-addr.arpa.')
ZONES = ['/api/v1/servers/localhost/zones/' + z for z in ('lab.test.', REVERSE)]
OWNER = os.stat('/run/zc').st_uid

class Kea(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(4)
        cmd = json.loads(self.rfile.readline(1024))
        if cmd not in [{'command': 'config-get'}, {'command': 'lease4-get-all', 'arguments': {'subnets': [SUBNET]}}]:
            return
        with socket.socket(socket.AF_UNIX) as up:
            up.settimeout(4)
            up.connect('/run/kea/dhcp4.sock')
            up.sendall(json.dumps(cmd).encode())
            while data := up.recv(65536):
                self.wfile.write(data)

class Zones(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def forward(self, body=None):
        if self.path not in ZONES:
            self.send_error(403)
            return
        conn = http.client.HTTPConnection('127.0.0.1', 8081, timeout=3)
        conn.request(self.command, self.path, body=body, headers={'X-API-Key': self.headers['X-API-Key'], 'Content-Type': 'application/json'})
        reply = conn.getresponse()
        data = reply.read()
        self.send_response(reply.status)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = forward

class Writer(Zones):
    def do_PATCH(self):
        self.forward(self.rfile.read(int(self.headers['content-length'])))

path = '/run/zc/annex.sock'
kea = socketserver.ThreadingUnixStreamServer(path, Kea)
os.chmod(path, 0o600)
os.chown(path, OWNER, -1)
threading.Thread(target=kea.serve_forever, daemon=True).start()
threading.Thread(target=http.server.ThreadingHTTPServer(('127.0.0.1', 8085), Writer).serve_forever, daemon=True).start()
http.server.ThreadingHTTPServer(('127.0.0.1', 8084), Zones).serve_forever()
