"""Record webhook notices inside the lab guest and check every signature."""
import hashlib
import hmac
import http.server
import json
from pathlib import Path
import time

SECRET = Path('/run/zc/hook-secret').read_text().strip().encode()

class Hook(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers['content-length']))
        fields = dict(x.split('=', 1) for x in self.headers['Zonectl-Signature'].split(','))
        want = hmac.new(SECRET, fields['t'].encode() + b'.' + body, hashlib.sha256).hexdigest()
        ok = hmac.compare_digest(want, fields['v1']) and abs(time.time() - int(fields['t'])) < 300
        code = 503 if Path('/run/hook-down').exists() else 204 if ok else 400
        with open('/run/hooks', 'a') as out:
            print(json.dumps(dict(code=code, key=self.headers['Idempotency-Key'], notice=json.loads(body))), file=out)
        self.send_response(code)
        self.send_header('Content-Length', '0')
        self.end_headers()

http.server.HTTPServer(('127.0.0.1', 8095), Hook).serve_forever()
