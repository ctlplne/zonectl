"""Imitate a registry's RDAP service on the lab container's loopback only."""
import http.server, json, os

class Registry(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        with open('/run/rdap-log', 'a') as log:
            log.write(self.path + '\n')
        if os.path.exists('/run/rdap-down') or self.path != '/domain/edge.signed.test':
            self.send_error(503)
            return
        body = json.dumps({
            'objectClassName': 'domain', 'ldhName': 'edge.signed.test', 'status': open('/run/rdap-status').read().split(','),
            'events': [{'eventAction': 'expiration', 'eventDate': open('/run/rdap-expires').read().strip() + 'T00:00:00Z'}],
            'nameservers': [{'ldhName': 'ns.edge.signed.test'}],
            'entities': [{'roles': ['registrant'], 'vcardArray': ['vcard', [['fn', {}, 'text', 'Synthetic Person']]]},
                         {'roles': ['registrar'], 'vcardArray': ['vcard', [['fn', {}, 'text', 'Registrar A']]]}],
        }).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/rdap+json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass

http.server.HTTPServer(('127.0.0.1', 8096), Registry).serve_forever()
