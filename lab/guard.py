"""Instrument the lab read interfaces without recording provider payloads or keys."""
import http.client
import http.server
import json
import os
import socket
import socketserver
import threading
from pathlib import Path
import signal

REVERSE6='0.0.0.0.7.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.'
SIX='yes' in (os.getenv('DUAL'),os.getenv('RELAY'))
# The last two are further zones, one of them with a letter that PowerDNS writes as a number.
ZONES=('lab.test.','2.0.192.in-addr.arpa.',REVERSE6,'policy.test.','example.com.','=5Fmsdcs.corp.example.')

def trace(value):
    with open('/run/read-trace','a') as out:
        print(value,file=out)

class Power(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass

    def do_GET(self):
        if self.path not in ['/api/v1/servers/localhost/zones/'+z for z in ZONES]:
            self.send_error(403)
            return
        trace('GET '+self.path)
        conn=http.client.HTTPConnection('127.0.0.1',8081,timeout=3)
        conn.request('GET',self.path,headers={'X-API-Key':self.headers['X-API-Key']})
        response=conn.getresponse()
        data=response.read()
        self.send_response(response.status)
        self.send_header('Content-Length',str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def send_error(self,*args):
        trace('DENIED')
        return super().send_error(*args)

class Kea(socketserver.StreamRequestHandler):
    version,subnet=4,7
    def handle(self):
        self.request.settimeout(4)
        cmd=json.loads(self.rfile.readline(1024))
        if cmd not in [{'command':'config-get'},{'command':'status-get'},{'command':f'lease{self.version}-get-all','arguments':{'subnets':[self.subnet]}}]:
            trace('DENIED')
            return
        trace(cmd['command'])
        with socket.socket(socket.AF_UNIX) as upstream:
            upstream.settimeout(4)
            upstream.connect(f'/run/kea/dhcp{self.version}.sock')
            upstream.sendall(json.dumps(cmd).encode())
            while data:=upstream.recv(65536):
                self.wfile.write(data)

class Kea6(Kea):
    version,subnet=6,17

if SIX:
    sock6='/run/zc/readonly6.sock'
    server6=socketserver.UnixStreamServer(sock6,Kea6)
    os.chmod(sock6,0o600)
    os.chown(sock6,os.stat('/run/zc').st_uid,-1)
    threading.Thread(target=server6.serve_forever,daemon=True).start()

def kill_management():
    parent=int(Path('/run/api.pid').read_text())
    children=Path(f'/proc/{parent}/task/{parent}/children').read_text().split()
    for child in children:
        if Path(f'/proc/{child}/comm').read_text().strip()=='zonectl':
            os.kill(int(child),signal.SIGKILL)

class Writer(Power):
    # Only a site with signing keys lets anything near them, and nothing can ask
    # for a private key.
    def keys(self):
        base='/api/v1/servers/localhost/zones/lab.test./'
        below=self.path.removeprefix(base)
        number=below.removeprefix('cryptokeys/')
        allowed={'GET':below=='cryptokeys','POST':below=='cryptokeys','PUT':below=='rectify','DELETE':number!=below and number.isdigit()}
        if os.getenv('SIGNED')!='yes' or not self.path.startswith(base) or not allowed[self.command]:
            self.send_error(403)
            return
        body=self.rfile.read(int(self.headers.get('content-length') or 0))
        conn=http.client.HTTPConnection('127.0.0.1',8081,timeout=5)
        conn.request(self.command,self.path,body=body,headers={'X-API-Key':self.headers['X-API-Key'],'Content-Type':'application/json'})
        response=conn.getresponse()
        data=response.read()
        if self.command!='GET' and 200<=response.status<300:
            trace('accepted '+self.command+' '+below)
        fault=Path('/run/interrupt-after-key')
        if self.command=='POST' and fault.exists():
            fault.unlink()
            kill_management()
            return
        self.send_response(response.status)
        self.send_header('Content-Length',str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.endswith('/cryptokeys'):
            self.keys()
        else:
            super().do_GET()

    do_POST=do_PUT=do_DELETE=keys

    def do_PATCH(self):
        # Count a request even if the test interrupts it before acceptance.
        trace('attempt PATCH')
        if self.path not in ['/api/v1/servers/localhost/zones/'+z for z in ZONES]:
            self.send_error(403)
            return
        data=self.rfile.read(int(self.headers['content-length']))
        typ=json.loads(data)['rrsets'][0]['type']
        if typ=='PTR' and Path('/run/fail-ptr').exists():
            self.send_error(503)
            return
        conn=http.client.HTTPConnection('127.0.0.1',8081,timeout=3)
        conn.request('PATCH',self.path,body=data,headers={'X-API-Key':self.headers['X-API-Key'],'Content-Type':'application/json'})
        response=conn.getresponse()
        data=response.read()
        if 200<=response.status<300:
            trace('accepted '+typ)
            fault=Path('/run/interrupt-after-A')
            if typ in ('A','AAAA') and fault.exists():
                fault.unlink()
                kill_management()
                return
        self.send_response(response.status)
        self.end_headers()
        self.wfile.write(data)

class KeaWriter(socketserver.StreamRequestHandler):
    target='/run/kea/dhcp4.sock'
    def handle(self):
        cmd=json.loads(self.rfile.readline(8<<20))
        if cmd.get('command') not in ['config-get','config-set','config-write','config-test','status-get','ha-scopes']:
            return
        fault=Path('/run/interrupt-before-set')
        if cmd['command']=='config-set' and fault.exists():
            # The second server of the pair has the change and answers for this one.
            fault.unlink()
            kill_management()
            return
        trace(cmd['command']+' '+','.join(cmd['arguments']['scopes']) if cmd['command']=='ha-scopes' else cmd['command'])
        with socket.socket(socket.AF_UNIX) as upstream:
            upstream.settimeout(4)
            upstream.connect(self.target)
            upstream.sendall(json.dumps(cmd).encode())
            result=b''
            while data:=upstream.recv(65536):
                result+=data
                try:
                    obj=json.loads(result)
                    break
                except ValueError:
                    continue
            if obj['result']!=0:
                print(cmd['command'],obj['result'],flush=True)
            self.wfile.write(result)

class KeaWriter6(KeaWriter):
    target='/run/kea/dhcp6.sock'

if os.getenv('HA_OBSERVER_UID'):
    # The second server of a pair. A site that changes it has a socket for that.
    paths=[('/run/ha-monitor/observer.sock',Kea)]
    if os.getenv('MANAGED')=='yes':
        paths.append(('/run/ha-monitor/writer.sock',KeaWriter))
    servers=[]
    for path,handler in paths:
        observer=socketserver.ThreadingUnixStreamServer(path,handler)
        os.chmod(path,0o600)
        os.chown(path,int(os.environ['HA_OBSERVER_UID']),-1)
        servers.append(threading.Thread(target=observer.serve_forever))
        servers[-1].start()
    for each in servers:
        each.join()
    raise SystemExit

if os.getenv('MANAGED')=='yes':
    writers=[('/run/zc/writer.sock',KeaWriter)]
    if SIX:
        writers.append(('/run/zc/writer6.sock',KeaWriter6))
    for wsock,handler in writers:
        ws=socketserver.ThreadingUnixStreamServer(wsock,handler)
        os.chmod(wsock,0o600)
        os.chown(wsock,os.stat('/run/zc').st_uid,-1)
        threading.Thread(target=ws.serve_forever,daemon=True).start()
    httpd=http.server.ThreadingHTTPServer(('127.0.0.1',8083),Writer)
    threading.Thread(target=httpd.serve_forever,daemon=True).start()

sock='/run/zc/readonly.sock'
server=socketserver.UnixStreamServer(sock,Kea)
os.chmod(sock,0o600)
os.chown(sock,os.stat('/run/zc').st_uid,-1)
threading.Thread(target=server.serve_forever,daemon=True).start()
http.server.ThreadingHTTPServer(('127.0.0.1',8082),Power).serve_forever()
