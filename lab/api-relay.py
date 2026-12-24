"""Carry one management API from a lab guest to this machine's loopback for a
local tool. Arguments: GUEST [LOCAL_PORT GUEST_PORT]. Never use it for DNS, DHCP
or a provider API."""
import socketserver
import subprocess
import sys
import threading

SERVER = sys.argv[1]
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 8771
INNER = int(sys.argv[3]) if len(sys.argv) > 3 else 8771
# Kubernetes nodes have bash but no socat.
BASH = f'exec 3<>/dev/tcp/127.0.0.1/{INNER} || exit 1; cat <&3 & back=$!; cat >&3; kill $back 2>/dev/null'
TUNNEL = ['bash', '-c', BASH] if len(sys.argv) > 3 else ['socat', '-', f'TCP4:127.0.0.1:{INNER}']

class Relay(socketserver.BaseRequestHandler):
    def handle(self):
        with subprocess.Popen(['docker', 'exec', '-i', SERVER, *TUNNEL],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
            def upload():
                try:
                    while data := self.request.recv(65536):
                        proc.stdin.write(data)
                        proc.stdin.flush()
                except OSError:
                    pass
                try:
                    proc.stdin.close()
                except OSError:
                    pass
            threading.Thread(target=upload, daemon=True).start()
            try:
                while data := proc.stdout.read1(65536):
                    self.request.sendall(data)
            except OSError:
                pass
            proc.kill()

socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer.daemon_threads = True
socketserver.ThreadingTCPServer(('127.0.0.1', PORT), Relay).serve_forever()
