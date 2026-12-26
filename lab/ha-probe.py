"""Ask for an address again and again, as devices that nobody knows, and write
down who answered. An offer binds nothing, so no pool runs empty. With a number,
the devices claim to have waited that many seconds already, which tells the second
server of a pair that the first one is gone. It runs only in the device guest."""
import json
import os
import select
import signal
import socket
import struct
import sys
import time

DEV, OUT = 'ddi0', '/run/probe.json'
EVERY = 0.2  # seconds between two questions
WAIT = 1.0  # how long a question can wait for its offer
WAITED = int(sys.argv[1]) if len(sys.argv) > 1 else 0
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
s.bind((DEV, 0))
s.setblocking(False)
# Kea sends an offer to the address of the asking device, which is none of ours.
s.setsockopt(263, 1, struct.pack('iHH8s', socket.if_nametoindex(DEV), 1, 0, b''))


def checksum(b):
    total = sum(struct.unpack('!%dH' % (len(b) // 2), b))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return ~total & 0xffff


def discover(xid, mac):
    boot = struct.pack('!BBBBIHH4s4s4s4s16s64s128s', 1, 1, 6, 0, xid, WAITED, 0x8000, *[b'\0' * 4] * 4, mac + b'\0' * 10, b'', b'')
    boot += b'\x63\x82\x53\x63\x35\x01\x01\xff' + b'\0' * 52
    udp = struct.pack('!HHHH', 68, 67, 8 + len(boot), 0) + boot
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(udp), xid & 0xffff, 0, 64, 17, 0, b'\0' * 4, b'\xff' * 4)
    ip = ip[:10] + struct.pack('!H', checksum(ip)) + ip[12:]
    return b'\xff' * 6 + mac + b'\x08\x00' + ip + udp


def offer(frame):
    """Returns the number of the question and the server that answered it."""
    head = 14 + (frame[14] & 15) * 4
    if len(frame) < head + 8 + 240 or frame[23] != 17 or struct.unpack('!HH', frame[head:head + 4]) != (67, 68):
        return None
    b = frame[head + 8:]
    options, at = {}, 240
    while at + 1 < len(b) and b[at] != 255:
        if b[at] == 0:
            at += 1
            continue
        options[b[at]] = b[at + 2:at + 2 + b[at + 1]]
        at += 2 + b[at + 1]
    if options.get(53) != b'\x02' or 54 not in options:
        return None
    return struct.unpack('!I', b[4:8])[0], socket.inet_ntoa(options[54])


sent, got, running = {}, {}, True


def stop(*_):
    global running
    running = False


signal.signal(signal.SIGTERM, stop)
base = int.from_bytes(os.urandom(2), 'big') << 16
number, due = 0, time.time()
open('/run/probe.pid', 'w').write(str(os.getpid()))
while running or time.time() < due + WAIT:
    if running and time.time() >= due:
        number += 1
        due = max(due + EVERY, time.time())
        sent[base + number] = time.time()
        s.send(discover(base + number, b'\x02\xaa' + os.urandom(4)))
    if select.select([s], [], [], 0.02)[0]:
        found = offer(s.recv(2048))
        if found and found[0] in sent and found[0] not in got:
            got[found[0]] = (time.time() - sent[found[0]], found[1])
silent, longest, begin = [], 0, None
for xid, at in sent.items():
    if xid in got and got[xid][0] <= WAIT:
        begin = None
        continue
    silent.append(at)
    begin = begin or at
    longest = max(longest, at - begin + EVERY)
by = {}
# Count each question once, including a late reply in Unanswered only.
for elapsed, server in got.values():
    if elapsed <= WAIT:
        by[server] = by.get(server, 0) + 1
json.dump({'Asked': len(sent), 'Unanswered': len(silent), 'LongestSilence': round(longest, 1), 'AnsweredBy': by}, open(OUT, 'w'))
