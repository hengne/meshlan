"""Minimal STUN server for the simulated network: stun_server.py <ip>..."""
import select, socket, struct, sys

socks = []
for ip in sys.argv[1:]:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, 3478))
    socks.append(s)
while True:
    for s in select.select(socks, [], [])[0]:
        d, a = s.recvfrom(1000)
        ip = bytes(x ^ y for x, y in zip(socket.inet_aton(a[0]), d[4:8]))
        s.sendto(b'\1\1\0\x0c' + d[4:20] + struct.pack('!HHBBH', 0x20, 8, 0, 1, a[1] ^ 0x2112) + ip, a)
