#!/usr/bin/env python3
"""meshlan - a virtual LAN without a coordination server.

Data plane:    WireGuard (kernel module; wireguard-go on macOS). No home-made tunnel crypto.
Control plane: this agent. Every member keeps a copy of everybody's latest state and
               gossips it inside the tunnel. Whoever hears a peer sees its real public
               address, so any member does the job of a STUN + signalling server.

UDP ports:  port    WireGuard
            port+1  path probes between agents (HMAC, key exchanged inside the tunnel)
            port+2  gossip, bound to the virtual IP only
"""
import argparse, hashlib, hmac, ipaddress, json, os, platform, select, shutil, signal
import socket, subprocess, sys, time

HEARTBEAT = 3      # s between gossip messages
PROBE = 2          # s between path probes
PATH_DEAD = 7      # s without probe reply: path is dead
SLOT = 3           # s spent on one candidate address while a peer is down
DOWN = 12          # s of silence: agent peer is down
DOWN_PLAIN = 60    # same for plain WireGuard peers (phone), which only send keepalives
KEEP_EPS = 4       # remembered addresses per member
MAC = sys.platform == 'darwin'


def run(*cmd, check=True, stdin=None):
    r = subprocess.run(cmd, input=stdin, text=True, capture_output=True)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(cmd)}: {r.stderr.strip()}")
    return r.stdout


def find_wg():
    local = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'bin', 'wg')
    wg = shutil.which('wg') or (local if os.access(local, os.X_OK) else None)
    return wg or sys.exit('wg not found: install wireguard-tools')


def log(*a):
    print(time.strftime('%H:%M:%S'), *a, flush=True)


def fmt(ep):
    return f'[{ep[0]}]:{ep[1]}' if ':' in ep[0] else f'{ep[0]}:{ep[1]}'


def parse_ep(s):
    host, port = s.rsplit(':', 1)
    return host.strip('[]').split('%')[0], int(port)


def valid_ep(ep):
    """Endpoints received from others end up in `wg set`: accept only plain ip + port."""
    try:
        ip = ipaddress.ip_address(ep[0])
        return isinstance(ep[1], int) and 0 < ep[1] < 65536 and not (
            ip.is_loopback or ip.is_multicast or ip.is_link_local or ip.is_unspecified)
    except (ValueError, TypeError, IndexError, KeyError):
        return False


def source_for(ip):
    """Local address the kernel would use towards ip (no packet is sent)."""
    try:
        with socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((ip, 9))
            return s.getsockname()[0]
    except OSError:
        return None


class Peer:
    def __init__(self, name, m):
        self.name, self.ip, self.pub = name, m['ip'], m['pubkey']
        self.hints, self.agent = m.get('hints', []), m.get('agent', True)
        self.resolved = []
        self.ep = None            # endpoint WireGuard uses now
        self.rx = 0; self.handshake = 0
        self.last_rx = 0          # last time authenticated traffic arrived directly
        self.token = None         # peer's probe key
        self.paths = {}           # ip -> {'t': last reply, 'rtt': ms, 'me': my ip as seen there}
        self.use = None           # path chosen by the deciding side
        self.last_use = 0
        self.slot = None; self.hold = 0
        self.up = False; self.relay = None


class Agent:
    def __init__(self, d):
        self.dir = d
        self.cfg = json.load(open(f'{d}/network.json'))
        self.me = open(f'{d}/name').read().strip()
        m = self.cfg['members'][self.me]
        self.ip, self.hints, self.port = m['ip'], m.get('hints', []), self.cfg['port']
        self.net = ipaddress.ip_network(self.cfg['subnet'])
        self.exclude = [ipaddress.ip_network(x) for x in self.cfg.get('exclude', [])] + [self.net]
        self.peers = {n: Peer(n, x) for n, x in self.cfg['members'].items()
                      if n != self.me and x.get('pubkey')}
        self.by_ip = {p.ip: p for p in self.peers.values()}
        self.wg, self.dev = find_wg(), self.cfg.get('interface', 'mesh0')
        self.token = os.urandom(16).hex()
        # shared state, one record per member:
        #   eps  {"ip port": time somebody last received authenticated traffic from there}
        #   info self-reported data, newest wins
        self.state = {n: {'eps': {}, 'info': {'t': 0}} for n in self.cfg['members']}
        try:
            self.merge(json.load(open(f'{d}/state.json')))
        except (OSError, ValueError):
            pass
        self.locals, self.changed = [], 0
        self.t_resolve = 0

    # ---- interface -------------------------------------------------------
    def create(self):
        key = f'{self.dir}/private.key'
        if MAC:   # untested so far
            f = f'{self.dir}/tun.name'
            env = dict(os.environ, WG_TUN_NAME_FILE=f)
            subprocess.run(['wireguard-go', 'utun'], env=env, check=True)
            self.dev = open(f).read().strip()
        else:
            run('ip', 'link', 'del', self.dev, check=False)
            run('ip', 'link', 'add', self.dev, 'type', 'wireguard')
        run(self.wg, 'set', self.dev, 'listen-port', str(self.port), 'private-key', key)
        if MAC:
            run('ifconfig', self.dev, 'inet', self.ip, self.ip, 'netmask', '255.255.255.255', 'mtu', '1380', 'up')
            run('route', '-q', '-n', 'add', '-inet', str(self.net), '-interface', self.dev)
        else:
            run('ip', 'addr', 'add', f'{self.ip}/{self.net.prefixlen}', 'dev', self.dev)
            run('ip', 'link', 'set', self.dev, 'mtu', '1380', 'up')
            if self.cfg['members'][self.me].get('relay'):
                run('sysctl', '-qw', f'net.ipv4.conf.{self.dev}.forwarding=1')
        for p in self.peers.values():
            self.wg_add(p)

    def destroy(self):
        if MAC:
            try: os.unlink(f'/var/run/wireguard/{self.dev}.sock')
            except OSError: pass
        else:
            run('ip', 'link', 'del', self.dev, check=False)

    def wg_add(self, p, ep=None):
        args = [self.wg, 'set', self.dev, 'peer', p.pub, 'persistent-keepalive', '15']
        if not p.relay:
            args += ['allowed-ips', p.ip + '/32']
        run(*args, *(['endpoint', fmt(ep)] if ep else []))

    def set_ep(self, p, ep, why):
        if p.ep == ep and p.up:
            return
        if time.time() - p.handshake > 170:
            # no session: re-adding the peer resets WireGuard's 5 s handshake rate limit
            run(self.wg, 'set', self.dev, 'peer', p.pub, 'remove')
            p.rx = 0
        self.wg_add(p, ep)
        if p.ep != ep and why != 'try':
            log(f'{p.name}: -> {fmt(ep)} ({why})')
        p.ep = ep

    def read_wg(self, now):
        by_pub = {p.pub: p for p in self.peers.values()}
        for line in run(self.wg, 'show', self.dev, 'dump').splitlines()[1:]:
            f = line.split('\t')
            p = by_pub.get(f[0])
            if not p:
                continue
            p.ep = parse_ep(f[2]) if f[2] != '(none)' else None
            p.handshake, rx = int(f[4]), int(f[5])
            if rx > p.rx and p.handshake:
                p.last_rx = now
                if p.ep:
                    self.state[p.name]['eps'][f'{p.ep[0]} {p.ep[1]}'] = now
            p.rx = rx

    # ---- shared state ----------------------------------------------------
    def merge(self, other):
        now = time.time()
        for n, rec in other.items():
            mine = self.state.get(n)
            if mine is None or not isinstance(rec, dict):
                continue
            for k, t in rec.get('eps', {}).items():
                ip, _, port = k.partition(' ')
                if port.isdigit() and valid_ep((ip, int(port))) and not self.excluded(ip):
                    mine['eps'][k] = max(mine['eps'].get(k, 0), min(float(t), now))
            mine['eps'] = dict(sorted(mine['eps'].items(), key=lambda x: -x[1])[:KEEP_EPS])
            info = rec.get('info', {})
            if n != self.me and mine['info']['t'] < info.get('t', 0) <= now + 60:
                mine['info'] = info

    def excluded(self, ip):
        a = ipaddress.ip_address(ip)
        return any(a.version == x.version and a in x for x in self.exclude)

    def update_self(self, now):
        targets = {'192.0.2.1', '2001:db8::1'}
        for p in self.peers.values():
            targets.update(p.resolved)
        loc = sorted({s for s in map(source_for, targets) if s and valid_ep((s, 1)) and not self.excluded(s)})
        if loc != self.locals:
            if self.locals:
                log('local addresses changed:', *loc)
                self.changed = now
            self.locals = loc
        self.state[self.me]['info'] = {
            't': now, 'local': loc, 'os': platform.system(), 'load': round(os.getloadavg()[0], 2),
            'up': [p.name for p in self.peers.values() if p.up]}

    def resolve(self):
        for p in self.peers.values():
            out = []
            for h in p.hints:
                try:
                    out += [a[4][0] for a in socket.getaddrinfo(h, None, type=socket.SOCK_DGRAM)]
                except OSError:
                    pass
            p.resolved = [x for x in dict.fromkeys(out) if not self.excluded(x)] or p.resolved

    # ---- candidates and paths --------------------------------------------
    def reachable_lan(self, ip):
        s = source_for(ip)
        return bool(s) and ipaddress.ip_address(ip) in ipaddress.ip_network(s + '/24', strict=False)

    def addresses(self, p):
        """Own addresses of a peer (as opposed to NAT mappings), LAN first."""
        lan, wan = [], []
        for ip in dict.fromkeys(p.resolved + list(self.state[p.name]['info'].get('local', []))):
            if not valid_ep((ip, 1)) or self.excluded(ip):
                continue
            if ipaddress.ip_address(ip).is_global or not ipaddress.ip_address(ip).is_private:
                wan.append(ip)
            elif ':' not in ip and self.reachable_lan(ip):
                lan.append(ip)
        return lan, wan

    def candidates(self, p):
        seen = [(k.split()[0], int(k.split()[1])) for k, _ in
                sorted(self.state[p.name]['eps'].items(), key=lambda x: -x[1])]
        lan, wan = self.addresses(p)
        return list(dict.fromkeys(seen[:1] + [(i, self.port) for i in lan + wan] + seen[1:]))

    def decide(self, p, now):
        """The member with the lower virtual IP picks the best verified path for both ends."""
        alive = {ip: x for ip, x in p.paths.items() if now - x['t'] < PATH_DEAD}
        if not alive or ipaddress.ip_address(self.ip) > ipaddress.ip_address(p.ip):
            p.use = None
            return
        lan = set(self.addresses(p)[0])
        best = min(alive, key=lambda ip: (ip not in lan, alive[ip]['rtt']))
        if p.use in alive and (p.use in lan) == (best in lan) and alive[best]['rtt'] > .6 * alive[p.use]['rtt']:
            best = p.use          # hysteresis
        p.use = best
        if p.ep != (best, self.port):
            self.set_ep(p, (best, self.port), 'best path')

    def pick_relay(self, p):
        """Both ends know the same facts, so both pick the same relay."""
        if p.up or not p.agent:
            return None
        ok = [r for r in self.peers.values() if r.up and self.cfg['members'][r.name].get('relay')
              and p.name in self.state[r.name]['info'].get('up', [])
              and time.time() - self.state[r.name]['info']['t'] < DOWN]
        return min(ok, key=lambda r: ipaddress.ip_address(r.ip)).name if ok else None

    def maintain(self, p, now):
        limit = DOWN if p.agent else DOWN_PLAIN
        moved = self.changed > p.last_rx and now - self.changed > 4
        up = now - p.last_rx < limit and not moved
        if up != p.up:
            p.up = up
            log(f'{p.name}: ' + (f'UP via {fmt(p.ep)}' if up else 'down'))
        # somebody else heard this peer more recently than we did, at another address: go there
        eps = self.state[p.name]['eps']
        if eps:
            k, t = max(eps.items(), key=lambda x: x[1])
            ep = (k.split()[0], int(k.split()[1]))
            if ep != p.ep and t > p.last_rx + 2 * HEARTBEAT and now - t < 2 * HEARTBEAT and now > p.hold:
                p.hold = now + 3 * SLOT
                self.set_ep(p, ep, 'reported by another member')
        if not up and now > p.hold and p.use is None:
            c, slot = self.candidates(p), int(now / SLOT)
            if c and slot != p.slot:
                p.slot = slot
                self.set_ep(p, c[slot % len(c)], 'try')
        relay = self.pick_relay(p)
        if relay != p.relay:
            log(f'{p.name}: ' + (f'relayed by {relay}' if relay else 'relay off'))
            p.relay = relay
            for r in self.peers.values():
                ips = [] if r.relay else [r.ip + '/32']
                ips += [x.ip + '/32' for x in self.peers.values() if x.relay == r.name]
                run(self.wg, 'set', self.dev, 'peer', r.pub, 'allowed-ips', ','.join(ips))

    # ---- messages --------------------------------------------------------
    def gossip(self):
        msg = json.dumps({'state': self.state, 'token': self.token}).encode()
        for p in self.peers.values():
            if p.agent and not p.relay:
                self.send(self.gs, msg, (p.ip, self.port + 2))
            elif not p.agent:     # any packet makes WireGuard talk to a silent phone
                self.send(self.gs, b'', (p.ip, self.port + 2))

    @staticmethod
    def send(s, data, to):
        try:
            s.sendto(data, to)
        except OSError:
            pass

    def on_gossip(self):
        data, src = self.gs.recvfrom(65535)
        p = self.by_ip.get(src[0])   # WireGuard guarantees the source address
        if not p or p.relay or not data:
            return
        msg = json.loads(data)
        p.token = str(msg['token'])
        self.merge(msg['state'])

    def seal(self, key, obj):
        body = json.dumps(obj).encode()
        return hmac.new(key.encode(), body, hashlib.sha256).digest() + body

    def probe(self, now):
        for p in self.peers.values():
            if p.token:
                lan, wan = self.addresses(p)
                me = p.paths[p.use]['me'] if p.use in p.paths else None
                for ip in lan + wan:
                    pkt = self.seal(p.token, {'q': self.me, 't': now, 'to': ip, 'use': me})
                    self.send(self.p6 if ':' in ip else self.p4, pkt, (ip, self.port + 1))

    def on_probe(self, s):
        data, src = s.recvfrom(2048)
        if not hmac.compare_digest(hmac.new(self.token.encode(), data[32:], hashlib.sha256).digest(), data[:32]):
            return
        m, now = json.loads(data[32:]), time.time()
        ip, sport = src[0], src[1]
        p = self.peers.get(m.get('q') or m.get('r'))
        if not p or not p.token:
            return
        if 'q' in m:
            self.send(s, self.seal(p.token, {'r': self.me, 't': m['t'], 'to': m['to'], 'you': [ip, sport]}), src)
            use = m.get('use')
            if use and m['t'] > p.last_use and valid_ep((use, self.port)):
                p.last_use = m['t']
                if p.ep != (use, self.port):
                    self.set_ep(p, (use, self.port), 'path chosen by ' + p.name)
                    p.hold = now + SLOT
        # usable only if neither direction is port-mapped or answered from another address
        elif ip == m['to'] and sport == self.port + 1 and m['you'][1] == self.port + 1:
            rtt, old = (now - m['t']) * 1000, p.paths.get(ip)
            if rtt < 5000:
                p.paths[ip] = {'t': now, 'me': m['you'][0], 'rtt': .8 * old['rtt'] + .2 * rtt if old else rtt}

    # ---- main loop -------------------------------------------------------
    def save(self, name, obj):
        tmp = f'{self.dir}/.{name}'
        with open(tmp, 'w') as f:
            json.dump(obj, f, indent=1)
        os.replace(tmp, f'{self.dir}/{name}')

    def loop(self):
        def sock(fam, addr):
            s = socket.socket(fam, socket.SOCK_DGRAM)
            if fam == socket.AF_INET6:
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            s.bind(addr)
            return s
        self.gs = sock(socket.AF_INET, (self.ip, self.port + 2))
        self.p4 = sock(socket.AF_INET, ('', self.port + 1))
        self.p6 = sock(socket.AF_INET6, ('::', self.port + 1))
        socks = [self.gs, self.p4, self.p6]

        def refresh(*_):
            self.changed, self.t_resolve = time.time(), 0
        signal.signal(signal.SIGUSR1, refresh)
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
        open(f'{self.dir}/pid', 'w').write(str(os.getpid()))
        t_tick = t_gossip = t_probe = t_save = 0
        while True:
            now = time.time()
            if now >= t_tick:
                t_tick = now + .5
                if now - self.t_resolve > 300:
                    self.t_resolve = now
                    self.resolve()
                before = self.changed
                self.read_wg(now)
                self.update_self(now)
                for p in self.peers.values():
                    self.decide(p, now)
                    self.maintain(p, now)
                if now >= t_gossip or self.changed != before:
                    t_gossip = now + HEARTBEAT
                    self.gossip()
                if now >= t_probe:
                    t_probe = now + PROBE
                    self.probe(now)
                if now >= t_save:
                    t_save = now + 5
                    self.save('state.json', self.state)
                    self.save('status.json', {'me': self.me, 'ip': self.ip, 't': now, 'peers': {
                        p.name: {'ip': p.ip, 'up': p.up, 'relay': p.relay, 'ep': fmt(p.ep) if p.ep else None,
                                 'seen': p.last_rx, 'info': self.state[p.name]['info'],
                                 'paths': {i: round(x['rtt'], 2) for i, x in p.paths.items()
                                           if now - x['t'] < PATH_DEAD}} for p in self.peers.values()}})
            for s in select.select(socks, [], [], max(0, t_tick - time.time()))[0]:
                try:
                    self.on_gossip() if s is self.gs else self.on_probe(s)
                except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError) as e:
                    log('ignored bad packet:', repr(e))


# ---- commands ------------------------------------------------------------
def cmd_init(a):
    """Create this machine's key; prints the public key for network.json."""
    os.makedirs(a.dir, mode=0o700, exist_ok=True)
    key, wg = f'{a.dir}/private.key', find_wg()
    if not os.path.exists(key):
        with os.fdopen(os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as f:
            f.write(run(wg, 'genkey'))
    with open(f'{a.dir}/name', 'w') as f:
        f.write(a.name + '\n')
    print(run(wg, 'pubkey', stdin=open(key).read()).strip())


def cmd_up(a):
    ag = Agent(a.dir)
    try:
        ag.create()
        log(f'{ag.me} {ag.ip} on {ag.dev}, UDP {ag.port}')
        ag.loop()
    except KeyboardInterrupt:
        pass
    finally:
        ag.destroy()


def cmd_status(a):
    s = json.load(open(f'{a.dir}/status.json'))
    age = time.time() - s['t']
    print(f"{s['me']} {s['ip']}" + (f'   (agent not running? status is {age:.0f}s old)' if age > 15 else ''))
    for n, p in s['peers'].items():
        how = f"direct {p['ep']}" if p['up'] else f"relayed by {p['relay']}" if p['relay'] else 'offline'
        paths = ' '.join(f'{i}={r}ms' for i, r in sorted(p['paths'].items(), key=lambda x: x[1]))
        print(f"  {n:16}{p['ip']:15}{how:48}{paths}")


def cmd_refresh(a):
    os.kill(int(open(f'{a.dir}/pid').read()), signal.SIGUSR1)


def cmd_export(a):
    """Config for a device running only the official WireGuard app (phone, Windows)."""
    cfg, wg = json.load(open(f'{a.dir}/network.json')), find_wg()
    m = cfg['members'][a.name]
    priv = run(wg, 'genkey').strip()
    out = [f"[Interface]\nPrivateKey = {priv}\nAddress = {m['ip']}/32\nListenPort = {cfg['port']}\nMTU = 1380\n"]
    for n, x in cfg['members'].items():
        if n != a.name and x.get('pubkey'):
            host = next((h for h in x.get('hints', []) if not h.startswith(('10.', '192.168.'))), None)
            host = f'[{host}]' if host and ':' in host else host
            out.append(f"# {n}\n[Peer]\nPublicKey = {x['pubkey']}\nAllowedIPs = {x['ip']}/32\nPersistentKeepalive = 25\n"
                       + (f"Endpoint = {host}:{cfg['port']}\n" if host else ''))
    path = f'{a.dir}/{a.name}.conf'
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w') as f:
        f.write('\n'.join(out))
    print(f'wrote {path}  (contains a private key; for a phone: qrencode -t ansiutf8 < {path})')
    print(f'public key of {a.name} for network.json: {run(wg, "pubkey", stdin=priv).strip()}')


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--dir', default='/etc/meshlan', help='network.json, name, private.key, state')
    sub = ap.add_subparsers(dest='cmd', required=True)
    for c, f in (('init', cmd_init), ('up', cmd_up), ('status', cmd_status),
                 ('refresh', cmd_refresh), ('export', cmd_export)):
        sp = sub.add_parser(c, help=f.__doc__)
        sp.set_defaults(f=f)
        if c in ('init', 'export'):
            sp.add_argument('name')
    a = ap.parse_args()
    a.f(a)


if __name__ == '__main__':
    main()
