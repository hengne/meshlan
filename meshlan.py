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
import argparse, base64, contextlib, fnmatch, functools, hashlib, hmac, ipaddress, json, os, platform
import re, select, shlex, shutil, signal, socket, struct, subprocess, sys, tempfile, time

HEARTBEAT = 3      # s between gossip messages
PROBE = 2          # s between path probes
PATH_DEAD = 7      # s without probe reply: path is dead
SLOT = 3           # s spent on one candidate address while a peer is down
DOWN = 12          # s of silence: agent peer is down
RELAY_DEAD = 10    # s without anything through a relay: use another one
DOWN_PLAIN = 60    # same for plain WireGuard peers (phone), which only send keepalives
KEEP_EPS = 4       # remembered addresses per member
INVITE_TTL = 600   # s an invitation is valid
MAC = sys.platform == 'darwin'
NOT_MEMBER = 78    # exit status
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,31}')
WGKEY = re.compile(r'[A-Za-z0-9+/]{43}=')
SSHKEY = re.compile(r'ssh-ed25519 [A-Za-z0-9+/]{68}')
# interfaces whose addresses are useless to other machines, or belong to another overlay network
VIRTUAL = re.compile(r'(lo\d*$|zt|tailscale|feth|docker|br-|virbr|veth|podman|cni|lxc|awdl|llw|anpi|bridge|ap\d|mesh)')
OVERLAYS = ('100.64.0.0/10', 'fd7a:115c:a1e0::/48')


def run(*cmd, check=True, stdin=None):
    r = subprocess.run(cmd, input=stdin, text=True, capture_output=True)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(cmd)}: {r.stderr.strip()}")
    return r.stdout


def bundled():
    """Folder with the tools that came with the program (wg, wireguard-go)"""
    return os.environ.get('MESHLAN_TOOLS') or os.path.join(os.path.dirname(os.path.abspath(__file__)), 'bin')


def find_tool(name):
    local = os.path.join(bundled(), name)
    return shutil.which(name) or (local if os.access(local, os.X_OK) else None)


def find_wg():
    return find_tool('wg') or sys.exit('wg not found: install wireguard-tools')


def log(*a):
    print(time.strftime('%H:%M:%S'), *a, flush=True)


def forward_blocked(dev):
    """True if firewalld on this machine is known to reject traffic from member to member.
    Only reads. Other firewalls are noticed by the members, when nothing comes through."""
    def chain(name):
        try:
            return run('nft', 'list', 'chain', 'inet', 'firewalld', name, check=False)
        except OSError:
            return ''
    for line in chain('filter_FORWARD_ZONES').splitlines():
        m = re.fullmatch(r'\s*(?:iifname "([^"]+)" )?(?:goto|jump) filter_FWD_(\S+)', line)
        if m and (not m[1] or fnmatch.fnmatchcase(dev, m[1])):
            rules = [x.strip() for x in chain(f'filter_FWD_{m[2]}').splitlines()]
            return 'accept' not in rules and not re.search(
                r'oifname (\{[^}]*)?"' + re.escape(dev) + r'"[^\n]* accept', chain(f'filter_FWD_{m[2]}_allow'))
    return False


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


def interfaces():
    """[(interface, ip, prefix length)] of this machine."""
    out = []
    if MAC:
        dev = None
        for line in run('ifconfig').splitlines():
            if line[:1].strip():
                dev = line.split(':')[0]
            f = line.split()
            if f[:1] == ['inet']:
                mask = f[f.index('netmask') + 1]
                out.append((dev, f[1], bin(int(mask, 16)).count('1')))
            elif f[:1] == ['inet6'] and 'deprecated' not in f:
                out.append((dev, f[1].split('%')[0], int(f[f.index('prefixlen') + 1])))
    else:
        for i in json.loads(run('ip', '-j', 'addr')):
            out += [(i['ifname'], a['local'], a['prefixlen']) for a in i['addr_info']
                    if 'local' in a and not a.get('deprecated')]
    return out


def own_addresses():
    """(addresses other machines may reach us at, networks of other overlays)"""
    good, other = [], [ipaddress.ip_network(x) for x in OVERLAYS]
    allif = interfaces()
    other += [ipaddress.ip_network(f'{ip}/{n}', strict=False) for dev, ip, n in allif
              if re.match(r'zt|tailscale|feth', dev) and not ip.startswith('fe80')]
    for dev, ip, _ in allif:
        a = ipaddress.ip_address(ip)
        if not VIRTUAL.match(dev) and valid_ep((ip, 1)) and not any(a.version == x.version and a in x for x in other):
            good.append(ip)
    return good, other


# ---- signed member list ----------------------------------------------------
def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':')).encode()


def body_of(rec):
    return {k: v for k, v in rec.items() if k != 'sig'}


def sign(keyfile, kind, netid, body):
    """Ed25519 signature made by ssh-keygen, which every supported system has."""
    r = subprocess.run(['ssh-keygen', '-q', '-Y', 'sign', '-n', 'meshlan', '-f', keyfile],
                       input=f'{kind}\n{netid}\n'.encode() + canon(body), capture_output=True)
    if r.returncode:
        raise RuntimeError('ssh-keygen sign: ' + r.stderr.decode().strip())
    return ''.join(r.stdout.decode().split('-----')[2].split())


@functools.lru_cache(maxsize=4096)
def verify_raw(pub, msg, sig):
    if not SSHKEY.fullmatch(pub) or not re.fullmatch(r'[A-Za-z0-9+/=]{100,2000}', sig):
        return False
    with tempfile.TemporaryDirectory() as d:
        with open(f'{d}/allowed', 'w') as f:
            f.write(f'm namespaces="meshlan" {pub}\n')
        with open(f'{d}/sig', 'w') as f:
            f.write('-----BEGIN SSH SIGNATURE-----\n' + '\n'.join(re.findall('.{1,70}', sig))
                    + '\n-----END SSH SIGNATURE-----\n')
        return subprocess.run(['ssh-keygen', '-Y', 'verify', '-f', f'{d}/allowed', '-I', 'm', '-n', 'meshlan',
                               '-s', f'{d}/sig'], input=msg, capture_output=True).returncode == 0


def verify(pub, kind, netid, rec):
    return verify_raw(pub, f'{kind}\n{netid}\n'.encode() + canon(body_of(rec)), str(rec.get('sig', '')))


class Roster:
    """Who belongs to the network. Everybody holds a copy; only admins can sign changes.

    epochs   chain of admin lists. Epoch 0 is made by the founder and its hash is the network
             id; each later one is signed by an admin of the one before.
    members  one record per name, signed by a current admin. The higher serial wins, so copies
             that changed independently merge without conflict. Removal is a record too.
    """
    def __init__(self, netid=None, data=None):
        self.netid, self.epochs, self.members = netid, [], {}
        if data:
            self.merge(data)

    def dump(self):
        return {'epochs': self.epochs, 'members': self.members}

    def hash(self):
        return hashlib.sha256(canon(self.dump())).hexdigest()[:16]

    @property
    def net(self):
        return self.epochs[0]['net']

    @property
    def admins(self):
        return self.epochs[-1]['admins']

    @staticmethod
    def id_of(epoch):
        return hashlib.sha256(canon(body_of(epoch))).hexdigest()[:32]

    def check_epoch(self, e, before):
        ok = isinstance(e, dict) and isinstance(e.get('admins'), dict) and e['admins'] and all(
            NAME.fullmatch(n) and SSHKEY.fullmatch(k) for n, k in e['admins'].items())
        if not ok or e.get('n') != len(before):
            return False
        if not before:
            net = ipaddress.ip_network(e['net']['subnet'])
            return (net.version == 4 and net.is_private and 0 < e['net']['port'] < 65533 and e['by'] in e['admins'].values()
                    and self.netid in (None, self.id_of(e)) and verify(e['by'], 'epoch', '', e))
        return (e.get('prev') == self.id_of(before[-1]) and e['by'] in before[-1]['admins'].values()
                and verify(e['by'], 'epoch', self.id_of(before[0]), e))

    def check_member(self, name, r):
        try:
            return (r['name'] == name and bool(NAME.fullmatch(name)) and bool(WGKEY.fullmatch(r['pub']))
                    and isinstance(r['serial'], int) and isinstance(r['hints'], list)
                    and all(isinstance(h, str) and re.fullmatch(r'[A-Za-z0-9.:-]{1,100}', h) for h in r['hints'])
                    and ipaddress.ip_address(r['ip']) in ipaddress.ip_network(self.net['subnet'])
                    and r['by'] in self.admins.values() and verify(r['by'], 'member', self.netid, r))
        except (KeyError, TypeError, ValueError):
            return False

    def merge(self, data):
        """Take over everything newer that is properly signed. True if something changed."""
        changed, theirs = False, data.get('epochs', [])
        if len(theirs) > len(self.epochs) and theirs[:len(self.epochs)] == self.epochs:
            chain = list(self.epochs)
            for e in theirs[len(chain):]:
                if not self.check_epoch(e, chain):
                    break
                chain.append(e)
            if len(chain) > len(self.epochs):
                self.epochs, changed = chain, True
                self.netid = self.id_of(chain[0])
                self.members = {n: r for n, r in self.members.items() if self.check_member(n, r)}
        if not self.epochs:
            return False
        for n, r in data.get('members', {}).items():
            cur = self.members.get(n)
            if cur != r and isinstance(r, dict) and self.check_member(n, r) and (
                    not cur or (r['serial'], canon(r)) > (cur['serial'], canon(cur))):
                self.members[n], changed = r, True
        return changed

    def active(self):
        """Members in use. If two admins gave out the same address, one record wins everywhere."""
        out, ips = {}, {}
        for n, r in sorted(self.members.items(), key=lambda x: hashlib.sha256(canon(x[1])).digest()):
            if not r.get('removed') and r['ip'] not in ips and r['pub'] not in ips:
                ips[r['ip']] = ips[r['pub']] = n
                out[n] = r
        return dict(sorted(out.items(), key=lambda x: ipaddress.ip_address(x[1]['ip'])))

    def by_pub(self, pub):
        return next((r for r in self.active().values() if r['pub'] == pub), None)

    # changes, made on an admin's machine
    def put(self, keyfile, by, name, **fields):
        old = self.members.get(name, {})
        rec = {**body_of(old), 'name': name, **fields, 'serial': old.get('serial', 0) + 1, 'by': by}
        rec['sig'] = sign(keyfile, 'member', self.netid, rec)
        if not self.check_member(name, rec):
            raise RuntimeError('refused: invalid member record')
        self.members[name] = rec

    def set_admins(self, keyfile, pub, admins):
        e = {'n': len(self.epochs), 'admins': admins, 'prev': self.id_of(self.epochs[-1]), 'by': pub}
        e['sig'] = sign(keyfile, 'epoch', self.netid, e)
        if not self.check_epoch(e, self.epochs):
            raise RuntimeError('refused: invalid admin list')
        orphans = [n for n, r in self.members.items() if r['by'] not in admins.values()]
        self.epochs.append(e)
        for n in orphans:         # records signed by a former admin must be signed again
            self.put(keyfile, pub, n)

    def free_ip(self):
        used = {r['ip'] for r in self.members.values()}
        return next(str(i) for i in ipaddress.ip_network(self.net['subnet']).hosts() if str(i) not in used)


def write_file(path, data, mode=0o600):
    tmp = f'{path}.{os.getpid()}.tmp'
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode), 'w') as f:
        f.write(data)
    os.replace(tmp, path)


def read_text(path):
    with open(path) as f:
        return f.read()


def read_json(path, default=None):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


@contextlib.contextmanager
def edit_roster(d, netid=None):
    """Lock roster.json, hand it out for changes and save it. Agent and commands both use this."""
    import fcntl
    with open(f'{d}/lock', 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        r = Roster(netid, read_json(f'{d}/roster.json'))
        before = r.hash()
        yield r
        if r.hash() != before:
            write_file(f'{d}/roster.json', json.dumps(r.dump(), indent=1))


def fingerprint(pub):
    h = hashlib.sha256(pub.encode()).hexdigest()
    return '-'.join(h[i:i + 4] for i in range(0, 16, 4))


# ---- invitations -------------------------------------------------------------
# Joining happens on port+1, outside the tunnel. The one-time secret in the code only
# authenticates these messages; it gives no access to the network. An admin has to accept.
JOIN = b'MJ1'


def invite_id(secret):
    return hashlib.sha256(b'id' + secret).digest()[:8]


def join_packet(secret, obj):
    b = json.dumps(obj).encode()
    return JOIN + invite_id(secret) + hmac.new(secret, b, hashlib.sha256).digest() + b


def join_open(secret, data):
    if data[:11] == JOIN + invite_id(secret) and hmac.compare_digest(
            hmac.new(secret, data[43:], hashlib.sha256).digest(), data[11:43]):
        return json.loads(data[43:])
    return None


# Public STUN servers: asked only when a machine behind NAT has to tell its address to somebody
# it is not connected to yet. They see the public address, nothing else.
STUN = os.environ.get('MESHLAN_STUN', 'stun.l.google.com:19302 stun.cloudflare.com:3478 stun.miwifi.com:3478').split()
COOKIE = b'\x21\x12\xa4\x42'
PUNCH = b'MJ0'     # content does not matter: it opens our own firewall for the answer


def stun_servers():
    """[(ip, port)], at most two per address family"""
    out = {4: [], 6: []}
    for x in STUN:
        host, port = x.rsplit(':', 1)
        with contextlib.suppress(OSError):
            for a in socket.getaddrinfo(host, int(port), type=socket.SOCK_DGRAM):
                v = 6 if ':' in a[4][0] else 4
                if len(out[v]) < 2 and not any(host == h for h, _ in out[v]):
                    out[v].append((host, a[4][:2]))
    return [list(a) for v in out for _, a in out[v]]


def stun_request(tid):
    return b'\0\1\0\0' + COOKIE + tid


def stun_answer(data):
    """(transaction id, ip, port) from a STUN reply, else None"""
    if len(data) < 20 or data[:2] != b'\1\1' or data[4:8] != COOKIE:
        return None
    i = 20
    while i + 8 <= len(data):
        t, n = struct.unpack('!HH', data[i:i + 4])
        v = data[i + 4:i + 4 + n]
        if t == 0x20 and n in (8, 20):
            ip = bytes(a ^ b for a, b in zip(v[4:], data[4:20]))
            return data[8:20], str(ipaddress.ip_address(ip)), struct.unpack('!H', v[2:4])[0] ^ 0x2112
        i += 4 + n + (-n % 4)
    return None


def port_sockets(port):
    """{4: socket, 6: socket} on one UDP port"""
    out = {}
    for fam, v in ((socket.AF_INET, 4), (socket.AF_INET6, 6)):
        s = out[v] = socket.socket(fam, socket.SOCK_DGRAM)
        if v == 6:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        s.bind(('', port))
    return out


def is_global(ip):
    return ipaddress.ip_address(ip).is_global


def make_reply(ip, port):
    """Short code telling the inviting side where to send: 13 characters for IPv4"""
    b = ipaddress.ip_address(ip).packed + struct.pack('!H', port)
    c = base64.b32encode(b + hashlib.sha256(b).digest()[:2]).decode().rstrip('=')
    return '-'.join(c[i:i + 4] for i in range(0, len(c), 4))


def read_reply(text):
    c = re.sub(r'[\s-]', '', text).upper()
    with contextlib.suppress(ValueError):
        b = base64.b32decode(c + '=' * (-len(c) % 8))
        if len(b) in (8, 20) and hashlib.sha256(b[:-2]).digest()[:2] == b[-2:]:
            ep = [str(ipaddress.ip_address(b[:-4])), struct.unpack('!H', b[-4:-2])[0]]
            return ep if valid_ep(ep) else None
    return None


def pack_addr(ip, wport, jport):
    a = ipaddress.ip_address(ip)
    return bytes([a.version]) + a.packed + struct.pack('!HH', wport, jport)


def make_code(netid, secret, expires, net, entries):
    """entries: [(name, ip, pub, [(address, wireguard port, join port)])]"""
    sub = ipaddress.ip_network(net['subnet'])
    b = struct.pack('!BI', 1, int(expires)) + bytes.fromhex(netid) + secret
    b += sub.network_address.packed + struct.pack('!BHB', sub.prefixlen, net['port'], len(entries))
    for name, ip, pub, addrs in entries:
        b += bytes([len(name)]) + name.encode() + ipaddress.ip_address(ip).packed + base64.b64decode(pub)
        b += bytes([len(addrs)]) + b''.join(pack_addr(*a) for a in addrs)
    b += hashlib.sha256(b).digest()[:3]
    return 'mesh1-' + base64.urlsafe_b64encode(b).decode().rstrip('=')


def read_code(code):
    code = ''.join(code.split())
    try:
        if not code.startswith('mesh1-'):
            raise ValueError
        b = base64.urlsafe_b64decode(code[6:] + '=' * (-len(code[6:]) % 4))
        if hashlib.sha256(b[:-3]).digest()[:3] != b[-3:] or b[0] != 1:
            raise ValueError
        pos = 1

        def take(n):
            nonlocal pos
            pos += n
            return b[pos - n:pos]
        out = {'expires': struct.unpack('!I', take(4))[0], 'netid': take(16).hex(), 'secret': take(16)}
        addr = ipaddress.ip_address(take(4))
        plen, port, n = struct.unpack('!BHB', take(4))
        out['net'], out['entries'] = {'subnet': f'{addr}/{plen}', 'port': port}, []
        for _ in range(n):
            name = take(take(1)[0]).decode()
            e = {'name': name, 'ip': str(ipaddress.ip_address(take(4))), 'pub': base64.b64encode(take(32)).decode(), 'addrs': []}
            for _ in range(take(1)[0]):
                ip = ipaddress.ip_address(take(4 if take(1) == b'\4' else 16))
                e['addrs'].append((str(ip), *struct.unpack('!HH', take(4))))
            out['entries'].append(e)
        return out
    except (ValueError, IndexError, struct.error, UnicodeDecodeError):
        raise SystemExit('邀请码不完整或有误，请重新复制整段（以 mesh1- 开头）。') from None


class Peer:
    def __init__(self, name, m):
        self.name, self.ip, self.pub = name, m['ip'], m['pubkey']
        self.hints, self.agent = m.get('hints', []), m.get('agent', True)
        self.passive = False      # phone or Windows: connects to a member of its choice, never called by us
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
        self.relay_t = self.relay_rx = 0      # relay chosen at / last time something came through it
        self.bad = {}             # relay -> time it failed between this peer and us
        self.sent_roster = self.t_knock = 0


class Agent:
    def __init__(self, d):
        self.dir = d
        self.wg = find_wg()
        self.pub = run(self.wg, 'pubkey', stdin=read_text(f'{d}/private.key')).strip()
        self.roster, self.boot, self.created = None, None, False
        self.inv, self.joins, self.mtimes = {}, {}, {}
        self.mapped, self.ports, self.tids, self.t_stun, self.inbound = {}, {}, {}, 0, {}
        if os.path.exists(f'{d}/roster.json'):
            self.roster = Roster(data=read_json(f'{d}/roster.json'))
            if not self.roster.epochs:
                sys.exit(f'{d}/roster.json is damaged')
        elif os.path.exists(f'{d}/boot.json'):    # just accepted, member list not received yet
            self.boot = read_json(f'{d}/boot.json')
            self.roster = Roster(self.boot['netid'])
        self.local = read_json(f'{d}/local.json', {})
        self.peers, self.by_ip, self.state = {}, {}, {}
        self.configure()
        self.token = os.urandom(16).hex()
        try:
            self.merge(json.loads(read_text(f'{d}/state.json')))
        except (OSError, ValueError):
            pass
        self.locals, self.changed = [], 0
        self.sources, self.ifs, self.t_ifs = None, [], 0
        self.t_resolve = self.t_fwd = 0
        self.fwd = False          # can we pass on traffic between members?

    def make_cfg(self):
        if not self.roster:        # static mode: network.json written by hand
            cfg = json.loads(read_text(f'{self.dir}/network.json'))
            return cfg, read_text(f'{self.dir}/name').strip()
        if self.roster.epochs:
            net = self.roster.net
            members = {n: {**r, 'pubkey': r['pub']} for n, r in self.roster.active().items()}
        else:
            net = self.boot['net']
            members = {e['name']: {'ip': e['ip'], 'pubkey': e['pub'], 'hints': [a[0] for a in e['addrs']]}
                       for e in self.boot['entries']}
            members[self.boot['name']] = {'ip': self.boot['ip'], 'pubkey': self.pub}
        me = next((n for n, m in members.items() if m['pubkey'] == self.pub), None)
        if not me:
            log('this machine is not (or no longer) a member of the network')
            sys.exit(0 if MAC else NOT_MEMBER)      # tells systemd / launchd not to try again
        return {'exclude': list(OVERLAYS), **self.local, 'subnet': net['subnet'], 'port': net['port'],
                'members': members}, me

    def configure(self):
        """(Re)build the peer list; keeps running connections of unchanged members."""
        self.cfg, self.me = self.make_cfg()
        members = self.cfg['members']
        m = members[self.me]
        self.ip, self.hints, self.port = m['ip'], m.get('hints', []), self.cfg['port']
        self.dev = self.dev if self.created else self.cfg.get('interface', 'mesh0')
        self.net = ipaddress.ip_network(self.cfg['subnet'])
        self.exclude = [ipaddress.ip_network(x) for x in self.cfg.get('exclude', [])] + [self.net]
        # shared state, one record per member:
        #   eps  {"ip port": time somebody last received authenticated traffic from there}
        #   info self-reported data, newest wins
        for n in members:
            self.state.setdefault(n, {'eps': {}, 'info': {'t': 0}})
        for n, p in list(self.peers.items()):
            x = members.get(n)
            if not x or n == self.me or (x.get('pubkey'), x['ip'], x.get('agent', True)) != (p.pub, p.ip, p.agent):
                del self.peers[n]
                self.state[n] = {'eps': {}, 'info': {'t': 0}}
                if self.created:
                    run(self.wg, 'set', self.dev, 'peer', p.pub, 'remove', check=False)
                    log(f'{n}: removed')
        self.state = {n: x for n, x in self.state.items() if n in members}
        for n, x in members.items():
            if n == self.me or not x.get('pubkey'):
                continue
            if n in self.peers:
                self.peers[n].hints = x.get('hints', [])
                continue
            p = self.peers[n] = Peer(n, x)
            p.passive = bool(self.roster) and not p.agent
            seed = read_json(f'{self.dir}/seed.json', {}).get(p.pub)
            if seed:
                self.state[n]['info'] = {'t': 1, 'local': seed}
            for j in self.joins.values():        # we know where the newcomer just called from
                if j['pub'] == p.pub:
                    self.state[n]['eps'][f"{j['ep'][0]} {j['ep'][1]}"] = j['t']
                    self.state[n]['info'] = {'t': 1, 'local': j['local']}
            if self.created:
                self.wg_add(p)
                log(f'{n}: new member {p.ip}')
        self.by_ip = {p.ip: p for p in self.peers.values()}
        self.t_resolve = self.t_save = self.t_gossip = 0      # tell everybody now
        if self.created:
            self.set_forwarding()

    def guard(self, on):
        """Whatever the firewall says: packets that come out of the mesh may only go back into it,
        never on to another network of this machine. No NAT anywhere."""
        t = str(self.port)            # number of the routing table
        rule = ['iif', self.dev, 'lookup', t]
        while not subprocess.run(['ip', 'rule', 'del', *rule], capture_output=True).returncode:
            pass
        run('ip', 'route', 'flush', 'table', t, check=False)
        if on:
            run('ip', 'route', 'add', 'unreachable', 'default', 'table', t)
            run('ip', 'route', 'add', str(self.net), 'dev', self.dev, 'table', t)
            run('ip', 'rule', 'add', *rule, 'pref', '100')

    def set_forwarding(self):
        """Every Linux member can relay between two others."""
        self.fwd = False
        if self.cfg['members'][self.me].get('relay') and not MAC:
            try:
                self.guard(True)
                run('sysctl', '-qw', f'net.ipv4.conf.{self.dev}.forwarding=1')
                self.fwd = not forward_blocked(self.dev)
            except RuntimeError as e:
                log('cannot relay:', e)
                run('sysctl', '-qw', f'net.ipv4.conf.{self.dev}.forwarding=0', check=False)
        self.t_fwd = time.time() + 60

    def check_forwarding(self, now):
        if now > self.t_fwd and self.cfg['members'][self.me].get('relay') and not MAC:
            self.t_fwd, ok = now + 60, not forward_blocked(self.dev)
            if ok != self.fwd:
                log('firewall: relaying is ' + ('possible' if ok else 'blocked'))
                self.fwd = ok

    def update_roster(self, data):
        with edit_roster(self.dir, self.roster.netid) as r:
            r.merge(self.roster.dump())
            r.merge(data)
        if r.hash() != self.roster.hash():
            self.roster = r
            if self.boot:
                self.boot = None
                os.unlink(f'{self.dir}/boot.json')
            self.configure()

    def watch_files(self, now):
        """Changes made by the command line: roster.json and invites.json."""
        for name in ('roster.json', 'invites.json'):
            try:
                t = os.stat(f'{self.dir}/{name}').st_mtime_ns
            except OSError:
                continue
            if self.mtimes.get(name) != t:
                self.mtimes[name] = t
                data = read_json(f'{self.dir}/{name}', {})
                self.update_roster(data) if name == 'roster.json' else self.merge_invites(data)
        self.inv = {i: x for i, x in self.inv.items() if now < x['expires'] + 120}
        self.joins = {k: j for k, j in self.joins.items() if j['id'] in self.inv}

    # ---- own address as seen from outside --------------------------------
    def find_mapping(self, now):
        """While stun.json asks for it: learn the public address of both our UDP ports, and keep it alive."""
        want = read_json(f'{self.dir}/stun.json') or {}
        if now > want.get('until', 0) or now < self.t_stun:
            return
        self.t_stun, servers = now + 15, [tuple(x) for x in want['servers']]
        for srv in servers:
            tid = os.urandom(12)
            self.tids[tid] = srv
            self.send(self.p6 if ':' in srv[0] else self.p4, stun_request(tid), srv)
        # WireGuard owns its port. If a connected member already told us how it sees us, fine;
        # otherwise borrow the port for a moment. Connections survive that.
        seen = {}
        for k, t in self.state[self.me]['eps'].items():
            ip, port = k.split()
            if now - t < 4 * HEARTBEAT and is_global(ip):
                seen['w6' if ':' in ip else 'w4'] = [ip, int(port)]
        self.mapped.update(seen)
        natted = [k for k in ('w4', 'w6') if k not in seen and (
            k not in self.mapped or self.mapped[k][0] not in self.locals)]
        servers = [x for x in servers if ('w6' if ':' in x[0] else 'w4') in natted]
        if servers:
            run(self.wg, 'set', self.dev, 'listen-port', '0')
            socks = {}
            try:
                socks, tids, end = port_sockets(self.port), {}, time.time() + .8
                for v in (4, 6):
                    srv = next((x for x in servers if (':' in x[0]) == (v == 6)), None)
                    if srv and source_for(srv[0]):
                        tids[os.urandom(12)] = v
                        self.send(socks[v], stun_request([*tids][-1]), srv)
                while tids and time.time() < end:
                    for s in select.select(list(socks.values()), [], [], max(0, end - time.time()))[0]:
                        r = stun_answer(s.recv(2048))
                        if r and tids.pop(r[0], None):
                            self.mapped['w6' if ':' in r[1] else 'w4'] = [r[1], r[2]]
            except OSError as e:
                log('stun:', e)
            finally:
                for s in socks.values():
                    s.close()
                run(self.wg, 'set', self.dev, 'listen-port', str(self.port))
        self.mapped['t'], self.t_save = now, now + .5      # leave time for the other answers

    def on_stun(self, r):
        srv = self.tids.pop(r[0], None)
        if srv:
            k = 'j6' if ':' in r[1] else 'j4'
            self.ports.setdefault(k, {})[srv] = r[2]
            self.mapped[k] = [r[1], r[2]]
            self.mapped['symmetric'] = len(set(self.ports.get('j4', {}).values())) > 1

    def punch(self):
        for x in self.inv.values():
            if not x['closed']:
                for ip, port in x['punch']:
                    self.send(self.p6 if ':' in ip else self.p4, PUNCH, (ip, port))

    def check_inbound(self, now):
        """Knock on every member from a fresh port: only a machine open to strangers hears it."""
        for p in self.peers.values():
            if p.up and p.token and now > p.t_knock:
                p.t_knock = now + 600
                eps = [k.split()[0] for k in self.state[p.name]['eps']]
                for ip in {x for x in self.addresses(p)[1] + eps if is_global(x)}:
                    with socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET, socket.SOCK_DGRAM) as s:
                        self.send(s, self.seal(p.token, {'u': self.me, 't': now}), (ip, self.port + 1))

    # ---- joining ---------------------------------------------------------
    def merge_invites(self, other):
        for i, x in other.items():
            mine = self.inv.setdefault(i, {'secret': x['secret'], 'expires': float(x['expires']), 'closed': '', 'denied': [], 'punch': []})
            mine['closed'] = max(mine['closed'], str(x.get('closed', '')))
            mine['denied'] = sorted({*mine['denied'], *x.get('denied', [])})
            mine['punch'] = [e for e in x.get('punch', []) if valid_ep(e)][:4] or mine['punch']

    def merge_joins(self, other):
        new = False
        for k, j in other.items():
            if j['id'] in self.inv and valid_ep(j['ep']) and WGKEY.fullmatch(j['pub']) and (
                    k in self.joins or len(self.joins) < 50) and j['t'] > self.joins.get(k, {'t': 0})['t']:
                new |= k not in self.joins
                self.joins[k] = j
        if new:
            self.save('joins.json', self.joins)

    def on_join(self, s, data, src):
        inv = self.inv.get(data[3:11].hex())
        m = inv and join_open(bytes.fromhex(inv['secret']), data)
        if not m or m.get('k') != 'req' or not WGKEY.fullmatch(m['pub']) or not NAME.fullmatch(m['name']):
            return
        now, rec = time.time(), self.roster.by_pub(m['pub'])
        ans = {'t': m['t'], 'pub': m['pub'], 'from': self.me, 'you': [src[0], src[1]]}
        if rec:
            ans.update(k='ok', name=rec['name'], ip=rec['ip'])
        elif now > inv['expires']:
            ans['k'] = 'expired'
        elif inv['closed'] not in ('', m['pub']) or m['pub'] in inv['denied']:
            ans['k'] = 'no'
        elif inv['closed']:        # accepted, but the new member list has not arrived here yet
            ans['k'] = 'wait'
        else:
            ans['k'] = 'wait'
            self.merge_joins({data[3:11].hex() + m['pub']: {
                'id': data[3:11].hex(), 'pub': m['pub'], 'name': m['name'], 'ssh': str(m.get('ssh', '')),
                'os': str(m.get('os', ''))[:20], 'local': [str(x) for x in m.get('local', [])][:8],
                'ep': [src[0].replace('::ffff:', ''), src[1]], 'at': self.me, 't': now}})
        self.send(s, join_packet(bytes.fromhex(inv['secret']), ans), src)

    # ---- interface -------------------------------------------------------
    def create(self):
        key = f'{self.dir}/private.key'
        if MAC:   # untested so far
            f = f'{self.dir}/tun.name'
            env = dict(os.environ, WG_TUN_NAME_FILE=f)
            subprocess.run([find_tool('wireguard-go') or sys.exit('wireguard-go not found'), 'utun'], env=env, check=True)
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
            self.set_forwarding()
        self.created = True
        for p in self.peers.values():
            self.wg_add(p)

    def destroy(self):
        if MAC:
            try: os.unlink(f'/var/run/wireguard/{self.dev}.sock')
            except OSError: pass
        else:
            self.guard(False)
            run('ip', 'link', 'del', self.dev, check=False)

    def allowed(self, p):
        """Virtual addresses whose traffic goes to and may come from this peer"""
        return ','.join(([] if p.relay else [p.ip + '/32'])
                        + [x.ip + '/32' for x in self.peers.values() if x.relay == p.name])

    def wg_add(self, p, ep=None):
        run(self.wg, 'set', self.dev, 'peer', p.pub, 'persistent-keepalive', '0' if p.passive else '15',
            'allowed-ips', self.allowed(p), *(['endpoint', fmt(ep)] if ep else []))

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
        if loc != self.sources or now - self.t_ifs > 15:
            self.sources, self.t_ifs = loc, now
            self.ifs = [i for i in own_addresses()[0] if not self.excluded(i)]
        loc = sorted({*loc, *self.ifs})
        if loc != self.locals:
            if self.locals:
                log('local addresses changed:', *loc)
                self.changed = now
            self.locals = loc
        self.state[self.me]['info'] = {
            't': now, 'local': loc, 'os': platform.system(), 'load': round(os.getloadavg()[0], 2),
            'up': [p.name for p in self.peers.values() if p.up],
            'inbound': {n: ip for n, (t, ip) in self.inbound.items() if now - t < 1500},
            'fwd': self.fwd, 'bad': {p.name: p.bad for p in self.peers.values() if p.bad},
            'dev': {p.name: p.last_rx for p in self.peers.values() if p.passive and now - p.last_rx < DOWN_PLAIN}}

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
            if not valid_ep((ip, 1)) or self.excluded(ip) or ip in self.locals:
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

    def info(self, p):
        return self.state[p.name]['info']

    def holders(self, p, now):
        """Other members a phone is connected to -> when they last heard it"""
        return {r.name: self.info(r)['dev'][p.name] for r in self.peers.values() if r.agent and (r.up or r.relay)
                and now - self.info(r)['t'] < DOWN and p.name in self.info(r).get('dev', {})}

    def pick_relay(self, p, now):
        """No relay is configured: any member that both ends reach will do. Both ends know the
        same facts, so both pick the same one."""
        if p.up:
            return None
        if p.passive:
            h = self.holders(p, now)
            r = self.peers[max(h, key=h.get)] if h else None
            return r and (r.name if r.up else r.relay)
        if not p.agent:
            return None
        theirs = self.info(p).get('bad', {}).get(self.me, {})
        ok = [r for r in self.peers.values() if r.up and self.cfg['members'][r.name].get('relay')
              and self.info(r).get('fwd') and p.name in self.info(r).get('up', []) and now - self.info(r)['t'] < DOWN]
        # never failed first, then the one whose failure is longest ago
        return min(ok, key=lambda r: (max(p.bad.get(r.name, 0), theirs.get(r.name, 0)),
                                      ipaddress.ip_address(r.ip))).name if ok else None

    def maintain(self, p, now):
        limit = DOWN if p.agent else DOWN_PLAIN
        moved = self.changed > p.last_rx and now - self.changed > 4
        up = now - p.last_rx < limit and not moved
        if p.passive and up:      # a phone sends something every 25 s: has it gone to another member?
            up = max(self.holders(p, now).values(), default=0) < p.last_rx + 30
        if up != p.up:
            p.up, p.t_knock = up, now + 2
            self.t_save = 0       # tell the command line right away
            log(f'{p.name}: ' + (f'UP via {fmt(p.ep)}' if up else 'down'))
        if p.passive:
            return self.route(p, now)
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
        self.route(p, now)

    def route(self, p, now):
        relay = self.pick_relay(p, now)
        if relay != p.relay:
            log(f'{p.name}: ' + (f'relayed by {relay}' if relay else 'relay off'))
            p.relay, p.relay_t, p.relay_rx, self.t_save = relay, now, 0, 0
            for r in self.peers.values():
                self.wg_add(r)
        elif relay and p.agent and now - max(p.relay_t, p.relay_rx) > RELAY_DEAD:
            log(f'{p.name}: nothing comes through {relay}')
            p.bad[relay] = p.relay_t = now
            self.t_gossip = 0         # the other end has to know, to pick the same next one

    # ---- messages --------------------------------------------------------
    def gossip(self):
        msg = {'state': self.state, 'token': self.token}
        if self.roster:
            msg.update(rh=self.roster.hash(), inv=self.inv, joins=self.joins)
        msg = json.dumps(msg).encode()
        for p in self.peers.values():
            if p.agent and not p.relay:
                self.send(self.gs, msg, (p.ip, self.port + 2))
            elif p.agent:             # does it come through the relay?
                self.send(self.gs, b'via', (p.ip, self.port + 2))
            elif not p.passive:       # any packet makes WireGuard talk to a silent phone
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
        if not p or not data:
            return
        if p.relay:
            p.relay_rx = time.time()
            p.bad.pop(p.relay, None)
        if p.relay or data == b'via':
            return
        msg = json.loads(data)
        if self.roster and 'roster' in msg:
            self.update_roster(msg['roster'])
            if self.roster.dump() != msg['roster']:
                self.send_roster(p)
            return
        p.token = str(msg['token'])
        self.merge(msg['state'])
        if self.roster and 'rh' in msg:
            self.merge_invites(msg['inv'])
            self.merge_joins(msg['joins'])
            if msg['rh'] != self.roster.hash():
                self.send_roster(p)

    def send_roster(self, p):
        if time.time() - p.sent_roster > 2:
            p.sent_roster = time.time()
            self.send(self.gs, json.dumps({'roster': self.roster.dump()}).encode(), (p.ip, self.port + 2))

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
        data, src = s.recvfrom(4096)
        if self.roster and data[:3] == JOIN:
            return self.on_join(s, data, src)
        r = stun_answer(data)
        if r:
            return self.on_stun(r)
        if data == PUNCH:
            return
        if not hmac.compare_digest(hmac.new(self.token.encode(), data[32:], hashlib.sha256).digest(), data[:32]):
            return
        m, now = json.loads(data[32:]), time.time()
        ip, sport = src[0], src[1]
        p = self.peers.get(m.get('q') or m.get('r') or m.get('u'))
        if not p or not p.token:
            return
        if 'u' in m:
            if abs(now - m['t']) < 60 and p.name not in self.inbound:
                self.t_save = 0
            self.inbound[p.name] = (now, ip)
        elif 'q' in m:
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
        write_file(f'{self.dir}/{name}', json.dumps(obj, indent=1), 0o600 if name == 'joins.json' else 0o644)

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
        write_file(f'{self.dir}/pid', str(os.getpid()), 0o644)
        t_tick = t_probe = 0
        while True:
            now = time.time()
            if now >= t_tick:
                t_tick = now + .5
                if self.roster:
                    self.watch_files(now)
                    self.find_mapping(now)
                if now - self.t_resolve > 300:
                    self.t_resolve = now
                    self.resolve()
                before = self.changed
                self.check_forwarding(now)
                self.read_wg(now)
                self.update_self(now)
                for p in self.peers.values():
                    self.decide(p, now)
                    self.maintain(p, now)
                if now >= self.t_gossip or self.changed != before:
                    self.t_gossip = now + HEARTBEAT
                    self.gossip()
                if now >= t_probe:
                    t_probe = now + PROBE
                    self.probe(now)
                    self.punch()
                    self.check_inbound(now)
                if now >= self.t_save:
                    self.t_save = now + 5
                    self.save('state.json', self.state)
                    self.save('status.json', {'me': self.me, 'ip': self.ip, 't': now, 'local': self.locals, 'mapped': self.mapped,
                                              'info': self.state[self.me]['info'], 'peers': {
                        p.name: {'ip': p.ip, 'up': p.up, 'relay': p.relay, 'through': p.passive or now - p.relay_rx < RELAY_DEAD, 'ep': fmt(p.ep) if p.ep else None,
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
    print(run(wg, 'pubkey', stdin=read_text(key)).strip())


def self_cmd():
    """Command line that starts this program again"""
    if getattr(sys, 'frozen', False):         # Linux single file (PyInstaller)
        return [sys.executable]
    if os.environ.get('SCIE'):                # macOS single file
        return [os.environ['SCIE']]
    return [sys.executable, *(['-I'] if sys.flags.isolated else []), os.path.abspath(__file__)]


def become_root():
    """Continue as root: asks for the password if needed"""
    if os.geteuid():
        tools = [f'MESHLAN_TOOLS={bundled()}'] if os.environ.get('MESHLAN_TOOLS') and not os.environ.get('SCIE') else []
        if subprocess.run(['sudo', '-n', 'true'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode:
            print('需要管理员权限。', file=sys.stderr, flush=True)
        os.execvp('sudo', ['sudo', *(['env', *tools] if tools else []), *self_cmd(), *sys.argv[1:]])


def agent_lock(d):
    """Lock held by the running agent; None if somebody else holds it."""
    import fcntl
    f = open(f'{d}/running', 'w')
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return f
    except OSError:
        f.close()
        return None


def agent_running(d):
    f = agent_lock(d)
    if f:
        f.close()
    return not f


CONFIG = '/etc/meshlan'
APP = '/opt/meshlan'
LABEL = 'io.github.hengne.meshlan'
UNIT = f'/Library/LaunchDaemons/{LABEL}.plist' if MAC else '/etc/systemd/system/meshlan.service'
SYSTEMD = """\
[Unit]
Description=meshlan virtual LAN
After=network.target
StartLimitIntervalSec=0
# nothing to do before this machine has founded or joined a network
ConditionPathExists=|/etc/meshlan/roster.json
ConditionPathExists=|/etc/meshlan/boot.json
ConditionPathExists=|/etc/meshlan/network.json

[Service]
ExecStart={cmd} up
Restart=always
RestartSec=3
# removed from the network
RestartPreventExitStatus={not_member}

[Install]
WantedBy=multi-user.target
"""
LAUNCHD = """\
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>{label}</string>
<key>ProgramArguments</key><array>{args}<string>up</string></array>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
<key>StandardOutPath</key><string>/var/log/meshlan.log</string>
<key>StandardErrorPath</key><string>/var/log/meshlan.log</string>
</dict></plist>
"""


def configured(d):
    return any(os.path.exists(f'{d}/{f}') for f in ('roster.json', 'boot.json', 'network.json'))


def has_service(d):
    """Is the agent for this folder run by systemd / launchd?"""
    return d == CONFIG and os.path.exists(UNIT)


def service(action):
    """start | stop (until the next boot) | enable (at every boot; starts it if configured) | remove"""
    job = f'system/{LABEL}'
    todo = {'start': [['launchctl', 'bootstrap', 'system', UNIT], ['launchctl', 'kickstart', job]],
            'stop': [['launchctl', 'kill', 'SIGTERM', job]],
            'enable': [['launchctl', 'bootout', job], ['launchctl', 'enable', job], ['launchctl', 'bootstrap', 'system', UNIT]],
            'remove': [['launchctl', 'bootout', job]]} if MAC else {
            'start': [['systemctl', 'start', 'meshlan']], 'stop': [['systemctl', 'stop', 'meshlan']],
            'enable': [['systemctl', 'daemon-reload'], ['systemctl', 'enable', 'meshlan']],
            'remove': [['systemctl', 'disable', '--now', 'meshlan']]}
    for cmd in todo[action]:
        r = subprocess.run(cmd, capture_output=True, text=True)
    if action == 'remove':
        with contextlib.suppress(FileNotFoundError):
            os.unlink(UNIT)
        if not MAC:
            run('systemctl', 'daemon-reload', check=False)
    elif r.returncode and not (MAC and action == 'stop'):
        sys.exit(f"{' '.join(r.args)}: {r.stderr.strip()}")


def service_text(cmd):
    if MAC:
        return LAUNCHD.format(label=LABEL, args=''.join(f'<string>{x}</string>' for x in cmd))
    return SYSTEMD.format(cmd=' '.join(cmd), not_member=NOT_MEMBER)


def start_agent(d):
    if agent_running(d):
        return
    if os.geteuid():
        sys.exit('启动需要管理员权限，请运行：sudo ' + shlex.join([*self_cmd(), '--dir', d, 'up', '--background']))
    t0, p, logs = time.time(), None, f'{d}/log'
    if has_service(d):
        service('start')
        logs = '/var/log/meshlan.log' if MAC else 'journalctl -u meshlan'
    else:
        with open(logs, 'a') as out:
            p = subprocess.Popen([*self_cmd(), '--dir', d, 'up'], stdin=subprocess.DEVNULL, stdout=out, stderr=out,
                                 start_new_session=True, env={**os.environ, 'PYINSTALLER_RESET_ENVIRONMENT': '1'})
    while time.time() - t0 < 20:
        if p and p.poll() is not None:
            sys.exit(f'启动失败，日志 {logs} 的最后几行：\n' + '\n'.join(read_text(logs).splitlines()[-5:]))
        if (read_json(f'{d}/status.json') or {}).get('t', 0) > t0:
            return
        time.sleep(.2)
    sys.exit(f'程序没有按时启动，请看日志：{logs}')


def cmd_up(a):
    """Start the system service; without one, run the agent in this terminal (needs root)."""
    if not configured(a.dir):
        print('这台机器还没有加入网络。', flush=True)
        return
    if a.background or has_service(a.dir) and sys.stdin and sys.stdin.isatty():
        return start_agent(a.dir)
    lock = agent_lock(a.dir)
    if not lock:
        sys.exit('already running')
    ag = Agent(a.dir)
    try:
        ag.create()
        log(f'{ag.me} {ag.ip} on {ag.dev}, UDP {ag.port}')
        ag.loop()
    except KeyboardInterrupt:
        pass
    finally:
        ag.destroy()


def cmd_down(a):
    """Stop the agent on this machine (the system service starts it again at the next boot)."""
    if has_service(a.dir):
        service('stop')
    if agent_running(a.dir):
        os.kill(int(read_text(f'{a.dir}/pid')), signal.SIGTERM)
        for _ in range(50):
            if not agent_running(a.dir):
                return
            time.sleep(.1)
        sys.exit('still running')


def cmd_status(a):
    """Members and how they are connected."""
    s = json.loads(read_text(f'{a.dir}/status.json'))
    age = time.time() - s['t']
    print(f"{s['me']} {s['ip']}" + (f'   (agent not running? status is {age:.0f}s old)' if age > 15 else ''))
    for n, p in s['peers'].items():
        how = (f"direct {p['ep']}" if p['up'] else 'offline' if not p['relay'] else f"relayed by {p['relay']}"
               if p['through'] else f"offline (trying {p['relay']})")
        paths = ' '.join(f'{i}={r}ms' for i, r in sorted(p['paths'].items(), key=lambda x: x[1]))
        print(f"  {n:16}{p['ip']:15}{how:48}{paths}")
    if os.path.exists(f'{a.dir}/roster.json'):
        if inbound_text(a.dir):
            print('能被主动连入：' + inbound_text(a.dir))
        infos = {s['me']: s['info'], **{n: p['info'] for n, p in s['peers'].items() if p['up'] or p['relay']}}
        can = [n for n, i in infos.items() if i.get('fwd')]
        no = [f"{n}（{'防火墙不允许' if i['os'] == 'Linux' else i['os']}）" for n, i in infos.items() if 'os' in i and not i.get('fwd')]
        print('能替别人中转：' + ('、'.join(can) or '无') + ('；不能：' + '、'.join(no) if no else ''))
        if s['info']['os'] == 'Linux' and not s['info']['fwd']:
            print('放行本机的命令见：meshlan firewall')


def cmd_refresh(a):
    """Look at the network again now, after switching networks."""
    os.kill(int(read_text(f'{a.dir}/pid')), signal.SIGUSR1)


def cmd_export(a):
    """Config for a device running only the official WireGuard app (phone, Windows)."""
    cfg, wg = json.loads(read_text(f'{a.dir}/network.json')), find_wg()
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


# ---- wizard commands -------------------------------------------------------
def identity(d):
    """This machine's keys, created on first use: (WireGuard public key, signing public key)"""
    os.makedirs(d, mode=0o700, exist_ok=True)
    wg = find_wg()
    if not shutil.which('ssh-keygen'):
        sys.exit('找不到 ssh-keygen，请先安装 OpenSSH')
    if not os.path.exists(f'{d}/private.key'):
        write_file(f'{d}/private.key', run(wg, 'genkey'))
    if not os.path.exists(f'{d}/admin.key'):
        run('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', '', '-f', f'{d}/admin.key')
    return (run(wg, 'pubkey', stdin=read_text(f'{d}/private.key')).strip(),
            ' '.join(read_text(f'{d}/admin.key.pub').split()[:2]))


def host_name():
    n = re.sub(r'[^A-Za-z0-9_-]', '-', platform.node().split('.')[0])[:28].strip('-')
    return n if NAME.fullmatch(n) else 'node'


def not_configured(d):
    if any(os.path.exists(f'{d}/{f}') for f in ('roster.json', 'boot.json', 'network.json')):
        sys.exit(f'这台机器已经有网络配置（{d}）。要重新加入或换一个网络，先在这台机器上运行：meshlan leave')


def my_roster(d, admin=True):
    """(roster, own signing key); exits if this machine may not do that"""
    r = Roster(data=read_json(f'{d}/roster.json'))
    if not r.epochs:
        sys.exit('这台机器还没有加入网络。先运行 create 或 join。')
    pub = identity(d)[1]
    if admin and pub not in r.admins.values():
        sys.exit('只有管理员机器可以做这件事。管理员：' + '、'.join(r.admins))
    return r, pub


def wait_up(d, pub_or_any, seconds):
    """Name of the member (public key given, or any) once it is connected, else None"""
    end = time.time() + seconds
    while time.time() < end:
        st, r = read_json(f'{d}/status.json') or {}, read_json(f'{d}/roster.json') or {}
        if time.time() - st.get('t', 0) < 15:
            for n, p in st.get('peers', {}).items():
                if p['up'] and (pub_or_any is None or r.get('members', {}).get(n, {}).get('pub') == pub_or_any):
                    return n, p
        time.sleep(.3)
    return None


def add_member(d, me, name, pub, ssh, system, agent=True, **extra):
    """Sign a record for a new member; returns its record"""
    with edit_roster(d) as r:
        base, i = name, 2
        while name in r.members and not r.members[name].get('removed'):
            name, i = f'{base[:28]}-{i}', i + 1
        ip = r.members[name]['ip'] if name in r.members else r.free_ip()     # back again: same address
        r.put(f'{d}/admin.key', me, name, pub=pub, ip=ip, agent=agent, removed=False, hints=[],
              ssh=ssh if SSHKEY.fullmatch(ssh) else '', relay=system == 'Linux', **extra)
        return r.members[name]


def cmd_create(a):
    """Found a new network with this machine as first member and admin."""
    not_configured(a.dir)
    net = ipaddress.ip_network(a.subnet)
    for dev, ip, n in interfaces():
        if ':' not in ip and net.overlaps(ipaddress.ip_network(f'{ip}/{n}', strict=False)):
            sys.exit(f'网段 {net} 与本机网卡 {dev} ({ip}/{n}) 冲突，请用 --subnet 换一个。')
    wgpub, pub = identity(a.dir)
    name = a.name or host_name()
    if not NAME.fullmatch(name):
        sys.exit('机器名只能用字母、数字和 . _ -')
    e = {'n': 0, 'net': {'subnet': str(net), 'port': a.port}, 'admins': {name: pub}, 'by': pub, 'salt': os.urandom(8).hex()}
    e['sig'] = sign(f'{a.dir}/admin.key', 'epoch', '', e)
    with edit_roster(a.dir) as r:
        r.merge({'epochs': [e]})
    rec = add_member(a.dir, pub, name, wgpub, pub, platform.system())
    start_agent(a.dir)
    print(f'网络已建立。本机：{name}，虚拟 IP {rec["ip"]}，是第一台机器，也是管理员。')


def reach_addrs(local, port, mapped=()):
    """Addresses for an invitation: public IPv4, private IPv4, public IPv6"""
    def rank(x):
        ip = ipaddress.ip_address(x[0])
        return (ip.version == 6) + (ip.is_private and ip.version == 4) * .5 + (ip.is_private and ip.version == 6) * 9
    out = {ip: (ip, port, port + 1) for ip in local}
    out.update({x[0]: tuple(x) for x in mapped})
    return [x for x in sorted(out.values(), key=rank) if rank(x) < 9][:5]


def ask_mapping(d, until):
    """Let the agent find out our address behind NAT; empty if there is no NAT."""
    st = read_json(f'{d}/status.json')
    if any(is_global(ip) and ':' not in ip for ip in st['local']):
        return {}
    print('本机在路由器（NAT）后面，正在向公共 STUN 服务器询问自己的公网地址……', flush=True)
    t0 = time.time()
    write_file(f'{d}/stun.json', json.dumps({'servers': stun_servers(), 'until': until}))
    while time.time() < t0 + 6:
        m = (read_json(f'{d}/status.json') or {}).get('mapped', {})
        if m.get('t', 0) > t0 - 15 and {'w4', 'j4'} <= set(m):
            break
        time.sleep(.2)
    if m.get('symmetric'):
        print('注意：这里是“对称 NAT”，别人很难直接连进来。最好换一台机器发邀请。', flush=True)
    return m


def make_invite(d, r, stun=True):
    secret, expires, port, members = os.urandom(16), time.time() + INVITE_TTL, r.net['port'], r.active()
    m = ask_mapping(d, expires) if stun else {}
    mine = [(m[w][0], m[w][1], m[j][1] if j in m else port + 1) for w, j in (('w4', 'j4'), ('w6', 'j6')) if w in m]
    st, state = read_json(f'{d}/status.json'), read_json(f'{d}/state.json') or {}
    entries = [(st['me'], reach_addrs(st['local'], port, mine))]
    # machines known to be open to strangers first
    others = sorted((n for n, p in st['peers'].items() if p['up'] and n in members),
                    key=lambda n: not st['peers'][n]['info'].get('inbound'))[:2]
    for n in others:
        eps = [k.split() for k in state.get(n, {}).get('eps', {})]
        entries.append((n, reach_addrs(st['peers'][n]['info'].get('local', []), port,
                                       [(ip, int(w), port + 1) for ip, w in eps if is_global(ip)])))
    code = make_code(r.netid, secret, expires, r.net,
                     [(n, members[n]['ip'], members[n]['pub'], ad) for n, ad in entries if ad])
    inv = {k: x for k, x in read_json(f'{d}/invites.json', {}).items() if x['expires'] > time.time()}
    i = invite_id(secret).hex()
    inv[i] = {'secret': secret.hex(), 'expires': expires, 'closed': '', 'denied': [], 'punch': []}
    write_file(f'{d}/invites.json', json.dumps(inv))
    return i, code, expires


def change_invite(d, i, **kw):
    """closed: '' open, '-' ended, or the key of the machine that was accepted"""
    inv = read_json(f'{d}/invites.json', {})
    if kw.get('closed') == '-' and inv[i]['closed']:
        return
    inv[i].update(kw)
    write_file(f'{d}/invites.json', json.dumps(inv))


typed = bytearray()


def read_line(timeout):
    """A line typed by the user, or None. Own buffer: select() does not see lines Python has read ahead."""
    if b'\n' not in typed:
        if not select.select([0], [], [], timeout)[0]:
            return None
        data = os.read(0, 4096)
        if not data:              # stdin closed: just wait
            time.sleep(timeout)
        typed.extend(data)
    line, nl, rest = typed.partition(b'\n')
    if not nl:
        return None
    typed[:] = rest
    return line.decode(errors='replace').strip()


def cmd_invite(a):
    """Let another machine join (on an admin's machine)."""
    r, me = my_roster(a.dir)
    start_agent(a.dir)
    if a.ssh:
        return invite_ssh(a, r, me)
    i, code, expires = make_invite(a.dir, r, not a.no_stun)
    print(f'邀请码（{INVITE_TTL // 60} 分钟内有效，只能用一次，等于临时钥匙，不要发到群里）：\n\n{code}\n')
    if shutil.which('qrencode') and sys.stdout.isatty():
        print(run('qrencode', '-t', 'ansiutf8', code))
    print('在新机器上运行 meshlan join，粘贴上面这段。\n如果对方显示“回执码”，请在这里输入它，然后回车。等待对方……', flush=True)
    asked, current = set(), None
    try:
        while time.time() < expires:
            joins = [j for j in (read_json(f'{a.dir}/joins.json') or {}).values() if j['id'] == i and j['pub'] not in asked]
            if not current and joins:
                current = joins[0]
                asked.add(current['pub'])
                print(f"\n{current['name']}（{current['os']}）请求加入，来自 {fmt(current['ep'])}\n"
                      f"指纹 {fingerprint(current['pub'])}，请核对与对方屏幕上显示的一致。\n同意吗？[y/n] ", end='', flush=True)
            line = read_line(.5)
            if not line:
                continue
            ep = read_reply(line)
            if ep:
                punch = (read_json(f'{a.dir}/invites.json')[i]['punch'] + [ep])[-4:]
                change_invite(a.dir, i, punch=punch)
                print('收到回执码，正在打洞……', flush=True)
                continue
            if not current:
                print('这不是有效的回执码，请检查后重新输入。', flush=True)
                continue
            if line.lower() in ('y', 'yes'):
                rec = add_member(a.dir, me, current['name'], current['pub'], current['ssh'], current['os'])
                change_invite(a.dir, i, closed=rec['pub'])
                print(f"已同意：{rec['name']}，虚拟 IP {rec['ip']}。等待连接……", flush=True)
                return report_up(a.dir, rec)
            if line.lower() in ('n', 'no'):
                change_invite(a.dir, i, denied=[*asked])
                print('已拒绝。继续等待……', flush=True)
                current = None
        print('邀请码已过期。')
    finally:
        change_invite(a.dir, i, closed='-')
        with contextlib.suppress(FileNotFoundError):
            os.unlink(f'{a.dir}/stun.json')


def report_up(d, rec):
    up = wait_up(d, rec['pub'], 45)
    if not up:
        sys.exit(f"{rec['name']} 已是成员，但 45 秒内还没有连上。可以稍后运行 meshlan status 查看。")
    print(f"✓ {rec['name']} 已连上：{up[1]['ep']}，虚拟 IP {rec['ip']}", flush=True)
    report_inbound(d, 8)


def inbound_text(d):
    """Which members strangers can reach; the check runs from one member to the other"""
    st = read_json(f'{d}/status.json') or {}
    found = {st.get('me'): st.get('info', {}).get('inbound', {}), **{n: p['info'].get('inbound', {}) for n, p in st.get('peers', {}).items()}}
    return '；'.join(f"{n}（从 {'、'.join(x)} 验证）" for n, x in found.items() if x)


def firewall_hint(d):
    """The firewalld commands with which this machine could accept calls and relay. Only shown, never run."""
    port, dev = my_roster(d, admin=False)[0].net['port'], (read_json(f'{d}/local.json') or {}).get('interface', 'mesh0')
    if not shutil.which('firewall-cmd') or run('firewall-cmd', '--state', check=False).strip() != 'running':
        return
    zone = run('firewall-cmd', '--get-default-zone', check=False).strip()
    cmds = [] if f'{port}-{port + 1}/udp' in run('firewall-cmd', f'--zone={zone}', '--list-ports', check=False).split() else [
        f'--zone={zone} --add-port={port}-{port + 1}/udp']
    # An own zone, never the default one: zones forward between all their interfaces, so there
    # members could go through this machine into its other networks.
    own = run('firewall-cmd', f'--get-zone-of-interface={dev}', check=False).strip() in ('', 'no zone')
    if own:
        cmds += ['--new-zone=meshlan', '--zone=meshlan --add-forward', f'--zone=meshlan --add-interface={dev}']
    if cmds:
        print('可选：本机的防火墙（firewalld）会拦住主动连入' + ('，也不允许替其他成员中转' if own else '') + '。程序不会自己改防火墙；要放行的话，请运行：')
        for c in cmds:
            print(f'  sudo firewall-cmd --permanent {c}')
        print('  sudo firewall-cmd --reload')
    if own:
        print(f'这样只允许成员之间经 {dev} 中转，不能经本机进入其他网络。之后其他成员也不能通过虚拟 IP 访问本机的服务；\n'
              '需要 SSH 的话，在 --reload 之前再运行：sudo firewall-cmd --permanent --zone=meshlan --add-service=ssh')
    return bool(cmds)


def report_inbound(d, seconds):
    end = time.time() + seconds
    while time.time() < end and not inbound_text(d):
        time.sleep(.5)
    t = inbound_text(d)
    print('能被主动连入：' + t if t else
          '目前没有成员能被主动连入，都在防火墙或 NAT 后面。现有连接不受影响；但机器换到全新的网络后可能连不回来。')
    if not t:
        firewall_hint(d)


def cmd_firewall(a):
    """Show how to let this machine accept calls and relay. Changes nothing."""
    if not firewall_hint(a.dir):
        print('没有发现需要放行的 firewalld 规则。用其他防火墙的话，要放行的是：UDP 端口和端口+1，以及 mesh0 到 mesh0 的转发。')


def invite_ssh(a, r, me):
    """Set up another machine over ssh: no code needed, ssh already proves who it is."""
    # run ssh as the person who called sudo: root has other keys and another ssh config
    user = os.environ.get('SUDO_USER')
    ssh = (['sudo', '-u', user, '-H', '--'] if user and not os.geteuid() else []) + ['ssh', '-o', 'ConnectTimeout=15']

    def remote(script, stdin=None):
        p = subprocess.run([*ssh, a.ssh, script], input=stdin, capture_output=True)
        if p.returncode:
            sys.exit(f'{a.ssh}: {p.stderr.decode().strip()[-500:]}')
        return p.stdout.decode()
    print(f'检查 {a.ssh} ……', flush=True)
    info = dict(x.split('=', 1) for x in remote(r"""
        echo "sys=$(uname -sm)"
        for p in /usr/bin/python3 python3; do
          "$p" -c 'import sys; sys.exit(sys.version_info < (3, 8))' 2>/dev/null && { echo "py=$(command -v $p)"; break; }; done
        for t in wg ssh-keygen wireguard-go; do echo "$t=$(command -v $t || ls /opt/homebrew/bin/$t /usr/local/bin/$t 2>/dev/null | head -1)"; done
        sudo -n true 2>/dev/null && echo nopass=1
        echo "tmp=$(mktemp -d)" """).splitlines() if re.match(r'(sys|py|wg|ssh-keygen|wireguard-go|nopass|tmp)=', x))
    tmp, q, here = info['tmp'], shlex.quote, ' '.join(os.uname()[i] for i in (0, 4))
    try:
        mac = info['sys'].startswith('Darwin')
        wg = find_wg()
        copy_wg = not info['wg'] and info['sys'] == here
        if not info['wg'] and not copy_wg or mac and not info['wireguard-go']:
            sys.exit(f'{a.ssh} 缺少 WireGuard 工具，请先安装：' + ('brew install wireguard-go wireguard-tools' if mac else 'wireguard-tools'))
        frozen = getattr(sys, 'frozen', False)
        if frozen and info['sys'] != here or not frozen and not info.get('py'):
            sys.exit(f"{a.ssh} 是 {info['sys']}，不能直接复制本机的程序。请在那台机器上装好 meshlan，用邀请码加入。")
        if not info.get('nopass') and not sys.stdin.isatty():
            sys.exit(f'{a.ssh} 上的 sudo 需要密码，请在终端里运行这条命令。')
        remote(f'mkdir {tmp}/bin')
        with open(self_cmd()[-1], 'rb') as f:
            remote(f'cat > {tmp}/meshlan', f.read())
        if copy_wg:
            with open(wg, 'rb') as f:
                remote(f'cat > {tmp}/bin/wg', f.read())
        py = '' if frozen else info['py'] + ' '
        path = 'PATH="$PATH:/opt/homebrew/bin:/usr/local/bin"; export PATH'

        def as_root(script):
            remote(f'cat > {tmp}/run.sh', f'set -e\n{path}\n{script}\n'.encode())
            if subprocess.run([*ssh, *(['-t'] if sys.stdin.isatty() else []), a.ssh, f'sudo sh {tmp}/run.sh']).returncode:
                sys.exit(f'{a.ssh}: 安装没有完成')
        print(f'在 {a.ssh} 上安装到 {APP} ……', flush=True)
        as_root(f'chmod 755 {tmp}/meshlan {tmp}/bin/* 2>/dev/null || true\n{py}{tmp}/meshlan install --no-wizard\n'
                f'{py}{APP}/meshlan hello > {tmp}/hello.json')
        new = json.loads(remote(f'cat {tmp}/hello.json'))
        name = a.name or new['name']
        if not NAME.fullmatch(name):
            sys.exit('机器名只能用字母、数字和 . _ -')
        write_file(f'{a.dir}/seed.json', json.dumps({**(read_json(f'{a.dir}/seed.json') or {}), new['pub']: new['local']}))
        rec = add_member(a.dir, me, name, new['pub'], new['ssh'], new['os'])
        st = read_json(f'{a.dir}/status.json')
        state = read_json(f'{a.dir}/state.json') or {}
        state[st['me']] = {'eps': {}, 'info': {'t': 1, 'local': st['local']}}
        remote(f'cat > {tmp}/adopt.json', json.dumps({'roster': read_json(f'{a.dir}/roster.json'), 'state': state}).encode())
        as_root(f'{py}{APP}/meshlan adopt {tmp}/adopt.json')
    finally:
        remote(f'rm -rf {q(tmp)}')
    print(f"已加入：{rec['name']}，虚拟 IP {rec['ip']}。等待连接……", flush=True)
    report_up(a.dir, rec)


def cmd_device(a):
    """Add a phone or Windows machine that runs the official WireGuard app (on an admin's machine)."""
    r, me = my_roster(a.dir)
    start_agent(a.dir)
    if not NAME.fullmatch(a.name or ''):
        sys.exit('请给设备起个名字，只能用字母、数字和 . _ -')
    if a.name in r.active():
        sys.exit(f'已经有叫 {a.name} 的成员。要重新生成配置，请先运行 meshlan remove {a.name}')
    st, state = read_json(f'{a.dir}/status.json'), read_json(f'{a.dir}/state.json') or {}
    infos = {st['me']: {**st['info'], 'local': st['local']}, **{n: p['info'] for n, p in st['peers'].items() if p['up']}}
    if a.endpoint and not re.fullmatch(r'(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+):\d{1,5}', a.endpoint):
        sys.exit('--endpoint 的格式是 地址:端口')

    def address(n):
        eps = [k.split() for k, _ in sorted(state.get(n, {}).get('eps', {}).items(), key=lambda x: -x[1])]
        found = [(ip, r.net['port']) for ip in infos[n].get('local', [])] + [(ip, int(x)) for ip, x in eps]
        return next(iter(sorted((e for e in found if is_global(e[0])), key=lambda e: ':' in e[0])), None)
    # every member the device could connect to, best first; several give it spare configs
    can = [n for n, m in r.active().items() if n in infos and m['agent'] and a.via in (None, n)]
    can.sort(key=lambda n: (not infos[n].get('inbound'), not infos[n].get('fwd')))
    ways = [(n, fmt(address(n))) for n in can if address(n)]
    if a.endpoint and can:
        ways = [(can[0], a.endpoint)]
    open_ = [w for w in ways if infos[w[0]].get('inbound')]
    ways = (open_ or ways)[:4]
    if not ways:
        sys.exit('没有在线的成员知道自己的公网地址，设备连不进来。可以用 --via 成员 --endpoint 地址:端口 指定（例如路由器转发的端口）。')
    wg = find_wg()
    priv = run(wg, 'genkey').strip()
    rec = add_member(a.dir, me, a.name, run(wg, 'pubkey', stdin=priv).strip(), '', '', agent=False)
    print(f"已添加 {a.name}，虚拟 IP {rec['ip']}。" + '；'.join(
        f"{'备用配置' if i else '配置'}{i or ''}连到 {n}（{ep}）" for i, (n, ep) in enumerate(ways)), flush=True)
    if not open_ and not a.endpoint:
        print(f'注意：还没有验证过有成员能被主动连入。设备很可能连不上，除非先在防火墙或路由器上放行 UDP {r.net["port"]}。')
    for n, _ in ways:
        if not infos[n].get('fwd'):
            print(f'注意：{n} 目前不能中转，经它连入的设备只能访问 {n} 自己。')
    if len(ways) > 1:
        print('官方 WireGuard 不会自动切换：一条连不上时，在设备上换成另一条。同一时间只开一条。')
    qr = shutil.which('qrencode') and sys.stdout.isatty() and not a.out
    stem, ext = os.path.splitext(a.out or f'{a.name}.conf')
    for i, (n, ep) in enumerate(ways):
        conf = (f"[Interface]\nPrivateKey = {priv}\nAddress = {rec['ip']}/32\nMTU = 1280\n\n"
                f"[Peer]\nPublicKey = {r.members[n]['pub']}\nAllowedIPs = {r.net['subnet']}\n"
                f"Endpoint = {ep}\nPersistentKeepalive = 25\n")
        if qr:
            print(run('qrencode', '-t', 'ansiutf8', stdin=conf))
            input(f'（{i + 1}/{len(ways)}，连到 {n}）用手机上的 WireGuard 扫描。二维码里有私钥，扫完按回车清屏。')
            print('\033[2J\033[3J\033[H', end='')
            continue
        out = f"{stem}{f'-{i}' if i else ''}{ext}"
        write_file(out, conf)
        if os.environ.get('SUDO_UID') and not os.geteuid():
            os.chown(out, int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID']))
        print(f'配置已写入 {out}。把它导入官方 WireGuard，然后删除这个文件（里面有私钥）。')


def cmd_hello(a):
    """(used by invite --ssh) Print this machine's public keys and addresses."""
    not_configured(a.dir)
    pub, ssh = identity(a.dir)
    print(json.dumps({'name': host_name(), 'pub': pub, 'ssh': ssh, 'os': platform.system(), 'local': own_addresses()[0]}))


def cmd_adopt(a):
    """(used by invite --ssh) Take over the member list and start."""
    not_configured(a.dir)
    data = read_json(a.file)
    with edit_roster(a.dir) as r:
        r.merge(data['roster'])
        if not r.by_pub(identity(a.dir)[0]):
            sys.exit('this machine is not in the member list')
    write_file(f'{a.dir}/state.json', json.dumps(data['state']))
    start_agent(a.dir)


def cmd_join(a):
    """Join a network with an invitation code."""
    not_configured(a.dir)
    c = read_code(a.code or input('粘贴邀请码：\n'))
    if time.time() > c['expires']:
        sys.exit('邀请码已过期，请让对方重新生成。')
    if os.geteuid():
        sys.exit('加入网络需要管理员权限，请用 sudo 运行。')
    pub, ssh = identity(a.dir)
    name, port = a.name or host_name(), c['net']['port']
    if not NAME.fullmatch(name):
        sys.exit('机器名只能用字母、数字和 . _ -')
    # speak from the WireGuard port, so that the others learn the address WireGuard will have
    try:
        socks = port_sockets(port)
    except OSError as e:
        sys.exit(f'UDP 端口 {port} 不可用（{e.strerror}）。是否已有另一个 meshlan 在运行？')
    print(f'本机：{name}\n指纹 {fingerprint(pub)}（对方会看到同样的指纹）\n正在联系网络……', flush=True)
    req = {'k': 'req', 'name': name, 'pub': pub, 'ssh': ssh, 'os': platform.system(), 'local': own_addresses()[0]}
    t0, nxt, t_stun, ans = time.time(), 0, 0, {}
    tids, mapped, ports, shown = {}, {}, {}, None
    theirs = [ip for e in c['entries'] for ip, _, _ in e['addrs']]
    while ans.get('k') != 'ok':
        now = time.time()
        if now > c['expires']:
            sys.exit('邀请码已过期，没有加入。')
        if now >= nxt:
            nxt = now + 1
            pkt = join_packet(c['secret'], {**req, 't': now})
            for e in c['entries']:
                for ip, _, jport in e['addrs']:
                    Agent.send(socks[6 if ':' in ip else 4], pkt, (ip, jport))
            if not ans and now - t0 > 5 and now > t_stun and not a.no_stun:
                if not t_stun:
                    print('对方的防火墙挡住了直接连接。正在向公共 STUN 服务器询问本机的公网地址……', flush=True)
                t_stun = now + 15          # repeated, to keep the mapping alive
                for srv in stun_servers():
                    v = 6 if ':' in srv[0] else 4
                    for ip in theirs:         # a VPN may carry the traffic to them, but not to the STUN server
                        src = source_for(ip) if is_global(ip) and (':' in ip) == (v == 6) else None
                        if src and src != source_for(srv[0]) and valid_ep((src, port)):
                            mapped[v], ports[v] = (src, port), {'vpn': port}
                    tid = os.urandom(12)
                    tids[tid] = tuple(srv)
                    Agent.send(socks[6 if ':' in srv[0] else 4], stun_request(tid), tuple(srv))
                t_show = now + 1.5
            if not ans and t_stun and now > t_show and not shown:
                # the family the other side has too; IPv4 first, because its code is shorter
                ok = [v for v in (4, 6) if v in mapped and any(is_global(i) and (':' in i) == (v == 6) for i in theirs)]
                good = [v for v in ok if len(set(ports[v].values())) == 1] or ok
                if good:
                    shown = mapped[good[0]]
                    print(f'\n回执码：  {make_reply(*shown)}\n\n请在对方的邀请界面输入它，对方就会向这里打洞。', flush=True)
                    if len(set(ports[good[0]].values())) > 1:
                        print('注意：这里是“对称 NAT”，打洞多半不会成功，请换一台能被主动连入的成员来发邀请。', flush=True)
                elif now - t0 > 20:
                    shown = True
                    print('问不到本机的公网地址（可能不允许 UDP）。请换一台能直接连到的机器发邀请。', flush=True)
        for s in select.select(list(socks.values()), [], [], .3)[0]:
            try:
                data, src = s.recvfrom(4096)
                r = stun_answer(data)
                if r and r[0] in tids:
                    v, srv = 6 if ':' in r[1] else 4, tids.pop(r[0])
                    if 'vpn' not in ports.get(v, {}):
                        mapped[v] = (r[1], r[2])
                        ports.setdefault(v, {})[srv] = r[2]
                    continue
                m = join_open(c['secret'], data)
            except (OSError, ValueError):
                continue
            if not m or m.get('pub') != pub or m.get('k') not in ('ok', 'wait', 'no', 'expired') or now - m['t'] > 30:
                continue
            if m['k'] == 'no':
                sys.exit('对方拒绝了请求，或者邀请码已经用过。')
            if m['k'] == 'expired':
                sys.exit('邀请码已过期，请让对方重新生成。')
            if not ans:
                print('已联系上，等待对方同意……', flush=True)
            ans, ans_src = m, src
    for s in socks.values():
        s.close()
    # known so far: the entries of the code. The signed member list follows inside the tunnel
    # and has to match the network id of the code.
    state = {e['name']: {'eps': {f'{ip} {w}': 1 for ip, w, _ in e['addrs'] if ipaddress.ip_address(ip).is_global},
                         'info': {'t': 1, 'local': [x[0] for x in e['addrs']]}} for e in c['entries']}
    for e in c['entries']:
        for ip, w, _ in e['addrs']:
            if ip == ans_src[0]:
                state[e['name']]['eps'][f'{ip} {w}'] = time.time()
    write_file(f'{a.dir}/state.json', json.dumps(state))
    write_file(f'{a.dir}/boot.json', json.dumps({'netid': c['netid'], 'net': c['net'], 'entries': c['entries'],
                                                 'name': ans['name'], 'ip': ans['ip']}))
    print(f"对方已同意。本机：{ans['name']}，虚拟 IP {ans['ip']}。正在建立隧道……", flush=True)
    start_agent(a.dir)
    up = wait_up(a.dir, None, 45)
    if not up:
        sys.exit('隧道 45 秒内没有连通。程序会继续在后台尝试，可用 meshlan status 查看。')
    print(f'✓ 已连上 {up[0]}：{up[1]["ep"]}', flush=True)
    report_inbound(a.dir, 8)


def cmd_members(a):
    """List the members of the network."""
    r, _ = my_roster(a.dir, admin=False)
    print('网络', r.netid)
    for n, m in r.active().items():
        role = '管理员' if m.get('ssh') in r.admins.values() else ''
        print(f"  {n:20}{m['ip']:16}{fingerprint(m['pub'])}  {role}")


def cmd_remove(a):
    """Remove a member from the network (on an admin's machine)."""
    r, me = my_roster(a.dir)
    if a.name not in r.active():
        sys.exit(f'没有这个成员：{a.name}')
    if r.members[a.name].get('ssh') == me:
        sys.exit('不能移除本机。请在另一台管理员机器上操作。')
    with edit_roster(a.dir) as r:
        if a.name in r.admins:
            r.set_admins(f'{a.dir}/admin.key', me, {n: k for n, k in r.admins.items() if n != a.name})
        r.put(f'{a.dir}/admin.key', me, a.name, removed=True)
    print(f'已移除 {a.name}。在线的机器几秒内生效；离线的机器要等下次连上才会知道。')


def cmd_leave(a):
    """Forget the network on this machine, so that it can join again or found another one."""
    r, me = my_roster(a.dir, admin=False)
    if list(r.admins.values()) == [me] and len(r.active()) > 1:
        print('注意：本机是唯一的管理员。离开后，没有人能再邀请或移除成员。')
    if not a.yes and input('确定让本机离开网络吗？[y/N] ').strip().lower() not in ('y', 'yes'):
        return
    cmd_down(a)
    for f in ('roster.json', 'boot.json', 'state.json', 'status.json', 'invites.json', 'joins.json', 'seed.json'):
        with contextlib.suppress(FileNotFoundError):
            os.unlink(f'{a.dir}/{f}')
    print('本机已离开。请让管理员运行 meshlan remove 把它从名单里删掉。')


def cmd_admin(a):
    """Give a member the right to invite and remove, or take it away."""
    r, me = my_roster(a.dir)
    m = r.active().get(a.name)
    admins = dict(r.admins)
    if a.action == 'add':
        if not m or not SSHKEY.fullmatch(m.get('ssh', '')):
            sys.exit(f'{a.name} 不是成员，或者不能当管理员')
        admins[a.name] = m['ssh']
    elif admins.pop(a.name, None) == me or not admins:
        sys.exit('不能取消本机的管理员身份。请在另一台管理员机器上操作。')
    if admins != r.admins:
        with edit_roster(a.dir) as r:
            r.set_admins(f'{a.dir}/admin.key', me, admins)
    print('管理员：' + '、'.join(admins))


def is_package():
    """Started from a downloaded single file, .app or .sh, not from the installed copy"""
    packed = getattr(sys, 'frozen', False) or os.environ.get('MESHLAN_TOOLS')
    return bool(packed) and not os.path.realpath(self_cmd()[-1]).startswith(APP + '/')


def cmd_install(a):
    """Install this program on this machine (Linux, macOS) and start the wizard."""
    app, link = a.prefix + APP, a.prefix + '/usr/local/bin/meshlan'
    running = not a.prefix and os.path.isdir(a.dir) and agent_running(a.dir)
    if running:
        cmd_down(a)
    new = f'{app}.new'
    shutil.rmtree(new, ignore_errors=True)
    os.makedirs(new, mode=0o755)
    os.makedirs(os.path.dirname(link), exist_ok=True)
    if getattr(sys, 'frozen', False):
        shutil.copy(sys.executable, f'{new}/meshlan')
    elif os.environ.get('MESHLAN_TOOLS'):     # brings its own Python: install that too, so that
        shutil.copytree(sys.prefix, f'{new}/python', symlinks=True)     # root never runs a user's files
        shutil.copy(os.path.abspath(__file__), f'{new}/meshlan.py')
        shutil.copytree(bundled(), f'{new}/bin')
        with open(f'{new}/meshlan', 'w') as f:
            f.write(f'#!/bin/sh\nexec {shlex.quote(app)}/python/bin/python3 -I {shlex.quote(app)}/meshlan.py "$@"\n')
    else:
        shutil.copy(os.path.abspath(__file__), f'{new}/meshlan')
        if os.path.isdir(bundled()):
            shutil.copytree(bundled(), f'{new}/bin')
    os.chmod(f'{new}/meshlan', 0o755)
    if not a.prefix:
        for d, _, files in os.walk(new):
            for x in (d, *(os.path.join(d, f) for f in files)):
                os.chown(x, 0, 0, follow_symlinks=False)
    shutil.rmtree(app, ignore_errors=True)
    os.rename(new, app)
    with contextlib.suppress(FileNotFoundError):
        os.unlink(link)
    os.symlink(f'{app}/meshlan', link)
    print(f'已安装到 {app}，命令是 meshlan。', flush=True)
    managed = a.dir == CONFIG and (MAC or bool(a.prefix) or os.path.isdir('/run/systemd/system'))
    if managed:
        packed = getattr(sys, 'frozen', False) or os.environ.get('MESHLAN_TOOLS')
        os.makedirs(os.path.dirname(a.prefix + UNIT), exist_ok=True)
        write_file(a.prefix + UNIT, service_text([*([] if packed else [os.path.realpath(sys.executable)]), f'{APP}/meshlan']), 0o644)
        if not a.prefix:
            if shutil.which('restorecon'):
                run('restorecon', '-RF', app, UNIT, check=False)
            service('enable')
            print('已注册为系统服务：开机自动启动，异常退出会自动重启。', flush=True)
    else:
        print('这台机器没有 systemd，不能注册为系统服务；重启后要自己运行 meshlan up --background。', flush=True)
    if not a.prefix and (running or managed and configured(a.dir)):
        start_agent(a.dir) if managed else run(link, '--dir', a.dir, 'up', '--background')
        print('程序已启动。', flush=True)
    if not a.no_wizard and sys.stdin.isatty():
        for k in ('SCIE', 'MESHLAN_TOOLS'):
            os.environ.pop(k, None)
        os.environ['PYINSTALLER_RESET_ENVIRONMENT'] = '1'
        os.execv(link, [link])


def cmd_uninstall(a):
    """Remove the program. Keys and network stay in /etc/meshlan unless --purge."""
    if has_service(a.dir) and not a.prefix:
        service('remove')
    if os.path.isdir(a.dir):
        if not a.prefix:
            cmd_down(a)
        if a.purge:
            shutil.rmtree(a.dir)
    link = a.prefix + '/usr/local/bin/meshlan'
    if os.path.islink(link):
        os.unlink(link)
    if a.prefix and os.path.exists(a.prefix + UNIT):
        os.unlink(a.prefix + UNIT)
    shutil.rmtree(a.prefix + APP, ignore_errors=True)
    print('已卸载。' + ('' if a.purge else f'密钥和网络配置还在 {a.dir}。'))


def cmd_wizard(a):
    """Ask what to do."""
    if is_package():
        if input(f'把 meshlan 安装到这台机器（{APP}）？[Y/n] ').strip().lower() in ('n', 'no'):
            return
        return cmd_install(a)
    if configured(a.dir):
        start_agent(a.dir)
        cmd_status(a)
        print('\n1) 邀请新电脑（显示邀请码）\n2) 通过 SSH 直接安装到另一台电脑\n3) 添加手机或 Windows（官方 WireGuard）\n4) 退出')
        k = input('请选择：').strip()
        if k == '1':
            a.ssh = None
            cmd_invite(a)
        elif k == '2':
            a.ssh = input('SSH 主机名：').strip()
            cmd_invite(a)
        elif k == '3':
            a.name = input('设备名字：').strip()
            cmd_device(a)
        return
    print('欢迎使用 meshlan。\n\n1) 新建网络（这是第一台机器）\n2) 加入已有网络（我有邀请码）')
    k = input('请选择：').strip()
    if k in ('1', '2'):
        a.name = input(f'这台机器的名字 [{host_name()}]：').strip() or None
    if k == '1':
        cmd_create(a)
        a.ssh = a.name = None
        if input('现在邀请第二台机器吗？[Y/n] ').strip().lower() not in ('n', 'no'):
            cmd_invite(a)
    elif k == '2':
        a.code = None
        cmd_join(a)


COMMANDS = {'create': cmd_create, 'invite': cmd_invite, 'join': cmd_join, 'device': cmd_device, 'members': cmd_members,
            'remove': cmd_remove, 'leave': cmd_leave, 'admin': cmd_admin, 'up': cmd_up, 'down': cmd_down, 'status': cmd_status,
            'refresh': cmd_refresh, 'firewall': cmd_firewall, 'init': cmd_init, 'export': cmd_export, 'install': cmd_install, 'uninstall': cmd_uninstall, 'hello': cmd_hello, 'adopt': cmd_adopt}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--dir', default='/etc/meshlan', help='network.json, name, private.key, state')
    sub = ap.add_subparsers(dest='cmd', metavar='command', help='without a command: interactive wizard')
    defaults = {'name': None, 'ssh': None, 'code': None, 'subnet': '10.213.77.0/24', 'port': 47800,
                'no_stun': False, 'via': None, 'endpoint': None, 'out': None, 'prefix': '', 'no_wizard': False, 'purge': False, 'yes': False}
    ap.set_defaults(f=cmd_wizard, **defaults)
    sp = {}
    for c, f in COMMANDS.items():
        sp[c] = sub.add_parser(c, help=f.__doc__, description=f.__doc__)
        sp[c].set_defaults(f=f)
    for c in ('create', 'invite', 'join'):
        sp[c].add_argument('--name', help='name of the new member')
    sp['create'].add_argument('--subnet', default=defaults['subnet'])
    sp['create'].add_argument('--port', type=int, default=defaults['port'], help='UDP port, also uses port+1')
    sp['invite'].add_argument('--ssh', metavar='HOST', help='install on this host over ssh and add it, no code needed')
    for c in ('invite', 'join'):
        sp[c].add_argument('--no-stun', action='store_true', help='never ask a public STUN server')
    sp['join'].add_argument('code', nargs='?', help='asked for if missing')
    sp['device'].add_argument('name')
    sp['device'].add_argument('--via', metavar='MEMBER', help='only make a config for this member; default: chosen automatically, with spares')
    sp['device'].add_argument('--endpoint', metavar='HOST:PORT', help='public address of that member')
    sp['device'].add_argument('--out', metavar='FILE', help='write the config here instead of showing a QR code')
    sp['remove'].add_argument('name')
    sp['leave'].add_argument('--yes', action='store_true', help='do not ask')
    sp['admin'].add_argument('action', choices=('add', 'remove'))
    sp['admin'].add_argument('name')
    sp['up'].add_argument('--background', action='store_true')
    sp['adopt'].add_argument('file')
    sp['install'].add_argument('--no-wizard', action='store_true')
    sp['uninstall'].add_argument('--purge', action='store_true', help='also delete the keys and the network')
    for c in ('install', 'uninstall'):
        sp[c].add_argument('--prefix', default='', help=argparse.SUPPRESS)      # for tests
    for c in ('init', 'export'):
        sp[c].add_argument('name')
    a = ap.parse_args()
    if a.dir == ap.get_default('dir') and not a.prefix and sys.platform != 'win32':
        become_root()
    try:
        a.f(a)
    except (KeyboardInterrupt, EOFError):
        sys.exit('\n已中断。')


if __name__ == '__main__':
    main()
