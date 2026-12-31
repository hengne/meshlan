"""Attacks on the signed member list. Run: python3 tests/test_roster.py"""
import copy, os, subprocess, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
import meshlan as m

WG = [c * 42 + 'A=' for c in 'ABCDEFGH']


class RosterTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.key, self.pub = {}, {}
        for n in ('a', 'b', 'evil'):
            k = self.key[n] = f'{self.tmp.name}/{n}'
            subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', '', '-f', k], check=True)
            self.pub[n] = ' '.join(m.read_text(k + '.pub').split()[:2])
        e = {'n': 0, 'net': {'subnet': '10.213.77.0/24', 'port': 47800}, 'admins': {'a': self.pub['a']}, 'by': self.pub['a']}
        e['sig'] = m.sign(self.key['a'], 'epoch', '', e)
        self.r = m.Roster(data={'epochs': [e], 'members': {}})
        self.add(self.r, 'a', 'a', 0)
        self.add(self.r, 'a', 'b', 1)

    def tearDown(self):
        self.tmp.cleanup()

    def add(self, r, by, name, i, **kw):
        r.put(self.key[by], self.pub[by], name, pub=WG[i], ip=kw.pop('ip', None) or r.free_ip(), hints=[], ssh=self.pub.get(name, ''), **kw)

    def copy(self, r=None):
        return m.Roster(data=copy.deepcopy((r or self.r).dump()))

    def test_roundtrip(self):
        c = self.copy()
        self.assertEqual(c.hash(), self.r.hash())
        self.assertEqual(list(c.active()), ['a', 'b'])
        self.assertFalse(c.merge(self.r.dump()))

    def test_changed_record_is_refused(self):
        d = copy.deepcopy(self.r.dump())
        d['members']['b'].update(ip='10.213.77.9', serial=99)
        c = self.copy()
        self.assertFalse(c.merge(d))
        self.assertEqual(c.members['b']['ip'], '10.213.77.2')

    def test_non_admin_cannot_add(self):
        d = copy.deepcopy(self.r.dump())
        rec = {**m.body_of(d['members']['b']), 'name': 'x', 'pub': WG[3], 'ip': '10.213.77.7', 'by': self.pub['b']}
        rec['sig'] = m.sign(self.key['b'], 'member', self.r.netid, rec)
        d['members']['x'] = rec
        self.assertFalse(self.copy().merge(d))
        rec['by'] = self.pub['a']            # pretend that the admin signed
        self.assertFalse(self.copy().merge(d))

    def test_record_of_another_network(self):
        e = {**m.body_of(self.r.epochs[0]), 'salt': '1'}
        e['sig'] = m.sign(self.key['a'], 'epoch', '', e)
        other = m.Roster(data={'epochs': [e], 'members': {}})
        self.add(other, 'a', 'x', 3)
        c = self.copy()
        self.assertFalse(c.merge(other.dump()))
        self.assertFalse(c.merge({'epochs': [], 'members': other.members}))

    def test_newcomer_checks_network_id(self):
        self.assertTrue(m.Roster(self.r.netid).merge(self.r.dump()))
        self.assertFalse(m.Roster('0' * 32).merge(self.r.dump()))

    def test_concurrent_additions_merge(self):
        self.r.set_admins(self.key['a'], self.pub['a'], {'a': self.pub['a'], 'b': self.pub['b']})
        x, y = self.copy(), self.copy()
        self.add(x, 'a', 'x', 2)
        self.add(y, 'b', 'y', 3)             # both hand out 10.213.77.3
        dx, dy = copy.deepcopy(x.dump()), copy.deepcopy(y.dump())
        x.merge(dy)
        y.merge(dx)
        self.assertEqual(x.hash(), y.hash())
        self.assertEqual(x.active(), y.active())
        self.assertEqual(len(x.active()), 3)  # one of the two has to be added again

    def test_removed_admin(self):
        self.r.set_admins(self.key['a'], self.pub['a'], {'a': self.pub['a'], 'b': self.pub['b']})
        self.add(self.r, 'b', 'x', 2)
        old = self.copy()
        self.r.set_admins(self.key['a'], self.pub['a'], {'a': self.pub['a']})
        self.assertIn('x', self.r.active())   # signed again by a
        c = self.copy(old)
        self.assertTrue(c.merge(self.r.dump()))
        self.assertEqual(c.hash(), self.r.hash())
        self.add(old, 'b', 'evil', 4)         # b goes on signing with the old list
        old.set_admins(self.key['b'], self.pub['b'], {'b': self.pub['b'], 'evil': self.pub['evil']})
        h = c.hash()
        self.assertFalse(c.merge(old.dump()))
        self.assertEqual(c.hash(), h)

    def test_removal_wins_over_old_copy(self):
        old = self.copy()
        self.r.put(self.key['a'], self.pub['a'], 'b', removed=True)
        self.r.merge(old.dump())
        self.assertEqual(list(self.r.active()), ['a'])
        self.assertTrue(old.merge(self.r.dump()))
        self.assertEqual(list(old.active()), ['a'])
        self.assertNotEqual(self.r.free_ip(), '10.213.77.2')

    def test_garbage(self):
        c, h = self.copy(), self.r.hash()
        for d in ({}, {'epochs': [None]}, {'members': {'b': None}}, {'members': {'b': {'serial': 9}}},
                  {'epochs': self.r.epochs + [{'n': 1, 'admins': {'x': 'y'}}]}, {'members': {'../x': {'name': '../x'}}}):
            self.assertFalse(c.merge(d))
        self.assertEqual(c.hash(), h)

    def test_join_packets(self):
        s, t = os.urandom(16), os.urandom(16)
        p = m.join_packet(s, {'k': 'req'})
        self.assertEqual(m.join_open(s, p), {'k': 'req'})
        self.assertIsNone(m.join_open(t, p))
        self.assertIsNone(m.join_open(s, p[:-1] + b'x'))


unittest.main()
