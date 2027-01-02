# RUN: python3 -m unittest discover -s tests -p test_env.py
#
# The environment is read as UTF-8 whatever the locale.
#
# An interpreter decodes its environment when it starts, so each setting
# is a child interpreter, started with variables given as bytes. The child
# asks an `env` store for each row and prints what came back as code
# points, and the ones this file expects are written out in it.

import errno
import json
import os
import subprocess
import sys
import unittest

from pluginhome import pluginhome

HERE = os.path.dirname(os.path.abspath(__file__))

# The child's variables in order: name, value. A name another begins with
# comes after it, where a loose match shows.
ENTRIES = [
    (b'API_TOKEN_2', b'second'),
    (b'API_TOKEN', b'tok-\xc3\xa9\xe2\x98\x83\xf0\x9f\x98\x80'),
    (b'API', b'short'),
    (b'EQ_TOKEN', b'a=b=='),
    (b'EMPTY_TOKEN', b''),
    (b'\xc3\x89_API_TOKEN', b'named-\xc3\xa9'),
    (b'BAD_FF', b'tok-\xff'),
    (b'BAD_CUT', b'a\xe2\x98'),
    (b'BAD_LONE', b'\xed\xa0\x80z'),
]

# A label, the store's prefix, the secret's name, and the answer's code
# points in hex, or `miss`. They are the canonical's in every setting.
ROWS = [
    ('value', '', 'api.token', '74 6F 6B 2D E9 2603 1F600'),
    ('longer', '', 'api.token.2', '73 65 63 6F 6E 64'),
    ('shorter', '', 'api', '73 68 6F 72 74'),
    ('equals', '', 'eq.token', '61 3D 62 3D 3D'),
    ('empty', '', 'empty.token', ''),
    ('name', '\u00c9_', 'api.token', '6E 61 6D 65 64 2D E9'),
    ('unset', '', 'api.toke', 'miss'),
    ('badff', '', 'bad.ff', '74 6F 6B 2D FFFD'),
    ('badcut', '', 'bad.cut', '61 FFFD'),
    ('badlone', '', 'bad.lone', 'FFFD FFFD FFFD 7A'),
]

# A label of the child's own rows, and the answer's code points. Each puts
# a mapping in place of `os.environ`, or a value into it, as a program's
# tests do, and API_TOKEN and API are really set.
PATCHED = [
    ('held', '62 79 20 70 61 74 63 68'),
    ('held, past ASCII', '74 6F 6B 2D E9'),
    ('held under a name past ASCII', '62 79 20 70 61 74 63 68'),
    ('held, the same as the variable', '73 68 6F 72 74'),
    ('held, empty', ''),
    ('not held', 'miss'),
    ('a number', '35'),
    ('bytes', '62 27 73 68 6F 72 74 27'),
    ('a copy', '74 6F 6B 2D E9 2603 1F600'),
    ('put in', '70 75 74 2D E9'),
    ('taken out', 'miss'),
]

# Names no variable has. The reader answers them as `os.environ` does.
ODD = ['', 'EQ_TOKEN=a', 'API_TOKEN=', 'API_TOKEN\x00', 'API_TOKEN\ud800', '=', 'API_TOKE']

# The last keeps Python from turning the C locale into a UTF-8 one.
SETTINGS = [
    ('no locale', {}),
    ('LC_ALL=C', {b'LC_ALL': b'C'}),
    ('LC_ALL=POSIX', {b'LC_ALL': b'POSIX'}),
    ('LC_ALL=C.UTF-8', {b'LC_ALL': b'C.UTF-8'}),
    ('LANG=C.UTF-8', {b'LANG': b'C.UTF-8'}),
    ('LC_ALL=C, kept as it is',
     {b'LC_ALL': b'C', b'PYTHONCOERCECLOCALE': b'0', b'PYTHONUTF8': b'0'}),
]

# A locale that is neither C nor UTF-8, where the machine has one.
OTHERS = ['en_US.ISO-8859-1', 'de_DE.ISO-8859-1', 'en_US.iso88591', 'fr_FR.ISO-8859-1']

CHILD = r'''
import json, os, sys
from unittest import mock
from voxgig_sekreto import Sekreto
from voxgig_sekreto.providers import _environ

def points(text):
    return 'miss' if text is None else ' '.join('%X' % ord(c) for c in text)

def ask(prefix, name):
    spec = {'kind': 'env'}
    if prefix:
        spec['prefix'] = prefix
    return Sekreto({'providers': [spec]}).try_(name)

def answer(read, name):
    try:
        return repr(read(name))
    except Exception as err:
        return 'raised ' + type(err).__name__

def patched(mapping, name, prefix=''):
    with mock.patch('os.environ', mapping):
        return ask(prefix, name)

def put(mapping, name, **kept):
    with mock.patch.dict(os.environ, mapping, **kept):
        return ask('', name)

out = ['encoding\t' + sys.getfilesystemencoding()]
for label, prefix, name, _ in json.loads(sys.argv[1]):
    try:
        out.append(label + '\t' + points(ask(prefix, name)))
    except Exception as err:
        out.append(label + '\traised ' + type(err).__name__)

big = ask('', 'big.token')
out.append('big\tmiss' if big is None else
           'big\tn=%d x=%d last=%X' % (len(big), big.count('x'), ord(big[-1:] or '\0')))
out.append('odd\t%d' % sum(
    1 for odd in json.loads(sys.argv[2])
    if answer(_environ.get, odd) != answer(os.environ.get, odd)))
for label, given in [
    ('held', patched({'API_TOKEN': 'by patch'}, 'api.token')),
    ('held, past ASCII', patched({'API_TOKEN': 'tok-\u00e9'}, 'api.token')),
    ('held under a name past ASCII', patched({'\u00c9_API': 'by patch'}, 'api', '\u00c9_')),
    ('held, the same as the variable', patched({'API': 'short'}, 'api')),
    ('held, empty', patched({'API_TOKEN': ''}, 'api.token')),
    ('not held', patched({'OTHER': 'by patch'}, 'api.token')),
    ('a number', patched({'API_TOKEN': 5}, 'api.token')),
    ('bytes', patched({'API': b'short'}, 'api')),
    ('a copy', patched(dict(os.environ), 'api.token')),
    ('put in', put({'API_TOKEN': os.fsdecode('put-\u00e9'.encode('utf-8'))}, 'api.token')),
    ('taken out', put({'OTHER': 'by patch'}, 'api.token', clear=True)),
]:
    out.append(label + '\t' + points(given))
sys.stdout.buffer.write(('\n'.join(out) + '\n').encode('ascii'))
'''


def run(setting, bigsize):
    """A child's lines by label, or None where the system would not start it."""
    env = {
        b'PATH': os.environb.get(b'PATH', b'/usr/bin:/bin'),
        b'PYTHONPATH': os.fsencode(os.pathsep.join(
            [os.path.join(HERE, '..'), os.path.join(pluginhome(), 'python')])),
    }
    if b'LOCPATH' in os.environb:
        env[b'LOCPATH'] = os.environb[b'LOCPATH']
    env.update(setting)
    env.update(ENTRIES)
    env[b'BIG_TOKEN'] = b'x' * bigsize + b'\xc3\xa9'

    try:
        child = subprocess.run(
            [sys.executable, '-c', CHILD, json.dumps(ROWS), json.dumps(ODD)],
            env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=120)
    except OSError as err:
        if errno.E2BIG == err.errno:
            return None
        raise

    if 0 != child.returncode:
        raise AssertionError('the child ended with %d: %s' % (
            child.returncode, child.stderr.decode('utf-8', 'replace')))

    return dict(line.split('\t', 1) for line in child.stdout.decode('ascii').splitlines())


class TestEnv(unittest.TestCase):

    def rows(self, lines, bigsize):
        for label, _, _, want in ROWS:
            self.assertEqual(lines.get(label), want, label)
        self.assertEqual(lines.get('big'), 'n=%d x=%d last=E9' % (bigsize + 1, bigsize), 'big')
        self.assertEqual(lines.get('odd'), '0', 'odd')
        self.assertEqual([(label, lines.get(label)) for label, _ in PATCHED], PATCHED)

    def test_every_setting_reads_the_same(self):
        for name, setting in SETTINGS:
            with self.subTest(setting=name):
                self.rows(run(setting, 100000), 100000)

    # Python turns the C locale into a UTF-8 one unless it is told not to,
    # and a run that it did turn shows nothing the others do not.
    def test_the_c_locale_kept_is_not_utf8(self):
        lines = run(SETTINGS[-1][1], 100000)
        if lines.get('encoding') in ('utf-8', 'utf8'):
            self.skipTest('this Python reads the C locale as UTF-8 whatever it is told')
        self.rows(lines, 100000)

    def test_a_locale_that_is_neither_c_nor_utf8(self):
        for other in OTHERS:
            lines = run({b'LC_ALL': other.encode('ascii')}, 100000)
            self.rows(lines, 100000)
            if lines.get('encoding') not in ('utf-8', 'utf8', 'ascii'):
                return
        self.skipTest('this machine has none of ' + ', '.join(OTHERS))

    def test_a_value_of_a_megabyte(self):
        lines = run({}, 1048576)
        if lines is None:
            self.skipTest('the system starts no process with a variable of 1048576 bytes')
        self.rows(lines, 1048576)


if '__main__' == __name__:
    unittest.main()
