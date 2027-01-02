# RUN: python3 -m unittest discover -s tests -p test_text.py
#
# A text whose bytes are not UTF-8 is read as the canonical port reads it,
# wherever it comes from, and its line ends stay as they are. Each chain
# has a weaker store behind the one under test, so a text taken for an
# absent one shows.

import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from pluginhome import pluginpath

pluginpath()

from voxgig_sekreto import Sekreto  # noqa: E402
from voxgig_sekreto.plugins.boru import boru  # noqa: E402
from voxgig_sekreto.plugins.hashicorp import hashicorp  # noqa: E402
from voxgig_sekreto.plugins.minivault import minivault, openvault  # noqa: E402
from voxgig_sekreto.plugins.secretspec import secretspec  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
VAULT = os.path.join(HERE, '..', '..', 'test', 'fixture', 'not-utf8', 'minivault-php.skmv')

# What a secret holds after `tok-`, and the text the canonical port reads.
TEXTS = [
    ('good', b'\xc3\xa9\xe2\x98\x83\xf0\x9f\x98\x80', '\u00e9\u2603\U0001f600'),
    ('a byte order mark', b'\xef\xbb\xbfa', '\ufeffa'),
    ('a lone FF', b'\xff', '\ufffd'),
    ('a letter of Latin-1', b'\xe9a', '\ufffda'),
    ('cut at its end', b'\xe2\x98', '\ufffd'),
    ('cut in the middle', b'\xe2\x98a', '\ufffda'),
    ('four bytes, cut at three', b'\xf0\x9f\x98', '\ufffd'),
    ('no lead byte', b'\x80', '\ufffd'),
    ('overlong, two bytes', b'\xc0\xaf', '\ufffd' * 2),
    ('overlong, three bytes', b'\xe0\x80\xaf', '\ufffd' * 3),
    ('a surrogate', b'\xed\xa0\x80', '\ufffd' * 3),
    ('past U+10FFFF', b'\xf4\x90\x80\x80', '\ufffd' * 4),
    ('a lead byte of no sequence', b'\xf5\x80\x80\x80', '\ufffd' * 4),
]

# A key in several lines, as a mounted certificate has them.
LINES = [
    ('CR LF', b'one\r\ntwo\r\nend', 'one\r\ntwo\r\nend'),
    ('a lone CR', b'one\rend', 'one\rend'),
    ('both', b'one\r\n\ntwo\n\r\nend', 'one\r\n\ntwo\n\r\nend'),
]


def answer(spec):
    return Sekreto({
        'plugins': [boru, hashicorp, minivault, secretspec],
        'providers': [spec, {'kind': 'memory', 'name': 'weaker', 'values': {'API_TOKEN': 'weaker'}}],
    }).get('api.token')


class TestText(unittest.TestCase):

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix='sekreto-text-')
        self.addCleanup(shutil.rmtree, self.dir)

    def put(self, name, raw, mode=0o600):
        path = os.path.join(self.dir, name)
        with open(path, 'wb') as out:
            out.write(raw)
        os.chmod(path, mode)
        return path

    def test_a_secret_file(self):
        for label, raw, text in TEXTS:
            for end in (b'', b'\n', b'\r\n'):
                with self.subTest(text=label, end=end):
                    self.put('API_TOKEN', b'tok-' + raw + end)
                    self.assertEqual(answer({'kind': 'file', 'dir': self.dir}), 'tok-' + text)

    def test_a_dotenv_file(self):
        for label, raw, text in TEXTS:
            with self.subTest(text=label):
                # The byte in the comment must not cost the file its key.
                file = self.put('.env', b'# cl\xe9\r\nAPI_TOKEN=tok-' + raw + b'\r\nOTHER=x\n')
                self.assertEqual(answer({'kind': 'dotenv', 'file': file}), 'tok-' + text)

    def child(self, raw):
        self.put('out', raw)
        return self.put('tool', b'#!/bin/sh\ncat "$(dirname "$0")/out"\n', 0o700)

    def test_what_a_child_prints(self):
        for label, raw, text in TEXTS:
            tool = self.child(b'tok-' + raw + b'\n')
            for kind in ('boru', 'secretspec'):
                with self.subTest(text=label, kind=kind):
                    self.assertEqual(answer({'kind': kind, 'command': tool}), 'tok-' + text)

    def test_what_a_child_complains_of(self):
        tool = self.put('tool', b"#!/bin/sh\nprintf 'locked \\377' >&2\nexit 1\n", 0o700)
        for kind, want in (('boru', 'boru vault'), ('secretspec', 'secretspec')):
            with self.subTest(kind=kind):
                with self.assertRaisesRegex(Exception, want + ' error: locked \ufffd$'):
                    answer({'kind': kind, 'command': tool})

    def jwtsent(self, raw):
        sent = []

        def fetchjson(method, url, headers, body, refuse):
            sent.append(body)
            if 'POST' == method:
                return 200, {'auth': {'client_token': 't'}}
            return 200, {'data': {'data': {'token': 'tok'}}}

        auth = {'method': 'kubernetes', 'role': 'r', 'jwtfile': self.put('jwt', raw)}
        with mock.patch('voxgig_sekreto.plugins.hashicorp.fetchjson', fetchjson):
            got = answer({'kind': 'hashicorp', 'addr': 'https://vault.test', 'auth': auth})
        self.assertEqual(got, 'tok')
        return json.loads(sent[0])['jwt']

    def test_a_jwt_file(self):
        for label, raw, text in TEXTS:
            with self.subTest(text=label):
                self.assertEqual(self.jwtsent(b'a.jwt-' + raw + b'\n'), 'a.jwt-' + text)

    def test_line_ends_stay(self):
        for label, raw, text in LINES:
            with self.subTest(text=label):
                self.put('API_TOKEN', raw + b'\r\n')
                self.assertEqual(answer({'kind': 'file', 'dir': self.dir}), text)
                self.assertEqual(self.jwtsent(raw + b'\n'), text)
                tool = self.child(raw + b'\n')
                self.assertEqual(answer({'kind': 'boru', 'command': tool}), text)
                self.assertEqual(answer({'kind': 'secretspec', 'command': tool}), text)
        file = self.put('.env', b'API_TOKEN=one\rend\r\n')
        self.assertEqual(answer({'kind': 'dotenv', 'file': file}), 'one\rend')

    def test_a_vault_that_a_port_of_bytes_wrote(self):
        vault = {'file': VAULT, 'passphrase': 'fixture-master'}
        self.assertEqual(answer(dict(vault, kind='minivault')), 'tok-\ufffd-end')
        self.assertEqual(openvault(vault).list(), ['api.token'])


if '__main__' == __name__:
    unittest.main()
