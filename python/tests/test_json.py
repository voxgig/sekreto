# RUN: python3 -m unittest discover -s tests -k json
#
# Which texts a store's answer and a `SecretString` may be, and what an
# answer of another shape holds.
#
# A port of typescript/test/json.test.ts.

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from pluginhome import pluginpath

pluginpath()

from voxgig_sekreto import Sekreto, SekretoError  # noqa: E402
from voxgig_sekreto.plugins import ALL  # noqa: E402

# Texts that JSON.parse refuses, and texts nested past the interpreter's
# own limit.
REFUSED = [
    '{"a":1} x', '{"a":1}{"a":2}', '{"a":1}}', '{"a":1},', '1 2', '[1]]', 'truex', 'nullx',
    '{"a":1 "b":2}', '[1 2]', '{"a":1]', '[1}', '{"a":1,}', '[1,]', '{,"a":1}', '[,1]',
    '{"a":1,,"b":2}', '[1,,2]', '{"a"}', '{"a" 1}', '{"a"=1}', '{"a":}', '{"a"::1}', '{a:1}',
    "{'a':1}", "'a'", 'tru', 'True', 'undefined', '"\\q"', '"\\\'"', '"\\x41"', '"\\U0041"',
    '"\\0"', '"\\\n"', '/* c */{"a":1}', '{"a":1/* c */}', '{"a":1}//c', '{"a":1//c\n}',
    '#c\n{"a":1}', '"x\x01y"', '"x\ty"', '"x\ny"', '"x\ry"', '"x\x1fy"', '"x\x00y"', '{"x\ty":1}',
    '[\f1]', '[\v1]', '[\x001]', '[\x1c1]', '[\u00851]', '[\u00a01]', '[\u16801]', '[\u20001]',
    '[\u20281]', '[\u202f1]', '[\u205f1]', '[\u30001]', '\f1', '1\f', '1\x00', '{"a":"b',
    '{"a":"b"', '{"a":', '{"a"', '{"a', '{', '[1', '[', '"a', '"a\\', '"a\\u00', '', ' ',
    '[' * 100000, '{"a":' * 100000, '[' * 100000 + ']' * 100000,
]

# Texts that it reads, each with what it holds under `a`.
READ = [
    (' \t\r\n{ "b" : [ ] , "c" : [ 1 , 2 ] , "a" : "x" } \t\r\n', 'x'),
    ('{"b":{},"c":null,"d":true,"e":false,"f":-0.5e+1,"a":"x"}', 'x'),
    ('{"a":"\\"\\\\\\/\\b\\f\\n\\r\\t\\u0041\\u00e9\\u20AC"}', '"\\/\b\f\n\r\tA\u00e9\u20ac'),
    ('{"a":"\\\\q"}', '\\q'), ('{"a":"// \\"/* \\\\"}', '// "/* \\'),
    ('{"a":"\x7f\u0085\u2028"}', '\x7f\u0085\u2028'), ('{"a":"x","a":"y"}', 'y'),
    ('{"a":"x","b":1,"a":{"a":"z"},"a":"y"}', 'y'), ('{"":"x","a":"y"}', 'y'),
]

# JSON with no map, or no list, where the store is known to give one.
SHAPES = ['"x"', '1', '[1]', 'true', 'null', '{}']


class Store(BaseHTTPRequestHandler):

    answer = None

    def give(self):
        self.rfile.read(int(self.headers.get('content-length') or 0))
        data = Store.answer(self.path).encode('utf8')
        self.send_response(200)
        self.send_header('content-length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = give
    do_POST = give

    def log_message(self, *args):
        pass


class TestJson(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(('127.0.0.1', 0), Store)
        cls.addr = 'http://127.0.0.1:' + str(cls.server.server_address[1])
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

        cls.vault = {'kind': 'hashicorp', 'addr': cls.addr, 'token': 't', 'kv': 1}
        cls.aws = {
            'kind': 'awssecrets', 'addr': cls.addr, 'region': 'r', 'keyid': 'k', 'secret': 's',
        }

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def ask(self, spec, name, body):
        """What a chain of one store makes of the answer."""
        Store.answer = lambda path: body
        return Sekreto({'plugins': ALL, 'providers': [spec], 'cache': False}).try_(name)

    def test_an_answer_that_is_not_json_is_malformed(self):
        for text in REFUSED:
            with self.assertRaisesRegex(SekretoError, 'malformed response', msg=repr(text[:40])):
                self.ask(self.vault, 'api.a', text)

    def test_a_secretstring_that_is_not_json_is_a_plain_text_with_no_fields(self):
        for text in REFUSED:
            body = json.dumps({'SecretString': text})
            self.assertEqual(text, self.ask(self.aws, 'api', body))
            self.assertIsNone(self.ask(self.aws, 'api.a', body), repr(text[:40]))

    def test_a_text_that_is_json_is_read(self):
        for text, want in READ:
            self.assertEqual(want, self.ask(self.vault, 'api.a', '{"data":' + text + '}'))
            body = json.dumps({'SecretString': text})
            self.assertEqual(want, self.ask(self.aws, 'api.a', body))

    def test_an_answer_of_another_shape_holds_no_secret(self):
        reads = [
            ({'kind': 'hashicorp', 'token': 't', 'kv': 1}, ['$', '{"data":$}']),
            ({'kind': 'hashicorp', 'token': 't'}, ['$', '{"data":$}', '{"data":{"data":$}}']),
            ({'kind': 'boru', 'token': 't'}, ['$', '{"data":$}', '{"data":{"data":$}}']),
            (self.aws, ['$']),
            (dict(self.aws, kind='awsparams'), ['$', '{"Parameter":$}']),
            ({'kind': 'gcpsecrets', 'token': 't', 'project': 'p'}, ['$', '{"payload":$}']),
            ({'kind': 'azuresecrets', 'token': 't'}, ['$']),
            (
                {'kind': 'infisical', 'token': 't', 'project': 'p', 'environment': 'e'},
                ['$', '{"secret":$}'],
            ),
        ]

        for spec, bodies in reads:
            for body in [text.replace('$', held) for text in bodies for held in SHAPES]:
                got = self.ask(dict(spec, addr=self.addr, vault=self.addr), 'api.token', body)
                self.assertIsNone(got, spec['kind'] + ': ' + body)

    def test_a_login_answered_in_another_shape_has_failed(self):
        logins = [
            ({'kind': 'hashicorp', 'auth': {'method': 'approle'}}, ['$', '{"auth":$}']),
            ({'kind': 'gcpsecrets', 'project': 'p'}, ['$']),
            (
                {'kind': 'azuresecrets', 'tenant': 't', 'clientid': 'c', 'clientsecret': 's'},
                ['$'],
            ),
            ({'kind': 'azuresecrets'}, ['$']),
            (
                {
                    'kind': 'infisical', 'clientid': 'c', 'clientsecret': 's',
                    'project': 'p', 'environment': 'e',
                },
                ['$'],
            ),
        ]
        here = dict.fromkeys(['addr', 'vault', 'loginaddr', 'metadataaddr', 'imdsaddr'], self.addr)

        for spec, bodies in logins:
            for body in [text.replace('$', held) for text in bodies for held in SHAPES]:
                with self.assertRaisesRegex(
                    SekretoError, 'login failed|did not answer', msg=spec['kind'] + ': ' + body
                ):
                    self.ask(dict(spec, **here), 'api.token', body)

    def test_a_1password_item_of_another_shape_holds_no_secret(self):
        spec = {'kind': 'onepassword', 'addr': self.addr, 'token': 't', 'vault': 'v'}
        secrets = Sekreto({'plugins': ALL, 'providers': [spec], 'cache': False})

        for held in SHAPES:
            for items, item in [
                ('[$]', '{}'), ('[{"id":"i"}]', '$'),
                ('[{"id":"i"}]', '{"fields":$}'), ('[{"id":"i"}]', '{"fields":[$]}'),
            ]:
                def answer(path):
                    if path.endswith('/vaults'):
                        return '[{"id":"v"}]'
                    return (items if '/items?' in path else item).replace('$', held)

                Store.answer = answer
                self.assertIsNone(secrets.try_('api.token'), items + ' ' + item + ' ' + held)


if __name__ == '__main__':
    unittest.main()
