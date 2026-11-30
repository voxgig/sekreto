# RUN: python3 -m unittest discover -s tests -k refuse
#
# The `refuse` option, past what the shared spec can show: an allowed
# request still goes out, and every request is asked, the login too.
# A port of typescript/test/refuse.test.ts.

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from pluginhome import pluginpath

pluginpath()

from voxgig_sekreto import Sekreto, SekretoError  # noqa: E402
from voxgig_sekreto.plugins import ALL  # noqa: E402
from voxgig_sekreto.plugins.hashicorp import HashicorpProvider  # noqa: E402

SEEN = []


class Vault(BaseHTTPRequestHandler):

    def answer(self):
        SEEN.append(self.command + ' ' + self.path)
        length = int(self.headers.get('content-length') or 0)
        if length:
            self.rfile.read(length)
        status, body = 404, {}
        if 'POST' == self.command and '/v1/auth/approle/login' == self.path:
            status, body = 200, {'auth': {'client_token': 'tok', 'lease_duration': 0}}
        elif 'GET' == self.command and '/v1/secret/data/api' == self.path:
            status, body = 200, {'data': {'data': {'token': 'S3'}}}
        data = json.dumps(body).encode('utf8')
        self.send_response(status)
        self.send_header('content-type', 'application/json')
        self.send_header('content-length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = answer
    do_POST = answer

    def log_message(self, *args):
        pass


class TestRefuse(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(('127.0.0.1', 0), Vault)
        cls.addr = 'http://127.0.0.1:' + str(cls.server.server_address[1])
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def approle(self):
        return {'kind': 'hashicorp', 'addr': self.addr,
                'auth': {'method': 'approle', 'roleid': 'r', 'secretid': 's'}}

    def test_asked_before_every_request_and_none_lets_it_go(self):
        asked = []
        del SEEN[:]
        secrets = Sekreto({
            'plugins': ALL,
            'providers': [self.approle()],
            'refuse': lambda method, url: asked.append(method + ' ' + url),
        })

        self.assertEqual(secrets.get('api.token'), 'S3')
        self.assertEqual(asked, [
            'POST ' + self.addr + '/v1/auth/approle/login',
            'GET ' + self.addr + '/v1/secret/data/api',
        ])
        self.assertEqual(SEEN, ['POST /v1/auth/approle/login', 'GET /v1/secret/data/api'])

    def test_a_refusal_sends_nothing_and_raises_the_callbacks_own_error(self):
        blocked = PermissionError('blocked')
        del SEEN[:]
        secrets = Sekreto({
            'plugins': ALL,
            'providers': [self.approle(), {'kind': 'memory', 'values': {'API_TOKEN': 'weaker'}}],
            'refuse': lambda method, url: None if 'GET' == method else blocked,
        })

        for read in (lambda: secrets.get('api.token'),
                     lambda: secrets.try_('api.token'),
                     lambda: secrets.tryfrom('hashicorp', 'api.token')):
            with self.assertRaises(PermissionError) as caught:
                read()
            self.assertIs(caught.exception, blocked)
        self.assertEqual(SEEN, [])

    def test_a_callback_that_raises_is_not_a_cannot_reach(self):
        def refuse(method, url):
            raise TypeError('raised')

        secrets = Sekreto({
            'plugins': ALL,
            'providers': [{'kind': 'hashicorp', 'addr': self.addr, 'token': 't'}],
            'refuse': refuse,
        })

        with self.assertRaisesRegex(TypeError, '^raised$'):
            secrets.get('api.token')

    def test_a_provider_built_by_hand_takes_refuse(self):
        refused = SekretoError('by hand')
        del SEEN[:]
        secrets = Sekreto({
            'providers': [HashicorpProvider(self.addr, 't', refuse=lambda m, u: refused)],
        })

        with self.assertRaises(SekretoError) as caught:
            secrets.get('api.token')
        self.assertIs(caught.exception, refused)
        self.assertEqual(SEEN, [])


if __name__ == '__main__':
    unittest.main()
