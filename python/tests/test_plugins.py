# RUN: python3 -m unittest discover -s tests -k plugins
#
# THE PLUGIN SEAM, from both sides.
#
# Moving the provider kinds that open sockets and spawn processes out of
# the core made a consumer's PLUGIN LIST load-bearing: a kind nobody
# passed in is not in the catalog, and a chain naming it is refused. That
# is the intended behaviour, and it means a consumer can be broken
# without a single conformance test noticing - the conformance suite
# passes every plugin, so it can never see a missing one. So the full set
# is pinned here: it holds every kind, every kind builds, and the CLI
# passes it.

import os
import subprocess
import sys
import unittest
from decimal import Decimal

from pluginhome import pluginhome, pluginpath

pluginpath()

from voxgig_sekreto import BUILTINS, KINDS, Sekreto, SekretoError, providerplugin  # noqa: E402
from voxgig_sekreto.plugins import ALL  # noqa: E402
from voxgig_sekreto.plugins.hashicorp import hashicorp  # noqa: E402

PLUGINS = [
    'awsparams', 'awssecrets', 'azuresecrets', 'boru', 'doppler', 'gcpsecrets',
    'hashicorp', 'infisical', 'minivault', 'onepassword', 'secretspec',
]

EVERY = sorted(['dotenv', 'env', 'file', 'memory'] + PLUGINS)

HERE = os.path.dirname(os.path.abspath(__file__))


class TestPlugins(unittest.TestCase):

    def test_the_full_set_holds_every_kind(self):
        self.assertEqual(sorted(d['name'] for d in ALL), PLUGINS)
        for name in PLUGINS:
            module = 'aws' if name.startswith('aws') else name
            self.assertIn(module, dir(sys.modules['voxgig_sekreto.plugins']))
        self.assertEqual([d['name'] for d in BUILTINS], KINDS['builtin'])
        self.assertEqual(sorted(KINDS['plugin']), PLUGINS)

    # Naming a kind is not enough: a kind can be in the catalog and still
    # fail to build. Construction is what the CLI does before any network.
    def test_every_kind_builds_from_a_spec(self):
        chain = [{
            'kind': kind, 'addr': 'http://127.0.0.1:8200', 'token': 't',
            'dir': '/tmp', 'file': '/tmp/.env', 'values': {},
            'passphrase': 'p',
        } for kind in EVERY]

        secrets = Sekreto({'plugins': ALL, 'providers': chain})

        self.assertEqual(secrets.stores(), EVERY)
        self.assertEqual(sorted(secrets.host.list()), EVERY)
        self.assertEqual(set(secrets.host.list().values()), {'live'})

    def test_the_cli_passes_the_full_set(self):
        with open(os.path.join(HERE, '..', 'cli', 'sekreto_cli.py'), encoding='utf8') as handle:
            src = handle.read()
        self.assertIn("from voxgig_sekreto.plugins import ALL", src)
        self.assertIn("'plugins': ALL", src)

    # --- what a consumer sees ---------------------------------------------

    def test_one_plugin_is_enough_for_a_chain_that_names_only_it(self):
        secrets = Sekreto({
            'plugins': [hashicorp],
            'providers': [
                {'kind': 'memory', 'values': {'API_TOKEN': 'tok01'}},
                {'kind': 'hashicorp', 'name': 'prod', 'addr': 'https://vault.example.com', 'token': 't'},
            ],
        })

        self.assertEqual(secrets.stores(), ['memory', 'prod'])
        self.assertEqual(secrets.sources(), ['memory', 'hashicorp:https://vault.example.com/secret'])
        self.assertEqual(secrets.get('api.token'), 'tok01')

        # The plugin host is what the chain is made of, and it reads like
        # the chain: the kind, or kind$store for a named store.
        self.assertEqual(secrets.host.list(), {'memory': 'live', 'hashicorp$prod': 'live'})
        self.assertEqual(secrets.catalog.names(), ['dotenv', 'env', 'file', 'hashicorp', 'memory'])

    def test_a_kind_that_was_not_passed_in_is_refused_naming_the_fix(self):
        with self.assertRaises(SekretoError) as caught:
            Sekreto({'plugins': [hashicorp], 'providers': [{'kind': 'doppler', 'token': 't'}]})
        self.assertEqual(
            str(caught.exception),
            'sekreto: unknown provider kind: doppler (available: dotenv, env, file, hashicorp, memory)'
            ' - doppler is a sekreto plugin, not built in: pass it in the plugins option')

        # A kind nobody ships is a typo, and gets no such hint.
        with self.assertRaises(SekretoError) as caught:
            Sekreto({'providers': [{'kind': 'vualt'}]})
        self.assertEqual(
            str(caught.exception),
            'sekreto: unknown provider kind: vualt (available: dotenv, env, file, memory)')

    # Two providers MAY share a store name - a directed read walks both,
    # and the spec pins it - but an instance ref may not, so the second
    # gets a numbered tag from the host and keeps its store name.
    def test_a_repeated_store_name_keeps_the_store_and_numbers_the_instance(self):
        secrets = Sekreto({'providers': [
            {'kind': 'memory', 'values': {}},
            {'kind': 'memory', 'values': {'API_TOKEN': 'second'}},
            {'kind': 'memory', 'name': 'pair', 'values': {}},
            {'kind': 'memory', 'name': 'pair', 'values': {'API_TOKEN': 'pair2'}},
        ]})

        self.assertEqual(secrets.stores(), ['memory', 'pair'])
        self.assertEqual(list(secrets.host.list()), ['memory', 'memory$1', 'memory$2', 'memory$pair'])
        self.assertEqual(secrets.getfrom('memory', 'api.token'), 'second')
        self.assertEqual(secrets.getfrom('pair', 'api.token'), 'pair2')

    def test_a_store_name_must_be_a_valid_tag(self):
        with self.assertRaises(SekretoError) as caught:
            Sekreto({'providers': [{'kind': 'memory', 'name': 'my store', 'values': {}}]})
        self.assertEqual(str(caught.exception), 'sekreto: invalid store name: my store')

    # A provider that refuses its own configuration raises a SekretoError
    # from inside the plugin's `define`. The spec pins that message byte
    # for byte, so it must come back out of the host as itself - not
    # wrapped as plugin_define_failed, and not as a PluginError.
    def test_a_sekreto_error_raised_in_define_comes_back_out_as_itself(self):
        with self.assertRaises(SekretoError) as caught:
            Sekreto({
                'plugins': [hashicorp],
                'providers': [{'kind': 'hashicorp', 'addr': 'http://127.0.0.1:1', 'token': 't', 'kv': 3}],
            })
        self.assertEqual(str(caught.exception), 'sekreto: hashicorp: unsupported kv version: 3')

    def refusalofkv(self, kv):
        with self.assertRaises(SekretoError) as caught:
            Sekreto({
                'plugins': [hashicorp],
                'providers': [{'kind': 'hashicorp', 'addr': 'http://127.0.0.1:1', 'token': 't', 'kv': kv}],
                'refuse': lambda method, url: SekretoError('asked ' + url),
            }).get('api.token')
        return str(caught.exception)

    # Options can hold a number that JSON has no text for. An infinite kv is
    # no version, and NaN is none given, as the address asked shows.
    def test_an_infinite_kv_is_no_version(self):
        unsupported = 'sekreto: hashicorp: unsupported kv version: '
        self.assertEqual(self.refusalofkv(float('inf')), unsupported + 'Infinity')
        self.assertEqual(self.refusalofkv(float('-inf')), unsupported + '-Infinity')
        self.assertEqual(
            self.refusalofkv(float('nan')), 'asked http://127.0.0.1:1/v1/secret/data/api')

    def test_a_kv_that_json_has_no_text_for_is_named_by_its_type(self):
        for kv, want in [
            (Decimal(1), 'Decimal'), (b'1', 'bytes'), ({1}, 'set'), (object(), 'object'),
            (10 ** 5000, 'int'),
        ]:
            self.assertEqual(
                self.refusalofkv(kv), 'sekreto: hashicorp: unsupported kv version: ' + want)

    # ...and any other error is not sekreto's to rewrite: it surfaces as
    # the host reports it, naming the instance and the cause.
    def test_any_other_error_raised_in_define_is_the_hosts_report_of_it(self):
        def boom(spec):
            raise TypeError('boom')

        with self.assertRaises(Exception) as caught:
            Sekreto({'plugins': [providerplugin('broken', boom)], 'providers': [{'kind': 'broken'}]})
        self.assertEqual(getattr(caught.exception, 'code', None), 'plugin_define_failed')
        self.assertIn('boom', str(caught.exception))

    def test_a_custom_kind_is_one_providerplugin_call(self):
        class Shouty:
            def __init__(self, values):
                self.values = values

            def lookup(self, name):
                return self.values.get(name.upper())

            def describe(self):
                return 'shouty'

        shouty = providerplugin('shouty', lambda spec: Shouty(spec.get('values') or {}))

        secrets = Sekreto({
            'plugins': [shouty],
            'providers': [{'kind': 'shouty', 'values': {'API.TOKEN': 'loud'}}],
        })

        self.assertEqual(secrets.get('api.token'), 'loud')
        self.assertEqual(secrets.host.list(), {'shouty': 'live'})

    # A plugin that names a built-in kind replaces it: that is how a host
    # substitutes an implementation, and never an accident, because the
    # four names are documented.
    def test_a_plugin_may_replace_a_built_in_kind(self):
        class Replaced:
            def lookup(self, name):
                return 'replaced'

            def describe(self):
                return 'memory'

        secrets = Sekreto({
            'plugins': [providerplugin('memory', lambda spec: Replaced())],
            'providers': [{'kind': 'memory', 'values': {'API_TOKEN': 'original'}}],
        })

        self.assertEqual(secrets.get('api.token'), 'replaced')

    def test_close_tears_the_chain_down_and_keeps_redaction(self):
        secrets = Sekreto({'providers': [{'kind': 'memory', 'values': {'API_TOKEN': 'tok01'}}]})
        self.assertEqual(secrets.get('api.token'), 'tok01')

        secrets.close()

        self.assertEqual(secrets.host.list(), {})
        self.assertEqual(secrets.stores(), [])
        self.assertIsNone(secrets.try_('api.token'))
        self.assertEqual(secrets.redact('token=tok01'), 'token=[redacted]')

    # What an import pulls in, checked in a fresh interpreter because this
    # one has imported everything (above) on purpose.
    def fresh(self, code, report="sorted(m for m in sys.modules if m.startswith('voxgig_sekreto'))"):
        code = "import sys; " + code + "; print(" + report + ")"
        path = os.pathsep.join([os.path.join(HERE, '..'), os.path.join(pluginhome(), 'python')])
        return subprocess.run(
            [sys.executable, '-c', code], capture_output=True, text=True, check=True,
            env={**os.environ, 'PYTHONPATH': path},
        ).stdout.strip()

    # The core imports no plugin: importing voxgig_sekreto brings in the
    # chain, the built-ins and voxgig_plugin, and not one module under
    # plugins/.
    def test_the_core_imports_no_plugin(self):
        self.assertEqual(
            self.fresh("import voxgig_sekreto"),
            "['voxgig_sekreto', 'voxgig_sekreto.addr', 'voxgig_sekreto.providers', 'voxgig_sekreto.sekreto']")

    # ...and one plugin imports only itself. The package initializer used
    # to import all eleven so it could re-export them, which made the
    # single-plugin import execute it first and load every network client
    # behind it - the whole set, for a consumer that named exactly one.
    def test_one_plugin_imports_only_itself(self):
        self.assertEqual(
            self.fresh("from voxgig_sekreto.plugins.hashicorp import hashicorp"),
            "['voxgig_sekreto', 'voxgig_sekreto.addr', 'voxgig_sekreto.plugins', "
            "'voxgig_sekreto.plugins.hashicorp', 'voxgig_sekreto.plugins.httpjson', "
            "'voxgig_sekreto.providers', 'voxgig_sekreto.sekreto']")

    # The full set is built on demand, and reaching it imports everything.
    def test_the_full_set_is_built_on_demand(self):
        before = self.fresh("import voxgig_sekreto.plugins")
        self.assertNotIn('plugins.hashicorp', before)
        after = self.fresh("from voxgig_sekreto.plugins import ALL")
        for name in ['hashicorp', 'boru', 'aws', 'gcpsecrets', 'azuresecrets',
                     'onepassword', 'doppler', 'infisical', 'secretspec', 'minivault',
                     'sigv4', 'httpjson']:
            self.assertIn("'voxgig_sekreto.plugins." + name + "'", after)

    # The mini vault reaches AES-256-GCM through ctypes, in the libcrypto
    # `import ssl` has already loaded - and it does that at the FIRST SEAL,
    # never at import. A consumer that names the kind and configures none
    # pays nothing for the binding, and a python that cannot reach a
    # libcrypto still imports the module and refuses only when a vault is
    # actually opened.
    def test_the_mini_vault_loads_no_crypto_until_it_seals(self):
        imported = "from voxgig_sekreto.plugins import minivault as mv"
        self.assertIn("'voxgig_sekreto.plugins.minivault'", self.fresh(imported))

        self.assertEqual('False', self.fresh(imported, "'ssl' in sys.modules"))
        self.assertEqual('True', self.fresh(
            imported + "; mv._seal(b'k' * 32, b'v', 'aad')", "'ssl' in sys.modules"))

    # `from voxgig_sekreto.plugins import hashicorp` is the MODULE, and a
    # module is refused by name, saying what to import instead.
    def test_a_module_passed_as_a_plugin_is_refused(self):
        from voxgig_sekreto.plugins import hashicorp as module
        self.assertIsInstance(module, type(sys))
        with self.assertRaises(SekretoError) as caught:
            Sekreto({'plugins': [module], 'providers': []})
        self.assertEqual(
            str(caught.exception),
            'sekreto: not a plugin definition: the module voxgig_sekreto.plugins.hashicorp'
            ' - import the definition it holds: from voxgig_sekreto.plugins.hashicorp import hashicorp')

    # No spec case reaches the JSON reader, so it is asked here. JSON has no
    # NaN and no Infinity, though json.loads reads both.
    def test_a_number_that_is_not_jsons_is_refused(self):
        from voxgig_sekreto.plugins import minivault
        from voxgig_sekreto.sekreto import readjson

        for text in (
                '+1', '01', '-01', '00', '1.', '-1.', '.5', '-.5', '+.5', '1.e2', '1e', '1e+',
                '-', '+', '.', '0x10', '[01]', '[1.]', '[.5]', '[+1]', '[1,]', '[-]',
                '{"a":01}', '{"data":{"data":{"token":01}}}', 'NaN', 'Infinity', '-Infinity',
                '[NaN]', '{"a":Infinity}', '{"a":-Infinity}'):
            with self.assertRaises(ValueError, msg=text):
                readjson(text)

        for text, want in (
                ('0', 0.0), ('-0', 0.0), ('10', 10.0), ('-1', -1.0), ('0.5', 0.5),
                ('-0.5', -0.5), ('1e2', 100.0), ('1E+2', 100.0), ('1.5e-3', 0.0015),
                ('0e0', 0.0)):
            self.assertEqual(want, readjson(text), text)

        with self.assertRaises(SekretoError) as caught:
            minivault._jsonof(b'{"iterations":NaN}', 'header')
        self.assertIn('unreadable header', str(caught.exception))


    # An expiry is read as the canonical's Number() reads it. Each row is a
    # text and the seconds from now to its renew time there: `never`, a
    # count, or `1e30` for a time past any process.
    EXPIRIES = (
        ('plain', '3600', '3540'),
        ('spaces', ' 3600 ', '3540'),
        ('tabnl', '\t3600\n', '3540'),
        ('lead-nbsp', '\u00a03600', '3540'),
        ('trail-ideosp', '3600\u3000', '3540'),
        ('lead-feff', '\ufeff3600', '3540'),
        ('lead-ls', '\u20283600', '3540'),
        ('lead-nel', '\u00853600', 'never'),
        ('trail-nel', '3600\u0085', 'never'),
        ('lead-zwsp', '\u200b3600', 'never'),
        ('hex', '0x10', '1'),
        ('hex-upper', '0X1F4', '440'),
        ('hex-spaces', ' 0x1F4 ', '440'),
        ('octal', '0o1750', '940'),
        ('binary', '0b1111101000', '940'),
        ('hex-neg', '-0x10', 'never'),
        ('hex-plus', '+0x10', 'never'),
        ('hex-empty', '0x', 'never'),
        ('hex-float', '0x1p10', 'never'),
        ('octal-bad', '0o8', 'never'),
        ('binary-bad', '0b2', 'never'),
        ('exp', '1e3', '940'),
        ('exp-upper', '1E3', '940'),
        ('exp-plus', '1e+3', '940'),
        ('exp-neg', '1e-3', '1'),
        ('exp-empty', '1e', 'never'),
        ('exp-only', 'e3', 'never'),
        ('point-lead', '.5e4', '4940'),
        ('point-trail', '5000.', '4940'),
        ('point-trail-exp', '5.e3', '4940'),
        ('point-only', '.', 'never'),
        ('half', '0.5', '1'),
        ('plus', '+3600', '3540'),
        ('minus', '-3600', 'never'),
        ('plus-only', '+', 'never'),
        ('plus-space', '+ 3600', 'never'),
        ('two-signs', '--3600', 'never'),
        ('infinity', 'Infinity', 'never'),
        ('plus-infinity', '+Infinity', 'never'),
        ('minus-infinity', '-Infinity', 'never'),
        ('infinity-lower', 'infinity', 'never'),
        ('inf', 'inf', 'never'),
        ('nan-lower', 'nan', 'never'),
        ('nan', 'NaN', 'never'),
        ('underscore', '1_000', 'never'),
        ('suffix-d', '1000d', 'never'),
        ('suffix-f', '1000f', 'never'),
        ('suffix-n', '1000n', 'never'),
        ('suffix-l', '1000L', 'never'),
        ('arabic-digits', '\u0661\u0660\u0660\u0660', 'never'),
        ('fullwidth-digits', '\uff11\uff10\uff10\uff10', 'never'),
        ('empty', '', 'never'),
        ('blank', '   ', 'never'),
        ('comma-group', '1,000', 'never'),
        ('comma-point', '1000,5', 'never'),
        ('trailing-text', '3600abc', 'never'),
        ('inner-space', '36 00', 'never'),
        ('huge-exp', '1e400', 'never'),
        ('big', '1e30', '1e30'),
        ('big-digits', '1000000000000000000000000000000', '1e30'),
        ('lead-zeros', '00500', '440'),
        ('zero', '0', 'never'),
        ('neg-zero', '-0', 'never'),
        ('true-text', 'true', 'never'),
        ('null-text', 'null', 'never'),
    )

    def test_an_expiry_is_read_as_number_reads_it(self):
        import math
        import time

        from voxgig_sekreto.plugins.azuresecrets import AzuresecretsProvider

        store = AzuresecretsProvider()
        numbers = (
            ('num-3600', 3600, '3540'), ('num-1.5', 1.5, '1'), ('num-1e30', 1e30, '1e30'),
            ('num-0', 0, 'never'), ('num-neg', -5, 'never'), ('num-inf', float('inf'), 'never'))

        def lead(value):
            at = store.expiry(value)
            ahead = at - time.time()
            if math.isinf(at) and 0 < at:
                return 'never'
            if not 0 < ahead:
                return 'past'
            return '1e30' if 1e9 <= ahead else str(round(ahead))

        apart = [
            label + ': ' + wanted + ', not ' + lead(value)
            for label, value, wanted in self.EXPIRIES + numbers if wanted != lead(value)]
        self.assertEqual([], apart)

        for text in ('9' * 1000, '0x' + 'f' * 1000, '1e' + '9' * 1000, '-' + '9' * 1000):
            self.assertNotEqual('past', lead(text), 'a text of a thousand characters')

        zeros = '0' * 1000
        self.assertEqual('3540', lead('0.' + zeros + '36e1004'), 'a thousand zeros after the point')
        self.assertEqual('3540', lead('36' + zeros + 'e-998'), 'a thousand zeros before it')
        self.assertEqual('never', lead('1e-' + '9' * 1000))
        self.assertEqual('never', lead('1.7976931348623159e308'), 'past the largest float')
        self.assertEqual('never', lead('0x' + 'f' * 256))

        # A reader that goes back over the digits takes most of a minute.
        began = time.process_time()
        self.assertEqual('never', lead('9' * 60000 + 'x'))
        self.assertLess(time.process_time() - began, 10, 'seconds for a long text')

        # In milliseconds these are past a float in the canonical, which is
        # never there.
        for text in ('1.7976931348623157e308', '0x' + 'f' * 255):
            self.assertIn(lead(text), ('1e30', 'never'))

        # json.loads reads a whole number of any length as an int.
        self.assertEqual('never', lead(10 ** 400))
        self.assertEqual('never', lead(-10 ** 400))


if __name__ == '__main__':
    unittest.main()
