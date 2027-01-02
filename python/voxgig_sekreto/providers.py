# What a provider is, how a provider kind becomes a voxgig/plugin
# definition - and the four BUILT-IN kinds.
#
# A provider answers one question: "do you have this secret?" It returns
# the value, or None to mean "ask the next one". Nothing else about a
# provider is visible to the caller - which is the point: an app reads
# `api.token` and never learns whether it came from the environment, a
# .env file, HashiCorp Vault or a boru vault.
#
# Two failure shapes, and they are never interchangeable. A store that
# does not hold the secret is a MISS (None) - the chain carries on. A
# store that could not answer - bad credentials, unreachable host,
# missing configuration - is an ERROR: falling through there would
# quietly reach for a weaker store.
#
# THIS MODULE IMPORTS NO urllib, NO hashlib AND NO subprocess. What makes
# a kind built in is that it needs nothing of the platform beyond reading
# a local file; every kind that opens a socket, signs a request or spawns
# a process is a plugin under plugins/, its own module, imported only by
# a program that names it (docs/design/plugin-providers.md).
#
# A port of typescript/src/provider/support.ts and
# typescript/src/provider/builtin.ts, which are canonical.

import os

from voxgig_plugin import PluginError

from .sekreto import SekretoError, envkey, parsedotenv


class Provider:
    """A source of secrets. `lookup` returns the value or None."""

    def lookup(self, name):
        raise NotImplementedError

    def describe(self):
        raise NotImplementedError


class _Environ:
    """The `get` of `os.environ`, as UTF-8 text whatever the locale.
    Internal: the kinds and this port's own tool read the environment
    through it, and it is no part of the API.

    Python decodes the environment by the locale, and turns a byte that is
    no text there into a lone surrogate. This reads the bytes where the
    platform keeps them, and replaces such a byte as the canonical does.
    The bytes stand only for what `os.environ` itself read from them: a
    mapping that a program puts in its place answers for itself."""

    def get(self, name, default=None):
        if os.supports_bytes_environ and isinstance(name, str):
            try:
                key = name.encode('utf-8')
                held = os.environ.get(os.fsdecode(key))
                value = os.environb.get(key)
                if isinstance(held, str) and os.fsencode(held) == value:
                    return value.decode('utf-8', 'replace')
            except UnicodeError:
                # A name or a value that no variable here can have.
                pass

        return os.environ.get(name, default)


_environ = _Environ()


def textof(raw):
    """Bytes as the canonical port reads them: U+FFFD for what is not UTF-8,
    and a line end as it is."""
    return raw.decode('utf-8', 'replace')


def systembytes(text):
    """An argument or a variable of a child as the system is given it: UTF-8
    whatever the locale, with the byte that Python read as a lone surrogate.
    Where the system takes no bytes it stays text. Internal, as `_environ`
    is."""
    if os.supports_bytes_environ and isinstance(text, str):
        try:
            return text.encode('utf-8', 'surrogateescape')
        except UnicodeError:
            # Nothing here can have such a name, and Python says so itself.
            pass

    return text


def pathof(text, suffix=''):
    """The path of the file that `text` names, with `suffix` on its last
    name. Internal, as `_environ` is.

    A name is UTF-8 whatever the locale. Python writes one by the locale, and
    so misses the file or refuses the name."""
    raw = systembytes(text)

    if isinstance(raw, bytes) and not _ownname(text, raw):
        return raw + suffix.encode('ascii')

    return text + suffix if suffix else text


def _ownname(text, raw):
    """Is a name to be written as Python writes it? It is where that is UTF-8
    too, and where the file of that name is there and the UTF-8 one is
    not."""
    try:
        own = os.fsencode(text)
    except UnicodeError:
        return False

    return own == raw or (_missing(raw) and not _missing(own))


def _missing(path):
    try:
        os.stat(path)
    except (FileNotFoundError, NotADirectoryError):
        return True
    except OSError:
        pass

    return False


def filetext(file):
    with open(pathof(file), 'rb') as handle:
        return textof(handle.read())


class EnvProvider(Provider):
    """Environment variables: `api.token` from `API_TOKEN`."""

    def __init__(self, prefix=None, source=None):
        self.prefix = prefix
        self.source = source if source is not None else _environ

    def lookup(self, name):
        value = self.source.get(envkey(name, self.prefix))
        return None if value is None else str(value)

    def describe(self):
        return 'env' + (':' + self.prefix if self.prefix else '')


class DotenvProvider(Provider):
    """A `.env` file, read once, keyed exactly like the environment."""

    def __init__(self, file, prefix=None):
        self.file = file
        self.prefix = prefix
        self.values = None

    def load(self):
        if self.values is None:
            try:
                self.values = parsedotenv(filetext(self.file))
            except (FileNotFoundError, NotADirectoryError):
                # An absent file - or an absent directory - means "no
                # secrets here", exactly like FileProvider. Anything else
                # (permission denied, an unreadable mount) is a store that
                # could not answer, and swallowing it would fall through to
                # a weaker store.
                self.values = {}
            except OSError as err:
                raise SekretoError(
                    'sekreto: dotenv provider cannot read ' + self.file + ': ' + str(err)
                )
        return self.values

    def lookup(self, name):
        return self.load().get(envkey(name, self.prefix))

    def describe(self):
        return 'dotenv:' + self.file


class MemoryProvider(Provider):
    """Literal values, keyed like environment variables. The spec uses this
    to test chain behaviour without touching the outside world."""

    def __init__(self, values, prefix=None):
        self.values = values or {}
        self.prefix = prefix

    def lookup(self, name):
        return self.values.get(envkey(name, self.prefix))

    def describe(self):
        return 'memory' + (':' + self.prefix if self.prefix else '')


class FileProvider(Provider):
    """A directory of one-secret-per-file entries, keyed like the
    environment: `api.token` reads `<dir>/API_TOKEN`.

    This is the shape of a mounted Kubernetes Secret, a Docker or Swarm
    secret, and a systemd credentials directory, so those all work with no
    further configuration. One trailing newline is stripped - tools that
    write these files disagree about it, and a newline is never part of a
    secret on purpose.
    """

    def __init__(self, dir, prefix=None):
        self.dir = dir
        self.prefix = prefix

    def lookup(self, name):
        file = os.path.join(self.dir, envkey(name, self.prefix))

        try:
            text = filetext(file)
        except (FileNotFoundError, NotADirectoryError):
            # An absent file - or an absent directory - means "no secrets
            # here", exactly like a missing .env. Anything else (permission
            # denied, an unreadable mount) is a store that could not answer.
            return None
        except OSError as err:
            raise SekretoError(
                'sekreto: file provider cannot read ' + file + ': ' + str(err)
            )

        if text.endswith('\r\n'):
            return text[:-2]
        if text.endswith('\n'):
            return text[:-1]
        return text

    def describe(self):
        return 'file:' + self.dir


# --- providers as voxgig/plugin definitions -------------------------------

# The export key under which a provider definition publishes the provider
# it built. `Sekreto` reads `<ref>/provider` off the host.
PROVIDER_EXPORT = 'provider'

# The voxgig/plugin error code a SekretoError travels under when it is
# raised inside a definition's `define`.
#
# plugin wraps a code-less error raised by a callback as
# `plugin_define_failed`, and keeps an error that already carries a code.
# A provider that refuses its own configuration - `kv: 3`, a missing
# project - raises a SekretoError, and that message is pinned by the spec
# byte for byte, so it must come back out of the host exactly as it went
# in. `providerplugin` gives it this code on the way in; `Sekreto` turns
# it back into a SekretoError on the way out.
ERROR_CODE = 'sekreto_error'


def providerplugin(kind, make):
    """A provider kind, as a voxgig/plugin definition.

    This is the whole bridge between the two libraries. The definition's
    `name` is the `kind` a spec names; its `define` reads the spec as
    `inst.options`, builds the provider with `make`, and exports it.
    Nothing runs at `activate`: a provider opens nothing until its first
    lookup, so there is nothing to capture - a provider that does hold a
    resource acquires it there and lets the instance scope unwind it.

    Every built-in and every plugin is made this way, so a custom
    provider kind is one call:

        providerplugin('mystore', lambda spec: MyStore(spec.get('addr')))
    """
    def define(inst):
        try:
            provider = make(inst.options)
        except SekretoError as err:
            raise PluginError(ERROR_CODE, str(err), {'ref': inst.ref, 'cause': str(err)})
        inst.export(PROVIDER_EXPORT, provider)

    return {'name': kind, 'define': define}


# The four built-in provider kinds - the same four in every port. What
# makes a kind built in is that it needs nothing of the platform beyond
# reading a local file: no socket, no TLS, no crypto, no child process.
BUILTINS = [
    providerplugin('env', lambda spec: EnvProvider(spec.get('prefix'))),
    providerplugin('memory', lambda spec: MemoryProvider(spec.get('values') or {}, spec.get('prefix'))),
    providerplugin('dotenv', lambda spec: DotenvProvider(spec.get('file') or '.env', spec.get('prefix'))),
    providerplugin('file', lambda spec: FileProvider(spec.get('dir') or '', spec.get('prefix'))),
]

# Every kind this library ships, built in or as a plugin, so that an
# unknown kind can be told from a plugin that was not loaded.
KINDS = {
    'builtin': ['env', 'memory', 'dotenv', 'file'],
    'plugin': [
        'hashicorp', 'boru', 'awssecrets', 'awsparams', 'gcpsecrets',
        'azuresecrets', 'onepassword', 'doppler', 'infisical', 'secretspec',
        'minivault',
    ],
}
