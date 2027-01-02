# The hashicorp plugin: HashiCorp Vault, and OpenBao. Needs HTTPS, and
# the filesystem for a kubernetes service-account JWT. A port of
# typescript/plugins/hashicorp.ts.
import time

from ..addr import checkaddr
from ..sekreto import SekretoError, vaultref, writejson
from ..providers import Provider, filetext, providerplugin
from .httpjson import dig, fetchjson, tonumber


def kvof(given):
    """The KV version a spec names. None given is 2, as are JavaScript's
    other falsy values, and of the rest the numbers 1 and 2 alone are
    versions: True is not 1 here, and '1' is a text."""
    isnum = isinstance(given, (int, float)) and not isinstance(given, bool)
    isnan = isnum and given != given

    if given is None or given is False or '' == given or isnan or (isnum and 0 == given):
        return 2

    if isnum and given in (1, 2):
        return int(given)

    # A version typo like kv: 3 must not quietly behave as v2 and turn
    # its 404s into misses; there is nothing safe to assume it meant.
    if isinstance(given, str):
        text = given
    elif isinstance(given, float) and given.is_integer():
        text = str(int(given))
    else:
        try:
            text = writejson(given)
        except (TypeError, ValueError, RecursionError):
            # JSON has no text for it, so its type is named.
            text = type(given).__name__

    raise SekretoError('sekreto: hashicorp: unsupported kv version: ' + text)


class HashicorpProvider(Provider):
    """HashiCorp Vault.

    KV v2 (the default): `api.token` reads `{addr}/v1/{mount}/data/api`
    and takes the `token` field of `data.data`. KV v1 (`kv: 1`) reads
    `{addr}/v1/{mount}/api` and takes the field of `data`. A 404 means
    "not here" - a miss - so a vault can sit in a chain with fallbacks.

    A Vault Enterprise namespace rides the X-Vault-Namespace header, on
    logins as well as reads.

    Instead of being handed a token, the provider can log in: Kubernetes
    auth (the pod's service-account JWT, from its conventional path) or
    AppRole. A failed login is an error, never a miss - it means this
    store could not answer at all.
    """

    def __init__(self, addr, token, mount=None, kv=None, vaultnamespace=None, auth=None,
                 refuse=None):
        self.addr = addr
        self.refuse = refuse
        self.mount = mount or 'secret'
        self.kv = kvof(kv)
        self.vaultnamespace = vaultnamespace
        self.auth = auth

        # The working token: a configured token is kept forever, a logged-in
        # token is renewed shortly before its lease runs out - a long-running
        # process must not keep presenting a token the vault already expired.
        self.livetoken = None if '' == token else token
        self.renewat = float('inf')

    def baseheaders(self):
        headers = {}
        if self.vaultnamespace:
            headers['X-Vault-Namespace'] = self.vaultnamespace
        return headers

    def login(self):
        auth = self.auth
        if not auth:
            raise SekretoError('sekreto: hashicorp: no token and no auth method')

        method = auth.get('method')
        mount = auth.get('mount') or method
        url = self.addr.rstrip('/') + '/v1/auth/' + str(mount) + '/login'

        if 'kubernetes' == method:
            jwt = auth.get('jwt')
            if jwt is None:
                file = (
                    auth.get('jwtfile')
                    or '/var/run/secrets/kubernetes.io/serviceaccount/token'
                )
                try:
                    jwt = filetext(file).strip()
                except OSError:
                    raise SekretoError('sekreto: hashicorp: cannot read jwt file ' + file)
            body = {'role': auth.get('role') or '', 'jwt': jwt}
        elif 'approle' == method:
            body = {
                'role_id': auth.get('roleid') or '',
                'secret_id': auth.get('secretid') or '',
            }
        else:
            raise SekretoError(
                'sekreto: hashicorp: unknown auth method: ' + str(method)
            )

        status, resbody = fetchjson(
            'POST', url, self.baseheaders(), writejson(body), self.refuse
        )

        got = dig(resbody, 'auth', 'client_token')
        if 200 != status or not got:
            raise SekretoError(
                'sekreto: hashicorp login failed: ' + str(status) + ': ' + url
            )

        lease = tonumber(dig(resbody, 'auth', 'lease_duration'))
        self.renewat = time.time() + max(lease - 60, 1) if 0 < lease else float('inf')

        return str(got)

    def lookup(self, name):
        checkaddr(self.addr)

        if self.livetoken is None or time.time() >= self.renewat:
            self.livetoken = self.login()

        ref = vaultref(name)
        base = self.addr.rstrip('/') + '/v1/' + self.mount
        url = base + '/' + ref['path'] if 1 == self.kv else base + '/data/' + ref['path']

        headers = self.baseheaders()
        headers['X-Vault-Token'] = self.livetoken

        status, body = fetchjson('GET', url, headers, None, self.refuse)

        if 404 == status:
            return None

        if 200 != status:
            raise SekretoError('sekreto: hashicorp error: ' + str(status) + ': ' + url)

        data = dig(body, 'data') if 1 == self.kv else dig(body, 'data', 'data')
        value = dig(data, ref['field'])

        return None if value is None else str(value)

    def describe(self):
        return 'hashicorp:' + self.addr + '/' + self.mount


def _make(spec):
    return HashicorpProvider(
        spec.get('addr') or '',
        spec.get('token') or '',
        spec.get('mount'),
        spec.get('kv'),
        spec.get('vaultnamespace'),
        spec.get('auth'),
        spec.get('refuse'),
    )


# The plugin: the `hashicorp` provider kind, as a voxgig/plugin definition.
hashicorp = providerplugin('hashicorp', _make)
