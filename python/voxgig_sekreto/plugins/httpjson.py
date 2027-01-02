# The HTTP half of every plugin that speaks to a store over the wire, in
# one place and OUTSIDE the core: a chain of built-ins never imports this
# module. One JSON round-trip, bounded in time and in size, refusing
# redirects and ignoring proxies; and the small helpers every store client
# needs. A port of typescript/plugins/httpjson.ts.

import http.client
import re
import urllib.error
import urllib.parse
import urllib.request

from ..addr import splitaddr
from ..sekreto import SekretoError, readjson


# How long any single vault round-trip may take before it is treated as
# unreachable, in seconds. Ports carry the same bound.
_HTTP_TIMEOUT = 10

# How much of a response body will be read before the store is treated as
# having answered incoherently. Ports carry the same bound.
#
# Far above anything real - the largest legitimate payload this library
# fetches is Doppler's whole-config download, measured in kilobytes. A bound
# is needed because the TIMEOUT is not one: ten seconds on a loopback or
# datacentre link is gigabytes, and the body is accumulated in memory before
# it is parsed. This runs on an application's startup path, so the failure is
# the application never starting.
_HTTP_MAXBODY = 8 * 1024 * 1024

_LENGTH = re.compile(r'[ \t]*[0-9]+[ \t]*\Z')


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect handler that refuses to follow: a vault API never
    legitimately redirects, and following one would resend the vault token
    to the redirect's host."""

    def redirect_request(self, *args, **kwargs):
        return None


# A secrets client dials the address it was configured with and nowhere
# else. urllib installs a ProxyHandler from the environment by default, and
# its proxy resolution does NOT exempt loopback - so with http_proxy set,
# `X-Vault-Token` for a local dev vault went, in the clear, to whatever that
# variable named. checkaddr permits plaintext to loopback precisely because
# nothing leaves the machine; an environment variable it cannot see must not
# be able to make that false. An empty ProxyHandler turns the whole
# mechanism off.
_opener = urllib.request.build_opener(_NoRedirect, urllib.request.ProxyHandler({}))


def headervalue(name, value, url):
    """A header's value as it is sent, without the blanks at its ends. Refused
    where it is not printable ASCII: http.client sends past it as Latin-1, and
    its own refusal quotes the value.

    Internal: the port's own tool sends its token so."""
    text = value.decode('latin-1') if isinstance(value, bytes) else str(value)
    sent = text.strip('\t\n\r ')
    if re.search(r'[^\t -~]', sent):
        raise SekretoError(
            'sekreto: cannot send the ' + name + ' header to ' + url.split('?')[0]
            + ': it holds a character that no header can carry')
    return sent


def _framed(response):
    """Whether the body that was read is the one its head names. http.client
    takes a sign and underscores in a length, the first of two, and a body
    that broke off."""
    lengths = response.headers.get_all('content-length')
    if lengths is None:
        return True
    return (1 == len(lengths)
            and 'transfer-encoding' not in response.headers
            and _LENGTH.match(lengths[0]) is not None
            and 0 == response.length)


def _roundtrip(request):
    """The status of one exchange, its raw body, and whether that is whole."""
    try:
        # No redirects (a followed one carries X-Vault-Token to the target,
        # which checkaddr cannot see) and a bounded wait (an accepted-but-
        # silent endpoint must not hang the caller forever). A 3xx surfaces
        # as an HTTPError below and is treated as a store error.
        with _opener.open(request, timeout=_HTTP_TIMEOUT) as response:
            return response.status, response.read(_HTTP_MAXBODY + 1), _framed(response)
    except urllib.error.HTTPError as err:
        return err.code, err.read(_HTTP_MAXBODY + 1), _framed(err.fp)


def fetchjson(method, url, headers, body=None, refuse=None):
    """One JSON round-trip, returning (status, parsed-json-or-None).

    A 404 is a normal answer here, not an exception: callers decide on
    status. Network failure is always an error - an unreachable store is a
    store that could not answer.

    `refuse(method, url)` is asked first: an exception it returns is raised
    as it is, before anything is opened, and None lets the request go.
    """
    refused = None if refuse is None else refuse(method, url)
    if refused is not None:
        raise refused

    splitaddr(url.split('?')[0])

    data = None if body is None else body.encode('utf8')
    try:
        request = urllib.request.Request(url, data=data, method=method)
    except ValueError:
        raise SekretoError(
            'sekreto: not a valid http(s) address: ' + url.split('?')[0]) from None

    for name, value in headers.items():
        request.add_header(name, headervalue(name, value, url))

    try:
        status, raw, whole = _roundtrip(request)
    except OSError as err:
        # A URLError only for what fails while the request is sent: a silent
        # store or a dropped connection raises the system's own error.
        why = err.reason if isinstance(err, urllib.error.URLError) else err
        raise SekretoError('sekreto: cannot reach ' + url.split('?')[0] + ': ' + str(why))
    except (http.client.HTTPException, ValueError) as err:
        # Named, never quoted: these repeat what was sent or answered, and
        # that may be a token or a secret.
        raise SekretoError(
            'sekreto: cannot reach ' + url.split('?')[0] + ': ' + type(err).__name__
        ) from None

    # One byte over the bound is enough to know it was exceeded. An endless
    # body is a store that could not answer, so this raises rather than
    # returning a miss - the latter would fall through to a weaker store on
    # an attacker's cue.
    if _HTTP_MAXBODY < len(raw):
        raise SekretoError('sekreto: oversized response from ' + url.split('?')[0])
    if not whole:
        raise SekretoError('sekreto: malformed response from ' + url.split('?')[0])

    text = raw.decode('utf8', 'replace')

    try:
        return status, readjson(text)
    except ValueError:
        # A success status promised JSON; a body that does not parse means
        # the store could not answer coherently, and treating it as a miss
        # would fall through to a weaker store. Error statuses may carry
        # any body - they are decided on status alone.
        if 200 == status:
            raise SekretoError('sekreto: malformed response from ' + url.split('?')[0])
        return status, None


def dig(value, *keys):
    """What an answer holds under the keys, one object in another. None
    where a step is no object, as in an answer of another shape."""
    for key in keys:
        value = value.get(key) if isinstance(value, dict) else None
    return value


def urlpart(text):
    """One URL component, escaped the way encodeURIComponent does it -
    the addresses built here must match the canonical port's byte for
    byte."""
    return urllib.parse.quote(str(text), safe="-_.!~*'()")


# JavaScript's white space, which Number() trims: U+FEFF is in it, and
# U+0085 is not. Internal: the port's own tool reads it.
JSSPACE = (
    '\t\n\x0b\x0c\r \xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009'
    '\u200a\u2028\u2029\u202f\u205f\u3000\ufeff')

_DECIMAL = re.compile(r'[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?\Z')
_RADIX = re.compile(r'0(?:[xX]([0-9a-fA-F]+)|[oO]([0-7]+)|[bB]([01]+))\Z')


def _wholefloat(whole):
    try:
        return float(whole)
    except OverflowError:
        return float('inf') if 0 < whole else float('-inf')


def _textnumber(text):
    text = text.strip(JSSPACE)
    if '' == text:
        return 0.0

    radix = _RADIX.match(text)
    if radix:
        digits, base = next(
            (found, base) for found, base in zip(radix.groups(), (16, 8, 2)) if found)
        return _wholefloat(int(digits, base))

    if text in ('Infinity', '+Infinity'):
        return float('inf')
    if '-Infinity' == text:
        return float('-inf')

    return float(text) if _DECIMAL.match(text) else float('nan')


def tonumber(value):
    """The canonical port's Number() as an expiry needs it. Text is read
    by Number()'s own grammar, and text that is no number there is NaN,
    which is no expiry. A value that is neither text nor a number is 0."""
    if isinstance(value, str):
        return _textnumber(value)
    if isinstance(value, int):
        return _wholefloat(value)
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0
