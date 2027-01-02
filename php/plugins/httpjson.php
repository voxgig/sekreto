<?php

/**
 * The HTTP half of every plugin that speaks to a store over the wire, in
 * one place and OUTSIDE the core: a chain of built-ins never requires this
 * file.
 *
 * One JSON round-trip, bounded in time and in size, refusing redirects and
 * ignoring proxies. A port of typescript/plugins/httpjson.ts.
 */

declare(strict_types=1);

namespace Voxgig\Sekreto\Plugins;

require_once __DIR__ . '/../src/Sekreto.php';
require_once __DIR__ . '/../src/Addr.php';

use Voxgig\Sekreto\SekretoError;

use function Voxgig\Sekreto\splitaddr;

/**
 * JavaScript's white space, which Number() trims, as the bytes of its UTF-8
 * form. U+FEFF is in it, and U+0085 is not.
 *
 * @internal
 */
const JSSPACES = [
    ' ', "\t", "\n", "\x0B", "\f", "\r", "\u{A0}", "\u{1680}", "\u{2000}", "\u{2001}", "\u{2002}",
    "\u{2003}", "\u{2004}", "\u{2005}", "\u{2006}", "\u{2007}", "\u{2008}", "\u{2009}", "\u{200A}",
    "\u{2028}", "\u{2029}", "\u{202F}", "\u{205F}", "\u{3000}", "\u{FEFF}",
];

const DECIMAL = '/\\A(?:[0-9]++(?:\\.[0-9]*+)?|\\.[0-9]++)(?:[eE][+-]?[0-9]++)?\\z/';
const RADIXED = '/\\A0(?:[xX][0-9a-fA-F]++|[oO][0-7]++|[bB][01]++)\\z/';

/**
 * Where the white space that $text starts with ends. The port's own tool
 * reads VAULT_KV with it.
 *
 * @internal
 */
function spaceend(string $text): int
{
    $at = 0;
    while (true) {
        $head = substr($text, $at, 3);
        $size = 0;
        foreach (JSSPACES as $space) {
            if (str_starts_with($head, $space)) {
                $size = strlen($space);
                break;
            }
        }

        if (0 === $size) {
            return $at;
        }
        $at += $size;
    }
}

function spacestart(string $text, int $from): int
{
    $at = strlen($text);
    while (true) {
        $size = 0;
        foreach (JSSPACES as $space) {
            $width = strlen($space);
            $fits = $from <= $at - $width;
            if ($fits && 0 === substr_compare($text, $space, $at - $width, $width)) {
                $size = $width;
                break;
            }
        }

        if (0 === $size) {
            return $at;
        }
        $at -= $size;
    }
}

/** Text as the canonical's Number() reads it: NAN where it is no number there. */
function textnumber(string $text): float
{
    $from = spaceend($text);
    $literal = substr($text, $from, spacestart($text, $from) - $from);
    if ('' === $literal) {
        return 0.0;
    }

    if (1 === preg_match(RADIXED, $literal)) {
        $digits = substr($literal, 2);

        return (float) match (strtolower($literal[1])) {
            'x' => hexdec($digits),
            'o' => octdec($digits),
            default => bindec($digits),
        };
    }

    $sign = '-' === $literal[0] ? -1.0 : 1.0;
    if ('-' === $literal[0] || '+' === $literal[0]) {
        $literal = substr($literal, 1);
    }
    if ('Infinity' === $literal) {
        return $sign * INF;
    }

    return 1 === preg_match(DECIMAL, $literal) ? $sign * (float) $literal : NAN;
}

/**
 * An expiry in seconds, as the canonical's Number() reads it. NAN is no
 * expiry.
 */
function lifetime(mixed $expires): float
{
    return is_string($expires) ? textnumber($expires) : (float) $expires;
}

/**
 * Join a chunked body back together, or null where its chunks do not add up:
 * a hex size (any `;` extension dropped), CRLF, that many bytes, CRLF, until
 * a size of zero. The http wrapper's own reader hands over what is left of a
 * body that broke off as if it were whole.
 */
function dechunk(string $raw): ?string
{
    $out = '';
    $at = 0;

    while (false !== ($stop = strpos($raw, "\r\n", $at))) {
        $digits = trim(explode(';', substr($raw, $at, $stop - $at), 2)[0], " \t");

        // hexdec passes over what is no digit.
        if (1 !== preg_match('/\A[0-9A-Fa-f]+\z/', $digits)) {
            return null;
        }

        $size = hexdec($digits);
        if (0 === $size) {
            return $out;
        }

        // A float where it is past the largest int.
        if (strlen($raw) - $stop - 4 < $size) {
            return null;
        }

        $out .= substr($raw, $stop + 2, $size);
        $at = $stop + 2 + $size + 2;
    }

    return null;
}

/**
 * The body by the headers that say where it ends, or null where it is not
 * what they say.
 *
 * @param array<int, string> $head
 */
function framed(array $head, string $raw): ?string
{
    $held = ['content-length' => [], 'transfer-encoding' => []];
    foreach ($head as $line) {
        [$name, $value] = explode(':', $line, 2) + [1 => ''];
        $held[strtolower($name)][] = trim($value, " \t");
    }

    $lengths = $held['content-length'];
    $encodings = $held['transfer-encoding'];

    if ([] === $lengths) {
        $chunked = str_contains(strtolower(implode(',', $encodings)), 'chunked');
        return $chunked ? dechunk($raw) : $raw;
    }

    if (
        1 !== count($lengths) || [] !== $encodings
        || 1 !== preg_match('/\A[0-9]+\z/', $lengths[0])
        || strlen($raw) < (float) $lengths[0]
    ) {
        return null;
    }

    return substr($raw, 0, (int) $lengths[0]);
}

/**
 * The headers as they are sent, a value without the blanks at its ends.
 * Refused where one is not printable ASCII. They come as a list, since the
 * trace of an error shows how a text argument starts, and a list as `Array`.
 *
 * @param array<int, string> $headers
 * @return array<int, string>
 */
function sendable(array $headers, string $url): array
{
    $sent = [];
    foreach ($headers as $line) {
        [$name, $value] = explode(':', $line, 2);
        $value = trim($value, "\t\n\r ");

        if (1 === preg_match('/[^\t -~]/', $value)) {
            throw new SekretoError(
                'sekreto: cannot send the ' . $name . ' header to ' . explode('?', $url)[0]
                . ': it holds a character that no header can carry'
            );
        }

        $sent[] = $name . ': ' . $value;
    }

    return $sent;
}

/**
 * One JSON round-trip, returning [status, decoded-json-or-null].
 *
 * A 404 is a normal answer here, not a failure: it means the store does not
 * hold this secret. Network failure is always an error - an unreachable
 * store is a store that could not answer. Uses the stream wrapper so that
 * no extension beyond the default build is required. `$refuse` is asked
 * first: a Throwable it returns is thrown as it is, before anything opens.
 *
 * @param array<int, string> $headers
 * @param (callable(string, string): ?\Throwable)|null $refuse
 * @return array{0: int, 1: mixed}
 */
function fetchjson(
    string $method,
    string $url,
    array $headers,
    ?string $body = null,
    ?callable $refuse = null
): array {
    $refused = null === $refuse ? null : $refuse($method, $url);
    if (null !== $refused) {
        throw $refused;
    }

    // Put together again, as PHP takes no port with zeros in front of it.
    [$host, $port] = splitaddr(explode('?', $url)[0]);
    $scheme = substr($url, 0, strpos($url, '://') + 3);
    $path = substr($url, strlen($scheme) + strcspn($url, '/?#', strlen($scheme)));
    $dialled = $scheme . $host . ':' . $port . $path;

    $options = [
        'method' => $method,
        'header' => implode("\r\n", sendable($headers, $url)),
        // Read the body of an error response rather than throwing it away.
        'ignore_errors' => true,
        'timeout' => 10,
        'follow_location' => 0,
        'max_redirects' => 0,
        // Left on, it drops the header that names the chunks.
        'auto_decode' => false,
    ];

    if (null !== $body) {
        $options['content'] = $body;
    }

    $stream = @fopen($dialled, 'rb', false, stream_context_create(['http' => $options]));

    if (false === $stream) {
        throw new SekretoError('sekreto: cannot reach ' . explode('?', $url)[0]);
    }

    // maxlen + 1: an endless body would otherwise be accumulated in memory
    // until the deadline, which on a loopback or datacentre link is
    // gigabytes. One byte over the bound is enough to know it was exceeded.
    $text = (string) @stream_get_contents($stream, HTTP_MAXBODY + 1);
    $meta = stream_get_meta_data($stream);
    fclose($stream);

    if ($meta['timed_out']) {
        throw new SekretoError('sekreto: cannot reach ' . explode('?', $url)[0] . ': timed out');
    }

    // An endless body is a store that could not answer, so this raises
    // rather than returning a miss - the latter would fall through to a
    // weaker store on an attacker's cue.
    if (HTTP_MAXBODY < strlen($text)) {
        throw new SekretoError('sekreto: oversized response from ' . explode('?', $url)[0]);
    }

    $line = $meta['wrapper_data'][0] ?? '';
    if (1 !== preg_match('#\AHTTP/1\.[01] ([0-9]{3})(?: |\z)#', $line, $match)) {
        throw new SekretoError('sekreto: malformed response from ' . explode('?', $url)[0]);
    }
    $status = (int) $match[1];

    $text = framed($meta['wrapper_data'], $text);
    if (null === $text) {
        throw new SekretoError('sekreto: malformed response from ' . explode('?', $url)[0]);
    }

    $parsed = json_decode($text, true);

    if (null === $parsed && JSON_ERROR_NONE !== json_last_error()) {
        // A success status promised JSON; a body that does not parse means
        // the store could not answer coherently, and treating it as a miss
        // would fall through to a weaker store. Error statuses may carry
        // any body - they are decided on status alone.
        if (200 === $status) {
            throw new SekretoError('sekreto: malformed response from ' . explode('?', $url)[0]);
        }
        $parsed = null;
    }

    return [$status, $parsed];
}

/**
 * GET a URL, returning [status, decoded-json-or-null].
 *
 * @param array<int, string> $headers
 * @return array{0: int, 1: mixed}
 */
function httpget(string $url, array $headers, ?callable $refuse = null): array
{
    return fetchjson('GET', $url, $headers, null, $refuse);
}

/**
 * How much of a response body will be read before the store is treated as
 * having answered incoherently. Ports carry the same bound.
 *
 * Far above anything real - the largest legitimate payload this library
 * fetches is Doppler's whole-config download, measured in kilobytes. A bound
 * is needed because the TIMEOUT is not one: ten seconds on a loopback or
 * datacentre link is gigabytes, and the body is accumulated in memory before
 * it is parsed. This runs on an application's startup path, so the failure is
 * the application never starting.
 */
const HTTP_MAXBODY = 8 * 1024 * 1024;
