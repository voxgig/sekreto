<?php

/**
 * What a provider is, how a provider kind becomes a voxgig/plugin
 * definition - and the four BUILT-IN kinds.
 *
 * A provider answers one question: "do you have this secret?" It returns
 * the value, or null to mean "ask the next one". Nothing else about a
 * provider is visible to the caller - which is the point: an app reads
 * `api.token` and never learns whether it came from the environment, a
 * .env file, HashiCorp Vault or a boru vault.
 *
 * Two failure shapes, and they are never interchangeable. A store that
 * does not hold the secret is a MISS (null) - the chain carries on. A
 * store that could not answer - bad credentials, unreachable host,
 * missing configuration - is an ERROR: falling through there would
 * quietly reach for a weaker store.
 *
 * THIS FILE REQUIRES NOTHING UNDER plugins/, OPENS NO SOCKET, SPAWNS NO
 * PROCESS AND HASHES NOTHING. What makes a kind built in is that it needs
 * nothing of the platform beyond reading a local file; every kind that
 * opens a socket, signs a request, spawns a process or does cryptography
 * is a plugin under
 * plugins/, in its own file and its own namespace, required only by a
 * program that names it (docs/design/plugin-providers.md).
 *
 * A port of typescript/src/provider/support.ts and
 * typescript/src/provider/builtin.ts, which are canonical.
 */

declare(strict_types=1);

namespace Voxgig\Sekreto;

require_once __DIR__ . '/Sekreto.php';

use Voxgig\Plugin\Inst;
use Voxgig\Plugin\PluginError;

/** A source of secrets. `lookup` returns the value or null. */
interface Provider
{
    public function lookup(string $name): ?string;

    public function describe(): string;
}

/**
 * A store's file, whole: its text, or null for one that is not there.
 *
 * An absent file - or an absent directory - means "no secrets here".
 * Anything else (permission denied, a directory in the file's place, a
 * mount that has gone away) is a store that could not answer, and
 * swallowing it would fall through to a weaker store.
 *
 * The read runs under a handler of its own, so the reason reaches this
 * function whatever handler the application has set, and nothing is left
 * behind in error_get_last().
 */
function slurp(string $kind, string $file): ?string
{
    $why = null;

    set_error_handler(static function (int $level, string $message) use (&$why): bool {
        $why ??= $message;

        return true;
    });

    try {
        // PHP reads a directory as '' plus a notice, and some systems read
        // one as bytes, so it is refused before the read.
        clearstatcache(true, $file);
        if (is_dir($file)) {
            $why = 'Is a directory';
        } else {
            $text = file_get_contents($file);

            // Any raised error counts as a failed read, not only a false
            // return.
            if (false !== $text && null === $why) {
                return $text;
            }

            $why = unreadable($file, reason($why ?? 'unknown error'));
        }
    } finally {
        restore_error_handler();
    }

    if (null === $why) {
        return null;
    }

    throw new SekretoError("sekreto: $kind provider cannot read $file: $why");
}

/**
 * Why a read failed, or null where it failed for want of the file: nothing
 * at the path, or a parent that is not a directory.
 *
 * The system says which by number, and neither the process's language nor
 * an error handler changes a number. PHP's message is in the application's
 * language, and words a loop of links as "No such file or directory". Its
 * words decide only where PHP cannot ask for the number: without the posix
 * extension, as on Windows, and for a path a stream wrapper takes. There a
 * file path worded as absent is walked for links that never end.
 */
function unreadable(string $file, string $why): ?string
{
    $wrapped = str_contains($file, '://');

    if ($wrapped || !function_exists('posix_access')) {
        $want = wantof($why);

        if ('gone' === $want && !$wrapped && endless($file)) {
            return 'the path cannot be followed';
        }

        return null === $want ? $why : null;
    }

    if (posix_access($file)) {
        return $why;
    }

    $errno = posix_get_last_error();

    // ENOENT and ENOTDIR, the same numbers wherever there is POSIX.
    if (2 === $errno || 20 === $errno || underfile($file)) {
        return null;
    }

    // EIO is also PHP's own answer for a path it gives up on before it
    // asks the system, which is how a loop of links arrives here.
    return 5 === $errno ? 'the path cannot be followed' : $why;
}

/**
 * The want of a file these words name: `gone` for nothing at the path,
 * `underfile` for a parent that is not a directory, null for neither.
 *
 * The words are the system's, in English or in the language it speaks now,
 * which two reads that fail for want of a file give. A read of this file
 * that works shows those two failed for that and for no wider fault, such
 * as no descriptor left.
 */
function wantof(string $why): ?string
{
    if (str_contains($why, 'Not a directory')) {
        return 'underfile';
    }
    if (str_contains($why, 'No such file or directory')) {
        return 'gone';
    }

    [, $gone] = onebyte(__FILE__ . '.gone');
    [, $underfile] = onebyte(__FILE__ . '/gone');
    [$reads] = onebyte(__FILE__);

    if (!$reads) {
        return null;
    }

    return match ($why) {
        $gone => 'gone',
        $underfile => 'underfile',
        default => null,
    };
}

/**
 * A read of one byte under a handler of its own: whether it worked, and
 * the system's reason where it gave one.
 *
 * @return array{bool, ?string}
 */
function onebyte(string $file): array
{
    $why = null;

    set_error_handler(static function (int $level, string $message) use (&$why): bool {
        $why ??= $message;

        return true;
    });

    try {
        $read = file_get_contents($file, false, null, 0, 1);
    } finally {
        restore_error_handler();
    }

    return [false !== $read && null === $why, null === $why ? null : reason($why)];
}

/** PHP's warning carries the system's reason after its preamble. */
function reason(string $message): string
{
    return (string) preg_replace('/^.*Failed to open stream: /s', '', $message);
}

/**
 * Whether a path runs through links that never end. The system gives up
 * past forty links, and so does this. Only a path written with `/` is
 * walked.
 */
function endless(string $file): bool
{
    $at = str_starts_with($file, '/') ? '' : '.';
    $todo = explode('/', $file);

    for ($links = 0; [] !== $todo;) {
        $part = array_shift($todo);
        if ('' === $part || '.' === $part) {
            continue;
        }

        $next = $at . '/' . $part;
        if (!@is_link($next)) {
            $at = $next;
            continue;
        }

        $target = @readlink($next);
        if (!is_string($target)) {
            return false;
        }
        if (40 < ++$links) {
            return true;
        }

        $at = str_starts_with($target, '/') ? '' : $at;
        array_unshift($todo, ...explode('/', $target));
    }

    return false;
}

/**
 * Whether a path runs through something that is there and is not a
 * directory. PHP gives up on such a path before it asks the system, so no
 * number says so.
 */
function underfile(string $file): bool
{
    for ($at = dirname($file); !file_exists($at); $at = $up) {
        $up = dirname($at);
        if ($up === $at) {
            return false;
        }
    }

    return !is_dir($at);
}

/** Environment variables: `api.token` from `API_TOKEN`. */
class EnvProvider implements Provider
{
    /** @param array<string, string>|null $source */
    public function __construct(private ?string $prefix = null, private ?array $source = null)
    {
    }

    public function lookup(string $name): ?string
    {
        $key = Name::envkey($name, $this->prefix);

        if (null !== $this->source) {
            return $this->source[$key] ?? null;
        }

        $value = getenv($key);

        return false === $value ? null : $value;
    }

    public function describe(): string
    {
        return 'env' . ($this->prefix ? ':' . $this->prefix : '');
    }
}

/** A `.env` file, read once, keyed exactly like the environment. */
class DotenvProvider implements Provider
{
    /** @var array<string, string>|null */
    private ?array $values = null;

    public function __construct(private string $file, private ?string $prefix = null)
    {
    }

    /** @return array<string, string> */
    private function load(): array
    {
        if (null === $this->values) {
            $text = slurp('dotenv', $this->file);
            $this->values = null === $text ? [] : parsedotenv($text);
        }

        return $this->values;
    }

    public function lookup(string $name): ?string
    {
        return $this->load()[Name::envkey($name, $this->prefix)] ?? null;
    }

    public function describe(): string
    {
        return 'dotenv:' . $this->file;
    }
}

/**
 * Literal values, keyed like environment variables. The spec uses this to
 * test chain behaviour without touching the outside world.
 */
class MemoryProvider implements Provider
{
    /** @param array<string, string> $values */
    public function __construct(private array $values, private ?string $prefix = null)
    {
    }

    public function lookup(string $name): ?string
    {
        $value = $this->values[Name::envkey($name, $this->prefix)] ?? null;

        return null === $value ? null : (string) $value;
    }

    public function describe(): string
    {
        return 'memory' . ($this->prefix ? ':' . $this->prefix : '');
    }
}

/**
 * A directory of one-secret-per-file entries, keyed like the environment:
 * `api.token` reads `<dir>/API_TOKEN`.
 *
 * This is the shape of a mounted Kubernetes Secret, a Docker or Swarm
 * secret, and a systemd credentials directory, so those all work with no
 * further configuration. One trailing newline is stripped - tools that
 * write these files disagree about it, and a newline is never part of a
 * secret on purpose.
 */
class FileProvider implements Provider
{
    public function __construct(private string $dir, private ?string $prefix = null)
    {
    }

    public function lookup(string $name): ?string
    {
        $file = $this->dir . '/' . Name::envkey($name, $this->prefix);

        $text = slurp('file', $file);

        return null === $text ? null : preg_replace('/\r?\n\z/', '', $text, 1);
    }

    public function describe(): string
    {
        return 'file:' . $this->dir;
    }
}

// --- providers as voxgig/plugin definitions -------------------------------

/**
 * The export key under which a provider definition publishes the provider
 * it built. `Sekreto` reads `<ref>/provider` off the host.
 */
const PROVIDER_EXPORT = 'provider';

/**
 * The voxgig/plugin error code a SekretoError travels under when it is
 * thrown inside a definition's `define`.
 *
 * plugin wraps a code-less error thrown by a callback as
 * `plugin_define_failed`, and keeps an error that already carries a code.
 * A provider that refuses its own configuration - `kv: 3`, a missing
 * project - throws a SekretoError, and that message is pinned by the spec
 * byte for byte, so it must come back out of the host exactly as it went
 * in. `providerplugin` gives it this code on the way in; `Sekreto` turns
 * it back into a SekretoError on the way out.
 */
const ERROR_CODE = 'sekreto_error';

/**
 * A provider kind, as a voxgig/plugin definition.
 *
 * This is the whole bridge between the two libraries. The definition's
 * `name` is the `kind` a spec names; its `define` reads the spec as the
 * instance's options, builds the provider with `$make`, and exports it.
 * Nothing runs at `activate`: a provider opens nothing until its first
 * lookup, so there is nothing to capture - a provider that does hold a
 * resource acquires it there and lets the instance scope unwind it.
 *
 * Every built-in and every plugin is made this way, so a custom provider
 * kind is one call:
 *
 *     providerplugin('mystore', fn(array $spec) => new MyStore($spec['addr'] ?? null))
 *
 * @param callable(array<string, mixed>): Provider $make
 * @return array<string, mixed>
 */
function providerplugin(string $kind, callable $make): array
{
    return [
        'name' => $kind,
        'define' => function (Inst $inst) use ($make): void {
            try {
                $provider = $make($inst->options());
            } catch (SekretoError $err) {
                throw new PluginError(ERROR_CODE, $err->getMessage(),
                                      ['ref' => $inst->ref, 'cause' => $err->getMessage()]);
            }

            $inst->export(PROVIDER_EXPORT, $provider);
        },
    ];
}

/**
 * The four built-in provider kinds - the same four in every port. What
 * makes a kind built in is that it needs nothing of the platform beyond
 * reading a local file: no socket, no TLS, no crypto, no child process.
 *
 * A function rather than a constant because a definition holds closures,
 * and PHP has no constant that can.
 *
 * @return array<int, array<string, mixed>>
 */
function builtins(): array
{
    return [
        providerplugin('env', fn(array $spec) => new EnvProvider($spec['prefix'] ?? null)),
        providerplugin('memory', fn(array $spec) => new MemoryProvider(
            $spec['values'] ?? [],
            $spec['prefix'] ?? null
        )),
        providerplugin('dotenv', fn(array $spec) => new DotenvProvider(
            $spec['file'] ?? '.env',
            $spec['prefix'] ?? null
        )),
        providerplugin('file', fn(array $spec) => new FileProvider(
            $spec['dir'] ?? '',
            $spec['prefix'] ?? null
        )),
    ];
}

/**
 * Every kind this library ships, built in or as a plugin, so that an
 * unknown kind can be told from a plugin that was not passed in.
 */
const BUILTIN_KINDS = ['env', 'memory', 'dotenv', 'file'];

const PLUGIN_KINDS = [
    'hashicorp', 'boru', 'awssecrets', 'awsparams', 'gcpsecrets',
    'azuresecrets', 'onepassword', 'doppler', 'infisical', 'secretspec',
    'minivault',
];
