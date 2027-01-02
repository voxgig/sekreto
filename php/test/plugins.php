<?php

/**
 * RUN: php test/plugins.php
 * RUN-SOME: php test/plugins.php thecoreremembersnoplugin
 *
 * THE PLUGIN SEAM, from both sides.
 *
 * Moving the provider kinds that open sockets and spawn processes out of
 * the core made a consumer's PLUGIN LIST load-bearing: a kind nobody
 * passed in is not in the catalog, and a chain naming it is refused. That
 * is the intended behaviour, and it means a consumer can be broken without
 * a single conformance test noticing - the conformance suite passes every
 * plugin, so it can never see a missing one. So the full set is pinned
 * here: it holds every kind, every kind builds, and the CLI passes it.
 *
 * The other half is the boundary itself. PHP has no compiler to erase an
 * unused import and no linker to drop an unreferenced object, so the
 * boundary here is the REQUIRE GRAPH plus the namespace: `src/` is
 * `Voxgig\Sekreto`, `plugins/` is `Voxgig\Sekreto\Plugins`, and nothing in
 * the first requires or names anything in the second. `php
 * test/included.php` reports that graph from a fresh interpreter, which is
 * the only place it can be read - this one has required everything, on
 * purpose.
 */

declare(strict_types=1);

namespace Voxgig\Sekreto\Test;

use Voxgig\Plugin\PluginError;
use Voxgig\Sekreto\Provider;
use Voxgig\Sekreto\Sekreto;
use Voxgig\Sekreto\SekretoError;

use function Voxgig\Sekreto\builtins;
use function Voxgig\Sekreto\providerplugin;
use function Voxgig\Sekreto\writejson;
use function Voxgig\Sekreto\Plugins\allplugins;
use function Voxgig\Sekreto\Plugins\hashicorp;

require_once __DIR__ . '/../src/Sekreto.php';
require_once __DIR__ . '/../plugins/plugins.php';
require_once __DIR__ . '/../plugins/hashicorp.php';

const PLUGINS = [
    'awsparams', 'awssecrets', 'azuresecrets', 'boru', 'doppler', 'gcpsecrets',
    'hashicorp', 'infisical', 'minivault', 'onepassword', 'secretspec',
];

const EVERY = [
    'awsparams', 'awssecrets', 'azuresecrets', 'boru', 'doppler', 'dotenv',
    'env', 'file', 'gcpsecrets', 'hashicorp', 'infisical', 'memory',
    'minivault', 'onepassword', 'secretspec',
];

$only = $argv[1] ?? null;
$pass = 0;
$fail = 0;

function testcase(string $name, callable $body): void
{
    global $only, $pass, $fail;

    if (null !== $only && $name !== $only) {
        return;
    }

    try {
        $body();
        $pass++;
        echo "ok   - $name\n";
    } catch (\Throwable $err) {
        $fail++;
        echo "FAIL - $name\n     " . $err->getMessage() . "\n";
    }
}

/** @param mixed $want @param mixed $got */
function same($want, $got, string $what = ''): void
{
    if ($want !== $got) {
        throw new \RuntimeException(
            ('' === $what ? '' : $what . ': ') . 'want ' . json_encode($want)
            . ', got ' . json_encode($got)
        );
    }
}

/** @return string the message of the exception the body threw */
function threw(string $class, callable $body): \Throwable
{
    try {
        $body();
    } catch (\Throwable $err) {
        if (!($err instanceof $class)) {
            throw new \RuntimeException(
                'want a ' . $class . ', got a ' . get_class($err) . ': ' . $err->getMessage()
            );
        }
        return $err;
    }

    throw new \RuntimeException('want a ' . $class . ', nothing was thrown');
}

/** Names, sorted, of a list of definitions. @param array<int, mixed> $defs */
function names(array $defs): array
{
    $out = array_map(fn(array $def) => $def['name'], $defs);
    sort($out, SORT_STRING);
    return $out;
}

/**
 * One file's CODE, with every comment stripped.
 *
 * The boundary is what the core executes and names, not what it explains:
 * `Sekreto.php` documents the split in its header, and a grep of the raw
 * text would read its own documentation as a breach.
 */
function codeof(string $file): string
{
    $out = '';

    foreach (token_get_all((string) file_get_contents($file)) as $token) {
        if (is_array($token)) {
            if (T_COMMENT === $token[0] || T_DOC_COMMENT === $token[0]) {
                continue;
            }
            $out .= $token[1];
            continue;
        }

        $out .= $token;
    }

    return $out;
}

/**
 * What requiring one file costs, in a FRESH interpreter.
 *
 * @return array<int, string>
 */
function included(string $target): array
{
    $cmd = escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__DIR__ . '/included.php')
        . ' ' . escapeshellarg($target) . ' 2>&1';
    $text = shell_exec($cmd);
    $out = array_values(array_filter(array_map('trim', explode("\n", (string) $text))));
    sort($out, SORT_STRING);
    return $out;
}

// --- the full set --------------------------------------------------------

testcase('thefullsetholdseverykind', function (): void {
    same(PLUGINS, names(allplugins()));
    same(\Voxgig\Sekreto\BUILTIN_KINDS, array_map(fn(array $d) => $d['name'], builtins()));

    $plugin = \Voxgig\Sekreto\PLUGIN_KINDS;
    sort($plugin, SORT_STRING);
    same(PLUGINS, $plugin);
});

// Naming a kind is not enough: a kind can be in the catalog and still fail
// to build. Construction is what the CLI does before any network.
testcase('everykindbuildsfromaspec', function (): void {
    // One spec that satisfies every kind's configuration check. The
    // vault's file is not opened here: its handle is lazy, and nothing
    // reaches a store until a lookup.
    $chain = [];
    foreach (EVERY as $kind) {
        $chain[] = [
            'kind' => $kind, 'addr' => 'http://127.0.0.1:8200', 'token' => 't',
            'dir' => '/tmp', 'file' => '/tmp/.env', 'values' => [],
            'passphrase' => 'p',
        ];
    }

    $secrets = new Sekreto(['plugins' => allplugins(), 'providers' => $chain]);

    same(EVERY, $secrets->stores());
    same(EVERY, array_keys($secrets->host->list()));
    same(['live'], array_values(array_unique(array_values($secrets->host->list()))));
});

testcase('theclipassesthefullset', function (): void {
    $src = (string) file_get_contents(__DIR__ . '/../cli/sekreto-cli.php');
    same(true, str_contains($src, "require_once __DIR__ . '/../plugins/plugins.php';"));
    same(true, str_contains($src, "'plugins' => allplugins()"));
});

// --- what a consumer sees ------------------------------------------------

testcase('onepluginisenoughforachainthatnamesonlyit', function (): void {
    $secrets = new Sekreto([
        'plugins' => [hashicorp()],
        'providers' => [
            ['kind' => 'memory', 'values' => ['API_TOKEN' => 'tok01']],
            ['kind' => 'hashicorp', 'name' => 'prod',
             'addr' => 'https://vault.example.com', 'token' => 't'],
        ],
    ]);

    same(['memory', 'prod'], $secrets->stores());
    same(['memory', 'hashicorp:https://vault.example.com/secret'], $secrets->sources());
    same('tok01', $secrets->get('api.token'));

    // The plugin host is what the chain is made of, and it reads like the
    // chain: the kind, or kind$store for a named store.
    same(['hashicorp$prod' => 'live', 'memory' => 'live'], $secrets->host->list());
    same(['dotenv', 'env', 'file', 'hashicorp', 'memory'], $secrets->catalog->names());
});

testcase('akindthatwasnotpassedinisrefusednamingthefix', function (): void {
    $err = threw(SekretoError::class, fn() => new Sekreto([
        'plugins' => [hashicorp()],
        'providers' => [['kind' => 'doppler', 'token' => 't']],
    ]));
    same(
        'sekreto: unknown provider kind: doppler'
        . ' (available: dotenv, env, file, hashicorp, memory)'
        . ' - doppler is a sekreto plugin, not built in: pass it in the plugins option',
        $err->getMessage()
    );

    // A kind nobody ships is a typo, and gets no such hint.
    $err = threw(SekretoError::class, fn() => new Sekreto([
        'providers' => [['kind' => 'vualt']],
    ]));
    same(
        'sekreto: unknown provider kind: vualt (available: dotenv, env, file, memory)',
        $err->getMessage()
    );
});

// Two providers MAY share a store name - a directed read walks both, and
// the spec pins it - but an instance ref may not, so the second gets a
// numbered tag from the host and keeps its store name.
testcase('arepeatedstorenamekeepsthestoreandnumberstheinstance', function (): void {
    $secrets = new Sekreto(['providers' => [
        ['kind' => 'memory', 'values' => []],
        ['kind' => 'memory', 'values' => ['API_TOKEN' => 'second']],
        ['kind' => 'memory', 'name' => 'pair', 'values' => []],
        ['kind' => 'memory', 'name' => 'pair', 'values' => ['API_TOKEN' => 'pair2']],
    ]]);

    same(['memory', 'pair'], $secrets->stores());
    same(
        ['memory', 'memory$1', 'memory$2', 'memory$pair'],
        array_keys($secrets->host->list())
    );
    same('second', $secrets->getfrom('memory', 'api.token'));
    same('pair2', $secrets->getfrom('pair', 'api.token'));
});

testcase('astorenamemustbeavalidtag', function (): void {
    $err = threw(SekretoError::class, fn() => new Sekreto([
        'providers' => [['kind' => 'memory', 'name' => 'my store', 'values' => []]],
    ]));
    same('sekreto: invalid store name: my store', $err->getMessage());
});

// A provider that refuses its own configuration throws a SekretoError from
// inside the plugin's `define`. The spec pins that message byte for byte,
// so it must come back out of the host as itself - not wrapped as
// plugin_define_failed, and not as a PluginError.
testcase('asekretoerrorthrownindefinecomesbackoutasitself', function (): void {
    $err = threw(SekretoError::class, fn() => new Sekreto([
        'plugins' => [hashicorp()],
        'providers' => [['kind' => 'hashicorp', 'addr' => 'http://127.0.0.1:1',
                         'token' => 't', 'kv' => 3]],
    ]));
    same('sekreto: hashicorp: unsupported kv version: 3', $err->getMessage());
});

function refusalofkv(mixed $kv): string
{
    return threw(SekretoError::class, fn() => (new Sekreto([
        'plugins' => [hashicorp()],
        'providers' => [['kind' => 'hashicorp', 'addr' => 'http://127.0.0.1:1',
                         'token' => 't', 'kv' => $kv]],
        'refuse' => fn(string $method, string $url) => new SekretoError('asked ' . $url),
    ]))->get('api.token'))->getMessage();
}

// Options can hold a number that JSON has no text for. An infinite kv is
// no version, and NaN is none given, as the address asked shows.
testcase('aninfinitekvisnoversion', function (): void {
    $unsupported = 'sekreto: hashicorp: unsupported kv version: ';
    same($unsupported . 'Infinity', refusalofkv(INF));
    same($unsupported . '-Infinity', refusalofkv(-INF));
    same('asked http://127.0.0.1:1/v1/secret/data/api', refusalofkv(NAN));
});

testcase('akvthatjsonhasnotextforisnamedbyitstype', function (): void {
    foreach ([[[NAN], 'array'], [["\xff"], 'array'], [STDIN, 'resource (stream)']] as [$kv, $want]) {
        same('sekreto: hashicorp: unsupported kv version: ' . $want, refusalofkv($kv));
    }
});

// ...and any other error is not sekreto's to rewrite: it surfaces as the
// host reports it, naming the instance and the cause.
testcase('anyothererrorthrownindefineisthehostsreportofit', function (): void {
    $broken = providerplugin('broken', function (array $spec): Provider {
        throw new \TypeError('boom');
    });

    $err = threw(PluginError::class, fn() => new Sekreto([
        'plugins' => [$broken],
        'providers' => [['kind' => 'broken']],
    ]));
    same('plugin_define_failed', $err->code);
    same(true, str_contains($err->getMessage(), 'boom'));
});

testcase('acustomkindisoneproviderplugincall', function (): void {
    $shouty = providerplugin('shouty', fn(array $spec) => new class ($spec['values'] ?? []) implements Provider {
        /** @param array<string, string> $values */
        public function __construct(private array $values)
        {
        }

        public function lookup(string $name): ?string
        {
            return $this->values[strtoupper($name)] ?? null;
        }

        public function describe(): string
        {
            return 'shouty';
        }
    });

    $secrets = new Sekreto([
        'plugins' => [$shouty],
        'providers' => [['kind' => 'shouty', 'values' => ['API.TOKEN' => 'loud']]],
    ]);

    same('loud', $secrets->get('api.token'));
    same(['shouty' => 'live'], $secrets->host->list());
});

// A plugin that names a built-in kind replaces it: that is how a host
// substitutes an implementation, and never an accident, because the four
// names are documented.
testcase('apluginmayreplaceabuiltinkind', function (): void {
    $replaced = providerplugin('memory', fn(array $spec) => new class implements Provider {
        public function lookup(string $name): ?string
        {
            return 'replaced';
        }

        public function describe(): string
        {
            return 'memory';
        }
    });

    $secrets = new Sekreto([
        'plugins' => [$replaced],
        'providers' => [['kind' => 'memory', 'values' => ['API_TOKEN' => 'original']]],
    ]);

    same('replaced', $secrets->get('api.token'));
});

testcase('closetearsthechaindownandkeepsredaction', function (): void {
    $secrets = new Sekreto([
        'providers' => [['kind' => 'memory', 'values' => ['API_TOKEN' => 'tok01']]],
    ]);
    same('tok01', $secrets->get('api.token'));

    $secrets->close();

    same([], $secrets->host->list());
    same([], $secrets->stores());
    same(null, $secrets->try('api.token'));
    same('token=[redacted]', $secrets->redact('token=tok01'));
});

// --- the boundary --------------------------------------------------------

// The core requires no plugin: requiring src/Sekreto.php brings in the
// chain, the built-ins, the address checks and voxgig/plugin, and not one
// file under plugins/.
testcase('thecorerequiresnoplugin', function (): void {
    same(
        ['src/Addr.php', 'src/Plugin.php', 'src/Providers.php', 'src/Sekreto.php'],
        included('src/Sekreto.php')
    );

    // ...and it names none of them either. PHP erases nothing, so the
    // namespace is the second half of the boundary: CODE in the core that
    // never writes `Voxgig\Sekreto\Plugins` and never requires a path under
    // plugins/ cannot reach a plugin by accident. Comments are stripped
    // first - this file's own header documents the split, and prose about
    // the boundary is not a breach of it.
    foreach (glob(__DIR__ . '/../src/*.php') as $file) {
        $code = codeof($file);
        same(false, str_contains($code, 'Sekreto\\Plugins'), basename($file));
        same(false, str_contains($code, '/plugins/'), basename($file));

        // What the plugins hold, the core does not: no socket, no
        // signature, no child process. `file_get_contents` stays - reading
        // a local file is what makes a kind built in.
        foreach (['proc_open', 'stream_context_create', 'fsockopen', 'curl_init',
                  'hash_hmac', 'hash(', 'openssl_'] as $call) {
            same(false, str_contains($code, $call), basename($file) . ' uses ' . $call);
        }
    }
});

// ...and one plugin requires only itself, plus the core and the shared
// HTTP helper it speaks through. Requiring one kind must not drag in AWS
// request signing and the two child-process kinds behind it.
testcase('onepluginrequiresonlyitself', function (): void {
    same(
        ['plugins/hashicorp.php', 'plugins/httpjson.php', 'src/Addr.php',
         'src/Plugin.php', 'src/Providers.php', 'src/Sekreto.php'],
        included('plugins/hashicorp.php')
    );
});

// The full set is built on demand, and reaching it requires everything.
// The requires live inside `allplugins()` for exactly this reason: at file
// scope, naming the list would load all eleven as a side effect.
testcase('thefullsetisbuiltondemand', function (): void {
    same(['plugins/plugins.php'], included('plugins/plugins.php'));

    $after = included('test/allplugins.php');
    foreach (['hashicorp', 'boru', 'aws', 'sigv4', 'gcpsecrets', 'azuresecrets',
              'onepassword', 'doppler', 'infisical', 'secretspec', 'httpjson',
              'runcmd'] as $mod) {
        same(true, in_array('plugins/' . $mod . '.php', $after, true), $mod);
    }
});

// A plugin file holds a FUNCTION that builds the definition, because a
// definition holds closures and PHP has no constant that can. Passing the
// function instead of calling it is the mistake that shape makes easy, so
// it is refused by name, saying what to do instead.
testcase('afunctionpassedasapluginisrefused', function (): void {
    $err = threw(SekretoError::class, fn() => new Sekreto([
        'plugins' => [hashicorp(...)],
        'providers' => [],
    ]));
    same(
        'sekreto: not a plugin definition: the function Voxgig\\Sekreto\\Plugins\\hashicorp'
        . ' - call it for the definition it holds',
        $err->getMessage()
    );

    // And anything else that is not a definition is refused too.
    $err = threw(SekretoError::class, fn() => new Sekreto([
        'plugins' => ['hashicorp'],
        'providers' => [],
    ]));
    same("sekreto: not a plugin definition: 'hashicorp'", $err->getMessage());
});

/** Texts that JSON.parse refuses. */
const NOTJSON = [
    '{"a":1} x', '{"a":1}{"a":2}', '{"a":1}}', '{"a":1},', '1 2', '[1]]', 'truex', 'nullx',
    '{"a":1 "b":2}', '[1 2]', '{"a":1]', '[1}', '{"a":1,}', '[1,]', '{,"a":1}', '[,1]',
    '{"a":1,,"b":2}', '[1,,2]', '{"a"}', '{"a" 1}', '{"a"=1}', '{"a":}', '{"a"::1}', '{a:1}',
    "{'a':1}", "'a'", 'tru', 'True', 'undefined', '"\\q"', "\"\\'\"", '"\\x41"', '"\\U0041"',
    '"\\0"', "\"\\\n\"", '/* c */{"a":1}', '{"a":1/* c */}', '{"a":1}//c', "{\"a\":1//c\n}",
    "#c\n{\"a\":1}", "\"x\x01y\"", "\"x\ty\"", "\"x\ny\"", "\"x\ry\"", "\"x\x1fy\"", "\"x\x00y\"",
    "{\"x\ty\":1}", "[\f1]", "[\v1]", "[\x001]", "[\x1c1]", "[\u{85}1]", "[\u{a0}1]", "[\u{1680}1]",
    "[\u{2000}1]", "[\u{2028}1]", "[\u{202f}1]", "[\u{205f}1]", "[\u{3000}1]", "\f1", "1\f",
    "1\x00", '{"a":"b', '{"a":"b"', '{"a":', '{"a"', '{"a', '{', '[1', '[', '"a', '"a\\', '"a\\u00',
    '', ' ',
];

/** Texts that it reads, each with what it holds under `a`. */
const ISJSON = [
    [" \t\r\n{ \"b\" : [ ] , \"c\" : [ 1 , 2 ] , \"a\" : \"x\" } \t\r\n", 'x'],
    ['{"b":{},"c":null,"d":true,"e":false,"f":-0.5e+1,"a":"x"}', 'x'],
    ['{"a":"\\"\\\\\\/\\b\\f\\n\\r\\t\\u0041\\u00e9\\u20AC"}', "\"\\/\x08\f\n\r\tA\u{e9}\u{20ac}"],
    ['{"a":"\\\\q"}', '\\q'], ['{"a":"// \\"/* \\\\"}', '// "/* \\'],
    ["{\"a\":\"\x7f\u{85}\u{2028}\"}", "\x7f\u{85}\u{2028}"], ['{"a":"x","a":"y"}', 'y'],
    ['{"a":"x","b":1,"a":{"a":"z"},"a":"y"}', 'y'], ['{"":"x","a":"y"}', 'y'],
];

/**
 * What a chain of one store makes of the answers, which a server in a
 * process of its own gives, one a request. A warning fails the lookup, as
 * it does in an application whose error handler throws.
 *
 * @param array<string, mixed> $spec
 * @param array<int, string> $answers
 * @return array<int, ?string>
 */
function asked(array $spec, string $name, array $answers, ?int $lookups = null): array
{
    $serve = <<<'CODE'
        $answers = array_map('base64_decode', explode("\n", stream_get_contents(STDIN)));
        $server = stream_socket_server('tcp://127.0.0.1:0');
        echo stream_socket_get_name($server, false), "\n";
        foreach ($answers as $answer) {
            $conn = stream_socket_accept($server, 10);
            $length = 0;
            while (!in_array($line = fgets($conn), ["\r\n", false], true)) {
                $length = 0 === stripos($line, 'content-length:') ? (int) substr($line, 15) : $length;
            }
            0 < $length && stream_get_contents($conn, $length);
            fwrite($conn, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: " .
                strlen($answer) . "\r\n\r\n" . $answer);
            fclose($conn);
        }
        CODE;

    $child = proc_open([PHP_BINARY, '-r', $serve], [['pipe', 'r'], ['pipe', 'w']], $pipes);
    fwrite($pipes[0], implode("\n", array_map('base64_encode', $answers)));
    fclose($pipes[0]);
    $addr = 'http://' . trim((string) fgets($pipes[1]));

    $secrets = new Sekreto([
        'plugins' => allplugins(), 'providers' => [$spec + ['addr' => $addr]], 'cache' => false,
    ]);

    set_error_handler(fn (int $level, string $said) => throw new \ErrorException($said));
    $made = [];
    for ($at = 0; $at < ($lookups ?? count($answers)); $at++) {
        try {
            $made[] = $secrets->try($name);
        } catch (SekretoError | \ErrorException $err) {
            $made[] = $err->getMessage();
        }
    }
    restore_error_handler();

    proc_terminate($child);
    proc_close($child);
    return $made;
}

testcase('atextisreadasjsonparsereadsit', function (): void {
    $vault = ['kind' => 'hashicorp', 'token' => 't', 'kv' => 1];
    $aws = ['kind' => 'awssecrets', 'region' => 'r', 'keyid' => 'k', 'secret' => 's'];
    $held = fn (string $text): string => json_encode(['SecretString' => $text]);

    foreach (asked($vault, 'api.a', NOTJSON) as $at => $made) {
        same(1, preg_match('/malformed response/', (string) $made), json_encode(NOTJSON[$at]));
    }

    $plain = array_map($held, NOTJSON);
    same(NOTJSON, asked($aws, 'api', $plain), 'a SecretString that is not JSON');
    same(array_fill(0, count(NOTJSON), null), asked($aws, 'api.a', $plain), 'a field of it');

    $texts = array_column(ISJSON, 0);
    $wanted = array_column(ISJSON, 1);
    $under = fn (string $text): string => '{"data":' . $text . '}';
    same($wanted, asked($vault, 'api.a', array_map($under, $texts)), 'an answer');
    same($wanted, asked($aws, 'api.a', array_map($held, $texts)), 'a SecretString');
});

// PHP has no property whose name starts with a NUL, and no text for an
// object.
testcase('afieldofasecretstringisreadasavaultsis', function (): void {
    $vault = ['kind' => 'hashicorp', 'token' => 't', 'kv' => 1];
    $aws = ['kind' => 'awssecrets', 'region' => 'r', 'keyid' => 'k', 'secret' => 's'];
    $texts = [
        '{"\u0000b":1,"a":"x"}', '{"a":{"b":1}}', '{"a":[1]}', '{"a":1}', '{"a":null}', '{}', '[]',
        '[{"a":"x"}]', " \n{\"a\":\"x\"}",
    ];

    $want = asked($vault, 'api.a', array_map(fn ($text) => '{"data":' . $text . '}', $texts));
    same('x', $want[0], 'a name that starts with a NUL');

    $held = array_map(fn ($text) => json_encode(['SecretString' => $text]), $texts);
    same($want, asked($aws, 'api.a', $held), 'a SecretString');
});

// An entry that is no map has no id, and an item with no list has no fields.
testcase('a1passworditemofanothershapeholdsnosecret', function (): void {
    $answers = ['[{"id":"v"}]'];
    $pairs = [
        '[$] {}', '[{"id":"i"}] $', '[{"id":"i"}] {"fields":$}', '[{"id":"i"}] {"fields":[$]}',
    ];
    foreach (['"x"', '1', '[1]', 'true', 'null', '{}'] as $held) {
        foreach ($pairs as $pair) {
            array_push($answers, ...explode(' ', str_replace('$', $held, $pair)));
        }
    }
    $spec = ['kind' => 'onepassword', 'token' => 't', 'vault' => 'v'];

    same(array_fill(0, 24, null), asked($spec, 'api.token', $answers, 24), 'an item');
});

// A text expiry is a lifetime only when the whole of it is a number, as
// the canonical's Number() reads it.
testcase('abytethatisnotutf8iswrittenasufffd', function (): void {
    same("{\"jwt\":\"jwt-\u{FFFD}\"}", writejson(['jwt' => "jwt-\xFF"]));
});

testcase('atextexpiryisawholenumberornone', function (): void {
    require_once __DIR__ . '/../plugins/azuresecrets.php';

    $store = new \Voxgig\Sekreto\Plugins\AzureSecretsProvider();
    $expiry = new \ReflectionMethod($store, 'expiry');

    $cases = [
        '3600' => 3540, ' 3600 ' => 3540, "3600\n" => 3540, '+3600' => 3540, '1e3' => 940,
        '3600.' => 3540, '.5e4' => 4940, '5.e3' => 4940,
        '3600abc' => 0, '3600 seconds' => 0, '36 00' => 0, '1_000' => 0, '12e' => 0,
        '' => 0, ' ' => 0, 'abc' => 0, '-5' => 0,
    ];

    foreach ($cases as $text => $wanted) {
        $at = $expiry->invoke($store, (string) $text);
        $got = is_infinite($at) ? 0 : (int) round($at - microtime(true));
        same($wanted, $got, 'an expiry of ' . json_encode((string) $text) . ', in seconds, where 0 is never');
    }
});

// An expiry is read as the canonical's Number() reads it. Each row is a
// text and the seconds from now to its renew time there: `never`, a count,
// or `1e30` for a time past any process.
testcase('anexpiryisreadasnumberreadsit', function (): void {
    require_once __DIR__ . '/../plugins/azuresecrets.php';

    $store = new \Voxgig\Sekreto\Plugins\AzureSecretsProvider();
    $expiry = new \ReflectionMethod($store, 'expiry');
    $lead = function (mixed $value) use ($store, $expiry): string {
        $at = $expiry->invoke($store, $value);
        $ahead = $at - microtime(true);
        if (is_infinite($at) && 0 < $at) {
            return 'never';
        }
        if (!(0 < $ahead)) {
            return 'past';
        }

        return 1e9 <= $ahead ? '1e30' : (string) (int) round($ahead);
    };

    $rows = [
        ['plain', "3600", '3540'],
        ['spaces', " 3600 ", '3540'],
        ['tabnl', "\t3600\n", '3540'],
        ['lead-nbsp', "\u{a0}3600", '3540'],
        ['trail-ideosp', "3600\u{3000}", '3540'],
        ['lead-feff', "\u{feff}3600", '3540'],
        ['lead-ls', "\u{2028}3600", '3540'],
        ['lead-nel', "\u{85}3600", 'never'],
        ['trail-nel', "3600\u{85}", 'never'],
        ['lead-zwsp', "\u{200b}3600", 'never'],
        ['hex', "0x10", '1'],
        ['hex-upper', "0X1F4", '440'],
        ['hex-spaces', " 0x1F4 ", '440'],
        ['octal', "0o1750", '940'],
        ['binary', "0b1111101000", '940'],
        ['hex-neg', "-0x10", 'never'],
        ['hex-plus', "+0x10", 'never'],
        ['hex-empty', "0x", 'never'],
        ['hex-float', "0x1p10", 'never'],
        ['octal-bad', "0o8", 'never'],
        ['binary-bad', "0b2", 'never'],
        ['exp', "1e3", '940'],
        ['exp-upper', "1E3", '940'],
        ['exp-plus', "1e+3", '940'],
        ['exp-neg', "1e-3", '1'],
        ['exp-empty', "1e", 'never'],
        ['exp-only', "e3", 'never'],
        ['point-lead', ".5e4", '4940'],
        ['point-trail', "5000.", '4940'],
        ['point-trail-exp', "5.e3", '4940'],
        ['point-only', ".", 'never'],
        ['half', "0.5", '1'],
        ['plus', "+3600", '3540'],
        ['minus', "-3600", 'never'],
        ['plus-only', "+", 'never'],
        ['plus-space', "+ 3600", 'never'],
        ['two-signs', "--3600", 'never'],
        ['infinity', "Infinity", 'never'],
        ['plus-infinity', "+Infinity", 'never'],
        ['minus-infinity', "-Infinity", 'never'],
        ['infinity-lower', "infinity", 'never'],
        ['inf', "inf", 'never'],
        ['nan-lower', "nan", 'never'],
        ['nan', "NaN", 'never'],
        ['underscore', "1_000", 'never'],
        ['suffix-d', "1000d", 'never'],
        ['suffix-f', "1000f", 'never'],
        ['suffix-n', "1000n", 'never'],
        ['suffix-l', "1000L", 'never'],
        ['arabic-digits', "\u{661}\u{660}\u{660}\u{660}", 'never'],
        ['fullwidth-digits', "\u{ff11}\u{ff10}\u{ff10}\u{ff10}", 'never'],
        ['empty', "", 'never'],
        ['blank', "   ", 'never'],
        ['comma-group', "1,000", 'never'],
        ['comma-point', "1000,5", 'never'],
        ['trailing-text', "3600abc", 'never'],
        ['inner-space', "36 00", 'never'],
        ['huge-exp', "1e400", 'never'],
        ['big', "1e30", '1e30'],
        ['big-digits', "1000000000000000000000000000000", '1e30'],
        ['lead-zeros', "00500", '440'],
        ['zero', "0", 'never'],
        ['neg-zero', "-0", 'never'],
        ['true-text', "true", 'never'],
        ['null-text', "null", 'never'],
        ['num-3600', 3600, '3540'],
        ['num-1.5', 1.5, '1'],
        ['num-1e30', 1e30, '1e30'],
        ['num-0', 0, 'never'],
        ['num-neg', -5, 'never'],
        ['num-inf', INF, 'never'],
    ];

    $apart = [];
    foreach ($rows as [$label, $value, $wanted]) {
        $got = $lead($value);
        if ($wanted !== $got) {
            $apart[] = $label . ': ' . $wanted . ', not ' . $got;
        }
    }
    same([], $apart, 'the rows apart from the canonical');

    $long = [str_repeat('9', 1000), '0x' . str_repeat('f', 1000), '1e' . str_repeat('9', 1000)];
    foreach ($long as $text) {
        same(true, 'past' !== $lead($text), 'a text of a thousand characters');
    }
    same('never', $lead('-' . str_repeat('9', 1000)), 'a thousand digits below zero');

    $zeros = str_repeat('0', 1000);
    same('3540', $lead('0.' . $zeros . '36e1004'), 'a thousand zeros after the point');
    same('3540', $lead('36' . $zeros . 'e-998'), 'a thousand zeros before it');
    same('never', $lead('1e-' . str_repeat('9', 1000)), 'an exponent of a thousand digits below zero');
    same('never', $lead('1.7976931348623159e308'), 'past the largest float');
    same('never', $lead('0x' . str_repeat('f', 256)), '256 hex digits');

    // In milliseconds these are past a float in the canonical, which is
    // never there.
    foreach (['1.7976931348623157e308', '0x' . str_repeat('f', 255)] as $text) {
        same(true, in_array($lead($text), ['1e30', 'never'], true), 'a lifetime near the largest float');
    }
    same('never', $lead("3600\xFF"), 'a byte that is not UTF-8');
});

echo "\n$pass passed, $fail failed\n";
exit(0 === $fail ? 0 : 1);
