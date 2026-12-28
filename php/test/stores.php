<?php

/**
 * RUN: php test/stores.php
 * RUN-SOME: php test/stores.php afolderinthefilesplacefailsthelookup
 *
 * A `dotenv` or `file` store that cannot be read fails the lookup, and
 * only a file that is not there is a miss. Each chain here has a weaker
 * store behind the one under test, so a store passed over in silence
 * shows as an answer from the wrong place.
 *
 * The answer must not depend on the application around the library: not
 * on an error handler it has set, and not on the language it has asked
 * the system to speak.
 */

declare(strict_types=1);

namespace Voxgig\Sekreto\Test;

use Voxgig\Sekreto\Sekreto;

use function Voxgig\Sekreto\unreadable;

require_once __DIR__ . '/../src/Sekreto.php';

// Set for the run this script starts with posix_access switched off.
$bywords = !function_exists('posix_access');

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
        $skipped = $body();
        if (is_string($skipped)) {
            echo "skip - $name: $skipped\n";
        } else {
            $pass++;
            echo "ok   - $name\n";
        }
    } catch (\Throwable $err) {
        $fail++;
        echo "FAIL - $name\n     " . $err->getMessage() . "\n";
    }
}

function same(mixed $want, mixed $got, string $what): void
{
    if ($want !== $got) {
        throw new \RuntimeException(
            "$what: wanted " . var_export($want, true) . ' but got ' . var_export($got, true)
        );
    }
}

/** What the chain answers for `api.token`, or the message it fails with. */
function answer(array $spec): string
{
    try {
        $sekreto = new Sekreto(['providers' => [
            $spec,
            ['kind' => 'memory', 'name' => 'weaker', 'values' => ['API_TOKEN' => 'weaker']],
        ]]);

        return (string) $sekreto->try('api.token');
    } catch (\Throwable $err) {
        return $err->getMessage();
    }
}

function refused(string $kind, string $file, array $spec, string $what): void
{
    $got = answer($spec);
    $start = "sekreto: $kind provider cannot read $file: ";
    if (!str_starts_with($got, $start) || strlen($got) === strlen($start)) {
        throw new \RuntimeException("$what: wanted a refusal but got " . var_export($got, true));
    }
}

/** A file that is not there is a miss: three shapes of it. */
function misses(string $root): void
{
    same('weaker', answer(['kind' => 'dotenv', 'file' => "$root/gone/.env"]), 'a dotenv file that is not there');
    same('weaker', answer(['kind' => 'file', 'dir' => "$root/gone"]), 'a secret folder that is not there');
    same('weaker', answer(['kind' => 'file', 'dir' => "$root/plain"]), 'a secret folder that is a plain file');
}

/** A folder in the file's place is a store that cannot answer. */
function refusals(string $root): void
{
    refused('dotenv', "$root/folder", ['kind' => 'dotenv', 'file' => "$root/folder"], 'a folder for a dotenv file');
    refused(
        'file',
        "$root/holds/API_TOKEN",
        ['kind' => 'file', 'dir' => "$root/holds"],
        'a folder for a secret file'
    );
}

/** A GNU message catalog holding these translations. */
function catalog(array $words): string
{
    $words = ['' => "Content-Type: text/plain; charset=UTF-8\n"] + $words;
    ksort($words, SORT_STRING);

    $count = count($words);
    $keys = '';
    $values = '';
    $keytable = '';
    $valuetable = '';
    $at = 28 + 16 * $count;
    foreach (array_keys($words) as $key) {
        $key = (string) $key;
        $keytable .= pack('VV', strlen($key), $at + strlen($keys));
        $keys .= $key . "\0";
    }
    $at += strlen($keys);
    foreach ($words as $value) {
        $valuetable .= pack('VV', strlen($value), $at + strlen($values));
        $values .= $value . "\0";
    }

    return pack('V7', 0x950412de, 0, $count, 28, 28 + 8 * $count, 0, 0)
        . $keytable . $valuetable . $keys . $values;
}

$root = sys_get_temp_dir() . '/sekreto-stores-' . getmypid() . '-' . bin2hex(random_bytes(4));
mkdir($root);
mkdir("$root/good");
file_put_contents("$root/good/.env", "API_TOKEN=from-dotenv\n");
file_put_contents("$root/good/API_TOKEN", "from-file\r\n");
file_put_contents("$root/plain", '');
mkdir("$root/folder");
mkdir("$root/holds");
mkdir("$root/holds/API_TOKEN");

testcase('afileisread', function () use ($root): void {
    same('from-dotenv', answer(['kind' => 'dotenv', 'file' => "$root/good/.env"]), 'a dotenv file');
    same('from-file', answer(['kind' => 'file', 'dir' => "$root/good"]), 'a secret file, less one line end');
});

testcase('afilethatisnotthereisamiss', function () use ($root): void {
    misses($root);
});

testcase('afolderinthefilesplacefailsthelookup', function () use ($root): void {
    refusals($root);
});

// PHP words a loop of links as an absent file. Without posix the port
// follows the links itself, so this case runs in both runs.
testcase('aloopoflinksfailsthelookup', function () use ($root): ?string {
    if (!@symlink('loop', "$root/loop")) {
        return 'no symbolic links here';
    }

    refused('dotenv', "$root/loop/.env", ['kind' => 'dotenv', 'file' => "$root/loop/.env"], 'a dotenv file');
    refused('file', "$root/loop/API_TOKEN", ['kind' => 'file', 'dir' => "$root/loop"], 'a secret file');

    // Two links that lead to each other through a folder never end either.
    if (@symlink('there/inner', "$root/here") && @symlink('here/inner', "$root/there")) {
        refused('dotenv', "$root/here/.env", ['kind' => 'dotenv', 'file' => "$root/here/.env"], 'a pair of links');
    }

    // A link that ends at a folder is followed, and a file that is not in it is a miss.
    mkdir("$root/real");
    if (@symlink('real', "$root/toreal")) {
        same('weaker', answer(['kind' => 'dotenv', 'file' => "$root/toreal/.env"]), 'a link that ends');
    }

    return null;
});

testcase('alinkthatleadsnowhereisamiss', function () use ($root): ?string {
    if (!@symlink('nowhere', "$root/dangles")) {
        return 'no symbolic links here';
    }

    same('weaker', answer(['kind' => 'dotenv', 'file' => "$root/dangles"]), 'a dotenv file');

    return null;
});

testcase('afolderthatcannotbeenteredfailsthelookup', function () use ($root): ?string {
    mkdir("$root/shut");
    mkdir("$root/shut/inner");
    file_put_contents("$root/shut/inner/.env", "API_TOKEN=hidden\n");
    file_put_contents("$root/shut/inner/API_TOKEN", "hidden\n");
    chmod("$root/shut", 0000);
    clearstatcache();

    try {
        // The superuser enters any folder, so nothing is refused it.
        if (file_exists("$root/shut/inner/.env")) {
            return 'this user enters a folder with no permissions';
        }

        refused(
            'dotenv',
            "$root/shut/inner/.env",
            ['kind' => 'dotenv', 'file' => "$root/shut/inner/.env"],
            'a dotenv file'
        );
        refused(
            'file',
            "$root/shut/inner/API_TOKEN",
            ['kind' => 'file', 'dir' => "$root/shut/inner"],
            'a secret file'
        );
    } finally {
        chmod("$root/shut", 0700);
    }

    same('hidden', answer(['kind' => 'file', 'dir' => "$root/shut/inner"]), 'once the folder can be entered');

    return null;
});

// A framework's handler takes every warning, which is where PHP says why
// a read failed.
testcase('anerrorhandlerchangesnothing', function () use ($root): void {
    $taken = 0;
    set_error_handler(function () use (&$taken): bool {
        $taken++;

        return true;
    });

    try {
        misses($root);
        refusals($root);
        same('from-file', answer(['kind' => 'file', 'dir' => "$root/good"]), 'a secret file');
    } finally {
        restore_error_handler();
    }

    same(0, $taken, "warnings that reached the application's handler");
});

testcase('nothingisleftinthelasterror', function () use ($root): void {
    error_clear_last();
    misses($root);
    refusals($root);
    same(null, error_get_last(), 'the last error after a miss and a refusal');
});

// The words are the system's, so they are in the language the application
// asked for. The number is not.
testcase('thewordsdonotdecide', function () use ($root, $bywords): ?string {
    if ($bywords) {
        return 'without posix the words decide';
    }

    same(null, unreadable("$root/gone/.env", 'Datei oder Verzeichnis nicht gefunden'), 'an absent file');
    same(null, unreadable("$root/plain/API_TOKEN", 'Ist kein Verzeichnis'), 'a file under a plain file');
    same(
        'No such file or directory',
        unreadable("$root/good/.env", 'No such file or directory'),
        'a file that is there'
    );

    return null;
});

// The same, end to end: the system's own messages, translated.
testcase('thelanguagechangesnothing', function () use ($root, $bywords): ?string {
    if ($bywords) {
        return 'without posix the words decide';
    }
    if (!function_exists('bindtextdomain')) {
        return 'no gettext extension to translate with';
    }

    $was = setlocale(LC_MESSAGES, '0');
    $names = ['de_DE.UTF-8', 'de_DE.utf8', 'en_US.UTF-8', 'en_US.utf8', 'en_GB.UTF-8', 'fr_FR.UTF-8', 'tr_TR.UTF-8'];
    $locale = setlocale(LC_MESSAGES, $names);
    if (false === $locale) {
        return 'no locale here but C';
    }

    try {
        $lang = substr($locale, 0, 2);
        mkdir("$root/words/$lang/LC_MESSAGES", 0700, true);
        file_put_contents("$root/words/$lang/LC_MESSAGES/libc.mo", catalog([
            'No such file or directory' => 'Datei oder Verzeichnis nicht gefunden',
            'Not a directory' => 'Ist kein Verzeichnis',
        ]));
        bindtextdomain('libc', "$root/words");

        if ('Datei oder Verzeichnis nicht gefunden' !== posix_strerror(2)) {
            return 'the system does not take a translation of its messages';
        }

        misses($root);
        refusals($root);
    } finally {
        setlocale(LC_MESSAGES, false === $was ? 'C' : $was);
    }

    return null;
});

// Where PHP has no posix extension it cannot ask for the number, and its
// words decide. An error handler still changes nothing there.
testcase('withoutposixthewordsdecide', function () use ($bywords): ?string {
    if ($bywords) {
        return 'this is that run';
    }

    $out = [];
    $code = 0;
    exec(
        escapeshellarg(PHP_BINARY) . ' -d disable_functions=posix_access ' . escapeshellarg(__FILE__) . ' 2>&1',
        $out,
        $code
    );
    if (0 !== $code) {
        throw new \RuntimeException("the run without posix_access failed:\n     " . implode("\n     ", $out));
    }

    $names = ['afilethatisnotthereisamiss', 'afolderinthefilesplacefailsthelookup', 'anerrorhandlerchangesnothing'];
    if (!in_array('skip - aloopoflinksfailsthelookup: no symbolic links here', $out, true)) {
        $names[] = 'aloopoflinksfailsthelookup';
    }

    foreach ($names as $name) {
        same(true, in_array("ok   - $name", $out, true), "$name passed without posix_access");
    }

    return null;
});

exec('chmod -R u+rwx ' . escapeshellarg($root) . ' 2>/dev/null; rm -rf ' . escapeshellarg($root));

echo "\n$pass passed, $fail failed\n";
exit(0 === $fail ? 0 : 1);
