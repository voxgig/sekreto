// RUN: make seam
//
// A text whose bytes are not UTF-8 is read as the canonical port reads it,
// wherever it comes from. Each chain has a weaker store behind the one
// under test, so a text taken for an absent one shows.

import 'dart:io';

import '../plugins/plugins.dart' show allplugins;
import '../src/sekreto.dart';
import '../src/spec.dart';

const String PKG = 'build/package_config.json';
const String BAD = '\u{FFFD}';

/// What follows `tok-`, and the text that the canonical port reads from it.
const List<(String, List<int>, String)> TEXTS = [
  ('good', [0xC3, 0xA9, 0xE2, 0x98, 0x83, 0xF0, 0x9F, 0x98, 0x80], 'é☃😀'),
  ('a mark', [0xEF, 0xBB, 0xBF, 0x61], '\u{FEFF}a'),
  ('FF', [0xFF], BAD),
  ('Latin-1', [0xE9, 0x61], '${BAD}a'),
  ('cut at the end', [0xE2, 0x98], BAD),
  ('cut in the middle', [0xE2, 0x98, 0x61], '${BAD}a'),
  ('cut at three', [0xF0, 0x9F, 0x98], BAD),
  ('no lead byte', [0x80], BAD),
  ('overlong, two', [0xC0, 0xAF], BAD + BAD),
  ('overlong, three', [0xE0, 0x80, 0xAF], BAD + BAD + BAD),
  ('a surrogate', [0xED, 0xA0, 0x80], BAD + BAD + BAD),
  ('too far', [0xF4, 0x90, 0x80, 0x80], BAD + BAD + BAD + BAD),
  ('no such lead', [0xF5, 0x80, 0x80, 0x80], BAD + BAD + BAD + BAD),
];

int failcount = 0;

void eq(String label, String want, String got) {
  if (want == got) {
    print('ok   - $label');
  } else {
    failcount++;
    print('FAIL - $label\n       want ${shown(want)}\n        got ${shown(got)}');
  }
}

String shown(String text) =>
    text.codeUnits.map((unit) => unit.toRadixString(16)).join(' ');

Future<String> answer(ProviderSpec spec) async {
  final secrets = sekreto([
    spec,
    ProviderSpec(
        kind: 'memory', name: 'weaker', values: {'API_TOKEN': 'weaker'}),
  ], plugins: allplugins);
  try {
    return await secrets.get('api.token');
  } catch (err) {
    return '$err';
  }
}

Future<void> child() async {
  for (var at = 0; at < TEXTS.length; at++) {
    print(shown(await answer(ProviderSpec(kind: 'env', prefix: 'T${at}_'))));
  }
}

Future<void> main(List<String> args) async {
  if (args.isNotEmpty) {
    return child();
  }

  final dir = Directory.systemTemp.createTempSync('sekreto-text-');
  final tool = File('${dir.path}/tool')
    ..writeAsStringSync('#!/bin/sh\ncat "\$(dirname "\$0")/API_TOKEN"\n');
  Process.runSync('chmod', ['755', tool.path]);

  final exports = StringBuffer();

  for (final (at, (label, raw, text)) in TEXTS.indexed) {
    final want = 'tok-$text';
    final bytes = [...'tok-'.codeUnits, ...raw];

    File('${dir.path}/API_TOKEN').writeAsBytesSync(bytes);
    // The byte in the comment must not cost the file its key.
    File('${dir.path}/.env').writeAsBytesSync([
      ...'# cl'.codeUnits, 0xE9, ...'\nAPI_TOKEN='.codeUnits, ...bytes, 0x0A, //
    ]);

    eq('file: $label', want,
        await answer(ProviderSpec(kind: 'file', dir: dir.path)));
    eq('dotenv: $label', want,
        await answer(ProviderSpec(kind: 'dotenv', file: '${dir.path}/.env')));
    eq('boru: $label', want,
        await answer(ProviderSpec(kind: 'boru', command: tool.path)));

    final octal =
        bytes.map((byte) => '\\${byte.toRadixString(8).padLeft(3, '0')}');
    exports.writeln("export T${at}_API_TOKEN=\"\$(printf '${octal.join()}')\"");
  }

  final ran = Process.runSync('/bin/sh', [
    '-c', '${exports}exec "\$0" "\$@"', Platform.resolvedExecutable, //
    'run', '--packages=$PKG', 'test/text_test.dart', 'child',
  ]);
  final lines = '${ran.stdout}'.split('\n');
  for (final (at, (label, _, text)) in TEXTS.indexed) {
    eq('env: $label', shown('tok-$text'),
        at < lines.length ? lines[at] : '${ran.stderr}');
  }

  dir.deleteSync(recursive: true);

  if (0 < failcount) {
    print('$failcount failed');
    exit(1);
  }
}
