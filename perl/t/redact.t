# RUN: prove -Ilib -Iplugins -It t/
# RUN-SOME: perl -Ilib -Iplugins -It t/redact.t
#
# Perl holds a text past ASCII as bytes or as characters, and a store may
# give the one where a log line is the other. The spec holds characters only.

use strict;
use warnings;

use Test::More;

use PluginHome ();

BEGIN { PluginHome::pluginpath() }

use Voxgig::Sekreto qw(redact);

my $chars = "tok-\x{E9}";
my $bytes = "tok-\xC3\xA9";
my $wide  = "tok-\x{E9}\x{2603}";

# The same characters, held the other way inside.
my $flagged = $chars;
utf8::upgrade($flagged);

my @rows = (
    [ 'characters in characters', "a $chars b",       [$chars],          'a [redacted] b' ],
    [ 'bytes in bytes',           "a $bytes b",       [$bytes],          'a [redacted] b' ],
    [ 'characters in bytes',      "a $bytes b",       [$chars],          'a [redacted] b' ],
    [ 'flagged, in bytes',        "a $bytes b",       [$flagged],        'a [redacted] b' ],
    [ 'bytes in characters',      "a $chars b",       [$bytes],          'a [redacted] b' ],
    [ 'bytes in flagged',         "a $flagged b",     [$bytes],          'a [redacted] b' ],
    [ 'past U+00FF, in bytes',    "a $bytes\xE2\x98\x83 b", [$wide],     'a [redacted] b' ],
    [ 'the longest first, whichever kind it is', "a $wide b", [ $bytes, $wide ], 'a [redacted] b' ],
    [ 'not UTF-8',                "a tok-\xFF b",     ["tok-\xFF"],      'a [redacted] b' ],
    [ 'another text',             "a tok-e\x{301} b", [ $chars, $bytes ], "a tok-e\x{301} b" ],
    [ 'too short',                "a \x{E9}bc b",     ["\x{E9}bc"],      "a \x{E9}bc b" ],
);

plan tests => scalar @rows;

for my $row (@rows) {
    my ( $label, $text, $values, $want ) = @$row;
    is( redact( $text, $values ), $want, $label );
}
