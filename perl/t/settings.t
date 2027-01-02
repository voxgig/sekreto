# RUN: prove -Ilib -Iplugins -It t/
# RUN-SOME: perl -Ilib -Iplugins -It t/settings.t
#
# A setting past ASCII means the same whether it holds bytes, as %ENV gives
# them, or characters, as a source under `use utf8` does, and whichever way
# Perl holds the characters inside. Each chain here has a weaker store
# behind the one under test, so a store passed over in silence shows as an
# answer from the wrong place.

use strict;
use warnings;

use File::Temp qw(tempdir);
use Test::More;

use PluginHome ();

BEGIN { PluginHome::pluginpath() }

use Voxgig::Sekreto ();
use Voxgig::Sekreto::Plugins qw(allplugins);
use Voxgig::Sekreto::Plugins::Minivault qw(createvault openvault);

my $ACUTE = "\xC3\xA9";
my $SNOW  = "\xE2\x98\x83";

my $plain = "\x{E9}";
utf8::downgrade($plain);
my $flagged = "\x{E9}";
utf8::upgrade($flagged);

# The same name in every form a program may hold it in.
my @FORMS = ( [ 'bytes', $ACUTE ], [ 'characters', $plain ], [ 'flagged characters', $flagged ] );

my $root = tempdir( CLEANUP => 1 );

sub put {
    my ( $file, $text, $mode ) = @_;
    open( my $handle, '>', $file ) or die "cannot write $file: $!";
    binmode($handle);
    print {$handle} $text;
    close($handle) or die "cannot write $file: $!";
    chmod( $mode, $file ) if defined $mode;
    return;
}

# What the chain answers for `api.token`, or the message it fails with.
sub answer {
    my ($spec) = @_;
    my $sekreto = Voxgig::Sekreto->new(
        {
            plugins   => allplugins(),
            providers => [
                $spec, { kind => 'memory', name => 'weaker', values => { API_TOKEN => 'weaker' } }
            ]
        }
    );
    my $got = eval { $sekreto->try('api.token') };
    return defined $got ? $got : "$@";
}

for my $name ( $ACUTE, $SNOW ) {
    mkdir "$root/$name" or die $!;
    put( "$root/$name/.env",      "API_TOKEN=from-dotenv\n${name}_API_TOKEN=from-dotenv-prefix\n" );
    put( "$root/$name/API_TOKEN", 'from-file' );
    put( "$root/$name/${name}_API_TOKEN", 'from-file-prefix' );
    put( "$root/$name/jwt",               'a.jwt' );
    put( "$root/$name/tool", qq{#!/bin/sh\nprintf '%s|' "\$@" "\$BORU_HOME"\n}, oct('755') );
    $ENV{"${name}_API_TOKEN"} = 'from-env';
}

sub settings {
    my ( $label, $name, $want ) = @_;

    my $dir = "$root/$name";

    is( answer( { kind => 'env', prefix => "${name}_" } ), 'from-env', "$label: env, prefix" );
    is( answer( { kind => 'dotenv', file => "$dir/.env" } ), 'from-dotenv', "$label: dotenv, file" );
    is( answer( { kind => 'dotenv', file => "$dir/.env", prefix => "${name}_" } ),
        'from-dotenv-prefix', "$label: dotenv, file and prefix" );
    is( answer( { kind => 'file', dir => $dir } ), 'from-file', "$label: file, dir" );
    is( answer( { kind => 'file', dir => $dir, prefix => "${name}_" } ),
        'from-file-prefix', "$label: file, dir and prefix" );

    my $auth = { method => 'kubernetes', role => 'r', jwtfile => "$dir/jwt" };
    like( answer( { kind => 'hashicorp', addr => 'http://127.0.0.1:1', auth => $auth } ),
        qr{^sekreto: cannot reach }, "$label: hashicorp, jwtfile" );

    is(
        answer(
            { kind => 'boru', command => "$dir/tool", namespace => $name, home => "/home/$name" }
        ),
        "vault|get|--reveal|$want:api.token|/home/$want|",
        "$label: boru, command, namespace and home"
    );
    is(
        answer(
            {
                kind    => 'secretspec',
                command => "$dir/tool",
                file    => "$dir/.env",
                prefix  => "${name}_",
                profile => $name,
                backend => $name,
                reason  => $name
            }
        ),
        "--file|$root/$want/.env|get|${want}_API_TOKEN"
          . "|--provider|$want|--profile|$want|--reason|$want||",
        "$label: secretspec, everything it takes"
    );
    return;
}

settings( $_->[0], $_->[1], $ACUTE ) for @FORMS;
settings( 'wide characters', "\x{2603}", $SNOW );

is( answer( { kind => 'file', dir => "$root/$ACUTE", prefix => "${plain}_" } ),
    'from-file-prefix', 'a folder in bytes and a prefix in characters' );

# A miss by the tool's own words, which name the key in bytes.
put( "$root/misses", qq{#!/bin/sh\necho "Secret '\$2' not found" >&2\nexit 1\n}, oct('755') );
is( answer( { kind => 'secretspec', command => "$root/misses", prefix => "${plain}_" } ),
    'weaker', 'secretspec: a key it does not hold is a miss' );

SKIP: {
    skip 'this file system takes no name that is not UTF-8', 4 if !mkdir "$root/\xFC";

    put( "$root/\xFC/.env", "API_TOKEN=from-latin\n\xFC_API_TOKEN=from-latin-prefix\n" );
    $ENV{"\xFC_API_TOKEN"} = 'from-latin-env';

    is( answer( { kind => 'dotenv', file => "$root/\xFC/.env" } ),
        'from-latin', 'a path that is not UTF-8 is still found' );
    is( answer( { kind => 'dotenv', file => "$root/\xFC/.env", prefix => "\xFC_" } ),
        'from-latin-prefix', 'and so is a prefix' );
    is( answer( { kind => 'env', prefix => "\xFC_" } ), 'from-latin-env', 'and so is a variable' );

    mkdir "$root/$plain" or die $!;
    put( "$root/$plain/.env", "API_TOKEN=from-latin\n" );
    is( answer( { kind => 'dotenv', file => "$root/$plain/.env" } ),
        'from-dotenv', 'where both are there, the UTF-8 name is the one meant' );
}

SKIP: {
    skip 'no CryptX here', scalar(@FORMS) + 1 if !eval { require Crypt::AuthEnc::GCM; 1 };

    my %asked = ( passphrase => 'a passphrase', iterations => 1000 );
    createvault( { %asked, file => "$root/$plain.skmv" } )->set( 'api.token', 'from-vault' );

    ok( -e "$root/$ACUTE.skmv" && !-e "$root/$plain.skmv", 'a vault is created under the UTF-8 name' );
    for my $form (@FORMS) {
        my ( $label, $name ) = @$form;
        is( eval { openvault( { %asked, file => "$root/$name.skmv" } )->get('api.token') },
            'from-vault', "$label: minivault, file" );
    }
}

done_testing();
