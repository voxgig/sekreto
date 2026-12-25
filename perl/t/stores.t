# RUN: prove -Ilib -Iplugins -It t/
# RUN-SOME: perl -Ilib -Iplugins -It t/stores.t
#
# A `dotenv` or `file` store that cannot be read fails the lookup, and only
# a file that is not there is a miss. Each chain here has a weaker store
# behind the one under test, so a store passed over in silence shows as an
# answer from the wrong place.

use strict;
use warnings;

use File::Temp qw(tempdir);
use Test::More tests => 12;

use PluginHome ();

BEGIN { PluginHome::pluginpath() }

use Voxgig::Sekreto;

my $root = tempdir( CLEANUP => 1 );

sub put {
    my ( $file, $text ) = @_;
    open( my $handle, '>', $file ) or die "cannot write $file: $!";
    binmode($handle);
    print {$handle} $text;
    close($handle) or die "cannot write $file: $!";
    return;
}

# What the chain answers for `api.token`, or the message it fails with.
sub answer {
    my ($spec) = @_;
    my $sekreto = Voxgig::Sekreto->new(
        {
            providers => [
                $spec, { kind => 'memory', name => 'weaker', values => { API_TOKEN => 'weaker' } }
            ]
        }
    );
    my $got = eval { $sekreto->try('api.token') };
    return defined $got ? $got : "$@";
}

mkdir "$root/good" or die $!;
put( "$root/good/.env",      "API_TOKEN=from-dotenv\n" );
put( "$root/good/API_TOKEN", "from-file\r\n" );
put( "$root/plain",          '' );
mkdir "$root/folder"          or die $!;
mkdir "$root/holds"           or die $!;
mkdir "$root/holds/API_TOKEN" or die $!;

is( answer( { kind => 'dotenv', file => "$root/good/.env" } ), 'from-dotenv', 'a dotenv file is read' );
is( answer( { kind => 'file', dir => "$root/good" } ),
    'from-file', 'a secret file is read, less one line end' );

is( answer( { kind => 'dotenv', file => "$root/gone/.env" } ),
    'weaker', 'a dotenv file that is not there is a miss' );
is( answer( { kind => 'file', dir => "$root/gone" } ),
    'weaker', 'a secret file that is not there is a miss' );
is( answer( { kind => 'file', dir => "$root/plain" } ),
    'weaker', 'a secret folder that is a plain file is a miss' );

like(
    answer( { kind => 'dotenv', file => "$root/folder" } ),
    qr{^sekreto: dotenv provider cannot read \Q$root\E/folder: \S},
    'a folder in the place of a dotenv file fails the lookup'
);
like(
    answer( { kind => 'file', dir => "$root/holds" } ),
    qr{^sekreto: file provider cannot read \Q$root\E/holds/API_TOKEN: \S},
    'a folder in the place of a secret file fails the lookup'
);

SKIP: {
    skip 'no symbolic links here', 2 if !eval { symlink( 'loop', "$root/loop" ) };

    like(
        answer( { kind => 'dotenv', file => "$root/loop/.env" } ),
        qr{^sekreto: dotenv provider cannot read },
        'a dotenv file behind a loop of links fails the lookup'
    );
    like(
        answer( { kind => 'file', dir => "$root/loop" } ),
        qr{^sekreto: file provider cannot read },
        'a secret file behind a loop of links fails the lookup'
    );
}

SKIP: {
    mkdir "$root/shut"       or die $!;
    mkdir "$root/shut/inner" or die $!;
    put( "$root/shut/inner/.env",      "API_TOKEN=hidden\n" );
    put( "$root/shut/inner/API_TOKEN", "hidden\n" );
    chmod 0000, "$root/shut" or die $!;

    # The superuser enters any folder, so nothing is refused it.
    my $entered = -e "$root/shut/inner/.env";
    skip 'this user enters a folder with no permissions', 3 if $entered;

    like(
        answer( { kind => 'dotenv', file => "$root/shut/inner/.env" } ),
        qr{^sekreto: dotenv provider cannot read },
        'a dotenv file in a folder that cannot be entered fails the lookup'
    );
    like(
        answer( { kind => 'file', dir => "$root/shut/inner" } ),
        qr{^sekreto: file provider cannot read },
        'a secret file in a folder that cannot be entered fails the lookup'
    );
    chmod 0700, "$root/shut" or die $!;
    is( answer( { kind => 'file', dir => "$root/shut/inner" } ),
        'hidden', 'and is read once the folder can be entered' );
}

chmod 0700, "$root/shut";
