# RUN: prove -Ilib -Iplugins -It t/
# RUN-SOME: perl -Ilib -Iplugins -It t/plugins.t
#
# THE PLUGIN SEAM, from both sides.
#
# Moving the provider kinds that open sockets and spawn processes out of the
# core made a consumer's PLUGIN LIST load-bearing: a kind nobody passed in is
# not in the catalog, and a chain naming it is refused. That is the intended
# behaviour, and it means a consumer can be broken without a single
# conformance test noticing - t/sekreto.t hands the full set to every chain
# it builds, so it can never see a missing one. So the full set is pinned
# here: it holds every kind, every kind builds, and the CLI passes it.
#
# The other half is the boundary itself. `plugins/` is a second @INC root,
# so `perl -Ilib` cannot find one of these modules at all - and the three
# tests at the end run a FRESH INTERPRETER to prove it, because this one has
# loaded everything on purpose.

use strict;
use warnings;

use File::Basename qw(dirname);
use File::Spec;
use IO::Socket::INET ();
use JSON::PP ();
use POSIX ();
use Test::More tests => 23;

use PluginHome ();

BEGIN { PluginHome::pluginpath() }

use Voxgig::Sekreto qw(providerplugin);
use Voxgig::Sekreto::Plugins qw(allplugins);
use Voxgig::Sekreto::Plugins::Hashicorp qw(hashicorp);

my @PLUGINS = sort qw(
  awsparams awssecrets azuresecrets boru doppler gcpsecrets
  hashicorp infisical minivault onepassword secretspec
);

my @BUILTIN = qw(env memory dotenv file);

my @EVERY = sort( @BUILTIN, @PLUGINS );

my $HERE = dirname( File::Spec->rel2abs(__FILE__) );
my $LIB     = File::Spec->catdir( $HERE, '..', 'lib' );
my $PLUGINS = File::Spec->catdir( $HERE, '..', 'plugins' );

# What loading something pulls in, read from a FRESH interpreter: this one
# has loaded every plugin above, deliberately, so it cannot answer the
# question itself.
sub fresh {
    my ( $code, @inc ) = @_;

    my @cmd = (
        $^X, ( map { '-I' . $_ } @inc ),
        '-e', $code . '; print join(",", sort grep { m{^Voxgig/Sekreto} } keys %INC)'
    );

    # @INC IS THE BOUNDARY, so the child must not inherit one. `prove -I`
    # exports PERL5LIB, and a grandchild picks it up: with `plugins` still on
    # the path this test read as green while proving only that the core did
    # not HAPPEN to load a plugin, rather than that it could not find one.
    local $ENV{PERL5LIB} = '';
    local $ENV{PERLLIB}  = '';

    open( my $handle, '-|', @cmd ) or die "cannot run perl: $!";
    local $/ = undef;
    my $out = <$handle>;
    close($handle);

    return defined $out ? $out : '';
}

# --- the full set --------------------------------------------------------

is_deeply(
    [ sort map { $_->{name} } @{ allplugins() } ],
    \@PLUGINS,
    'the full set holds every kind'
);

# Naming a kind is not enough: a kind can be in the catalog and still fail to
# build. Construction is what the CLI does before any network.
subtest 'every kind builds from a spec' => sub {
    plan tests => 3;

    my $secrets = Voxgig::Sekreto->new(
        {
            plugins   => allplugins(),
            providers => [
                map {
                    {
                        kind       => $_,
                        addr       => 'http://127.0.0.1:8200',
                        token      => 't',
                        dir        => '/tmp',
                        file       => '/tmp/.env',
                        passphrase => 'p',
                        values     => {},
                    }
                } @EVERY
            ],
        }
    );

    is_deeply( $secrets->stores, \@EVERY, 'every kind is a store' );

    my $live = $secrets->host->list;
    is_deeply( [ sort keys %{$live} ], \@EVERY, 'every kind is an instance' );
    is_deeply( [ sort keys %{ { map { $_ => 1 } values %{$live} } } ],
        ['live'], 'and every instance is live' );
};

subtest 'the cli passes the full set' => sub {
    plan tests => 2;

    open( my $handle, '<', File::Spec->catfile( $HERE, '..', 'cli', 'sekreto-cli.pl' ) )
      or die "cannot read the cli: $!";
    local $/ = undef;
    my $src = <$handle>;
    close($handle);

    like( $src, qr/use Voxgig::Sekreto::Plugins qw\(allplugins\);/, 'it loads the full set' );
    like( $src, qr/plugins\s*=>\s*allplugins\(\)/,                  'and it passes it' );
};

# --- what a consumer sees ------------------------------------------------

subtest 'one plugin is enough for a chain that names only it' => sub {
    plan tests => 5;

    my $secrets = Voxgig::Sekreto->new(
        {
            plugins   => [ hashicorp() ],
            providers => [
                { kind => 'memory', values => { API_TOKEN => 'tok01' } },
                {
                    kind  => 'hashicorp',
                    name  => 'prod',
                    addr  => 'https://vault.example.com',
                    token => 't',
                },
            ],
        }
    );

    is_deeply( $secrets->stores, [ 'memory', 'prod' ], 'the chain is what was asked for' );
    is_deeply(
        $secrets->sources,
        [ 'memory', 'hashicorp:https://vault.example.com/secret' ],
        'and it describes itself'
    );
    is( $secrets->get('api.token'), 'tok01', 'and it resolves' );

    # The plugin host is what the chain is made of, and it reads like the
    # chain: the kind, or kind$store for a named store.
    is_deeply(
        $secrets->host->list,
        { 'memory' => 'live', 'hashicorp$prod' => 'live' },
        'the host reads like the chain'
    );
    is_deeply(
        $secrets->catalog->names,
        [ 'dotenv', 'env', 'file', 'hashicorp', 'memory' ],
        'and the catalog is the four built-ins plus the one that was passed'
    );
};

subtest 'a kind that was not passed in is refused, naming the fix' => sub {
    plan tests => 2;

    eval {
        Voxgig::Sekreto->new(
            { plugins => [ hashicorp() ], providers => [ { kind => 'doppler', token => 't' } ] } );
    };
    is(
        "$@",
        'sekreto: unknown provider kind: doppler'
          . ' (available: dotenv, env, file, hashicorp, memory)'
          . ' - doppler is a sekreto plugin, not built in: pass it in the plugins option',
        'a plugin that was not passed in says what to pass'
    );

    # A kind nobody ships is a typo, and gets no such hint.
    eval { Voxgig::Sekreto->new( { providers => [ { kind => 'vualt' } ] } ) };
    is(
        "$@",
        'sekreto: unknown provider kind: vualt (available: dotenv, env, file, memory)',
        'a kind nobody ships is just unknown'
    );
};

# Two providers MAY share a store name - a directed read walks both, and the
# spec pins it - but an instance ref may not, so the second gets a numbered
# tag from the host and keeps its store name.
subtest 'a repeated store name keeps the store and numbers the instance' => sub {
    plan tests => 4;

    my $secrets = Voxgig::Sekreto->new(
        {
            providers => [
                { kind => 'memory', values => {} },
                { kind => 'memory', values => { API_TOKEN => 'second' } },
                { kind => 'memory', name   => 'pair', values => {} },
                { kind => 'memory', name   => 'pair', values => { API_TOKEN => 'pair2' } },
            ]
        }
    );

    is_deeply( $secrets->stores, [ 'memory', 'pair' ], 'the stores are the two names' );
    is_deeply(
        [ sort keys %{ $secrets->host->list } ],
        [ 'memory', 'memory$1', 'memory$2', 'memory$pair' ],
        'and the instances are four'
    );
    is( $secrets->getfrom( 'memory', 'api.token' ), 'second', 'a directed read walks both' );
    is( $secrets->getfrom( 'pair',   'api.token' ), 'pair2',  'under either name' );
};

eval {
    Voxgig::Sekreto->new(
        { providers => [ { kind => 'memory', name => 'my store', values => {} } ] } );
};
is( "$@", 'sekreto: invalid store name: my store', 'a store name must be a valid tag' );

# A provider that refuses its own configuration raises a SekretoError from
# inside the plugin's `define`. The spec pins that message byte for byte, so
# it must come back out of the host as itself - not wrapped as
# plugin_define_failed, and not as a Voxgig::Plugin::Error.
subtest 'a SekretoError raised in define comes back out as itself' => sub {
    plan tests => 2;

    eval {
        Voxgig::Sekreto->new(
            {
                plugins   => [ hashicorp() ],
                providers => [
                    { kind => 'hashicorp', addr => 'http://127.0.0.1:1', token => 't', kv => 3 }
                ],
            }
        );
    };

    isa_ok( $@, 'Voxgig::Sekreto::SekretoError', 'the error' );
    is( "$@", 'sekreto: hashicorp: unsupported kv version: 3', 'and it is byte for byte' );
};

sub refusalofkv {
    my ($kv) = @_;
    my %spec = ( kind => 'hashicorp', addr => 'http://127.0.0.1:1', token => 't', kv => $kv );
    eval {
        Voxgig::Sekreto->new(
            {
                plugins   => [ hashicorp() ],
                providers => [ \%spec ],
                refuse    => sub { Voxgig::Sekreto::SekretoError->new( 'asked ' . $_[1] ) },
            }
        )->get('api.token');
    };
    return "$@";
}

# Options can hold a number that JSON has no text for. An infinite kv is no
# version, and NaN is none given, as the address asked shows.
subtest 'an infinite kv is no version' => sub {
    plan tests => 3;

    my $infinity    = 9**9**9;
    my $unsupported = 'sekreto: hashicorp: unsupported kv version: ';
    is( refusalofkv($infinity),  $unsupported . 'Infinity',  'an infinity' );
    is( refusalofkv(-$infinity), $unsupported . '-Infinity', 'the other' );
    is( refusalofkv( $infinity - $infinity ),
        'asked http://127.0.0.1:1/v1/secret/data/api', 'NaN' );
};

subtest 'a kv that JSON has no text for is named by its type' => sub {
    my @cases = (
        [ sub { 1 }, 'CODE' ], [ \'x', 'SCALAR' ], [ [ sub { 1 } ], 'ARRAY' ],
        [ bless( {}, 'Thing' ), 'Thing' ],
    );
    plan tests => scalar @cases;

    is( refusalofkv( $_->[0] ), 'sekreto: hashicorp: unsupported kv version: ' . $_->[1], $_->[1] )
        for @cases;
};

# ...and any other error is not sekreto's to rewrite: it surfaces as the host
# reports it, naming the instance and the cause.
subtest 'any other error raised in define is the hosts report of it' => sub {
    plan tests => 2;

    eval {
        Voxgig::Sekreto->new(
            {
                plugins   => [ providerplugin( 'broken', sub { die "boom\n" } ) ],
                providers => [ { kind => 'broken' } ],
            }
        );
    };

    is( $@->code, 'plugin_define_failed', 'the host wrapped it' );
    like( "$@", qr/boom/, 'and it still names the cause' );
};

subtest 'a custom kind is one providerplugin call' => sub {
    plan tests => 2;

    my $shouty = providerplugin( 'shouty',
        sub { Shouty->new( $_[0]->{values} || {} ) } );

    my $secrets = Voxgig::Sekreto->new(
        {
            plugins   => [$shouty],
            providers => [ { kind => 'shouty', values => { 'API.TOKEN' => 'loud' } } ],
        }
    );

    is( $secrets->get('api.token'), 'loud', 'a custom kind resolves' );
    is_deeply( $secrets->host->list, { shouty => 'live' }, 'and it is an instance like any other' );
};

# A plugin that names a built-in kind replaces it: that is how a host
# substitutes an implementation, and never an accident, because the four
# names are documented.
{
    my $secrets = Voxgig::Sekreto->new(
        {
            plugins   => [ providerplugin( 'memory', sub { Replaced->new } ) ],
            providers => [ { kind => 'memory', values => { API_TOKEN => 'original' } } ],
        }
    );

    is( $secrets->get('api.token'), 'replaced', 'a plugin may replace a built-in kind' );
}

subtest 'close tears the chain down and keeps redaction' => sub {
    plan tests => 5;

    my $secrets =
      Voxgig::Sekreto->new(
        { providers => [ { kind => 'memory', values => { API_TOKEN => 'tok01' } } ] } );

    is( $secrets->get('api.token'), 'tok01', 'it resolves while it is live' );

    $secrets->close;

    is_deeply( $secrets->host->list, {}, 'every instance is gone' );
    is_deeply( $secrets->stores,       [], 'and so is every store' );
    is( $secrets->try('api.token'), undef, 'there is nothing left to read from' );
    is( $secrets->redactall('token=tok01'),
        'token=[redacted]', 'and redaction still knows every value' );
};

# --- the boundary itself -------------------------------------------------

# The core loads no plugin. `plugins/` is NOT on @INC below, so this is not
# a claim about what the core happens to reach: with -Ilib alone not one
# plugin module is findable, and the core builds and resolves a chain of
# built-ins anyway.
subtest 'the core loads no plugin' => sub {
    plan tests => 2;

    is(
        fresh( 'use Voxgig::Sekreto ()', $LIB, PluginHome::pluginlib() ),
        'Voxgig/Sekreto.pm,Voxgig/Sekreto/Addr.pm,Voxgig/Sekreto/Providers.pm',
        'loading the core loads the core'
    );

    is(
        fresh(
            'use Voxgig::Sekreto (); my $s = Voxgig::Sekreto->new({providers=>[{kind=>"memory",'
              . 'values=>{API_TOKEN=>"tok01"}},{kind=>"env"},{kind=>"dotenv"},{kind=>"file",dir=>"/tmp"}]});'
              . 'die "wrong" if "tok01" ne $s->get("api.token")',
            $LIB, PluginHome::pluginlib()
        ),
        'Voxgig/Sekreto.pm,Voxgig/Sekreto/Addr.pm,Voxgig/Sekreto/Providers.pm',
        'and a chain of built-ins runs with no plugin on @INC at all'
    );
};

# ...and one plugin loads only itself: the core, this module, and the shared
# HTTP half. Not the other nine, and not `Sigv4` - request signing belongs to
# the two aws kinds, and it was Httpjson borrowing its URL escaper that used
# to drag a hash function into a chain that speaks to Doppler.
is(
    fresh( 'use Voxgig::Sekreto::Plugins::Hashicorp ()', $LIB, $PLUGINS, PluginHome::pluginlib() ),
    'Voxgig/Sekreto.pm,Voxgig/Sekreto/Addr.pm,Voxgig/Sekreto/Plugins/Hashicorp.pm,'
      . 'Voxgig/Sekreto/Plugins/Httpjson.pm,Voxgig/Sekreto/Providers.pm',
    'one plugin loads only itself'
);

# The full set is built on demand: having Voxgig::Sekreto::Plugins on @INC
# costs nothing until something calls allplugins(), which is the moment the
# whole cost of every store client is paid.
subtest 'the full set is built on demand' => sub {
    plan tests => 2;

    is(
        fresh( 'use Voxgig::Sekreto::Plugins ()', $LIB, $PLUGINS, PluginHome::pluginlib() ),
        'Voxgig/Sekreto/Plugins.pm',
        'the full set module alone loads nothing'
    );

    my $after = fresh( 'use Voxgig::Sekreto::Plugins qw(allplugins); allplugins()',
        $LIB, $PLUGINS, PluginHome::pluginlib() );

    my @missing = grep { -1 == index( $after, 'Plugins/' . $_ . '.pm' ) }
      qw(Hashicorp Boru Aws Gcpsecrets Azuresecrets Onepassword Doppler
      Infisical Secretspec Sigv4 Httpjson Proc);

    is_deeply( \@missing, [], 'and calling it loads every one of them' );
};

# `plugins => ['Voxgig::Sekreto::Plugins::Hashicorp']` is the module, not the
# definition it holds, and a module is refused by name, saying what to call.
subtest 'a module passed as a plugin is refused' => sub {
    plan tests => 2;

    eval {
        Voxgig::Sekreto->new(
            { plugins => ['Voxgig::Sekreto::Plugins::Hashicorp'], providers => [] } );
    };
    is(
        "$@",
        'sekreto: not a plugin definition: the module Voxgig::Sekreto::Plugins::Hashicorp'
          . ' - call the definition it holds:'
          . ' use Voxgig::Sekreto::Plugins::Hashicorp qw(hashicorp); hashicorp()',
        'the module name names the call that was meant'
    );

    # And the other half of the same mistake: the sub, uncalled.
    eval { Voxgig::Sekreto->new( { plugins => [ \&hashicorp ], providers => [] } ) };
    is(
        "$@",
        'sekreto: not a plugin definition: a code reference'
          . ' - a definition is what calling it returns',
        'an uncalled definition sub is refused too'
    );
};

# What the compiler cannot see, a grep does: the core must not so much as
# name the platform modules the split moved out. `use HTTP::Tiny` in
# lib/ would still pass every test above - the boundary is @INC, and
# HTTP::Tiny is not under plugins/ - so the rule that a built-in kind reads
# at most a local file is checked here directly.
subtest 'the core loads no platform module' => sub {
    my @core = glob( File::Spec->catfile( $LIB, 'Voxgig', '*.pm' ) );
    push @core, glob( File::Spec->catfile( $LIB, 'Voxgig', 'Sekreto', '*.pm' ) );

    plan tests => scalar(@core);

    for my $file (@core) {
        open( my $handle, '<', $file ) or die "cannot read $file: $!";
        my @named = grep {
            m{^\s*(?:use|require)\s+(HTTP::|Digest::|IPC::|MIME::|IO::Socket|Net::|Socket)}
        } <$handle>;
        close($handle);

        is_deeply( [ map { s/^\s+|\s+$//gr } @named ],
            [], ( File::Spec->splitpath($file) )[2] . ' names no socket, hash or subprocess' );
    }
};

# A text expiry is a lifetime only when the whole of it is a number, as
# the canonical's Number() reads it.
subtest 'a text expiry is a whole number or none' => sub {
    require Voxgig::Sekreto::Plugins::Httpjson;

    my @cases = (
        [ '3600',    3540 ], [ ' 3600 ',       3540 ], [ "3600\n", 3540 ], [ '+3600', 3540 ],
        [ '1e3',     940 ],  [ '3600.',        3540 ], [ '.5e4',   4940 ], [ '5.e3',  4940 ],
        [ '3600abc', 0 ],    [ '3600 seconds', 0 ],    [ '36 00',  0 ],    [ '1_000', 0 ],
        [ '12e',     0 ],    [ '',             0 ],    [ ' ',      0 ],    [ 'abc',   0 ],
        [ '-5',      0 ],
    );

    plan tests => scalar @cases;

    for my $case (@cases) {
        my ( $text, $wanted ) = @$case;
        my $at  = Voxgig::Sekreto::Plugins::Httpjson::renewafter($text);
        my $got = defined $at ? int( $at - time() + 0.5 ) : 0;
        is( $got, $wanted, qq{an expiry of "$text", in seconds, where 0 is never} );
    }
};

# An expiry is read as the canonical's Number() reads it. Each row is a
# text and the seconds from now to its renew time there: `never`, a count,
# or `1e30` for a time past any process.
subtest 'an expiry is read as Number() reads it' => sub {
    require Voxgig::Sekreto::Plugins::Httpjson;

    plan tests => 13;

    my $inf  = 9**9**9;
    my $lead = sub {
        my ($value) = @_;
        my $at = Voxgig::Sekreto::Plugins::Httpjson::renewafter($value);
        return 'never' if !defined $at || $inf == $at;

        my $ahead = $at - time();
        return 'past' if !( 0 < $ahead );

        return 1e9 <= $ahead ? '1e30' : int( $ahead + 0.5 );
    };

    my @rows = (
        [ 'plain', "3600", '3540' ],
        [ 'spaces', " 3600 ", '3540' ],
        [ 'tabnl', "\t3600\n", '3540' ],
        [ 'lead-nbsp', "\x{a0}3600", '3540' ],
        [ 'trail-ideosp', "3600\x{3000}", '3540' ],
        [ 'lead-feff', "\x{feff}3600", '3540' ],
        [ 'lead-ls', "\x{2028}3600", '3540' ],
        [ 'lead-nel', "\x{85}3600", 'never' ],
        [ 'trail-nel', "3600\x{85}", 'never' ],
        [ 'lead-zwsp', "\x{200b}3600", 'never' ],
        [ 'hex', "0x10", '1' ],
        [ 'hex-upper', "0X1F4", '440' ],
        [ 'hex-spaces', " 0x1F4 ", '440' ],
        [ 'octal', "0o1750", '940' ],
        [ 'binary', "0b1111101000", '940' ],
        [ 'hex-neg', "-0x10", 'never' ],
        [ 'hex-plus', "+0x10", 'never' ],
        [ 'hex-empty', "0x", 'never' ],
        [ 'hex-float', "0x1p10", 'never' ],
        [ 'octal-bad', "0o8", 'never' ],
        [ 'binary-bad', "0b2", 'never' ],
        [ 'exp', "1e3", '940' ],
        [ 'exp-upper', "1E3", '940' ],
        [ 'exp-plus', "1e+3", '940' ],
        [ 'exp-neg', "1e-3", '1' ],
        [ 'exp-empty', "1e", 'never' ],
        [ 'exp-only', "e3", 'never' ],
        [ 'point-lead', ".5e4", '4940' ],
        [ 'point-trail', "5000.", '4940' ],
        [ 'point-trail-exp', "5.e3", '4940' ],
        [ 'point-only', ".", 'never' ],
        [ 'half', "0.5", '1' ],
        [ 'plus', "+3600", '3540' ],
        [ 'minus', "-3600", 'never' ],
        [ 'plus-only', "+", 'never' ],
        [ 'plus-space', "+ 3600", 'never' ],
        [ 'two-signs', "--3600", 'never' ],
        [ 'infinity', "Infinity", 'never' ],
        [ 'plus-infinity', "+Infinity", 'never' ],
        [ 'minus-infinity', "-Infinity", 'never' ],
        [ 'infinity-lower', "infinity", 'never' ],
        [ 'inf', "inf", 'never' ],
        [ 'nan-lower', "nan", 'never' ],
        [ 'nan', "NaN", 'never' ],
        [ 'underscore', "1_000", 'never' ],
        [ 'suffix-d', "1000d", 'never' ],
        [ 'suffix-f', "1000f", 'never' ],
        [ 'suffix-n', "1000n", 'never' ],
        [ 'suffix-l', "1000L", 'never' ],
        [ 'arabic-digits', "\x{661}\x{660}\x{660}\x{660}", 'never' ],
        [ 'fullwidth-digits', "\x{ff11}\x{ff10}\x{ff10}\x{ff10}", 'never' ],
        [ 'empty', "", 'never' ],
        [ 'blank', "   ", 'never' ],
        [ 'comma-group', "1,000", 'never' ],
        [ 'comma-point', "1000,5", 'never' ],
        [ 'trailing-text', "3600abc", 'never' ],
        [ 'inner-space', "36 00", 'never' ],
        [ 'huge-exp', "1e400", 'never' ],
        [ 'big', "1e30", '1e30' ],
        [ 'big-digits', "1000000000000000000000000000000", '1e30' ],
        [ 'lead-zeros', "00500", '440' ],
        [ 'zero', "0", 'never' ],
        [ 'neg-zero', "-0", 'never' ],
        [ 'true-text', "true", 'never' ],
        [ 'null-text', "null", 'never' ],
        [ 'num-3600', 3600, '3540' ],
        [ 'num-1.5',  1.5,  '1' ],
        [ 'num-1e30', 1e30, '1e30' ],
        [ 'num-0',    0,    'never' ],
        [ 'num-neg',  -5,   'never' ],
        [ 'num-inf',  $inf, 'never' ],
    );

    my @apart = map { $_->[0] . ': ' . $_->[2] . ', not ' . $lead->( $_->[1] ) }
        grep { $_->[2] ne $lead->( $_->[1] ) } @rows;
    is_deeply( \@apart, [], 'no row is apart from the canonical' );

    for my $text ( '9' x 1000, '0x' . ( 'f' x 1000 ), '1e' . ( '9' x 1000 ) ) {
        isnt( $lead->($text), 'past', 'a text of a thousand characters' );
    }
    is( $lead->( '-' . ( '9' x 1000 ) ), 'never', 'a thousand digits below zero' );

    my $zeros = '0' x 1000;
    is( $lead->( '0.' . $zeros . '36e1004' ), '3540',  'a thousand zeros after the point' );
    is( $lead->( '36' . $zeros . 'e-998' ),   '3540',  'a thousand zeros before it' );
    is( $lead->( '1e-' . ( '9' x 1000 ) ),    'never', 'an exponent of a thousand digits below zero' );
    is( $lead->('1.7976931348623159e308'),    'never', 'past the largest float' );
    is( $lead->( '0x' . ( 'f' x 256 ) ),      'never', '256 hex digits' );

    # In milliseconds these are past a float in the canonical, which is
    # never there.
    for my $text ( '1.7976931348623157e308', '0x' . ( 'f' x 255 ) ) {
        like( $lead->($text), qr/\A(?:1e30|never)\z/, 'a lifetime near the largest float' );
    }
    is( $lead->("3600\xFF"),             'never', 'a byte that is not UTF-8' );
};

# --- a text as JSON ------------------------------------------------------

# Texts that JSON.parse refuses, as the bytes a store sends.
my @NOTJSON = (
    '{"a":1} x', '{"a":1}{"a":2}', '{"a":1}}', '{"a":1},', '1 2', '[1]]', 'truex', 'nullx',
    '{"a":1 "b":2}', '[1 2]', '{"a":1]', '[1}', '{"a":1,}', '[1,]', '{,"a":1}', '[,1]',
    '{"a":1,,"b":2}', '[1,,2]', '{"a"}', '{"a" 1}', '{"a"=1}', '{"a":}', '{"a"::1}', '{a:1}',
    "{'a':1}", "'a'", 'tru', 'True', 'undefined', '"\\q"', "\"\\'\"", '"\\x41"', '"\\U0041"',
    '"\\0"', "\"\\\n\"", '/* c */{"a":1}', '{"a":1/* c */}', '{"a":1}//c', "{\"a\":1//c\n}",
    "#c\n{\"a\":1}", "\"x\x01y\"", "\"x\ty\"", "\"x\ny\"", "\"x\ry\"", "\"x\x1Fy\"", "\"x\x00y\"",
    "{\"x\ty\":1}", "[\f1]", "[\x0B1]", "[\x001]", "[\x1C1]", "[\xC2\x851]", "[\xC2\xA01]",
    "[\xE1\x9A\x801]", "[\xE2\x80\x801]", "[\xE2\x80\xA81]", "[\xE2\x80\xAF1]", "[\xE2\x81\x9F1]",
    "[\xE3\x80\x801]", "\f1", "1\f", "1\x00", '{"a":"b', '{"a":"b"', '{"a":', '{"a"', '{"a', '{',
    '[1', '[', '"a', '"a\\', '"a\\u00', '', ' ',
);

# Texts that it reads, each with what it holds under `a`.
my @ISJSON = (
    [ " \t\r\n{ \"b\" : [ ] , \"c\" : [ 1 , 2 ] , \"a\" : \"x\" } \t\r\n", 'x' ],
    [ '{"b":{},"c":null,"d":true,"e":false,"f":-0.5e+1,"a":"x"}', 'x' ],
    [ '{"a":"\\"\\\\\\/\\b\\f\\n\\r\\t\\u0041\\u00e9\\u20AC"}', "\"\\/\b\f\n\r\tA\xC3\xA9\xE2\x82\xAC" ],
    [ '{"a":"\\\\q"}', '\\q' ], [ '{"a":"// \\"/* \\\\"}', '// "/* \\' ],
    [ "{\"a\":\"\x7F\xC2\x85\xE2\x80\xA8\"}", "\x7F\xC2\x85\xE2\x80\xA8" ],
    [ '{"a":"x","a":"y"}', 'y' ], [ '{"a":"x","b":1,"a":{"a":"z"},"a":"y"}', 'y' ],
    [ '{"":"x","a":"y"}', 'y' ],
);

# What a chain of one store makes of the answers, which a server in a
# process of its own gives, one a request.
sub asked {
    my ( $spec, $name, $lookups, @answers ) = @_;

    my $server = IO::Socket::INET->new( Listen => 5, LocalAddr => '127.0.0.1' )
        or die "cannot listen: $!";
    my $addr  = 'http://127.0.0.1:' . $server->sockport;
    my $child = fork;
    die "cannot fork: $!" if !defined $child;

    if ( !$child ) {
        for my $answer (@answers) {
            my $conn   = $server->accept or last;
            my $length = 0;
            while ( my $line = <$conn> ) {
                $length = $1 if $line =~ /\Acontent-length:\s*([0-9]+)/i;
                last if "\r\n" eq $line;
            }
            read $conn, my $body, $length if $length;
            print {$conn} "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: "
                . length($answer) . "\r\n\r\n" . $answer;
            close $conn;
        }
        POSIX::_exit(0);
    }
    close $server;

    my $secrets = Voxgig::Sekreto->new(
        {
            plugins   => allplugins(),
            providers => [ { %$spec, addr => $addr } ],
            cache     => 0,
        }
    );
    # A store that escapes a letter past ASCII gives it as a character, and
    # one that does not as its bytes.
    my @made = map {
        local $SIG{__WARN__} = sub { die @_ };
        my $value = eval { $secrets->try($name) };
        $value = "$@" if $@;
        utf8::encode($value) if defined $value && $value =~ /[^\x00-\xFF]/;
        $value;
    } 1 .. $lookups;

    kill 'TERM', $child;
    waitpid $child, 0;
    return \@made;
}

subtest 'a text is read as JSON.parse reads it' => sub {
    my %vault = ( kind => 'hashicorp', token => 't', kv => 1 );
    my %aws   = ( kind => 'awssecrets', region => 'r', keyid => 'k', secret => 's' );
    my $held  = sub { JSON::PP->new->encode( { SecretString => $_[0] } ) };

    my $made = asked( \%vault, 'api.a', scalar(@NOTJSON), @NOTJSON );
    my @read = grep { ( $made->[$_] // 'nothing' ) !~ /malformed response/ } 0 .. $#NOTJSON;
    is_deeply( [ @NOTJSON[@read] ], [], 'an answer that is not JSON is malformed' );

    my @plain = map { $held->($_) } @NOTJSON;
    is_deeply( asked( \%aws, 'api', scalar(@plain), @plain ),
        \@NOTJSON, 'a SecretString that is not is a plain text' );
    is_deeply( asked( \%aws, 'api.a', scalar(@plain), @plain ),
        [ map { undef } @NOTJSON ], 'with no fields' );

    my @wanted = map { $_->[1] } @ISJSON;
    my @under  = map { '{"data":' . $_->[0] . '}' } @ISJSON;
    is_deeply( asked( \%vault, 'api.a', scalar(@under), @under ),
        \@wanted, 'an answer that is JSON is read' );
    my @map = map { $held->( $_->[0] ) } @ISJSON;
    is_deeply( asked( \%aws, 'api.a', scalar(@map), @map ),
        \@wanted, 'and a SecretString that is' );
};

# An entry that is no map has no id, and an item with no list has no fields.
subtest 'a 1Password item of another shape holds no secret' => sub {
    my @answers = '[{"id":"v"}]';
    for my $held ( '"x"', '1', '[1]', 'true', 'null', '{}' ) {
        for my $pair ( '[$] {}', '[{"id":"i"}] $', '[{"id":"i"}] {"fields":$}',
            '[{"id":"i"}] {"fields":[$]}' )
        {
            push @answers, split / /, $pair =~ s/\$/$held/r;
        }
    }
    my $spec = { kind => 'onepassword', token => 't', vault => 'v' };

    is_deeply( asked( $spec, 'api.token', 24, @answers ), [ (undef) x 24 ], 'an item' );
};

# A custom provider: anything with `lookup` and `describe`.
{

    package Shouty;

    sub new { return bless { values => $_[1] }, $_[0] }
    sub lookup { return $_[0]->{values}{ uc( $_[1] ) } }
    sub describe { return 'shouty' }
}

{

    package Replaced;

    sub new { return bless {}, $_[0] }
    sub lookup   { return 'replaced' }
    sub describe { return 'memory' }
}
