package Voxgig::Sekreto::Plugins::Httpjson;

# The HTTP half of every plugin that speaks to a store over the wire, in
# one place and OUTSIDE the core: a chain of built-ins never loads this
# module. One JSON round-trip, bounded in time and in size, refusing
# redirects and ignoring proxies; and the small helpers every store client
# needs.
#
# A port of typescript/plugins/httpjson.ts, which is canonical.
#
# HTTP::Tiny, JSON::PP and MIME::Base64 are all core Perl, so this port
# stays free of third-party dependencies. HTTPS additionally wants
# IO::Socket::SSL, which HTTP::Tiny picks up when it is present: the TLS
# exception AGENTS.md rule 3 records, and the reason a machine without it
# has a Perl port that cannot reach a real vault.

use strict;
use warnings;

use Exporter 'import';

use HTTP::Tiny   ();
use JSON::PP     ();
use MIME::Base64 ();

use Voxgig::Sekreto::Addr ();

our @EXPORT_OK = qw(fetchjson renewafter renewdue stringof unbase64 urlenc);

# Voxgig::Sekreto is loaded by every consumer of this module, and the
# failure path is called by name rather than imported so that nothing here
# has to care which of the two was loaded first.
sub fail { return Voxgig::Sekreto::fail(@_) }

# The string a JSON value reads as, the way the canonical port's String()
# spells it: booleans as words, numbers as themselves, undef stays undef.
sub stringof {
    my ($value) = @_;
    return undef if !defined $value;
    return ( $value ? 'true' : 'false' ) if JSON::PP::is_bool($value);
    return "$value";
}


# RFC 3986 escaping for the URL parts these clients build - a vault name, a
# project, an OAuth form field.
#
# ITS OWN COPY, not the SigV4 canonical form's `uriescape`, though the two
# bodies are the same. They are two contracts: this one escapes a component
# of an address, and that one is part of a signature the spec pins byte for
# byte. Sharing them made every store client - Doppler, Infisical, 1Password
# - load AWS request signing and a hash function to escape a URL, which is a
# small echo of exactly what the core/plugin split was for.
sub urlenc {
    my ($text) = @_;
    utf8::encode($text) if utf8::is_utf8($text);
    $text =~ s/([^A-Za-z0-9\-._~])/sprintf( '%%%02X', ord($1) )/ge;
    return $text;
}


# Decode standard base64, or undef when the text is not base64.
#
# MIME::Base64::decode_base64 SKIPS characters outside the alphabet, so a
# corrupted payload decoded to plausible-looking bytes that the caller then
# returned AS THE SECRET. The alphabet is checked first, so a store that
# answered incoherently can be told apart from one that answered.
sub unbase64 {
    my ($text) = @_;

    ( my $trimmed = $text ) =~ s/\s+//g;

    return undef if $trimmed !~ m{\A[A-Za-z0-9+/]*={0,2}\z};
    return undef if 0 != length($trimmed) % 4;

    return MIME::Base64::decode_base64($trimmed);
}


# A header's value as it is sent, without the blanks at its ends. Refused
# where it is not printable ASCII: HTTP::Tiny's own refusal quotes the value.
#
# Internal: the port's own tool sends its token so.
sub headervalue {
    my ( $name, $value, $url ) = @_;

    my ($sent) = ( defined $value ? $value : q{} ) =~ /\A[\t\n\r ]*+(.*[^\t\n\r ])?/s;
    $sent = q{} if !defined $sent;
    return $sent if $sent !~ /[^\t -~]/;

    ( my $plain = $url ) =~ s/\?.*//s;
    fail( 'sekreto: cannot send the ' . $name . ' header to ' . $plain
          . ': it holds a character that no header can carry' );
}


# HTTP::Tiny's failures have a text and no type, and where an answer had
# begun the text repeats it. This is how the others begin.
my $UNANSWERED = qr{\A(?:
    Could\ not\ (?:connect\ to|read\ from|write\ to)\ |
    Timed\ out\ while\ | Socket\ closed\ by\ |
    SSL\ connection\ failed\ for\ | SSL_ca_file\ | Couldn't\ find\ a\ CA\ bundle\ |
    IO::Socket::SSL\ | Net::SSLeay\ )}x;

# One JSON round-trip, returning (status, decoded-json-or-undef). A 404 is
# a normal answer here, not a failure: it means the store has no such
# secret. Network failure is always an error - an unreachable store is a
# store that could not answer. `$refuse` is asked first: what it returns is
# died with, as it is, before anything is opened.
sub fetchjson {
    my ( $method, $url, $headers, $body, $refuse ) = @_;

    if ( defined $refuse ) {
        my $refused = $refuse->( $method, $url );
        die $refused if defined $refused;
    }

    ( my $plain = $url ) =~ s/\?.*//s;
    Voxgig::Sekreto::Addr::splitaddr($plain);

    my %sent;
    for my $name ( sort keys %{ $headers || {} } ) {
        $sent{$name} = headervalue( $name, $headers->{$name}, $plain );
    }

    my $options = { headers => \%sent };
    $options->{content} = $body if defined $body;

    # HTTP::Tiny warns with the text of a length or a size that is no number.
    local $SIG{__WARN__} = sub { };

    # A secrets client dials the address it was configured with and nowhere
    # else. HTTP::Tiny's constructor calls _set_proxies, which reads
    # http_proxy WITHOUT exempting loopback - so with that variable set,
    # `X-Vault-Token` for a local dev vault went, in the clear, to whatever
    # it named. checkaddr permits plaintext to loopback precisely because
    # nothing leaves the machine; an environment variable it cannot see must
    # not be able to make that false. All three keys are needed: an explicit
    # undef is what suppresses the lookup.
    # max_size is the response-body bound every port carries. HTTP::Tiny
    # accepts it and this port was not passing it, so an endless body was
    # accumulated in memory until the deadline - which on a loopback or
    # datacentre link is gigabytes. Far above anything real: the largest
    # legitimate payload here is Doppler's whole-config download, measured
    # in kilobytes.
    my $response = HTTP::Tiny->new(
        timeout      => 10,
        verify_SSL   => 1,
        max_redirect => 0,
        max_size     => 8 * 1024 * 1024,
        proxy        => undef,
        http_proxy   => undef,
        https_proxy  => undef,
    )->request( $method, $url, $options );

    # HTTP::Tiny reports an over-size body as a 599 with this text. An
    # endless body is a store that could not answer, so it must raise
    # rather than become a miss - the latter would fall through to a
    # weaker store on an attacker's cue.
    if ( 599 == $response->{status}
        && 0 == index( $response->{content} || '', 'Size of response body exceeds' ) )
    {
        fail( 'sekreto: oversized response from ' . $plain );
    }

    # HTTP::Tiny reports transport failures as a synthetic 599.
    if ( 599 == $response->{status} ) {
        my $why = $response->{content} || '';
        fail( 'sekreto: cannot reach ' . $plain . ': ' . $why ) if $why =~ $UNANSWERED;
        fail( 'sekreto: malformed response from ' . $plain );
    }

    # HTTP::Tiny takes a sign, a fraction and letters in a length, and
    # passes over one beside a transfer-encoding. It hands over two in a list.
    my ( $length, $encoding ) = @{ $response->{headers} }{qw(content-length transfer-encoding)};
    if ( defined $length && ( defined $encoding || $length !~ /\A[0-9]+[ \t]*\z/ ) ) {
        fail( 'sekreto: malformed response from ' . $plain );
    }

    my $parsed = eval { JSON::PP->new->decode( $response->{content} ) };

    # A success status promised JSON; a body that does not parse means
    # the store could not answer coherently, and treating it as a miss
    # would fall through to a weaker store. Error statuses may carry
    # any body - they are decided on status alone.
    if ( $@ && 200 == $response->{status} ) {
        fail( 'sekreto: malformed response from ' . $plain );
    }

    return ( $response->{status}, $parsed );
}



# JavaScript's white space, which Number() trims, as the bytes of its UTF-8
# form. U+FEFF is in it, and U+0085 is not.
my @JSSPACES = map { my $space = $_; utf8::encode($space); $space } (
    q{ }, "\t", "\n", "\x0B", "\f", "\r", "\x{A0}", "\x{1680}", ( map { chr } 0x2000 .. 0x200A ),
    "\x{2028}", "\x{2029}", "\x{202F}", "\x{205F}", "\x{3000}", "\x{FEFF}",
);

# Internal: where the white space that the bytes start with ends. The
# port's own tool reads VAULT_KV with it.
sub spaceend {
    my ($bytes) = @_;

    my $at = 0;
  SPACE: while (1) {
        for my $space (@JSSPACES) {
            next if substr( $bytes, $at, length $space ) ne $space;

            $at += length $space;
            next SPACE;
        }

        return $at;
    }
}

sub spacestart {
    my ( $bytes, $from ) = @_;

    my $at = length $bytes;
  SPACE: while (1) {
        for my $space (@JSSPACES) {
            my $width = length $space;
            next if $from > $at - $width || substr( $bytes, $at - $width, $width ) ne $space;

            $at -= $width;
            next SPACE;
        }

        return $at;
    }
}

my %RADIXES = ( x => 16, o => 8, b => 2 );

# Text as the canonical's Number() reads it: undef where it is no number
# there.
sub textnumber {
    my ($text) = @_;

    my $bytes = $text;
    utf8::encode($bytes);

    my $from    = spaceend($bytes);
    my $literal = substr $bytes, $from, spacestart( $bytes, $from ) - $from;
    return 0 if q{} eq $literal;

    if ( $literal =~ /\A0(?:[xX][0-9a-fA-F]+|[oO][0-7]+|[bB][01]+)\z/ ) {
        my $radix = $RADIXES{ lc substr $literal, 1, 1 };
        my $value = 0;
        $value = $value * $radix + hex for split //, substr $literal, 2;
        return $value;
    }

    my $sign = $literal =~ s/\A([+-])// && q{-} eq $1 ? -1 : 1;
    return $sign * 9**9**9 if 'Infinity' eq $literal;
    return undef if $literal !~ /\A(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?\z/;

    return $sign * $literal;
}

# When a logged-in token must be renewed: shortly before its lease runs
# out, now + max(seconds - 60, 1). A missing or non-positive expiry means
# "never renew" - undef here, the canonical port's Infinity.
sub renewafter {
    my ($seconds) = @_;

    my $lease = defined $seconds && !ref($seconds) ? textnumber($seconds) : 0;
    $lease = 0 if !defined $lease;

    return undef if !( 0 < $lease );

    my $delta = $lease - 60;
    $delta = 1 if 1 > $delta;

    return time() + $delta;
}


# Is this token due for renewal? A configured token (renewat undef) never
# is.
sub renewdue {
    my ($renewat) = @_;
    return defined $renewat && time() >= $renewat ? 1 : 0;
}

1;
