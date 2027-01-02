//! One JSON round-trip, for the plugins that talk to a vault over HTTP -
//! and the small helpers every plugin shares: address trimming, the
//! environment fallback, token expiry, escaping, and JSON writing.
//!
//! FOR WRITING A PLUGIN, NEVER FOR THE CORE. Nothing under `src/` reaches
//! this file: it is the HTTP client, and what makes a kind built in is
//! that it needs no socket. A port of go/plugins/httpjson, which serves
//! the same nine plugins there.
//!
//! std ships both an HTTP client and TLS (std.crypto.tls), so this port
//! needs neither a third-party crate nor a hand-rolled protocol: the whole
//! file is a thin, opinionated wrapper that turns std.http.Client into the
//! `{status, body}` pair every port's `fetchjson` returns.
//!
//! Opinionated in three ways, all of them the canonical's:
//!
//!   - A redirect is never followed. A vault API does not legitimately
//!     redirect, and a followed one would carry X-Vault-Token to the
//!     redirect's host (and could downgrade https to http), which
//!     `checkaddr` - it only ever sees the CONFIGURED address - cannot see.
//!   - A network failure is an ERROR, never a miss: an unreachable store is
//!     a store that could not answer.
//!   - A 200 whose body is not JSON is an error too. The status promised
//!     JSON; treating an incoherent answer as a miss would fall through to
//!     a weaker store. Error statuses may carry any body, so they are
//!     decided on status alone.

const std = @import("std");

const sekreto = @import("sekreto");

const Allocator = std.mem.Allocator;

pub const Header = std.http.Header;

/// How long reaching a vault may take before it is treated as unreachable.
/// Ports carry the same bound.
///
/// Applied TWICE, in two different ways, because std applies it neither
/// time and the two halves of a request fail differently.
///
/// `ConnectTcpOptions` has a `timeout` field and `connectTcpOptions` never
/// reads it: in Zig 0.16 the whole of `std/http/Client.zig` mentions
/// `timeout` exactly once, at the field's own declaration, and the body
/// calls `host.connect(io, port, .{ .mode = .stream })` without it. Passing
/// it did nothing. This port therefore had NO bound of any kind while its
/// code and its README both said it had one - measured: still blocked at
/// 35s against a server that accepted and went silent, where every other
/// port gave up at 10.
///
///   - The CONNECT is bounded by racing it against a sleep of this length
///     and cancelling the loser: see `dial`. Nothing shorter works, because
///     until the connect returns there is no socket to bound.
///   - Everything AFTER the connect is bounded by `Watchdog`, which shuts
///     the socket down once this long has passed.
///
/// The watchdog's bound is TOTAL - it is wall-clock from the moment the
/// connection is up, not a per-read timer that a trickle of bytes resets.
/// That makes this port and Go the only two of the twelve that cut a server
/// answering 200 and then dribbling its body one byte at a time; measured
/// at 10.05s here against 30s-and-still-going for the other ten.
pub const CONNECT_TIMEOUT_MS = 10_000;

/// How much of a response body will be read before the store is treated as
/// having answered incoherently. Ports carry the same bound.
///
/// Far above anything real - the largest legitimate payload this library
/// fetches is Doppler's whole-config download, measured in kilobytes.
///
/// This port needs the bound most. It advertises gzip and deflate and
/// decompresses transparently (see readerDecompressing below), so a hostile
/// endpoint does not have to SEND gigabytes: a few hundred kilobytes of
/// zeros expands to gigabytes in this process's heap, and the watchdog only
/// bounds the time, not the allocation.
const MAXBODY: u64 = 8 * 1024 * 1024;

/// A name given twice is its last value, as JSON.parse has it.
pub const JSONREAD: std.json.ParseOptions = .{ .duplicate_field_behavior = .use_last };

/// Bounds one request by shutting its socket down if it outlasts
/// CONNECT_TIMEOUT_MS.
///
/// A thread per request is a real cost, and it buys the only bound this
/// port can have: see CONNECT_TIMEOUT_MS for why the socket option and the
/// std timeout field are both unavailable. The wait is in short steps so a
/// request that finishes early is not held up by its own watchdog.
const Watchdog = struct {
    stream: std.Io.net.Stream,
    io: std.Io,
    done: std.atomic.Value(bool) = .init(false),
    fired: std.atomic.Value(bool) = .init(false),

    const STEP_MS = 50;

    fn run(self: *Watchdog) void {
        var waited: u64 = 0;
        while (waited < CONNECT_TIMEOUT_MS) : (waited += STEP_MS) {
            if (self.done.load(.acquire)) return;
            self.io.sleep(.fromMilliseconds(STEP_MS), .awake) catch return;
        }

        if (self.done.load(.acquire)) return;

        // Ends the pending read the way a closed connection does. Errors are
        // ignored: the socket may already have closed under us, which is the
        // case this is racing and the harmless outcome.
        self.fired.store(true, .release);
        self.stream.shutdown(self.io, .both) catch {};
    }
};

/// Connect, but give up after CONNECT_TIMEOUT_MS.
///
/// The watchdog cannot do this job: it works by shutting a socket down, and
/// during a connect there is no socket it can reach - `connectTcpOptions`
/// creates one internally and returns only once it is up. Against an
/// address that swallows SYNs that is however long the kernel retries,
/// which on Linux is a little over two minutes. Measured: still blocked at
/// 40s, where ten of the twelve ports gave up at 10.
///
/// So the connect is raced against a sleep, and the loser is cancelled.
/// `Io.Threaded` signals a thread that is blocked in a cancelable syscall,
/// so the cancel really does unblock a stuck connect rather than waiting
/// for it - measured cutting at the deadline to the millisecond.
///
/// A connect that lands in the same instant as the deadline is the case to
/// get right: its connection is already in the client's pool, marked used,
/// and `Client.deinit` ASSERTS that pool is empty. Dropping it would turn a
/// slow vault into a panic, which is the same trade this port already
/// refused once (see the note at the connect site). So the cancel is
/// drained and anything it hands back is closed.
fn dial(
    client: *std.http.Client,
    io: std.Io,
    host: std.Io.net.HostName,
    port: u16,
    protocol: std.http.Client.Protocol,
) !*std.http.Client.Connection {
    const Race = union(enum) {
        reached: std.http.Client.ConnectTcpError!*std.http.Client.Connection,
        expired: void,
    };

    const task = struct {
        fn connect(
            c: *std.http.Client,
            h: std.Io.net.HostName,
            p: u16,
            proto: std.http.Client.Protocol,
        ) std.http.Client.ConnectTcpError!*std.http.Client.Connection {
            return c.connectTcpOptions(.{ .host = h, .port = p, .protocol = proto });
        }

        fn countdown(i: std.Io) void {
            i.sleep(.fromMilliseconds(CONNECT_TIMEOUT_MS), .awake) catch {};
        }
    };

    const direct: std.http.Client.ConnectTcpOptions =
        .{ .host = host, .port = port, .protocol = protocol };

    var slots: [2]Race = undefined;
    var race: std.Io.Select(Race) = .init(io, &slots);

    // No spare unit of concurrency to race with. Connecting unbounded is
    // worse than connecting bounded and better than not connecting, so the
    // bound is what gets dropped.
    race.concurrent(.reached, task.connect, .{ client, host, port, protocol }) catch
        return client.connectTcpOptions(direct);

    // The connect is already running and must be awaited either way, so
    // from here every path goes through the select.
    race.concurrent(.expired, task.countdown, .{io}) catch {};

    // Cancel whatever is left, closing a connection that arrived too late
    // rather than leaving it in the pool for `Client.deinit` to assert on.
    // Draining in a loop is what the Select contract asks of a task that
    // allocates, and the connect is one.
    const drain = struct {
        fn all(r: *std.Io.Select(Race), c: *std.http.Client, i: std.Io) void {
            while (r.cancel()) |late| switch (late) {
                .reached => |result| if (result) |connection| {
                    connection.closing = true;
                    c.connection_pool.release(connection, i);
                } else |_| {},
                .expired => {},
            };
        }
    };

    const first = race.await() catch {
        drain.all(&race, client, io);
        return error.Canceled;
    };

    switch (first) {
        .reached => |result| {
            // Only the countdown is left, and it holds nothing.
            race.cancelDiscard();
            return result;
        },
        .expired => {
            drain.all(&race, client, io);
            return error.ConnectTimeout;
        },
    }
}

/// What one round-trip returns. `body` is null when the response carried no
/// JSON - only possible for a non-200, which is decided on status alone.
pub const Response = struct {
    status: u16,
    body: ?std.json.Value,
};

/// The result of a round-trip, or the message of a failure.
pub const Result = union(enum) {
    ok: Response,
    err: []const u8,
};

/// The part of a URL a failure message may show. A query string can carry a
/// vault path or a filter, so messages name the URL without it.
pub fn nakedurl(url: []const u8) []const u8 {
    const cut = std.mem.indexOfScalar(u8, url, '?') orelse return url;
    return url[0..cut];
}

/// One JSON round-trip.
pub fn fetchjson(
    alloc: Allocator,
    io: std.Io,
    method: std.http.Method,
    url: []const u8,
    headers: []const Header,
    body: ?[]const u8,
    refuse: ?sekreto.Refuse,
) Allocator.Error!Result {
    if (refuse) |asked| {
        if (try asked.ask(asked.ctx, alloc, @tagName(method), url)) |message| {
            return .{ .err = message };
        }
    }

    const place = switch (try sekreto.addr.splitaddr(alloc, nakedurl(url))) {
        .ok => |place| place,
        .err => |message| return .{ .err = message },
    };

    var client: std.http.Client = .{ .allocator = alloc, .io = io };
    defer client.deinit();

    // Parsed without its port, which std.Uri reads by a rule of its own.
    const secure = std.mem.startsWith(u8, url, "https://");
    const hostend = @as(usize, if (secure) 8 else 7) + place.host.len;
    const pathstart = std.mem.indexOfAnyPos(u8, url, hostend, "/?#") orelse url.len;
    const portless = try std.mem.concat(alloc, u8, &.{ url[0..hostend], url[pathstart..] });
    defer alloc.free(portless);

    var uri = std.Uri.parse(portless) catch {
        return .{ .err = try std.fmt.allocPrint(
            alloc,
            "sekreto: not a valid http(s) address: {s}",
            .{nakedurl(url)},
        ) };
    };
    uri.port = if (place.port == @as(u16, if (secure) 443 else 80)) null else place.port;

    // Without the blanks at its ends a value is printable ASCII, or refused.
    // std asserts that it holds no line break.
    const sent = try alloc.alloc(Header, headers.len);
    defer alloc.free(sent);
    for (headers, sent) |header, *out| {
        const value = std.mem.trim(u8, header.value, "\t\n\r ");
        for (value) |char| {
            if ('\t' == char or std.ascii.isPrint(char)) continue;
            return .{ .err = try std.fmt.allocPrint(
                alloc,
                "sekreto: cannot send the {s} header to {s}: " ++
                    "it holds a character that no header can carry",
                .{ header.name, nakedurl(url) },
            ) };
        }
        out.* = .{ .name = header.name, .value = value };
    }

    var text: std.Io.Writer.Allocating = .init(alloc);

    const status = roundtrip(&client, io, method, uri, sent, body, &text) catch |err| {
        // An endless body has its own message: "cannot reach" would be
        // wrong, since the store was reached and answered - just not with
        // anything this library will hold in memory.
        if (error.OversizedResponse == err) {
            return .{ .err = try std.fmt.allocPrint(
                alloc,
                "sekreto: oversized response from {s}",
                .{nakedurl(url)},
            ) };
        }

        return .{ .err = try std.fmt.allocPrint(
            alloc,
            "sekreto: cannot reach {s}: {s}",
            .{ nakedurl(url), @errorName(err) },
        ) };
    };

    const raw = text.writer.buffered();

    const parsed = std.json.parseFromSlice(std.json.Value, alloc, raw, JSONREAD) catch {
        // A success status promised JSON; a body that does not parse means
        // the store could not answer coherently.
        if (200 == status) {
            return .{ .err = try std.fmt.allocPrint(
                alloc,
                "sekreto: malformed response from {s}",
                .{nakedurl(url)},
            ) };
        }
        return .{ .ok = .{ .status = status, .body = null } };
    };

    return .{ .ok = .{ .status = status, .body = parsed.value } };
}

// The body of an answer that comes in chunks. std reads one too, but takes
// any letter for a digit of a chunk's size, and adds two to the size
// unchecked, so that a size near 2^64 ends the process.
const Chunked = struct {
    in: *std.Io.Reader,
    left: u64 = 0,
    state: enum { first, next, done } = .first,
    err: ?anyerror = null,
    interface: std.Io.Reader,

    fn init(in: *std.Io.Reader, buffer: []u8) Chunked {
        return .{ .in = in, .interface = .{
            .vtable = &.{ .stream = stream },
            .buffer = buffer,
            .seek = 0,
            .end = 0,
        } };
    }

    fn stream(
        interface: *std.Io.Reader,
        out: *std.Io.Writer,
        limit: std.Io.Limit,
    ) std.Io.Reader.StreamError!usize {
        const body: *Chunked = @alignCast(@fieldParentPtr("interface", interface));

        return body.piece(out, limit) catch |err| {
            if (.done == body.state) return error.EndOfStream;
            if (error.WriteFailed == err) return error.WriteFailed;
            body.err = if (error.EndOfStream == err) error.HttpChunkTruncated else err;
            return error.ReadFailed;
        };
    }

    fn piece(body: *Chunked, out: *std.Io.Writer, limit: std.Io.Limit) !usize {
        if (0 == body.left) try body.next();
        if (.done == body.state) return error.EndOfStream;

        const got = try body.in.stream(out, limit.min(.limited64(body.left)));
        body.left -= got;
        return got;
    }

    fn next(body: *Chunked) !void {
        if (.next == body.state and !std.mem.eql(u8, "\r\n", try body.in.take(2))) {
            return error.HttpChunkInvalid;
        }

        const line = try body.in.takeDelimiterInclusive('\n');
        const size = std.mem.trim(u8, std.mem.sliceTo(line, ';'), " \t\r\n");
        for (size) |digit| {
            // parseInt takes a sign and underscores.
            if (!std.ascii.isHex(digit)) return error.HttpChunkInvalid;
        }
        body.left = std.fmt.parseInt(u64, size, 16) catch return error.HttpChunkInvalid;
        body.state = .next;

        if (0 == body.left) {
            while (2 < (try body.in.takeDelimiterInclusive('\n')).len) {}
            body.state = .done;
        }
    }
};

// The request itself. Separated so that every way it can fail collapses
// into one "cannot reach" message, the way `fetch`'s error union would.
fn roundtrip(
    client: *std.http.Client,
    io: std.Io,
    method: std.http.Method,
    uri: std.Uri,
    headers: []const Header,
    body: ?[]const u8,
    text: *std.Io.Writer.Allocating,
) !u16 {
    const protocol = std.http.Client.Protocol.fromUri(uri) orelse return error.UnsupportedScheme;
    const port = uri.port orelse @as(u16, if (.tls == protocol) 443 else 80);

    var hostbuf: [std.Io.net.HostName.max_len]u8 = undefined;
    const host = try uri.getHost(&hostbuf);

    if (.tls == protocol) {
        // std.http.Client scans the system trust store inside `request`, but
        // ONLY on the path where it opens the connection itself. This
        // request pre-connects - the one place std lets a timeout in - so
        // the handshake would otherwise read an unset trust store and
        // crash. Loading it here is what makes https work at all, which is
        // in turn why this port needs no TLS dependency.
        const now = std.Io.Clock.real.now(io);
        client.ca_bundle.rescan(client.allocator, io, now) catch
            return error.CertificateBundleLoadFailure;
        client.now = now;
    }

    const connection = try dial(client, io, host, port, protocol);

    // The bound std would not apply, for the rest of the request. See
    // CONNECT_TIMEOUT_MS: the `timeout` field on ConnectTcpOptions is
    // declared and never read, so this port had none at all; `dial` above
    // covers the connect, and this covers everything after it.
    //
    // Enforced with a watchdog rather than SO_RCVTIMEO. The socket option
    // is the obvious move and it is wrong here: it makes recv return EAGAIN,
    // and `Io.Threaded` treats EAGAIN on a socket read as a programmer bug
    // and PANICS. That turns a hung vault into a crash, which is not an
    // improvement. Shutting the socket down instead makes the pending read
    // end the way a closed connection does, which the reader already
    // handles, so a wedged vault surfaces as the ordinary "cannot reach"
    // error every other port gives.
    var watch: Watchdog = .{
        .stream = connection.stream_reader.stream,
        .io = io,
    };
    const watcher = std.Thread.spawn(.{}, Watchdog.run, .{&watch}) catch null;
    defer if (watcher) |thread| {
        watch.done.store(true, .release);
        thread.join();
    };

    var req = try client.request(method, uri, .{
        .connection = connection,
        .keep_alive = false,
        // Never follow a redirect: see the note at the top of this file.
        .redirect_behavior = .unhandled,
        .extra_headers = headers,
    });
    defer req.deinit();

    if (body) |payload| {
        req.transfer_encoding = .{ .content_length = payload.len };
        var writer = try req.sendBodyUnflushed(&.{});
        try writer.writer.writeAll(payload);
        try writer.end();
        try req.connection.?.flush();
    } else {
        try req.sendBodiless();
    }

    var response = try req.receiveHead(&.{});

    // std has checked the version and the space, and takes any three bytes
    // behind them for the status.
    const line = response.head.bytes;
    for (line[9..12]) |digit| {
        if (!std.ascii.isDigit(digit)) return error.HttpHeadersInvalid;
    }
    if (' ' != line[12] and '\r' != line[12]) return error.HttpHeadersInvalid;

    // std reads a length with parseInt, which takes a sign and underscores,
    // and takes two that agree, and one beside a transfer-encoding.
    var lengths: usize = 0;
    var encoded = false;
    var fields = response.head.iterateHeaders();
    while (fields.next()) |field| {
        if (std.ascii.eqlIgnoreCase("transfer-encoding", field.name)) encoded = true;
        if (!std.ascii.eqlIgnoreCase("content-length", field.name)) continue;
        lengths += 1;
        for (field.value) |digit| {
            if (!std.ascii.isDigit(digit)) return error.InvalidContentLength;
        }
    }
    if (1 < lengths or (1 == lengths and encoded)) return error.InvalidContentLength;

    var transfer: [1024]u8 = undefined;
    var window: [std.compress.flate.max_window_len]u8 = undefined;
    var decompress: std.http.Decompress = undefined;

    // The client advertises gzip and deflate, so a server is entitled to
    // use them; decoding is not optional.
    var chunked: Chunked = .init(req.reader.in, &transfer);
    const reader = if (.chunked == response.head.transfer_encoding)
        decompress.init(&chunked.interface, &window, response.head.content_encoding)
    else
        response.readerDecompressing(&transfer, &decompress, &window);

    // Bounded, not streamRemaining: an endless body would otherwise be
    // accumulated until the watchdog fires, and a decompressing reader turns
    // a small one into a large one. An endless body is a store that could
    // not answer, so this is an error, never a miss.
    var total: u64 = 0;
    while (true) {
        const got = reader.stream(&text.writer, .limited(64 * 1024)) catch |err| switch (err) {
            error.EndOfStream => break,
            // Neither is set where the connection or the decoding failed.
            error.ReadFailed => return chunked.err orelse (response.bodyErr() orelse err),
            else => |rest| return rest,
        };

        total += got;
        if (MAXBODY < total) {
            return error.OversizedResponse;
        }
    }

    // std ends a body where the connection ends, whatever its length, and
    // the watchdog ends the connection.
    if (watch.fired.load(.acquire)) return error.Timeout;
    if (.body_remaining_content_length == req.reader.state) return error.HttpBodyTruncated;

    return @intFromEnum(response.head.status);
}

/// A map field of a JSON body, or null when anything on the way is absent
/// or not a map. The vault protocols nest their answers, and a chain of
/// `orelse return null` at every level is the same check written ten times.
pub fn jget(value: ?std.json.Value, key: []const u8) ?std.json.Value {
    const entry = value orelse return null;
    return switch (entry) {
        .object => |map| map.get(key),
        else => null,
    };
}

/// A JSON string field, or null when it is absent or not a string.
pub fn jstr(value: ?std.json.Value) ?[]const u8 {
    const entry = value orelse return null;
    return switch (entry) {
        .string => |found| found,
        else => null,
    };
}

/// A JSON number field, whatever shape it arrived in. Lease and expiry
/// durations are the only numbers these protocols carry, and servers
/// disagree about whether they are numbers or strings. Text is read as the
/// canonical's Number() reads it.
pub fn jnum(value: ?std.json.Value) ?f64 {
    const entry = value orelse return null;
    return switch (entry) {
        .integer => |found| @floatFromInt(found),
        .float => |found| found,
        .number_string, .string => |found| textnumber(found),
        else => null,
    };
}

/// The length of the JavaScript white space character `text` starts with,
/// in UTF-8, or 0. Number() trims it: U+FEFF is in the set, and U+0085 is
/// not.
///
/// INTERNAL: the port's own tool reads VAULT_KV with it.
pub fn jsspace(text: []const u8) usize {
    if (0 == text.len) return 0;

    const first = text[0];
    if (' ' == first or ('\t' <= first and first <= '\r')) return 1;
    if (2 <= text.len and 0xC2 == first and 0xA0 == text[1]) return 2;
    if (3 > text.len) return 0;

    const second = text[1];
    const third = text[2];
    const wide = switch (first) {
        0xE1 => 0x9A == second and 0x80 == third,
        0xE2 => (0x80 == second and ((0x80 <= third and third <= 0x8A) or
            0xA8 == third or 0xA9 == third or 0xAF == third)) or
            (0x81 == second and 0x9F == third),
        0xE3 => 0x80 == second and 0x80 == third,
        0xEF => 0xBB == second and 0xBF == third,
        else => false,
    };

    return if (wide) 3 else 0;
}

/// The same for the character `text` ends with.
fn jsspaceend(text: []const u8) usize {
    for (1..4) |size| {
        if (size <= text.len and size == jsspace(text[text.len - size ..])) return size;
    }
    return 0;
}

fn digitrun(text: []const u8, from: usize) usize {
    var at = from;
    while (at < text.len and std.ascii.isDigit(text[at])) at += 1;
    return at;
}

fn isdecimal(literal: []const u8) bool {
    var at = digitrun(literal, 0);
    var digits = at;

    if (at < literal.len and '.' == literal[at]) {
        const end = digitrun(literal, at + 1);
        digits += end - (at + 1);
        at = end;
    }

    if (0 == digits) return false;

    if (at < literal.len and ('e' == literal[at] or 'E' == literal[at])) {
        var from = at + 1;
        if (from < literal.len and ('+' == literal[from] or '-' == literal[from])) from += 1;

        at = digitrun(literal, from);
        if (at == from) return false;
    }

    return at == literal.len;
}

// Rounded once: the leading bits a u64 holds, with one more that says
// whether any bit after them was set, times a power of two.
fn radixed(digits: []const u8, bits: u3) f64 {
    var kept: u64 = 0;
    var dropped: i32 = 0;
    var sticky = false;

    for (digits) |ch| {
        const digit = std.fmt.charToDigit(ch, @as(u8, 1) << bits) catch return std.math.nan(f64);

        var bit = bits;
        while (0 < bit) {
            bit -= 1;
            const set = 1 == (digit >> bit) & 1;
            if (0 == kept >> 63) {
                kept = (kept << 1) | @intFromBool(set);
            } else {
                dropped +|= 1;
                sticky = sticky or set;
            }
        }
    }

    const whole: f64 = @floatFromInt(kept | @intFromBool(sticky));
    return std.math.ldexp(whole, dropped);
}

/// Text as the canonical's Number() reads it: NaN where it is no number
/// there. `std.fmt.parseFloat` alone reads more: "1_000", "inf", "0x1p10".
pub fn textnumber(text: []const u8) f64 {
    var literal = text;
    while (0 < jsspace(literal)) literal = literal[jsspace(literal)..];
    while (0 < jsspaceend(literal)) literal = literal[0 .. literal.len - jsspaceend(literal)];

    if (0 == literal.len) return 0;

    if (2 < literal.len and '0' == literal[0]) {
        const bits: u3 = switch (literal[1]) {
            'x', 'X' => 4,
            'o', 'O' => 3,
            'b', 'B' => 1,
            else => 0,
        };
        if (0 != bits) return radixed(literal[2..], bits);
    }

    const sign: f64 = if ('-' == literal[0]) -1 else 1;
    if ('-' == literal[0] or '+' == literal[0]) literal = literal[1..];

    if (std.mem.eql(u8, "Infinity", literal)) return sign * std.math.inf(f64);
    if (!isdecimal(literal)) return std.math.nan(f64);

    return sign * (std.fmt.parseFloat(f64, literal) catch std.math.nan(f64));
}

// ---- the helpers a plugin shares -------------------------------------

/// A base URL with one trailing slash removed, so paths join cleanly.
pub fn trimslash(addr: []const u8) []const u8 {
    if (0 != addr.len and '/' == addr[addr.len - 1]) {
        return addr[0 .. addr.len - 1];
    }
    return addr;
}

/// The configured value, or the first non-empty of the named environment
/// variables. Those names are the ecosystem's own convention, so a pod or a
/// CI job that already has them set should just work.
pub fn firstof(config: sekreto.Config, given: []const u8, names: []const []const u8) []const u8 {
    if (0 != given.len) {
        return given;
    }

    for (names) |name| {
        if (config.env.get(name)) |value| {
            if (0 != value.len) {
                return value;
            }
        }
    }

    return "";
}

/// Now, in milliseconds since the epoch. Token expiry is the only clock
/// this library reads.
pub fn nowms(io: std.Io) i64 {
    const stamp = std.Io.Timestamp.now(io, .real);
    return @intCast(@divTrunc(stamp.nanoseconds, std.time.ns_per_ms));
}

/// Never: a configured token is kept for the life of the process.
pub const NEVER: i64 = std.math.maxInt(i64);

/// When a lease of `seconds` should be renewed - a minute early, because a
/// long-running process must not keep presenting a token the vault already
/// expired. A lease that ends past the clock is never renewed.
pub fn renewafter(io: std.Io, seconds: ?f64) i64 {
    const lease = seconds orelse return NEVER;
    if (!(0 < lease)) {
        return NEVER;
    }

    const now = nowms(io);
    const wait = 1000 * @max(lease - 60, 1);
    const room: f64 = @floatFromInt(NEVER -| now);

    return if (wait < room) now + @as(i64, @intFromFloat(wait)) else NEVER;
}

/// Percent-escape one query-string value.
pub fn escape(alloc: Allocator, text: []const u8) Allocator.Error![]const u8 {
    var out: std.ArrayList(u8) = .empty;

    for (text) |ch| {
        const plain = ('A' <= ch and 'Z' >= ch) or ('a' <= ch and 'z' >= ch) or
            ('0' <= ch and '9' >= ch) or '-' == ch or '_' == ch or '.' == ch or '~' == ch;

        if (plain) {
            try out.append(alloc, ch);
        } else {
            try out.appendSlice(alloc, try std.fmt.allocPrint(alloc, "%{X:0>2}", .{ch}));
        }
    }

    return out.items;
}

/// One JSON string literal. The bodies this library sends are flat maps of
/// strings, so a full writer would be more machinery than the job needs.
pub fn jsonstring(alloc: Allocator, text: []const u8) Allocator.Error![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.append(alloc, '"');

    for (text) |ch| {
        switch (ch) {
            '"' => try out.appendSlice(alloc, "\\\""),
            '\\' => try out.appendSlice(alloc, "\\\\"),
            '\n' => try out.appendSlice(alloc, "\\n"),
            '\r' => try out.appendSlice(alloc, "\\r"),
            '\t' => try out.appendSlice(alloc, "\\t"),
            else => {
                if (0x20 > ch) {
                    try out.appendSlice(alloc, try std.fmt.allocPrint(alloc, "\\u{x:0>4}", .{ch}));
                } else {
                    try out.append(alloc, ch);
                }
            },
        }
    }

    try out.append(alloc, '"');
    return out.items;
}

/// A flat JSON object of string fields.
pub fn jsonobject(alloc: Allocator, fields: []const sekreto.KeyValue) Allocator.Error![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.append(alloc, '{');

    for (fields, 0..) |field, at| {
        if (0 < at) {
            try out.append(alloc, ',');
        }
        try out.appendSlice(alloc, try jsonstring(alloc, field.key));
        try out.append(alloc, ':');
        try out.appendSlice(alloc, try jsonstring(alloc, field.value));
    }

    try out.append(alloc, '}');
    return out.items;
}
