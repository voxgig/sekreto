//! RUN: make seam
//! RUN-SOME: ./build/minivaulttest restricted
//!
//! The mini vault, from both sides: the store a chain reads, and the
//! programmatic API a plugin definition can publish beside it.
//!
//! The vault is not in spec/sekreto.json and cannot be until every port
//! ships the kind. The spec runs against all twenty-three of them, so an
//! entry naming `minivault` would fail the ports that have no such
//! provider. What the shared corpus would have carried is here instead,
//! plus the one thing it could not carry either way: a file written by
//! this port and read by another, pinned by test/fixture/*.skmv.
//!
//! It names no omni, so it builds and runs with no omni checkout at all -
//! unlike run.zig, which is the conformance runner.
//!
//! A port of typescript/test/minivault.test.ts.

const std = @import("std");

const sekreto = @import("sekreto");
// ROOTED AT plugins/minivault.zig, not at plugins/all.zig. That is the
// lean-consumer path the README describes - zig analyses only what a
// root reaches, so this binary carries the mini vault and nothing else,
// no HTTP client and no request signer - and running the suite that way
// is what keeps the path honest.
const mv = @import("sekretoplugins");

const Allocator = std.mem.Allocator;
const ProviderSpec = sekreto.ProviderSpec;
const Sekreto = sekreto.Sekreto;

const MASTER = "master-passphrase";

/// The rounds every test here uses. The library default is 210000, which
/// is the point of PBKDF2 and the wrong thing to pay per assertion.
const ROUNDS: u32 = 1000;

// Zig has no closures, so a test is a bare function pointer and what it
// needs from the run lives here. One process, one arena.
var ALLOC: Allocator = undefined;
var CONFIG: sekreto.Config = undefined;
var WORK: []const u8 = undefined;
var ONLY: ?[]const u8 = null;
var PASSCOUNT: usize = 0;
var FAILCOUNT: usize = 0;
var COUNT: usize = 0;

const Failure = error{Refused};

fn say(comptime format: []const u8, args: anytype) []const u8 {
    return std.fmt.allocPrint(ALLOC, format, args) catch "out of memory";
}

fn same(want: []const u8, got: []const u8, what: []const u8) !void {
    if (!std.mem.eql(u8, want, got)) {
        LAST = say("{s}:\n  want: {s}\n  got:  {s}", .{ what, want, got });
        return error.Refused;
    }
}

fn is(want: bool, got: bool, what: []const u8) !void {
    if (want != got) {
        LAST = say("{s}: want {}, got {}", .{ what, want, got });
        return error.Refused;
    }
}

fn holds(got: []const u8, want: []const u8, what: []const u8) !void {
    if (null == std.mem.indexOf(u8, got, want)) {
        LAST = say("{s}:\n  want to contain: {s}\n  got: {s}", .{ what, want, got });
        return error.Refused;
    }
}

/// The message of the last refusal, since a zig error carries no payload.
var LAST: []const u8 = "";

fn raise(message: []const u8) Failure {
    LAST = message;
    return error.Refused;
}

fn joined(list: []const []const u8) []const u8 {
    var out: std.ArrayList(u8) = .empty;
    for (list, 0..) |item, at| {
        if (0 != at) {
            out.append(ALLOC, ' ') catch return "out of memory";
        }
        out.appendSlice(ALLOC, item) catch return "out of memory";
    }
    return out.items;
}

// --- the vault under test ---------------------------------------------

fn vaultpath() []const u8 {
    COUNT += 1;
    return say("{s}/vault{d}.skmv", .{ WORK, COUNT });
}

/// The value, or the refusal turned into one.
fn ok(comptime T: type, answer: sekreto.Answer(T)) !T {
    return switch (answer) {
        .err => |message| raise(message),
        .ok => |given| given,
    };
}

/// The message a refusal refused with, or a failure if it did not refuse.
fn refused(comptime T: type, answer: sekreto.Answer(T)) ![]const u8 {
    return switch (answer) {
        .err => |message| message,
        .ok => raise("nothing refused"),
    };
}

fn fresh() !*mv.Vault {
    return ok(*mv.Vault, try mv.createvault(ALLOC, CONFIG.io, .{
        .file = vaultpath(),
        .passphrase = MASTER,
        .iterations = ROUNDS,
    }));
}

fn openas(file: []const u8, key: []const u8, phrase: []const u8) !*mv.Vault {
    return ok(*mv.Vault, try mv.openvault(ALLOC, CONFIG.io, .{
        .file = file,
        .key = key,
        .passphrase = phrase,
        .iterations = ROUNDS,
    }));
}

fn value(vault: *mv.Vault, name: []const u8) !?[]const u8 {
    return ok(?[]const u8, try vault.get(ALLOC, name));
}

/// Where the committed vaults live, found by walking up.
fn fixturedir() ![]const u8 {
    var dir: []const u8 = ".";

    var step: usize = 0;
    while (step < 8) : (step += 1) {
        const cand = say("{s}/test/fixture", .{dir});
        const probe = say("{s}/minivault.skmv", .{cand});
        std.Io.Dir.cwd().access(CONFIG.io, probe, .{}) catch {
            dir = say("{s}/..", .{dir});
            continue;
        };
        return cand;
    }

    return raise("sekreto: fixture directory not found");
}

/// EVERY committed vault, read off disk rather than listed here. A
/// hard-coded list is one more place to edit when a port lands, and the
/// edit that gets forgotten is the one that makes this suite stop
/// checking the port that just arrived.
fn fixtures() ![]const []const u8 {
    const where = try fixturedir();

    var dir = std.Io.Dir.cwd().openDir(CONFIG.io, where, .{ .iterate = true }) catch {
        return raise("sekreto: fixture directory not readable");
    };
    defer dir.close(CONFIG.io);

    var out: std.ArrayList([]const u8) = .empty;
    var it = dir.iterate();

    while (it.next(CONFIG.io) catch null) |entry| {
        if (std.mem.endsWith(u8, entry.name, ".skmv")) {
            try out.append(ALLOC, try ALLOC.dupe(u8, entry.name));
        }
    }

    std.mem.sort([]const u8, out.items, {}, lessStr);

    return out.items;
}

fn lessStr(_: void, left: []const u8, right: []const u8) bool {
    return .lt == std.mem.order(u8, left, right);
}

/// A committed vault, copied so that a test which writes cannot edit the
/// bytes the format contract is made of.
fn fixture(name: []const u8) ![]const u8 {
    const from = say("{s}/{s}", .{ try fixturedir(), name });
    const mine = vaultpath();

    const raw = std.Io.Dir.cwd().readFileAlloc(CONFIG.io, from, ALLOC, .unlimited) catch {
        return raise(say("sekreto: cannot read {s}", .{from}));
    };

    std.Io.Dir.cwd().writeFile(CONFIG.io, .{ .sub_path = mine, .data = raw }) catch {
        return raise(say("sekreto: cannot write {s}", .{mine}));
    };

    return mine;
}

fn thechain(providers: []const ProviderSpec) !*Sekreto {
    return ok(*Sekreto, try Sekreto.init(ALLOC, CONFIG, .{
        .providers = providers,
        .plugins = &.{mv.minivault},
        .cache = false,
    }));
}

// --- the file ---------------------------------------------------------

fn anewvaultholdsnothing() !void {
    const vault = try fresh();
    defer vault.deinit();

    try same("", joined(try ok([]const []const u8, try vault.list(ALLOC))), "list");
    try same("master", vault.vaultkey(), "key");

    const info = try ok(mv.KeyInfo, try vault.open(ALLOC));
    try is(true, info.master, "master");
    try is(true, info.write, "write");
    try same("", joined(info.grants), "grants");
}

fn awrittensecretcomesback() !void {
    const vault = try fresh();
    defer vault.deinit();

    _ = try ok(void, try vault.set(ALLOC, "api.token", "tok01"));
    _ = try ok(void, try vault.set(ALLOC, "db.pass", "hunter2"));

    try same("tok01", (try value(vault, "api.token")).?, "get");
    try same("api.token db.pass", joined(try ok([]const []const u8, try vault.list(ALLOC))), "list");
    try is(true, try ok(bool, try vault.has(ALLOC, "api.token")), "has");
    try is(false, try ok(bool, try vault.has(ALLOC, "nope")), "has nope");

    if (null != try value(vault, "nope")) {
        return raise("an unknown name answered");
    }

    // A SECOND HANDLE on the same file, so the assertion is about the
    // bytes rather than about what this handle happens to remember.
    const again = try openas(vault.vaultfile(), "", MASTER);
    defer again.deinit();
    try same("tok01", (try value(again, "api.token")).?, "a new handle");
}

fn thefileisbinary() !void {
    const vault = try fresh();
    defer vault.deinit();

    _ = try ok(void, try vault.set(ALLOC, "api.token", "tok01"));

    const raw = std.Io.Dir.cwd().readFileAlloc(CONFIG.io, vault.vaultfile(), ALLOC, .unlimited) catch {
        return raise("cannot read the vault back");
    };

    try same("SKMV", raw[0..4], "magic");

    // NOT ONE OF THESE IS IN THE FILE. The key id is plaintext by design;
    // the secret's name and its value are not, and neither is the
    // passphrase that unwrapped them.
    for ([_][]const u8{ "api.token", "tok01", MASTER }) |secret| {
        if (null != std.mem.indexOf(u8, raw, secret)) {
            return raise(say("{s} is in the file", .{secret}));
        }
    }

    if (null == std.mem.indexOf(u8, raw, "master")) {
        return raise("the key id is not in the file");
    }
}

fn rewritinganamereplacesit() !void {
    const vault = try fresh();
    defer vault.deinit();

    _ = try ok(void, try vault.set(ALLOC, "api.token", "first"));
    _ = try ok(void, try vault.set(ALLOC, "api.token", "second"));

    try same("second", (try value(vault, "api.token")).?, "get");
    try same("api.token", joined(try ok([]const []const u8, try vault.list(ALLOC))), "one entry");
}

fn removedropsaname() !void {
    const vault = try fresh();
    defer vault.deinit();

    _ = try ok(void, try vault.set(ALLOC, "api.token", "tok01"));
    _ = try ok(void, try vault.set(ALLOC, "db.pass", "hunter2"));
    _ = try ok(void, try vault.remove(ALLOC, "api.token"));

    try same("db.pass", joined(try ok([]const []const u8, try vault.list(ALLOC))), "list");
    if (null != try value(vault, "api.token")) {
        return raise("a removed name answered");
    }

    try holds(try refused(void, try vault.remove(ALLOC, "api.token")), "no such secret: api.token", "remove again");
}

fn abadnameisrefused() !void {
    const vault = try fresh();
    defer vault.deinit();

    try holds(try refused(void, try vault.set(ALLOC, "API.TOKEN", "x")), "invalid name", "set");
    try holds(try refused(?[]const u8, try vault.get(ALLOC, "api..token")), "invalid name", "get");
    try holds(try refused(void, try vault.remove(ALLOC, "")), "invalid name", "remove");
}

// --- keys -------------------------------------------------------------

fn arestrictedkeyreadsitsgrants() !void {
    const vault = try fresh();
    defer vault.deinit();

    _ = try ok(void, try vault.set(ALLOC, "api.token", "tok01"));
    _ = try ok(void, try vault.set(ALLOC, "db.pass", "hunter2"));

    _ = try ok(void, try vault.grant(ALLOC, .{
        .key = "ci",
        .passphrase = "ci-passphrase",
        .names = &.{"api.token"},
        .iterations = ROUNDS,
    }));

    const ci = try openas(vault.vaultfile(), "ci", "ci-passphrase");
    defer ci.deinit();

    try same("tok01", (try value(ci, "api.token")).?, "granted");

    // THE RESTRICTION IS THE CRYPTOGRAPHY. `db.pass` is in the file and
    // this key cannot derive its key, so the answer is the one a stranger
    // gets: a miss.
    if (null != try value(ci, "db.pass")) {
        return raise("an ungranted name answered");
    }

    try same("api.token", joined(try ok([]const []const u8, try ci.list(ALLOC))), "list");

    const info = try ok(mv.KeyInfo, try ci.open(ALLOC));
    try is(false, info.master, "master");
    try is(false, info.write, "write");
    try same("api.token", joined(info.grants), "grants");
}

fn areadonlykeyrefusestowrite() !void {
    const vault = try fresh();
    defer vault.deinit();

    _ = try ok(void, try vault.set(ALLOC, "api.token", "tok01"));

    _ = try ok(void, try vault.grant(ALLOC, .{
        .key = "reader",
        .passphrase = "reader-passphrase",
        .names = &.{"api.token"},
        .iterations = ROUNDS,
    }));
    _ = try ok(void, try vault.grant(ALLOC, .{
        .key = "writer",
        .passphrase = "writer-passphrase",
        .names = &.{"api.token"},
        .write = true,
        .iterations = ROUNDS,
    }));

    const reader = try openas(vault.vaultfile(), "reader", "reader-passphrase");
    defer reader.deinit();
    try holds(try refused(void, try reader.set(ALLOC, "api.token", "x")), "key reader is read-only", "read-only");

    const writer = try openas(vault.vaultfile(), "writer", "writer-passphrase");
    defer writer.deinit();
    _ = try ok(void, try writer.set(ALLOC, "api.token", "rewritten"));

    try same("rewritten", (try value(vault, "api.token")).?, "the master sees it");
}

fn arestrictedkeycannotwriteanungrantedname() !void {
    const vault = try fresh();
    defer vault.deinit();

    _ = try ok(void, try vault.set(ALLOC, "api.token", "tok01"));
    _ = try ok(void, try vault.grant(ALLOC, .{
        .key = "ci",
        .passphrase = "ci-passphrase",
        .names = &.{"api.token"},
        .write = true,
        .iterations = ROUNDS,
    }));

    const ci = try openas(vault.vaultfile(), "ci", "ci-passphrase");
    defer ci.deinit();

    try holds(
        try refused(void, try ci.set(ALLOC, "db.pass", "x")),
        "key ci was not granted db.pass",
        "ungranted",
    );
}

fn agrantednamethatdoesnotexistyet() !void {
    const vault = try fresh();
    defer vault.deinit();

    // Granted BEFORE the name exists, which is the point: a deploy key is
    // minted from a list of what a service will need.
    _ = try ok(void, try vault.grant(ALLOC, .{
        .key = "ci",
        .passphrase = "ci-passphrase",
        .names = &.{"api.token"},
        .iterations = ROUNDS,
    }));

    const ci = try openas(vault.vaultfile(), "ci", "ci-passphrase");
    defer ci.deinit();

    try same("", joined(try ok([]const []const u8, try ci.list(ALLOC))), "nothing yet");
    if (null != try value(ci, "api.token")) {
        return raise("a name that does not exist answered");
    }

    _ = try ok(void, try vault.set(ALLOC, "api.token", "tok01"));

    try same("tok01", (try value(ci, "api.token")).?, "once written");
    try same("api.token", joined(try ok([]const []const u8, try ci.list(ALLOC))), "list");
}

fn themasterlistseverykey() !void {
    const vault = try fresh();
    defer vault.deinit();

    _ = try ok(void, try vault.grant(ALLOC, .{
        .key = "ci",
        .passphrase = "ci-passphrase",
        .names = &.{ "db.pass", "api.token" },
        .write = true,
        .iterations = ROUNDS,
    }));

    const keys = try ok([]const mv.KeyInfo, try vault.keys(ALLOC));
    if (2 != keys.len) {
        return raise(say("want 2 keys, got {d}", .{keys.len}));
    }

    try same("master", keys[0].key, "the master");
    try is(true, keys[0].master, "master is master");
    try same("", joined(keys[0].grants), "a master is granted nothing");

    try same("ci", keys[1].key, "the restricted key");
    try is(false, keys[1].master, "ci is not master");
    try is(true, keys[1].write, "ci may write");
    // SORTED, so the record reads the same however the grant was spelled.
    try same("api.token db.pass", joined(keys[1].grants), "grants");
}

fn themasteronlymethodsrefusearestrictedkey() !void {
    const vault = try fresh();
    defer vault.deinit();

    _ = try ok(void, try vault.set(ALLOC, "api.token", "tok01"));
    _ = try ok(void, try vault.grant(ALLOC, .{
        .key = "ci",
        .passphrase = "ci-passphrase",
        .names = &.{"api.token"},
        .write = true,
        .iterations = ROUNDS,
    }));

    const ci = try openas(vault.vaultfile(), "ci", "ci-passphrase");
    defer ci.deinit();

    try holds(try refused([]const mv.KeyInfo, try ci.keys(ALLOC)), "listing the keys needs a master key", "keys");
    try holds(try refused(void, try ci.grant(ALLOC, .{ .key = "x", .passphrase = "y" })), "granting a key needs a master key", "grant");
    try holds(try refused(void, try ci.revoke(ALLOC, "master")), "revoking a key needs a master key", "revoke");
    try holds(try refused(void, try ci.rotate(ALLOC)), "rotating the vault needs a master key", "rotate");
    try holds(try refused(void, try ci.remove(ALLOC, "api.token")), "removing a secret needs a master key", "remove");
}

fn arepeatedkeyidisrefused() !void {
    const vault = try fresh();
    defer vault.deinit();

    _ = try ok(void, try vault.grant(ALLOC, .{ .key = "ci", .passphrase = "p", .iterations = ROUNDS }));

    try holds(
        try refused(void, try vault.grant(ALLOC, .{ .key = "ci", .passphrase = "q", .iterations = ROUNDS })),
        "key already exists: ci",
        "repeated",
    );
    try holds(
        try refused(void, try vault.grant(ALLOC, .{ .key = "", .passphrase = "p" })),
        "a grant needs a key id",
        "no id",
    );
    try holds(
        try refused(void, try vault.grant(ALLOC, .{ .key = "x", .passphrase = "" })),
        "a grant needs a passphrase",
        "no passphrase",
    );
}

fn revokedropsakey() !void {
    const vault = try fresh();
    defer vault.deinit();

    _ = try ok(void, try vault.set(ALLOC, "api.token", "tok01"));
    _ = try ok(void, try vault.grant(ALLOC, .{
        .key = "ci",
        .passphrase = "ci-passphrase",
        .names = &.{"api.token"},
        .iterations = ROUNDS,
    }));

    _ = try ok(void, try vault.revoke(ALLOC, "ci"));

    const ci = try openas(vault.vaultfile(), "ci", "ci-passphrase");
    defer ci.deinit();
    try holds(try refused(?[]const u8, try ci.get(ALLOC, "api.token")), "no such key: ci", "revoked");

    try holds(try refused(void, try vault.revoke(ALLOC, "ci")), "no such key: ci", "revoke again");
    try holds(try refused(void, try vault.revoke(ALLOC, "master")), "a key cannot revoke itself", "itself");

    // THE SECRET IS UNTOUCHED: revoking bars a key, not a value.
    try same("tok01", (try value(vault, "api.token")).?, "the secret stays");
}

fn rotatekeepsthesecrets() !void {
    const vault = try fresh();
    defer vault.deinit();

    _ = try ok(void, try vault.set(ALLOC, "api.token", "tok01"));
    _ = try ok(void, try vault.set(ALLOC, "db.pass", "hunter2"));
    _ = try ok(void, try vault.grant(ALLOC, .{
        .key = "ci",
        .passphrase = "ci-passphrase",
        .names = &.{"api.token"},
        .iterations = ROUNDS,
    }));

    _ = try ok(void, try vault.rotate(ALLOC));

    try same("tok01", (try value(vault, "api.token")).?, "api.token survives");
    try same("hunter2", (try value(vault, "db.pass")).?, "db.pass survives");
    try same("api.token db.pass", joined(try ok([]const []const u8, try vault.list(ALLOC))), "list");

    const keys = try ok([]const mv.KeyInfo, try vault.keys(ALLOC));
    if (1 != keys.len) {
        return raise(say("want 1 key after rotate, got {d}", .{keys.len}));
    }
    try same("master", keys[0].key, "the only key");

    // EVERY OTHER KEY IS GONE, which is what rotation has to mean: their
    // rings were sealed under passphrases this process does not have.
    const ci = try openas(vault.vaultfile(), "ci", "ci-passphrase");
    defer ci.deinit();
    try holds(try refused(?[]const u8, try ci.get(ALLOC, "api.token")), "no such key: ci", "ci is gone");
}

// --- refusals ---------------------------------------------------------

fn awrongpassphraseandamissingfile() !void {
    const vault = try fresh();
    defer vault.deinit();
    _ = try ok(void, try vault.set(ALLOC, "api.token", "tok01"));

    const wrong = try openas(vault.vaultfile(), "", "not-the-passphrase");
    defer wrong.deinit();
    try holds(
        try refused(?[]const u8, try wrong.get(ALLOC, "api.token")),
        "wrong passphrase for key master, or a damaged vault",
        "wrong passphrase",
    );

    const unknown = try openas(vault.vaultfile(), "nope", MASTER);
    defer unknown.deinit();
    try holds(try refused(?[]const u8, try unknown.get(ALLOC, "api.token")), "no such key: nope", "unknown key");

    const missing = try openas(say("{s}/not-there.skmv", .{WORK}), "", MASTER);
    defer missing.deinit();
    try holds(try refused(?[]const u8, try missing.get(ALLOC, "api.token")), "no vault file", "missing file");
}

fn adamagedfileisrefused() !void {
    const vault = try fresh();
    defer vault.deinit();
    _ = try ok(void, try vault.set(ALLOC, "api.token", "tok01"));

    const raw = std.Io.Dir.cwd().readFileAlloc(CONFIG.io, vault.vaultfile(), ALLOC, .unlimited) catch {
        return raise("cannot read the vault back");
    };

    // Not a vault at all.
    const notone = vaultpath();
    std.Io.Dir.cwd().writeFile(CONFIG.io, .{ .sub_path = notone, .data = "nonsense" }) catch {
        return raise("cannot write");
    };
    const first = try openas(notone, "", MASTER);
    defer first.deinit();
    try holds(try refused(?[]const u8, try first.get(ALLOC, "api.token")), "not a vault file", "not a vault");

    // Cut off part way through.
    const short = vaultpath();
    std.Io.Dir.cwd().writeFile(CONFIG.io, .{ .sub_path = short, .data = raw[0 .. raw.len - 20] }) catch {
        return raise("cannot write");
    };
    const second = try openas(short, "", MASTER);
    defer second.deinit();
    try holds(try refused(?[]const u8, try second.get(ALLOC, "api.token")), "truncated", "truncated");

    // One byte of ciphertext flipped, which the GCM tag catches.
    const bent = try ALLOC.dupe(u8, raw);
    bent[bent.len - 1] ^= 0xff;
    const flipped = vaultpath();
    std.Io.Dir.cwd().writeFile(CONFIG.io, .{ .sub_path = flipped, .data = bent }) catch {
        return raise("cannot write");
    };
    const third = try openas(flipped, "", MASTER);
    defer third.deinit();
    try holds(try refused(?[]const u8, try third.get(ALLOC, "api.token")), "damaged", "flipped");

    // Trailing bytes, which a reader that stopped at the last record
    // would have accepted.
    const extra = try std.mem.concat(ALLOC, u8, &.{ raw, "junk" });
    const longer = vaultpath();
    std.Io.Dir.cwd().writeFile(CONFIG.io, .{ .sub_path = longer, .data = extra }) catch {
        return raise("cannot write");
    };
    const fourth = try openas(longer, "", MASTER);
    defer fourth.deinit();
    try holds(try refused(?[]const u8, try fourth.get(ALLOC, "api.token")), "trailing bytes", "trailing");
}

fn creatingoveranexistingvaultisrefused() !void {
    const vault = try fresh();
    defer vault.deinit();

    try holds(
        try refused(*mv.Vault, try mv.createvault(ALLOC, CONFIG.io, .{
            .file = vault.vaultfile(),
            .passphrase = MASTER,
            .iterations = ROUNDS,
        })),
        "vault file already exists",
        "create over",
    );
}

fn avaultneedsafileandapassphrase() !void {
    try holds(
        try refused(*mv.Vault, try mv.openvault(ALLOC, CONFIG.io, .{ .file = "", .passphrase = "p" })),
        "a vault needs a file",
        "no file",
    );
    try holds(
        try refused(*mv.Vault, try mv.openvault(ALLOC, CONFIG.io, .{ .file = "v.skmv", .passphrase = "" })),
        "a vault needs a passphrase",
        "no passphrase",
    );
}

// TWO HANDLES ON ONE FILE, WRITING AT ONCE, LOSE NOTHING. Each Vault is
// its own object with its own snapshot, so without the shared per-path
// lock both threads finish `load` before either saves and the second
// rename discards the first one's secret while reporting success.
// DOCS.md promises this within one process.
//
// EACH THREAD GETS ITS OWN ARENA over the page allocator, because the
// suite's `ALLOC` is one arena and an arena is not thread-safe: sharing
// it would test the allocator rather than the vault.
const Writer = struct {
    path: []const u8,
    tag: []const u8,
    rounds: usize,
    broke: bool = false,

    fn run(self: *Writer) void {
        var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
        defer arena.deinit();
        const alloc = arena.allocator();

        const mine = switch (mv.openvault(alloc, CONFIG.io, .{
            .file = self.path,
            .passphrase = MASTER,
        }) catch {
            self.broke = true;
            return;
        }) {
            .err => {
                self.broke = true;
                return;
            },
            .ok => |made| made,
        };
        defer mine.deinit();

        for (0..self.rounds) |round| {
            const name = std.fmt.allocPrint(alloc, "t{s}.n{d}", .{ self.tag, round }) catch {
                self.broke = true;
                return;
            };
            switch (mine.set(alloc, name, "v") catch {
                self.broke = true;
                return;
            }) {
                .err => self.broke = true,
                .ok => {},
            }
        }
    }
};

fn twohandleswritingatoncelosenothing() !void {
    const vault = try fresh();
    defer vault.deinit();

    const rounds: usize = 40;
    var one = Writer{ .path = vault.vaultfile(), .tag = "one", .rounds = rounds };
    var two = Writer{ .path = vault.vaultfile(), .tag = "two", .rounds = rounds };

    const first = try std.Thread.spawn(.{}, Writer.run, .{&one});
    const second = try std.Thread.spawn(.{}, Writer.run, .{&two});
    first.join();
    second.join();

    try is(false, one.broke or two.broke, "a writer raised");

    const names = try ok([]const []const u8, try vault.list(ALLOC));
    try same(say("{d}", .{2 * rounds}), say("{d}", .{names.len}), "every write survived");
}

// An EMPTY key is no key, so it means `master`. It is not a contrived
// case: the CLI reads SEKRETO_VAULT_KEY, and an unset shell variable
// expands to the empty string rather than to nothing at all.
fn anemptykeymeansthemasterkey() !void {
    const vault = try fresh();
    defer vault.deinit();

    _ = try ok(void, try vault.set(ALLOC, "api.token", "tok01"));

    const opened = try openas(vault.vaultfile(), "", MASTER);
    defer opened.deinit();

    try same("tok01", (try value(opened, "api.token")).?, "api.token");

    const info = try ok(mv.KeyInfo, try opened.open(ALLOC));
    try same("master", info.key, "key");
}

/// A count past what a stretch runs is refused where a key would be made,
/// and makes no vault.
fn anunusableroundcountmakesnovault() !void {
    const counts = [_]u32{ 2147483648, 4294967295 };

    for (counts) |iterations| {
        const where = vaultpath();
        const want = try std.fmt.allocPrint(ALLOC, "sekreto: minivault: unusable round count: {d}", .{iterations});

        try same(want, try refused(*mv.Vault, try mv.createvault(ALLOC, CONFIG.io, .{
            .file = where,
            .passphrase = MASTER,
            .iterations = iterations,
        })), "create");

        const creates = try ok(*mv.Vault, try mv.openvault(ALLOC, CONFIG.io, .{
            .file = where,
            .passphrase = MASTER,
            .iterations = iterations,
            .create = true,
        }));
        defer creates.deinit();
        try same(want, try refused(?[]const u8, try creates.get(ALLOC, "api.token")), "a store that creates");

        const off = try openas(where, "", MASTER);
        defer off.deinit();
        try holds(try refused(?[]const u8, try off.get(ALLOC, "api.token")), "no vault file", "no file");
    }

    const vault = try fresh();
    defer vault.deinit();
    try same("sekreto: minivault: unusable round count: 4294967295", try refused(void, try vault.grant(ALLOC, .{
        .key = "ci",
        .passphrase = "ci-passphrase",
        .names = &.{"api.token"},
        .iterations = 4294967295,
    })), "grant");
}

/// The count is read back off the file's bytes.
fn acountofzeroisnonegiven() !void {
    const made = vaultpath();
    const created = try ok(*mv.Vault, try mv.createvault(ALLOC, CONFIG.io, .{
        .file = made,
        .passphrase = MASTER,
        .iterations = 0,
    }));
    defer created.deinit();
    try is(true, 210000 == (try recordof(made, "master")).iters, "create");

    const opened = vaultpath();
    const creates = try ok(*mv.Vault, try mv.openvault(ALLOC, CONFIG.io, .{
        .file = opened,
        .passphrase = MASTER,
        .iterations = 0,
        .create = true,
    }));
    defer creates.deinit();
    _ = try ok([]const []const u8, try creates.list(ALLOC));
    try is(true, 210000 == (try recordof(opened, "master")).iters, "a store that creates");

    const vault = try fresh();
    defer vault.deinit();
    _ = try ok(void, try vault.grant(ALLOC, .{
        .key = "ci",
        .passphrase = "ci-passphrase",
        .names = &.{"api.token"},
        .iterations = 0,
    }));
    try is(true, ROUNDS == (try recordof(vault.vaultfile(), "ci")).iters, "grant");
}

fn createmakesthefileonlywhenasked() !void {
    const where = vaultpath();

    const off = try openas(where, "", MASTER);
    defer off.deinit();
    try holds(try refused(?[]const u8, try off.get(ALLOC, "api.token")), "no vault file", "create off");

    const on = try ok(*mv.Vault, try mv.openvault(ALLOC, CONFIG.io, .{
        .file = where,
        .passphrase = MASTER,
        .iterations = ROUNDS,
        .create = true,
    }));
    defer on.deinit();

    if (null != try value(on, "api.token")) {
        return raise("a new vault answered");
    }
    _ = try ok(void, try on.set(ALLOC, "api.token", "tok01"));
    try same("tok01", (try value(on, "api.token")).?, "written");

    // The file is there now, so the handle that refused reads it.
    const again = try openas(where, "", MASTER);
    defer again.deinit();
    try same("tok01", (try value(again, "api.token")).?, "the same file");
}

fn akeyidlongerthantheformatallows() !void {
    const vault = try fresh();
    defer vault.deinit();

    const long = try ALLOC.alloc(u8, 300);
    @memset(long, 'k');

    try holds(
        try refused(void, try vault.grant(ALLOC, .{ .key = long, .passphrase = "p", .iterations = ROUNDS })),
        "key id is longer than 255 bytes",
        "grant",
    );
    try holds(
        try refused(*mv.Vault, try mv.openvault(ALLOC, CONFIG.io, .{
            .file = vault.vaultfile(),
            .key = long,
            .passphrase = "p",
        })),
        "key id is longer than 255 bytes",
        "open",
    );

    // AND THE VAULT IS UNHARMED: the refusal came before the write, so a
    // 300-character id did not shift every field after it.
    const keys = try ok([]const mv.KeyInfo, try vault.keys(ALLOC));
    if (1 != keys.len) {
        return raise(say("want 1 key, got {d}", .{keys.len}));
    }
}

fn theinfoacallergetscannotchangewhatthekeymaydo() !void {
    const vault = try fresh();
    defer vault.deinit();

    _ = try ok(void, try vault.set(ALLOC, "api.token", "tok01"));
    _ = try ok(void, try vault.grant(ALLOC, .{
        .key = "reader",
        .passphrase = "reader-passphrase",
        .names = &.{"api.token"},
        .iterations = ROUNDS,
    }));

    const reader = try openas(vault.vaultfile(), "reader", "reader-passphrase");
    defer reader.deinit();

    var info = try ok(mv.KeyInfo, try reader.open(ALLOC));
    try is(false, info.write, "read-only");

    // A VALUE, not a handle on the vault's own record. Flipping the bit
    // edits this copy and nothing the vault reads - which is the defect
    // the review round found in the canonical, and cannot happen here.
    info.write = true;

    try holds(try refused(void, try reader.set(ALLOC, "api.token", "x")), "key reader is read-only", "still refused");
}

fn arevokedkeystopsreading() !void {
    const vault = try fresh();
    defer vault.deinit();

    _ = try ok(void, try vault.set(ALLOC, "api.token", "tok01"));
    _ = try ok(void, try vault.grant(ALLOC, .{
        .key = "ci",
        .passphrase = "ci-passphrase",
        .names = &.{"api.token"},
        .iterations = ROUNDS,
    }));

    // OPEN AND READING FIRST, so the handle holds its derived keys.
    const ci = try openas(vault.vaultfile(), "ci", "ci-passphrase");
    defer ci.deinit();
    try same("tok01", (try value(ci, "api.token")).?, "before");

    _ = try ok(void, try vault.revoke(ALLOC, "ci"));

    // The live file no longer holds the key, and a handle that answered
    // from memory here would make `revoke` a suggestion.
    try holds(try refused(?[]const u8, try ci.get(ALLOC, "api.token")), "no such key: ci", "after");
}

fn aregrantedkeyid() !void {
    const vault = try fresh();
    defer vault.deinit();

    _ = try ok(void, try vault.set(ALLOC, "api.token", "tok01"));
    _ = try ok(void, try vault.grant(ALLOC, .{
        .key = "ci",
        .passphrase = "first-passphrase",
        .names = &.{"api.token"},
        .iterations = ROUNDS,
    }));

    const ci = try openas(vault.vaultfile(), "ci", "first-passphrase");
    defer ci.deinit();
    try same("tok01", (try value(ci, "api.token")).?, "before");

    _ = try ok(void, try vault.revoke(ALLOC, "ci"));
    _ = try ok(void, try vault.grant(ALLOC, .{
        .key = "ci",
        .passphrase = "second-passphrase",
        .names = &.{"api.token"},
        .iterations = ROUNDS,
    }));

    // SAME ID, DIFFERENT KEY. The handle re-derives because the sealed
    // ring changed, and the old passphrase does not unwrap the new one.
    try holds(
        try refused(?[]const u8, try ci.get(ALLOC, "api.token")),
        "wrong passphrase for key ci, or a damaged vault",
        "the old passphrase",
    );

    const second = try openas(vault.vaultfile(), "ci", "second-passphrase");
    defer second.deinit();
    try same("tok01", (try value(second, "api.token")).?, "the new passphrase");
}

fn closeforgetsthederivedkeys() !void {
    const vault = try fresh();
    defer vault.deinit();

    _ = try ok(void, try vault.set(ALLOC, "api.token", "tok01"));
    try same("tok01", (try value(vault, "api.token")).?, "before");

    vault.close();

    try same("tok01", (try value(vault, "api.token")).?, "after");
}

// --- the committed files ----------------------------------------------

/// Every port's vault holds the same keys and the same secrets, so the
/// assertions do not vary with which file this is.
fn readsfixture(name: []const u8) !void {
    const file = try fixture(name);

    const master = try openas(file, "", "fixture-master");
    defer master.deinit();

    try same(
        "api.token db.pass deep.nested.name",
        joined(try ok([]const []const u8, try master.list(ALLOC))),
        "list",
    );
    try same("fixture-token", (try value(master, "api.token")).?, "api.token");
    try same("fixture-pass", (try value(master, "db.pass")).?, "db.pass");
    try same("fixture-deep", (try value(master, "deep.nested.name")).?, "deep.nested.name");

    const keys = try ok([]const mv.KeyInfo, try master.keys(ALLOC));
    var ids: std.ArrayList([]const u8) = .empty;
    for (keys) |info| {
        try ids.append(ALLOC, info.key);
    }
    std.mem.sort([]const u8, ids.items, {}, lessStr);
    try same("master reader writer", joined(ids.items), "keys");

    const reader = try openas(file, "reader", "fixture-reader");
    defer reader.deinit();
    try same("api.token", joined(try ok([]const []const u8, try reader.list(ALLOC))), "reader list");
    try same("fixture-token", (try value(reader, "api.token")).?, "reader reads");
    if (null != try value(reader, "db.pass")) {
        return raise("the reader key read db.pass");
    }
    try holds(try refused(void, try reader.set(ALLOC, "api.token", "x")), "read-only", "reader writes");

    const writer = try openas(file, "writer", "fixture-writer");
    defer writer.deinit();
    try same("db.pass", joined(try ok([]const []const u8, try writer.list(ALLOC))), "writer list");
    try same("fixture-pass", (try value(writer, "db.pass")).?, "writer reads");

    // The copy is this test's own, so writing it proves the round trip
    // without touching the committed bytes.
    _ = try ok(void, try writer.set(ALLOC, "db.pass", "rewritten"));
    try same("rewritten", (try value(master, "db.pass")).?, "the master sees it");
}

// --- rekey ------------------------------------------------------------

const WRONGMASTER = "sekreto: minivault: wrong passphrase for key master, or a damaged vault";

/// Each key record's id, salt and rounds, read straight off the bytes:
/// what `rekey` promises about the salt is invisible through the API.
const KeyRecordView = struct { id: []const u8, salt: []const u8, iters: u32 };

fn keyrecords(file: []const u8) ![]const KeyRecordView {
    const raw = std.Io.Dir.cwd().readFileAlloc(CONFIG.io, file, ALLOC, .unlimited) catch {
        return raise(say("cannot read {s}", .{file}));
    };

    var at: usize = 8;
    var out: std.ArrayList(KeyRecordView) = .empty;
    var count = try number(raw, &at, 4);
    while (0 < count) : (count -= 1) {
        const id = try take(raw, &at, try number(raw, &at, 1));
        const salt = try take(raw, &at, try number(raw, &at, 1));
        const iters = try number(raw, &at, 4);
        for (0..2) |_| {
            _ = try take(raw, &at, try number(raw, &at, 1));
            _ = try take(raw, &at, try number(raw, &at, 4));
        }
        try out.append(ALLOC, .{ .id = id, .salt = say("{x}", .{salt}), .iters = iters });
    }
    return out.items;
}

fn number(raw: []const u8, at: *usize, width: usize) !u32 {
    var out: u32 = 0;
    for (0..width) |_| {
        if (at.* >= raw.len) {
            return raise("a key record is truncated");
        }
        out = (out << 8) | raw[at.*];
        at.* += 1;
    }
    return out;
}

fn take(raw: []const u8, at: *usize, len: u32) ![]const u8 {
    if (at.* + len > raw.len) {
        return raise("a key record is truncated");
    }
    at.* += len;
    return raw[at.* - len .. at.*];
}

fn recordof(file: []const u8, id: []const u8) !KeyRecordView {
    for (try keyrecords(file)) |record| {
        if (std.mem.eql(u8, id, record.id)) {
            return record;
        }
    }
    return raise(say("no record for {s}", .{id}));
}

fn recordids(file: []const u8) ![]const u8 {
    var ids: std.ArrayList([]const u8) = .empty;
    for (try keyrecords(file)) |record| {
        try ids.append(ALLOC, record.id);
    }
    return joined(ids.items);
}

fn keysline(vault: *mv.Vault) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    for (try ok([]const mv.KeyInfo, try vault.keys(ALLOC))) |info| {
        try out.print(ALLOC, "{s}:{}:{}:[{s}] ", .{ info.key, info.master, info.write, joined(info.grants) });
    }
    return out.items;
}

/// A list through a fresh handle, which must refuse with `want`.
fn refusesto(file: []const u8, key: []const u8, phrase: []const u8, want: []const u8, what: []const u8) !void {
    const other = try openas(file, key, phrase);
    defer other.deinit();
    try same(want, try refused([]const []const u8, try other.list(ALLOC)), what);
}

fn readsas(file: []const u8, key: []const u8, phrase: []const u8, name: []const u8, want: []const u8) !void {
    const other = try openas(file, key, phrase);
    defer other.deinit();
    try same(want, (try value(other, name)) orelse "(miss)", name);
}

fn rekeyretirestheoldpassphrase() !void {
    const vault = try fresh();
    defer vault.deinit();
    _ = try ok(void, try vault.set(ALLOC, "api.token", "tok01"));

    _ = try ok(void, try vault.rekey(ALLOC, "new-master", .{}));

    try refusesto(vault.vaultfile(), "", MASTER, WRONGMASTER, "old");
    try readsas(vault.vaultfile(), "", "new-master", "api.token", "tok01");
}

fn rekeykeepstheidroleandgrants() !void {
    const vault = try fresh();
    defer vault.deinit();
    _ = try ok(void, try vault.set(ALLOC, "api.token", "tok01"));
    _ = try ok(void, try vault.set(ALLOC, "db.pass", "hunter2"));
    _ = try ok(void, try vault.grant(ALLOC, .{
        .key = "ci",
        .passphrase = "ci-pass",
        .names = &.{"api.token"},
        .iterations = ROUNDS,
    }));
    const keys = try keysline(vault);

    _ = try ok(void, try vault.rekey(ALLOC, "new-master", .{}));

    const reopened = try openas(vault.vaultfile(), "", "new-master");
    defer reopened.deinit();
    const info = try ok(mv.KeyInfo, try reopened.open(ALLOC));
    try same("master", info.key, "open key");
    try is(true, info.master, "open master");
    try is(true, info.write, "open write");
    try same("", joined(info.grants), "open grants");
    try same(keys, try keysline(reopened), "keys");
    try same("api.token db.pass", joined(try ok([]const []const u8, try reopened.list(ALLOC))), "list");
    try same("tok01", (try value(reopened, "api.token")).?, "api.token");
    try same("hunter2", (try value(reopened, "db.pass")).?, "db.pass");
    try same("master ci", try recordids(vault.vaultfile()), "record order");
}

fn rekeyleaveseveryotherkey() !void {
    const vault = try fresh();
    defer vault.deinit();
    _ = try ok(void, try vault.set(ALLOC, "api.token", "tok01"));
    _ = try ok(void, try vault.grant(ALLOC, .{
        .key = "ci",
        .passphrase = "ci-pass",
        .names = &.{"api.token"},
        .iterations = ROUNDS,
    }));
    const before = try recordof(vault.vaultfile(), "ci");

    _ = try ok(void, try vault.rekey(ALLOC, "new-master", .{}));

    const after = try recordof(vault.vaultfile(), "ci");
    try same(
        say("{s} {s} {d}", .{ before.id, before.salt, before.iters }),
        say("{s} {s} {d}", .{ after.id, after.salt, after.iters }),
        "ci record",
    );
    try readsas(vault.vaultfile(), "ci", "ci-pass", "api.token", "tok01");
}

fn rekeydrawsafreshsalt() !void {
    const vault = try fresh();
    defer vault.deinit();
    const before = try recordof(vault.vaultfile(), "master");

    _ = try ok(void, try vault.rekey(ALLOC, MASTER, .{}));

    const after = try recordof(vault.vaultfile(), "master");
    try is(false, std.mem.eql(u8, before.salt, after.salt), "the salt changed");
    try is(true, before.salt.len == after.salt.len, "the salt length held");

    const again = try openas(vault.vaultfile(), "", MASTER);
    defer again.deinit();
    try same("", joined(try ok([]const []const u8, try again.list(ALLOC))), "list");
}

fn rekeykeepstheiterationcount() !void {
    const vault = try fresh();
    defer vault.deinit();
    const file = vault.vaultfile();

    _ = try ok(void, try vault.rekey(ALLOC, "second", .{}));
    try is(true, ROUNDS == (try recordof(file, "master")).iters, "omitted");

    _ = try ok(void, try vault.rekey(ALLOC, "third", .{ .iterations = 0 }));
    try is(true, ROUNDS == (try recordof(file, "master")).iters, "zero");

    _ = try ok(void, try vault.rekey(ALLOC, "fourth", .{ .iterations = 1500 }));
    try is(true, 1500 == (try recordof(file, "master")).iters, "1500");
    const again = try openas(file, "", "fourth");
    defer again.deinit();
    try same("", joined(try ok([]const []const u8, try again.list(ALLOC))), "opens");

    _ = try ok(void, try vault.rekey(ALLOC, "fifth", .{}));
    try is(true, 1500 == (try recordof(file, "master")).iters, "kept at 1500");
}

/// A u32 count has no bad value to hand in, so only the passphrase is
/// refused here.
fn rekeyrefusesbadarguments() !void {
    const vault = try fresh();
    defer vault.deinit();
    _ = try ok(void, try vault.set(ALLOC, "api.token", "tok01"));
    const before = std.Io.Dir.cwd().readFileAlloc(CONFIG.io, vault.vaultfile(), ALLOC, .unlimited) catch {
        return raise("cannot read the vault");
    };

    try same(
        "sekreto: minivault: a rekey needs a passphrase",
        try refused(void, try vault.rekey(ALLOC, "", .{})),
        "empty",
    );

    const after = std.Io.Dir.cwd().readFileAlloc(CONFIG.io, vault.vaultfile(), ALLOC, .unlimited) catch {
        return raise("cannot read the vault");
    };
    try is(true, std.mem.eql(u8, before, after), "the file is unchanged");
    try same("tok01", (try value(vault, "api.token")).?, "still reads");
}

fn rekeythroughawrongpassphrase() !void {
    const vault = try fresh();
    defer vault.deinit();
    const before = std.Io.Dir.cwd().readFileAlloc(CONFIG.io, vault.vaultfile(), ALLOC, .unlimited) catch {
        return raise("cannot read the vault");
    };

    const wrong = try openas(vault.vaultfile(), "", "not it");
    defer wrong.deinit();
    try same(WRONGMASTER, try refused(void, try wrong.rekey(ALLOC, "mine now", .{})), "wrong");

    const after = std.Io.Dir.cwd().readFileAlloc(CONFIG.io, vault.vaultfile(), ALLOC, .unlimited) catch {
        return raise("cannot read the vault");
    };
    try is(true, std.mem.eql(u8, before, after), "the file is unchanged");
}

fn ahandlekeepsworkingafteritsownrekey() !void {
    const vault = try fresh();
    defer vault.deinit();
    _ = try ok(void, try vault.set(ALLOC, "api.token", "tok01"));

    const other = try openas(vault.vaultfile(), "", MASTER);
    defer other.deinit();
    try same("tok01", (try value(other, "api.token")).?, "other before");

    _ = try ok(void, try vault.rekey(ALLOC, "new-master", .{}));

    try same("tok01", (try value(vault, "api.token")).?, "after its own rekey");
    _ = try ok(void, try vault.set(ALLOC, "db.pass", "hunter2"));
    vault.close();
    try same("hunter2", (try value(vault, "db.pass")).?, "after close");

    // A RAISE, never a miss: a vault that missed here would send a chain
    // on to a weaker store.
    try same(WRONGMASTER, try refused(?[]const u8, try other.get(ALLOC, "api.token")), "other");
    const stale = try openas(vault.vaultfile(), "", MASTER);
    defer stale.deinit();
    try same(WRONGMASTER, try refused(bool, try stale.has(ALLOC, "api.token")), "has");
}

fn arestrictedkeyrekeysitself() !void {
    const vault = try fresh();
    defer vault.deinit();
    const file = vault.vaultfile();
    _ = try ok(void, try vault.set(ALLOC, "api.token", "tok01"));
    _ = try ok(void, try vault.set(ALLOC, "db.pass", "hunter2"));
    _ = try ok(void, try vault.grant(ALLOC, .{
        .key = "ro",
        .passphrase = "ro-pass",
        .names = &.{"api.token"},
        .iterations = ROUNDS,
    }));
    _ = try ok(void, try vault.grant(ALLOC, .{
        .key = "rw",
        .passphrase = "rw-pass",
        .names = &.{"db.pass"},
        .write = true,
        .iterations = ROUNDS,
    }));
    const keys = try keysline(vault);

    const readonly = try openas(file, "ro", "ro-pass");
    defer readonly.deinit();
    _ = try ok(void, try readonly.rekey(ALLOC, "ro-new", .{}));
    try same("tok01", (try value(readonly, "api.token")).?, "ro reads");
    try holds(try refused(void, try readonly.set(ALLOC, "api.token", "x")), "read-only", "ro writes");

    const writable = try openas(file, "rw", "rw-pass");
    defer writable.deinit();
    _ = try ok(void, try writable.rekey(ALLOC, "rw-new", .{ .iterations = 1200 }));
    _ = try ok(void, try writable.set(ALLOC, "db.pass", "rotated"));

    try refusesto(file, "ro", "ro-pass", "sekreto: minivault: wrong passphrase for key ro, or a damaged vault", "old ro");
    const renewed = try openas(file, "ro", "ro-new");
    defer renewed.deinit();
    const info = try ok(mv.KeyInfo, try renewed.open(ALLOC));
    try same("ro", info.key, "ro key");
    try is(false, info.master, "ro master");
    try is(false, info.write, "ro write");
    try same("api.token", joined(info.grants), "ro grants");
    try is(true, 1200 == (try recordof(file, "rw")).iters, "rw rounds");

    // The master's view is untouched: rekeying needs no root, and the
    // metadata a master sealed is carried over as it was.
    try same(keys, try keysline(vault), "keys");
    try same("rotated", (try value(vault, "db.pass")).?, "master sees rw's write");
    try readsas(file, "", MASTER, "api.token", "tok01");
}

fn rotatethenrekey() !void {
    const vault = try fresh();
    defer vault.deinit();
    const file = vault.vaultfile();
    _ = try ok(void, try vault.set(ALLOC, "api.token", "tok01"));
    _ = try ok(void, try vault.grant(ALLOC, .{
        .key = "ci",
        .passphrase = "ci-pass",
        .names = &.{"api.token"},
        .iterations = ROUNDS,
    }));

    _ = try ok(void, try vault.rotate(ALLOC));
    _ = try ok(void, try vault.rekey(ALLOC, "new-master", .{}));

    try same("master:true:true:[] ", try keysline(vault), "keys");
    try refusesto(file, "ci", "ci-pass", "sekreto: minivault: no such key: ci", "ci");
    try refusesto(file, "", MASTER, WRONGMASTER, "old master");
    try readsas(file, "", "new-master", "api.token", "tok01");
}

fn thecommittedfixturerekeys() !void {
    const file = try fixture(FIXTURE);

    const master = try openas(file, "", "fixture-master");
    defer master.deinit();
    _ = try ok(void, try master.rekey(ALLOC, "fixture-rekeyed", .{}));

    try refusesto(file, "", "fixture-master", WRONGMASTER, "old");
    const renewed = try openas(file, "", "fixture-rekeyed");
    defer renewed.deinit();
    try same("fixture-deep", (try value(renewed, "deep.nested.name")).?, "deep.nested.name");
    try is(true, 3 == (try ok([]const mv.KeyInfo, try renewed.keys(ALLOC))).len, "three keys");
    try readsas(file, "reader", "fixture-reader", "api.token", "fixture-token");
}

/// THE REKEYED FIXTURE IS THIS PORT'S REKEY OUTPUT, which every port then
/// reads: each key record carries a salt its base file does not.
fn thecommittedrekeyedfixture() !void {
    const dir = try fixturedir();
    const base = try keyrecords(say("{s}/minivault-zig.skmv", .{dir}));
    const rekeyed = try keyrecords(say("{s}/minivault-zig-rekey.skmv", .{dir}));

    try is(true, base.len == rekeyed.len, "record count");
    for (base, rekeyed) |was, now| {
        try same(was.id, now.id, "record id");
        try is(true, ROUNDS == now.iters, say("{s} at 1000 rounds", .{now.id}));
        try is(false, std.mem.eql(u8, was.salt, now.salt), say("{s} kept its salt", .{now.id}));
    }
}

// --- the chain --------------------------------------------------------

fn avaultisonestoreinachain() !void {
    const vault = try fresh();
    defer vault.deinit();
    _ = try ok(void, try vault.set(ALLOC, "api.token", "from the vault"));

    const secrets = try thechain(&.{
        .{ .kind = "minivault", .file = vault.vaultfile(), .passphrase = MASTER },
        .{ .kind = "memory", .values = &.{.{ .key = "DB_PASS", .value = "from memory" }} },
    });
    defer secrets.deinit();

    try same("minivault memory", joined(try secrets.stores(ALLOC)), "stores");
    try same(
        say("minivault:{s} memory", .{vault.vaultfile()}),
        joined(try secrets.sources(ALLOC)),
        "sources",
    );
    try same("from the vault", try ok([]const u8, try secrets.get("api.token")), "the vault");
    try same("from memory", try ok([]const u8, try secrets.get("db.pass")), "memory");
}

fn arestrictedkeyinachainfallsthrough() !void {
    const vault = try fresh();
    defer vault.deinit();

    _ = try ok(void, try vault.set(ALLOC, "api.token", "from the vault"));
    _ = try ok(void, try vault.set(ALLOC, "db.pass", "also in the vault"));
    _ = try ok(void, try vault.grant(ALLOC, .{
        .key = "ci",
        .passphrase = "ci-passphrase",
        .names = &.{"api.token"},
        .iterations = ROUNDS,
    }));

    const secrets = try thechain(&.{
        .{ .kind = "minivault", .file = vault.vaultfile(), .vaultkey = "ci", .passphrase = "ci-passphrase" },
        .{ .kind = "memory", .values = &.{.{ .key = "DB_PASS", .value = "from memory" }} },
    });
    defer secrets.deinit();

    try same("from the vault", try ok([]const u8, try secrets.get("api.token")), "the grant");
    // A NAME OUTSIDE THE GRANT IS A MISS, so the chain carries on rather
    // than stopping at a store that holds the name but not for this key.
    try same("from memory", try ok([]const u8, try secrets.get("db.pass")), "falls through");
}

fn thevaultbehindastoreisreachable() !void {
    const vault = try fresh();
    defer vault.deinit();
    _ = try ok(void, try vault.set(ALLOC, "api.token", "tok01"));

    const secrets = try thechain(&.{
        .{ .kind = "minivault", .file = vault.vaultfile(), .passphrase = MASTER },
    });
    defer secrets.deinit();

    const api = try ok(*mv.Vault, try mv.vaultof(ALLOC, secrets, ""));
    try same("api.token", joined(try ok([]const []const u8, try api.list(ALLOC))), "list");

    // A CHAIN READS; the API writes. Both see the same file.
    _ = try ok(void, try api.set(ALLOC, "db.pass", "written through the api"));
    try same("written through the api", try ok([]const u8, try secrets.get("db.pass")), "the chain");
}

fn anamedstoreisreachedbyname() !void {
    const first = try fresh();
    defer first.deinit();
    _ = try ok(void, try first.set(ALLOC, "api.token", "first"));

    const second = try fresh();
    defer second.deinit();
    _ = try ok(void, try second.set(ALLOC, "api.token", "second"));

    const secrets = try thechain(&.{
        .{ .kind = "minivault", .name = "app", .file = first.vaultfile(), .passphrase = MASTER },
        .{ .kind = "minivault", .name = "ops", .file = second.vaultfile(), .passphrase = MASTER },
    });
    defer secrets.deinit();

    try same("app ops", joined(try secrets.stores(ALLOC)), "stores");

    const app = try ok(*mv.Vault, try mv.vaultof(ALLOC, secrets, "app"));
    try same(first.vaultfile(), app.vaultfile(), "app");

    const ops = try ok(*mv.Vault, try mv.vaultof(ALLOC, secrets, "ops"));
    try same(second.vaultfile(), ops.vaultfile(), "ops");

    // TWO VAULTS, SO THE ALIAS CANNOT ANSWER: picking one would be a
    // guess, and the guess writes.
    try holds(
        try refused(*mv.Vault, try mv.vaultof(ALLOC, secrets, "nope")),
        "no minivault store named nope in this chain",
        "a store that is not there",
    );
}

fn achainwithnovaultsaysso() !void {
    const secrets = try thechain(&.{
        .{ .kind = "memory", .values = &.{.{ .key = "API_TOKEN", .value = "tok01" }} },
    });
    defer secrets.deinit();

    try holds(
        try refused(*mv.Vault, try mv.vaultof(ALLOC, secrets, "")),
        "no minivault store in this chain",
        "no vault",
    );
}

fn achainmissingthefileisrefused() !void {
    try holds(
        try refused(*Sekreto, try Sekreto.init(ALLOC, CONFIG, .{
            .providers = &.{.{ .kind = "minivault", .passphrase = "p" }},
            .plugins = &.{mv.minivault},
        })),
        "a vault needs a file",
        "no file",
    );
    try holds(
        try refused(*Sekreto, try Sekreto.init(ALLOC, CONFIG, .{
            .providers = &.{.{ .kind = "minivault", .file = "v.skmv" }},
            .plugins = &.{mv.minivault},
        })),
        "a vault needs a passphrase",
        "no passphrase",
    );
}

fn thefileisreachedatthefirstlookup() !void {
    // The file does not exist, and building the chain still succeeds:
    // the handle is lazy, so a chain costs no PBKDF2 until a secret is
    // actually wanted.
    const secrets = try thechain(&.{
        .{ .kind = "minivault", .file = say("{s}/never.skmv", .{WORK}), .passphrase = MASTER },
    });
    defer secrets.deinit();

    try holds(try refused([]const u8, try secrets.get("api.token")), "no vault file", "at the first lookup");
}

// --- the spec across the plugin boundary ------------------------------

/// Every ProviderSpec field survives `optionsof` and `specof`.
///
/// The two are written out field by field, so a field added to one and
/// forgotten in the other would be lost in silence - and `vaultkey`,
/// `passphrase`, `iterations` and `create` are four that arrived together.
/// Driven by `std.meta.fields` rather than by a list here, so a field
/// added tomorrow is checked without this test being edited.
fn thespecroundtrips() !void {
    var spec = ProviderSpec{ .kind = "minivault" };

    inline for (std.meta.fields(ProviderSpec)) |f| {
        if ([]const u8 == f.type) {
            @field(spec, f.name) = f.name;
        } else if (i64 == f.type) {
            @field(spec, f.name) = 7;
        } else if (bool == f.type) {
            @field(spec, f.name) = true;
        }
    }
    spec.kind = "minivault";
    spec.auth = .{ .method = "kubernetes", .role = "app", .jwt = "j" };
    spec.values = &.{.{ .key = "API_TOKEN", .value = "tok01" }};

    const back = sekreto.provider.specof(sekreto.provider.optionsof(spec));

    inline for (std.meta.fields(ProviderSpec)) |f| {
        const want = @field(spec, f.name);
        const got = @field(back, f.name);

        if ([]const u8 == f.type) {
            try same(want, got, f.name);
        } else if (i64 == f.type) {
            try is(want == got, true, f.name);
        } else if (bool == f.type) {
            try is(want, got, f.name);
        }
    }

    try same("kubernetes", back.auth.?.method, "auth.method");
    try same("j", back.auth.?.jwt.?, "auth.jwt");
    try same("tok01", back.values[0].value, "values");
}

// --- the run ----------------------------------------------------------

const Case = struct { name: []const u8, check: *const fn () anyerror!void };

const CASES = [_]Case{
    .{ .name = "newvault", .check = anewvaultholdsnothing },
    .{ .name = "written", .check = awrittensecretcomesback },
    .{ .name = "binary", .check = thefileisbinary },
    .{ .name = "rewrite", .check = rewritinganamereplacesit },
    .{ .name = "remove", .check = removedropsaname },
    .{ .name = "badname", .check = abadnameisrefused },
    .{ .name = "restricted", .check = arestrictedkeyreadsitsgrants },
    .{ .name = "readonly", .check = areadonlykeyrefusestowrite },
    .{ .name = "ungranted", .check = arestrictedkeycannotwriteanungrantedname },
    .{ .name = "laternamed", .check = agrantednamethatdoesnotexistyet },
    .{ .name = "keys", .check = themasterlistseverykey },
    .{ .name = "masteronly", .check = themasteronlymethodsrefusearestrictedkey },
    .{ .name = "repeatedid", .check = arepeatedkeyidisrefused },
    .{ .name = "revoke", .check = revokedropsakey },
    .{ .name = "rotate", .check = rotatekeepsthesecrets },
    .{ .name = "wrongphrase", .check = awrongpassphraseandamissingfile },
    .{ .name = "damaged", .check = adamagedfileisrefused },
    .{ .name = "createover", .check = creatingoveranexistingvaultisrefused },
    .{ .name = "needsfile", .check = avaultneedsafileandapassphrase },
    .{ .name = "concurrent", .check = twohandleswritingatoncelosenothing },
    .{ .name = "emptykey", .check = anemptykeymeansthemasterkey },
    .{ .name = "createflag", .check = createmakesthefileonlywhenasked },
    .{ .name = "roundcount", .check = anunusableroundcountmakesnovault },
    .{ .name = "zerocount", .check = acountofzeroisnonegiven },
    .{ .name = "longkeyid", .check = akeyidlongerthantheformatallows },
    .{ .name = "infocopy", .check = theinfoacallergetscannotchangewhatthekeymaydo },
    .{ .name = "revokedcached", .check = arevokedkeystopsreading },
    .{ .name = "regranted", .check = aregrantedkeyid },
    .{ .name = "close", .check = closeforgetsthederivedkeys },
    .{ .name = "rekey", .check = rekeyretirestheoldpassphrase },
    .{ .name = "rekeykeeps", .check = rekeykeepstheidroleandgrants },
    .{ .name = "rekeyothers", .check = rekeyleaveseveryotherkey },
    .{ .name = "rekeysalt", .check = rekeydrawsafreshsalt },
    .{ .name = "rekeyrounds", .check = rekeykeepstheiterationcount },
    .{ .name = "rekeyrefuses", .check = rekeyrefusesbadarguments },
    .{ .name = "rekeywrong", .check = rekeythroughawrongpassphrase },
    .{ .name = "rekeyhandle", .check = ahandlekeepsworkingafteritsownrekey },
    .{ .name = "rekeyrestricted", .check = arestrictedkeyrekeysitself },
    .{ .name = "rotaterekey", .check = rotatethenrekey },
    .{ .name = "chain", .check = avaultisonestoreinachain },
    .{ .name = "chainfallthrough", .check = arestrictedkeyinachainfallsthrough },
    .{ .name = "api", .check = thevaultbehindastoreisreachable },
    .{ .name = "namedstore", .check = anamedstoreisreachedbyname },
    .{ .name = "novault", .check = achainwithnovaultsaysso },
    .{ .name = "badconfig", .check = achainmissingthefileisrefused },
    .{ .name = "lazy", .check = thefileisreachedatthefirstlookup },
    .{ .name = "roundtrip", .check = thespecroundtrips },
};

fn wanted(name: []const u8) bool {
    const only = ONLY orelse return true;
    return std.mem.eql(u8, only, name);
}

fn run(name: []const u8, check: *const fn () anyerror!void) void {
    if (!wanted(name)) {
        return;
    }

    LAST = "";

    check() catch |err| {
        FAILCOUNT += 1;
        const why = if (0 != LAST.len) LAST else @errorName(err);
        std.debug.print("FAIL - {s}\n  {s}\n", .{ name, why });
        return;
    };

    PASSCOUNT += 1;
    std.debug.print("ok   - {s}\n", .{name});
}

/// The fixture under test, since a case takes no argument.
var FIXTURE: []const u8 = "";

fn readsthefixture() !void {
    return readsfixture(FIXTURE);
}

pub fn main(init: std.process.Init) !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();

    ALLOC = arena.allocator();
    CONFIG = .{ .io = init.io, .env = init.environ_map };

    var argit = std.process.Args.Iterator.init(init.minimal.args);
    _ = argit.skip();
    if (argit.next()) |first| {
        ONLY = first;
    }

    var seed: [8]u8 = undefined;
    init.io.random(&seed);
    WORK = try std.fmt.allocPrint(ALLOC, "/tmp/sekreto-minivault-{x}", .{seed});
    try std.Io.Dir.cwd().createDirPath(init.io, WORK);
    defer std.Io.Dir.cwd().deleteTree(init.io, WORK) catch {};

    for (CASES) |case| {
        run(case.name, case.check);
    }

    for (try fixtures()) |name| {
        FIXTURE = name;
        run(try std.fmt.allocPrint(ALLOC, "fixture:{s}", .{name}), readsthefixture);
        run(try std.fmt.allocPrint(ALLOC, "fixturerekey:{s}", .{name}), thecommittedfixturerekeys);
    }
    run("rekeyedfixture", thecommittedrekeyedfixture);

    std.debug.print("\n{d} passed, {d} failed\n", .{ PASSCOUNT, FAILCOUNT });

    std.process.exit(if (0 == FAILCOUNT) 0 else 1);
}
