.PHONY: build build-clean test vaulttest deps check-core clean inspect

# voxgig/plugin is a RUNTIME dependency of this port - the core is built on
# it (AGENTS.md rule 3, rule 4). Cargo fetches it itself, by the release tag
# that Cargo.toml names, so this port reads no $PLUGIN_HOME.
#
# voxgig/omni drives the shared spec. The conformance suite (`corpus/`)
# takes it as a git dependency pinned to omni's `rust/vX.Y.Z` release tag
# (omni DOCS.md 8.3), which Cargo fetches itself: no checkout, no vendor
# link, no OMNI_HOME.
#
# The suite is a separate package so that omni stays out of the library's
# manifest entirely: Cargo resolves dev-dependencies even for `cargo
# build`, so a dev-dependency here broke a checkout with no omni beside
# it. (Omni register 4.13; the shape voxgig/struct#97 set.)
#
# CARGO_NET_GIT_FETCH_WITH_CLI makes Cargo fetch through the git CLI, which
# honours the proxy and CA settings git itself has; Cargo's built-in
# fetcher does not read git's config, and on a machine behind a proxy it
# fails where `git clone` works. Harmless everywhere else.
export CARGO_NET_GIT_FETCH_WITH_CLI = true

deps:
	cargo fetch

# --workspace, and it has to be: the core is the workspace ROOT package, so
# a bare `cargo build` here builds the core alone and reports a green that
# compiled no plugin and no CLI.
build: deps
	cargo build --release --workspace

# Register 4.13 proof: the library (every target of it - the CLI and any of
# its own tests included) must build with NO omni anywhere. CI runs it
# before anything fetches omni.
build-clean: deps
	cargo build --all-targets --workspace

test: deps check-core
	cargo test --workspace
	cd corpus && cargo test

# THE MINI VAULT, WHICH THE SHARED CORPUS CANNOT CARRY.
#
# spec/sekreto.json runs against all twenty-three ports, so an entry naming
# `minivault` would fail the ones that ship no such kind. The checks that
# would have been corpus entries are in plugins/minivault/tests instead,
# and `make test` above runs them with everything else; this target is for
# running them alone.
vaulttest: deps
	cargo test -p voxgig_sekreto_minivault $(CASE)

# THE SPLIT, AS A COMMAND. `cargo tree` on the core is the whole claim in
# one line: its dependency closure is voxgig/plugin and nothing else, so a
# consumer whose chain is built-ins only compiles no TLS, no HTTP client
# and no request signing. The source scan is the second half - a dependency can
# arrive without a manifest line - and tests/plugin.rs pins both so a
# regression fails the suite rather than only this target.
check-core: deps
	@echo "== the core's dependency closure"
	@cargo tree -p voxgig_sekreto --edges normal
	@awk '/^\[/ { inside = ($$0 == "[dependencies]"); next } \
	      !inside || /^#/ || /^[ \t]*$$/ { next } \
	      { split($$0, part, "="); gsub(/[ \t]/, "", part[1]); \
	        if ("voxgig_plugin" != part[1]) { \
	          print "sekreto: the core declares " part[1] " - it belongs in a plugin"; \
	          bad = 1 } } \
	      END { exit bad ? 1 : 0 }' Cargo.toml
	@echo "== the core's sources name no plugin and no platform"
	@awk '{ line = $$0; sub(/^[ \t]*/, "", line); \
	        if (line ~ /^\/\//) next; \
	        if (line ~ /rustls|webpki|TcpStream|std::net|std::process|voxgig_sekreto_/) { \
	          printf "%s:%d: %s\n", FILENAME, FNR, $$0; bad = 1 } } \
	      END { if (bad) { \
	          print "sekreto: the core reaches for something that belongs in a plugin"; \
	          exit 1 } }' src/*.rs
	@echo "ok"

clean:
	cargo clean
	cd corpus && cargo clean

inspect:
	@cargo --version
	@grep -o 'tag = "[^"]*"' Cargo.toml | sed 's/^/plugin: /'
	@grep -o 'tag = "[^"]*"' corpus/Cargo.toml | sed 's/^/omni: /'
