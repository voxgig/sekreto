# Patches awaiting a push with the `workflow` scope

A change under `.github/workflows/` can only be pushed by a credential
that holds GitHub's `workflow` scope. When a writing session does not
have that scope, the change travels here instead as a patch against
`main`, for a maintainer to apply, commit, and push.

Remove the patch in the same change that applies it, so this folder
holds only what is still pending.

## The last step of every patch

Each patch below is applied with `git am` and its file removed with
`git rm`. Then delete the patch's section from this page, or the whole
folder with `git rm -rq patch` when no other patch is left, and fold
that into the applied commit:

```sh
git add -A patch
git commit --amend --no-edit
git push origin main
```

## Pending patches

### `go-tag-workflow.patch`

Adds `.github/workflows/tag.yml`, which cuts a `go/v<version>` tag from a
dispatch. The go module, `github.com/voxgig/sekreto/go`, has no registry:
the module proxy serves whatever a tag names, and Go reads a subdirectory
module's version only from a tag with the subdirectory as its prefix. The
repository has no such tag, so every consumer requires a pseudo-version.

The dispatch takes a port, `go` and nothing else for now, and a version
typed as `X.Y.Z`. The `check` job holds `contents: read` and refuses a
dispatch from any branch but `main`, a version that is not `X.Y.Z` or
whose major is 2 or more, and a tag that already exists on origin. It
then builds and tests the module with `GOWORK=off` and no omni on disk,
and runs `make test-go`. The `tag` job holds `contents: write`, checks
out the commit `check` tested, and runs git alone: it writes the
annotated tag and pushes it.

It does not touch `release.yml`. npm's trusted publisher is registered
against that filename, and a workflow that needs no registry credential
stays out of it.

A go tag is permanent: the module proxy and the checksum database cache a
version, so a wrong tag is fixed by the next version, never by moving
it. Read the last `go/v*` tag before choosing the number. There is none
yet; the first is a decision for the maintainer.

Check that the patch still applies:

```sh
git switch main && git pull --ff-only
git apply --check patch/go-tag-workflow.patch
```

Apply it with:

```sh
git am patch/go-tag-workflow.patch
git rm -q patch/go-tag-workflow.patch
```

Then finish as [the last step](#the-last-step-of-every-patch) says. The
first release is then:

```sh
gh workflow run tag.yml --ref main -f port=go -f version=X.Y.Z
```

### `ci-swift6.patch`

Makes the `conformance / swift` lane build the port in Swift 6's language
mode (#76). `make test-swift` runs a `six` target that builds the core,
the plugins and the CLI in that mode, and the lane's Swift, 5.10.1, has
no such mode, so the target has built nothing in CI and said so.

The patch adds a second Swift to that lane, 6.4.3, fetched from swift.org
for the runner's own release as voxgig/plugin's CI fetches it, and kept
off `PATH`. A step after `Test` runs `make -C swift six` with it and
fails if the target says it was skipped. The suite goes on running with
5.10.1, and the `integration` and `real-stores` jobs are untouched.

The other way to get the same build is to move the lane to Swift 6
altogether. Nothing would then build the port with 5.10.1, which is why
the patch does not do that.

The two commands of the new step were run with Swift 6.4.1, where they
pass, and with Swift 5.10.1, where the second fails. The workflow was
checked with `actionlint`. It has not run on a runner: the step exists
there only once the patch is applied.

Check that the patch still applies:

```sh
git switch main && git pull --ff-only
git apply --check patch/ci-swift6.patch
```

Apply it with:

```sh
git am patch/ci-swift6.patch
git rm -q patch/ci-swift6.patch
```

Then finish as [the last step](#the-last-step-of-every-patch) says.
