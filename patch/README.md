# Patches awaiting a push with the `workflow` scope

A change under `.github/workflows/` can only be pushed by a credential
that holds GitHub's `workflow` scope. When a writing session does not
have that scope, the change travels here instead as a patch against
`main`, for a maintainer to apply, commit, and push.

Remove the patch in the same change that applies it, so this folder
holds only what is still pending.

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
git rm -rq patch
git commit --amend --no-edit
git push origin main
```

The `git rm` and the amend delete this folder, which holds nothing else,
and fold the deletion into the applied commit. The first release is then:

```sh
gh workflow run tag.yml --ref main -f port=go -f version=X.Y.Z
```
