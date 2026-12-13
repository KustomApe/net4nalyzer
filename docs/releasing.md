# Releasing

1. Bump `VERSION` and `[workspace.package] version` in `Cargo.toml` together, run `cargo check` to update `Cargo.lock`, and merge to `master`.
2. Push a tag `v<VERSION>` (for example `git tag v0.2.0 && git push origin v0.2.0`).
3. `.github/workflows/release.yml` checks the tag against `VERSION`, packages the app with `scripts/package.sh`, creates the GitHub release with the ZIP and then, when `TAP_TOKEN` is set, updates the Homebrew tap.

If Actions can't run, do the same by hand from a clean checkout of the tag:

```sh
scripts/package.sh
gh release create v0.2.0 dist/Net4nalyzer-macos-arm64.zip --title "Net4nalyzer 0.2.0" --generate-notes
scripts/homebrew-tap.sh v0.2.0
```

## Signing

Releases are signed ad hoc. The cask removes the quarantine flag on install; a ZIP downloaded by hand needs `xattr -dr com.apple.quarantine /Applications/Net4nalyzer.app` before Gatekeeper opens it. To sign with a Developer ID instead, run the scripts with `IDENTITY="Developer ID Application: …"`; `scripts/bundle.sh` then adds the hardened runtime. Notarisation isn't automated yet.

## Homebrew

`packaging/homebrew/Casks/net4nalyzer.rb` (the prebuilt app) and `packaging/homebrew/Formula/net4nalyzer.rb` (a source build) are the templates for the [`KustomApe/homebrew-tap`](https://github.com/KustomApe/homebrew-tap) repository; edit them here, not in the tap. `scripts/homebrew-tap.sh <tag>` fills in the version, the ZIP's SHA-256 from `dist/` and the tag's commit, and commits `Casks/net4nalyzer.rb` and `Formula/net4nalyzer.rb` to the tap, leaving files that are already current alone. Check the result with `brew style` and `brew audit`.

To enable it in the release workflow, create a fine-grained token with **Contents: read and write** on the tap only and store it as the secret `TAP_TOKEN` in this repository.

Users then install with:

```sh
brew tap kustomape/tap
brew trust kustomape/tap                            # Homebrew 7 loads non-official taps only once trusted
brew install --cask net4nalyzer                     # the prebuilt app
brew install --formula kustomape/tap/net4nalyzer    # or a source build
```

and update with `brew upgrade`. The cask and the formula share a name, so `--formula` keeps Homebrew from asking which one is meant.

The cask downloads the release ZIP and the formula clones the tag without credentials, so both this repository and the tap must stay public.
