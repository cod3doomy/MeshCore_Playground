# Vendored copy of cod3doomy/hermit `lib/hermit` (DO NOT EDIT HERE)

Source of truth: https://github.com/cod3doomy/hermit — `lib/hermit/` @ commit
`pending: fix/kdf-legacy-backend PR` (dual-backend kdf; byte-identical §11
vectors on both backends, 741/741 checks each).

Why vendored: PlatformIO `lib_deps` cannot fetch a PRIVATE git repo. Sync
procedure: re-copy `lib/hermit/src/*.c` and `lib/hermit/include/hermit/` from
the hermit repo, update the pinned commit above, and re-run the integration
build. If the repos ever go public, switch back to `lib_deps` + the hermit
repo's root `library.json` and delete this directory.
