# Sourced by the workflows. Test binaries are never shipped, so the workspace
# crates compile with parallel code generation for them, several times faster
# than the single unit the release profile sets. Dependencies keep the release
# profile's setting, so tests and release binaries share their cached builds.
TEST_PROFILE=()
for crate in shomei-core shomei-client shomei-cli shomei-server; do
  TEST_PROFILE+=(--config "profile.release.package.$crate.codegen-units=16")
done
