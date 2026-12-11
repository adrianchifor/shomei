# Sourced by the release workflow's crate jobs, with RELEASE_TAG set. The
# manifest carries a placeholder version. Published crates take the release
# tag, and shomei-client requires that exact shomei-core.
sed -i -E \
  -e "s/^version = \"[^\"]+\"$/version = \"$RELEASE_TAG\"/" \
  -e "s/^(shomei-(core|client) = \{ path = \"[^\"]+\", version = )\"=[^\"]+\"/\1\"=$RELEASE_TAG\"/" \
  Cargo.toml
# Check the three lines by what they are, not by the version alone:
# a dependency pinned to the same number as the tag would be counted too.
own="$(grep -cFx "version = \"$RELEASE_TAG\"" Cargo.toml || true)"
sdk="$(grep -E '^shomei-(core|client) = ' Cargo.toml | grep -cF "version = \"=$RELEASE_TAG\"" || true)"
if [[ "$own" != 1 || "$sdk" != 2 ]]; then
  echo "::error::could not set the crate versions to $RELEASE_TAG"
  exit 1
fi
# Cargo ignores this workspace's crypto-glue patch when it packages a
# crate, and the lockfile pins an rsa release that only the patched
# crypto-glue accepts. Resolve again, as a crates.io user would.
rm Cargo.lock
# PENDING lists the crates that crates.io does not have at this version, so a
# release that failed partway can run again.
PENDING=()
for crate in shomei-core shomei-client; do
  if curl -fsS -o /dev/null -A "shomei-release" "https://crates.io/api/v1/crates/$crate/$RELEASE_TAG"; then
    echo "$crate $RELEASE_TAG is already published"
  else
    PENDING+=("$crate")
  fi
done
