#!/bin/sh
# Writes CHANGELOG.md with cog and stages it when the commit changes the version in Cargo.toml.
set -e
version_in() { git show "$1:Cargo.toml" | sed -n 's/^version = "\(.*\)"$/\1/p'; }
version=$(version_in "")
if [ "$version" = "$(version_in HEAD)" ]; then exit 0; fi
# A commit that is tried again, such as after another hook failed, already has its section.
if git show :CHANGELOG.md 2>/dev/null | grep -qF "## $version - "; then exit 0; fi
# The version has no tag yet, so cog calls its commits unreleased.
changes=$(cog changelog)
{
  printf '# Changelog\n\n- - -\n'
  printf '%s\n' "$changes" | sed "1s/^## Unreleased.*/## $version - $(date +%F)/"
} >CHANGELOG.md
git add CHANGELOG.md
