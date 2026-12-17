#!/usr/bin/env bash
# Create or complete the GitHub Release for the tag release.yml is building (#150).
#
# The releases API can answer 5xx, sometimes after it has already created the
# release, and by then PyPI has published (v0.8.11, 2026-12-17: two failed runs,
# the Release finished by hand). So every attempt looks first: a release that
# exists for the tag, a draft included, gets what it lacks of the wheel and
# SHA256SUMS, the title and the notes, and is published; otherwise it is created.
# Each attempt ends by reading the release back; attempts are spaced out.
set -euo pipefail

tag="${GITHUB_REF_NAME:?GITHUB_REF_NAME is not set}"
dir="${RELEASE_DIR:-release}"
attempts="${GH_RELEASE_ATTEMPTS:-5}"
delay="${GH_RELEASE_DELAY_S:-30}"
version="${tag#v}"
wheel="${dir}/netconverter_cli-${version}-py3-none-any.whl"
sums="${dir}/SHA256SUMS"
notes="${dir}/NOTES.md"
title="NetConverter CLI ${tag}"

for file in "${wheel}" "${sums}" "${notes}"; do
  test -s "${file}" || { echo "missing release file: ${file}" >&2; exit 2; }
done

# gh applies this filter itself (no jq on the runner): one exact line per fact, so the
# checks below compare whole lines, never substrings of JSON. An asset whose upload did
# not complete (state "starter") cannot be downloaded and does not count.
facts='"draft=\(.isDraft)", (.assets[] | select(.state == "uploaded") | "asset=\(.name)")'

has() {  # has <facts> <line>
  case $'\n'"$1"$'\n' in *$'\n'"$2"$'\n'*) return 0 ;; esac
  return 1
}

# Both functions run as an `until` condition, where errexit does not apply: every
# step returns its own status explicitly.
publish() {
  local state file todo=()
  if ! state="$(gh release view "${tag}" --json isDraft,assets --jq "${facts}" 2>/dev/null)"; then
    # No release for the tag, a draft included. If the lookup itself failed, create
    # still refuses a published duplicate; at worst a second draft is left behind.
    gh release create "${tag}" "${wheel}" "${sums}" \
      --title "${title}" --notes-file "${notes}" --verify-tag
    return
  fi
  for file in "${wheel}" "${sums}"; do
    # A draft is visible to no one: replace both. A published release may be read by
    # `netconverter update` at this moment, and --clobber deletes before it uploads:
    # replace only what it lacks.
    if has "${state}" draft=true || ! has "${state}" "asset=${file##*/}"; then
      todo+=("${file}")
    fi
  done
  if [ "${#todo[@]}" -gt 0 ]; then
    gh release upload "${tag}" "${todo[@]}" --clobber || return 1
  fi
  gh release edit "${tag}" --title "${title}" --notes-file "${notes}" --draft=false --latest
}

# Read back what `netconverter update` and the installers will see.
published() {
  local state name
  state="$(gh release view "${tag}" --json isDraft,assets --jq "${facts}")" || return 1
  has "${state}" draft=false || { echo "release ${tag} is still a draft" >&2; return 1; }
  for name in "${wheel##*/}" "${sums##*/}"; do
    has "${state}" "asset=${name}" || { echo "release ${tag} has no uploaded ${name}" >&2; return 1; }
  done
}

n=1
until publish && published; do
  if [ "${n}" -ge "${attempts}" ]; then
    echo "GitHub Release ${tag} was not published after ${attempts} attempts" >&2
    exit 1
  fi
  echo "attempt ${n} of ${attempts} failed; next try in $((n * delay)) s" >&2
  sleep "$((n * delay))"
  n=$((n + 1))
done
echo "GitHub Release ${tag} is published with the wheel and SHA256SUMS"
