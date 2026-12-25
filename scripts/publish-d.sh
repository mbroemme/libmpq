#!/usr/bin/env bash

# Copyright (c) 2026-2026 Maik Broemme <mbroemme@libmpq.org>
#
# This file is free software; you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License as published by
# the Free Software Foundation; either version 2.1 of the License, or
# (at your option) any later version.
#
# This file is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Lesser General Public License for more details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with this file; if not, see <https://www.gnu.org/licenses/>.

set -euo pipefail
set +x

fail() {
	echo "DUB publication: $*" >&2
	exit 1
}

if [[ "$#" -ne 1 || "$1" != publish ]]; then
	echo 'Usage: publish-d.sh publish' >&2
	exit 2
fi

version="${LIBMPQ_D_VERSION:-}"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail 'a stable LIBMPQ_D_VERSION is required'
if [[ -n "${GITHUB_REF:-}" && "${GITHUB_REF}" != "refs/tags/v${version}" ]]; then
	fail "release ref must be refs/tags/v${version}"
fi
commit="$(git rev-parse -q --verify "refs/tags/v${version}^{commit}")" || fail "release tag v${version} is missing"
[[ "$(git rev-parse HEAD)" == "$commit" ]] || fail "checkout does not match peeled tag v${version}"

info_url="https://code.dlang.org/api/packages/libmpq/info"
update_url="https://code.dlang.org/api/packages/libmpq/update"
response="$(mktemp)"
trap 'rm -f -- "$response"' EXIT

check_registry() {
	local status registered
	if ! status="$(curl -q --silent --max-redirs 0 --connect-timeout 10 --max-time 30 \
		--output "$response" --write-out '%{http_code}' "$info_url")"; then
		fail 'registry info API request failed'
	fi
	[[ "$status" == 200 ]] || fail "registry info API returned HTTP ${status}"
	jq -e '.name == "libmpq" and .repository.kind == "github" and
		.repository.owner == "mbroemme" and .repository.project == "libmpq" and
		(.versions | type == "array")' "$response" >/dev/null 2>&1 ||
		fail 'invalid registry package info'
	registered="$(jq -r --arg version "$version" \
		'.versions[] | select(.version == $version) | .commitID // ""' "$response")" ||
		fail 'invalid registry version data'
	[[ -n "$registered" ]] || return 1
	[[ "$registered" == "$commit" ]] || fail "registry version ${version} has commit ${registered}, expected ${commit}"
	echo "code.dlang.org has libmpq ${version} at ${commit}."
	return 0
}

if check_registry; then
	exit 0
fi

[[ -n "${DUB_PACKAGE_SECRET:-}" ]] || fail 'DUB_PACKAGE_SECRET is required to refresh an absent version'
# Stream the JSON request through stdin to keep the secret out of the URL
# and command arguments.
if ! status="$(printf '%s' "$DUB_PACKAGE_SECRET" | jq -Rsc '{secret:.}' |
	curl -q --silent --max-redirs 0 --connect-timeout 10 --max-time 30 \
		--request POST --header 'Content-Type: application/json' --data-binary @- \
		--output "$response" --write-out '%{http_code}' "$update_url")"; then
	fail 'registry refresh request failed'
fi
[[ "$status" == 200 ]] || fail "registry refresh request returned HTTP ${status}"
jq -e '. == "Queued package update"' "$response" >/dev/null 2>&1 ||
	fail 'registry refresh was rejected'
echo "Registry refresh queued for libmpq ${version}."

for ((attempt = 1; attempt <= 12; attempt++)); do
	if ((attempt > 1)); then
		sleep 10
	fi
	if check_registry; then
		exit 0
	fi
done
fail "version ${version} at ${commit} was not discovered after refresh"
