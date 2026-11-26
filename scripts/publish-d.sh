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

script_directory="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly script_directory
# Manual D release publication relies on DUB's tag discovery.
publish_d_discovery() {
	set -euo pipefail
	version="${LIBMPQ_D_VERSION}"
	page_url="https://code.dlang.org/packages/libmpq"
	response="$(mktemp)"
	trap 'rm -f -- "${response}"' EXIT
	for _ in $(seq 1 40); do
		if curl --fail --silent --show-error --location "${page_url}" >"${response}" &&
			grep -Fq -- "/packages/libmpq/${version}\"" "${response}"; then
			echo "code.dlang.org exposes libmpq version ${version}."
			return 0
		fi
		sleep 60
	done
	echo "code.dlang.org did not expose libmpq version ${version} within the allowed time: ${page_url}" >&2
	return 1

}

if [[ "${1:-github}" == discovery ]]; then
	: "${LIBMPQ_D_VERSION:?D version is required}"
	publish_d_discovery
	exit 0
fi
[[ "${1:-github}" == github ]] || {
	echo 'Unknown D publication mode' >&2
	exit 2
}
bash "${script_directory}/release.sh" publish d
