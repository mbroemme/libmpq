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
# Manual TestPyPI smoke test uses the exact published version in a clean venv.
publish_python_verify_testpypi() {
	set -euo pipefail
	temporary="$(mktemp -d)"
	trap 'rm -rf -- "${temporary}"' EXIT
	python -m venv "${temporary}/test-env"
	python_bin="${temporary}/test-env/bin/python"
	"${python_bin}" -m pip install --upgrade pip
	installed=0
	for _ in $(seq 1 20); do
		if "${python_bin}" -m pip install --index-url https://test.pypi.org/simple/ --no-deps "libmpq==${LIBMPQ_PYTHON_VERSION}"; then
			installed=1
			break
		fi
		sleep 15
	done
	if [[ "${installed}" != 1 ]]; then
		echo "TestPyPI did not make libmpq==${LIBMPQ_PYTHON_VERSION} installable within five minutes." >&2
		exit 1
	fi
	cd "${temporary}"
	env -u PYTHONPATH "${python_bin}" - "${LIBMPQ_PYTHON_VERSION}" <<-'PY'
		import sys
		import mpq

		expected = sys.argv[1]
		if mpq.version() != expected or mpq.__version__ != expected:
		    raise SystemExit(f"installed libmpq version {mpq.version()} does not match {expected}")
		if len(mpq.file_hash("overview.txt")) != 3:
		    raise SystemExit("installed libmpq package failed public API smoke test")
	PY

}

if [[ "${1:-github}" == verify-testpypi ]]; then
	: "${LIBMPQ_PYTHON_VERSION:?Python version is required}"
	publish_python_verify_testpypi
	exit 0
fi
[[ "${1:-github}" == github ]] || {
	echo 'Unknown Python publication mode' >&2
	exit 2
}
bash "${script_directory}/release.sh" publish python
