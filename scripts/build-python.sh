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

# Validate package version against the selected ref
build_python_metadata() (
	set -euo pipefail
	package_version="$(
		python - <<'PY'
import tomllib
with open("bindings/python/pyproject.toml", "rb") as metadata:
    print(tomllib.load(metadata)["project"]["version"])
PY
	)"
	test -n "${package_version}"
	if [[ "${GITHUB_REF}" == refs/tags/* ]]; then
		[[ "${GITHUB_REF}" == refs/tags/v* ]] || {
			echo 'Python package tags must use a v* Git tag ref' >&2
			exit 1
		}
		test "${package_version}" = "${GITHUB_REF_NAME#v}" || {
			echo "Python version ${package_version} does not match ${GITHUB_REF_NAME}." >&2
			exit 1
		}
	fi
	echo "package_version=${package_version}" >>"${GITHUB_OUTPUT}"
)

# Assemble validated wheels and source archive into release ZIP
build_python_package() (
	set -euxo pipefail
	sdist="release/sdist/libmpq-${LIBMPQ_PYTHON_VERSION}.tar.gz"
	if [[ ! -f "${sdist}" || -L "${sdist}" || ! -s "${sdist}" ]]; then
		echo "Expected a nonempty regular package file: ${sdist}" >&2
		exit 1
	fi
	mkdir -p release/package
	find release/wheels -type f -name "libmpq-${LIBMPQ_PYTHON_VERSION}-*.whl" -exec cp {} release/package/ \;
	test "$(find release/package -maxdepth 1 -name '*.whl' | wc -l)" -eq 8
	for path in release/package/*.whl; do
		if [[ ! -f "${path}" || -L "${path}" || ! -s "${path}" ]]; then
			echo "Expected a nonempty regular package file: ${path}" >&2
			exit 1
		fi
	done
	cp "${sdist}" release/package/
	(cd release/package && zip -q "../libmpq-python-${LIBMPQ_PYTHON_VERSION}.zip" ./*)
	package="release/libmpq-python-${LIBMPQ_PYTHON_VERSION}.zip"
	unzip -t "${package}"
	if [[ ! -f "${package}" || -L "${package}" || ! -s "${package}" ]]; then
		echo "Expected a nonempty regular package file: ${package}" >&2
		exit 1
	fi
	tag=''
	if [[ "${GITHUB_REF}" == refs/tags/* ]]; then tag="${GITHUB_REF_NAME}"; fi
	commit="$(git rev-parse HEAD)"
	read -r digest _ < <(sha256sum -- "${package}")
	printf 'version\ttag\tcommit\tfilename\tbytes\tsha256\n' >release/package-manifest.tsv
	printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
		"${LIBMPQ_PYTHON_VERSION}" "${tag}" "${commit}" "${package##*/}" \
		"$(stat -c '%s' -- "${package}")" "${digest}" >>release/package-manifest.tsv
)

# Build and test native shared library on the selected native macOS runner.
build_python_macos_native() (
	set -euxo pipefail
	test "$(uname -m)" = "${LIBMPQ_PYTHON_ARCHITECTURE}"
	python -c "import platform; assert platform.machine() == '${LIBMPQ_PYTHON_ARCHITECTURE}'"
	CC="$(xcrun --sdk macosx --find clang)"
	SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"

	# Match the native SDK: use xz headers, not Homebrew library paths.
	CPPFLAGS="-I$(brew --prefix xz)/include ${CPPFLAGS:-}"
	export CC SDKROOT CPPFLAGS
	"${CC}" --version
	xcrun --sdk macosx --show-sdk-path
	sh autogen.sh
	./configure --prefix="${RUNNER_TEMP}/python-native" --enable-shared --disable-static
	/usr/bin/make -j"$(sysctl -n hw.ncpu)" V=1
	if [[ "${LIBMPQ_RUN_REGRESSIONS:-true}" == true ]]; then
		/usr/bin/make check
	fi
	/usr/bin/make install
	library="${RUNNER_TEMP}/python-native/lib/libmpq.dylib"
	file "${library}"
	test "$(lipo -archs "${library}")" = "${LIBMPQ_PYTHON_ARCHITECTURE}"
	minimum="$(otool -l "${library}" | awk '
  $1 == "cmd" { command = $2 }
  command == "LC_BUILD_VERSION" && $1 == "minos" { print $2 }
  command == "LC_VERSION_MIN_MACOSX" && $1 == "version" { print $2 }
')"
	test "${minimum}" = "${MACOSX_DEPLOYMENT_TARGET}"
	otool -L "${library}"
	otool -L "${library}" | grep -Eq '/usr/lib/liblzma[^/[:space:]]*\.dylib[[:space:]]'

	# Remove the installed prefix from the wheel's own dylib ID.
	install_name_tool -id @rpath/libmpq.dylib "${library}"
	codesign --force --sign - "${library}"
	codesign --verify --strict "${library}"
	echo "LIBMPQ_LIBRARY=${library}" >>"${GITHUB_ENV}"
	echo "LIBMPQ_WHEEL_PLATFORM=macosx_${minimum//./_}_${LIBMPQ_PYTHON_ARCHITECTURE}" >>"${GITHUB_ENV}"
)

case "${1:-}" in
metadata)
	shift
	build_python_metadata "$@"
	;;
package)
	shift
	build_python_package "$@"
	;;
macos-native)
	shift
	build_python_macos_native "$@"
	;;
*)
	printf 'Unsupported operation: %s\n' "${1:-}" >&2
	exit 2
	;;
esac
