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

# Package validation receives platform settings through named environment variables.
set -euo pipefail

# BFD handles DMD's archive format where readelf's archive reader does not.
# Inspect every member, while using ELF headers for libraries and executables.
validate_architecture() {
	local machines machine expected
	if [[ "${LIBMPQ_D_OS}" == windows ]]; then

		# Keep the SDK's dumpbin machine parsing, including import-library
		# headers. Every COFF member must match the requested architecture.
		machines="$(MSYS2_ARG_CONV_EXCL='*' MSYS_NO_PATHCONV=1 \
			dumpbin.exe /nologo /headers "$(cygpath -aw "$1")" | tr -d '\r' |
			sed -nE \
				-e 's/^[[:space:]]*([[:xdigit:]]+)[[:space:]]+machine[[:space:]]+\([^)]*\).*/\1/p' \
				-e 's/^[[:space:]]*Machine[[:space:]]*:[[:space:]]*([[:xdigit:]]+).*/\1/p')"
		test -n "${machines}" || {
			echo "No PE/COFF machine headers found in $1" >&2
			exit 1
		}
		while IFS= read -r machine; do
			[[ "${machine^^}" == "${LIBMPQ_D_PE_MACHINE:?PE machine is required}" ]] || {
				echo "Unexpected PE/COFF machine in $1: ${machine}; expected ${LIBMPQ_D_PE_MACHINE}" >&2
				exit 1
			}
		done <<<"${machines}"
		return
	fi
	if [[ "${LIBMPQ_D_OS}" == macos ]]; then
		test "$(lipo -archs "$1")" = "${LIBMPQ_D_ARCHITECTURE}" || {
			echo "Unexpected or universal Mach-O architecture in $1" >&2
			exit 1
		}

		# otool prints each archive member's Mach header, including mixed members.
		machines="$(otool -hv "$1" | awk '$1 ~ /^MH_/ { print $2 }')"
		expected=X86_64
		[[ "${LIBMPQ_D_ARCHITECTURE}" != arm64 ]] || expected=ARM64
		test -n "${machines}"
		while IFS= read -r machine; do
			[[ "${machine}" == "${expected}" ]] || {
				echo "Unexpected Mach-O member in $1: ${machine}" >&2
				exit 1
			}
		done <<<"${machines}"
		return
	fi
	expected="${LIBMPQ_D_ELF_MACHINE:?ELF machine is required}"
	case "$1" in
	*.a)
		machines="$(LC_ALL=C objdump -f "$1" | sed -n 's/^architecture: \([^,]*\),.*/\1/p')"
		case "${LIBMPQ_D_ARCHITECTURE}" in
		x86_64) expected='i386:x86-64' ;;
		aarch64) expected='aarch64' ;;
		esac
		;;
	*)
		machines="$(LC_ALL=C readelf -h "$1" | sed -n 's/^[[:space:]]*Machine:[[:space:]]*//p')"
		;;
	esac
	test -n "${machines}"
	while IFS= read -r machine; do
		if [[ "${machine}" != "${expected}" ]]; then
			echo "Unexpected ELF architecture in $1: ${machine}; expected ${expected}" >&2
			exit 1
		fi
	done <<<"${machines}"
}

validate_macos_paths() {
	local paths
	paths="$(otool -L "$1" | sed '1d')"
	paths+="$(otool -l "$1" | awk '
		$1 == "cmd" { command = $2 }
		command == "LC_RPATH" && $1 == "path" { print $2 }
	')"
	if grep -Eq '(/opt/homebrew/|/usr/local/|/opt/local/|/Users/|/private/|/tmp/|/var/folders/)' <<<"${paths}"; then
		echo "Mach-O runtime path leaks a build or package-manager location in $1" >&2
		exit 1
	fi
}

# The path-normalization expression intentionally escapes a backslash.
# shellcheck disable=SC1003
test_d_package_consumer() {
	: "${LIBMPQ_D_OS:?D package OS is required}"
	: "${LIBMPQ_D_ARCHITECTURE:?D package architecture is required}"
	: "${LIBMPQ_D_DUB_COMPILER:?DUB compiler is required}"
	: "${LIBMPQ_D_VERSION:?D version is required}"
	archive_name="${1:?archive name is required}"
	packaged_d_library="${2:?packaged library is required}"
	soname="${3:-}"
	dylib_id="${4:-}"
	package_name="libmpq-d-${LIBMPQ_D_VERSION}"
	dub_options=()
	dub_arch="${LIBMPQ_D_ARCHITECTURE}"
	if [[ "${LIBMPQ_D_OS}" == windows ]]; then
		archive_path="$(cygpath -aw "release/${archive_name}")"
		dub_arch=x86_64
		dub_options=(--arch=x86_64)
		if [[ "${LIBMPQ_D_ARCHITECTURE}" == arm64 ]]; then
			dub_arch=aarch64
			dub_options=(--arch=aarch64-windows-msvc)
		fi
	elif [[ "${LIBMPQ_D_ARCHITECTURE}" == arm64 ]]; then
		dub_arch=aarch64
	fi
	# Prove that a consumer selects the precompiled D archive and the bundled
	# native library without source-tree linker paths.
	extracted="$(mktemp -d)"
	if [[ "${LIBMPQ_D_OS}" == macos ]]; then
		extracted="$(cd "${extracted}" && pwd -P)"
	fi
	if [[ "${LIBMPQ_D_OS}" == windows ]]; then
		MSYS2_ARG_CONV_EXCL='*' MSYS_NO_PATHCONV=1 \
			7z.exe x "${archive_path}" "-o$(cygpath -aw "${extracted}")"
	else
		tar -xzf "release/${archive_name}" -C "${extracted}"
	fi
	consumer="${extracted}/consumer"
	mkdir -p "${consumer}/source"
	cat >"${consumer}/dub.sdl" <<EOF
name "libmpq-consumer"
targetType "executable"
dependency "libmpq" path="../${package_name}"
EOF
	cat >"${consumer}/source/app.d" <<'EOF'
import libmpq.mpq;
import std.stdio : writeln;

void main() { writeln(Mpq.version_()); }
EOF
	consumer_dub_home="$(mktemp -d)"
	trap 'rm -rf "${extracted}" "${consumer_dub_home}"' EXIT
	consumer_root="${consumer}"
	consumer_dub_path="${consumer_dub_home}"
	if [[ "${LIBMPQ_D_OS}" == windows ]]; then
		consumer_root="$(cygpath -am "${consumer}")"
		consumer_dub_path="$(cygpath -am "${consumer_dub_home}")"
		DUB_HOME="${consumer_dub_path}" \
			dub describe --root="${consumer_root}" "${dub_options[@]}" --compiler="${LIBMPQ_D_DUB_COMPILER}" |
			jq -e --arg compiler "${LIBMPQ_D_COMPILER_NAME}" --arg arch "${dub_arch}" \
				'(.platform | index("windows")) != null and (.architecture - ["arm_hardfloat"]) == [$arch] and .compiler == $compiler'
	fi
	describe="$(DUB_HOME="${consumer_dub_path}" \
		dub describe --root="${consumer_root}" --compiler="${LIBMPQ_D_DUB_COMPILER}" \
		${dub_options[@]+"${dub_options[@]}"} \
		--data=source-files,linker-files --data-list)"
	if [[ "${LIBMPQ_D_OS}" == windows ]]; then
		describe="$(tr '\\' '/' <<<"${describe}")"
		grep -F 'lib/libmpq.lib' <<<"${describe}"
	fi
	grep -F "${packaged_d_library}" <<<"${describe}"
	if grep -F 'source/libmpq/mpq.d' <<<"${describe}"; then
		echo 'The binary package unexpectedly compiles D source.' >&2
		exit 1
	fi
	if [[ "${LIBMPQ_D_OS}" == linux ]]; then
		DUB_HOME="${consumer_dub_home}" \
			LD_LIBRARY_PATH="${extracted}/${package_name}/lib" \
			dub build --root="${consumer}" --compiler="${LIBMPQ_D_DUB_COMPILER}"
		consumer_binary="${consumer}/libmpq-consumer"
		test -x "${consumer_binary}"
		validate_architecture "${consumer_binary}"
		test "$(LD_LIBRARY_PATH="${extracted}/${package_name}/lib" "${consumer_binary}")" = "${LIBMPQ_D_VERSION}"
		LD_LIBRARY_PATH="${extracted}/${package_name}/lib" ldd "${consumer_binary}" |
			grep -F "${extracted}/${package_name}/lib/${soname}"
	elif [[ "${LIBMPQ_D_OS}" == macos ]]; then
		# Only the extracted package may satisfy the libmpq runtime dependency.
		unset LIBRARY_PATH LD_LIBRARY_PATH DYLD_LIBRARY_PATH DYLD_FALLBACK_LIBRARY_PATH
		DUB_HOME="${consumer_dub_home}" \
			dub build --root="${consumer}" --compiler="${LIBMPQ_D_DUB_COMPILER}"
		consumer_binary="${consumer}/libmpq-consumer"
		validate_architecture "${consumer_binary}"
		otool -L "${consumer_binary}" | grep -F "${dylib_id}"
		validate_macos_paths "${consumer_binary}"

		# arch sets these variables in the child, after macOS SIP handling of
		# system launchers. Trace loading to prove the extracted dylib was used.
		test "$(/usr/bin/arch -"${LIBMPQ_D_ARCHITECTURE}" \
			-e "DYLD_LIBRARY_PATH=${extracted}/${package_name}/lib" \
			-e DYLD_PRINT_LIBRARIES=1 "${consumer_binary}" \
			2>"${consumer}/loaded-libraries")" = "${LIBMPQ_D_VERSION}"
		grep -F "${extracted}/${package_name}/lib/libmpq" "${consumer}/loaded-libraries"
	else
		# Do not let the build helper's SDK import-library path satisfy this link.
		export LIB="${LIBMPQ_D_SYSTEM_LIB:?Original MSVC LIB is required}"
		DUB_HOME="${consumer_dub_path}" \
			dub build --root="${consumer_root}" "${dub_options[@]}" --compiler="${LIBMPQ_D_DUB_COMPILER}"
		consumer_binary="${consumer}/libmpq-consumer.exe"
		validate_architecture "${consumer_binary}"
		system_root="$(cygpath -au "${SystemRoot:-${SYSTEMROOT:?SystemRoot is required}}")"
		version="$(cd "${consumer}" &&
			PATH="${extracted}/${package_name}/bin:${system_root}/System32:${system_root}" \
				./libmpq-consumer.exe)"
		test "${version%$'\r'}" = "${LIBMPQ_D_VERSION}"
	fi
}

test_d_source() (
	local source_root="${1:?extracted source path is required}"
	local project_root consumer source_dub_home
	source_dub_home="$(mktemp -d)"
	project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
	trap 'rm -rf -- "${source_dub_home}"' EXIT

	DUB_HOME="${source_dub_home}" dub describe --root="${source_root}" --compiler=dmd
	if [[ "${LIBMPQ_RUN_REGRESSIONS:-true}" == false ]]; then
		DUB_HOME="${source_dub_home}" \
			DFLAGS="-L-L${project_root}/src/.libs ${DFLAGS:-}" \
			LIBRARY_PATH="${project_root}/src/.libs" \
			dub build --root="${source_root}" --config=library --compiler=dmd
		consumer="$(mktemp -d)"
		trap 'rm -rf -- "${source_dub_home}" "${consumer}"' EXIT
		mkdir -p "${consumer}/source"
		printf 'name "libmpq-source-consumer"\ntargetType "executable"\ndependency "libmpq" path="%s"\n' \
			"${source_root}" >"${consumer}/dub.sdl"
		cat >"${consumer}/source/app.d" <<'EOF'
import libmpq.mpq;
import std.stdio : writeln;
void main() { writeln(Mpq.version_()); }
EOF
		test "$(DUB_HOME="${source_dub_home}" \
			LIBRARY_PATH="${project_root}/src/.libs" \
			LD_LIBRARY_PATH="${project_root}/src/.libs" \
			dub run --quiet --root="${consumer}" --compiler=dmd)" = "${LIBMPQ_D_VERSION}"
		return
	fi
	DUB_HOME="${source_dub_home}" \
		DFLAGS="-L-L${project_root}/src/.libs ${DFLAGS:-}" \
		LIBRARY_PATH="${project_root}/src/.libs" \
		LD_LIBRARY_PATH="${project_root}/src/.libs" \
		dub run --root="${source_root}" --config=tests --compiler=dmd
)

# Every validation path is callable without sourcing this script.
case "${1:-}" in
architecture)
	if [[ "$#" -ne 2 ]]; then
		echo 'Usage: test-d.sh architecture PATH' >&2
		exit 2
	fi
	validate_architecture "${2}"
	;;
macos-paths)
	if [[ "$#" -ne 2 ]]; then
		echo 'Usage: test-d.sh macos-paths PATH' >&2
		exit 2
	fi
	validate_macos_paths "${2}"
	;;
binary)
	if [[ "$#" -ne 5 ]]; then
		echo 'Usage: test-d.sh binary ARCHIVE PACKAGED_LIBRARY SONAME DYLIB_ID' >&2
		exit 2
	fi
	test_d_package_consumer "${@:2}"
	;;
source)
	if [[ "$#" -ne 2 ]]; then
		echo 'Usage: test-d.sh source EXTRACTED_ROOT' >&2
		exit 2
	fi
	test_d_source "${2}"
	;;
native-linux)
	if [[ "$#" -ne 1 ]]; then
		echo 'Usage: test-d.sh native-linux' >&2
		exit 2
	fi
	: "${LIBMPQ_D_DUB_COMPILER:?DUB compiler is required}"
	dub run --config=tests --compiler="${LIBMPQ_D_DUB_COMPILER}"
	;;
*)
	printf 'Usage: test-d.sh {architecture|macos-paths|binary|source|native-linux}\n' >&2
	exit 2
	;;
esac
