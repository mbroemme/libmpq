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

# Moved platform operations retain their existing shell idioms and isolated scopes.
set -euo pipefail

readonly branding_assets=(
	LICENSE
	README.md
	libmpq-logo-dark.png
	libmpq-logo-dark.webp
	libmpq-logo.png
	libmpq-logo.webp
)

# Return the exact project version for the C source package job.
build_c_validate_tag() {
	local tag version autoconf_version cmake_version
	tag="${GITHUB_REF_NAME:-}"
	if [[ ! "${tag}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ || "${GITHUB_REF:-}" != "refs/tags/${tag}" ]]; then
		echo 'C source packaging requires an exact vX.Y.Z tag' >&2
		return 1
	fi
	version="${tag#v}"
	autoconf_version="$(sed -nE 's/^AC_INIT\(\[libmpq\],[[:space:]]*\[([^]]+)\].*/\1/p' configure.ac)"
	cmake_version="$(sed -nE 's/^project\(libmpq VERSION ([0-9.]+) LANGUAGES C\).*/\1/p' CMakeLists.txt)"
	if [[ "${version}" != "${autoconf_version}" ]] || [[ "${version}" != "${cmake_version}" ]]; then
		echo 'C source package tag differs from project versions' >&2
		return 1
	fi
	printf 'version=%s\n' "${version}" >>"${GITHUB_OUTPUT:?GITHUB_OUTPUT is required}"
}

# Build configure-ready source archives and validate an extracted production build.
build_c_source() (
	set -euxo pipefail
	sh autogen.sh
	./configure --prefix=/usr
	make dist-gzip
	make dist-bzip2
	mkdir -p dist
	mv "libmpq-${RELEASE_VERSION}.tar.gz" "libmpq-${RELEASE_VERSION}.tar.bz2" dist/
	for archive in dist/*.tar.*; do
		listing="$(tar -tf "${archive}")"
		grep -Fx "libmpq-${RELEASE_VERSION}/CMakeLists.txt" <<<"${listing}"
		grep -Fx "libmpq-${RELEASE_VERSION}/configure" <<<"${listing}"
		for asset in Makefile.am Makefile.in "${branding_assets[@]}"; do
			grep -Fx "libmpq-${RELEASE_VERSION}/branding/${asset}" <<<"${listing}"
		done
	done
	temporary="$(mktemp -d)"
	trap 'rm -rf "${temporary}"' EXIT
	tar -xzf "dist/libmpq-${RELEASE_VERSION}.tar.gz" -C "${temporary}"
	cd "${temporary}/libmpq-${RELEASE_VERSION}"
	./configure --prefix="${temporary}/install"
	make -j2
)

# Adjust branding paths in the staged SDK README.
build_c_stage_branding() {
	local stage="$1"

	sed \
		-e 's|srcset="branding/|srcset="share/doc/libmpq/branding/|g' \
		-e 's|src="branding/|src="share/doc/libmpq/branding/|g' \
		-e 's|](branding/|](share/doc/libmpq/branding/|g' \
		"${stage}/README.md" >"${stage}/README.md.branding"
	mv "${stage}/README.md.branding" "${stage}/README.md"
}

# Assemble an installed Linux C SDK
# Literal pkg-config paths and trap cleanup belong to this Linux package operation.
# shellcheck disable=SC2016,SC2155,SC2329
build_c_linux() (
	set -euo pipefail

	: "${LIBMPQ_NATIVE_LIBC:?LIBMPQ_NATIVE_LIBC is required}"
	: "${LIBMPQ_NATIVE_ARCHITECTURE:?LIBMPQ_NATIVE_ARCHITECTURE is required}"
	: "${LIBMPQ_NATIVE_VERSION:?LIBMPQ_NATIVE_VERSION is required}"
	: "${LIBMPQ_NATIVE_BUILD_ENVIRONMENT:?LIBMPQ_NATIVE_BUILD_ENVIRONMENT is required}"

	readonly project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
	readonly package_name="libmpq-${LIBMPQ_NATIVE_VERSION}-linux-${LIBMPQ_NATIVE_LIBC}-${LIBMPQ_NATIVE_ARCHITECTURE}"
	readonly archive_name="${package_name}.tar.gz"
	readonly package_dir="${project_root}/release/${package_name}"
	readonly archive_path="${project_root}/release/${archive_name}"
	readonly temporary="$(mktemp -d -t libmpq-native-package.XXXXXX)"
	readonly install_root="${temporary}/install"
	readonly installed_usr="${install_root}/usr"

	cleanup() {
		rm -rf "${temporary}"
	}
	trap cleanup EXIT

	glibc_requirement() {
		local requirement

		requirement="$(readelf --version-info "$1" |
			grep -o 'GLIBC_[0-9][0-9.]*' | sort -Vu | tail -n 1 || true)"
		printf '%s\n' "${requirement:-none}"
	}

	musl_build_version() {
		local version

		version="$(ldd --version 2>&1 |
			sed -n 's/.*Version \([0-9][0-9.]*\).*/\1/p' | head -n 1)"
		if [[ -z "${version}" ]]; then
			printf 'Unable to determine the musl build version from ldd --version.\n' >&2
			exit 1
		fi
		printf '%s\n' "${version}"
	}

	case "${LIBMPQ_NATIVE_LIBC}" in
	glibc)
		: "${LIBMPQ_NATIVE_GLIBC_BASELINE:?LIBMPQ_NATIVE_GLIBC_BASELINE is required for glibc packages}"
		;;
	musl)
		: "${LIBMPQ_NATIVE_MUSL_BASELINE:?LIBMPQ_NATIVE_MUSL_BASELINE is required for musl packages}"
		;;
	*)
		printf 'Unsupported libc: %s\n' "${LIBMPQ_NATIVE_LIBC}" >&2
		exit 1
		;;
	esac

	case "${LIBMPQ_NATIVE_ARCHITECTURE}" in
	x86_64 | aarch64) ;;
	*)
		printf 'Unsupported Linux architecture: %s\n' "${LIBMPQ_NATIVE_ARCHITECTURE}" >&2
		exit 1
		;;
	esac

	if [[ "$(uname -m)" != "${LIBMPQ_NATIVE_ARCHITECTURE}" ]]; then
		printf 'Native package architecture mismatch: requested %s, host is %s\n' \
			"${LIBMPQ_NATIVE_ARCHITECTURE}" "$(uname -m)" >&2
		exit 1
	fi

	cd "${project_root}"
	rm -rf "${package_dir}"
	mkdir -p "${package_dir}" "${installed_usr}"

	make DESTDIR="${install_root}" install

	for directory in bin include lib share; do
		if [[ -e "${installed_usr}/${directory}" ]]; then
			cp -a "${installed_usr}/${directory}" "${package_dir}/"
		fi
	done
	cp README.md DEVELOPER.md RELEASING.md MPQ.md COPYING COPYING.LESSER "${package_dir}/"
	build_c_stage_branding "${package_dir}"

	readonly package_config="${package_dir}/bin/libmpq-config"
	if [[ ! -f "${package_config}" ]]; then
		printf 'Native package is missing libmpq-config.\n' >&2
		exit 1
	fi
	sed \
		-e 's|^      includes=.*|      includes="-I${prefix}/include"|' \
		-e 's|^      libdirs=.*|      libdirs="-L${exec_prefix}/lib"|' \
		"${package_config}" >"${package_config}.new"
	chmod +x "${package_config}.new"
	mv "${package_config}.new" "${package_config}"

	find "${package_dir}" -type f -name '*.la' -delete
	if find "${package_dir}" \( -type f \( -name '*.a' -o -name '*.la' -o \
		-name '*.o' -o -name '*.lo' \) -o -type d \( -name .libs -o -name .deps \) \) \
		-print -quit | grep -q .; then
		printf 'Native package contains a static, libtool, or build artifact.\n' >&2
		exit 1
	fi

	mapfile -t shared_libraries < <(
		find "${package_dir}/lib" -maxdepth 1 -type f -name 'libmpq.so.*' -print | sort
	)
	if ((${#shared_libraries[@]} != 1)); then
		printf 'Expected exactly one concrete libmpq shared library.\n' >&2
		exit 1
	fi

	readonly shared_library="${shared_libraries[0]}"
	readonly library_dir="$(dirname -- "${shared_library}")"
	readonly soname="$(readelf -d "${shared_library}" |
		sed -n 's/.*SONAME.*\[\(.*\)\].*/\1/p')"
	if [[ "${soname}" != libmpq.so.4 ]] || [[ ! -e "${library_dir}/${soname}" ]] ||
		[[ ! -e "${library_dir}/libmpq.so" ]]; then
		printf 'Native package shared library has no usable libmpq.so.4 SONAME set.\n' >&2
		exit 1
	fi

	readonly package_pc="${library_dir}/pkgconfig/libmpq.pc"
	if [[ ! -f "${package_pc}" ]]; then
		printf 'Native package is missing libmpq.pc.\n' >&2
		exit 1
	fi
	{
		printf '%s\n' 'prefix=${pcfiledir}/../..'
		printf '%s\n' 'exec_prefix=${prefix}'
		printf '%s\n' 'libdir=${prefix}/lib'
		printf '%s\n\n' 'includedir=${prefix}/include'
		sed -n '/^Name:/,$p' "${package_pc}"
	} >"${package_pc}.new"
	mv "${package_pc}.new" "${package_pc}"

	{
		printf 'libmpq_version=%s\n' "${LIBMPQ_NATIVE_VERSION}"
		printf 'architecture=%s\n' "${LIBMPQ_NATIVE_ARCHITECTURE}"
		printf 'os=linux\n'
		printf 'libc=%s\n' "${LIBMPQ_NATIVE_LIBC}"
		if [[ "${LIBMPQ_NATIVE_LIBC}" == glibc ]]; then
			printf 'glibc_baseline=%s\n' "${LIBMPQ_NATIVE_GLIBC_BASELINE}"
			printf 'glibc_max_required_symbol=%s\n' "$(glibc_requirement "${shared_library}")"
		else
			printf 'musl_baseline=%s\n' "${LIBMPQ_NATIVE_MUSL_BASELINE}"
			printf 'libc_build_version=%s\n' "$(musl_build_version)"
		fi
		printf 'build_environment=%s\n' "${LIBMPQ_NATIVE_BUILD_ENVIRONMENT}"
		printf 'soname=%s\n' "${soname}"
	} >"${package_dir}/BUILDINFO"

	tar -czf "${archive_path}" -C "${project_root}/release" "${package_name}"
)

# Assemble an installed macOS C SDK
# Literal pkg-config paths and trap cleanup belong to this macOS package operation.
# shellcheck disable=SC2016,SC2155,SC2329
build_c_macos() (
	set -euo pipefail

	: "${LIBMPQ_NATIVE_ARCHITECTURE:?LIBMPQ_NATIVE_ARCHITECTURE is required}"
	: "${LIBMPQ_NATIVE_BUILD_ENVIRONMENT:?LIBMPQ_NATIVE_BUILD_ENVIRONMENT is required}"
	: "${LIBMPQ_NATIVE_VERSION:?LIBMPQ_NATIVE_VERSION is required}"
	: "${MACOSX_DEPLOYMENT_TARGET:?MACOSX_DEPLOYMENT_TARGET is required}"

	readonly project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
	readonly package_name="libmpq-${LIBMPQ_NATIVE_VERSION}-macos-${LIBMPQ_NATIVE_ARCHITECTURE}"
	readonly archive_name="${package_name}.tar.gz"
	readonly package_dir="${project_root}/release/${package_name}"
	readonly archive_path="${project_root}/release/${archive_name}"
	readonly temporary="$(mktemp -d -t libmpq-macos-package.XXXXXX)"
	readonly install_root="${temporary}/install"
	readonly installed_usr="${install_root}/usr"

	cleanup() {
		rm -rf "${temporary}"
	}
	trap cleanup EXIT

	case "${LIBMPQ_NATIVE_ARCHITECTURE}" in
	arm64 | x86_64) ;;
	*)
		printf 'Unsupported macOS architecture: %s\n' \
			"${LIBMPQ_NATIVE_ARCHITECTURE}" >&2
		exit 1
		;;
	esac

	if [[ "$(uname -s)" != Darwin ]]; then
		printf 'macOS package builds require Darwin.\n' >&2
		exit 1
	fi
	if [[ "$(uname -m)" != "${LIBMPQ_NATIVE_ARCHITECTURE}" ]]; then
		printf 'Native package architecture mismatch: expected %s, found %s\n' \
			"${LIBMPQ_NATIVE_ARCHITECTURE}" "$(uname -m)" >&2
		exit 1
	fi

	cd "${project_root}"
	rm -rf "${package_dir}"
	mkdir -p "${package_dir}" "${installed_usr}"

	/usr/bin/make DESTDIR="${install_root}" install

	for directory in bin include lib share; do
		if [[ -e "${installed_usr}/${directory}" ]]; then
			cp -a "${installed_usr}/${directory}" "${package_dir}/"
		fi
	done
	cp README.md DEVELOPER.md RELEASING.md MPQ.md COPYING COPYING.LESSER "${package_dir}/"
	build_c_stage_branding "${package_dir}"

	readonly package_config="${package_dir}/bin/libmpq-config"
	if [[ ! -f "${package_config}" ]]; then
		printf 'macOS package is missing libmpq-config.\n' >&2
		exit 1
	fi
	sed \
		-e 's|^      includes=.*|      includes="-I${prefix}/include"|' \
		-e 's|^      libdirs=.*|      libdirs="-L${exec_prefix}/lib"|' \
		"${package_config}" >"${package_config}.new"
	chmod +x "${package_config}.new"
	mv "${package_config}.new" "${package_config}"

	find "${package_dir}" -type f -name '*.la' -delete
	if find "${package_dir}" \( -type f \( -name '*.a' -o -name '*.la' -o \
		-name '*.o' -o -name '*.lo' \) -o -type d \( -name .libs -o -name .deps \) \) \
		-print -quit | grep -q .; then
		printf 'macOS package contains a static, libtool, or build artifact.\n' >&2
		exit 1
	fi

	shopt -s nullglob
	shared_libraries=()
	for shared_library in "${package_dir}/lib"/libmpq.*.dylib; do
		if [[ -f "${shared_library}" && ! -L "${shared_library}" ]]; then
			shared_libraries+=("${shared_library}")
		fi
	done
	shopt -u nullglob
	if ((${#shared_libraries[@]} != 1)); then
		printf 'Expected exactly one concrete libmpq dylib.\n' >&2
		exit 1
	fi

	readonly shared_library="${shared_libraries[0]}"
	readonly library_dir="$(dirname -- "${shared_library}")"
	readonly dylib_name="$(basename -- "${shared_library}")"
	install_name_tool -id "@rpath/${dylib_name}" "${shared_library}"
	codesign --force --sign - "${shared_library}"
	codesign --verify --strict "${shared_library}"

	readonly package_pc="${library_dir}/pkgconfig/libmpq.pc"
	if [[ ! -f "${package_pc}" ]]; then
		printf 'macOS package is missing libmpq.pc.\n' >&2
		exit 1
	fi
	{
		printf '%s\n' 'prefix=${pcfiledir}/../..'
		printf '%s\n' 'exec_prefix=${prefix}'
		printf '%s\n' 'libdir=${prefix}/lib'
		printf '%s\n\n' 'includedir=${prefix}/include'
		sed -n '/^Name:/,$p' "${package_pc}"
	} >"${package_pc}.new"
	mv "${package_pc}.new" "${package_pc}"

	if otool -L "${shared_library}" | sed '1d' | grep -Eq \
		'(/opt/homebrew/|/usr/local/|/opt/local/|/Users/|/private/|/tmp/|/var/folders/)'; then
		printf 'macOS package dylib has a non-relocatable dependency path.\n' >&2
		exit 1
	fi

	{
		printf 'libmpq_version=%s\n' "${LIBMPQ_NATIVE_VERSION}"
		printf 'architecture=%s\n' "${LIBMPQ_NATIVE_ARCHITECTURE}"
		printf 'os=macos\n'
		printf 'macos_deployment_target=%s\n' "${MACOSX_DEPLOYMENT_TARGET}"
		printf 'build_environment=%s\n' "${LIBMPQ_NATIVE_BUILD_ENVIRONMENT}"
		printf 'dylib_id=@rpath/%s\n' "${dylib_name}"
	} >"${package_dir}/BUILDINFO"

	tar -czf "${archive_path}" -C "${project_root}/release" "${package_name}"
)

# Prepare or archive an installed Windows C SDK
build_c_windows() (
	set -euo pipefail
	export LC_ALL=C
	shopt -s nullglob nocaseglob

	fail() {
		printf '%s\n' "$*" >&2
		exit 1
	}

	unix_path() {
		if command -v cygpath >/dev/null; then
			cygpath -au "$1"
		else
			realpath -m -- "$1"
		fi
	}

	native_path() {
		if command -v cygpath >/dev/null; then
			cygpath -aw "$1"
		else
			printf '%s\n' "$1"
		fi
	}

	# Index actual filenames without assuming Windows filesystem case sensitivity.
	index_dlls() {
		local -n index="$1"
		local path base
		index=()
		[[ -d "$2" ]] || fail "Missing DLL directory: $2"
		for path in "$2"/*.dll; do
			[[ -f "${path}" ]] || continue
			base="${path##*/}"

			# This assignment updates the caller's associative array through a nameref.
			# shellcheck disable=SC2034
			index["${base,,}"]="${path}"
		done
	}

	validate_architecture() {
		local output machine
		if [[ "${toolchain}" == msvc ]]; then
			output="$(MSYS2_ARG_CONV_EXCL='*' MSYS_NO_PATHCONV=1 \
				dumpbin.exe /nologo /headers "$(native_path "$1")")" || fail "Cannot inspect $1"
			machine="$(printf '%s\n' "${output}" | tr -d '\r' |
				sed -nE 's/^[[:space:]]*([[:xdigit:]]+)[[:space:]]+machine[[:space:]]+\([^)]*\).*/\1/p')"
		else
			output="$(objdump -f "$1")" || fail "Cannot inspect $1"
			machine="$(printf '%s\n' "${output}" | tr -d '\r' |
				sed -nE 's/^.*file format[[:space:]]+([^[:space:]]+)[[:space:]]*$/\1/p')"
			case "${machine}" in
			pei-x86-64 | coff-x86-64) machine=8664 ;;
			coff-arm64) machine=AA64 ;;
			esac
		fi
		[[ "${machine^^}" == "${expected_machine}" ]] ||
			fail "PE architecture mismatch for $1: expected ${architecture} (${expected_machine}), found ${machine:-unknown}"
	}

	imports() {
		local output names
		if [[ "${toolchain}" == msvc ]]; then
			# Pass native paths and preserve dumpbin's slash options in MSYS/Git Bash.
			output="$(MSYS2_ARG_CONV_EXCL='*' MSYS_NO_PATHCONV=1 \
				dumpbin.exe /nologo /dependents "$(native_path "$1")")" || fail "Cannot inspect $1"
			names="$(printf '%s\n' "${output}" | tr -d '\r' |
				sed -nE 's/^[[:space:]]+([^[:space:]]+\.[dD][lL][lL])[[:space:]]*$/\1/p')"
		else
			output="$(objdump -p "$1")" || fail "Cannot inspect $1"
			names="$(printf '%s\n' "${output}" | tr -d '\r' |
				sed -nE 's/^[[:space:]]*DLL Name:[[:space:]]*([^[:space:]]+\.[dD][lL][lL])[[:space:]]*$/\1/p')"
		fi
		[[ -n "${names}" ]] || fail "No PE imports found in $1"
		printf '%s\n' "${names,,}" | sort -u
	}

	copy_license() {
		local path="$1" base="${1##*/}" owner='' listing relative text target count=0
		if [[ "${toolchain}" == msvc ]]; then
			relative="${runtime##*/}/bin/${base}"
			for listing in "${runtime}/../vcpkg/info/"*.list; do
				text="$(tr -d '\r' <"${listing}")"
				if grep -Fqx -- "${relative,,}" <<<"${text,,}"; then
					owner="${listing##*/}"
					owner="${owner%%_*}"
					count=$((count + 1))
				fi
			done
			[[ "${count}" == 1 ]] || fail "Cannot identify vcpkg license owner for ${path}"
			[[ -f "${runtime}/share/${owner}/copyright" ]] || fail "Missing license for ${owner}"
			mkdir -p "${stage}/licenses/${owner}"
			cp "${runtime}/share/${owner}/copyright" "${stage}/licenses/${owner}/"
		else
			owner="$(pacman -Qqo "${path}")"
			[[ -n "${owner}" && "${owner}" != *$'\n'* ]] || fail "Invalid package owner for ${path}"
			listing="$(pacman -Qlq "${owner}")"
			while IFS= read -r path; do
				path="${path%$'\r'}"
				[[ "${path}" == */share/licenses/* && "${path}" != */ ]] || continue
				relative="${path#*/share/licenses/}"
				target="${stage}/licenses/${owner}/${relative}"
				mkdir -p "${target%/*}"
				cp "${path}" "${target}"
				count=$((count + 1))
			done <<<"${listing}"
			((count > 0)) || fail "No installed license files for ${owner} (${base})"
		fi
	}

	# The validation pass deliberately has no toolchain/PATH lookup. System DLLs
	# are those actually installed in System32, plus Windows API-set contracts.
	dependency_closure() {
		local copy="$1" path name dependency listing position=0
		local -A staged=() available=() system_dlls=() visited=()
		local -a pending=()
		index_dlls staged "${stage}/bin"
		index_dlls system_dlls "${system}"
		if [[ "${copy}" == yes ]]; then index_dlls available "${runtime}/bin"; fi
		pending=("${staged[@]}")
		while ((position < ${#pending[@]})); do
			path="${pending[position]}"
			position=$((position + 1))
			name="${path##*/}"
			name="${name,,}"
			[[ -z "${visited[${name}]:-}" ]] || continue
			visited["${name}"]=1
			validate_architecture "${path}"
			listing="$(imports "${path}")"
			while IFS= read -r dependency; do
				if [[ "${dependency}" == api-ms-* || "${dependency}" == ext-ms-* ||
					-n "${system_dlls[${dependency}]:-}" ]]; then continue; fi
				if [[ -z "${staged[${dependency}]:-}" ]]; then
					[[ -n "${available[${dependency}]:-}" ]] || fail "Missing dependency ${dependency} required by ${path}"
					name="${available[${dependency}]##*/}"
					cp "${available[${dependency}]}" "${stage}/bin/${name}"
					copy_license "${available[${dependency}]}"
					staged["${dependency}"]="${stage}/bin/${name}"
				fi
				pending+=("${staged[${dependency}]}")
			done <<<"${listing}"
		done
	}

	mode="${1:-}"
	[[ $# -gt 0 ]] && shift
	toolchain='' architecture='' stage='' runtime='' output='' version='' source="${PWD}"
	while (($#)); do
		[[ $# -ge 2 ]] || fail "Missing option value: $1"
		case "$1" in
		--toolchain) toolchain="$2" ;;
		--architecture) architecture="$2" ;;
		--stage) stage="$(unix_path "$2")" ;;
		--runtime) runtime="$(unix_path "$2")" ;;
		--source) source="$(unix_path "$2")" ;;
		--output) output="$(unix_path "$2")" ;;
		--version) version="$2" ;;
		*) fail "Unknown option: $1" ;;
		esac
		shift 2
	done
	[[ "${mode}" == prepare || "${mode}" == archive ]] || fail "Usage: $0 prepare|archive --toolchain msvc|mingw --architecture ARCH --stage DIR --runtime DIR --output ZIP --version X.Y.Z"
	[[ "${version}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail 'Expected a numeric X.Y.Z version'
	case "${toolchain}:${architecture}" in
	msvc:x64)
		suffix=msvc-x64
		library=libmpq.lib
		expected_machine=8664
		;;
	msvc:arm64)
		suffix=msvc-arm64
		library=libmpq.lib
		expected_machine=AA64
		;;
	mingw:x86_64)
		suffix=mingw-x86_64
		library=libmpq.dll.a
		expected_machine=8664
		;;
	mingw:aarch64)
		suffix=mingw-aarch64
		library=libmpq.dll.a
		expected_machine=AA64
		;;
	*) fail "Unsupported Windows toolchain/architecture combination: ${toolchain}:${architecture}" ;;
	esac
	name="libmpq-${version}-windows-${suffix}"
	[[ "${stage##*/}" == "${name}" && "${output##*/}" == "${name}.zip" ]] || fail 'Invalid SDK directory or ZIP name'
	[[ -f "${stage}/include/libmpq/mpq.h" && -f "${stage}/lib/${library}" ]] || fail 'Missing installed header or import library'
	[[ -f "${stage}/bin/mpq.dll" ]] || fail 'Missing installed mpq.dll'
	for path in "${stage}/bin/"*.dll; do
		base="${path##*/}"
		case "${base,,}" in
		libmpq.dll | libmpq-*.dll) fail "Unexpected legacy DLL: ${base}" ;;
		esac
		if [[ "${mode}" == prepare && "${base}" != mpq.dll ]]; then
			fail 'Prepare requires a clean install without runtime DLLs'
		fi
	done
	[[ -z "$(find "${stage}" -name libmpq.a -print)" ]] || fail 'Static libmpq archive must not be published'
	[[ -z "$(find "${stage}" -type l -print)" ]] || fail 'Unexpected SDK symlink'
	system="$(unix_path "${SystemRoot:-${SYSTEMROOT:?SystemRoot is required}}")/System32"

	if [[ "${mode}" == prepare ]]; then
		dependency_closure yes
		cp "${source}/README.md" "${source}/DEVELOPER.md" \
			"${source}/RELEASING.md" "${source}/MPQ.md" \
			"${source}/COPYING" "${source}/COPYING.LESSER" "${stage}/"
		build_c_stage_branding "${stage}"
		if [[ "${toolchain}" == mingw ]]; then
			pc="${stage}/lib/pkgconfig/libmpq.pc"
			config="${stage}/bin/libmpq-config"
			grep -q '^prefix=' "${pc}" || fail 'Missing installed pkg-config prefix'
			grep -q '^prefix=' "${config}" || fail 'Missing installed config-script prefix'

			# Keep these expressions literal for expansion by the installed consumers.
			# shellcheck disable=SC2016
			sed -i 's|^prefix=.*|prefix=${pcfiledir}/../..|' "${pc}"

			# shellcheck disable=SC2016
			sed -i 's|^prefix=.*|prefix="$(CDPATH= cd -- "$(dirname -- "$0")/.." \&\& pwd)"|' "${config}"

			# Libtool's development-only archive records the original install path.
			rm -f "${stage}/lib/libmpq.la"
		fi
	fi
	dependency_closure no

	if [[ "${mode}" == archive ]]; then
		[[ ! -e "${output}" ]] || fail "Refusing to overwrite ${output}"
		mkdir -p "${output%/*}"
		if [[ "${toolchain}" == msvc ]]; then
			# 7-Zip is supplied by the Windows runner. Avoid MSYS path rewriting.
			native_output="$(native_path "${output}")"
			(cd "${stage%/*}" && MSYS2_ARG_CONV_EXCL='*' MSYS_NO_PATHCONV=1 \
				7z.exe a -tzip "${native_output}" "${name}")
			MSYS2_ARG_CONV_EXCL='*' MSYS_NO_PATHCONV=1 7z.exe t "${native_output}"
			entries="$(MSYS2_ARG_CONV_EXCL='*' MSYS_NO_PATHCONV=1 7z.exe l -slt -ba "${native_output}" |
				tr -d '\r' | sed -n 's/^Path = //p')"
		else
			(cd "${stage%/*}" && zip -qr "${output}" "${name}")
			unzip -t "${output}"
			entries="$(unzip -Z1 "${output}")"
		fi
		[[ -n "${entries}" ]] || fail 'Empty SDK ZIP'
		while IFS= read -r entry; do
			entry="${entry//\\//}"
			[[ "${entry}" == "${name}" || "${entry}" == "${name}/"* ]] || fail "Unexpected ZIP entry: ${entry}"
		done <<<"${entries}"
	fi
)

# Validate the complete C package inventory and write provenance
build_c_collect() (
	set -euo pipefail
	[[ "${RELEASE_VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
	test "${GITHUB_REF}" = "refs/tags/v${RELEASE_VERSION}"
	commit="$(git rev-parse "${GITHUB_REF_NAME}^{commit}")"
	test "${commit}" = "$(git rev-parse HEAD)"
	expected=(
		"libmpq-${RELEASE_VERSION}.tar.gz"
		"libmpq-${RELEASE_VERSION}.tar.bz2"
		"libmpq-${RELEASE_VERSION}-linux-glibc-x86_64.tar.gz"
		"libmpq-${RELEASE_VERSION}-linux-glibc-aarch64.tar.gz"
		"libmpq-${RELEASE_VERSION}-linux-musl-x86_64.tar.gz"
		"libmpq-${RELEASE_VERSION}-linux-musl-aarch64.tar.gz"
		"libmpq-${RELEASE_VERSION}-macos-arm64.tar.gz"
		"libmpq-${RELEASE_VERSION}-macos-x86_64.tar.gz"
		"libmpq-${RELEASE_VERSION}-windows-msvc-x64.zip"
		"libmpq-${RELEASE_VERSION}-windows-msvc-arm64.zip"
		"libmpq-${RELEASE_VERSION}-windows-mingw-x86_64.zip"
		"libmpq-${RELEASE_VERSION}-windows-mingw-aarch64.zip"
	)
	printf '%s\n' "${expected[@]}" | LC_ALL=C sort >expected-files
	find release/packages -mindepth 1 -maxdepth 1 -printf '%f\n' |
		LC_ALL=C sort >actual-files
	diff -u expected-files actual-files
	printf 'version\ttag\tcommit\tfilename\tbytes\tsha256\n' \
		>release/packages/package-manifest.tsv
	while IFS= read -r filename; do
		path="release/packages/${filename}"
		if [[ ! -f "${path}" || -L "${path}" || ! -s "${path}" ]]; then
			echo "Expected a nonempty regular package file: ${path}" >&2
			exit 1
		fi
		read -r digest _ < <(sha256sum -- "${path}")
		printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
			"${RELEASE_VERSION}" "${GITHUB_REF_NAME}" "${commit}" \
			"${filename}" "$(stat -c '%s' -- "${path}")" "${digest}" \
			>>release/packages/package-manifest.tsv
	done <expected-files
	test "$(wc -l <release/packages/package-manifest.tsv)" -eq 13
)

# Build and test the manylinux SDK package
build_c_glibc() (
	set -euxo pipefail
	docker run --rm \
		-e GITHUB_REF \
		-e GITHUB_REF_NAME \
		-v "${GITHUB_WORKSPACE}:/workspace" \
		-e LIBMPQ_NATIVE_ARCHITECTURE \
		-e LIBMPQ_NATIVE_BUILD_ENVIRONMENT \
		-w /workspace "quay.io/pypa/${LIBMPQ_NATIVE_BUILD_ENVIRONMENT}" \
		bash -euxo pipefail -c '
    yum install -y autoconf automake binutils bzip2-devel findutils \
      gcc libtool make pkgconfig tar xz-devel zlib-devel
    sh autogen.sh
    ./configure --prefix=/usr
    make -j"$(getconf _NPROCESSORS_ONLN)" V=1
    version="$(./configure --version | sed -n "1s/^libmpq configure //p")"
    if [[ "${GITHUB_REF}" == refs/tags/v* ]]; then
      test "${version}" = "${GITHUB_REF_NAME#v}"
    fi
    LIBMPQ_NATIVE_LIBC=glibc \
      LIBMPQ_NATIVE_VERSION="${version}" \
      LIBMPQ_NATIVE_GLIBC_BASELINE=2.17 \
      bash scripts/build-c.sh linux
    bash scripts/test-c.sh linux \
      "release/libmpq-${version}-linux-glibc-${LIBMPQ_NATIVE_ARCHITECTURE}.tar.gz" \
      tests/fixtures/mpq-v1-features.mpq
  '
)

# Build and test the Alpine SDK package
build_c_musl() (
	set -euxo pipefail
	docker run --rm \
		-e GITHUB_REF \
		-e GITHUB_REF_NAME \
		-v "${GITHUB_WORKSPACE}:/workspace" \
		-e LIBMPQ_NATIVE_ARCHITECTURE \
		-e LIBMPQ_NATIVE_BUILD_ENVIRONMENT \
		-w /workspace "quay.io/pypa/${LIBMPQ_NATIVE_BUILD_ENVIRONMENT}" bash -euxo pipefail -c '
    apk add --no-cache autoconf automake bash binutils bzip2-dev \
      build-base libtool linux-headers pkgconf tar xz-dev zlib-dev
    sh autogen.sh
    ./configure --prefix=/usr
    make -j"$(getconf _NPROCESSORS_ONLN)" V=1
    version="$(./configure --version | sed -n "1s/^libmpq configure //p")"
    case "${GITHUB_REF}" in
      refs/tags/v*) test "${version}" = "${GITHUB_REF_NAME#v}" ;;
    esac
    LIBMPQ_NATIVE_LIBC=musl \
      LIBMPQ_NATIVE_VERSION="${version}" \
      LIBMPQ_NATIVE_MUSL_BASELINE=1.2 \
      bash scripts/build-c.sh linux
    bash scripts/test-c.sh linux \
      "release/libmpq-${version}-linux-musl-${LIBMPQ_NATIVE_ARCHITECTURE}.tar.gz" \
      tests/fixtures/mpq-v1-features.mpq
  '
)

# Build and test the macOS arm64 SDK package
# Compiler variables are intentionally scoped to the macOS ARM64 subshell.
# shellcheck disable=SC2030
build_c_macos_arm64() (
	set -euxo pipefail
	test "$(uname -m)" = arm64
	CC="$(xcrun --sdk macosx --find clang)"
	SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"

	# Supply missing liblzma headers without linking Homebrew libraries.
	CPPFLAGS="-I$(brew --prefix xz)/include ${CPPFLAGS:-}"
	export CC SDKROOT CPPFLAGS
	"${CC}" --version
	xcrun --sdk macosx --show-sdk-path
	sh autogen.sh
	./configure --prefix=/usr --enable-shared --disable-static
	/usr/bin/make -j"$(sysctl -n hw.ncpu)" V=1
	version="$(./configure --version | sed -n '1s/^libmpq configure //p')"
	if [[ "${GITHUB_REF}" == refs/tags/v* ]]; then
		test "${version}" = "${GITHUB_REF_NAME#v}"
	fi
	LIBMPQ_NATIVE_ARCHITECTURE=arm64 \
		LIBMPQ_NATIVE_VERSION="${version}" \
		LIBMPQ_NATIVE_BUILD_ENVIRONMENT=macos-15-arm64 \
		bash scripts/build-c.sh macos
	bash scripts/test-c.sh macos \
		"release/libmpq-${version}-macos-arm64.tar.gz" \
		tests/fixtures/mpq-v1-features.mpq arm64
)

# Build and test the macOS x86_64 SDK package
# Compiler variables are intentionally scoped to each macOS build subshell.
# shellcheck disable=SC2030,SC2031
build_c_macos_x86_64() (
	set -euxo pipefail
	test "$(uname -m)" = x86_64
	CC="$(xcrun --sdk macosx --find clang)"
	SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"

	# Supply missing liblzma headers without linking Homebrew libraries.
	CPPFLAGS="-I$(brew --prefix xz)/include ${CPPFLAGS:-}"
	export CC SDKROOT CPPFLAGS
	"${CC}" --version
	xcrun --sdk macosx --show-sdk-path
	sh autogen.sh
	./configure --prefix=/usr --enable-shared --disable-static
	/usr/bin/make -j"$(sysctl -n hw.ncpu)" V=1
	version="$(./configure --version | sed -n '1s/^libmpq configure //p')"
	if [[ "${GITHUB_REF}" == refs/tags/v* ]]; then
		test "${version}" = "${GITHUB_REF_NAME#v}"
	fi
	LIBMPQ_NATIVE_ARCHITECTURE=x86_64 \
		LIBMPQ_NATIVE_VERSION="${version}" \
		LIBMPQ_NATIVE_BUILD_ENVIRONMENT=macos-15-intel \
		bash scripts/build-c.sh macos
	bash scripts/test-c.sh macos \
		"release/libmpq-${version}-macos-x86_64.tar.gz" \
		tests/fixtures/mpq-v1-features.mpq x86_64
)

# Build and validate the native MinGW SDK on the selected MSYS2 runner.
# MinGW compiler flags intentionally split pkg-config output into arguments.
# shellcheck disable=SC2031,SC2046,SC2086
build_c_mingw() (
	set -euxo pipefail
	test "${MSYSTEM}" = "${LIBMPQ_MINGW_MSYSTEM}"
	for tool in "${LIBMPQ_MINGW_COMPILER}" ar ranlib nm dlltool objdump strip pkg-config; do
		case "$(command -v "${tool}")" in "${LIBMPQ_MINGW_PREFIX}"/bin/*) ;; *)
			echo "Wrong toolchain path: ${tool}" >&2
			exit 1
			;;
		esac
	done
	export CC="${LIBMPQ_MINGW_PREFIX}/bin/${LIBMPQ_MINGW_COMPILER}"
	export AR="${LIBMPQ_MINGW_PREFIX}/bin/ar" RANLIB="${LIBMPQ_MINGW_PREFIX}/bin/ranlib"
	export NM="${LIBMPQ_MINGW_PREFIX}/bin/nm" DLLTOOL="${LIBMPQ_MINGW_PREFIX}/bin/dlltool"
	export OBJDUMP="${LIBMPQ_MINGW_PREFIX}/bin/objdump" STRIP="${LIBMPQ_MINGW_PREFIX}/bin/strip"
	name="libmpq-${RELEASE_VERSION}-windows-mingw-${LIBMPQ_MINGW_ARCHITECTURE}"
	stage="$(cygpath -u "${RUNNER_TEMP}")/sdk/${name}"
	test ! -e "${stage}"
	sh autogen.sh
	./configure --host=${LIBMPQ_MINGW_TRIPLET} --prefix=/usr --enable-shared --disable-static
	make -j2
	install_root="$(mktemp -d)"
	make DESTDIR="${install_root}" install
	mkdir -p "$(dirname "${stage}")"
	mv "${install_root}/usr" "${stage}"
	rmdir "${install_root}"
	bash scripts/build-c.sh windows prepare --toolchain mingw --architecture ${LIBMPQ_MINGW_ARCHITECTURE} --stage "${stage}" --runtime "${LIBMPQ_MINGW_PREFIX}" --output "${PWD}/dist/${name}.zip" --version "${RELEASE_VERSION}"
	export PKG_CONFIG_PATH="${stage}/lib/pkgconfig"
	consumer="$(cygpath -u "${RUNNER_TEMP}")/consumer.exe"
	"${CC}" $(pkg-config --cflags libmpq) tests/test-mpq-consumer.c $(pkg-config --libs libmpq) -o "${consumer}"
	test "$(objdump -f "${consumer}" | sed -nE 's/^.*file format[[:space:]]+([^[:space:]]+)[[:space:]]*$/\1/p')" = "${LIBMPQ_MINGW_PE_FORMAT}"
	objdump -p "${consumer}" | grep -Ei '^[[:space:]]*DLL Name:[[:space:]]+mpq\.dll[[:space:]]*$'

	# Only the staged SDK and Windows system DLLs may satisfy imports.
	system_root="$(cygpath -u "${SystemRoot:-${SYSTEMROOT}}")"
	PATH="${stage}/bin:${system_root}/System32:${system_root}" "${consumer}" "${RELEASE_VERSION}" "$(cygpath -w "${PWD}/tests/fixtures/mpq-v1-features.mpq")"
	test "$("${stage}/bin/libmpq-config" --version)" = "${RELEASE_VERSION}"
	bash scripts/build-c.sh windows archive --toolchain mingw --architecture ${LIBMPQ_MINGW_ARCHITECTURE} --stage "${stage}" --runtime "${LIBMPQ_MINGW_PREFIX}" --output "${PWD}/dist/${name}.zip" --version "${RELEASE_VERSION}"
)

case "${1:-}" in
version)
	shift
	build_c_validate_tag "$@"
	;;
source)
	shift
	build_c_source "$@"
	;;
linux)
	shift
	build_c_linux "$@"
	;;
macos)
	shift
	build_c_macos "$@"
	;;
windows)
	shift
	build_c_windows "$@"
	;;
collect)
	shift
	build_c_collect "$@"
	;;
glibc)
	shift
	build_c_glibc "$@"
	;;
musl)
	shift
	build_c_musl "$@"
	;;
macos-arm64)
	shift
	build_c_macos_arm64 "$@"
	;;
macos-x86_64)
	shift
	build_c_macos_x86_64 "$@"
	;;
mingw)
	shift
	build_c_mingw "$@"
	;;
*)
	printf 'Unsupported operation: %s\n' "${1:-}" >&2
	exit 2
	;;
esac
