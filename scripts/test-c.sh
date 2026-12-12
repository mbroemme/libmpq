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

test_c_branding_sdk() {
	local source="$1" sdk="$2" asset
	local directory="${sdk}/share/doc/libmpq/branding"

	for asset in "${branding_assets[@]}"; do
		cmp "${source}/branding/${asset}" "${directory}/${asset}"
	done
}

# Validate a Linux C SDK and installed consumer
# The extracted Linux SDK consumer uses a local cleanup trap.
# shellcheck disable=SC2030,SC2155,SC2329
test_c_linux() (
	set -euo pipefail

	if (($# != 2)); then
		printf 'Usage: %s PACKAGE_ARCHIVE FIXTURE_ARCHIVE\n' "${0##*/}" >&2
		exit 1
	fi

	readonly package_archive="$1"
	readonly fixture_archive="$2"
	readonly archive_basename="${package_archive##*/}"
	readonly package_name="${archive_basename%.tar.gz}"
	readonly project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
	readonly temporary="$(mktemp -d -t libmpq-native-test.XXXXXX)"
	readonly extraction_dir="${temporary}/package"
	readonly consumer_source="${temporary}/consumer.c"

	cleanup() {
		rm -rf "${temporary}"
	}
	trap cleanup EXIT

	buildinfo_value() {
		sed -n "s/^$1=//p" "${sdk_root}/BUILDINFO"
	}

	glibc_requirement() {
		local requirement

		requirement="$(readelf --version-info "$1" |
			grep -o 'GLIBC_[0-9][0-9.]*' | sort -Vu | tail -n 1 || true)"
		printf '%s\n' "${requirement:-none}"
	}

	assert_manpage_set() {
		local section source_manpages package_manpages

		section="$1"
		source_manpages="$(find "${project_root}/docs/${section}" -maxdepth 1 -type f \
			-name "*.${section#man}" -print | sed 's#.*/##' | sort)"
		package_manpages="$(find "${sdk_root}/share/man/${section}" -maxdepth 1 -type f \
			-name "*.${section#man}" -print | sed 's#.*/##' | sort)"
		if [[ "${source_manpages}" != "${package_manpages}" ]]; then
			printf 'Native package %s pages do not match the canonical source set.\n' \
				"${section}" >&2
			exit 1
		fi
	}

	compile_consumer() {
		local output cflags libs
		local -a cflags_array libs_array

		output="$1"
		cflags="$2"
		libs="$3"
		read -r -a cflags_array <<<"${cflags}"
		read -r -a libs_array <<<"${libs}"
		cc -std=c99 -Wall -Wextra -Werror "${cflags_array[@]}" "${consumer_source}" \
			-o "${output}" "${libs_array[@]}"
	}

	for path in "${package_archive}" "${fixture_archive}"; do
		if [[ ! -f "${path}" ]]; then
			printf 'Required file does not exist: %s\n' "${path}" >&2
			exit 1
		fi
	done

	mkdir -p "${extraction_dir}"
	tar -xzf "${package_archive}" -C "${extraction_dir}"

	if [[ "${archive_basename}" != *.tar.gz ]] ||
		! [[ "${package_name}" =~ ^libmpq-([0-9]+([.][0-9]+)*)-linux-(glibc|musl)-(x86_64|aarch64)$ ]]; then
		printf 'Native package archive name is invalid: %s\n' "${archive_basename}" >&2
		exit 1
	fi
	readonly expected_version="${BASH_REMATCH[1]}"
	readonly expected_libc="${BASH_REMATCH[3]}"
	readonly expected_architecture="${BASH_REMATCH[4]}"
	if [[ "$(uname -m)" != "${expected_architecture}" ]]; then
		printf 'Native package architecture mismatch: package is %s, host is %s\n' \
			"${expected_architecture}" "$(uname -m)" >&2
		exit 1
	fi

	mapfile -t package_entries < <(
		find "${extraction_dir}" -mindepth 1 -maxdepth 1 -print | sed 's#.*/##'
	)
	if ((${#package_entries[@]} != 1)) || [[ "${package_entries[0]}" != "${package_name}" ]]; then
		printf 'Native package root must match archive basename: %s\n' "${package_name}" >&2
		exit 1
	fi

	readonly sdk_root="${extraction_dir}/${package_entries[0]}"
	readonly library_dir="${sdk_root}/lib"
	readonly pkgconfig_dir="${library_dir}/pkgconfig"
	for path in \
		"${sdk_root}/include/libmpq/mpq.h" \
		"${sdk_root}/bin/libmpq-config" \
		"${pkgconfig_dir}/libmpq.pc" \
		"${sdk_root}/share/man/man1/libmpq-config.1" \
		"${sdk_root}/share/man/man3/libmpq.3" \
		"${sdk_root}/README.md" \
		"${sdk_root}/DEVELOPER.md" \
		"${sdk_root}/RELEASING.md" \
		"${sdk_root}/MPQ.md" \
		"${sdk_root}/COPYING" \
		"${sdk_root}/COPYING.LESSER" \
		"${sdk_root}/BUILDINFO"; do
		if [[ ! -f "${path}" ]]; then
			printf 'Native package is missing: %s\n' "${path}" >&2
			exit 1
		fi
	done
	test_c_branding_sdk "${project_root}" "${sdk_root}"

	if [[ "$(buildinfo_value libmpq_version)" != "${expected_version}" ]] ||
		[[ "$(buildinfo_value architecture)" != "${expected_architecture}" ]] ||
		[[ "$(buildinfo_value os)" != linux ]] ||
		[[ "$(buildinfo_value libc)" != "${expected_libc}" ]] ||
		[[ -z "$(buildinfo_value build_environment)" ]]; then
		printf 'Native package has inconsistent basic BUILDINFO metadata.\n' >&2
		exit 1
	fi

	if find "${sdk_root}" \( -type f \( -name '*.a' -o -name '*.la' -o \
		-name '*.o' -o -name '*.lo' \) -o -type d \( -name .libs -o -name .deps \) \) \
		-print -quit | grep -q .; then
		printf 'Native package must not include static, libtool, or build artifacts.\n' >&2
		exit 1
	fi

	assert_manpage_set man1
	assert_manpage_set man3

	# Validate the packaged ELF library and its declared libc compatibility.
	mapfile -t shared_libraries < <(
		find "${library_dir}" -maxdepth 1 -type f -name 'libmpq.so.*' -print | sort
	)
	if ((${#shared_libraries[@]} != 1)); then
		printf 'Native package has an invalid concrete shared library set.\n' >&2
		exit 1
	fi

	readonly shared_library="${shared_libraries[0]}"
	readonly elf_machine="$(LC_ALL=C readelf -h "${shared_library}" |
		sed -n 's/^[[:space:]]*Machine:[[:space:]]*//p')"
	case "${expected_architecture}" in
	x86_64) expected_machine='Advanced Micro Devices X86-64' ;;
	aarch64) expected_machine='AArch64' ;;
	esac
	if [[ "${elf_machine}" != "${expected_machine}" ]]; then
		printf 'Native package ELF architecture mismatch: expected %s, found %s\n' \
			"${expected_machine}" "${elf_machine}" >&2
		exit 1
	fi

	readonly soname="$(readelf -d "${shared_library}" |
		sed -n 's/.*SONAME.*\[\(.*\)\].*/\1/p')"
	if [[ "${soname}" != libmpq.so.4 ]] || [[ ! -e "${library_dir}/libmpq.so" ]] ||
		[[ ! -e "${library_dir}/${soname}" ]] ||
		[[ "$(buildinfo_value soname)" != "${soname}" ]]; then
		printf 'Native package shared library SONAME set is invalid.\n' >&2
		exit 1
	fi

	case "$(buildinfo_value libc)" in
	glibc)
		readonly glibc_baseline="$(buildinfo_value glibc_baseline)"
		readonly recorded_requirement="$(buildinfo_value glibc_max_required_symbol)"
		readonly observed_requirement="$(glibc_requirement "${shared_library}")"
		if [[ -z "${glibc_baseline}" ]] ||
			[[ "${recorded_requirement}" != "${observed_requirement}" ]]; then
			printf 'Native package GLIBC metadata does not match the packaged ELF.\n' >&2
			exit 1
		fi
		if [[ "${observed_requirement}" != none ]] &&
			[[ "$(printf '%s\n%s\n' "${observed_requirement#GLIBC_}" \
				"${glibc_baseline}" | sort -V | head -n 1)" != "${observed_requirement#GLIBC_}" ]]; then
			printf 'Native package exceeds the GLIBC %s compatibility baseline.\n' \
				"${glibc_baseline}" >&2
			exit 1
		fi
		;;
	musl)
		if [[ -z "$(buildinfo_value musl_baseline)" ]] ||
			[[ -z "$(buildinfo_value libc_build_version)" ]]; then
			printf 'Native package has incomplete musl compatibility metadata.\n' >&2
			exit 1
		fi
		;;
	*)
		printf 'Native package has an unsupported libc declaration.\n' >&2
		exit 1
		;;
	esac

	# Check both installed configuration interfaces before compiling consumers.
	readonly config_cflags="$("${sdk_root}/bin/libmpq-config" \
		--prefix="${sdk_root}" --cflags)"
	readonly config_libs="$("${sdk_root}/bin/libmpq-config" \
		--prefix="${sdk_root}" --libs)"
	if [[ "${config_cflags}" != "-I${sdk_root}/include" ]] ||
		[[ "${config_libs}" != "-L${sdk_root}/lib -lmpq "* ]]; then
		printf 'Packaged libmpq-config does not describe the extracted SDK layout.\n' >&2
		exit 1
	fi

	export PKG_CONFIG_PATH="${pkgconfig_dir}"
	export PKG_CONFIG_LIBDIR="${pkgconfig_dir}"
	readonly pkgconfig_cflags="$(pkg-config --cflags libmpq)"
	readonly pkgconfig_libs="$(pkg-config --libs libmpq)"

	# Compare both helpers with the same explicit prefix. The default relocatable
	# pkg-config prefix may contain /../.. even when it names the same directory.
	# The consumer checks below still use the unmodified relocatable metadata.
	read -r -a config_link_flags <<<"${config_libs}"
	read -r -a pkgconfig_link_flags <<<"$(pkg-config --define-variable=prefix="${sdk_root}" --static --libs libmpq)"
	if [[ "${config_link_flags[*]}" != "${pkgconfig_link_flags[*]}" ]]; then
		printf 'Packaged link dependency metadata is inconsistent.\n' >&2
		exit 1
	fi

	if [[ "${pkgconfig_cflags}" != *"-I${sdk_root}/"* ]] ||
		[[ "${pkgconfig_libs}" != *"-L${sdk_root}/"* ]]; then
		printf 'Packaged libmpq.pc does not describe the extracted SDK layout.\n' >&2
		exit 1
	fi

	cat >"${consumer_source}" <<'EOF'
#include <libmpq/mpq.h>

#include <stddef.h>
#include <stdint.h>

int
main(int argc, char **argv)
{
    mpq_archive_s *archive = NULL;
    uint32_t files = 0;

    if (argc != 2)
        return 2;
    if (libmpq__archive_open(&archive, argv[1], 0) != 0)
        return 3;
    if (libmpq__archive_files(archive, &files) != 0 || files == 0) {
        libmpq__archive_close(archive);
        return 4;
    }
    return libmpq__archive_close(archive) == 0 ? 0 : 5;
}
EOF

	readonly pkgconfig_consumer="${temporary}/consumer-pkgconfig"
	readonly config_consumer="${temporary}/consumer-config"
	compile_consumer "${pkgconfig_consumer}" "${pkgconfig_cflags}" "${pkgconfig_libs}"
	compile_consumer "${config_consumer}" "${config_cflags}" "${config_libs}"

	if ! readelf -d "${pkgconfig_consumer}" | grep -Fq 'Shared library: [libmpq.so.4]'; then
		printf 'pkg-config consumer does not use libmpq.so.4.\n' >&2
		exit 1
	fi
	if ! LD_LIBRARY_PATH="${library_dir}" ldd "${pkgconfig_consumer}" |
		grep -F 'libmpq.so.4 =>' | grep -Fq "${library_dir}/"; then
		printf 'pkg-config consumer does not resolve libmpq.so.4 from the SDK.\n' >&2
		exit 1
	fi
	LD_LIBRARY_PATH="${library_dir}" "${pkgconfig_consumer}" "${fixture_archive}"
	LD_LIBRARY_PATH="${library_dir}" "${config_consumer}" "${fixture_archive}"
)

# Validate a macOS C SDK and installed consumer
# The extracted macOS SDK consumer uses a local cleanup trap and scoped variables.
# shellcheck disable=SC2004,SC2031,SC2155,SC2329
test_c_macos() (
	set -euo pipefail

	if (($# != 3)); then
		printf 'Usage: %s PACKAGE_ARCHIVE FIXTURE_ARCHIVE ARCHITECTURE\n' \
			"${0##*/}" >&2
		exit 1
	fi

	readonly package_archive="$1"
	readonly fixture_archive="$2"
	readonly architecture="$3"
	readonly archive_basename="${package_archive##*/}"
	readonly package_name="${archive_basename%.tar.gz}"
	readonly project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
	readonly temporary="$(mktemp -d -t libmpq-macos-test.XXXXXX)"
	readonly consumer_source="${temporary}/consumer.c"

	cleanup() {
		rm -rf "${temporary}"
	}
	trap cleanup EXIT

	buildinfo_value() {
		sed -n "s/^$1=//p" "${sdk_root}/BUILDINFO"
	}

	minimum_macos_version() {
		otool -l "$1" | awk '
		$1 == "cmd" {
			command = $2
			next
		}
		command == "LC_BUILD_VERSION" && $1 == "minos" {
			print $2
			exit
		}
		command == "LC_VERSION_MIN_MACOSX" && $1 == "version" {
			print $2
			exit
		}
	'
	}

	mach_o_rpaths() {
		otool -l "$1" | awk '
		$1 == "cmd" {
			command = $2
			next
		}
		command == "LC_RPATH" && $1 == "path" {
			print $2
			command = ""
		}
	'
	}

	assert_no_mach_o_path_leaks() {
		local binary expected_rpath rpath

		binary="$1"
		expected_rpath="${2:-}"
		if otool -L "${binary}" | sed '1d' | grep -Eq \
			'(/opt/homebrew/|/usr/local/|/opt/local/|/Users/|/private/|/tmp/|/var/folders/)'; then
			printf 'Mach-O dependency path leaks a build or package-manager location.\n' >&2
			exit 1
		fi
		while IFS= read -r rpath; do
			if [[ -n "${expected_rpath}" && "${rpath}" == "${expected_rpath}" ]]; then
				continue
			fi
			if [[ "${rpath}" =~ ^(/opt/homebrew/|/usr/local/|/opt/local/|/Users/|/private/|/tmp/|/var/folders/) ]]; then
				printf 'Mach-O runtime search path leaks a build or package-manager location.\n' >&2
				exit 1
			fi
		done < <(mach_o_rpaths "${binary}")
	}

	assert_manpage_set() {
		local section source_manpages package_manpages page
		local -a source_pages package_pages

		section="$1"
		shopt -s nullglob
		source_pages=("${project_root}/docs/${section}"/*."${section#man}")
		package_pages=("${sdk_root}/share/man/${section}"/*."${section#man}")
		shopt -u nullglob
		source_manpages="$({
			for page in "${source_pages[@]}"; do
				[[ -f "${page}" ]] && basename -- "${page}"
			done
		} | sort)"
		package_manpages="$({
			for page in "${package_pages[@]}"; do
				[[ -f "${page}" ]] && basename -- "${page}"
			done
		} | sort)"
		if [[ "${source_manpages}" != "${package_manpages}" ]]; then
			printf 'macOS package %s pages do not match the canonical source set.\n' \
				"${section}" >&2
			exit 1
		fi
	}

	compile_consumer() {
		local output cflags libs
		local -a cflags_array libs_array

		output="$1"
		cflags="$2"
		libs="$3"
		read -r -a cflags_array <<<"${cflags}"
		read -r -a libs_array <<<"${libs}"
		"${CC:-cc}" -std=c99 -Wall -Wextra -Werror "${cflags_array[@]}" "${consumer_source}" \
			-o "${output}" "${libs_array[@]}" "-Wl,-rpath,${library_dir}"
	}

	validate_sdk() {
		local config_cflags config_libs dylib_id minimum_version pkgconfig_cflags
		local pkgconfig_libs
		local -a config_link_flags pkgconfig_link_flags

		for path in \
			"${sdk_root}/include/libmpq/mpq.h" \
			"${sdk_root}/bin/libmpq-config" \
			"${pkgconfig_dir}/libmpq.pc" \
			"${sdk_root}/share/man/man1/libmpq-config.1" \
			"${sdk_root}/share/man/man3/libmpq.3" \
			"${sdk_root}/README.md" \
			"${sdk_root}/DEVELOPER.md" \
			"${sdk_root}/RELEASING.md" \
			"${sdk_root}/MPQ.md" \
			"${sdk_root}/COPYING" \
			"${sdk_root}/COPYING.LESSER" \
			"${sdk_root}/BUILDINFO"; do
			if [[ ! -f "${path}" ]]; then
				printf 'macOS package is missing: %s\n' "${path}" >&2
				exit 1
			fi
		done
		test_c_branding_sdk "${project_root}" "${sdk_root}"

		if [[ "$(buildinfo_value libmpq_version)" != "${expected_version}" ]] ||
			[[ "$(buildinfo_value architecture)" != "${architecture}" ]] ||
			[[ "$(buildinfo_value os)" != macos ]] ||
			[[ -z "$(buildinfo_value macos_deployment_target)" ]] ||
			[[ -z "$(buildinfo_value build_environment)" ]]; then
			printf 'macOS package has inconsistent BUILDINFO metadata.\n' >&2
			exit 1
		fi

		if find "${sdk_root}" \( -type f \( -name '*.a' -o -name '*.la' -o \
			-name '*.o' -o -name '*.lo' \) -o -type d \( -name .libs -o -name .deps \) \) \
			-print -quit | grep -q .; then
			printf 'macOS package must not include static, libtool, or build artifacts.\n' >&2
			exit 1
		fi

		assert_manpage_set man1
		assert_manpage_set man3

		# Validate the packaged Mach-O library and its deployment requirements.
		shopt -s nullglob
		shared_libraries=()
		for shared_library in "${library_dir}"/libmpq.*.dylib; do
			if [[ -f "${shared_library}" && ! -L "${shared_library}" ]]; then
				shared_libraries+=("${shared_library}")
			fi
		done
		shopt -u nullglob
		if ((${#shared_libraries[@]} != 1)); then
			printf 'macOS package has an invalid concrete dylib set.\n' >&2
			exit 1
		fi
		shared_library="${shared_libraries[0]}"
		dylib_name="$(basename -- "${shared_library}")"
		if [[ ! -L "${library_dir}/libmpq.dylib" ]] ||
			[[ ! -e "${library_dir}/libmpq.dylib" ]]; then
			printf 'macOS package has no usable libmpq.dylib symlink.\n' >&2
			exit 1
		fi
		if [[ "$(lipo -archs "${shared_library}")" != "${architecture}" ]] ||
			! file "${shared_library}" | grep -Fq "${architecture}"; then
			printf 'macOS package dylib has the wrong architecture.\n' >&2
			exit 1
		fi
		dylib_id="$(otool -D "${shared_library}" | sed -n '2s/^[[:space:]]*//p')"
		if [[ "${dylib_id}" != "@rpath/${dylib_name}" ]] ||
			[[ "$(buildinfo_value dylib_id)" != "${dylib_id}" ]]; then
			printf 'macOS package dylib ID is not relocatable.\n' >&2
			exit 1
		fi
		if ! codesign --verify --strict "${shared_library}"; then
			printf 'macOS package dylib has an invalid code signature.\n' >&2
			exit 1
		fi
		minimum_version="$(minimum_macos_version "${shared_library}")"
		if [[ -z "${minimum_version}" ]] ||
			[[ "${minimum_version}" != "$(buildinfo_value macos_deployment_target)" ]]; then
			printf 'macOS package dylib deployment target does not match BUILDINFO.\n' >&2
			exit 1
		fi
		assert_no_mach_o_path_leaks "${shared_library}"
		if ! otool -L "${shared_library}" | sed '1d' | grep -Eq \
			'^[[:space:]]*/usr/lib/liblzma[^/[:space:]]*\.dylib[[:space:]]'; then
			printf 'macOS package dylib must link against system liblzma in /usr/lib/.\n' >&2
			exit 1
		fi

		# Check both installed configuration interfaces in this extraction root.
		config_cflags="$("${sdk_root}/bin/libmpq-config" \
			--prefix="${sdk_root}" --cflags)"
		config_libs="$("${sdk_root}/bin/libmpq-config" \
			--prefix="${sdk_root}" --libs)"
		if [[ "${config_cflags}" != "-I${sdk_root}/include" ]] ||
			[[ "${config_libs}" != "-L${sdk_root}/lib -lmpq "* ]]; then
			printf 'Packaged libmpq-config does not describe the extracted SDK layout.\n' >&2
			exit 1
		fi

		export PKG_CONFIG_PATH="${pkgconfig_dir}"
		export PKG_CONFIG_LIBDIR="${pkgconfig_dir}"
		pkgconfig_cflags="$(pkg-config --cflags libmpq)"
		pkgconfig_libs="$(pkg-config --libs libmpq)"
		read -r -a config_link_flags <<<"${config_libs}"
		read -r -a pkgconfig_link_flags <<<"$(pkg-config \
			--define-variable=prefix="${sdk_root}" --static --libs libmpq)"
		if [[ "${config_link_flags[*]}" != "${pkgconfig_link_flags[*]}" ]]; then
			printf 'Packaged link dependency metadata is inconsistent.\n' >&2
			exit 1
		fi
		if [[ "${pkgconfig_cflags}" != *"-I${sdk_root}/"* ]] ||
			[[ "${pkgconfig_libs}" != *"-L${sdk_root}/"* ]]; then
			printf 'Packaged libmpq.pc does not describe the extracted SDK layout.\n' >&2
			exit 1
		fi

		# Prove both consumers link and run without leaking build paths.
		compile_consumer "${temporary}/consumer-pkgconfig" \
			"${pkgconfig_cflags}" "${pkgconfig_libs}"
		compile_consumer "${temporary}/consumer-config" \
			"${config_cflags}" "${config_libs}"
		for consumer in "${temporary}/consumer-pkgconfig" \
			"${temporary}/consumer-config"; do
			if ! otool -L "${consumer}" | sed '1d' |
				grep -Fq "@rpath/${dylib_name}"; then
				printf 'External consumer does not use the relocatable libmpq dylib ID.\n' >&2
				exit 1
			fi
			assert_no_mach_o_path_leaks "${consumer}" "${library_dir}"
		done
		"${temporary}/consumer-pkgconfig" "${fixture_archive}"
		"${temporary}/consumer-config" "${fixture_archive}"
	}

	case "${architecture}" in
	arm64 | x86_64) ;;
	*)
		printf 'Unsupported macOS architecture: %s\n' "${architecture}" >&2
		exit 1
		;;
	esac
	if [[ "$(uname -s)" != Darwin ]]; then
		printf 'macOS package tests require Darwin.\n' >&2
		exit 1
	fi
	for path in "${package_archive}" "${fixture_archive}"; do
		if [[ ! -f "${path}" ]]; then
			printf 'Required file does not exist: %s\n' "${path}" >&2
			exit 1
		fi
	done

	if [[ "${archive_basename}" != *.tar.gz ]] ||
		! [[ "${package_name}" =~ ^libmpq-([0-9]+([.][0-9]+)*)-macos-(arm64|x86_64)$ ]]; then
		printf 'macOS package archive name is invalid: %s\n' "${archive_basename}" >&2
		exit 1
	fi
	readonly expected_version="${BASH_REMATCH[1]}"
	readonly expected_architecture="${BASH_REMATCH[3]}"
	if [[ "${expected_architecture}" != "${architecture}" ]]; then
		printf 'macOS package architecture does not match archive name.\n' >&2
		exit 1
	fi

	cat >"${consumer_source}" <<'EOF'
#include <libmpq/mpq.h>

#include <stddef.h>
#include <stdint.h>

int
main(int argc, char **argv)
{
    mpq_archive_s *archive = NULL;
    uint32_t files = 0;

    if (argc != 2)
        return 2;
    if (libmpq__archive_open(&archive, argv[1], 0) != 0)
        return 3;
    if (libmpq__archive_files(archive, &files) != 0 || files == 0) {
        libmpq__archive_close(archive);
        return 4;
    }
    return libmpq__archive_close(archive) == 0 ? 0 : 5;
}
EOF

	for location in first relocated; do
		extraction_dir="${temporary}/${location}"
		mkdir -p "${extraction_dir}"
		tar -xzf "${package_archive}" -C "${extraction_dir}"
		shopt -s dotglob nullglob
		package_entries=("${extraction_dir}"/*)
		shopt -u dotglob nullglob
		for package_entry in "${!package_entries[@]}"; do
			package_entries[${package_entry}]="${package_entries[${package_entry}]##*/}"
		done
		if ((${#package_entries[@]} != 1)) ||
			[[ "${package_entries[0]}" != "${package_name}" ]]; then
			printf 'macOS package root must match archive basename: %s\n' \
				"${package_name}" >&2
			exit 1
		fi
		sdk_root="${extraction_dir}/${package_name}"
		library_dir="${sdk_root}/lib"
		pkgconfig_dir="${library_dir}/pkgconfig"
		validate_sdk
	done
)

# Exercise Windows C SDK package policy and installed consumer controls
# The Windows mock fixture contains literal shell variables by design.
# shellcheck disable=SC2016
test_c_windows() (
	set -euo pipefail
	project="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
	version="$(sed -nE 's/^AC_INIT\(\[libmpq\],[[:space:]]*\[([^]]+)\].*/\1/p' "${project}/configure.ac")"
	if [[ ! "${version}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
		printf 'Cannot determine release version from configure.ac: %s\n' "${version}" >&2
		exit 1
	fi
	mismatched_version="${version%.*}.$((10#${version##*.} + 1))"
	temporary="$(mktemp -d)"
	trap 'rm -rf "${temporary}"' EXIT
	root="${temporary}/paths with spaces"
	mkdir -p "${root}/tools" "${root}/Windows/System32" "${root}/project"
	export SystemRoot="${root}/Windows"
	touch "${SystemRoot}/System32/KERNEL32.DLL"

	cat >"${root}/tools/objdump" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
case "$1" in
	-f)
		machine="${TEST_MACHINE}"
		if [[ "${2##*/}" != mpq.dll ]]; then machine="${TEST_RUNTIME_MACHINE:-${machine}}"; fi
		case "${machine}" in
			8664) format=pei-x86-64 ;;
			AA64) format=coff-arm64 ;;
			*) format=unknown ;;
		esac
		printf '%s: file format %s\r\n' "$2" "${format}"
		;;
	-p)
		while IFS= read -r dependency; do printf '    DLL Name: %s\n' "${dependency}"; done < "$2"
		;;
	*) exit 1 ;;
esac
exit "${TEST_INSPECT_STATUS:-0}"
EOF
	cat >"${root}/tools/dumpbin.exe" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[[ "${MSYS2_ARG_CONV_EXCL}" == '*' && "${MSYS_NO_PATHCONV}" == 1 ]]
[[ "$1" == /nologo ]]
case "$2" in
	/headers)
		machine="${TEST_MACHINE}"
		if [[ "${3##*/}" != mpq.dll ]]; then machine="${TEST_RUNTIME_MACHINE:-${machine}}"; fi
		printf '    %s machine (mock architecture)\r\n' "${machine}"
		;;
	/dependents)
		while IFS= read -r dependency; do printf '    %s\r\n' "${dependency}"; done < "$3"
		;;
	*) exit 1 ;;
esac
exit "${TEST_INSPECT_STATUS:-0}"
EOF
	cat >"${root}/tools/pacman" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
case "$1" in
	-Qqo) printf 'codec\n' ;;
	-Qlq) printf '%s\n' "${TEST_RUNTIME}/bin/Codec.DLL" "${TEST_RUNTIME}/share/licenses/codec/LICENSE" ;;
	*) exit 1 ;;
esac
EOF
	chmod +x "${root}/tools/objdump" "${root}/tools/dumpbin.exe" "${root}/tools/pacman"
	ln -s "$(command -v 7z)" "${root}/tools/7z.exe"
	export PATH="${root}/tools:${PATH}"

	expect_failure() {
		if "$@" >"${temporary}/failure.log" 2>&1; then
			printf 'Unexpected success: %s\n' "$*" >&2
			exit 1
		fi
	}

	reset_stage() {
		rm -rf "${stage}"
		mkdir -p "${stage}/bin" "${stage}/lib/pkgconfig" "${stage}/include/libmpq" \
			"${stage}/share/doc/libmpq/branding"
		for asset in "${branding_assets[@]}"; do
			cp "${project}/branding/${asset}" "${stage}/share/doc/libmpq/branding/"
		done
		touch "${stage}/include/libmpq/mpq.h" "${stage}/lib/${library}"
		printf 'CODEC.DLL\nKERNEL32.dll\napi-ms-win-crt-runtime-l1-1-0.dll\n' >"${stage}/bin/mpq.dll"
		printf 'prefix=/usr\n' >"${stage}/lib/pkgconfig/libmpq.pc"
		printf '#!/bin/sh\nprefix=/usr\nprintf "%%s\\n" "${prefix}"\n' >"${stage}/bin/libmpq-config"
	}

	for combination in msvc:x64 msvc:arm64 mingw:x86_64 mingw:aarch64; do
		toolchain="${combination%:*}"
		architecture="${combination#*:}"
		export TEST_MACHINE=8664
		if [[ "${architecture}" == arm64 || "${architecture}" == aarch64 ]]; then TEST_MACHINE=AA64; fi
		export TEST_RUNTIME="${root}/installed/${architecture}-windows"
		mkdir -p "${TEST_RUNTIME}/bin" "${TEST_RUNTIME}/share/codec" \
			"${TEST_RUNTIME}/share/licenses/codec" "${TEST_RUNTIME}/../vcpkg/info"
		printf 'kernel32.dll\n' >"${TEST_RUNTIME}/bin/helper.dll"
		printf 'HELPER.DLL\ncodec.dll\n' >"${TEST_RUNTIME}/bin/Codec.DLL"
		printf 'Original dependency license\n' >"${TEST_RUNTIME}/share/codec/copyright"
		cp "${TEST_RUNTIME}/share/codec/copyright" "${TEST_RUNTIME}/share/licenses/codec/LICENSE"
		printf '%s/bin/Codec.DLL\n%s/bin/helper.dll\n' "${architecture}-windows" \
			"${architecture}-windows" >"${TEST_RUNTIME}/../vcpkg/info/codec_1_${architecture}.list"
		if [[ "${toolchain}" == msvc ]]; then
			suffix="msvc-${architecture}"
			library=libmpq.lib
		else
			suffix="mingw-${architecture}"
			library=libmpq.dll.a
		fi
		stage="${root}/libmpq-${version}-windows-${suffix}"
		output="${root}/dist/${stage##*/}.zip"
		options=(
			--toolchain "${toolchain}"
			--architecture "${architecture}"
			--stage "${stage}"
			--runtime "${TEST_RUNTIME}"
			--source "${project}"
			--output "${output}"
			--version "${version}"
		)
		reset_stage
		expect_failure bash "${project}/scripts/build-c.sh" windows prepare "${options[@]}" --architecture unsupported
		grep -q 'Unsupported Windows toolchain/architecture' "${temporary}/failure.log"
		mv "${stage}/bin/mpq.dll" "${stage}/bin/libmpq.dll"
		expect_failure bash "${project}/scripts/build-c.sh" windows prepare "${options[@]}"
		grep -q 'Missing installed mpq.dll' "${temporary}/failure.log"
		mv "${stage}/bin/libmpq.dll" "${stage}/bin/mpq.dll"
		touch "${stage}/bin/libmpq-4.dll"
		expect_failure bash "${project}/scripts/build-c.sh" windows prepare "${options[@]}"
		grep -q 'Unexpected legacy DLL' "${temporary}/failure.log"
		rm "${stage}/bin/libmpq-4.dll"

		# MinGW uses aarch64, not the MSVC arm64 spelling.
		expect_failure bash "${project}/scripts/build-c.sh" windows prepare "${options[@]}" --toolchain mingw --architecture arm64
		grep -q 'Unsupported Windows toolchain/architecture' "${temporary}/failure.log"
		wrong_machine=AA64
		if [[ "${TEST_MACHINE}" == AA64 ]]; then wrong_machine=8664; fi
		expect_failure env TEST_MACHINE="${wrong_machine}" bash "${project}/scripts/build-c.sh" windows prepare "${options[@]}"
		grep -q 'PE architecture mismatch' "${temporary}/failure.log"
		expect_failure env TEST_RUNTIME_MACHINE="${wrong_machine}" bash "${project}/scripts/build-c.sh" windows prepare "${options[@]}"
		grep -q 'PE architecture mismatch' "${temporary}/failure.log"
		reset_stage
		bash "${project}/scripts/build-c.sh" windows prepare "${options[@]}"
		for document in DEVELOPER.md RELEASING.md MPQ.md; do
			cmp "${project}/${document}" "${stage}/${document}"
		done
		test_c_branding_sdk "${project}" "${stage}"
		[[ -f "${stage}/bin/Codec.DLL" && -f "${stage}/bin/helper.dll" ]]
		[[ ! -e "${stage}/bin/KERNEL32.DLL" && ! -e "${stage}/runtime-dependencies.json" ]]
		if [[ "${toolchain}" == msvc ]]; then
			cmp "${TEST_RUNTIME}/share/codec/copyright" "${stage}/licenses/codec/copyright"
		else
			cmp "${TEST_RUNTIME}/share/licenses/codec/LICENSE" "${stage}/licenses/codec/codec/LICENSE"
			grep -Fx 'prefix=${pcfiledir}/../..' "${stage}/lib/pkgconfig/libmpq.pc"
			[[ "$(sh "${stage}/bin/libmpq-config")" == "${stage}" ]]
		fi
		expect_failure env TEST_RUNTIME_MACHINE="${wrong_machine}" bash "${project}/scripts/build-c.sh" windows archive "${options[@]}"
		grep -q 'PE architecture mismatch' "${temporary}/failure.log"
		bash "${project}/scripts/build-c.sh" windows archive "${options[@]}" >"${temporary}/zip.log"
		unzip -t "${output}" >/dev/null
		for document in DEVELOPER.md RELEASING.md MPQ.md; do
			unzip -p "${output}" "${stage##*/}/${document}" | cmp "${project}/${document}" -
		done
		unzip -p "${output}" "${stage##*/}/README.md" | cmp "${stage}/README.md" -
		for asset in "${branding_assets[@]}"; do
			unzip -p "${output}" "${stage##*/}/share/doc/libmpq/branding/${asset}" | \
				cmp "${project}/branding/${asset}" -
		done
		expect_failure bash "${project}/scripts/build-c.sh" windows archive "${options[@]}"
		grep -q 'Refusing to overwrite' "${temporary}/failure.log"

		# The final scan must fail even though the missing DLL exists in the runtime.
		rm "${stage}/bin/helper.dll"
		expect_failure bash "${project}/scripts/build-c.sh" windows archive "${options[@]}"
		grep -q 'Missing dependency helper.dll' "${temporary}/failure.log"
		reset_stage
		mv "${TEST_RUNTIME}/bin/helper.dll" "${TEST_RUNTIME}/helper.saved"
		expect_failure bash "${project}/scripts/build-c.sh" windows prepare "${options[@]}"
		grep -q 'Missing dependency helper.dll' "${temporary}/failure.log"
		mv "${TEST_RUNTIME}/helper.saved" "${TEST_RUNTIME}/bin/helper.dll"
		reset_stage
		touch "${stage}/lib/libmpq.a"
		expect_failure bash "${project}/scripts/build-c.sh" windows prepare "${options[@]}"
		grep -q 'Static libmpq archive' "${temporary}/failure.log"
		reset_stage
		mv "${TEST_RUNTIME}/share" "${TEST_RUNTIME}/share.saved"
		expect_failure bash "${project}/scripts/build-c.sh" windows prepare "${options[@]}"
		mv "${TEST_RUNTIME}/share.saved" "${TEST_RUNTIME}/share"
		reset_stage
		expect_failure env TEST_INSPECT_STATUS=1 bash "${project}/scripts/build-c.sh" windows prepare "${options[@]}"
		grep -q 'Cannot inspect' "${temporary}/failure.log"
		: >"${stage}/bin/mpq.dll"
		expect_failure bash "${project}/scripts/build-c.sh" windows prepare "${options[@]}"
		grep -q 'No PE imports' "${temporary}/failure.log"
	done

	cd "${root}/project"
	printf 'AC_INIT([libmpq],[%s],[mail],[libmpq])\n' "${version}" >configure.ac
	printf 'project(libmpq VERSION %s LANGUAGES C)\n' "${version}" >CMakeLists.txt
	export GITHUB_REF="refs/tags/v${version}" GITHUB_REF_NAME="v${version}" GITHUB_OUTPUT="${temporary}/output"
	bash "${project}/scripts/build-c.sh" version
	grep -Fx "version=${version}" "${GITHUB_OUTPUT}"
	expect_failure env GITHUB_REF="refs/heads/v${version}" bash "${project}/scripts/build-c.sh" version
	for tag in "v${mismatched_version}" "v${version}-rc1" "v${version};false"; do
		expect_failure env GITHUB_REF="refs/tags/${tag}" GITHUB_REF_NAME="${tag}" \
			bash "${project}/scripts/build-c.sh" version
	done
	printf 'project(libmpq VERSION %s LANGUAGES C)\n' "${mismatched_version}" >CMakeLists.txt
	expect_failure bash "${project}/scripts/build-c.sh" version

	# Exercise sorted checksum generation on the four test ZIPs, not release assets.
	cd "${root}/dist"
	printf '%s\n' *.zip | LC_ALL=C sort | while IFS= read -r asset; do
		sha256sum "${asset}"
	done >SHA256SUMS
	sha256sum --check SHA256SUMS
	printf 'Release helper tests passed.\n'
)

case "${1:-}" in
linux)
	shift
	test_c_linux "$@"
	;;
macos)
	shift
	test_c_macos "$@"
	;;
windows)
	shift
	test_c_windows "$@"
	;;
*)
	printf 'Unsupported operation: %s\n' "${1:-}" >&2
	exit 2
	;;
esac
