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

# Build and test one compiler-specific D binary package
# The existing D package recipe retains readonly command assignments.
# shellcheck disable=SC2155
build_d_binary() (
	set -euo pipefail

	: "${LIBMPQ_D_COMPILER_NAME:?LIBMPQ_D_COMPILER_NAME is required}"
	: "${LIBMPQ_D_DUB_COMPILER:?LIBMPQ_D_DUB_COMPILER is required}"
	: "${LIBMPQ_D_OS:?LIBMPQ_D_OS is required}"
	: "${LIBMPQ_D_VERSION:?LIBMPQ_D_VERSION is required}"
	: "${DC:?DC is required}"
	: "${LIBMPQ_D_ARCHITECTURE:?LIBMPQ_D_ARCHITECTURE is required}"

	case "${LIBMPQ_D_OS}:${LIBMPQ_D_ARCHITECTURE}:$(uname -s)" in
	linux:x86_64:Linux | linux:aarch64:Linux)
		: "${LIBMPQ_D_LIBC:?LIBMPQ_D_LIBC is required}"
		;;
	macos:x86_64:Darwin | macos:arm64:Darwin)
		: "${MACOSX_DEPLOYMENT_TARGET:?MACOSX_DEPLOYMENT_TARGET is required}"
		;;
	windows:x86_64:MINGW64_NT-* | windows:x86_64:MSYS_NT-*) ;;
	windows:arm64:MINGW*_NT-* | windows:arm64:MSYS_NT-*)
		[[ "${LIBMPQ_D_COMPILER_NAME}" == ldc ]] || {
			echo 'Windows ARM64 requires LDC' >&2
			exit 1
		}
		;;
	*)
		echo "Unsupported D package platform or host: ${LIBMPQ_D_OS}/${LIBMPQ_D_ARCHITECTURE}/$(uname -s)" >&2
		exit 1
		;;
	esac
	if [[ "${LIBMPQ_D_OS}" == windows ]]; then
		msvc_arch=x64
		[[ "${LIBMPQ_D_ARCHITECTURE}" != arm64 ]] || msvc_arch=arm64
		native_arch="$(pwsh.exe -NoProfile -Command '[System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()' | tr -d '\r\n')"
		[[ "${native_arch,,}" == "${msvc_arch}" ]] || {
			echo 'Native Windows architecture mismatch' >&2
			exit 1
		}
	elif [[ "$(uname -m)" != "${LIBMPQ_D_ARCHITECTURE}" ]]; then
		echo "D package architecture ${LIBMPQ_D_ARCHITECTURE} does not match native host $(uname -m)" >&2
		exit 1
	fi

	readonly project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
	cd "${project_root}"

	readonly temporary="$(mktemp -d)"
	trap 'rm -rf -- "${temporary}"' EXIT
	export DUB_HOME="${DUB_HOME:-${temporary}/dub}"

	if command -v nproc >/dev/null 2>&1; then
		jobs="$(nproc)"
	else
		jobs="$(getconf _NPROCESSORS_ONLN)"
	fi

	dub_options=()
	build_dflags="${DFLAGS:-}"
	if [[ "${LIBMPQ_D_OS}" == windows ]]; then
		# CMake/CTest and SDK dependency preparation are performed by the workflow
		# in its MSVC developer environment before invoking this D build helper.
		native_sdk="${project_root}/release/libmpq-${LIBMPQ_D_VERSION}-windows-msvc-${msvc_arch}"
		: "${LIBMPQ_D_MSVC_BIN:?MSVC developer tools directory is required}"
		export PATH="$(cygpath -au "${LIBMPQ_D_MSVC_BIN}"):${PATH}"
		test -s "${native_sdk}/lib/libmpq.lib"
		test -s "${native_sdk}/bin/mpq.dll"
		export LIBMPQ_D_SYSTEM_LIB="${LIB:-}"

		# The unchanged source recipe links mpq. Keep its compatibility import
		# library private to this build; the binary package uses libmpq.lib directly.
		mkdir -p "${temporary}/linker"
		cp "${native_sdk}/lib/libmpq.lib" "${temporary}/linker/mpq.lib"
		export LIB="$(cygpath -am "${temporary}/linker");${LIB:-}"

		# DMD's sc.ini may override LIB. DUB forwards DFLAGS to the linker too;
		# scope this explicit search path to source-tree builds, not packaging.
		# Use a short Windows path because DUB splits DFLAGS on whitespace.
		linker_path="$(cygpath -ams "${temporary}/linker")"
		[[ "${linker_path}" != *[[:space:]]* ]] || {
			echo 'DUB requires a whitespace-free temporary linker path' >&2
			exit 1
		}
		build_dflags+=" -L/LIBPATH:${linker_path}"
		export PATH="${native_sdk}/bin:${PATH}"
		export DUB_HOME="$(cygpath -am "${DUB_HOME}")"
		dub_options=(--arch=x86_64)
		dub_arch=x86_64
		if [[ "${LIBMPQ_D_ARCHITECTURE}" == arm64 ]]; then
			dub_options=(--arch=aarch64-windows-msvc)
			dub_arch=aarch64
		fi
		dub describe "${dub_options[@]}" --compiler="${LIBMPQ_D_DUB_COMPILER}" |
			jq -e --arg compiler "${LIBMPQ_D_COMPILER_NAME}" --arg arch "${dub_arch}" \
				'(.platform | index("windows")) != null and (.architecture - ["arm_hardfloat"]) == [$arch] and .compiler == $compiler'
		if [[ "${LIBMPQ_RUN_REGRESSIONS:-true}" == true ]]; then
			TMPDIR="$(cygpath -am "${temporary}")" \
			DFLAGS="${build_dflags}" \
				dub run --config=tests "${dub_options[@]}" --compiler="${LIBMPQ_D_DUB_COMPILER}"
		fi
	elif [[ "${LIBMPQ_D_OS}" == macos ]]; then
		sh autogen.sh
		./configure --prefix=/usr --enable-shared --disable-static
		/usr/bin/make -j"${jobs}" V=1
		if [[ "${LIBMPQ_RUN_REGRESSIONS:-true}" == true ]]; then
			/usr/bin/make check
		fi
		export LIBMPQ_NATIVE_ARCHITECTURE="${LIBMPQ_D_ARCHITECTURE}"
		export LIBMPQ_NATIVE_VERSION="${LIBMPQ_D_VERSION}"
		export LIBMPQ_NATIVE_BUILD_ENVIRONMENT="macos-$(sw_vers -productVersion)-${LIBMPQ_D_ARCHITECTURE}"

		# Reuse SDK installation, @rpath normalization, signing, and validation.
		bash scripts/build-c.sh macos
		bash scripts/test-c.sh macos \
			"release/libmpq-${LIBMPQ_D_VERSION}-macos-${LIBMPQ_D_ARCHITECTURE}.tar.gz" \
			tests/fixtures/mpq-v1-features.mpq "${LIBMPQ_D_ARCHITECTURE}"
		export LIBRARY_PATH="${project_root}/release/libmpq-${LIBMPQ_D_VERSION}-macos-${LIBMPQ_D_ARCHITECTURE}/lib"
		export DYLD_LIBRARY_PATH="${LIBRARY_PATH}"

		dub_arch="${LIBMPQ_D_ARCHITECTURE}"
		[[ "${dub_arch}" != arm64 ]] || dub_arch=aarch64
		dub describe --compiler="${LIBMPQ_D_DUB_COMPILER}" |
			jq -e --arg arch "${dub_arch}" \
				'(.platform | index("osx")) != null and (.architecture - ["arm_hardfloat"]) == [$arch]'
		if [[ "${LIBMPQ_RUN_REGRESSIONS:-true}" == true ]]; then
			dub build --config=tests --compiler="${LIBMPQ_D_DUB_COMPILER}"
			test "$(lipo -archs libmpq)" = "${LIBMPQ_D_ARCHITECTURE}"
			/usr/bin/arch -"${LIBMPQ_D_ARCHITECTURE}" \
				-e "DYLD_LIBRARY_PATH=${LIBRARY_PATH}" ./libmpq
		fi
	else
		sh autogen.sh
		./configure --prefix=/usr
		make -j"${jobs}" V=1
		export LIBRARY_PATH="${project_root}/src/.libs"
		export LD_LIBRARY_PATH="${project_root}/src/.libs"
		if [[ "${LIBMPQ_RUN_REGRESSIONS:-true}" == true ]]; then
			bash scripts/test-d.sh native-linux
		fi
	fi
	# Bash 3.2 (macOS) treats an empty array as unset under nounset.
	DFLAGS="${build_dflags}" dub build --config=library \
		${dub_options[@]+"${dub_options[@]}"} \
		--compiler="${LIBMPQ_D_DUB_COMPILER}" \
		--build=release
	build_d_package
)

# Assemble D binary package and validate its consumer
build_d_package() (
	set -euo pipefail

	: "${LIBMPQ_D_COMPILER_NAME:?LIBMPQ_D_COMPILER_NAME is required}"
	: "${LIBMPQ_D_DUB_COMPILER:?LIBMPQ_D_DUB_COMPILER is required}"
	: "${LIBMPQ_D_OS:?LIBMPQ_D_OS is required}"
	: "${LIBMPQ_D_VERSION:?LIBMPQ_D_VERSION is required}"
	: "${DC:?DC is required}"
	: "${LIBMPQ_D_ARCHITECTURE:?LIBMPQ_D_ARCHITECTURE is required}"

	archive_extension=tar.gz
	d_library_extension=a
	dub_options=()
	interface_options=()
	case "${LIBMPQ_D_OS}:${LIBMPQ_D_ARCHITECTURE}:$(uname -s)" in
	linux:x86_64:Linux | linux:aarch64:Linux)
		: "${LIBMPQ_D_LIBC:?LIBMPQ_D_LIBC is required}"
		package_platform="linux-${LIBMPQ_D_LIBC}-${LIBMPQ_D_ARCHITECTURE}"
		dub_os=linux
		dub_arch="${LIBMPQ_D_ARCHITECTURE}"
		elf_machine='Advanced Micro Devices X86-64'
		[[ "${dub_arch}" != aarch64 ]] || elf_machine=AArch64
		;;
	macos:x86_64:Darwin | macos:arm64:Darwin)
		: "${MACOSX_DEPLOYMENT_TARGET:?MACOSX_DEPLOYMENT_TARGET is required}"
		package_platform="macos-${LIBMPQ_D_ARCHITECTURE}"
		dub_os=osx
		dub_arch="${LIBMPQ_D_ARCHITECTURE}"
		[[ "${dub_arch}" != arm64 ]] || dub_arch=aarch64
		;;
	windows:x86_64:MINGW64_NT-* | windows:x86_64:MSYS_NT-* | windows:arm64:MINGW*_NT-* | windows:arm64:MSYS_NT-*)
		package_platform="windows-${LIBMPQ_D_ARCHITECTURE}"
		dub_os=windows
		dub_arch=x86_64
		archive_extension=zip
		d_library_extension=lib
		dub_options=(--arch=x86_64)
		interface_options=(-m64)
		msvc_arch=x64
		pe_machine=8664
		if [[ "${LIBMPQ_D_ARCHITECTURE}" == arm64 ]]; then
			[[ "${LIBMPQ_D_COMPILER_NAME}" == ldc ]] || {
				echo 'Windows ARM64 requires LDC' >&2
				exit 1
			}
			msvc_arch=arm64
			pe_machine=AA64
			dub_arch=aarch64
			dub_options=(--arch=aarch64-windows-msvc)
			interface_options=(-mtriple=aarch64-windows-msvc)
		fi
		;;
	*)
		echo "Unsupported D package platform or host: ${LIBMPQ_D_OS}/${LIBMPQ_D_ARCHITECTURE}/$(uname -s)" >&2
		exit 1
		;;
	esac
	if [[ "${LIBMPQ_D_OS}" == windows ]]; then
		native_arch="$(pwsh.exe -NoProfile -Command '[System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()' | tr -d '\r\n')"
		[[ "${native_arch,,}" == "${msvc_arch}" ]] || {
			echo 'Native Windows architecture mismatch' >&2
			exit 1
		}
	elif [[ "$(uname -m)" != "${LIBMPQ_D_ARCHITECTURE}" ]]; then
		echo "D package architecture ${LIBMPQ_D_ARCHITECTURE} does not match native host $(uname -m)" >&2
		exit 1
	fi

	readonly package_name="libmpq-d-${LIBMPQ_D_VERSION}"
	readonly package_dir="release/${package_name}"
	readonly interface_dir="release/interfaces"
	readonly object_dir="release/objects"
	readonly archive_name="${package_name}-${LIBMPQ_D_COMPILER_NAME}-${package_platform}.${archive_extension}"
	readonly dub_platform="${dub_os}-${dub_arch}-${LIBMPQ_D_COMPILER_NAME}"
	readonly packaged_d_library="libmpq-${LIBMPQ_D_COMPILER_NAME}.${d_library_extension}"
	export LIBMPQ_D_ELF_MACHINE="${elf_machine:-}"
	export LIBMPQ_D_PE_MACHINE="${pe_machine:-}"

	if [[ "${LIBMPQ_D_OS}" == macos ]]; then
		dub describe --compiler="${LIBMPQ_D_DUB_COMPILER}" |
			jq -e --arg arch "${dub_arch}" \
				'(.platform | index("osx")) != null and (.architecture - ["arm_hardfloat"]) == [$arch]'
	fi
	if [[ "${LIBMPQ_D_OS}" == windows ]]; then
		dub describe "${dub_options[@]}" --compiler="${LIBMPQ_D_DUB_COMPILER}" |
			jq -e --arg compiler "${LIBMPQ_D_COMPILER_NAME}" --arg arch "${dub_arch}" \
				'(.platform | index("windows")) != null and (.architecture - ["arm_hardfloat"]) == [$arch] and .compiler == $compiler'
	fi

	# Assemble the public D interfaces and binary-only DUB recipe.
	mkdir -p "${package_dir}/source/libmpq" "${package_dir}/tests" \
		"${package_dir}/lib" "${interface_dir}" "${object_dir}"

	"${DC}" ${interface_options[@]+"${interface_options[@]}"} -H -Hd="${interface_dir}" -od="${object_dir}" -c \
		bindings/d/source/libmpq/*.d
	cp "${interface_dir}"/*.di "${package_dir}/source/libmpq/"
	cp bindings/d/tests/main.d "${package_dir}/tests/"
	cp bindings/d/README.md COPYING COPYING.LESSER "${package_dir}/"

	compiler_version="$(${DC} --version | tr -d '\r' | sed -n '1p')"
	case "${LIBMPQ_D_COMPILER_NAME}" in
	dmd)
		toolchain_version="$(${DC} --version |
			sed -n 's/.*v\([0-9][0-9.]*\).*/\1/p')"
		;;
	ldc)
		toolchain_version="$(${DC} --version |
			grep -oE '\([0-9]+\.[0-9]+\.[0-9]+\)' |
			sed 's/[()]//g' | sed -n '1p')"
		;;
	*)
		echo "Unsupported compiler: ${LIBMPQ_D_COMPILER_NAME}" >&2
		exit 1
		;;
	esac
	test -n "${toolchain_version}"

	dub convert --recipe=dub.sdl --format=json --stdout |
		jq --arg version "${LIBMPQ_D_VERSION}" \
			--arg compiler "${LIBMPQ_D_COMPILER_NAME}" \
			--arg platform "${dub_platform}" \
			--arg os "${LIBMPQ_D_OS}" \
			--arg library "${packaged_d_library}" \
			--arg toolchain_version "${toolchain_version}" '
		.version = $version
		| .targetType = "sourceLibrary"
		| .sourcePaths = []
		| .importPaths = ["source"]
		| .sourceFiles = []
		| .["sourceFiles-" + $platform] = [
			("lib/" + $library)
		  ]
		| .["lflags-" + $platform] = ["-L$PACKAGE_DIR/lib"]
		| if $os == "windows" then
			.libs = [] | del(.["libs-windows"])
			| .["sourceFiles-" + $platform] += ["lib/libmpq.lib"]
			| .["lflags-" + $platform] = []
		  else . end
		| .toolchainRequirements =
			if $compiler == "dmd" then
				{dmd: ("==" + $toolchain_version), ldc: "no", gdc: "no"}
			else
				{dmd: "no", ldc: ("==" + $toolchain_version), gdc: "no"}
			end
		| del(.configurations)
	' >"${package_dir}/dub.json"

	# Stage the compiler-specific wrapper and its platform runtime libraries.
	if [[ "${LIBMPQ_D_OS}" == windows ]]; then
		d_library=mpq.lib
	else
		d_library="$(find . -maxdepth 1 -type f \
			\( -name 'liblibmpq.a' -o -name 'libmpq.a' \) -print -quit)"
	fi
	test -s "${d_library}"
	cp "${d_library}" "${package_dir}/lib/${packaged_d_library}"
	if [[ "${LIBMPQ_D_OS}" == linux ]]; then
		test -s src/.libs/libmpq.so
		cp -a src/.libs/libmpq.so* "${package_dir}/lib/"
		bash scripts/test-d.sh architecture "${package_dir}/lib/libmpq.so"

		soname="$(readelf -d "${package_dir}/lib/libmpq.so" |
			sed -n 's/.*SONAME.*\[\(.*\)\].*/\1/p')"
		test -n "${soname}"
		test -e "${package_dir}/lib/${soname}"

		libc_build_version="$(ldd --version 2>&1 |
			grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' |
			sed -n '1p' || true)"
		case "${LIBMPQ_D_LIBC}" in
		glibc)
			glibc_max_required_symbol="$(readelf --version-info \
				"${package_dir}/lib/${soname}" |
				grep -o 'GLIBC_[0-9.]*' | sort -Vu | tail -n 1 || true)"
			build_environment=ubuntu-24.04
			;;
		musl)
			glibc_max_required_symbol=none
			build_environment=alpine-3.22
			;;
		*)
			echo "Unsupported libc: ${LIBMPQ_D_LIBC}" >&2
			exit 1
			;;
		esac
	elif [[ "${LIBMPQ_D_OS}" == macos ]]; then
		native_sdk="release/libmpq-${LIBMPQ_D_VERSION}-macos-${LIBMPQ_D_ARCHITECTURE}"
		cp -a "${native_sdk}/lib/"libmpq*.dylib "${package_dir}/lib/"
		shared_library="${package_dir}/lib/libmpq.dylib"
		bash scripts/test-d.sh architecture "${shared_library}"
		bash scripts/test-d.sh macos-paths "${shared_library}"
		codesign --verify --strict "${shared_library}"
		dylib_id="$(otool -D "${shared_library}" | sed -n '2s/^[[:space:]]*//p')"
		[[ "${dylib_id}" == @rpath/libmpq.*.dylib ]]
		test -f "${package_dir}/lib/${dylib_id#@rpath/}"

		# The native SDK has already validated system dependencies, LC_RPATH,
		# the actual deployment target, and signatures before copying these files.
		grep -Fx "macos_deployment_target=${MACOSX_DEPLOYMENT_TARGET}" "${native_sdk}/BUILDINFO"
	else
		native_sdk="release/libmpq-${LIBMPQ_D_VERSION}-windows-msvc-${msvc_arch}"
		test -s "${native_sdk}/bin/mpq.dll"
		cp -a "${native_sdk}/bin" "${native_sdk}/licenses" "${package_dir}/"
		cp "${native_sdk}/lib/libmpq.lib" "${package_dir}/lib/"
		for binary in "${package_dir}/bin/"*.dll "${package_dir}/lib/libmpq.lib"; do
			bash scripts/test-d.sh architecture "${binary}"
		done
		if [[ "${LIBMPQ_RUN_REGRESSIONS:-true}" == true ]]; then
			bash scripts/test-d.sh architecture libmpq.exe
		fi
		test ! -e "${package_dir}/lib/mpq.lib"
	fi
	bash scripts/test-d.sh architecture "${package_dir}/lib/${packaged_d_library}"

	# Record the toolchain and runtime requirements of the packaged binaries.
	{
		echo "libmpq_version=${LIBMPQ_D_VERSION}"
		echo "compiler=${LIBMPQ_D_COMPILER_NAME}"
		echo "compiler_version=${compiler_version}"
		echo "architecture=${LIBMPQ_D_ARCHITECTURE}"
		echo "os=${LIBMPQ_D_OS}"
		if [[ "${LIBMPQ_D_OS}" == linux ]]; then
			echo "libc=${LIBMPQ_D_LIBC}"
			echo "libc_build_version=${libc_build_version}"
			echo "build_environment=${build_environment}"
			echo "glibc_max_required_symbol=${glibc_max_required_symbol}"
		elif [[ "${LIBMPQ_D_OS}" == macos ]]; then
			echo "macos_deployment_target=${MACOSX_DEPLOYMENT_TARGET}"
			echo "dylib_id=${dylib_id}"
		else
			echo 'native_toolchain=msvc'
			echo "vcpkg_triplet=${msvc_arch}-windows"
			if [[ "${LIBMPQ_D_ARCHITECTURE}" == arm64 ]]; then
				echo 'd_target=aarch64-windows-msvc'
				echo "compiler_host_architecture=${LIBMPQ_D_COMPILER_HOST_ARCHITECTURE:?Compiler host architecture is required}"
			fi
		fi
	} >"${package_dir}/BUILDINFO"

	if [[ "${LIBMPQ_D_OS}" == windows ]]; then
		archive_path="$(cygpath -aw "release/${archive_name}")"
		test ! -e "release/${archive_name}"
		(cd release && MSYS2_ARG_CONV_EXCL='*' MSYS_NO_PATHCONV=1 \
			7z.exe a -tzip "${archive_path}" "${package_name}")
		MSYS2_ARG_CONV_EXCL='*' MSYS_NO_PATHCONV=1 7z.exe t "${archive_path}"
	else
		tar -czf "release/${archive_name}" -C release "${package_name}"
	fi

	bash scripts/test-d.sh binary "${archive_name}" "${packaged_d_library}" \
		"${soname:-}" "${dylib_id:-}"
)

# Assemble and validate D source package
# The D source package recipe retains readonly command assignments.
# shellcheck disable=SC2155
build_d_source() (
	set -euo pipefail

	: "${LIBMPQ_D_VERSION:?LIBMPQ_D_VERSION is required}"

	readonly project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
	readonly package_name="libmpq-d-${LIBMPQ_D_VERSION}"
	readonly package_dir="${project_root}/release/${package_name}"
	readonly archive="${project_root}/release/${package_name}-source.tar.gz"
	readonly extracted="$(mktemp -d)"
	trap 'rm -rf -- "${extracted}"' EXIT

	cd "${project_root}"
	mkdir -p "${package_dir}/source" "${package_dir}/tests"
	cp -a bindings/d/source/. "${package_dir}/source/"
	cp bindings/d/tests/main.d "${package_dir}/tests/"
	cp bindings/d/README.md COPYING COPYING.LESSER "${package_dir}/"
	dub convert --recipe=dub.sdl --format=json --stdout |
		jq --arg version "${LIBMPQ_D_VERSION}" '
		.version = $version
		| .sourcePaths = ["source"]
		| .importPaths = ["source"]
		| .configurations |= map(
			if .name == "tests" then
				.sourcePaths = ["source", "tests"]
				| .importPaths = ["source", "tests"]
				| .mainSourceFile = "tests/main.d"
			else . end
		)
	' >"${package_dir}/dub.json"
	tar -czf "${archive}" -C "${project_root}/release" "${package_name}"
	tar -tzf "${archive}" |
		grep -E "^${package_name}/(dub\.json|source/libmpq/mpq\.d|tests/main\.d)$" >/dev/null
	tar -xzf "${archive}" -C "${extracted}"
	readonly source_root="${extracted}/${package_name}"
	jq -e --arg version "${LIBMPQ_D_VERSION}" \
		'.name == "libmpq" and .version == $version' \
		"${source_root}/dub.json" >/dev/null
	bash scripts/test-d.sh source "${source_root}"
)

# Assemble the thirteen validated inner D packages
build_d_assemble() (
	set -euxo pipefail
	package_name="libmpq-d-${LIBMPQ_D_VERSION}"
	mkdir -p release/package
	mapfile -t packages < <(find release/packages -type f \( -name "${package_name}-*.tar.gz" -o -name "${package_name}-*.zip" \) -printf '%f\n' | sort)
	expected=("${package_name}-source.tar.gz" "${package_name}-ldc-windows-arm64.zip")
	for libc in glibc musl; do
		for target in dmd:x86_64 ldc:x86_64 ldc:aarch64; do
			expected+=("${package_name}-${target%:*}-linux-${libc}-${target#*:}.tar.gz")
		done
	done
	for compiler in dmd ldc; do
		expected+=("${package_name}-${compiler}-windows-x86_64.zip")
	done
	for target in dmd:x86_64 ldc:x86_64 ldc:arm64; do
		expected+=("${package_name}-${target%:*}-macos-${target#*:}.tar.gz")
	done
	diff -u <(printf '%s\n' "${expected[@]}" | sort) <(printf '%s\n' "${packages[@]}")
	for package in "${packages[@]}"; do
		path="release/packages/${package}"
		if [[ ! -f "${path}" || -L "${path}" || ! -s "${path}" ]]; then
			echo "Expected a nonempty regular package file: ${path}" >&2
			exit 1
		fi
		cp "${path}" release/package/
	done
	(cd release/package && zip -q "../${package_name}.zip" ./*)
	unzip -t "release/${package_name}.zip"
	package="release/${package_name}.zip"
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
		"${LIBMPQ_D_VERSION}" "${tag}" "${commit}" "${package##*/}" \
		"$(stat -c '%s' -- "${package}")" "${digest}" >>release/package-manifest.tsv
)

case "${1:-}" in
binary)
	shift
	build_d_binary "$@"
	;;
package)
	shift
	build_d_package "$@"
	;;
source)
	shift
	build_d_source "$@"
	;;
assemble)
	shift
	build_d_assemble "$@"
	;;
*)
	printf 'Unsupported operation: %s\n' "${1:-}" >&2
	exit 2
	;;
esac
