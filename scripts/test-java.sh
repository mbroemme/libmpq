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

# Validate Java distribution ZIP and JAR consumer
# The Java consumer recipe retains readonly command assignments.
# shellcheck disable=SC2155
test_java_package() (
	set -euo pipefail

	if (($# < 3 || $# > 4)); then
		printf 'Usage: %s JAVA_RELEASE_ZIP VERSION NATIVE_LIBRARY_DIR [FIXTURE]\n' \
			"${BASH_SOURCE[0]}" >&2
		exit 2
	fi

	readonly release_zip=$1
	readonly expected_version=$2
	readonly native_directory=$3
	readonly project_root="$(
		cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd
	)"
	readonly fixture=${4:-"${project_root}/tests/fixtures/mpq-v1-features.mpq"}

	for path in "${release_zip}" "${native_directory}" "${fixture}"; do
		if [[ ! -e "${path}" ]]; then
			printf 'Required path does not exist: %s\n' "${path}" >&2
			exit 1
		fi
	done

	readonly temporary_directory="$(mktemp -d)"
	trap 'rm -rf -- "${temporary_directory}"' EXIT

	readonly package_directory="${temporary_directory}/package"
	readonly consumer_directory="${temporary_directory}/consumer"
	mkdir -p "${package_directory}" "${consumer_directory}"
	unzip -q "${release_zip}" -d "${package_directory}"

	readonly runtime_jar="${package_directory}/libmpq-java-${expected_version}.jar"
	readonly sources_jar="${package_directory}/libmpq-java-${expected_version}-sources.jar"
	readonly javadoc_jar="${package_directory}/libmpq-java-${expected_version}-javadoc.jar"
	for package_file in \
		"${runtime_jar}" \
		"${sources_jar}" \
		"${javadoc_jar}" \
		"${package_directory}/COPYING" \
		"${package_directory}/COPYING.LESSER" \
		"${package_directory}/README.md"; do
		test -s "${package_file}"
	done

	readonly native_library="${native_directory}/libmpq.so"
	if [[ ! -e "${native_library}" ]]; then
		printf 'Packaged consumer native library does not exist: %s\n' \
			"${native_library}" >&2
		exit 1
	fi

	cat >"${consumer_directory}/Consumer.java" <<'EOF'
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import org.libmpq.Archive;
import org.libmpq.Mpq;

public final class Consumer {
    private Consumer() { }

    public static void main(String[] arguments) throws Exception {
        if (arguments.length != 3) {
            throw new IllegalArgumentException("expected version, fixture, and entry name");
        }

        String expectedVersion = arguments[0];
        Path fixture = Path.of(arguments[1]);
        String entryName = arguments[2];
        if (!expectedVersion.equals(Mpq.version())) {
            throw new AssertionError("native version mismatch: expected "
                                     + expectedVersion + ", got " + Mpq.version());
        }

        try (Archive archive = Archive.open(fixture)) {
            int number = archive.fileNumber(entryName);
            byte[] data = archive.readFile(number);
            if (!new String(data, StandardCharsets.UTF_8).contains("libmpq")) {
                throw new AssertionError("fixture payload was not read correctly");
            }
            if (archive.readBlock(number, 0).length == 0) {
                throw new AssertionError("fixture block was unexpectedly empty");
            }
        }
    }
}
EOF

	javac -cp "${runtime_jar}" -d "${consumer_directory}" \
		"${consumer_directory}/Consumer.java"

	run_consumer() {
		local mode=$1
		shift
		printf 'Testing packaged Java consumer (%s loading)...\n' "${mode}"
		"$@" --enable-native-access=ALL-UNNAMED \
			-cp "${consumer_directory}:${runtime_jar}" \
			Consumer "${expected_version}" "${fixture}" overview.txt
	}

	run_consumer explicit \
		java "-Dorg.libmpq.library=${native_library}"

	run_consumer loader \
		env -u JAVA_TOOL_OPTIONS "LD_LIBRARY_PATH=${native_directory}" java
)

# Validate Java against an installed C SDK
test_java_sdk() (
	set -euo pipefail

	fail() {
		printf '%s\n' "$*" >&2
		exit 1
	}

	if [[ $# -ne 3 ]]; then
		printf 'Usage: %s SDK VERSION {x86_64|aarch64}\n' "${BASH_SOURCE[0]}" >&2
		exit 2
	fi

	sdk=$1
	version=$2
	architecture=$3
	[[ "${version}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "Expected an X.Y.Z SDK version"
	case "${architecture}" in
	x86_64 | aarch64) ;;
	*) fail "Unsupported SDK architecture: ${architecture}" ;;
	esac

	platform="$(uname -s)"
	case "${platform}" in
	Linux) relative_library=lib/libmpq.so ;;
	Darwin) relative_library=lib/libmpq.dylib ;;
	MINGW* | MSYS*)
		relative_library=bin/mpq.dll
		sdk="$(cygpath -au "${sdk}")"
		;;
	*) fail "Unsupported SDK platform: ${platform}" ;;
	esac

	[[ -d "${sdk}" ]] || fail "Missing SDK directory: ${sdk}"
	sdk="$(cd -- "${sdk}" && pwd -P)"
	library="${sdk}/${relative_library}"
	[[ -f "${library}" ]] || fail "Missing SDK library: ${library}"
	if ! java="$(type -P java)" || ! javac="$(type -P javac)"; then
		fail "java and javac from a JDK 22 or newer are required"
	fi
	java="$(cd -- "${java%/*}" && pwd -P)/${java##*/}"
	javac="$(cd -- "${javac%/*}" && pwd -P)/${javac##*/}"
	root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
	temporary="$(mktemp -d)"
	trap 'rm -rf -- "${temporary}"' EXIT

	native_path() {
		case "${platform}" in
		MINGW* | MSYS*) cygpath -am "$1" ;;
		*) printf '%s\n' "$1" ;;
		esac
	}

	unset JAVA_TOOL_OPTIONS _JAVA_OPTIONS JDK_JAVA_OPTIONS
	unset LD_LIBRARY_PATH DYLD_LIBRARY_PATH DYLD_FALLBACK_LIBRARY_PATH
	runtime_path=${PATH}
	case "${platform}" in
	MINGW* | MSYS*)
		export MSYS2_ARG_CONV_EXCL='*' MSYS_NO_PATHCONV=1
		system="$(cygpath -au "${SystemRoot:-${SYSTEMROOT:?Missing Windows system directory}}")"
		# Git Bash converts PATH itself when launching the native JVM.
		runtime_path="${library%/*}:${system}/System32:${system}"
		;;
	esac

	find "${root}/bindings/java/src/main/java" -name '*.java' -type f -print0 >"${temporary}/sources"
	sources=()
	while IFS= read -r -d '' source; do
		sources+=("$(native_path "${source}")")
	done <"${temporary}/sources"
	sources+=("$(native_path "${root}/bindings/java/src/test/java/org/libmpq/JavaSdkSmoke.java")")
	classes="$(native_path "${temporary}")"
	"${javac}" --release 22 -d "${classes}" "${sources[@]}"

	run_smoke() {
		local directory=$1
		shift
		PATH="${runtime_path}" \
			"${java}" --enable-native-access=ALL-UNNAMED \
			"-Djava.library.path=${directory}" "$@" -cp "${classes}" \
			org.libmpq.JavaSdkSmoke "${version}" "${architecture}"
	}

	(
		cd -- "${temporary}"
		mkdir override-test
		touch "override-test/${library##*/}"
		decoy="$(native_path "${temporary}/override-test")"
		printf 'Testing default loading of %s\n' "${library}"
		run_smoke "$(native_path "${library%/*}")"
		printf 'Checking that default lookup rejects the decoy\n'
		if run_smoke "${decoy}" >decoy.log 2>&1; then
			fail "Default lookup unexpectedly accepted the decoy"
		fi
		if ! grep -q 'UnsatisfiedLinkError' decoy.log; then
			cat decoy.log >&2
			fail "Default lookup failed without a native library load error"
		fi
		printf 'Testing explicit loading of %s with a decoy on the default path\n' "${library}"
		run_smoke "${decoy}" "-Dorg.libmpq.library=$(native_path "${library}")"
	)
)

case "${1:-}" in
package)
	shift
	test_java_package "$@"
	;;
sdk)
	shift
	test_java_sdk "$@"
	;;
*)
	printf 'Unsupported operation: %s\n' "${1:-}" >&2
	exit 2
	;;
esac
