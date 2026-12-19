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

# Build native library, Maven artifacts and Java ZIP
# The Java package recipe retains readonly command assignments.
# shellcheck disable=SC2155
build_java_package() (
	set -euo pipefail

	readonly project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
	readonly output_dir="${project_root}/bindings/java/target"
	cd "${project_root}"

	if command -v nproc >/dev/null 2>&1; then
		jobs="$(nproc)"
	else
		jobs="$(getconf _NPROCESSORS_ONLN)"
	fi

	sh autogen.sh
	./configure --prefix=/usr
	make -j"${jobs}" V=1

	readonly native_directory="${project_root}/src/.libs"
	readonly native_library="${native_directory}/libmpq.so"
	test -e "${native_library}"

	maven_test_options=()
	if [[ "${LIBMPQ_RUN_REGRESSIONS:-true}" == false ]]; then
		# The release package contains the same production JARs and POM.
		maven_test_options=(-Dmaven.test.skip=true)
	fi
	mvn -B -f bindings/java/pom.xml -Prelease-artifacts clean package \
		"${maven_test_options[@]}" \
		-Dorg.libmpq.library="${native_library}" \
		-Dlibmpq.sourceDir="${project_root}"

	version="$(mvn -q -f bindings/java/pom.xml \
		help:evaluate -Dexpression=project.version -DforceStdout)"
	test -n "${version}"
	if [[ -n "${LIBMPQ_JAVA_EXPECTED_VERSION:-}" ]]; then
		test "${version}" = "${LIBMPQ_JAVA_EXPECTED_VERSION}" || {
			printf 'Maven version %s does not match expected version %s.\n' \
				"${version}" "${LIBMPQ_JAVA_EXPECTED_VERSION}" >&2
			exit 1
		}
	fi

	readonly runtime_jar="${output_dir}/libmpq-java-${version}.jar"
	readonly sources_jar="${output_dir}/libmpq-java-${version}-sources.jar"
	readonly javadoc_jar="${output_dir}/libmpq-java-${version}-javadoc.jar"
	for artifact in "${runtime_jar}" "${sources_jar}" "${javadoc_jar}"; do
		test -s "${artifact}"
	done

	readonly package_dir="$(mktemp -d)"
	trap 'rm -rf -- "${package_dir}"' EXIT
	cp "${runtime_jar}" "${sources_jar}" "${javadoc_jar}" \
		COPYING COPYING.LESSER bindings/java/README.md "${package_dir}/"
	readonly release_zip="${output_dir}/libmpq-java-${version}.zip"
	(
		cd "${package_dir}"
		zip -q "${release_zip}" ./*
	)
	unzip -t "${release_zip}"
	scripts/test-java.sh package "${release_zip}" "${version}" "${native_directory}"
)

# Record validated Java distribution provenance
build_java_manifest() (
	set -euo pipefail
	version="$(mvn -q -f bindings/java/pom.xml help:evaluate -Dexpression=project.version -DforceStdout)"
	test -n "${version}"
	tag=''
	if [[ "${GITHUB_REF}" == refs/tags/* ]]; then tag="${GITHUB_REF_NAME}"; fi
	commit="$(git rev-parse HEAD)"
	files=(
		"bindings/java/target/libmpq-java-${version}.zip"
		"bindings/java/target/libmpq-java-${version}.jar"
		"bindings/java/target/libmpq-java-${version}-sources.jar"
		"bindings/java/target/libmpq-java-${version}-javadoc.jar"
		bindings/java/pom.xml
	)
	printf 'version\ttag\tcommit\tfilename\tbytes\tsha256\n' \
		>bindings/java/target/package-manifest.tsv
	for path in "${files[@]}"; do
		if [[ ! -f "${path}" || -L "${path}" || ! -s "${path}" ]]; then
			echo "Expected a nonempty regular package file: ${path}" >&2
			exit 1
		fi
		read -r digest _ < <(sha256sum -- "${path}")
		printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
			"${version}" "${tag}" "${commit}" "${path#bindings/java/}" \
			"$(stat -c '%s' -- "${path}")" "${digest}" \
			>>bindings/java/target/package-manifest.tsv
	done
)

case "${1:-}" in
package)
	shift
	build_java_package "$@"
	;;
manifest)
	shift
	build_java_manifest "$@"
	;;
*)
	printf 'Unsupported operation: %s\n' "${1:-}" >&2
	exit 2
	;;
esac
