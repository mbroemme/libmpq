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

# Shared release context and byte-safe GitHub asset operations.
release_require_context() {
	: "${GH_REPO:?GH_REPO is required}"
	: "${RELEASE_VERSION:?RELEASE_VERSION is required}"
	: "${RELEASE_TAG:?RELEASE_TAG is required}"
	: "${GITHUB_REF_NAME:?GITHUB_REF_NAME is required}"
	[[ "${RELEASE_VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
		echo 'Invalid release version' >&2
		return 1
	}
	[[ "${RELEASE_TAG}" == "v${RELEASE_VERSION}" && "${GITHUB_REF_NAME}" == "${RELEASE_TAG}" &&
		"${GITHUB_REF}" == "refs/tags/${RELEASE_TAG}" ]] || {
		echo 'Release tag and version differ' >&2
		return 1
	}
	local local_commit remote_commit
	if ! local_commit="$(git rev-parse "${RELEASE_TAG}^{commit}")"; then
		echo 'Cannot peel local release tag' >&2
		return 1
	fi
	[[ "${local_commit}" =~ ^[0-9a-f]{40}$ && "${local_commit}" == "$(git rev-parse HEAD)" ]] || {
		echo 'Checkout differs from peeled tag commit' >&2
		return 1
	}
	# target_commitish does not establish the commit of an existing tag.
	if ! remote_commit="$(gh api "repos/${GH_REPO}/commits/${RELEASE_TAG}" --jq .sha)"; then
		echo 'Cannot resolve remote release tag' >&2
		return 1
	fi
	[[ "${remote_commit}" == "${local_commit}" ]] || {
		echo 'Remote tag commit differs from checkout' >&2
		return 1
	}
	if [[ -n "${RELEASE_COMMIT:-}" && "${RELEASE_COMMIT}" != "${local_commit}" ]]; then
		echo 'Coordinator commit differs from tag commit' >&2
		return 1
	fi
	RELEASE_COMMIT="${local_commit}"
	export RELEASE_COMMIT
}

release_read_id() {
	: "${RELEASE_ID:?RELEASE_ID is required}"
	[[ "${RELEASE_ID}" =~ ^[1-9][0-9]*$ ]] || {
		echo 'Invalid release ID' >&2
		return 1
	}
	if ! gh api "repos/${GH_REPO}/releases/${RELEASE_ID}" >"${1}"; then
		echo 'Cannot retrieve release by ID' >&2
		return 1
	fi
	if ! jq -e --arg tag "${RELEASE_TAG}" --argjson id "${RELEASE_ID}" \
		'.id == $id and .tag_name == $tag and .draft == false and
		.immutable == false and (.published_at | type == "string" and length > 0)' "${1}" >/dev/null; then
		echo 'Release ID, tag, published state or mutability is invalid' >&2
		return 1
	fi
}

release_read_assets() {
	gh api "repos/${GH_REPO}/releases/${RELEASE_ID}/assets?per_page=100" >"${1}"
	jq -e 'type == "array" and length < 100 and
		([.[].name] | length == (unique | length)) and
		all(.[]; (.name | type == "string") and (.size | type == "number"))' "${1}" >/dev/null || {
		echo 'Duplicate or truncated release asset inventory' >&2
		return 1
	}
}

release_regular_file() {
	if [[ ! -f "${1}" || -L "${1}" || ! -s "${1}" ]]; then
		printf 'Expected a nonempty regular file: %s\n' "${1}" >&2
		return 1
	fi
}

release_download_asset() {
	local name="${1}" directory="${2}"
	[[ ! -e "${directory}/${name}" ]] || {
		echo "Existing local asset: ${name}" >&2
		return 1
	}
	gh release download "${GITHUB_REF_NAME}" --pattern "${name}" --dir "${directory}"
	release_regular_file "${directory}/${name}"
}

release_upload_or_reuse() {
	local name="${1}" path="${2}" assets="${3}" temporary count
	release_regular_file "${path}"
	count="$(jq --arg name "${name}" '[.[] | select(.name == $name)] | length' "${assets}")"
	[[ "${count}" -le 1 ]] || {
		echo "Duplicate release asset: ${name}" >&2
		return 1
	}
	if [[ "${count}" -eq 0 ]]; then
		gh release upload "${GITHUB_REF_NAME}" "${path}"
	fi
	temporary="$(mktemp -d)"
	if ! release_download_asset "${name}" "${temporary}" || ! cmp -s "${path}" "${temporary}/${name}"; then
		rm -rf -- "${temporary}"
		echo "Conflicting release asset: ${name}" >&2
		return 1
	fi
	rm -rf -- "${temporary}"
}

release_asset_names() {
	jq -r '.[].name' "${1}" | LC_ALL=C sort
}

# The caller supplies its exact artifact inventory; only the TSV mechanics are shared.
release_validate_manifest() {
	local root="${1}" manifest="${2}" header filename version tag commit bytes digest path
	local index=0 expected=() actual=() expected_paths=()
	shift 2
	expected=("${@}")
	release_regular_file "${root}/${manifest}"
	exec 3<"${root}/${manifest}"
	IFS= read -r header <&3
	[[ "${header}" == $'version\ttag\tcommit\tfilename\tbytes\tsha256' ]] || {
		echo 'Invalid package manifest schema' >&2
		exec 3<&-
		return 1
	}
	while IFS=$'\t' read -r version tag commit filename bytes digest <&3; do
		[[ "${index}" -lt "${#expected[@]}" && "${filename}" == "${expected[index]}" &&
			"${version}" == "${RELEASE_VERSION}" && "${tag}" == "${GITHUB_REF_NAME}" &&
			"${commit}" == "${RELEASE_COMMIT}" && "${bytes}" =~ ^[1-9][0-9]*$ &&
			"${digest}" =~ ^[0-9a-f]{64}$ ]] || {
			echo "Invalid package manifest row: ${filename}" >&2
			exec 3<&-
			return 1
		}
		path="${root}/${filename}"
		release_regular_file "${path}" || {
			exec 3<&-
			return 1
		}
		[[ "$(stat -c '%s' -- "${path}")" == "${bytes}" &&
		"$(sha256sum -- "${path}" | awk '{print $1}')" == "${digest}" ]] || {
			echo "Package bytes differ from manifest: ${path}" >&2
			exec 3<&-
			return 1
		}
		index=$((index + 1))
	done
	exec 3<&-
	[[ "${index}" -eq "${#expected[@]}" ]] || {
		echo 'Incomplete package manifest' >&2
		return 1
	}
	expected_paths=("${expected[@]}" "${manifest}")
	mapfile -t actual < <(find "${root}" -mindepth 1 ! -type d -printf '%P\n' | LC_ALL=C sort)
	diff -u <(printf '%s\n' "${expected_paths[@]}" | LC_ALL=C sort) \
		<(printf '%s\n' "${actual[@]}") || {
		echo 'Unexpected artifact file' >&2
		return 1
	}
}
# Validate tag syntax and the two project version declarations.
release_validate_tag() {
	local tag autoconf_version cmake_version
	tag="${RELEASE_TAG:-}"
	if [[ ! "${tag}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ || "${GITHUB_REF:-}" != "refs/tags/${tag}" || "${GITHUB_REF_NAME:-}" != "${tag}" ]]; then
		printf 'Release requires an exact vX.Y.Z tag.\n' >&2
		return 1
	fi
	RELEASE_VERSION="${tag#v}"
	autoconf_version="$(sed -nE 's/^AC_INIT\(\[libmpq\],[[:space:]]*\[([^]]+)\].*/\1/p' configure.ac)"
	cmake_version="$(sed -nE 's/^project\(libmpq VERSION ([0-9.]+) LANGUAGES C\).*/\1/p' CMakeLists.txt)"
	if [[ "${RELEASE_VERSION}" != "${autoconf_version}" ]] ||
		[[ "${RELEASE_VERSION}" != "${cmake_version}" ]]; then
		printf 'Tag %s must match AC_INIT (%s) and CMake (%s).\n' \
			"${tag}" "${autoconf_version}" "${cmake_version}" >&2
		return 1
	fi
	export RELEASE_VERSION
}

# Reject invalid commands before using credentials or the GitHub API.
case "${1:-}" in
validate | finalize)
	if [[ "$#" -ne 1 ]]; then
		echo "${1} takes no arguments" >&2
		exit 2
	fi
	;;
publish)
	if [[ "$#" -ne 2 ]]; then
		echo 'publish requires exactly one language' >&2
		exit 2
	fi
	case "${2}" in
	c | d | java | python) ;;
	*)
		echo "Unsupported publication language: ${2}" >&2
		exit 2
		;;
	esac
	;;
*)
	echo 'Usage: release.sh {validate|publish {c|d|java|python}|finalize}' >&2
	exit 2
	;;
esac

if [[ "${1}" == validate ]]; then
	release_validate_tag
fi
release_require_context
temporary="$(mktemp -d)"
trap 'rm -rf -- "${temporary}"' EXIT

# The release coordinator, not a publisher, owns this complete allowlist.
package_names=(
	"libmpq-${RELEASE_VERSION}.tar.bz2"
	"libmpq-${RELEASE_VERSION}.tar.gz"
	"libmpq-${RELEASE_VERSION}-linux-glibc-aarch64.tar.gz"
	"libmpq-${RELEASE_VERSION}-linux-glibc-x86_64.tar.gz"
	"libmpq-${RELEASE_VERSION}-linux-musl-aarch64.tar.gz"
	"libmpq-${RELEASE_VERSION}-linux-musl-x86_64.tar.gz"
	"libmpq-${RELEASE_VERSION}-macos-arm64.tar.gz"
	"libmpq-${RELEASE_VERSION}-macos-x86_64.tar.gz"
	"libmpq-${RELEASE_VERSION}-windows-mingw-aarch64.zip"
	"libmpq-${RELEASE_VERSION}-windows-mingw-x86_64.zip"
	"libmpq-${RELEASE_VERSION}-windows-msvc-arm64.zip"
	"libmpq-${RELEASE_VERSION}-windows-msvc-x64.zip"
	"libmpq-d-${RELEASE_VERSION}.zip"
	"libmpq-java-${RELEASE_VERSION}.zip"
	"libmpq-python-${RELEASE_VERSION}.zip"
)
signing_names=(SHA256SUMS SHA256SUMS.asc libmpq-release-signing-key.asc)
mapfile -t package_names < <(printf '%s\n' "${package_names[@]}" | LC_ALL=C sort)
mapfile -t all_names < <(printf '%s\n' "${package_names[@]}" "${signing_names[@]}" | LC_ALL=C sort)

release_check_names() {
	local assets="${1}" name
	while IFS= read -r name; do
		[[ -z "${name}" ]] && continue
		if ! printf '%s\n' "${all_names[@]}" | grep -Fxq -- "${name}"; then
			echo "Unexpected release asset: ${name}" >&2
			return 1
		fi
	done < <(release_asset_names "${assets}")
}

# Require the latest branch-push CI run for this exact commit to have passed.
# The workflow-file endpoint identifies ci.yml; all attempts remain visible
# because the request does not filter on conclusion or status.
release_require_ci_success() {
	local page=1 seen=0 total=0 expected_total=-1 count response latest
	: >"${temporary}/ci-runs.jsonl"
	while :; do
		response="${temporary}/ci-page-${page}.json"
		if ! gh api "repos/${GH_REPO}/actions/workflows/ci.yml/runs?head_sha=${RELEASE_COMMIT}&event=push&per_page=100&page=${page}" >"${response}"; then
			echo 'Cannot retrieve ordinary CI workflow runs' >&2
			return 1
		fi
		if ! jq -e --arg sha "${RELEASE_COMMIT}" '
			(.total_count | type == "number" and . >= 0 and . <= 1000) and
			(.workflow_runs | type == "array" and length <= 100) and
			all(.workflow_runs[];
				.head_sha == $sha and .event == "push" and
				(.path | type == "string" and startswith(".github/workflows/ci.yml@")) and
				(.head_branch | type == "string" and length > 0) and
				(.id | type == "number" and . > 0) and
				(.run_number | type == "number" and . > 0) and
				(.run_attempt | type == "number" and . > 0) and
				(.status | type == "string") and
				(.conclusion == null or (.conclusion | type == "string")))
		' "${response}" >/dev/null; then
			echo 'Invalid ordinary CI workflow-run response' >&2
			return 1
		fi
		if ! count="$(jq -r '.workflow_runs | length' "${response}")" ||
			! total="$(jq -r '.total_count' "${response}")"; then
			echo 'Cannot count ordinary CI workflow runs' >&2
			return 1
		fi
		if ((expected_total < 0)); then
			expected_total="${total}"
		elif ((total != expected_total)); then
			echo 'Ordinary CI workflow-run inventory changed during pagination' >&2
			return 1
		fi
		if ! jq -c '.workflow_runs[] | {id,run_number,run_attempt,status,conclusion}' \
			"${response}" >>"${temporary}/ci-runs.jsonl"; then
			echo 'Cannot parse ordinary CI workflow runs' >&2
			return 1
		fi
		seen=$((seen + count))
		if ((seen > total)); then
			echo 'Ordinary CI workflow-run inventory exceeds reported total' >&2
			return 1
		fi
		if ((seen == total)); then
			break
		fi
		if ((count == 0 || page >= 10)); then
			echo 'Incomplete ordinary CI workflow-run inventory' >&2
			return 1
		fi
		page=$((page + 1))
	done
	if ((seen == 0)); then
		echo 'No ordinary branch-push CI run qualifies the release commit' >&2
		return 1
	fi
	if ! latest="$(jq -sc 'max_by(.run_number, .run_attempt, .id)' "${temporary}/ci-runs.jsonl")"; then
		echo 'Cannot select latest ordinary CI run' >&2
		return 1
	fi
	if ! jq -e '.status == "completed" and .conclusion == "success"' <<<"${latest}" >/dev/null; then
		echo 'Latest ordinary CI run for the release commit is not a completed success' >&2
		return 1
	fi
	printf 'Qualified by ordinary CI run %s, attempt %s\n' \
		"$(jq -r .id <<<"${latest}")" "$(jq -r .run_attempt <<<"${latest}")"
}

# The published release event identifies the exact release; verify its current state.
release_validate() {
	release_read_id "${temporary}/release.json"
	release_read_assets "${temporary}/assets.json"
	release_check_names "${temporary}/assets.json"
	release_require_ci_success
	printf 'version=%s\nrelease_id=%s\ncommit=%s\n' \
		"${RELEASE_VERSION}" "${RELEASE_ID}" "${RELEASE_COMMIT}" >>"${GITHUB_OUTPUT:?GITHUB_OUTPUT is required}"
	printf 'Validated published mutable release %s (ID %s)\n' "${RELEASE_TAG}" "${RELEASE_ID}"
}

# Validate one language's complete build artifact before asset publication.
release_publish() {
	local language="${1}" root manifest name package_name
	local -a expected_names=()

	release_read_id "${temporary}/release.json"
	release_read_assets "${temporary}/assets.json"
	release_check_names "${temporary}/assets.json"

	case "${language}" in
	c)
		root=release/c
		manifest=package-manifest.tsv
		expected_names=("${package_names[@]:0:12}")
		;;
	d)
		root=release/d
		manifest=package-manifest.tsv
		expected_names=("libmpq-d-${RELEASE_VERSION}.zip")
		;;
	java)
		root=release/java
		manifest=target/package-manifest.tsv
		package_name="libmpq-java-${RELEASE_VERSION}"
		expected_names=(
			"target/${package_name}.zip"
			"target/${package_name}.jar"
			"target/${package_name}-sources.jar"
			"target/${package_name}-javadoc.jar"
			pom.xml
		)
		;;
	python)
		root=release/python
		manifest=package-manifest.tsv
		expected_names=("libmpq-python-${RELEASE_VERSION}.zip")
		;;
	esac

	release_validate_manifest "${root}" "${manifest}" "${expected_names[@]}"
	mkdir -p "publication/${language}"
	if [[ "${language}" == java ]]; then
		name="${package_name}.zip"
		release_upload_or_reuse "${name}" "${root}/target/${name}" "${temporary}/assets.json"
		{
			head -n 1 "${root}/${manifest}"
			sed -n '2p' "${root}/${manifest}" | sed 's@\ttarget/@\t@'
		} >"publication/${language}/package-manifest.tsv"
		return
	fi

	for name in "${expected_names[@]}"; do
		release_upload_or_reuse "${name}" "${root}/${name}" "${temporary}/assets.json"
	done
	cp "${root}/${manifest}" "publication/${language}/package-manifest.tsv"
}

# Consume only the four small, already verified publisher manifests.
release_read_publication_manifests() {
	local family path version tag commit filename bytes digest expected_count count=0
	printf 'version\ttag\tcommit\tfilename\tbytes\tsha256\n' >"${temporary}/expected.tsv"
	for family in c d java python; do
		path="publication/${family}/package-manifest.tsv"
		release_regular_file "${path}"
		[[ "$(head -n 1 "${path}")" == $'version\ttag\tcommit\tfilename\tbytes\tsha256' ]] || {
			echo "Invalid publication manifest: ${family}" >&2
			return 1
		}
		expected_count=1
		[[ "${family}" == c ]] && expected_count=12
		[[ "$(($(wc -l <"${path}") - 1))" -eq "${expected_count}" ]] || {
			echo "Wrong publication manifest row count: ${family}" >&2
			return 1
		}
		while IFS=$'\t' read -r version tag commit filename bytes digest; do
			[[ "${version}" == "${RELEASE_VERSION}" && "${tag}" == "${GITHUB_REF_NAME}" &&
				"${commit}" == "${RELEASE_COMMIT}" && "${bytes}" =~ ^[1-9][0-9]*$ &&
				"${digest}" =~ ^[0-9a-f]{64}$ ]] || {
				echo "Invalid publication manifest row: ${family}" >&2
				return 1
			}
			case "${family}" in
			c) [[ "${filename}" == "${package_names[count]}" ]] ;;
			d) [[ "${filename}" == "libmpq-d-${RELEASE_VERSION}.zip" ]] ;;
			java) [[ "${filename}" == "libmpq-java-${RELEASE_VERSION}.zip" ]] ;;
			python) [[ "${filename}" == "libmpq-python-${RELEASE_VERSION}.zip" ]] ;;
			esac || {
				echo "Unexpected publication filename: ${filename}" >&2
				return 1
			}
			printf '%s\t%s\t%s\t%s\t%s\t%s\n' "${version}" "${tag}" "${commit}" "${filename}" "${bytes}" "${digest}" >>"${temporary}/expected.tsv"
			count=$((count + 1))
		done < <(tail -n +2 "${path}")
	done
	[[ "${count}" -eq 15 ]] || {
		echo 'Incomplete publication manifests' >&2
		return 1
	}
	[[ "$(find publication -type f | wc -l)" -eq 4 ]] || {
		echo 'Unexpected publication manifest file' >&2
		return 1
	}
	LC_ALL=C sort -t $'\t' -k4,4 "${temporary}/expected.tsv" >"${temporary}/expected.sorted"
	mv "${temporary}/expected.sorted" "${temporary}/expected.tsv"
}

release_download_packages() {
	local manifest_path="${1}" assets="${2}" filename bytes digest version tag commit api_size
	mkdir -p "${temporary}/packages"
	while IFS=$'\t' read -r version tag commit filename bytes digest; do
		[[ "${filename}" == filename ]] && continue
		api_size="$(jq -r --arg name "${filename}" '.[] | select(.name == $name) | .size' "${assets}")"
		[[ "${api_size}" == "${bytes}" ]] || {
			echo "Release asset size mismatch: ${filename}" >&2
			return 1
		}
		release_download_asset "${filename}" "${temporary}/packages"
		[[ "$(stat -c %s "${temporary}/packages/${filename}")" == "${bytes}" &&
		"$(sha256sum "${temporary}/packages/${filename}" | awk '{print $1}')" == "${digest}" ]] || {
			echo "Release asset digest mismatch: ${filename}" >&2
			return 1
		}
	done <"${manifest_path}"
	(cd "${temporary}/packages" && sha256sum "${package_names[@]}") >"${temporary}/SHA256SUMS"
}

# Import only the published public key into a fresh consumer keyring.
release_verify_consumer_signature() {
	local public_key="${1}" signature="${2}" checksums="${3}" expected_fingerprint="${4}"
	local consumer status primary signer
	consumer="$(mktemp -d)"
	chmod 700 "${consumer}"
	if ! gpg --homedir "${consumer}" --batch --import "${public_key}" >/dev/null 2>&1; then
		rm -rf -- "${consumer}"
		echo 'Cannot import published public key' >&2
		return 1
	fi
	primary="$(gpg --homedir "${consumer}" --batch --with-colons --fingerprint --list-keys 2>/dev/null |
		awk -F: '$1 == "pub" { expect=1; next } expect && $1 == "fpr" { print $10; exit }')"
	if [[ "${primary}" != "${expected_fingerprint}" ||
		"$(gpg --homedir "${consumer}" --batch --with-colons --list-keys 2>/dev/null |
			awk -F: '$1 == "pub" { count++ } END { print count+0 }')" != 1 ]]; then
		rm -rf -- "${consumer}"
		echo 'Published public key has wrong primary fingerprint' >&2
		return 1
	fi
	status="${consumer}/status"
	if ! gpg --homedir "${consumer}" --batch --status-fd 1 --verify "${signature}" "${checksums}" >"${status}" 2>/dev/null; then
		rm -rf -- "${consumer}"
		echo 'Detached signature is invalid' >&2
		return 1
	fi
	# VALIDSIG's first fingerprint may identify a signing subkey. Its final
	# fingerprint identifies the trusted primary key that owns that subkey.
	signer="$(awk '$1 == "[GNUPG:]" && $2 == "VALIDSIG" { print $3 " " $NF }' "${status}")"
	if [[ ! "${signer}" =~ ^[0-9A-Fa-f]{40,64}\ ${expected_fingerprint}$ ]]; then
		rm -rf -- "${consumer}"
		echo 'Signature is not owned by the trusted primary key' >&2
		return 1
	fi
	rm -rf -- "${consumer}"
}

release_signing_identity() {
	: "${GPG_PRIVATE_KEY:?GPG_PRIVATE_KEY is required}"
	: "${GPG_PASSPHRASE:?GPG_PASSPHRASE is required}"
	GNUPGHOME="${temporary}/signer"
	export GNUPGHOME
	mkdir -m 700 "${GNUPGHOME}"
	printf '%s\n' "${GPG_PRIVATE_KEY}" | gpg --batch --import >/dev/null 2>&1
	primary_fingerprint="$(gpg --batch --with-colons --fingerprint --list-secret-keys |
		awk -F: '$1 == "sec" { expect=1; next } expect && $1 == "fpr" { print $10; exit }')"
	[[ "${primary_fingerprint}" =~ ^[0-9A-Fa-f]{40,64}$ ]] || {
		echo 'Missing signing primary key' >&2
		return 1
	}
}

release_signing_assets() {
	local assets="${1}" name count
	release_signing_identity
	for name in "${signing_names[@]}"; do
		count="$(jq --arg name "${name}" '[.[] | select(.name == $name)] | length' "${assets}")"
		if [[ "${count}" -eq 1 ]]; then
			release_download_asset "${name}" "${temporary}"
		fi
	done
	if [[ -f "${temporary}/SHA256SUMS.asc" && ! -f "${temporary}/SHA256SUMS" ]]; then
		echo 'Signature exists without checksum manifest' >&2
		return 1
	fi
	if [[ -f "${temporary}/SHA256SUMS" ]]; then
		cmp -s "${temporary}/SHA256SUMS" "${temporary}/expected-checksums" || {
			echo 'Existing SHA256SUMS conflicts with uploaded packages' >&2
			return 1
		}
	else
		cp "${temporary}/expected-checksums" "${temporary}/SHA256SUMS"
		release_upload_or_reuse SHA256SUMS "${temporary}/SHA256SUMS" "${assets}"
	fi
	if [[ ! -f "${temporary}/libmpq-release-signing-key.asc" ]]; then
		gpg --batch --armor --export "${primary_fingerprint}" >"${temporary}/libmpq-release-signing-key.asc"
		release_upload_or_reuse libmpq-release-signing-key.asc "${temporary}/libmpq-release-signing-key.asc" "${assets}"
	fi
	if [[ -f "${temporary}/SHA256SUMS.asc" ]]; then
		release_verify_consumer_signature "${temporary}/libmpq-release-signing-key.asc" \
			"${temporary}/SHA256SUMS.asc" "${temporary}/SHA256SUMS" "${primary_fingerprint}"
	else
		printf '%s' "${GPG_PASSPHRASE}" | gpg --batch --yes --pinentry-mode loopback \
			--passphrase-fd 0 --local-user "${primary_fingerprint}" --armor --detach-sign \
			--output "${temporary}/SHA256SUMS.asc" "${temporary}/SHA256SUMS"
		release_verify_consumer_signature "${temporary}/libmpq-release-signing-key.asc" \
			"${temporary}/SHA256SUMS.asc" "${temporary}/SHA256SUMS" "${primary_fingerprint}"
		release_upload_or_reuse SHA256SUMS.asc "${temporary}/SHA256SUMS.asc" "${assets}"
	fi
}

release_finalize() {
	release_read_id "${temporary}/release.json"
	release_read_publication_manifests
	release_read_assets "${temporary}/assets.json"
	release_check_names "${temporary}/assets.json"
	# Exact 15-package set is required even if signing assets already exist.
	diff -u <(printf '%s\n' "${package_names[@]}") \
		<(release_asset_names "${temporary}/assets.json" | grep -v -x -e SHA256SUMS -e SHA256SUMS.asc -e libmpq-release-signing-key.asc) || {
		echo 'Incomplete published package inventory' >&2
		return 1
	}
	release_download_packages "${temporary}/expected.tsv" "${temporary}/assets.json"
	mv "${temporary}/SHA256SUMS" "${temporary}/expected-checksums"
	release_signing_assets "${temporary}/assets.json"
	release_read_assets "${temporary}/final-assets.json"
	diff -u <(printf '%s\n' "${all_names[@]}") \
		<(release_asset_names "${temporary}/final-assets.json") || {
		echo 'Final published asset inventory is incomplete' >&2
		return 1
	}
	release_read_id "${temporary}/final-release.json"
	echo 'All 18 assets verified on the published release.'
}

case "${1}" in
validate) release_validate ;;
publish) release_publish "${2}" ;;
finalize) release_finalize ;;
esac
