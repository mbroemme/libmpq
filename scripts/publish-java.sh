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
# Manual Maven Central publication retains its existing environment and policy.
publish_java_central() {
	set -euo pipefail
	test -n "${MAVEN_CENTRAL_USERNAME}"
	test -n "${MAVEN_CENTRAL_PASSWORD}"
	test -n "${MAVEN_GPG_PRIVATE_KEY}"
	test -n "${MAVEN_GPG_PASSPHRASE}"
	gpg_home="$(mktemp -d)"
	settings_home="$(mktemp -d)"
	export GNUPGHOME="${gpg_home}"
	trap 'rm -rf -- "${gpg_home}" "${settings_home}"' EXIT
	chmod 0700 "${GNUPGHOME}"
	printf '%s\n' "${MAVEN_GPG_PRIVATE_KEY}" | gpg --batch --import
	cat >"${settings_home}/settings.xml" <<-'EOF'
		<settings xmlns="http://maven.apache.org/SETTINGS/1.0.0"
		          xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
		          xsi:schemaLocation="http://maven.apache.org/SETTINGS/1.0.0 https://maven.apache.org/xsd/settings-1.0.0.xsd">
		  <servers>
		    <server>
		      <id>central</id>
		      <username>${env.MAVEN_CENTRAL_USERNAME}</username>
		      <password>${env.MAVEN_CENTRAL_PASSWORD}</password>
		    </server>
		  </servers>
		</settings>
	EOF
	mvn -B -s "${settings_home}/settings.xml" -f bindings/java/pom.xml \
		-Pmaven-central deploy \
		-Dorg.libmpq.library="${GITHUB_WORKSPACE}/src/.libs/libmpq.so" \
		-Dlibmpq.sourceDir="${GITHUB_WORKSPACE}"
	if [[ "${LIBMPQ_JAVA_PUBLISH_MODE}" == validate ]]; then
		echo 'Maven Central validation deployment completed successfully.'
		echo 'This deployment was created for testing and remains USER_MANAGED.'
		echo 'Review the deployment in the Central Portal and DROP it. Do not publish this validation deployment.'
	else
		echo 'Maven Central release deployment validated successfully.'
		echo 'The deployment remains USER_MANAGED and has not been published.'
		echo 'Review it in the Central Portal and choose Publish or Drop.'
	fi

}

if [[ "${1:-github}" == central ]]; then
	: "${LIBMPQ_JAVA_PUBLISH_MODE:?manual publication mode is required}"
	publish_java_central
	exit 0
fi
[[ "${1:-github}" == github ]] || {
	echo 'Unknown Java publication mode' >&2
	exit 2
}
bash "${script_directory}/release.sh" publish java
