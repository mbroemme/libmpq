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

# Build and validate the source distribution
# The Python sdist recipe retains readonly command assignments.
# shellcheck disable=SC2155
test_python_sdist() (
	set -euo pipefail

	readonly project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
	readonly python_bin="${PYTHON:-python}"
	readonly output_dir="${1:-${project_root}/bindings/python/dist}"
	readonly temporary="$(mktemp -d -t libmpq-python-sdist.XXXXXX)"
	trap 'rm -rf "${temporary}"' EXIT

	build_options=()
	if [[ "${PYTHON_BUILD_NO_ISOLATION:-0}" == 1 ]]; then
		build_options+=(--no-isolation)
	fi

	is_forbidden_native_file() {
		local member="$1"

		case "${member}" in
		*.so | *.so.* | *.a | *.la | *.lo | *.o)
			return 0
			;;
		esac

		case "/${member}/" in
		*/.libs/* | */.deps/*)
			return 0
			;;
		esac

		return 1
	}

	rm -rf "${output_dir}"
	mkdir -p "${output_dir}"

	"${python_bin}" -m build "${build_options[@]}" --sdist \
		--outdir "${output_dir}" "${project_root}/bindings/python"

	mapfile -t sdists < <(
		find "${output_dir}" -maxdepth 1 -type f -name 'libmpq-*.tar.gz' -print
	)
	test "${#sdists[@]}" -eq 1
	sdist="${sdists[0]}"

	mapfile -t members < <(tar -tzf "${sdist}")
	printf '%s\n' "${members[@]}" | grep -E '/native/src/[^/]+\.c$' >/dev/null
	printf '%s\n' "${members[@]}" | grep -E '/native/src/[^/]+\.h$' >/dev/null
	printf '%s\n' "${members[@]}" | grep -E '/native/include/.+\.h$' >/dev/null

	for member in "${members[@]}"; do
		if is_forbidden_native_file "${member}"; then
			printf 'sdist contains native build product: %s\n' "${member}" >&2
			exit 1
		fi
	done

	tar -xzf "${sdist}" -C "${temporary}"
	source_dir="$(find "${temporary}" -mindepth 1 -maxdepth 1 \
		-type d -name 'libmpq-*' -print -quit)"
	test -n "${source_dir}"

	"${python_bin}" -m build "${build_options[@]}" --wheel "${source_dir}" \
		--outdir "${temporary}/wheelhouse"

	# Repair tools parse WHEEL as email-style headers, not as arbitrary lines.
	"${python_bin}" - "${temporary}/wheelhouse" <<'PY'
from email.parser import BytesParser
from pathlib import Path
import sys
import zipfile
from packaging.tags import parse_tag
from packaging.utils import parse_wheel_filename

wheels = list(Path(sys.argv[1]).glob("*.whl"))
assert len(wheels) == 1, wheels
with zipfile.ZipFile(wheels[0]) as wheel:
    metadata, = (n for n in wheel.namelist() if n.endswith(".dist-info/WHEEL"))
    headers = BytesParser().parsebytes(wheel.read(metadata))
    tags = headers.get_all("Tag", [])
    assert len(tags) == 1, f"Expected one Tag header, got {tags}"
    assert parse_tag(tags[0]) == parse_wheel_filename(wheels[0].name)[3], tags
    assert not headers.get_payload().strip(), "WHEEL fields leaked into the body"
PY

	if [[ "${PYTHON_TEST_SYSTEM_SITE_PACKAGES:-0}" == 1 ]]; then
		"${python_bin}" -m venv --system-site-packages "${temporary}/venv"
	else
		"${python_bin}" -m venv "${temporary}/venv"
		if [[ "${LIBMPQ_RUN_REGRESSIONS:-true}" == true ]]; then
			"${temporary}/venv/bin/python" -m pip install --upgrade pip pytest
		fi
	fi
	"${temporary}/venv/bin/python" -m pip install \
		"${temporary}/wheelhouse/"*.whl
	if [[ "${LIBMPQ_RUN_REGRESSIONS:-true}" == true ]]; then
		(
			cd /tmp
			env -u LIBMPQ_LIBRARY -u PYTHONPATH \
				LIBMPQ_EXPECT_BUNDLED=1 \
				"${temporary}/venv/bin/python" -m pytest \
				"${source_dir}/tests" -k 'not fixture_metadata_and_extraction'
		)
	else
		(cd /tmp && env -u LIBMPQ_LIBRARY -u PYTHONPATH \
			"${temporary}/venv/bin/python" -I \
			-c "${LIBMPQ_BUNDLE_SMOKE_CODE:?Bundled-library smoke code is required}")
	fi
)

# Validate all wheel tags, metadata and source archive
test_python_distributions() (
	set -euxo pipefail
	python -m pip install --upgrade twine
	python -m twine check dist/*
	test "$(find dist -maxdepth 1 -name "libmpq-${LIBMPQ_PYTHON_VERSION}.tar.gz" | wc -l)" -eq 1
	test "$(find dist -maxdepth 1 -name "libmpq-${LIBMPQ_PYTHON_VERSION}-*.whl" | wc -l)" -eq 8
	python - <<'PY'
import os
from pathlib import Path
from packaging.utils import parse_wheel_filename
from packaging.version import Version

macos_target = os.environ["LIBMPQ_MACOS_DEPLOYMENT_TARGET"].replace(".", "_")
expected = {
    "manylinux_2_17_x86_64", "manylinux_2_17_aarch64",
    "musllinux_1_2_x86_64", "musllinux_1_2_aarch64",
    "win_amd64", "win_arm64",
    f"macosx_{macos_target}_x86_64", f"macosx_{macos_target}_arm64",
}
wheels = list(Path("dist").glob("*.whl"))
if len(wheels) != 8:
    raise SystemExit("Expected exactly eight Linux/Windows/macOS wheels")
seen = set()
aliases = {
    "manylinux2014_x86_64": "manylinux_2_17_x86_64",
    "manylinux2014_aarch64": "manylinux_2_17_aarch64",
}
for wheel in wheels:
    name, version, _, tags = parse_wheel_filename(wheel.name)
    platforms = {
        aliases.get(tag.platform, tag.platform)
        for tag in tags
    }
    if (name != "libmpq" or
            version != Version(os.environ["LIBMPQ_PYTHON_VERSION"]) or
            len(platforms) != 1 or not platforms <= expected or platforms & seen or
            any(tag.interpreter != "py3" or tag.abi != "none" for tag in tags)):
        raise SystemExit(f"Unexpected or duplicate wheel target: {wheel.name}")
    seen.update(platforms)
if seen != expected:
    raise SystemExit(f"Missing wheel targets: {expected - seen}")
PY
)

# Check exports from a source-built wheel on the selected native macOS runner.
test_python_macos_source_wheel() (
	set -euxo pipefail
	temporary="$(mktemp -d)"
	trap 'rm -rf "${temporary}"' EXIT
	CC="$(xcrun --sdk macosx --find clang)"
	SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"
	CPATH="$(brew --prefix xz)/include"
	export CC SDKROOT CPATH
	unset LIBMPQ_LIBRARY PYTHONPATH DYLD_LIBRARY_PATH DYLD_FALLBACK_LIBRARY_PATH
	python -m venv "${temporary}/venv"
	python_bin="${temporary}/venv/bin/python"
	if [[ "${LIBMPQ_RUN_REGRESSIONS:-true}" == true ]]; then
		"${python_bin}" -m pip install pytest ./bindings/python
	else
		"${python_bin}" -m pip install ./bindings/python
	fi
	shopt -s nullglob
	libraries=("${temporary}"/venv/lib/python*/site-packages/mpq_libs/libmpq.dylib)
	test "${#libraries[@]}" -eq 1
	bash scripts/check-native-exports.sh "${RUNNER_TEMP}/python-native/include/libmpq/mpq.h" "${libraries[0]}"
	cd "${temporary}"
	if [[ "${LIBMPQ_RUN_REGRESSIONS:-true}" == true ]]; then
		LIBMPQ_EXPECT_BUNDLED=1 "${python_bin}" -I -m pytest --import-mode=importlib \
			"${GITHUB_WORKSPACE}/bindings/python/tests/test_mpq.py::test_wheel_uses_bundled_library"
	else
		"${python_bin}" -I \
			-c "${LIBMPQ_BUNDLE_SMOKE_CODE:?Bundled-library smoke code is required}"
	fi
)

# Validate repaired wheel and test without build runtimes on the selected native macOS runner.
test_python_macos_wheel() (
	set -euxo pipefail
	python -m pip install packaging
	temporary="$(mktemp -d -t libmpq-macos-wheel.XXXXXX)"
	trap 'rm -rf "${temporary}"' EXIT
	python - "${temporary}" "${LIBMPQ_PYTHON_ARCHITECTURE}" <<'PY'
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import zipfile
from packaging.tags import Tag
from packaging.utils import parse_wheel_filename

temporary, architecture = sys.argv[1:]
assert platform.machine() == architecture, "Python is not running natively"
target = os.environ["MACOSX_DEPLOYMENT_TARGET"].replace(".", "_")
expected = Tag("py3", "none", f"macosx_{target}_{architecture}")
wheels = list(Path("wheelhouse").glob("*.whl"))
assert len(wheels) == 1, wheels
assert parse_wheel_filename(wheels[0].name)[3] == {expected}, wheels[0].name
root = Path(temporary) / "unpacked"
with zipfile.ZipFile(wheels[0]) as wheel:
    assert "mpq_libs/libmpq.dylib" in wheel.namelist(), "Missing bundled libmpq"
    metadata = next(n for n in wheel.namelist() if n.endswith(".dist-info/WHEEL"))
    assert [line for line in wheel.read(metadata).decode().splitlines()
            if line.startswith("Tag: ")] == [f"Tag: {expected}"]
    wheel.extractall(root)
for binary in sorted(root.rglob("*.dylib")):
    actual = subprocess.check_output(["lipo", "-archs", str(binary)], text=True).strip()
    assert actual == architecture, f"Wrong architecture: {binary}: {actual}"
    subprocess.run(["codesign", "--verify", "--strict", str(binary)], check=True)
    for option in ("-L", "-l"):
        commands = subprocess.check_output(["otool", option, str(binary)], text=True)
        commands = "\n".join(commands.splitlines()[1:])
        assert not re.search(
            r"(?:^|\s)/(?:Users/|tmp/|private/|var/folders/|opt/homebrew/|"
            r"usr/local/|opt/local/)", commands), f"Leaked runtime path: {binary}"
PY
	shopt -s nullglob
	wheels=("${GITHUB_WORKSPACE}"/wheelhouse/*.whl)
	test "${#wheels[@]}" -eq 1
	python -m venv "${temporary}/venv"
	python_bin="${temporary}/venv/bin/python"
	if [[ "${LIBMPQ_RUN_REGRESSIONS:-true}" == true ]]; then
		"${python_bin}" -m pip install pytest "${wheels[0]}"
	else
		"${python_bin}" -m pip install "${wheels[0]}"
	fi

	# Test outside the checkout without build overrides or library paths.
	unset LIBMPQ_LIBRARY PYTHONPATH DYLD_LIBRARY_PATH DYLD_FALLBACK_LIBRARY_PATH
	unset DYLD_FRAMEWORK_PATH DYLD_FALLBACK_FRAMEWORK_PATH DYLD_INSERT_LIBRARIES
	unset DYLD_VERSIONED_LIBRARY_PATH DYLD_VERSIONED_FRAMEWORK_PATH
	unset LIBRARY_PATH CPATH PKG_CONFIG_PATH
	export PATH="${temporary}/venv/bin:/usr/bin:/bin:/usr/sbin:/sbin"
	export LIBMPQ_EXPECT_BUNDLED=1
	cd "${temporary}"
	if [[ "${LIBMPQ_RUN_REGRESSIONS:-true}" == true ]]; then
		"${python_bin}" -I -c 'import mpq; print(mpq.version())'
	else
		"${python_bin}" -I \
			-c "${LIBMPQ_BUNDLE_SMOKE_CODE:?Bundled-library smoke code is required}"
	fi
	libraries=("${temporary}"/venv/lib/python*/site-packages/mpq_libs/libmpq.dylib)
	test "${#libraries[@]}" -eq 1
	bash "${GITHUB_WORKSPACE}/scripts/check-native-exports.sh" \
		"${RUNNER_TEMP}/python-native/include/libmpq/mpq.h" "${libraries[0]}"
	if [[ "${LIBMPQ_RUN_REGRESSIONS:-true}" == true ]]; then
		"${python_bin}" -I -m pytest --import-mode=importlib "${GITHUB_WORKSPACE}/bindings/python/tests"
	fi
)

case "${1:-}" in
sdist)
	shift
	test_python_sdist "$@"
	;;
distributions)
	shift
	test_python_distributions "$@"
	;;
macos-source-wheel)
	shift
	test_python_macos_source_wheel "$@"
	;;
macos-wheel)
	shift
	test_python_macos_wheel "$@"
	;;
*)
	printf 'Unsupported operation: %s\n' "${1:-}" >&2
	exit 2
	;;
esac
