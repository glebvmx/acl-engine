# SPDX-License-Identifier: Apache-2.0
# Sourced from the root of this project with errexit and pipefail.
export PATH="/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"
: "${RATTLE_ROOT:?Set RATTLE_ROOT to the Rattle Bazel module directory}"
# Read the complete path, including any trailing newline, before validating it.
IFS= read -r -d '' RATTLE_ROOT < <(realpath -ez -- "$RATTLE_ROOT")
if [[ "$RATTLE_ROOT" == *$'\n'* || "$RATTLE_ROOT" == *$'\r'* ]]; then
    echo "Invalid toolchain path" >&2
    exit 1
fi
source_rev=3237c1496bb7566637d2bacf51c67d8c984d4e56
# Offline control A, pinned independently of the source revision.
compiler=d1f3a4fe775e090cf5aea9930d5a35e694679372661772f3e90e0321d9f6937f
test "$(git -C "$RATTLE_ROOT" rev-parse HEAD)" = "$source_rev"
changes=$(git --no-optional-locks -C "$RATTLE_ROOT" status --porcelain --untracked-files=all -- \
    compiler logic antt library bazel ../antt ../x86-model)
if [[ -n $changes ]]; then
    echo "Modified toolchain sources. Check the pinned dependency." >&2
    exit 1
fi
# The filename is never parsed as a checksum record.
actual_compiler=$(sha256sum < "$RATTLE_ROOT/build/rattle")
if [[ "${actual_compiler%% *}" != "$compiler" ]]; then
    echo "Unexpected Rattle compiler digest" >&2
    exit 1
fi
export USE_BAZEL_VERSION="$(cat .bazelversion)"
# Do not let the persistent Bazel server inherit the verification lock.
build() {
    bazel build 8>&- 9>&- --override_module="rattle=$RATTLE_ROOT" --repository_disable_download \
        --color=no --curses=no --show_progress_rate_limit=20 "$@"
}
