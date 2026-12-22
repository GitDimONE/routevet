#!/bin/bash
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
umask 022

usage() {
    printf '%s\n' 'Usage: packaging/release.sh <abs-output-dir> [--test-only] [--version <semver>] [--repo <owner/repo>]' >&2
    exit 2
}

[[ $# -ge 1 && "$1" == /* && "$1" != "/" ]] || usage
out_dir="$1"
shift

pkg_root=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
repo_root="$pkg_root"
if top=$(/usr/bin/git -C "$pkg_root" rev-parse --show-toplevel 2>/dev/null); then
    repo_root=$(cd -- "$top" && pwd -P)
fi

test_only=0
version=""
gh_repo="GitDimONE/routevet"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --test-only) test_only=1; shift ;;
        --version)
            [[ $# -ge 2 && -n "$2" ]] || usage
            version="$2"
            shift 2
            ;;
        --repo)
            [[ $# -ge 2 && -n "$2" ]] || usage
            gh_repo="$2"
            shift 2
            ;;
        *)
            usage
            ;;
    esac
done

if [[ -z "$version" ]]; then
    version=$(/usr/bin/python3 -B - "$pkg_root/Sources/RouteVetCore/Models.swift" <<'PY'
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
match = re.search(r'public static let version = "([^"]+)"', text)
if not match:
    raise SystemExit("Could not locate RouteVetMetadata.version.")
print(match.group(1))
PY
)
fi

if [[ ! "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$ ]]; then
    printf 'Invalid semantic version: %s\n' "$version" >&2
    exit 2
fi
if [[ ! "$gh_repo" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
    printf 'Invalid GitHub repo slug: %s\n' "$gh_repo" >&2
    exit 2
fi

/usr/bin/python3 -B - "$out_dir" "$repo_root" "$pkg_root" <<'PY'
import os, pathlib, sys
raw, repo_root, pkg_root = sys.argv[1:]
if ".." in pathlib.PurePosixPath(raw).parts or "." in pathlib.PurePosixPath(raw).parts:
    raise SystemExit(f"Refusing relative segments in output dir: {raw}")
resolved = os.path.realpath(raw)
for forbidden in (os.path.realpath(repo_root), os.path.realpath(pkg_root)):
    if resolved == "/" or resolved == forbidden or resolved.startswith(forbidden + "/"):
        raise SystemExit(f"Refusing to write release artifacts inside repository: {resolved}")
PY

if (( ! test_only )); then
    : "${ROUTEVET_SIGN_IDENTITY:?Set a Developer ID Application identity or use --test-only}"
    : "${ROUTEVET_NOTARY_PROFILE:?Set a notarytool keychain profile}"
    [[ "$ROUTEVET_SIGN_IDENTITY" == "Developer ID Application: "* ]] || exit 2
    [[ "$pkg_root" == "$repo_root" && -z "$(git -C "$pkg_root" status --porcelain)" ]] || {
        echo "Distribution requires a clean standalone checkout." >&2
        exit 1
    }
    printf 'Packaging source %s\n' "$(git -C "$pkg_root" rev-parse HEAD)"
fi

stage=$(/usr/bin/mktemp -d "${TMPDIR:-/tmp}/routevet-release.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT

/usr/bin/xcrun swift build -c release \
    --package-path "$pkg_root" \
    --scratch-path "$stage/build" \
    --arch arm64

bin_path="$stage/build/release/routevet"
[[ -x "$bin_path" ]] || {
    bin_path="$stage/build/arm64-apple-macosx/release/routevet"
}
[[ -x "$bin_path" ]] || {
    printf 'Release binary not found after swift build.\n' >&2
    exit 1
}

pkg_name="routevet-${version}-macos-arm64"
if (( test_only )); then
    pkg_name="$pkg_name-test-only"
fi
payload="$stage/$pkg_name"
staged_out="$stage/out"
mkdir -p -- "$payload" "$staged_out"
/bin/cp -- "$bin_path" "$payload/routevet"
/bin/cp -- "$pkg_root/LICENSE" "$payload/LICENSE"
/bin/cp -- "$pkg_root/README.md" "$payload/README.md"
/bin/chmod 0755 "$payload/routevet"
/bin/chmod 0644 "$payload/LICENSE" "$payload/README.md"

if (( ! test_only )); then
    codesign --force --options runtime --timestamp --sign "$ROUTEVET_SIGN_IDENTITY" "$payload/routevet"
    codesign --verify --strict "$payload/routevet"
    ditto -c -k --keepParent "$payload" "$stage/submission.zip"
    xcrun notarytool submit "$stage/submission.zip" --keychain-profile "$ROUTEVET_NOTARY_PROFILE" \
        --wait --output-format json > "$stage/result.json"
    python3 -B - "$stage/result.json" <<'PYTHON'
import json, sys
with open(sys.argv[1]) as result:
    receipt = json.load(result)
print("Notarization", receipt["id"], receipt["status"])
if receipt["status"] != "Accepted":
    raise SystemExit("Apple did not accept this submission.")
PYTHON
fi

staged_tarball="$staged_out/${pkg_name}.tar.gz"
staged_sha="${staged_tarball}.sha256"
staged_formula="$staged_out/routevet.rb"
/usr/bin/tar -czf "$staged_tarball" -C "$payload" routevet LICENSE README.md

sha=$(/usr/bin/shasum -a 256 "$staged_tarball" | /usr/bin/awk '{print $1}')
printf '%s  %s\n' "$sha" "${pkg_name}.tar.gz" > "$staged_sha"

homepage="https://github.com/${gh_repo}"
tarball_url="${homepage}/releases/download/v${version}/${pkg_name}.tar.gz"
/usr/bin/python3 -B - "$pkg_root/packaging/Formula/routevet.rb.template" "$staged_formula" "$version" "$homepage" "$tarball_url" "$sha" <<'PY'
import pathlib, sys
tpl, out, version, homepage, url, sha = sys.argv[1:]
text = pathlib.Path(tpl).read_text(encoding="utf-8")
text = (
    text.replace("__VERSION__", version)
        .replace("__HOMEPAGE__", homepage)
        .replace("__TARBALL_URL__", url)
        .replace("__SHA256__", sha)
)
for marker in ("__VERSION__", "__HOMEPAGE__", "__TARBALL_URL__", "__SHA256__"):
    if marker in text:
        raise SystemExit(f"Unresolved template placeholder {marker} in rendered formula.")
pathlib.Path(out).write_text(text, encoding="utf-8")
PY

# Verify extracted binary version, architecture, checksum, and formula syntax BEFORE publishing.
verify_dir="$stage/verify"
mkdir -p -- "$verify_dir"
/usr/bin/tar -xzf "$staged_tarball" -C "$verify_dir"
if (( ! test_only )); then
    cmp "$payload/routevet" "$verify_dir/routevet"
    codesign --verify --strict --check-notarization "$verify_dir/routevet"
fi
got_version=$("$verify_dir/routevet" --version)
[[ "$got_version" == "routevet ${version}" ]] || {
    printf 'Packaged binary version mismatch: got %q, expected %q\n' "$got_version" "routevet ${version}" >&2
    exit 1
}
archs=$(/usr/bin/lipo -archs "$verify_dir/routevet")
[[ "$archs" == "arm64" ]] || {
    printf 'Unexpected binary architecture: got %q, expected arm64\n' "$archs" >&2
    exit 1
}
(cd "$staged_out" && /usr/bin/shasum -a 256 -c "${pkg_name}.tar.gz.sha256" >/dev/null)
/usr/bin/ruby -c "$staged_formula" >/dev/null

out_dir_clean="${out_dir%/}"
[[ ! -L "$out_dir_clean" ]] || { printf 'Refusing symlink output directory: %s\n' "$out_dir_clean" >&2; exit 2; }
parent_dir=$(dirname -- "$out_dir_clean")
mkdir -p -- "$parent_dir"
parent_real=$(cd -- "$parent_dir" && pwd -P)
base_name=$(basename -- "$out_dir_clean")
target_dir="$parent_real/$base_name"

/usr/bin/python3 -B - "$target_dir" "$repo_root" "$pkg_root" <<'PY'
import os, sys
target, repo_root, pkg_root = sys.argv[1:]
for forbidden in (os.path.realpath(repo_root), os.path.realpath(pkg_root)):
    if target == "/" or target == forbidden or target.startswith(forbidden + "/"):
        print(f"Refusing to write release artifacts inside repository: {target}", file=sys.stderr)
        raise SystemExit(2)
PY

if [[ -L "$target_dir" ]]; then
    printf 'Refusing symlink output directory: %s\n' "$target_dir" >&2
    exit 2
fi
if [[ -e "$target_dir" && ! -d "$target_dir" ]]; then
    printf 'Refusing non-directory output path: %s\n' "$target_dir" >&2
    exit 2
fi

pub_stage=$(/usr/bin/mktemp -d "$parent_real/.routevet-publish.XXXXXXXX")
trap 'rm -rf -- "${pub_stage:-}" "$stage"' EXIT
/bin/chmod 0755 "$pub_stage"

for name in "${pkg_name}.tar.gz" "${pkg_name}.tar.gz.sha256" "routevet.rb"; do
    /bin/cp -- "$staged_out/$name" "$pub_stage/$name"
    /bin/chmod 0644 "$pub_stage/$name"
done
(cd "$pub_stage" && /usr/bin/shasum -a 256 -c "${pkg_name}.tar.gz.sha256" >/dev/null)
/usr/bin/ruby -c "$pub_stage/routevet.rb" >/dev/null

# Single atomic directory switch via rename(2) (new dir) or Darwin renamex_np RENAME_SWAP (existing dir).
/usr/bin/python3 -B - "$pub_stage" "$target_dir" "$pkg_name" <<'PY'
import ctypes, os, stat, sys

src, dst, pkg_name = sys.argv[1], sys.argv[2], sys.argv[3]
owned = {f"{pkg_name}.tar.gz", f"{pkg_name}.tar.gz.sha256", "routevet.rb"}

if not os.path.lexists(dst):
    os.rename(src, dst)
    raise SystemExit(0)

st = os.lstat(dst)
if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
    print(f"Refusing non-directory or symlink output path: {dst}", file=sys.stderr)
    raise SystemExit(2)

for entry in os.scandir(dst):
    est = os.lstat(entry.path)
    if stat.S_ISLNK(est.st_mode) or not stat.S_ISREG(est.st_mode) or entry.name not in owned:
        print(f"Refusing to swap directory containing unexpected entry: {entry.path}", file=sys.stderr)
        raise SystemExit(2)

RENAME_SWAP = 0x00000002
libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
libc.renamex_np.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
libc.renamex_np.restype = ctypes.c_int
rc = libc.renamex_np(os.fsencode(src), os.fsencode(dst), RENAME_SWAP)
if rc != 0:
    err = ctypes.get_errno()
    raise SystemExit(f"renamex_np(RENAME_SWAP) failed with errno {err}: {os.strerror(err)}")
PY
out_dir="$target_dir"

printf 'Packaged %s\n' "$out_dir/${pkg_name}.tar.gz"
printf 'SHA-256: %s\n' "$sha"
printf 'Formula: %s\n' "$out_dir/routevet.rb"
