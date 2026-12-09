#!/bin/sh
# Offline tests for install.sh.
#
# install.sh runs with stubbed curl, gh, uname and sudo first in PATH and an
# install directory under a mktemp -d scratch area. PATH holds only the stubs
# and the few real tools install.sh needs, so a gh installed on the machine
# never leaks into the "gh missing" cases.
#
# install.sh runs under INSTALL_SHELL (sh, bash or dash; default sh). The
# README pipes the installer into bash, so run the suite under both:
#   sh tests/install/test_install.sh
#   INSTALL_SHELL=bash sh tests/install/test_install.sh

set -u

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
INSTALL_SH="$ROOT/install.sh"
TARGET="x86_64-unknown-linux-gnu"
BINS="latticeshield-bridge latticeshield-client latticeshield"
SIGNER="nahuellamas/latticeshield/.github/workflows/release.yml"
INSTALL_SHELL="${INSTALL_SHELL:-sh}"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
trap 'exit 1' INT TERM

PASSED=0
FAILED=0
CASE=""

if command -v sha256sum >/dev/null 2>&1; then
    sha() { sha256sum "$1" | awk '{print $1}'; }
else
    sha() { shasum -a 256 "$1" | awk '{print $1}'; }
fi

# ── Toolbox: real tools install.sh needs, without gh ───────────────────────────
TOOLS="$WORK/tools"
mkdir -p "$TOOLS"
for t in sh bash dash awk cat grep sed mktemp rm install sha256sum shasum; do
    p=$(command -v "$t" 2>/dev/null) || continue
    case "$p" in /*) ln -s "$p" "$TOOLS/$t" ;; esac
done

# ── Stubs ──────────────────────────────────────────────────────────────────────
STUBS="$WORK/stubs"
GHSTUB="$WORK/gh-stub"
mkdir -p "$STUBS" "$GHSTUB"

cat > "$STUBS/curl" <<'EOF'
#!/bin/sh
out=""
url=""
while [ $# -gt 0 ]; do
    case "$1" in
        -o) out="$2"; shift 2 ;;
        -*) shift ;;
        *) url="$1"; shift ;;
    esac
done
echo "curl $url" >> "$STUB_LOG"
case "$url" in
    https://api.github.com/repos/nahuellamas/latticeshield/releases/latest)
        printf '{\n  "tag_name": "%s",\n  "name": "release"\n}\n' "$STUB_LATEST_TAG"
        ;;
    https://github.com/nahuellamas/latticeshield/releases/download/*)
        rel=${url#https://github.com/nahuellamas/latticeshield/releases/download/}
        if [ ! -f "$STUB_RELEASES/$rel" ]; then
            echo "curl: (22) The requested URL returned error: 404" >&2
            exit 22
        fi
        if [ -n "$out" ]; then cat "$STUB_RELEASES/$rel" > "$out"; else cat "$STUB_RELEASES/$rel"; fi
        ;;
    *)
        echo "curl stub: unexpected URL $url" >&2
        exit 22
        ;;
esac
EOF

cat > "$GHSTUB/gh" <<'EOF'
#!/bin/sh
if [ "${STUB_GH_CRASH:-0}" = "1" ]; then kill -SEGV $$; fi
if [ "$*" = "--version" ]; then
    echo "gh version 2.87.3 (stub)"
    exit 0
fi
if [ "$*" = "attestation verify --help" ]; then
    echo "      --signer-workflow string   Enforce the signing workflow"
    if [ "${STUB_GH_NO_SOURCE_REF:-0}" != "1" ]; then
        echo "      --source-ref string        Enforce the source git ref"
    fi
    exit "${STUB_GH_HELP_RC:-0}"
fi
if [ "$1" = "auth" ] && [ "$2" = "status" ]; then
    echo "gh $*" >> "$STUB_LOG"
    # A stale login on another host fails only the unscoped call.
    if [ "${STUB_GH_OTHER_HOST_STALE:-0}" = "1" ] && [ "$*" = "auth status" ]; then
        echo "X Failed to log in to ghe.example.com: token is invalid" >&2
        exit 1
    fi
    if [ "${STUB_GH_UNAUTH:-0}" = "1" ]; then
        echo "You are not logged into any GitHub hosts. To log in, run: gh auth login" >&2
        exit 1
    fi
    echo "Logged in to github.com"
    exit 0
fi
echo "gh $*" >> "$STUB_LOG"
[ -n "${STUB_GH_VERIFY_RC:-}" ] && exit "$STUB_GH_VERIFY_RC"
n=$(grep -c '^gh attestation verify' "$STUB_LOG")
if [ "${STUB_GH_FAIL:-0}" = "1" ] || [ "${STUB_GH_FAIL_AT:-0}" = "$n" ]; then
    echo "Error: verifying with issuer \"sigstore.dev\": no matching attestation" >&2
    exit 1
fi
echo "Verification succeeded!"
EOF

cat > "$STUBS/uname" <<'EOF'
#!/bin/sh
case "${1:-}" in
    -s) echo "${STUB_UNAME_S:-Linux}" ;;
    -m) echo "${STUB_UNAME_M:-x86_64}" ;;
    *) echo "${STUB_UNAME_S:-Linux}" ;;
esac
EOF

cat > "$STUBS/sudo" <<'EOF'
#!/bin/sh
echo "sudo $*" >> "$STUB_LOG"
echo "sudo stub: refusing" >&2
exit 1
EOF

chmod +x "$STUBS/curl" "$GHSTUB/gh" "$STUBS/uname" "$STUBS/sudo"

# ── Release fixtures ───────────────────────────────────────────────────────────
RELEASES="$WORK/releases"

# make_release <tag> <version> [bin whose checksum entry is wrong]
make_release() {
    dir="$RELEASES/$1"
    mkdir -p "$dir"
    : > "$dir/checksums.txt"
    for b in $BINS; do
        f="$dir/$b-$TARGET"
        printf '#!/bin/sh\necho "%s %s"\n' "$b" "$2" > "$f"
        chmod +x "$f"
        digest=$(sha "$f")
        if [ "${3:-}" = "$b" ]; then
            digest="0000000000000000000000000000000000000000000000000000000000000000"
        fi
        printf '%s  %s\n' "$digest" "$b-$TARGET" >> "$dir/checksums.txt"
    done
}

make_release v0.3.7 0.3.7
make_release v0.4.0 0.4.0
make_release v0.4.1 0.4.1 latticeshield-client
make_release v0.4.0-rc.1 0.4.0-rc.1
make_release v0.4.0-rc-1 0.4.0-rc-1
make_release v0.9.0 0.9.0
make_release v0.10.0 0.10.0
make_release v0.4.2 0.4.2
# v0.4.2: checksums.txt lacks the entry for latticeshield.
grep -v "  latticeshield-$TARGET\$" "$RELEASES/v0.4.2/checksums.txt" > "$WORK/c"
cat "$WORK/c" > "$RELEASES/v0.4.2/checksums.txt"

# ── Harness ────────────────────────────────────────────────────────────────────
# new_case <name>: fresh install dir, log and output files.
new_case() {
    CASE="$1"
    CDIR="$WORK/cases/$1"
    DEST="$CDIR/bin"
    LOG="$CDIR/log"
    mkdir -p "$DEST"
    : > "$LOG"
}

# run_install [with-gh|no-gh|<dir holding a gh>] [VAR=value ...]
run_install() {
    path="$STUBS:$TOOLS"
    case "$1" in
        with-gh) path="$STUBS:$GHSTUB:$TOOLS" ;;
        no-gh) ;;
        *) path="$STUBS:$1:$TOOLS" ;;
    esac
    shift
    env -i PATH="$path" HOME="$CDIR" TMPDIR="${TMPDIR:-/tmp}" \
        STUB_LOG="$LOG" STUB_RELEASES="$RELEASES" STUB_LATEST_TAG=v0.4.0 \
        LATTICESHIELD_INSTALL_DIR="$DEST" "$@" \
        "$TOOLS/$INSTALL_SHELL" "$INSTALL_SH" > "$CDIR/stdout" 2> "$CDIR/stderr"
    RC=$?
}

# preinstall <version>: put an existing installation in the install dir.
preinstall() {
    for b in $BINS; do
        printf '#!/bin/sh\necho "%s %s"\n' "$b" "$1" > "$DEST/$b"
        chmod +x "$DEST/$b"
    done
}

# preinstall_raw <shell line>: installed binaries run that line for --version.
preinstall_raw() {
    for b in $BINS; do
        printf '#!/bin/sh\n%s\n' "$1" > "$DEST/$b"
        chmod +x "$DEST/$b"
    done
}

dest_digest() {
    cat "$DEST"/* | cksum
}

expect_unchanged() {
    [ "$(dest_digest)" = "$1" ] || fail "existing installation was modified"
}

expect_no_stderr() {
    if grep -qF -- "$1" "$CDIR/stderr"; then fail "stderr unexpectedly has: $1"; fi
}

fail() {
    echo "FAIL [$CASE] $*"
    echo "  exit code: $RC"
    sed 's/^/  stderr: /' "$CDIR/stderr"
    FAILED=$((FAILED + 1))
    return 1
}

expect_rc() {
    [ "$RC" -eq "$1" ] || fail "expected exit code $1"
}

expect_rc_nonzero() {
    [ "$RC" -ne 0 ] || fail "expected a non-zero exit code"
}

expect_stderr() {
    grep -qF -- "$1" "$CDIR/stderr" || fail "stderr lacks: $1"
}

expect_log() {
    grep -qF -- "$1" "$LOG" || fail "stub log lacks: $1"
}

expect_no_log() {
    if grep -qF -- "$1" "$LOG"; then fail "stub log unexpectedly has: $1"; fi
}

# expect_installed <version>: every binary is installed with that version.
expect_installed() {
    for b in $BINS; do
        grep -qF "$b $1" "$DEST/$b" 2>/dev/null || { fail "$DEST/$b is not version $1"; return 1; }
    done
}

expect_none_installed() {
    for b in $BINS; do
        if [ -e "$DEST/$b" ]; then fail "$DEST/$b was installed"; return 1; fi
    done
}

ok() {
    echo "ok   [$CASE]"
    PASSED=$((PASSED + 1))
}

# ── Cases ──────────────────────────────────────────────────────────────────────
new_case happy_path_attested
run_install with-gh
expect_rc 0 && expect_installed 0.4.0 \
    && expect_log "gh attestation verify latticeshield-$TARGET --repo nahuellamas/latticeshield --signer-workflow $SIGNER --source-ref refs/tags/v0.4.0" \
    && expect_log "gh attestation verify latticeshield-client-$TARGET" \
    && expect_log "gh attestation verify latticeshield-bridge-$TARGET" \
    && ok

new_case checksum_mismatch_installs_nothing
run_install with-gh STUB_LATEST_TAG=v0.4.1
expect_rc_nonzero && expect_stderr "Checksum mismatch for latticeshield-client-$TARGET" \
    && expect_none_installed && ok

new_case failed_attestation_installs_nothing
run_install with-gh STUB_GH_FAIL=1
expect_rc_nonzero && expect_stderr "Attestation verification failed" \
    && expect_none_installed && ok

new_case missing_gh_warns_and_installs
run_install no-gh
expect_rc 0 && expect_stderr "GitHub CLI (gh) not found" \
    && expect_stderr "install gh (https://cli.github.com)" \
    && expect_stderr "gh attestation verify" && expect_installed 0.4.0 && ok

new_case missing_gh_with_require_aborts
run_install no-gh LATTICESHIELD_REQUIRE_ATTESTATION=1
expect_rc 1 && expect_stderr "GitHub CLI (gh) not found" \
    && expect_stderr "LATTICESHIELD_REQUIRE_ATTESTATION=1" \
    && expect_no_log "releases/download" && expect_none_installed && ok

new_case below_min_attested_skips_attestation
run_install with-gh LATTICESHIELD_VERSION=v0.3.7
expect_rc 0 && expect_stderr "skipping attestation verification" \
    && expect_no_log "gh attestation" && expect_installed 0.3.7 && ok

new_case below_min_attested_with_require_aborts
run_install with-gh LATTICESHIELD_VERSION=v0.3.7 LATTICESHIELD_REQUIRE_ATTESTATION=1
expect_rc_nonzero && expect_stderr "v0.3.7 has no build provenance attestation" \
    && expect_stderr "LATTICESHIELD_REQUIRE_ATTESTATION=1" \
    && expect_no_log "gh attestation" && expect_no_log "releases/download" \
    && expect_none_installed && ok

new_case version_selects_exact_tag
run_install with-gh LATTICESHIELD_VERSION=v0.3.7
expect_rc 0 && expect_installed 0.3.7 \
    && expect_log "curl https://github.com/nahuellamas/latticeshield/releases/download/v0.3.7/checksums.txt" \
    && expect_no_log "releases/latest" && ok

new_case downgrade_refused
preinstall 0.4.0
run_install with-gh LATTICESHIELD_VERSION=v0.3.7
expect_rc_nonzero && expect_stderr "Refusing to downgrade" \
    && expect_stderr "LATTICESHIELD_ALLOW_DOWNGRADE=1" && expect_installed 0.4.0 \
    && expect_no_log "releases/download" && ok

new_case downgrade_allowed_with_override
preinstall 0.4.0
run_install with-gh LATTICESHIELD_VERSION=v0.3.7 LATTICESHIELD_ALLOW_DOWNGRADE=1
expect_rc 0 && expect_installed 0.3.7 && ok

new_case upgrade_over_older_install
preinstall 0.3.7
run_install with-gh
expect_rc 0 && expect_installed 0.4.0 && ok

new_case latest_below_min_attested_aborts
run_install with-gh STUB_LATEST_TAG=v0.3.7
expect_rc_nonzero && expect_stderr "v0.3.7 has no build provenance attestation" \
    && expect_stderr "LATTICESHIELD_VERSION=v0.3.7" \
    && expect_no_log "releases/download" && expect_none_installed && ok

for v in REQUIRE_ATTESTATION=true REQUIRE_ATTESTATION=yes REQUIRE_ATTESTATION= ALLOW_DOWNGRADE=true ALLOW_DOWNGRADE=; do
    name=${v%%=*}
    new_case "strict_boolean_${v}"
    run_install with-gh "LATTICESHIELD_${v}"
    expect_rc_nonzero && expect_stderr "LATTICESHIELD_${name} must be unset, 0 or 1" \
        && expect_no_log "curl" && expect_none_installed && ok
done

for t in "0.3.0-x/../v0.5.0" "v0.4" "v0.4.0;x" "v0.4.0-rc_1" "latest" \
    'v0.4.\060' 'v0.4.0-x\..\..' "v0.4.0
x"; do
    new_case "invalid_version_tag_$(printf '%s' "$t" | tr -c 'A-Za-z0-9.-' '_')"
    run_install with-gh "LATTICESHIELD_VERSION=${t}"
    expect_rc_nonzero && expect_stderr "Invalid release tag" \
        && expect_no_stderr "awk" && expect_no_log "curl" && expect_none_installed && ok
done

new_case empty_version_aborts
run_install with-gh LATTICESHIELD_VERSION=
expect_rc_nonzero && expect_stderr "LATTICESHIELD_VERSION is set but empty" \
    && expect_no_log "curl" && expect_none_installed && ok

new_case prerelease_with_hyphen_accepted
run_install with-gh LATTICESHIELD_VERSION=v0.4.0-rc-1
expect_rc 0 && expect_installed 0.4.0-rc-1 \
    && expect_log "--source-ref refs/tags/v0.4.0-rc-1" && ok

new_case invalid_latest_tag
run_install with-gh "STUB_LATEST_TAG=v0.4.0/../../evil"
expect_rc_nonzero && expect_stderr "Invalid release tag" \
    && expect_no_log "releases/download" && expect_none_installed && ok

new_case version_without_v_is_normalised
run_install with-gh LATTICESHIELD_VERSION=0.4.0
expect_rc 0 && expect_installed 0.4.0 \
    && expect_log "releases/download/v0.4.0/checksums.txt" \
    && expect_log "--source-ref refs/tags/v0.4.0" && ok

new_case gh_without_source_ref_warns_and_installs
run_install with-gh STUB_GH_NO_SOURCE_REF=1
expect_rc 0 && expect_stderr "The installed gh does not support --source-ref" \
    && expect_stderr "update gh (https://cli.github.com)" \
    && expect_stderr "checksums are still verified" \
    && expect_no_log "gh attestation verify" && expect_installed 0.4.0 && ok

new_case gh_without_source_ref_with_require_aborts
run_install with-gh STUB_GH_NO_SOURCE_REF=1 LATTICESHIELD_REQUIRE_ATTESTATION=1
expect_rc 1 && expect_stderr "The installed gh does not support --source-ref" \
    && expect_stderr "LATTICESHIELD_REQUIRE_ATTESTATION=1" \
    && expect_no_log "gh attestation verify" \
    && expect_no_log "releases/download" && expect_none_installed && ok

new_case gh_unauthenticated_warns_and_installs
run_install with-gh STUB_GH_UNAUTH=1
expect_rc 0 && expect_stderr "gh is not authenticated" \
    && expect_stderr "gh auth login" \
    && expect_stderr "checksums are still verified" \
    && expect_log "gh auth status --hostname github.com" \
    && expect_no_log "gh attestation verify" && expect_installed 0.4.0 && ok

new_case gh_unauthenticated_with_require_aborts
run_install with-gh STUB_GH_UNAUTH=1 LATTICESHIELD_REQUIRE_ATTESTATION=1
expect_rc 1 && expect_stderr "gh is not authenticated" \
    && expect_stderr "gh auth login" \
    && expect_stderr "LATTICESHIELD_REQUIRE_ATTESTATION=1" \
    && expect_no_log "gh attestation verify" \
    && expect_no_log "releases/download" && expect_none_installed && ok

new_case missing_checksum_entry
run_install with-gh LATTICESHIELD_VERSION=v0.4.2
expect_rc_nonzero && expect_stderr "No checksum entry found for latticeshield-$TARGET" \
    && expect_none_installed && ok

new_case attestation_fails_on_second_binary_keeps_install
preinstall 0.3.9
before=$(dest_digest)
run_install with-gh STUB_GH_FAIL_AT=2
expect_rc_nonzero && expect_stderr "Attestation verification failed for latticeshield-client-$TARGET" \
    && expect_unchanged "$before" && ok

new_case numeric_compare_v0_10_0_is_attested_upgrade
preinstall 0.9.0
run_install with-gh LATTICESHIELD_VERSION=v0.10.0
expect_rc 0 && expect_installed 0.10.0 \
    && expect_log "--source-ref refs/tags/v0.10.0" && ok

new_case numeric_compare_downgrade_0_10_to_0_9_refused
preinstall 0.10.0
run_install with-gh LATTICESHIELD_VERSION=v0.9.0
expect_rc_nonzero && expect_stderr "Refusing to downgrade" \
    && expect_installed 0.10.0 && expect_no_log "releases/download" && ok

new_case prerelease_requires_attestation
run_install with-gh LATTICESHIELD_VERSION=v0.4.0-rc.1 STUB_GH_FAIL=1
expect_rc_nonzero && expect_stderr "Attestation verification failed" \
    && expect_log "--source-ref refs/tags/v0.4.0-rc.1" && expect_none_installed && ok

new_case prerelease_over_final_is_downgrade
preinstall 0.4.0
run_install with-gh LATTICESHIELD_VERSION=v0.4.0-rc.1
expect_rc_nonzero && expect_stderr "Refusing to downgrade" \
    && expect_installed 0.4.0 && expect_no_log "releases/download" && ok

new_case unparsable_installed_version_refused
preinstall_raw 'echo "garbage"'
before=$(dest_digest)
run_install with-gh LATTICESHIELD_VERSION=v0.3.7
expect_rc_nonzero && expect_stderr "Cannot determine the installed version" \
    && expect_stderr "LATTICESHIELD_ALLOW_DOWNGRADE=1" && expect_no_stderr "awk" \
    && expect_unchanged "$before" && expect_no_log "releases/download" && ok

new_case failing_installed_version_refused
preinstall_raw 'exit 1'
before=$(dest_digest)
run_install with-gh
expect_rc_nonzero && expect_stderr "Cannot determine the installed version" \
    && expect_unchanged "$before" && ok

new_case unparsable_installed_version_allowed_with_override
preinstall_raw 'echo "garbage"'
run_install with-gh LATTICESHIELD_ALLOW_DOWNGRADE=1
expect_rc 0 && expect_installed 0.4.0 && ok

# Preserved behaviour: unsupported platforms still exit 1 with the same error.
new_case unsupported_platform_preserved
run_install with-gh STUB_UNAME_S=FreeBSD STUB_UNAME_M=amd64
expect_rc 1 && expect_stderr "Unsupported platform: FreeBSD-amd64" \
    && expect_none_installed && ok

# ── Scoped auth probe and unusable gh ────────────────────────────
new_case stale_login_on_other_host_still_verifies
run_install with-gh STUB_GH_OTHER_HOST_STALE=1
expect_rc 0 && expect_no_stderr "not authenticated" \
    && expect_log "gh auth status --hostname github.com" \
    && expect_log "gh attestation verify latticeshield-$TARGET" \
    && expect_installed 0.4.0 && ok

# Unusable gh variants: crashes on any call, corrupt, not executable, empty,
# text garbage.
mkdir -p "$WORK/gh-corrupt" "$WORK/gh-noexec" "$WORK/gh-empty" "$WORK/gh-garbage"
: > "$WORK/gh-empty/gh"
chmod +x "$WORK/gh-empty/gh"
printf 'this is ((( not a script\n' > "$WORK/gh-garbage/gh"
chmod +x "$WORK/gh-garbage/gh"
printf '\177ELF\001\001\001\000garbage\000\000' > "$WORK/gh-corrupt/gh"
chmod +x "$WORK/gh-corrupt/gh"
printf '#!/bin/sh\necho never\n' > "$WORK/gh-noexec/gh"
chmod -x "$WORK/gh-noexec/gh"
for variant in crash corrupt noexec empty garbage; do
    case "$variant" in
        crash) dir="$GHSTUB"; extra="STUB_GH_CRASH=1" ;;
        corrupt) dir="$WORK/gh-corrupt"; extra="STUB_X=1" ;;
        noexec) dir="$WORK/gh-noexec"; extra="STUB_X=1" ;;
        empty) dir="$WORK/gh-empty"; extra="STUB_X=1" ;;
        garbage) dir="$WORK/gh-garbage"; extra="STUB_X=1" ;;
    esac
    new_case "gh_unrunnable_${variant}_warns_and_installs"
    run_install "$dir" "$extra"
    expect_rc 0 && expect_stderr "gh is installed but could not be run" \
        && expect_no_stderr "does not support --source-ref" \
        && expect_stderr "checksums are still verified" \
        && expect_no_log "gh attestation verify" && expect_installed 0.4.0 && ok

    new_case "gh_unrunnable_${variant}_with_require_aborts"
    run_install "$dir" "$extra" LATTICESHIELD_REQUIRE_ATTESTATION=1
    expect_rc 1 && expect_stderr "gh is installed but could not be run" \
        && expect_stderr "LATTICESHIELD_REQUIRE_ATTESTATION=1" \
        && expect_no_log "releases/download" && expect_none_installed && ok
done

# As on main: --source-ref is detected from the help output, whatever its exit code.
new_case help_with_source_ref_and_odd_exit_still_verifies
run_install with-gh STUB_GH_HELP_RC=127
expect_rc 0 && expect_no_stderr "could not be run" \
    && expect_log "gh attestation verify latticeshield-$TARGET" \
    && expect_installed 0.4.0 && ok

new_case attestation_verify_exit_124_is_failure
run_install with-gh STUB_GH_VERIFY_RC=124
expect_rc 1 && expect_stderr "Attestation verification failed for latticeshield-bridge-$TARGET" \
    && expect_none_installed && ok

echo ""
echo "install.sh tests: $PASSED passed, $FAILED failed"
[ "$FAILED" -eq 0 ]
