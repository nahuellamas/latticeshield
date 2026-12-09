#!/bin/sh
set -eu

REPO="nahuellamas/latticeshield"
INSTALL_DIR="${LATTICESHIELD_INSTALL_DIR:-/usr/local/bin}"
BINS="latticeshield-bridge latticeshield-client latticeshield"

# Workflow whose GitHub artifact attestations (SLSA build provenance) are accepted.
SIGNER_WORKFLOW="${REPO}/.github/workflows/release.yml"
# Must equal the first release built by the attesting release.yml workflow.
# Releases below it carry no attestation; pre-releases of it (v0.4.0-rc.N) do.
MIN_ATTESTED_VERSION="0.4.0"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
NC='\033[0m'

info()  { printf '%b\n' "${GREEN}[INFO]${NC}  $*"; }
warn()  { printf '%b\n' "${YELLOW}[WARN]${NC}  $*" >&2; }
error() { printf '%b\n' "${RED}[ERROR]${NC} $*" >&2; }

detect_target() {
    os=$(uname -s)
    arch=$(uname -m)
    case "${os}-${arch}" in
        Linux-x86_64)   echo "x86_64-unknown-linux-gnu" ;;
        Linux-aarch64)  echo "aarch64-unknown-linux-gnu" ;;
        Darwin-x86_64)  echo "x86_64-apple-darwin" ;;
        Darwin-arm64)   echo "aarch64-apple-darwin" ;;
        *)
            error "Unsupported platform: ${os}-${arch}"
            error "Supported: Linux x86_64/aarch64, macOS x86_64/arm64"
            exit 1
            ;;
    esac
}

get_latest_tag() {
    curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
        | grep '"tag_name"' \
        | sed 's/.*"tag_name": *"\([^"]*\)".*/\1/'
}

# check_bool <name> <set-marker> <value>: the variable must be unset, 0 or 1.
check_bool() {
    if [ -n "$2" ] && [ "$3" != "0" ] && [ "$3" != "1" ]; then
        error "$1 must be unset, 0 or 1 (got '$3')."
        exit 1
    fi
}

# is_version <v>: v<major>.<minor>.<patch>[-<prerelease of [0-9A-Za-z.-]>].
is_version() {
    # Reject any other character first, in the shell: awk -v would unescape
    # backslashes and print errors for newlines.
    case "${1#v}" in
        "" | *[!0-9A-Za-z.-]*) return 1 ;;
    esac
    awk -v v="$1" 'BEGIN { exit !(v ~ /^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$/) }'
}

# normalize_tag <tag>: prints the tag with a leading "v", or fails if invalid.
normalize_tag() {
    case "$1" in v*) t="$1" ;; *) t="v$1" ;; esac
    is_version "${t}" || return 1
    printf '%s\n' "${t}"
}

# version_cmp <a> <b>: prints -1, 0 or 1 comparing two validated versions.
# Cores compare numerically; a pre-release sorts below its final release.
version_cmp() {
    awk -v a="$1" -v b="$2" '
        BEGIN {
            sub(/^v/, "", a); sub(/^v/, "", b)
            pa = index(a, "-") > 0; pb = index(b, "-") > 0
            sub(/-.*/, "", a); sub(/-.*/, "", b)
            split(a, x, "."); split(b, y, ".")
            for (i = 1; i <= 3; i++) {
                if (x[i] + 0 < y[i] + 0) { print -1; exit }
                if (x[i] + 0 > y[i] + 0) { print 1; exit }
            }
            if (pa && !pb) { print -1; exit }
            if (!pa && pb) { print 1; exit }
            print 0
        }'
}

# Refuses to replace an installed newer (or unidentifiable) version unless
# LATTICESHIELD_ALLOW_DOWNGRADE=1.
check_downgrade() {
    tag="$1"
    [ -e "${INSTALL_DIR}/latticeshield" ] || return 0
    [ "${LATTICESHIELD_ALLOW_DOWNGRADE:-0}" = "1" ] && return 0
    installed=$("${INSTALL_DIR}/latticeshield" --version 2>/dev/null) || installed=""
    installed=$(printf '%s\n' "${installed}" | awk 'NR == 1 { print $2 }' 2>/dev/null) || installed=""
    if ! installed=$(normalize_tag "${installed}"); then
        error "Cannot determine the installed version of ${INSTALL_DIR}/latticeshield; refusing to replace it."
        error "Set LATTICESHIELD_ALLOW_DOWNGRADE=1 to install ${tag} anyway."
        exit 1
    fi
    if [ "$(version_cmp "${tag}" "${installed}")" = "-1" ]; then
        error "Refusing to downgrade: ${INSTALL_DIR}/latticeshield is ${installed}, requested ${tag}."
        error "Set LATTICESHIELD_ALLOW_DOWNGRADE=1 to install an older version anyway."
        exit 1
    fi
}

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

verify_checksum() {
    file="$1"
    expected=$(grep "  ${file}$" checksums.txt | awk '{print $1}')
    if [ -z "${expected}" ]; then
        error "No checksum entry found for ${file} in checksums.txt"
        exit 1
    fi
    actual=$(sha256_of "${file}")
    if [ "${expected}" != "${actual}" ]; then
        error "Checksum mismatch for ${file}"
        error "  Expected: ${expected}"
        error "  Actual:   ${actual}"
        exit 1
    fi
}

# gh_on_path: a file named gh exists in PATH (command -v skips one that is
# not executable).
gh_on_path() {
    gp_rest="${PATH}:"
    while [ -n "${gp_rest}" ]; do
        gp_dir="${gp_rest%%:*}"
        gp_rest="${gp_rest#*:}"
        [ -f "${gp_dir:-.}/gh" ] && return 0
    done
    return 1
}

# Decides, before any download, whether attestations are verified: sets
# ATTEST to "verify" or "skip", or aborts.
attestation_precheck() {
    tag="$1"
    ATTEST=skip
    if [ "$(version_cmp "${tag%%-*}" "v${MIN_ATTESTED_VERSION}")" = "-1" ]; then
        if [ "${LATTICESHIELD_REQUIRE_ATTESTATION:-0}" = "1" ]; then
            error "${tag} has no build provenance attestation (first attested release: v${MIN_ATTESTED_VERSION}),"
            error "but LATTICESHIELD_REQUIRE_ATTESTATION=1 requires one. Nothing was installed."
            exit 1
        fi
        warn "${tag} predates build provenance attestations (first attested release: v${MIN_ATTESTED_VERSION}); skipping attestation verification."
        return 0
    fi
    # Attestation cannot be verified when gh is missing, cannot run, lacks
    # --source-ref, or is not authenticated for github.com: warn and
    # continue on checksums, or abort before any release asset is downloaded
    # with LATTICESHIELD_REQUIRE_ATTESTATION=1.
    if ! command -v gh >/dev/null 2>&1 && ! gh_on_path; then
        reason="GitHub CLI (gh) not found"
        fix="install gh (https://cli.github.com) and run 'gh auth login'"
    elif ! command -v gh >/dev/null 2>&1 \
        || ! gh_version=$(gh --version 2>/dev/null) \
        || ! printf '%s\n' "${gh_version}" | grep -q '^gh version'; then
        reason="gh is installed but could not be run"
        fix="reinstall gh (https://cli.github.com)"
    elif ! gh attestation verify --help 2>/dev/null | grep -q -- '--source-ref'; then
        reason="The installed gh does not support --source-ref for 'gh attestation verify'"
        fix="update gh (https://cli.github.com)"
    elif ! gh auth status --hostname github.com >/dev/null 2>&1; then
        reason="gh is not authenticated"
        fix="run 'gh auth login'"
    else
        ATTEST=verify
        return 0
    fi
    if [ "${LATTICESHIELD_REQUIRE_ATTESTATION:-0}" = "1" ]; then
        error "${reason}; build provenance cannot be verified, but LATTICESHIELD_REQUIRE_ATTESTATION=1 requires it."
        error "To fix it, ${fix}, and try again. Nothing was installed."
        exit 1
    fi
    warn "${reason}; skipping build provenance verification (checksums are still verified)."
    warn "To fix it, ${fix}. To verify manually, download the binary from the release and run:"
    warn "    gh attestation verify <binary> --repo ${REPO} --signer-workflow ${SIGNER_WORKFLOW} --source-ref refs/tags/${tag}"
    warn "Set LATTICESHIELD_REQUIRE_ATTESTATION=1 to make this verification mandatory."
}

# Verifies the GitHub artifact attestation (build provenance) of each artifact.
verify_attestations() {
    tag="$1"
    shift
    [ "${ATTEST}" = "verify" ] || return 0
    for artifact in "$@"; do
        info "Verifying attestation for ${artifact}..."
        if ! gh attestation verify "${artifact}" --repo "${REPO}" \
            --signer-workflow "${SIGNER_WORKFLOW}" --source-ref "refs/tags/${tag}" >&2; then
            error "Attestation verification failed for ${artifact}; nothing was installed."
            error "The binary was not built by ${SIGNER_WORKFLOW}, or gh could not check it"
            error "(make sure gh is up to date and authenticated with 'gh auth login')."
            exit 1
        fi
    done
}

install_bin() {
    if install -m 755 "$1" "$2" 2>/dev/null; then
        return 0
    fi
    sudo install -m 755 "$1" "$2"
}

main() {
    target=$(detect_target)

    check_bool LATTICESHIELD_REQUIRE_ATTESTATION "${LATTICESHIELD_REQUIRE_ATTESTATION+set}" "${LATTICESHIELD_REQUIRE_ATTESTATION-}"
    check_bool LATTICESHIELD_ALLOW_DOWNGRADE "${LATTICESHIELD_ALLOW_DOWNGRADE+set}" "${LATTICESHIELD_ALLOW_DOWNGRADE-}"

    info "Detected platform: ${target}"
    if [ -n "${LATTICESHIELD_VERSION+set}" ] && [ -z "${LATTICESHIELD_VERSION}" ]; then
        error "LATTICESHIELD_VERSION is set but empty: unset it to install the latest release, or set a tag such as v0.4.0."
        exit 1
    fi
    if [ -n "${LATTICESHIELD_VERSION:-}" ]; then
        raw_tag="${LATTICESHIELD_VERSION}"
        pinned=1
    else
        info "Fetching latest release tag..."
        raw_tag=$(get_latest_tag)
        pinned=0
        if [ -z "${raw_tag}" ]; then
            error "Could not determine latest release tag. Check your internet connection."
            exit 1
        fi
    fi

    if ! tag=$(normalize_tag "${raw_tag}"); then
        error "Invalid release tag '${raw_tag}': expected v<major>.<minor>.<patch>[-<prerelease>]."
        exit 1
    fi

    # Never install an unattested release silently through "latest".
    if [ "${pinned}" = "0" ] \
        && [ "$(version_cmp "${tag%%-*}" "v${MIN_ATTESTED_VERSION}")" = "-1" ]; then
        error "${tag} has no build provenance attestation (first attested release: v${MIN_ATTESTED_VERSION})."
        error "To install it anyway, pin it explicitly: LATTICESHIELD_VERSION=${tag}"
        exit 1
    fi

    check_downgrade "${tag}"
    attestation_precheck "${tag}"

    info "Installing LatticeShield ${tag}..."
    base_url="https://github.com/${REPO}/releases/download/${tag}"

    tmpdir=$(mktemp -d)
    trap 'rm -rf "${tmpdir}"' EXIT
    cd "${tmpdir}"

    info "Downloading checksums.txt..."
    curl -fsSL "${base_url}/checksums.txt" -o checksums.txt

    # Download and verify everything before installing anything.
    artifacts=""
    for bin in ${BINS}; do
        artifact="${bin}-${target}"
        info "Downloading ${bin}..."
        curl -fsSL "${base_url}/${artifact}" -o "${artifact}"

        info "Verifying checksum..."
        verify_checksum "${artifact}"
        artifacts="${artifacts} ${artifact}"
    done

    # shellcheck disable=SC2086 # artifact names contain no whitespace
    verify_attestations "${tag}" ${artifacts}

    for bin in ${BINS}; do
        info "Installing ${bin}..."
        install_bin "${bin}-${target}" "${INSTALL_DIR}/${bin}"
        info "  ✓ ${INSTALL_DIR}/${bin}"
    done

    if [ "$(uname -s)" = "Darwin" ]; then
        echo ""
        info "macOS: If Gatekeeper blocks the binaries, run:"
        for bin in ${BINS}; do
            echo "    xattr -d com.apple.quarantine ${INSTALL_DIR}/${bin}"
        done
    fi

    echo ""
    info "LatticeShield ${tag} installed successfully!"
    info "  latticeshield-bridge  → bridge proxy (server side)"
    info "  latticeshield-client  → client proxy (sidecar)"
    info "  latticeshield         → key management CLI"
}

main "$@"
