#!/bin/sh
# Installs the ready-made `exposure` binary of a release, without Homebrew
# and without a compiler.
#
# What it does, and all it does:
#
#   1. works out which binary this machine needs (macOS or Linux, Apple
#      silicon/arm64 or x86-64);
#   2. downloads that archive and the release's SHA256SUMS file from this
#      project's GitHub releases, over HTTPS, into a temporary folder;
#   3. checks the archive against its SHA-256 and stops if they differ;
#   4. copies `exposure` to ~/.local/bin and the licences to
#      ~/.local/share/doc/exposure, and says so.
#
# It never asks for a password, never uses sudo, changes no shell profile
# and touches nothing outside those two folders and its temporary one.
# Read it before you run it: it is short on purpose.
#
#   sh install.sh [--version X.Y.Z] [--to DIR]
#
#   --version X.Y.Z   the release to install (default: the latest one)
#   --to DIR          where to put `exposure` (default: ~/.local/bin)
#
# The same can be set with EXPOSURE_VERSION and EXPOSURE_INSTALL_DIR.
# EXPOSURE_BASE_URL replaces the address the files are fetched from, for a
# mirror or a test; it must hold the archive and SHA256SUMS of the version.
#
# To remove what it installed: delete ~/.local/bin/exposure and
# ~/.local/share/doc/exposure.

set -eu

REPOSITORY="https://github.com/Adityaakr/exposure-scanner"

say() {
    printf '%s\n' "$*"
}

fail() {
    printf 'install.sh: %s\n' "$*" >&2
    exit 1
}

# Fetches $1 to the file $2. HTTPS only, unless the address was given by
# EXPOSURE_BASE_URL as a file on this machine.
fetch() {
    case "$1" in
        https://*) curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location --output "$2" "$1" ;;
        file://*) curl --proto '=file' --fail --silent --show-error --output "$2" "$1" ;;
        *) fail "will not fetch $1: only https:// addresses are fetched" ;;
    esac
}

# The SHA-256 of the file $1, as 64 hexadecimal digits.
sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d ' ' -f 1
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | cut -d ' ' -f 1
    else
        fail "neither sha256sum nor shasum is here, so the download cannot be checked"
    fi
}

main() {
    version="${EXPOSURE_VERSION:-}"
    dest="${EXPOSURE_INSTALL_DIR:-}"
    while [ $# -gt 0 ]; do
        case "$1" in
            --version)
                [ $# -ge 2 ] || fail "--version needs a value, such as 0.3.0"
                version="$2"
                shift 2
                ;;
            --to)
                [ $# -ge 2 ] || fail "--to needs a folder"
                dest="$2"
                shift 2
                ;;
            -h | --help)
                sed -n '2,/^$/p' "$0" 2>/dev/null | sed 's/^# \{0,1\}//' || true
                say "usage: sh install.sh [--version X.Y.Z] [--to DIR]"
                exit 0
                ;;
            *) fail "unknown option $1 (usage: sh install.sh [--version X.Y.Z] [--to DIR])" ;;
        esac
    done

    [ -n "${HOME:-}" ] || fail "HOME is not set, so there is no home folder to install into"
    [ -n "$dest" ] || dest="$HOME/.local/bin"
    case "$dest" in
        /*) ;;
        *) fail "--to takes a full path, such as $HOME/.local/bin, not $dest" ;;
    esac
    command -v curl >/dev/null 2>&1 || fail "curl is needed to download the release"
    command -v tar >/dev/null 2>&1 || fail "tar is needed to unpack the release"

    case "$(uname -s)" in
        Darwin) system="apple-darwin" ;;
        Linux) system="unknown-linux-musl" ;;
        *) fail "there is no ready-made binary for $(uname -s). To build from source: $REPOSITORY#install" ;;
    esac
    case "$(uname -m)" in
        arm64 | aarch64) cpu="aarch64" ;;
        x86_64 | amd64) cpu="x86_64" ;;
        *) fail "there is no ready-made binary for $(uname -m). To build from source: $REPOSITORY#install" ;;
    esac
    # A terminal that runs under Rosetta on Apple silicon says x86_64.
    if [ "$system" = "apple-darwin" ] && [ "$cpu" = "x86_64" ] &&
        [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || true)" = "1" ]; then
        cpu="aarch64"
    fi
    target="$cpu-$system"

    if [ -z "$version" ]; then
        # The page of the latest release redirects to the page of its tag.
        latest=$(curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location \
            --output /dev/null --write-out '%{url_effective}' "$REPOSITORY/releases/latest") ||
            fail "cannot ask GitHub for the latest release"
        version="${latest##*/}"
    fi
    version="${version#v}"
    case "$version" in
        "" | *[!0-9.]* | .* | *. | *..*) fail "\`$version\` is not a version such as 0.3.0" ;;
    esac

    base="${EXPOSURE_BASE_URL:-$REPOSITORY/releases/download/v$version}"
    archive="exposure-$version-$target.tar.gz"

    work=$(mktemp -d "${TMPDIR:-/tmp}/exposure-install.XXXXXXXX") || fail "cannot make a temporary folder"
    trap 'rm -rf "$work"' EXIT
    trap 'exit 1' HUP INT TERM

    say "exposure $version for $target"
    say "  from       $base"
    fetch "$base/SHA256SUMS" "$work/SHA256SUMS" ||
        fail "release v$version has no ready-made binaries (no SHA256SUMS at $base). v0.2.0 and the releases before it are source only: $REPOSITORY#install"
    fetch "$base/$archive" "$work/$archive" ||
        fail "release v$version has no binary for $target at $base/$archive"

    # The line of SHA256SUMS for this archive: 64 hexadecimal digits, two
    # spaces, the name.
    expected=$(awk -v name="$archive" '$2 == name && length($1) == 64 { print $1; exit }' "$work/SHA256SUMS")
    [ -n "$expected" ] || fail "SHA256SUMS of v$version does not list $archive"
    actual=$(sha256_of "$work/$archive")
    [ "$actual" = "$expected" ] ||
        fail "the download does not match its checksum and was not installed.
  expected $expected
  got      $actual"
    say "  sha256     $actual (matches SHA256SUMS)"

    tar -xzf "$work/$archive" -C "$work" || fail "cannot unpack $archive"
    unpacked="$work/exposure-$version-$target"
    [ -f "$unpacked/exposure" ] || fail "$archive holds no exposure binary"
    # It must run here and be the version asked for, before it replaces anything.
    said=$("$unpacked/exposure" --version 2>/dev/null) ||
        fail "the binary for $target does not run on this machine and was not installed"
    [ "$said" = "exposure $version" ] || fail "the binary says \`$said\`, not exposure $version, and was not installed"

    docs="$HOME/.local/share/doc/exposure"
    mkdir -p "$dest" "$docs" || fail "cannot create $dest and $docs"
    replaced=""
    [ -e "$dest/exposure" ] && replaced=" (replaced the one that was there)"
    # Into place in one step, so that a half-written file is never run.
    new="$dest/.exposure.new.$$"
    if ! { cp "$unpacked/exposure" "$new" && chmod 755 "$new" && mv -f "$new" "$dest/exposure"; }; then
        rm -f "$new"
        fail "cannot write $dest/exposure"
    fi
    rm -rf "$docs/LICENSES"
    cp -R "$unpacked/LICENSE" "$unpacked/NOTICE" "$unpacked/LICENSES" "$unpacked/THIRD-PARTY-LICENSES.txt" "$docs/" ||
        fail "cannot write the licences to $docs"

    say "  installed  $dest/exposure$replaced"
    say "  licences   $docs"
    say ""
    case ":${PATH:-}:" in
        *":$dest:"*)
            say "Run it:"
            say ""
            say "  exposure scan"
            ;;
        *)
            say "$dest is not on your PATH. Run it by its full name:"
            say ""
            say "  $dest/exposure scan"
            say ""
            say "or add the folder to your PATH, in ~/.zshrc or ~/.profile:"
            say ""
            say "  export PATH=\"$dest:\$PATH\""
            ;;
    esac
    say ""
    say "To remove it: rm -r \"$dest/exposure\" \"$docs\""
}

# Nothing runs until the whole script has arrived: a download cut short
# ends before this line, and does nothing.
main "$@"
