#!/bin/sh
# Runs every fuzz target for a number of seconds (60 unless given), one at a
# time or, given JOBS, that many side by side (one for each processor is as
# many as gives each target a processor of its own), starting
# from the committed fixture package and app bundle and their parts, from the
# manifests of the committed fixture extensions, from the binaries,
# property lists and asar archive of the committed fixture app bundles, and
# from the committed cache entries, job file and Native Messaging manifest.
# The resource table of an APK has no committed seed: its target starts
# from nothing.
#
#   fuzz/run.sh [SECONDS [JOBS]]
#
# Needs cargo-fuzz and the nightly toolchain pinned in rust-toolchain.toml
# next to this script; see README.md.
set -eu

seconds="${1:-60}"
jobs="${2:-1}"
cd "$(dirname "$0")"

fixture=../tests/fixtures/android/Skeleton.apk
seeds=target/seeds
rm -rf "$seeds"
bundle=../tests/fixtures/android/Skeleton.aab
mkdir -p "$seeds/zip" "$seeds/apk" "$seeds/dex" "$seeds/android_manifest" \
    "$seeds/extension_manifest" "$seeds/android_resources" "$seeds/android_proto" \
    "$seeds/macho" "$seeds/codesign" "$seeds/plist" "$seeds/asar" \
    "$seeds/http_cache" "$seeds/installed_items"
cp "$fixture" "$seeds/zip/"
cp "$fixture" "$seeds/apk/"
cp "$bundle" "$seeds/apk/"
unzip -q -j "$bundle" base/manifest/AndroidManifest.xml base/resources.pb -d "$seeds/android_proto"
unzip -q "$fixture" 'classes*.dex' -d "$seeds/dex"
unzip -q "$fixture" AndroidManifest.xml -d "$seeds/android_manifest"
extensions=../tests/fixtures/browser/Extensions
n=0
for file in "$extensions"/*/*/manifest.json "$extensions"/*/*/_locales/*/messages.json; do
    n=$((n + 1))
    cp "$file" "$seeds/extension_manifest/$n.json"
done

# The macOS readers. The Mach-O and signature targets take the size of the
# pieces they are fed in as their first byte: each binary is a seed twice,
# read in one piece of 255 bytes at a time and one byte at a time.
bundles=../tests/fixtures/macos
n=0
find "$bundles" -type f -path '*/Contents/*' ! -name '*.plist' ! -name '*.asar' ! -name '*.json' |
    while IFS= read -r file; do
        n=$((n + 1))
        for step in 377 001; do
            { printf "\\$step"; cat "$file"; } > "$seeds/macho/$n-$step"
            cp "$seeds/macho/$n-$step" "$seeds/codesign/$n-$step"
        done
    done
n=0
find "$bundles" -type f \( -name '*.plist' -o -name '*.xcprivacy' \) | while IFS= read -r file; do
    n=$((n + 1))
    cp "$file" "$seeds/plist/$n.plist"
done
n=0
find "$bundles" -type f -name '*.asar' | while IFS= read -r file; do
    n=$((n + 1))
    cp "$file" "$seeds/asar/$n.asar"
done

# What an app keeps and sets up outside its bundle.
outside=../tests/fixtures/outside
cp "$outside"/*.cache-entry "$seeds/http_cache/"
cp "$outside"/*.plist "$outside"/*.json "$seeds/installed_items/"

# Build for the compiler's own host. cargo-fuzz defaults to the triple it was
# built for, and its prebuilt Linux binary is a musl one: that target is not
# installed and cannot carry the address sanitizer.
host="$(rustc -vV | sed -n 's/^host: //p')"

targets="zip dex android_manifest android_resources android_proto apk extension_manifest
    macho codesign plist asar http_cache installed_items"

# Everything is built before anything runs, so that no target's time goes on
# compiling and the runs do not wait for each other's build.
cargo fuzz build --target "$host"

logs=target/logs
rm -rf "$logs"
mkdir -p "$logs"
for target in $targets; do mkdir -p "corpus/$target"; done

# Each target writes to a log of its own, and the logs are printed one after
# the other at the end, so that targets running side by side do not mix their
# lines. xargs runs all of them even when one fails, and then fails itself.
export host seconds seeds logs
status=0
echo "$targets" | xargs -n 1 -P "$jobs" sh -c '
    if cargo fuzz run --target "$host" "$1" "corpus/$1" "$seeds/$1" -- \
        -max_total_time="$seconds" -print_final_stats=1 > "$logs/$1" 2>&1
    then echo "ran clean: $1"
    else echo "FAILED: $1"; exit 1
    fi
' sh || status=1
for target in $targets; do
    echo "== $target: $seconds s"
    cat "$logs/$target"
done
[ "$status" = 0 ] || { echo "a fuzz target failed: see FAILED above" >&2; exit 1; }
echo "ok: every target ran for $seconds s, $jobs at a time, and none failed"
