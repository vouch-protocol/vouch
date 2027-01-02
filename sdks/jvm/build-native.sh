#!/usr/bin/env bash
#
# Build the native core for the JVM SDK: the host platform (desktop JVM),
# one named platform (see below), or, optionally, Android ABIs via
# cargo-ndk. The host library is placed both in
# lib/ (for tests) and in src/main/resources/<jna-platform>/ (bundled in the jar
# so JNA finds it on the classpath). Also refreshes the UniFFI Kotlin binding.
#
set -euo pipefail
cd "$(dirname "$0")"
export PATH="$HOME/.cargo/bin:$PATH"

CORE="../../core/uniffi"
NAME="vouch_core_uniffi"

# With a JNA platform name as the first argument, build only that
# platform's library into src/main/resources/<platform>/. The Maven Central
# release does this on one runner per OS. Supported platforms:
# linux-x86-64, linux-aarch64, darwin-x86-64, darwin-aarch64, win32-x86-64.
if [ -n "${1:-}" ]; then
  JNA="$1"
  case "$JNA" in
    linux-x86-64)   TARGET="x86_64-unknown-linux-gnu";  LIB="lib$NAME.so";;
    linux-aarch64)  TARGET="aarch64-unknown-linux-gnu"; LIB="lib$NAME.so";;
    darwin-x86-64)  TARGET="x86_64-apple-darwin";       LIB="lib$NAME.dylib";;
    darwin-aarch64) TARGET="aarch64-apple-darwin";      LIB="lib$NAME.dylib";;
    win32-x86-64)   TARGET="x86_64-pc-windows-msvc";    LIB="$NAME.dll";;
    *) echo "unsupported platform: $JNA"; exit 1;;
  esac
  rustup target add "$TARGET"
  echo "==> building $NAME for $JNA ($TARGET)"
  ( cd "$CORE" && cargo build --release --locked --target "$TARGET" )
  mkdir -p "src/main/resources/$JNA"
  cp "$CORE/target/$TARGET/release/$LIB" "src/main/resources/$JNA/$LIB"
  echo "==> placed src/main/resources/$JNA/$LIB"
  exit 0
fi

echo "==> building host native lib"
( cd "$CORE" && cargo build --release --locked )

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64)  JNA="linux-x86-64";  EXT="so";;
  Linux-aarch64) JNA="linux-aarch64"; EXT="so";;
  Darwin-arm64)  JNA="darwin-aarch64"; EXT="dylib";;
  Darwin-x86_64) JNA="darwin-x86-64";  EXT="dylib";;
  *) echo "unknown host; place the library manually"; JNA="unknown"; EXT="so";;
esac

mkdir -p lib "src/main/resources/$JNA"
cp "$CORE/target/release/lib$NAME.$EXT" "lib/"
cp "$CORE/target/release/lib$NAME.$EXT" "src/main/resources/$JNA/"

echo "==> refreshing UniFFI Kotlin binding"
( cd "$CORE" && cargo run -q --release --locked --bin uniffi-bindgen -- generate src/vouch_core.udl --language kotlin --out-dir generated/kotlin )
cp "$CORE/generated/kotlin/uniffi/vouch_core/vouch_core.kt" src/main/kotlin/vouch_core.kt

cat <<'NOTE'
==> done (host).

For Android, build per-ABI shared libraries with cargo-ndk and place them under
src/main/jniLibs/<abi>/ :

  cargo install cargo-ndk
  rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android
  (cd ../../core/uniffi && cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -t x86 \
       -o ../../sdks/jvm/src/main/jniLibs build --release)

Build + test the JVM SDK with:  gradle test
NOTE
