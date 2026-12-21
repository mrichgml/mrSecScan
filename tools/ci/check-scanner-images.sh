#!/usr/bin/env bash
# Checks that each scanner image reports the engines that image is meant to carry.
# Usage: tools/ci/check-scanner-images.sh <tag>
set -euo pipefail

tag="${1:?image tag, for example local}"

engines() {
  docker run --rm "mrsecscan-scanner${1:+-$1}:$tag" engines
}

expect_installed() {
  local image="$1" engine="$2" output="$3"
  if ! printf '%s\n' "$output" | grep -E "^${engine}[[:space:]]" | grep -q "installed" \
     || printf '%s\n' "$output" | grep -E "^${engine}[[:space:]]" | grep -q "not installed"; then
    echo "$image: expected $engine to be installed" >&2
    printf '%s\n' "$output" >&2
    exit 1
  fi
}

expect_missing() {
  local image="$1" engine="$2" output="$3"
  if ! printf '%s\n' "$output" | grep -E "^${engine}[[:space:]]" | grep -q "not installed"; then
    echo "$image: expected $engine to be absent" >&2
    printf '%s\n' "$output" >&2
    exit 1
  fi
}

base="$(engines base)"
cpp="$(engines cpp)"
dotnet="$(engines dotnet)"
java="$(engines java)"
rust="$(engines rust)"
all="$(docker run --rm "mrsecscan-scanner:$tag" engines)"

for output_name in base cpp dotnet java rust; do
  output="${!output_name}"
  expect_installed "$output_name" opengrep "$output"
  expect_installed "$output_name" osv-scanner "$output"
done
expect_installed all opengrep "$all"
expect_installed all osv-scanner "$all"

for engine in clang-tidy cppcheck roslyn spotbugs pmd clippy fsharplint; do
  expect_missing base "$engine" "$base"
done

expect_installed cpp clang-tidy "$cpp"
expect_installed cpp cppcheck "$cpp"
for engine in roslyn spotbugs pmd clippy fsharplint; do
  expect_missing cpp "$engine" "$cpp"
done

expect_installed dotnet roslyn "$dotnet"
expect_installed dotnet fsharplint "$dotnet"
for engine in clang-tidy cppcheck spotbugs pmd clippy; do
  expect_missing dotnet "$engine" "$dotnet"
done

expect_installed java spotbugs "$java"
expect_installed java pmd "$java"
for engine in clang-tidy cppcheck roslyn clippy fsharplint; do
  expect_missing java "$engine" "$java"
done

expect_installed rust clippy "$rust"
for engine in clang-tidy cppcheck roslyn spotbugs pmd fsharplint; do
  expect_missing rust "$engine" "$rust"
done

if printf '%s\n' "$all" | grep -q "not installed"; then
  echo "all-in-one scanner image is missing an engine" >&2
  printf '%s\n' "$all" >&2
  exit 1
fi

echo "Scanner images report the expected engines."
