#!/usr/bin/env bash
# リポジトリのファジング（func Fuzz…）を 1 つずつ動かす（design.md 13.4）。
# 使い方: scripts/fuzz.sh [1 つあたりの時間（既定 30s）] [組の番号/組の数]
#   scripts/fuzz.sh 10s        全部を 10 秒ずつ
#   scripts/fuzz.sh 60s 2/4    4 組に分けた 2 組目
# 見つけた入力は testdata/fuzz に残る。直したら、その入力も一緒にコミットすると、普段の go test でも確かめる。
set -euo pipefail
cd "$(dirname "$0")/.."
time=${1:-30s}
shard=${2:-1/1}
i=${shard%/*} n=${shard#*/}
status=0 count=0
while IFS=: read -r file _ func; do
  count=$((count + 1))
  [ $((count % n)) -eq $((i % n)) ] || continue
  name=${func#func }
  dir=$(dirname "$file")
  echo "== $dir $name"
  (cd "$dir" && go test -run '^$' -fuzz "^${name}\$" -fuzztime "$time" .) || status=1
done < <(grep -rnoE --include='*_test.go' '^func Fuzz[A-Za-z0-9_]+' . | LC_ALL=C sort)
[ "$count" -gt 0 ] || { echo "ファジングのテストが見つからない" >&2; exit 1; }
exit $status
