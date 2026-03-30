#!/usr/bin/env bash
set -euo pipefail

if [[ $# -gt 1 ]]; then
  echo "Usage: $0 [count]"
  exit 1
fi

file1="adjectives.txt"
file2="enouns.txt"
count=${1:-1}

count_pickable_lines() {
  local file=$1
  awk 'NF { count++ } END { print count + 0 }' "$file"
}

pick_random_word() {
  local file=$1
  local line word_count idx
  local -a words

  line=$(awk 'NF' "$file" | shuf -n 1)
  [[ -n "$line" ]] || {
    echo "No pickable words found in $file" >&2
    return 1
  }

  read -r -a words <<< "$line"
  word_count=${#words[@]}
  (( word_count > 0 )) || {
    echo "No words found in selected line from $file" >&2
    return 1
  }
  idx=$((RANDOM % word_count))

  printf '%s\n' "${words[$idx]}"
}

file1_count=$(count_pickable_lines "$file1")
file2_count=$(count_pickable_lines "$file2")
total_combos=$((file1_count * file2_count))

{
  for ((i=1; i<=count; i++)); do
    w1=$(pick_random_word "$file1")
    w2=$(pick_random_word "$file2")
    echo "${w1}${w2}"
  done
} | LC_ALL=C sort -f

printf '\nPossible: %d\n' "$total_combos"
