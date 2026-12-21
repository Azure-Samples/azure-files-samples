#!/usr/bin/env bash
set -euo pipefail
steps=$1
mirror=/share/demo
check_state() {
  local dir="$mirror/checkpoint-$1"
  for file in adapter_model.safetensors optimizer.pt scheduler.pt rng_state.pth trainer_state.json; do
    test -s "$dir/$file" || { echo "Missing or empty $dir/$file" >&2; exit 1; }
  done
  python -c 'import json, sys
with open(sys.argv[1]) as stream:
    step = json.load(stream)["global_step"]
if step != int(sys.argv[2]):
    sys.exit(f"Unexpected checkpoint step: {step}")
print(f"Verified shared checkpoint: {step}")' "$dir/trainer_state.json" "$1"
}

findmnt -no FSTYPE,OPTIONS /share | grep 'vers=4.1'
test ! -e /local/output || { echo "Local output must be empty" >&2; exit 1; }
if [[ $steps == 10 ]]; then
  mkdir "$mirror"
elif [[ $steps == 20 ]]; then
  check_state 10
  test "$(find "$mirror" -maxdepth 1 -name 'checkpoint-*' -printf '%f\n')" = checkpoint-10 ||
    { echo "Expected only checkpoint-10" >&2; exit 1; }
else
  echo "Expected 10 or 20 steps" >&2
  exit 1
fi

python /recipe/prepare.py
cp /recipe/train.yaml /local/train.yaml
printf '\nmax_steps: %s\n' "$steps" >> /local/train.yaml
HF_HUB_OFFLINE=1 python -m axolotl.cli.train /local/train.yaml 2>&1 | tee /local/train.log
if [[ $steps == 20 ]]; then
  grep -F 'Using auto-resume functionality to resume from checkpoint at /share/demo/checkpoint-10' /local/train.log
fi
check_state "$steps"
cd "/local/output/checkpoint-$steps"
sha256sum ./*.* | (cd "$mirror/checkpoint-$steps" && sha256sum -c -)
