#!/usr/bin/env bash
# test_guest_runner_layout.sh (APIARY#4673) -- guest-runner.sh makes the run's
# subfolder one part at a time: no climbing, no absolute path, no link, and
# nothing outside the start folder. Drives the script's own function.
set -euo pipefail

fail() {
  echo "FAIL: $*" >&2; exit 1
}
pass() { echo "pass: $*"; }

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
runner_script="$script_dir/../guest-runner.sh"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sbx_uid=$(id -u)

# The tests run unprivileged: no change of owner.
chown() { :; }
install() {
  local args=()
  while (($#)); do
    case $1 in -o | -g) shift 2 ;; *) args+=("$1") && shift ;; esac
  done
  command install "${args[@]}"
}

eval "$(sed -n '/^make_inside() ($/,/^)$/p' "$runner_script")"
declare -F make_inside >/dev/null || fail "make_inside not found in guest-runner.sh"

root="$work/root"
outside="$work/outside"
mkdir "$root" "$outside"
ln -s "$outside" "$root/link"
ln -s "$work/nowhere" "$root/dangling"
ln -s .. "$root/up"
: >"$root/file"

made=$(make_inside "$root" 'App 1/data') || fail "a nested folder was refused"
[[ $made == "$root/App 1/data" && -d $made ]] || fail "made $made"
pass "a nested folder with a space"
make_inside "$root" 'App 1/data' >/dev/null || fail "an existing plain folder was refused"
made=$(make_inside "$root" 'Ünïcode/程序') || fail "a Unicode folder was refused"
[[ -d $made ]] || fail "no Unicode folder"
pass "existing and Unicode folders"

for folder in ../x a/../../x .. . /etc a//b 'a/' link link/sub dangling up up/outside file file/sub; do
  if make_inside "$root" "$folder" >/dev/null 2>&1; then
    fail "accepted $folder"
  fi
done
[[ -z $(ls -A "$outside") && ! -e $work/nowhere && ! -e $work/x ]] || fail "something was made outside the root"
pass "climbing, absolute paths and links are refused"

ln -s "$outside" "$work/redirected"
if make_inside "$work/redirected" a >/dev/null 2>&1; then
  fail "accepted a root that is a link"
fi
[[ -z $(ls -A "$outside") ]] || fail "made a folder behind a redirected root"
pass "a start folder that is a link is refused"

# The whole staging block of a run with options.
# shellcheck disable=SC2016
{
  sed -n '/^guest_folder() {$/,/^}$/p' "$runner_script"
  echo 'layout_error='
  sed -n '/^if \$has_run_config && \[\[ \$target_kind != url \]\]; then$/,/^fi$/p' "$runner_script"
} >"$work/stage.sh"

# stage SUBFOLDER WORKING_DIRECTORY -> "layout_error|sample|cwd"
stage() (
  sbx_home="$work/home" sample="$work/sample" desktop=false has_run_config=true target_kind=file kind=shell doc_ext=
  capture_name=tool.sh hide_source=false change_extension=false elevate=false sample_name=sample
  run_dir="$work/input" run_uid=$sbx_uid run_user=sandbox run_home=$sbx_home extension_changed=false
  start_location=downloads start_subfolder=$1 working_directory=$2
  cd "$work"
  # shellcheck disable=SC1091
  source "$work/stage.sh"
  # shellcheck disable=SC2154
  printf '%s|%s|%s' "$layout_error" "$sample" "$(pwd -P)"
)
echo 'echo' >"$work/sample"
mkdir -p "$work/home/Downloads" "$work/home/Desktop"
real=$(realpath "$work")

got=$(stage '' '')
[[ $got == "|$work/home/Downloads/tool.sh|$real/home/Downloads" ]] || fail "without the options: $got"
pass "without the options the sample starts where it lies"
got=$(stage 'vendor/app' desktop)
[[ $got == "|$work/home/Downloads/vendor/app/tool.sh|$real/home/Desktop" ]] || fail "subfolder and working directory: $got"
pass "the sample lies in the subfolder and starts in the working directory"
got=$(stage 'vendor/app' '')
[[ $got == "a file of the sample's name is already in the subfolder|$work/sample|$real" ]] || fail "collision: $got"
pass "an existing file is not overwritten"
ln -s "$outside" "$work/home/Downloads/away"
got=$(stage away '')
[[ $got == "the subfolder could not be made"*"|$work/sample|$real" && -z $(ls -A "$outside") ]] || fail "link: $got"
pass "a link stops the run and nothing is placed"
rmdir "$work/home/Desktop" && ln -s "$outside" "$work/home/Desktop"
got=$(stage '' desktop)
[[ $got == "the working directory is a link or not a folder|$work/sample|$real" ]] || fail "linked working directory: $got"
pass "a working directory that is a link stops the run"
got=$(stage '' /etc)
[[ $got == "unknown working directory|$work/sample|$real" ]] || fail "unknown working directory: $got"
pass "only the listed working directories"
