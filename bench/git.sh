#!/bin/bash
# Times git commands in a repository mounted over a delayed, lossy link.
# usage: bench/git.sh [LOFUSE_BINARY] [DELAY_MS_EACH_WAY] [LOSS_PERCENT_EACH_WAY] [REPO_TO_COPY]
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=$(realpath "${1:-$HERE/../target/release/lofuse}")
DELAY=${2:-10}
LOSS=${3:-0}
REPO=$(realpath "${4:-$HERE/..}")
WORK=${LOFUSE_BENCH_DIR:-${TMPDIR:-/tmp}/lofuse-git-bench}
HOST_PORT=56021
PROXY_PORT=56022

rm -rf "$WORK"
mkdir -p "$WORK/remote"
git clone -q --no-hardlinks "$REPO" "$WORK/share"
git -C "$WORK/share" repack -q -a -d
export LOFUSE_DIR
LINE=$(cd "$WORK/share" && LOFUSE_DIR=$WORK/host "$BIN" share -b 127.0.0.1 -p $HOST_PORT)
python3 "$HERE/relay.py" $PROXY_PORT $HOST_PORT "$DELAY" "$LOSS" &
PROXY=$!
sleep 0.4
(cd "$WORK/remote" && LOFUSE_DIR=$WORK/peer "$BIN" connect "127.0.0.1:$PROXY_PORT:${LINE#*:}" -o repo > /dev/null)
cd "$WORK/remote/repo" || exit 1

time_it() {
    local name=$1 start
    shift
    start=$(date +%s.%N)
    "$@" > /dev/null 2>&1
    printf "%-24s %6.2f s\n" "$name" "$(echo "$(date +%s.%N) - $start" | bc)"
}

FILE=$(git ls-files 'src/*.rs' | head -1)
echo "round trip $((DELAY * 2)) ms, $LOSS% lost each way, $(git ls-files | wc -l) files, $(git rev-list --count HEAD) commits"
time_it "status (first)" git status
time_it "status (again)" git status
sleep 6
time_it "status (cache expired)" git status
sleep 6
time_it "log -20 (cache expired)" git log -20 --oneline
time_it "log -20" git log -20 --oneline
time_it "log --stat" git log --stat
time_it "show HEAD" git show HEAD
time_it "diff" git diff
time_it "grep" git grep -n fn
time_it "blame" git blame "$FILE"
echo "// bench" >> "$FILE"
time_it "status (one change)" git status
time_it "diff (one change)" git diff
time_it "add" git add -A
time_it "commit" git -c user.name=bench -c user.email=bench@example.invalid commit -q -m bench
time_it "checkout HEAD~1" git checkout -q HEAD~1
time_it "checkout -" git checkout -q -
time_it "branch + switch" git switch -q -c bench-branch
time_it "stash cycle" bash -c 'echo x >> README.md && git stash -q && git stash pop -q'
sleep 6
echo "// host" >> "$WORK/share/$FILE"
[ "$(git status --porcelain)" = "$(git -C "$WORK/share" status --porcelain)" ] && echo "a change on the host is seen"
[ "$(git diff | sha1sum)" = "$(git -C "$WORK/share" diff | sha1sum)" ] && echo "diff matches the host's"
git -C "$WORK/share" fsck > /dev/null 2>&1 && echo "host repository intact"

cd /
LOFUSE_DIR=$WORK/peer "$BIN" stop --all > /dev/null
LOFUSE_DIR=$WORK/host "$BIN" stop --all > /dev/null
kill $PROXY
