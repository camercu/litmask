#!/usr/bin/env bash
# Rerun a CI run's failed jobs when the only thing that failed it was
# GitHub not assigning a hosted runner (macOS arm64 capacity, mostly).
# Such a job is cancelled after ~15 minutes in the queue with no steps.
#
# Usage: retry-unassigned-runners.sh <run-id> <attempt>
# Env:   GH_TOKEN, GITHUB_REPOSITORY (owner/name), DRY_RUN=1 to only
#        print the decision.
#
# It reruns only when every failed job that blocks the run is such a
# job, so a real failure, or a flaky one, is never retried away. Jobs
# with `continue-on-error: true` in the run's own workflow file do not
# block the run, so they are ignored. A job whose name the workflow
# builds from an expression (`${{ matrix.os }}`) cannot be matched and
# counts as blocking: the script then does nothing.
set -euo pipefail

run_id=$1
attempt=$2
repo="repos/$GITHUB_REPOSITORY"
not_acquired="The job was not acquired by Runner of type hosted even after multiple attempts"

say() { printf 'retry-unassigned: %s\n' "$*"; }

run=$(gh api "$repo/actions/runs/$run_id")
head_sha=$(jq -r .head_sha <<<"$run")
workflow_path=$(jq -r .path <<<"$run")
branch=$(jq -r .head_branch <<<"$run")

advisory=$(gh api "$repo/contents/$workflow_path?ref=$head_sha" --jq .content |
    base64 -d |
    yq -r '.jobs | to_entries[] | select(.value."continue-on-error" == true)
        | (.value.name // .key)')

jobs=$(gh api --paginate "$repo/actions/runs/$run_id/attempts/$attempt/jobs?per_page=100" |
    jq -s '[.[].jobs[]]')
blocking=$(jq --arg advisory "$advisory" '
    ($advisory | split("\n") | map(select(. != ""))) as $skip
    | [.[] | select((.conclusion // "") as $c
        | ($c != "success" and $c != "skipped" and $c != "neutral"))
      | select(.name as $n | $skip | index($n) | not)]' <<<"$jobs")

if [[ $(jq length <<<"$blocking") -eq 0 ]]; then
    say "no blocking failure in run $run_id attempt $attempt"
    exit 0
fi

for id in $(jq -r '.[].id' <<<"$blocking"); do
    job=$(jq --argjson id "$id" '.[] | select(.id == $id)' <<<"$blocking")
    name=$(jq -r .name <<<"$job")
    if ! jq -e '.conclusion == "cancelled" and (.runner_id // 0) == 0
            and (.steps | length) == 0' <<<"$job" >/dev/null; then
        say "not retrying: '$name' ran and failed"
        exit 0
    fi
    # A manual cancellation looks the same but carries no failure
    # annotation, or a different one.
    reason=$(gh api "$repo/check-runs/$id/annotations" \
        --jq '.[] | select(.annotation_level == "failure") | .message')
    if [[ $reason != "$not_acquired" ]]; then
        say "not retrying: '$name' was cancelled for another reason"
        exit 0
    fi
done

# Rerunning a superseded run could cancel the newer one through
# workflow concurrency. Any newer run of the workflow on the branch
# counts, whatever its event: a dispatched run supersedes a push run.
latest=$(gh api --method GET "$repo/actions/runs" -f branch="$branch" -F per_page=20 |
    jq --arg path "$workflow_path" '[.workflow_runs[] | select(.path == $path)][0].id')
if [[ $latest != "$run_id" ]]; then
    say "not retrying: run $run_id is superseded by $latest"
    exit 0
fi

names=$(jq -r '[.[].name] | join(", ")' <<<"$blocking")
if [[ ${DRY_RUN:-} == 1 ]]; then
    say "would rerun failed jobs of run $run_id (unassigned: $names)"
else
    say "rerunning failed jobs of run $run_id (unassigned: $names)"
    gh api --method POST "$repo/actions/runs/$run_id/rerun-failed-jobs" >/dev/null
fi
