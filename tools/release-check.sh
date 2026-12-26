#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# First step of a release: prints "version=" and "epoch=" for the later steps.
# For a tag, it also refuses unless the tag, the code and the list of changes agree,
# the commit is on main and its checks have passed.
set -euo pipefail
cd "$(dirname "$0")/.."
version=$(sed -n 's/^#define ST_VERSION "\(.*\)"$/\1/p' include/stanch/util.h)
[ -n "$version" ] || { echo "cannot read the version from util.h" >&2; exit 1; }
echo "version=$version"
echo "epoch=$(git log -1 --format=%ct)"
case ${GITHUB_REF:-} in
refs/tags/*)
    [ "$GITHUB_REF_NAME" = "v$version" ] || { echo "the tag $GITHUB_REF_NAME does not match version $version" >&2; exit 1; }
    case $version in *dev*) echo "version $version is not for release" >&2; exit 1 ;; esac
    grep -q "^## ${version//./\\.} " CHANGELOG.md || { echo "CHANGELOG.md has no entry for $version" >&2; exit 1; }
    ! grep -q "^## ${version//./\\.} (not released)" CHANGELOG.md || { echo "CHANGELOG.md still says \"not released\"" >&2; exit 1; }
    # A signed tag, by a key that GitHub knows to belong to the person who made it.
    read -r kind object < <(gh api "repos/$GITHUB_REPOSITORY/git/ref/tags/$GITHUB_REF_NAME" --jq '.object.type + " " + .object.sha')
    verified=no
    [ "$kind" != tag ] || verified=$(gh api "repos/$GITHUB_REPOSITORY/git/tags/$object" --jq '.verification.verified')
    [ "$verified" = true ] || { echo "the tag is not signed with a key that GitHub can verify" >&2; exit 1; }
    commit=$(git rev-parse "HEAD^{commit}") # not GITHUB_SHA, which could name the tag
    git fetch -q origin main
    git merge-base --is-ancestor "$commit" FETCH_HEAD || { echo "the tagged commit is not on main" >&2; exit 1; }
    result=$(gh api "repos/$GITHUB_REPOSITORY/commits/$commit/check-runs?check_name=ci-ok" \
        --jq '[.check_runs[] | select(.status == "completed")] | sort_by(.completed_at) | last | .conclusion')
    [ "$result" = success ] || { echo "ci-ok has not passed on this commit (it says: ${result:-nothing})" >&2; exit 1; }
    # The code scanner must have looked at exactly this commit and have nothing open.
    scans=$(gh api "repos/$GITHUB_REPOSITORY/code-scanning/analyses?ref=refs/heads/main&tool_name=CodeQL&per_page=100" \
        --jq "[.[] | select(.commit_sha == \"$commit\" and .error == \"\")] | length" 2>/dev/null) || scans=0
    [ "${scans:-0}" -ge 1 ] 2>/dev/null || { echo "the code scanner has no result for this commit on main" >&2; exit 1; }
    alerts=$(gh api "repos/$GITHUB_REPOSITORY/code-scanning/alerts?ref=refs/heads/main&state=open&per_page=100" --jq length 2>/dev/null) || alerts=unknown
    [ "$alerts" = 0 ] || { echo "the code scanner has open alerts (number: ${alerts:-unknown}): fix each one, or dismiss it with a reason" >&2; exit 1; }
    # GitHub creates a missing environment by itself, with nobody to ask. Without
    # this check, a tag could then publish without any approval.
    approvers=$(gh api "repos/$GITHUB_REPOSITORY/environments/release" \
        --jq '[.protection_rules[]? | select(.type == "required_reviewers") | .reviewers[]?] | length' 2>/dev/null) || approvers=0
    [ "${approvers:-0}" -ge 1 ] 2>/dev/null || { echo "the \"release\" environment has no required reviewer, so nobody would approve this release" >&2; exit 1; }
    ;;
esac
