#!/usr/bin/env python3
"""
GitHub Pull Request Miner

Downloads GitHub PR data (JSON, diffs, reviews, comments) with automatic
token rotation when rate limits are hit.

Usage:
    python miner.py [options] <repo1> [<repo2> ...]

Environment:
    GH_TOKEN_LIST  Comma-delimited list of GitHub personal access tokens.
                   Set this in a .env file (see .env.example).

Data is stored under data/<owner>/<repo>/<pr_id>/:
    <pr_id>.json          Pull request metadata
    <pr_id>.diff          Unified diff of the PR
    reviews/
        comments.json     Review comments as a JSON array (only with --reviews)
        <review_id>.json  Review objects (only with --reviews)
        _manifest         Expected review IDs (JSON content, only with --reviews)
    comments.json         PR review comments as a JSON array (only with --comments)
    timeline.json         PR issue timeline as a JSON array (only with --timeline)
    commits/
        <sha>.json        Commit metadata (only with --commits)
        <sha>.diff        Commit diff (only with --commits)
        _manifest         Expected commit SHAs (JSON content, only with --commits)
"""

import argparse
import json
import logging
import os
import re
import sys
import time
import urllib.request

from datetime import datetime, timedelta, timezone
from dotenv import load_dotenv
from github import Auth, Github, RateLimitExceededException, GithubException
from github.PullRequest import PullRequest
from pathlib import Path
from requests.exceptions import RequestException
from types import SimpleNamespace
from tqdm import tqdm


load_dotenv()

class CustomFormatter(logging.Formatter):
    # ANSI escape sequences for terminal text formatting
    grey = "\x1b[38;20m"
    yellow = "\x1b[33;20m"
    red = "\x1b[31;20m"
    bold_red = "\x1b[31;1m"
    reset = "\x1b[0m"

    # Map levels directly to their specific color codes
    COLORS = {
        logging.DEBUG: grey,
        logging.INFO: grey,
        logging.WARNING: yellow,
        logging.ERROR: red,
        logging.CRITICAL: bold_red,
    }

    def __init__(self, fmt="%(asctime)s %(levelname)s %(message)s", datefmt="%Y-%m-%dT%H:%M:%S"):
        super().__init__(fmt=fmt, datefmt=datefmt)

    def format(self, record):
        color = self.COLORS.get(record.levelno, self.reset)
        original_levelname = record.levelname
        record.levelname = f"{color}{original_levelname}{self.reset}"
        result = super().format(record)
        record.levelname = original_levelname
        return result

class TqdmLogHandler(logging.Handler):
    """Emit log records through tqdm.write so progress bars are redrawn."""

    def emit(self, record):
        try:
            tqdm.write(self.format(record), file=sys.stderr)
        except Exception:
            self.handleError(record)


# Create a stream handler for console output
def make_log_handler(logger):
    console_handler = TqdmLogHandler()
    console_handler.setFormatter(CustomFormatter())
    logger.propagate = False
    logger.addHandler(console_handler)

log_level = os.environ.get("LOG_LEVEL", "INFO").upper()
logging.basicConfig(level=log_level)
logger = logging.getLogger(__name__)
make_log_handler(logger)


# ---------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------
DEFAULT_LANGUAGES = {"Java", "C", "C++", "Python"}
DEFAULT_MIN_PARTICIPANTS = 2
DEFAULT_KEYWORDS = ["CWE-", "CVE-"]
DEFAULT_OPENED_BEFORE = datetime(2026, 8, 12, tzinfo=timezone.utc)
DEFAULT_OPENED_AFTER = datetime(1980, 1, 1, tzinfo=timezone.utc)
DATA_ROOT = Path("data")
SKIPPED_DATA_ROOT = Path("skipped")
_TOKEN_RE = re.compile(
    r"^(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})$"
)


def _is_valid_github_token(token: str) -> bool:
    """Return whether a token matches a current prefixed GitHub token format."""
    return _TOKEN_RE.fullmatch(token) is not None


# ---------------------------------------------------------------------------
# Token / rate-limit management
# ---------------------------------------------------------------------------
class TokenPool:
    """Round-robin token pool that respects per-token rate-limit resets.

    GitHub exposes separate rate-limit buckets for different API categories
    (e.g. ``core`` for most REST calls and ``search`` for the search API).
    Each token entry tracks a reset time per category so that the pool
    can rotate and sleep correctly regardless of which bucket a call uses.
    """

    def __init__(self, tokens: list[str]):
        if not tokens:
            raise ValueError("At least one GitHub token is required.")
        # Each entry: {"token": str, "client": Github, "reset_at": {category: datetime|None}}
        self._pool = [
            {
                "token": t,
                "client": Github(auth=Auth.Token(t), per_page=100, user_agent="CREST-PR-Miner/1.0.0 (https://github.com/unl-pal/crest-pr-miner)"),
                "remaining": {},
                "reset_at": {},
            }
            for t in tokens
        ]
        logger.debug("[pool] finding rate limits for all tokens...")
        for i in range(len(self._pool)):
            client = self._pool[i]["client"]
            self.update_rate_limit(client, "core")
            self.update_rate_limit(client, "search")
        self._current = 0

    def get(self, category: str = "core") -> Github:
        """Return the next available GitHub client in round-robin order.

        Only tokens whose ``category`` rate-limit reset time has passed are
        considered available.  If all tokens are exhausted the method sleeps
        until the earliest reset and then returns that token's client.
        """
        now = datetime.now(tz=timezone.utc)
        n = len(self._pool)

        # Try each token starting from _current, wrapping around.
        for offset in range(n):
            token_index = (self._current + offset) % n
            entry = self._pool[token_index]
            ra = entry["reset_at"].get(category)
            remaining = entry["remaining"].get(category)
            if remaining is None:
                available = ra is None or ra <= now
            else:
                # A zero count becomes usable once its reset time has passed.
                available = remaining > 0 or (ra is not None and ra <= now)
            if available:
                logger.info("[pool] using token %s/%s with last known remaining %s, reset %s", token_index + 1, n, remaining, ra)
                self._current = (token_index + 1) % n
                return entry["client"]

        # All tokens are rate-limited for this category; sleep until earliest reset.
        best = min(self._pool, key=lambda e: e["reset_at"].get(category, now))
        wait = (best["reset_at"][category] - now).total_seconds() + 5
        logger.warning(
            "[pool] All tokens rate-limited for '%s'; sleeping %.0f seconds until %s",
            category,
            wait,
            best["reset_at"][category].isoformat(),
        )
        time.sleep(wait)
        self._current = (self._pool.index(best) + 1) % n
        return best["client"]

    def get_token(self, client: Github) -> str | None:
        """Return the raw token string associated with a client."""
        for entry in self._pool:
            if entry["client"] is client:
                return entry["token"]
        return None

    def _fetch_reset(self, client: Github, category: str) -> datetime | None:
        """Fetch the rate-limit reset time for *category* from the API."""
        try:
            rl = client.get_rate_limit().resources
            resource = getattr(rl, category, None)
            if resource is not None:
                reset_ts = resource.reset
                return reset_ts.replace(tzinfo=timezone.utc)
        except Exception as e:
            print(e)
        return None

    def record_response_headers(self, client: Github, category: str, headers) -> bool:
        """Update rate-limit state from a response's X-RateLimit headers."""
        if headers is None:
            return False

        remaining_raw = headers.get("x-ratelimit-remaining")
        reset_raw = headers.get("x-ratelimit-reset")
        if remaining_raw is None and reset_raw is None:
            return False

        try:
            remaining = int(remaining_raw) if remaining_raw is not None else None
        except (TypeError, ValueError):
            remaining = None
        try:
            ts = (
                datetime.fromtimestamp(int(reset_raw), tz=timezone.utc)
                if reset_raw is not None
                else None
            )
        except (TypeError, ValueError, OSError):
            ts = None

        for token_index, entry in enumerate(self._pool):
            if entry["client"] is client:
                if ts is not None:
                    entry["reset_at"][category] = ts
                if remaining is not None:
                    entry["remaining"][category] = remaining
                logger.debug(
                    "[pool] token %s category %s response headers reset %s remaining %s",
                    token_index + 1,
                    category,
                    ts,
                    remaining,
                )
                return remaining is not None or ts is not None
        return False

    def update_rate_limit(self, client: Github, category: str = "core"):
        """Refresh the rate-limit state for a client after an API call."""
        try:
            resource = getattr(client.get_rate_limit().resources, category, None)
        except Exception as e:
            print(e)
            return
        if resource is None:
            return

        ts = resource.reset
        if ts is not None:
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            else:
                ts = ts.astimezone(timezone.utc)
        remaining = resource.remaining

        for token_index, entry in enumerate(self._pool):
            if entry["client"] is client:
                if ts is not None:
                    entry["reset_at"][category] = ts
                if remaining is not None:
                    entry["remaining"][category] = remaining
                logger.debug(
                    "[pool] token %s category %s resets %s remaining %s",
                    token_index + 1,
                    category,
                    ts,
                    remaining,
                )
                break

    def mark_rate_limited(
        self,
        client: Github,
        category: str = "core",
        retry_after: int | None = None,
    ):
        """Record when a rate-limited client may be used again."""
        for entry in self._pool:
            if entry["client"] is client:
                if retry_after is not None:
                    ts = datetime.now(tz=timezone.utc) + timedelta(seconds=retry_after + 1)
                else:
                    ts = self._fetch_reset(client, category)
                    if ts is None:
                        ts = datetime.now(tz=timezone.utc) + timedelta(hours=1)
                entry["reset_at"][category] = ts
                entry["remaining"][category] = 0
                logger.info("[pool] Token rate-limited (%s); reset at %s", category, ts)
                break


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _call_with_retry_and_client(pool: TokenPool, fn, *args, category: str = "core", **kwargs):
    """Call fn and return (result, client), rotating tokens on rate limits."""
    while True:
        client = pool.get(category)
        try:
            result = fn(client, *args, **kwargs)
            pool.update_rate_limit(client, category)
            return result, client
        except RateLimitExceededException:
            pool.mark_rate_limited(client, category)


def _call_with_retry(pool: TokenPool, fn, *args, category: str = "core", **kwargs):
    """Call fn(client, *args, **kwargs), rotating tokens on rate limits.

    ``category`` identifies the GitHub API rate-limit bucket the call uses
    (e.g. ``"core"`` or ``"search"``).  It is forwarded to :meth:`TokenPool.get`,
    :meth:`TokenPool.update_rate_limit`, and :meth:`TokenPool.mark_rate_limited`
    so that each bucket is tracked independently.
    """
    result, _ = _call_with_retry_and_client(pool, fn, *args, category=category, **kwargs)
    return result


def _iter_paginated_with_retry(pool: TokenPool, factory, *, key, category: str = "core", initial=None):
    """Iterate a paginated collection, restarting with another token after failures.

    ``factory`` must construct the collection using the client passed to it.
    ``key`` must return a stable, hashable identity for each item so items already
    yielded are skipped when pagination restarts.  ``initial`` may be an
    ``(iterable, client)`` pair whose first page was already fetched.
    """
    seen = set()
    transient_failures = 0
    use_initial = initial is not None

    while True:
        if use_initial:
            iterable, client = initial
            use_initial = False
        else:
            client = pool.get(category)
            iterable = None

        try:
            if iterable is None:
                iterable = factory(client)
            for item in iterable:
                item_key = key(item)
                if item_key in seen:
                    continue
                seen.add(item_key)
                transient_failures = 0
                yield item
            pool.update_rate_limit(client, category)
            return
        except RateLimitExceededException:
            transient_failures = 0
            pool.mark_rate_limited(client, category)
        except RequestException as exc:
            transient_failures += 1
            if transient_failures >= 5:
                raise
            delay = min(60, 2 ** transient_failures)
            logger.warning(
                "Paginated request failed transiently (%s); retrying in %s seconds",
                exc,
                delay,
            )
            time.sleep(delay)
        except GithubException as exc:
            status = getattr(exc, "status", None)
            if status is None or status < 500 or status >= 600:
                raise
            transient_failures += 1
            if transient_failures >= 5:
                raise
            delay = min(60, 2 ** transient_failures)
            logger.warning(
                "GitHub server error %s during pagination; retrying in %s seconds",
                status,
                delay,
            )
            time.sleep(delay)


def _http_rate_limit_details(exc: urllib.error.HTTPError) -> tuple[bool, int | None]:
    """Return (is_rate_limit, retry_after_seconds) for an HTTP error."""
    if exc.code not in (403, 429):
        return False, None

    headers = exc.headers or {}
    retry_after = None
    retry_after_raw = headers.get("retry-after")
    if retry_after_raw is not None:
        try:
            retry_after = max(0, int(retry_after_raw))
        except ValueError:
            retry_after = None

    if exc.code == 429 or headers.get("x-ratelimit-remaining") == "0":
        return True, retry_after
    if retry_after is not None:
        return True, retry_after

    try:
        body = exc.read().decode("utf-8", errors="replace").lower()
    except Exception:
        body = ""
    return "rate limit" in body, retry_after


class ParticipantDataUnavailable(Exception):
    """Participant data could not be fetched reliably."""


def _pr_for_client(client: Github, pr):
    """Return a lightweight PR handle bound to *client* rather than the original client."""
    repo_full_name = pr.base.repo.full_name
    pull_url = f"/repos/{repo_full_name}/pulls/{pr.number}"
    issue_url = f"/repos/{repo_full_name}/issues/{pr.number}"
    return PullRequest(
        client.requester,
        {},
        {"url": pull_url, "issue_url": issue_url},
        completed=True,
    )


def _cached_pr_handle(pr_data: dict, repo_full_name: str, pr_number: int):
    """Build the small PR-shaped object needed for collection and diff-url helpers."""
    base_repo_name = (
        ((pr_data.get("base") or {}).get("repo") or {}).get("full_name")
        or repo_full_name
    )
    return SimpleNamespace(
        number=pr_number,
        base=SimpleNamespace(repo=SimpleNamespace(full_name=base_repo_name)),
        raw_data=pr_data,
    )


def _load_cached_pr_handle(pr_dir: Path, repo_full_name: str, pr_number: int):
    """Read cached PR metadata and return its lightweight collection handle."""
    json_path = pr_dir / f"{pr_number}.json"
    pr_data = json.loads(json_path.read_text(encoding="utf-8"))
    return _cached_pr_handle(pr_data, repo_full_name, pr_number)


def _list_pr_collection(pool: TokenPool, pr, collection_name: str, key) -> list:
    """Materialize a PR collection with retry-aware pagination."""
    def _factory(client):
        return getattr(_pr_for_client(client, pr), collection_name)()

    return list(_iter_paginated_with_retry(pool, _factory, key=key, category="core"))


def _participants(pool: TokenPool, pr) -> list:
    """Return unique non-None participants for a PR."""
    seen: set[str] = set()
    people = []

    for user in [pr.user, pr.merged_by]:
        if user and user.login not in seen:
            seen.add(user.login)
            people.append(user)

    try:
        reviews = _list_pr_collection(pool, pr, "get_reviews", key=lambda review: review.id)
        comments = _list_pr_collection(pool, pr, "get_issue_comments", key=lambda comment: comment.id)
    except (GithubException, RequestException) as exc:
        raise ParticipantDataUnavailable(str(exc)) from exc

    for review in reviews:
        if review.user and review.user.login not in seen:
            seen.add(review.user.login)
            people.append(review.user)

    for comment in comments:
        if comment.user and comment.user.login not in seen:
            seen.add(comment.user.login)
            people.append(comment.user)

    return people


def _pr_matches(pool: TokenPool, pr, args) -> bool:
    """Return True if pr passes all configured filters."""
    if not args.allow_dependabot:
        author = getattr(pr.user, "login", "") if pr.user else ""
        if author in {"dependabot[bot]", "dependabot-preview[bot]"}:
            return False

    # Keyword filter
    #text = " ".join(filter(None, [pr.title, pr.body or ""]))
    #if not any(kw.lower() in text.lower() for kw in args.keywords):
    #    return False

    # Participant filters
    participants = _participants(pool, pr)
    if len(participants) < args.min_participants:
        return False
    if not any(not (p.login.endswith("[bot]") or getattr(p, "type", "") == "Bot") for p in participants):
        return False

    return True


def _find_oldest_pr(args) -> str:
    langs = [x.lower() for x in args.languages]
    oldest = DEFAULT_OPENED_BEFORE.isoformat()
    for pr_dir, repo_full_name, pr_number in tqdm(
        _iter_pr_dirs(), desc="Scanning existing PRs", unit="PR"
    ):
        with open(pr_dir / (str(pr_number) + ".json"), "r") as f:
            data = json.load(f)
        try:
            lang = data['base']['repo']['language'].lower()
            if lang in langs:
                if data['created_at'] < oldest:
                    oldest = data['created_at']
        except:
            pass
    return oldest


# ---------------------------------------------------------------------------
# Download functions
# ---------------------------------------------------------------------------
def _atomic_write_bytes(path: Path, data: bytes):
    """Write bytes through a temporary file and atomically move them into place."""
    temporary_path = path.with_name(f"{path.name}.tmp")
    temporary_path.write_bytes(data)
    temporary_path.replace(path)


def _atomic_write_text(path: Path, data: str):
    """Write text through a temporary file and atomically move it into place."""
    temporary_path = path.with_name(f"{path.name}.tmp")
    temporary_path.write_text(data, encoding="utf-8")
    temporary_path.replace(path)


MANIFEST_FILENAME = "_manifest"


def _write_manifest(directory: Path, kind: str, key: str, values: list, error: dict | None = None):
    """Write a collection manifest without giving it a .json artifact suffix."""
    payload = {
        "version": 1,
        "kind": kind,
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        key: list(values),
    }
    if error is not None:
        payload["error"] = error
    _atomic_write_text(
        directory / MANIFEST_FILENAME,
        json.dumps(payload, indent=2, ensure_ascii=False),
    )


def _write_not_found_manifest(directory: Path, kind: str, key: str):
    """Write an empty manifest recording that GitHub returned 404 for a collection."""
    _write_manifest(
        directory,
        kind,
        key,
        [],
        error={"type": "not_found", "status": 404},
    )


def _read_manifest(directory: Path, kind: str, key: str, value_type: type):
    """Read a valid collection manifest, or return None if missing/invalid."""
    path = directory / MANIFEST_FILENAME
    if not path.exists():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        logger.warning("Ignoring unreadable manifest %s: %s", path, exc)
        return None
    values = payload.get(key) if isinstance(payload, dict) else None
    if (
        not isinstance(payload, dict)
        or payload.get("version") != 1
        or payload.get("kind") != kind
        or not isinstance(values, list)
        or any(not isinstance(value, value_type) for value in values)
    ):
        logger.warning("Ignoring invalid manifest %s", path)
        return None
    return values


def _write_reviews_manifest(reviews_dir: Path, review_ids: list[int]):
    _write_manifest(reviews_dir, "reviews", "review_ids", review_ids)


def _write_reviews_not_found_manifest(reviews_dir: Path):
    _write_not_found_manifest(reviews_dir, "reviews", "review_ids")


def _read_reviews_manifest(reviews_dir: Path):
    return _read_manifest(reviews_dir, "reviews", "review_ids", int)


def _write_commits_manifest(commits_dir: Path, commit_shas: list[str]):
    _write_manifest(commits_dir, "commits", "commit_shas", commit_shas)


def _write_commits_not_found_manifest(commits_dir: Path):
    _write_not_found_manifest(commits_dir, "commits", "commit_shas")


def _read_commits_manifest(commits_dir: Path):
    return _read_manifest(commits_dir, "commits", "commit_shas", str)


def _review_files_complete(reviews_dir: Path) -> bool:
    """Return whether a valid review manifest's files all exist locally."""
    review_ids = _read_reviews_manifest(reviews_dir)
    if review_ids is None:
        return False
    return all((reviews_dir / f"{review_id}.json").exists() for review_id in review_ids)


def _manifest_records_not_found(directory: Path, kind: str) -> bool:
    """Return whether a manifest explicitly records a 404 for its collection."""
    try:
        payload = json.loads((directory / MANIFEST_FILENAME).read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return False
    error = payload.get("error") if isinstance(payload, dict) else None
    return (
        isinstance(payload, dict)
        and payload.get("version") == 1
        and payload.get("kind") == kind
        and isinstance(error, dict)
        and error.get("type") == "not_found"
        and error.get("status") == 404
    )


def skip_pr(pr, pr_dir: Path):
    pr_dir.mkdir(parents=True, exist_ok=True)
    json_path = pr_dir / f"{pr.number}.json"
    _atomic_write_text(json_path, json.dumps(pr.raw_data, indent=2, ensure_ascii=False))


def download_diff(pool: TokenPool, diff_url, diff_path: Path):
    if diff_path.exists():
        logger.info("Skipped existing diff %s", diff_path)
        return

    while True:
        client = pool.get()
        try:
            req = urllib.request.Request(diff_url)
            # Add auth if token available (avoids anonymous rate limits)
            token = pool.get_token(client)
            if token:
                req.add_header("Authorization", f"token {token}")
            with urllib.request.urlopen(req, timeout=30) as resp:
                _atomic_write_bytes(diff_path, resp.read())
            logger.info("Saved diff %s", diff_path)
            pool.update_rate_limit(client)
            return
        except Exception as exc:
            logger.warning("Could not download diff for PR %s: %s", diff_path, exc)
            if '503' in str(exc) or '429' in str(exc):
                pool.mark_rate_limited(client)
            else:
                return


def download_pr(pool: TokenPool, repo_full_name: str, pr, pr_dir: Path, diffs):
    """Download PR JSON and diff into pr_dir."""
    pr_dir.mkdir(parents=True, exist_ok=True)
    pr_id = pr.number

    json_path = pr_dir / f"{pr_id}.json"
    diff_path = pr_dir / f"{pr_id}.diff"

    if not json_path.exists():
        _atomic_write_text(json_path, json.dumps(pr.raw_data, indent=2, ensure_ascii=False))
        logger.info("Saved %s", json_path)
    else:
        logger.info("Skipped existing %s", json_path)

    if diffs and not diff_path.exists():
        download_diff(pool, pr.diff_url, diff_path)


def download_reviews(pool: TokenPool, pr, reviews_dir: Path):
    """Download all reviews for a PR into reviews_dir."""
    reviews_dir.mkdir(parents=True, exist_ok=True)
    try:
        reviews = _list_pr_collection(pool, pr, "get_reviews", key=lambda review: review.id)
    except GithubException as exc:
        if getattr(exc, "status", None) != 404:
            raise
        logger.warning("Reviews request for %s returned 404; writing an empty manifest", reviews_dir)
        _write_reviews_not_found_manifest(reviews_dir)
        return

    for review in reviews:
        review_path = reviews_dir / f"{review.id}.json"
        if review_path.exists():
            logger.info("Reviews %s already exists, skipping", review_path)
            continue
        _atomic_write_text(review_path, json.dumps(review.raw_data, indent=2, ensure_ascii=False))
        logger.info("Saved %s", review_path)

    _write_reviews_manifest(reviews_dir, [review.id for review in reviews])


def download_review_comments(pool: TokenPool, pr, reviews_dir: Path):
    """Download all review comments for a PR into a single comments.json file."""
    comments_path = reviews_dir / "comments.json"
    if comments_path.exists():
        logger.info("Comments %s already exists, skipping", comments_path)
        return
    if _manifest_records_not_found(reviews_dir, "reviews"):
        logger.info("Skipping review comments for %s because the reviews manifest records a 404", reviews_dir)
        return
    reviews_dir.mkdir(parents=True, exist_ok=True)
    comments = _list_pr_collection(pool, pr, "get_review_comments", key=lambda comment: comment.id)

    _atomic_write_text(
        comments_path,
        json.dumps([c.raw_data for c in comments], indent=2, ensure_ascii=False),
    )
    logger.info("Saved %s (%d review comments)", comments_path, len(comments))


def download_comments(pool: TokenPool, pr, pr_dir: Path):
    """Download all comments for a PR into a single comments.json file."""
    comments_path = pr_dir / "comments.json"
    if comments_path.exists():
        logger.info("Comments %s already exists, skipping", comments_path)
        return
    pr_dir.mkdir(parents=True, exist_ok=True)
    comments = _list_pr_collection(pool, pr, "get_issue_comments", key=lambda comment: comment.id)

    _atomic_write_text(
        comments_path,
        json.dumps([c.raw_data for c in comments], indent=2, ensure_ascii=False),
    )
    logger.info("Saved %s (%d comments)", comments_path, len(comments))


def download_timeline(pool: TokenPool, repo_full_name: str, pr_number: int, pr_dir: Path):
    """Download the issue timeline for a PR into timeline.json."""
    timeline_path = pr_dir / "timeline.json"
    if timeline_path.exists():
        logger.info("Timeline %s already exists, skipping", timeline_path)
        return
    pr_dir.mkdir(parents=True, exist_ok=True)

    url = f"https://api.github.com/repos/{repo_full_name}/issues/{pr_number}/timeline"
    events: list = []
    page = 1
    while True:
        paged_url = f"{url}?per_page=100&page={page}"
        while True:
            client = pool.get()
            token = pool.get_token(client)
            req = urllib.request.Request(paged_url)
            req.add_header("Authorization", f"token {token}")
            req.add_header("Accept", "application/vnd.github+json")
            req.add_header("X-GitHub-Api-Version", "2022-11-28")
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                    pool.record_response_headers(client, "core", resp.headers)
                if not isinstance(data, list):
                    logger.warning(
                        "Timeline request for %s#%s (page %d) returned non-array JSON; not caching it",
                        repo_full_name, pr_number, page,
                    )
                    return
                break
            except urllib.error.HTTPError as exc:
                pool.record_response_headers(client, "core", exc.headers)
                rate_limited, retry_after = _http_rate_limit_details(exc)
                if rate_limited:
                    pool.mark_rate_limited(client, retry_after=retry_after)
                    continue
                logger.warning(
                    "Timeline request failed for %s#%s (page %d): %s; not caching a partial timeline",
                    repo_full_name, pr_number, page, exc,
                )
                return
            except Exception as exc:
                logger.warning(
                    "Timeline request failed for %s#%s (page %d): %s; not caching a partial timeline",
                    repo_full_name, pr_number, page, exc,
                )
                return

        if not data:
            break
        events.extend(data)
        if len(data) < 100:
            break
        page += 1

    _atomic_write_text(timeline_path, json.dumps(events, indent=2, ensure_ascii=False))
    logger.info("Saved %s (%d events)", timeline_path, len(events))


def _commit_diff_urls_from_data(pr_data: dict, sha: str) -> list[str]:
    """Return candidate commit-diff URLs from cached PR JSON, head first."""
    repo_names = []
    seen = set()
    for side in ("head", "base"):
        repo = (pr_data.get(side) or {}).get("repo") or {}
        full_name = repo.get("full_name")
        if full_name and full_name.casefold() not in seen:
            seen.add(full_name.casefold())
            repo_names.append(full_name)
    return [f"https://github.com/{repo_name}/commit/{sha}.diff" for repo_name in repo_names]


def _commit_diff_urls(pr, sha: str) -> list[str]:
    """Return candidate commit-diff URLs, preferring the PR head repository."""
    return _commit_diff_urls_from_data(pr.raw_data, sha)


def _download_commit_diff(pool: TokenPool, diff_urls: list[str], diff_path: Path, sha: str):
    """Download one commit diff from the first reachable candidate repository."""
    client = pool.get()
    token = pool.get_token(client)
    downloaded = False
    last_error = None
    for diff_url in diff_urls:
        try:
            req = urllib.request.Request(diff_url)
            if token:
                req.add_header("Authorization", f"token {token}")
            with urllib.request.urlopen(req, timeout=30) as resp:
                _atomic_write_bytes(diff_path, resp.read())
            logger.info("Saved %s", diff_path)
            downloaded = True
            break
        except Exception as exc:
            last_error = exc
            logger.debug("Could not download commit diff from %s: %s", diff_url, exc)
    if not downloaded:
        logger.warning("Could not download diff for commit %s: %s", sha, last_error)


def download_commits(pool: TokenPool, pr, pr_dir: Path):
    """Download commit metadata and diffs for a PR into a commits/ subdirectory."""
    commits_dir = pr_dir / "commits"
    commits_dir.mkdir(parents=True, exist_ok=True)
    try:
        commits = _list_pr_collection(pool, pr, "get_commits", key=lambda commit: commit.sha)
    except GithubException as exc:
        if getattr(exc, "status", None) != 404:
            raise
        logger.warning("Commits request for %s returned 404; writing an empty manifest", commits_dir)
        _write_commits_not_found_manifest(commits_dir)
        return

    for commit in commits:
        sha = commit.sha
        json_path = commits_dir / f"{sha}.json"
        diff_path = commits_dir / f"{sha}.diff"

        if not json_path.exists():
            _atomic_write_text(
                json_path,
                json.dumps(commit.raw_data, indent=2, ensure_ascii=False),
            )
            logger.info("Saved %s", json_path)
        else:
            logger.info("Commit %s already exists, skipping", json_path)

        if not diff_path.exists():
            _download_commit_diff(pool, _commit_diff_urls(pr, sha), diff_path, sha)
        else:
            logger.info("Commit diff %s already exists, skipping", diff_path)

    _write_commits_manifest(commits_dir, [commit.sha for commit in commits])


# ---------------------------------------------------------------------------
# Backfill reviews / comments from existing JSON files
# ---------------------------------------------------------------------------
def backfill_diffs(pool: TokenPool, args):
    """Walk existing PR JSON files and download missing diffs."""
    for pr_dir, repo_full_name, pr_number in tqdm(
        _iter_pr_dirs(), desc="Backfilling diffs", unit="PR"
    ):
        diff_path = pr_dir / f"{pr_number}.diff"
        if diff_path.exists():
            continue
        logger.info("Backfilling diff for %s PR #%s", repo_full_name, pr_number)
        json_path = pr_dir / f"{pr_number}.json"
        try:
            pr_data = json.loads(json_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            continue
        download_diff(pool, pr_data['diff_url'], diff_path)


def backfill_reviews(pool: TokenPool, args):
    """Walk existing PR JSON files and download missing reviews."""
    for pr_dir, repo_full_name, pr_number in tqdm(
        _iter_pr_dirs(), desc="Backfilling reviews", unit="PR"
    ):
        reviews_dir = pr_dir / "reviews"
        comments_path = reviews_dir / "comments.json"
        review_ids = _read_reviews_manifest(reviews_dir) if reviews_dir.exists() else None

        if review_ids is not None:
            missing_review_ids = [
                review_id
                for review_id in review_ids
                if not (reviews_dir / f"{review_id}.json").exists()
            ]
            if not missing_review_ids:
                if comments_path.exists():
                    continue
                logger.info(
                    "Backfilling missing review comments for %s PR #%s",
                    repo_full_name,
                    pr_number,
                )
                try:
                    pr = _load_cached_pr_handle(pr_dir, repo_full_name, pr_number)
                    download_review_comments(pool, pr, reviews_dir)
                except (json.JSONDecodeError, OSError) as exc:
                    logger.warning("Could not read cached PR %s#%s: %s", repo_full_name, pr_number, exc)
                except (GithubException, RequestException) as exc:
                    logger.warning("Could not fetch review comments for %s#%s: %s", repo_full_name, pr_number, exc)
                continue
            logger.info(
                "Review manifest for %s PR #%s lists %d missing review file(s); refreshing reviews",
                repo_full_name,
                pr_number,
                len(missing_review_ids),
            )
        elif reviews_dir.exists():
            logger.info(
                "Reviews directory %s has no valid manifest; refreshing reviews",
                reviews_dir,
            )

        logger.info("Backfilling reviews for %s PR #%s", repo_full_name, pr_number)
        try:
            pr = _load_cached_pr_handle(pr_dir, repo_full_name, pr_number)
            download_reviews(pool, pr, reviews_dir)
            download_review_comments(pool, pr, reviews_dir)
        except (json.JSONDecodeError, OSError) as exc:
            logger.warning("Could not read cached PR %s#%s: %s", repo_full_name, pr_number, exc)
        except (GithubException, RequestException) as exc:
            logger.warning("Could not fetch reviews for %s#%s: %s", repo_full_name, pr_number, exc)


def backfill_comments(pool: TokenPool, args):
    """Walk existing PR JSON files and download missing review comments."""
    for pr_dir, repo_full_name, pr_number in tqdm(
        _iter_pr_dirs(), desc="Backfilling comments", unit="PR"
    ):
        if (pr_dir / "comments.json").exists():
            continue
        logger.info("Backfilling comments for %s PR #%s", repo_full_name, pr_number)
        try:
            def _get_pr(client, rfn, pn):
                return client.get_repo(rfn).get_pull(pn)
            pr = _call_with_retry(pool, _get_pr, repo_full_name, pr_number)
            download_comments(pool, pr, pr_dir)
        except GithubException as exc:
            logger.warning("Could not fetch PR %s#%s: %s", repo_full_name, pr_number, exc)


def _iter_pr_dirs():
    """Yield (pr_dir, repo_full_name, pr_number) for all previously mined PRs."""
    for json_path in sorted(DATA_ROOT.rglob("*.json")):
        if json_path.name in ("comments.json", "timeline.json"):
            continue
        if json_path.parent.name in ("reviews", "commits"):
            continue
        pr_dir = json_path.parent
        try:
            pr_data = json.loads(json_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            continue
        pr_number = pr_data.get("number")
        if pr_number is None:
            continue
        parts = pr_dir.relative_to(DATA_ROOT).parts
        if len(parts) < 3:
            continue
        repo_full_name = f"{parts[0]}/{parts[1]}"
        yield pr_dir, repo_full_name, pr_number


def backfill_timeline(pool: TokenPool, args):
    """Walk existing PR JSON files and download missing timeline data."""
    for pr_dir, repo_full_name, pr_number in tqdm(
        _iter_pr_dirs(), desc="Backfilling timelines", unit="PR"
    ):
        if (pr_dir / "timeline.json").exists():
            continue
        logger.info("Backfilling timeline for %s PR #%s", repo_full_name, pr_number)
        download_timeline(pool, repo_full_name, pr_number, pr_dir)


def backfill_commits(pool: TokenPool, args):
    """Walk existing PR JSON files and download missing commit data."""
    for pr_dir, repo_full_name, pr_number in tqdm(
        _iter_pr_dirs(), desc="Backfilling commits", unit="PR"
    ):
        commits_dir = pr_dir / "commits"
        commit_shas = _read_commits_manifest(commits_dir) if commits_dir.exists() else None

        if commit_shas is not None:
            missing_json_shas = [
                sha
                for sha in commit_shas
                if not (commits_dir / f"{sha}.json").exists()
            ]
            missing_diff_shas = [
                sha
                for sha in commit_shas
                if not (commits_dir / f"{sha}.diff").exists()
            ]

            if not missing_json_shas:
                if not missing_diff_shas:
                    continue

                json_path = pr_dir / f"{pr_number}.json"
                try:
                    pr_data = json.loads(json_path.read_text(encoding="utf-8"))
                except (json.JSONDecodeError, OSError) as exc:
                    logger.warning(
                        "Could not read PR metadata %s for commit-diff backfill: %s",
                        json_path,
                        exc,
                    )
                    continue

                for sha in missing_diff_shas:
                    diff_path = commits_dir / f"{sha}.diff"
                    diff_urls = _commit_diff_urls_from_data(pr_data, sha)
                    if not diff_urls:
                        diff_urls = [f"https://github.com/{repo_full_name}/commit/{sha}.diff"]
                    logger.info(
                        "Backfilling missing diff for commit %s in %s PR #%s",
                        sha,
                        repo_full_name,
                        pr_number,
                    )
                    _download_commit_diff(pool, diff_urls, diff_path, sha)
                continue

            logger.info(
                "Commit manifest for %s PR #%s lists %d missing metadata file(s); refreshing commits",
                repo_full_name,
                pr_number,
                len(missing_json_shas),
            )
        elif commits_dir.exists():
            logger.info(
                "Commits directory %s has no valid manifest; refreshing commits",
                commits_dir,
            )

        logger.info("Backfilling commits for %s PR #%s", repo_full_name, pr_number)
        try:
            pr = _load_cached_pr_handle(pr_dir, repo_full_name, pr_number)
            download_commits(pool, pr, pr_dir)
        except (json.JSONDecodeError, OSError) as exc:
            logger.warning("Could not read cached PR %s#%s: %s", repo_full_name, pr_number, exc)
        except (GithubException, RequestException) as exc:
            logger.warning("Could not fetch commits for %s#%s: %s", repo_full_name, pr_number, exc)


# ---------------------------------------------------------------------------
# Search-based scraping (no explicit repos given)
# ---------------------------------------------------------------------------
def _get_pr(client, rfn, pn):
    return client.get_repo(rfn).get_pull(pn)


def _scrape_search_page(pool: TokenPool, args, query: str, seen: set) -> tuple[int, datetime | None]:
    """Execute one search query, process all results, and return (total_count, oldest_created_at).

    ``seen`` is mutated in place to record (repo_full_name, pr_number) pairs that have
    already been processed, so that overlapping results from subsequent date-windowed
    queries are skipped automatically.

    Returns the ``total_count`` reported by the API and the creation date of the oldest
    result seen in this page (or ``None`` if no results were returned).
    """
    def _search(client, q):
        results = client.search_issues(query=q, sort="created", order="desc")
        # Work around a PyGithub bug where totalCount is capped at 1000.
        # Fetching the first page forces the underlying HTTP response to be
        # parsed, after which totalCount reflects the real value from the JSON
        # 'total_count' field.
        results.get_page(0)
        return results

    try:
        results, search_client = _call_with_retry_and_client(pool, _search, query, category="search")
    except GithubException as exc:
        logger.error("Search failed: %s", exc)
        return 0, None

    total_count = results.totalCount
    oldest_created_at: datetime | None = None
    search_iter = _iter_paginated_with_retry(
        pool,
        lambda client: _search(client, query),
        key=lambda issue: (issue.repository_url, issue.number),
        category="search",
        initial=(results, search_client),
    )

    for issue in tqdm(
        search_iter, total=results.totalCount, desc="Search results", unit="issue"
    ):
        if issue.pull_request is None:
            continue

        repo_full_name = issue.repository.full_name
        owner, _, repo_name = repo_full_name.partition("/")
        pr_number = issue.number

        # Track the oldest creation date we see so we can narrow the next window.
        issue_created = issue.created_at
        if issue_created is not None:
            if issue_created.tzinfo is None:
                issue_created = issue_created.replace(tzinfo=timezone.utc)
            if oldest_created_at is None or issue_created < oldest_created_at:
                oldest_created_at = issue_created

        key = (repo_full_name, pr_number)
        if key in seen:
            continue
        seen.add(key)

        pr_dir = DATA_ROOT / owner / repo_name / str(pr_number)
        skip_pr_dir = SKIPPED_DATA_ROOT / owner / repo_name / str(pr_number)
        json_path = pr_dir / f"{pr_number}.json"
        skip_json_path = skip_pr_dir / f"{pr_number}.json"

        if not json_path.exists() and not skip_json_path.exists():
            logger.debug("Saving PR %s#%s to %s", repo_full_name, pr_number, json_path)
            try:
                pr = _call_with_retry(pool, _get_pr, repo_full_name, pr_number)
            except GithubException as exc:
                logger.warning("Could not fetch %s#%s: %s", repo_full_name, pr_number, exc)
                continue

            try:
                matches = _pr_matches(pool, pr, args)
            except ParticipantDataUnavailable as exc:
                logger.warning(
                    "Could not reliably fetch participants for %s#%s; leaving it for a future run: %s",
                    repo_full_name, pr_number, exc,
                )
                continue
            if not matches:
                logger.debug("PR %s#%s failed to pass filters, skipping", repo_full_name, pr_number)
                skip_pr(pr, skip_pr_dir)
                continue

            download_pr(pool, repo_full_name, pr, pr_dir, args.diffs)
        else:
            logger.debug("PR %s#%s already downloaded or skipped, skipping", repo_full_name, pr_number)
            try:
                pr = _call_with_retry(pool, _get_pr, repo_full_name, pr_number)
            except GithubException as exc:
                logger.warning("Could not fetch %s#%s: %s", repo_full_name, pr_number, exc)
                continue

        if args.reviews:
            reviews_dir = pr_dir / "reviews"
            if not _review_files_complete(reviews_dir):
                download_reviews(pool, pr, reviews_dir)
            download_review_comments(pool, pr, reviews_dir)

        if args.comments:
            download_comments(pool, pr, pr_dir)

    return total_count, oldest_created_at


def _get_time_window(pool: TokenPool, base_query: str) -> tuple[datetime | None, datetime | None]:
    """Return (earliest_created_at, latest_created_at) for a search query.

    Issues two lightweight single-item requests to discover the full time span
    of matching results, which is used to initialise the windowed pagination
    loop in :func:`scrape_via_search`.
    """
    def _search_one(client, q, order):
        original_per_page = client.requester.per_page
        client.requester.per_page = 1
        try:
            results = client.search_issues(query=q, sort="created", order=order)
            page = results.get_page(0)
            return page[0] if page else None
        finally:
            client.requester.per_page = original_per_page

    latest_issue = None
    earliest_issue = None
    try:
        earliest_issue = _call_with_retry(pool, _search_one, base_query, "asc", category="search")
        if earliest_issue is not None:
            logger.debug("[time window] earliest: %s", earliest_issue.created_at)
        latest_issue = _call_with_retry(pool, _search_one, base_query, "desc", category="search")
        if latest_issue is not None:
            logger.debug("[time window] latest: %s", latest_issue.created_at)
    except GithubException as exc:
        logger.error("Could not determine time window: %s", exc)

    def _ts(issue) -> datetime | None:
        if issue is None:
            return None
        ts = issue.created_at
        if ts is not None and ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        return ts

    return _ts(earliest_issue), _ts(latest_issue)


def scrape_via_search(pool: TokenPool, args):
    """Use the GitHub search API to find PRs matching the configured filters.

    The GitHub search API caps results at 1 000 items per query.  To work
    around this limit the function determines the full creation-date window of
    matching results with two lightweight probe requests, then issues repeated
    searches using a ``created:EARLIEST..WINDOW_END`` range.  After each batch
    the window end is moved back to the oldest timestamp seen in that batch,
    progressively narrowing the window until all results have been collected.
    Overlapping results between batches are skipped via the ``seen`` set.
    """
    # Build base search query (no date filter yet — that is added per window)
    query_parts = ["is:pr"]
    if not args.allow_dependabot:
        query_parts.append("-author:dependabot[bot]")
        query_parts.append("-author:dependabot-preview[bot]")

    # Keyword filter: search for any keyword in the title/body
    keyword_clause = " OR ".join(f'"{kw}"' for kw in args.keywords)
    query_parts.append(f"({keyword_clause})")

    # Language filter: issue a separate search per language (the GitHub search
    # API does not support OR for the language: qualifier) and merge results
    # by (repo, pr_number) to avoid duplicates.
    languages_to_search = sorted(args.languages) if args.languages else [None]

    seen: set[tuple[str, int]] = set()

    for lang in languages_to_search:
        base_parts = list(query_parts)
        if lang is not None:
            base_parts.append(f"language:{lang}")

        probe_parts = list(base_parts)

        # Apply the opened_before/opened_after to the probe query so we discover the
        # window only within the requested date range.
        if args.opened_before and args.opened_after:
            probe_parts.append(f"created:{args.opened_after.strftime('%Y-%m-%d')}..{args.opened_before.strftime('%Y-%m-%d')}")
        else:
            if args.opened_after:
                probe_parts.append(f"created:>{args.opened_after.strftime('%Y-%m-%d')}")
            if args.opened_before:
                probe_parts.append(f"created:<={args.opened_before.strftime('%Y-%m-%d')}")
        probe_query = " ".join(probe_parts)

        logger.info("Determining time window for query: %s", probe_query)
        earliest_ts, latest_ts = _get_time_window(pool, probe_query)

        if earliest_ts is None or latest_ts is None:
            logger.warning("Could not determine time window for language=%s; skipping.", lang)
            continue

        # Format helpers
        def _fmt(dt: datetime) -> str:
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ")

        logger.info("Time window for language=%s: %s .. %s", lang, _fmt(earliest_ts), _fmt(latest_ts))

        # --- Paginated search loop ---
        # Each iteration issues one search query covering earliest_ts..window_end.
        # After each batch the window_end is set to the oldest timestamp seen,
        # progressively narrowing the window toward the past.
        window_end: datetime = latest_ts
        expected_total: int | None = None
        seen_before_lang = len(seen)

        while True:
            range_filter = f"created:{_fmt(earliest_ts)}..{_fmt(window_end)}"
            parts = [p for p in base_parts if not p.startswith("created:")] + [range_filter]
            query = " ".join(parts)

            processed = len(seen) - seen_before_lang
            logger.info(
                "Searching GitHub with query: %s (processed so far: %d / %s)",
                query,
                processed,
                str(expected_total) if expected_total is not None else "?",
            )

            total_count, oldest_created_at = _scrape_search_page(pool, args, query, seen)

            if expected_total is None:
                expected_total = total_count
                logger.info("Total results reported by API: %d", expected_total)

            processed = len(seen) - seen_before_lang
            logger.info("Processed %d / %d unique results so far", processed, expected_total)

            # Stop if the API returned nothing useful.
            if oldest_created_at is None:
                logger.info("No results returned; stopping search for language=%s", lang)
                break

            # Stop if we have accounted for (at least) the expected total.
            if processed >= expected_total:
                logger.info(
                    "Collected %d results, meeting expected total of %d; done.",
                    processed,
                    expected_total,
                )
                break

            # Narrow the window: move window_end back to the oldest timestamp seen.
            if oldest_created_at >= window_end:
                # No progress; avoid an infinite loop.
                logger.info(
                    "Window end unchanged (%s); cannot make further progress. "
                    "Stopping search for language=%s.",
                    _fmt(window_end),
                    lang,
                )
                break
            window_end = oldest_created_at


# ---------------------------------------------------------------------------
# Main scraping loop
# ---------------------------------------------------------------------------
def scrape_repos(pool: TokenPool, repos: list[str], args):
    """Scrape PRs from a list of repositories."""
    for repo_full_name in tqdm(repos, desc="Scraping repositories", unit="repo"):
        logger.info("Scraping repository: %s", repo_full_name)
        owner, _, repo_name = repo_full_name.partition("/")
        if not repo_name:
            logger.error("Invalid repository format '%s'; expected owner/repo", repo_full_name)
            continue

        # Check language filter
        if args.languages:
            def _get_repo(client, rfn):
                return client.get_repo(rfn)
            try:
                repo_obj = _call_with_retry(pool, _get_repo, repo_full_name)
                repo_lang = repo_obj.language or ""
                if repo_lang not in args.languages:
                    logger.info(
                        "Skipping %s (language=%s, not in %s)",
                        repo_full_name, repo_lang, args.languages,
                    )
                    continue
            except GithubException as exc:
                logger.warning("Could not fetch repo info for %s: %s", repo_full_name, exc)
                continue

        def _list_prs(client, rfn):
            return client.get_repo(rfn).get_pulls(
                state="all", sort="created", direction="desc"
            )

        pulls_iter = _iter_paginated_with_retry(
            pool,
            lambda client: _list_prs(client, repo_full_name),
            key=lambda pr: (repo_full_name, pr.number),
            category="core",
        )

        for pr in tqdm(
            pulls_iter,
            desc=f"PRs in {repo_full_name}",
            unit="PR",
            leave=False,
        ):
            # Stop early if PR is too new (PRs are sorted desc by creation)
            created_at = pr.created_at
            if created_at.tzinfo is None:
                created_at = created_at.replace(tzinfo=timezone.utc)
            else:
                created_at = created_at.astimezone(timezone.utc)
            if args.opened_before and created_at > args.opened_before:
                continue
            if args.opened_after and created_at <= args.opened_after:
                logger.debug(
                    "PR %s#%s is older than --opened-after; stopping repository scan",
                    repo_full_name,
                    pr.number,
                )
                break

            pr_dir = DATA_ROOT / owner / repo_name / str(pr.number)
            skip_pr_dir = SKIPPED_DATA_ROOT / owner / repo_name / str(pr.number)

            # Skip if already fully scraped (JSON exists)
            json_path = pr_dir / f"{pr.number}.json"
            skip_json_path = skip_pr_dir / f"{pr.number}.json"
            if not json_path.exists() and not skip_json_path.exists():
                try:
                    matches = _pr_matches(pool, pr, args)
                except ParticipantDataUnavailable as exc:
                    logger.warning(
                        "Could not reliably fetch participants for %s#%s; leaving it for a future run: %s",
                        repo_full_name, pr.number, exc,
                    )
                    continue
                if not matches:
                    logger.debug("PR %s#%s failed to pass filters, skipping", repo_full_name, pr.number)
                    skip_pr(pr, skip_pr_dir)
                    continue
                download_pr(pool, repo_full_name, pr, pr_dir, args.diffs)
            else:
                logger.debug("PR %s#%s already downloaded, skipping", repo_full_name, pr.number)

            if args.reviews:
                reviews_dir = pr_dir / "reviews"
                if not _review_files_complete(reviews_dir):
                    download_reviews(pool, pr, reviews_dir)
                download_review_comments(pool, pr, reviews_dir)

            if args.comments:
                download_comments(pool, pr, pr_dir)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Mine GitHub pull request data.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )

    parser.add_argument(
        "repos",
        nargs="*",
        metavar="owner/repo",
        help="Repositories to scrape (e.g. torvalds/linux). Not required when "
             "--diffs, --reviews, --comments, --timeline, or --commits is used alone to backfill existing data.",
    )

    # Filtering
    filter_group = parser.add_argument_group("filtering")
    filter_group.add_argument(
        "--languages",
        nargs="+",
        default=list(DEFAULT_LANGUAGES),
        metavar="LANG",
        help="Only include repos written in these languages (default: %(default)s). "
             "Pass an empty string to disable language filtering.",
    )
    filter_group.add_argument(
        "--min-participants",
        type=int,
        default=DEFAULT_MIN_PARTICIPANTS,
        dest="min_participants",
        metavar="N",
        help="Minimum number of unique participants (default: %(default)s).",
    )
    filter_group.add_argument(
        "--keywords",
        nargs="+",
        default=DEFAULT_KEYWORDS,
        metavar="KW",
        help="Keywords to search for in PR title/body (default: %(default)s).",
    )
    filter_group.add_argument(
        "--opened-before",
        default=DEFAULT_OPENED_BEFORE.isoformat(),
        dest="opened_before_str",
        metavar="ISO_DATE",
        help="Only include PRs opened before this date (default: %(default)s).",
    )
    filter_group.add_argument(
        "--opened-after",
        default=DEFAULT_OPENED_AFTER.isoformat(),
        dest="opened_after_str",
        metavar="ISO_DATE",
        help="Only include PRs opened after this date (default: %(default)s).",
    )
    filter_group.add_argument(
        "--resume",
        action="store_true",
        help="Resume mining using the oldest date of existing PRs.",
    )
    filter_group.add_argument(
        "--no-language-filter",
        action="store_true",
        dest="no_language_filter",
        help="Disable language filtering entirely.",
    )
    filter_group.add_argument(
        "--allow-dependabot",
        action="store_true",
        dest="allow_dependabot",
        help="Do not filter out PRs from dependabot.",
    )

    # Modes
    mode_group = parser.add_argument_group("modes")
    mode_group.add_argument(
        "--diffs",
        action="store_true",
        help="Download (or backfill) PR diffs.",
    )
    mode_group.add_argument(
        "--reviews",
        action="store_true",
        help="Download (or backfill) PR reviews.",
    )
    mode_group.add_argument(
        "--comments",
        action="store_true",
        help="Download (or backfill) PR review comments.",
    )
    mode_group.add_argument(
        "--timeline",
        action="store_true",
        help="Backfill PR issue timeline data (stored as timeline.json).",
    )
    mode_group.add_argument(
        "--commits",
        action="store_true",
        help="Backfill PR commit metadata and diffs (stored in commits/).",
    )

    # Output
    parser.add_argument(
        "--data-dir",
        default=str(DATA_ROOT),
        dest="data_dir",
        metavar="DIR",
        help="Root directory for downloaded data (default: %(default)s).",
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Enable debug logging.",
    )

    args = parser.parse_args(argv)

    # Post-process
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    # resume based on date of oldest PR
    if args.resume:
        args.opened_before_str = _find_oldest_pr(args)
        logger.info("Resumed search starting at %s", args.opened_before_str)

    # Parse opened_after
    try:
        dt = datetime.fromisoformat(args.opened_after_str.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        args.opened_after = dt
    except ValueError as exc:
        parser.error(f"Invalid --opened-after date: {exc}")

    # Parse opened_before
    try:
        dt = datetime.fromisoformat(args.opened_before_str.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        args.opened_before = dt
    except ValueError as exc:
        parser.error(f"Invalid --opened-before date: {exc}")

    # Language set (empty string disables filtering)
    if args.no_language_filter or args.languages == [""]:
        args.languages = set()
    else:
        args.languages = set(args.languages)

    return args


def main(argv=None):
    args = parse_args(argv)

    global DATA_ROOT
    DATA_ROOT = Path(args.data_dir)

    # Load tokens
    raw = os.environ.get("GH_TOKEN_LIST", "")
    tokens = [t.strip() for t in raw.split(",") if t.strip()]
    if not tokens:
        logger.error(
            "No GitHub tokens found. Set GH_TOKEN_LIST in your environment or .env file."
        )
        sys.exit(1)

    invalid = [
        str(index)
        for index, token in enumerate(tokens)
        if not _is_valid_github_token(token)
    ]
    if invalid:
        logger.error(
            "Invalid GitHub token format(s) at indexes: %s",
            ", ".join(invalid),
        )
        sys.exit(1)

    pool = TokenPool(tokens)

    if not args.repos:
        if args.diffs or args.reviews or args.comments or args.timeline or args.commits:
            # Backfill-only mode: walk existing data
            if args.reviews:
                backfill_reviews(pool, args)
            if args.comments:
                backfill_comments(pool, args)
            if args.timeline:
                backfill_timeline(pool, args)
            if args.commits:
                backfill_commits(pool, args)
            if args.diffs:
                backfill_diffs(pool, args)
        else:
            # No repos and no backfill flags: use GitHub search API
            scrape_via_search(pool, args)
    else:
        scrape_repos(pool, args.repos, args)


if __name__ == "__main__":
    main()
