"""Real-world study (Phase 5, DECISIONS D14): how common are the weaknesses in public files?

    python -m pipeguard study collect [--max-requests N] [--per-repo-max N] [--dry-run]
    python -m pipeguard study checkov [--scratch DIR]       (optional, offline: CKV_AWS_393)
    python -m pipeguard study audit-sample                  (offline: the manual-audit sample)
    python -m pipeguard study analyze                       (offline, from the cache only)
    python -m pipeguard study report                        (offline: results/*.md, *.csv)

Ethics (D2, D14; security guidance rule 7), enforced here:
- read only: GitHub REST GET requests with the student's token; never clone, never run anything
  from a scanned repository, never call AWS, never use a credential found;
- content that looks like a secret is NOT stored: only a counter "secret-like string seen";
- raw data (repository names, paths, per-file results) lives only in results/raw/ (git-ignored);
  the committed report is built from an aggregate object that carries no name, path or value
  (`aggregate()` -> `report_files()`), and a test fails if a committed file under results/ holds a
  name from results/raw.
Framing: "configurations found in public files", never "vulnerable accounts".
"""

import argparse
import csv
import hashlib
import io
import json
import math
import os
import random
import re
import subprocess
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

from pipeguard import config, linker, trust_analyzer, workflow_analyzer
from pipeguard.output import clean

API = "https://api.github.com"
RESULTS = config.REPO_ROOT / "results"
RAW = RESULTS / "raw"
SEED = 20261127
TIMEOUT = 20  # seconds, every HTTP request
USER_AGENT = "PipeGuard-study"  # generic client name: no personal data in requests
API_VERSION = "2022-11-28"

# GitHub REST docs (D14): code search "requires you to authenticate and limits you to 10 requests
# per minute"; "up to 1,000 results for each search"; per_page "max 100".
SEARCH_INTERVAL = 6.5  # seconds between two search requests (10 per minute, with a margin)
PER_PAGE = 100
SEARCH_CAP = 1000
MAX_WAIT = 3700  # never sleep longer than this for a rate limit; stop instead (rerun resumes)
MAX_RETRIES = 4

TARGET_A_REPOS = 1000
TARGET_B_FILES = 1000
MAX_WORKFLOWS_PER_REPO = 10  # population A: matched workflow files kept per repository
MAX_LISTED_FILES = 30  # population C: files fetched from one listed folder
DEFAULT_MAX_REQUESTS = 6000
DEFAULT_PER_REPO_MAX = 300

# ------------------------------------------------------------------------------------- queries
# Exact query strings (recorded in the summary). `size:` slices reduce ranking bias: every slice
# returns its own first results. One `size:` qualifier per query: measured on 2026-11-27, two
# size qualifiers in one query are ignored (total_count equal to the unsliced query).
A_QUERY = "aws-actions/configure-aws-credentials path:.github/workflows"
B_TF_QUERY = '"token.actions.githubusercontent.com" extension:tf'
B_JSON_QUERY = '"token.actions.githubusercontent.com" extension:json'
C_REPO_QUERY = '"token.actions.githubusercontent.com" repo:{repo}'
A_BOUNDS = [500, 1000, 1500, 2000, 2500, 3000, 4000, 5000, 6000, 8000, 10000, 15000, 20000, 30000]
B_TF_BOUNDS = [500, 1000, 1500, 2000, 3000, 4000, 6000, 10000, 20000]
B_JSON_BOUNDS = [500, 1000, 2000, 4000, 10000, 50000]
PAGES_PER_SLICE = 2


def size_slices(bounds):
    """Non-overlapping byte ranges covering every size: <b0, b0..b1-1, ..., >=bn."""
    out = [f"size:<{bounds[0]}"]
    for low, high in zip(bounds, bounds[1:]):
        out.append(f"size:{low}..{high - 1}")
    out.append(f"size:>={bounds[-1]}")
    return out


def build_queries():
    """[{population, slice, q}] for populations A and B (C is built per repository)."""
    out = []
    for population, base, bounds in (("A", A_QUERY, A_BOUNDS), ("B", B_TF_QUERY, B_TF_BOUNDS),
                                     ("B", B_JSON_QUERY, B_JSON_BOUNDS)):
        for piece in size_slices(bounds):
            out.append({"population": population, "slice": piece, "q": f"{base} {piece}"})
    return out


def pages_for(total_count, max_pages=PAGES_PER_SLICE):
    """Pages to request: never beyond the 1,000-result cap or the reported total."""
    reachable = min(int(total_count or 0), SEARCH_CAP)
    return max(1, min(max_pages, math.ceil(reachable / PER_PAGE))) if reachable else 1


# ------------------------------------------------------------------------- untrusted identifiers
OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
HEX_RE = re.compile(r"^[0-9a-f]{16,64}$")
SEGMENT_BAD = re.compile(r"[\x00-\x1f\x7f\\]")


def valid_full_name(full_name):
    if not isinstance(full_name, str) or full_name.count("/") != 1:
        return False
    owner, name = full_name.split("/")
    return bool(OWNER_RE.fullmatch(owner) and NAME_RE.fullmatch(name) and name not in (".", ".."))


def valid_path(path):
    """A repository path from the API: relative, no '.'/'..' or empty segment, no control char."""
    if not isinstance(path, str) or not path or len(path) > 1024 or path.startswith("/"):
        return False
    parts = path.split("/")
    return all(p and p not in (".", "..") and len(p) <= 255 and not SEGMENT_BAD.search(p)
               for p in parts)


EXAMPLE_WORDS = ("example", "sample", "demo", "test", "fixture", "docs", "tutorial", "template")


def is_example_like(path):
    """D14: a path containing one of these words (case-insensitive substring) is example-like."""
    low = str(path).lower()
    return any(word in low for word in EXAMPLE_WORDS)


# ------------------------------------------------------------------------------------ secrets
# Content matching one of these is never stored (D14): only a counter.
SECRET_PATTERNS = [
    re.compile(r"(?<![A-Z0-9])(AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[A-Z0-9]{16}(?![A-Z0-9])"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"(?i)aws_secret_access_key\s*[=:]\s*['\"]?[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+])"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b"),
]


def looks_secret(text):
    return any(p.search(text) for p in SECRET_PATTERNS)


def git_blob_sha(data):
    """The git object id of a blob (what code search reports as `sha`)."""
    return hashlib.sha1(b"blob %d\x00" % len(data) + data).hexdigest()


# ------------------------------------------------------------------------------------ cache
class Cache:
    """results/raw/cache/<kind>/<key>.json. Keys are hex digests or integers only, so no name
    or path from a scanned repository ever becomes part of a file name (no traversal)."""

    KINDS = ("search", "repos", "blobs", "listings")

    def __init__(self, root):
        self.root = Path(root)

    def path(self, kind, key):
        key = str(key)
        if kind not in self.KINDS:
            raise ValueError("unknown cache kind")
        if kind == "repos":
            if not key.isdigit() or len(key) > 20:
                raise ValueError("repository cache key must be an integer id")
        elif kind == "blobs":
            if not SHA_RE.fullmatch(key):
                raise ValueError("blob cache key must be a 40-hex git sha")
        elif not HEX_RE.fullmatch(key):
            raise ValueError("cache key must be hex")
        return self.root / kind / f"{key}.json"

    def get(self, kind, key):
        path = self.path(kind, key)
        if not path.is_file():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def put(self, kind, key, value):
        path = self.path(kind, key)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(value, ensure_ascii=True), encoding="utf-8")
        os.replace(tmp, path)


def digest(*parts):
    return hashlib.sha256("\x00".join(str(p) for p in parts).encode("utf-8")).hexdigest()


# ------------------------------------------------------------------------------------ HTTP
class BudgetExhausted(Exception):
    """The per-run request cap is reached (rerun to continue from the cache)."""


class RateLimitStop(Exception):
    """A rate limit asks for a longer wait than MAX_WAIT, or retries ran out."""


class Client:
    """Serial GET requests to api.github.com. The token is used only in the Authorization header
    and never appears in output, logs, URLs or exception text (security guidance rule 6)."""

    def __init__(self, token, session=None, max_requests=DEFAULT_MAX_REQUESTS, sleep=time.sleep,
                 clock=time.time, log=print):
        import requests  # imported here so the offline commands never need it
        self._requests = requests
        self._headers = {"Authorization": f"Bearer {token}", "X-GitHub-Api-Version": API_VERSION,
                         "User-Agent": USER_AGENT}
        self.session = session or requests.Session()
        self.max_requests = max_requests
        self.sleep = sleep
        self.clock = clock
        self.log = log
        self.requests = 0
        self.slept = 0.0
        self.rate_limit_waits = 0
        self._last_search = None
        self._blocked_until = {}

    def __repr__(self):
        return f"Client(requests={self.requests})"

    def _wait(self, seconds, why):
        seconds = max(0.0, float(seconds))
        if seconds > MAX_WAIT:
            raise RateLimitStop(f"{why}: wait of {int(seconds)} s is longer than {MAX_WAIT} s")
        if seconds:
            self.log(f"[study] waiting {int(seconds)} s ({why})")
            self.sleep(seconds)
            self.slept += seconds

    def get(self, url, params=None, accept="application/vnd.github+json", search=False,
            max_bytes=None):
        """Return (status, headers, body bytes). Raises BudgetExhausted / RateLimitStop."""
        if not url.startswith(API + "/"):
            raise ValueError("only api.github.com is contacted")
        resource = "code_search" if search else "core"
        attempt = 0
        while True:
            until = self._blocked_until.get(resource)
            if until:
                self._wait(until - self.clock() + 1, f"{resource} rate limit reset")
                self._blocked_until.pop(resource, None)
            if search and self._last_search is not None:
                gap = SEARCH_INTERVAL - (self.clock() - self._last_search)
                if gap > 0:
                    self.sleep(gap)
                    self.slept += gap
            if self.requests >= self.max_requests:
                raise BudgetExhausted(f"request cap {self.max_requests} reached")
            self.requests += 1
            if search:
                self._last_search = self.clock()
            headers = dict(self._headers, Accept=accept)
            try:
                response = self.session.get(url, params=params, headers=headers, timeout=TIMEOUT,
                                            allow_redirects=False, stream=True)
                body = _read_limited(response, max_bytes)
            except self._requests.RequestException as error:
                attempt += 1
                if attempt > MAX_RETRIES:
                    raise RateLimitStop(f"network error ({type(error).__name__})") from None
                self._wait(min(60 * 2 ** (attempt - 1), MAX_WAIT), "network error, retrying")
                continue
            status = int(response.status_code)
            h = {k.lower(): v for k, v in response.headers.items()}
            remaining, reset = h.get("x-ratelimit-remaining"), h.get("x-ratelimit-reset")
            if status in (403, 429) and _is_rate_limited(status, h, body):
                attempt += 1
                self.rate_limit_waits += 1
                if attempt > MAX_RETRIES:
                    raise RateLimitStop("rate limited after retries")
                retry_after = h.get("retry-after")
                if retry_after and retry_after.strip().isdigit():
                    wait = int(retry_after.strip())
                elif remaining == "0" and reset and reset.strip().isdigit():
                    wait = int(reset) - self.clock() + 1
                else:  # secondary limit without headers: at least one minute, then exponential
                    wait = 60 * 2 ** (attempt - 1)
                self._wait(wait, f"rate limited (HTTP {status})")
                continue
            if status >= 500 and attempt < MAX_RETRIES:
                attempt += 1
                self._wait(10 * 2 ** (attempt - 1), f"HTTP {status}, retrying")
                continue
            if remaining == "0" and reset and reset.strip().isdigit():
                self._blocked_until[resource] = int(reset)
            return status, h, body


MAX_API_RESPONSE = 20 * 1024 * 1024  # a search page or a listing is a few hundred KB


def _read_limited(response, max_bytes):
    """The body, at most max_bytes + 1 bytes (so the caller can tell 'too large'). API answers
    without a file limit are cut at MAX_API_RESPONSE (then they fail to parse: not used)."""
    max_bytes = MAX_API_RESPONSE if max_bytes is None else max_bytes
    chunks, size = [], 0
    for chunk in response.iter_content(65536):
        chunks.append(chunk)
        size += len(chunk)
        if size > max_bytes:
            break
    response.close()
    return b"".join(chunks)[: max_bytes + 1]


def _is_rate_limited(status, headers, body):
    if headers.get("retry-after") or headers.get("x-ratelimit-remaining") == "0":
        return True
    if status == 429:
        return True
    try:
        message = str(json.loads(body.decode("utf-8", "replace")).get("message", "")).lower()
    except (ValueError, AttributeError):
        return False
    return "rate limit" in message


# ------------------------------------------------------------------------------------ collect
def _minimal_item(item):
    """Only what the study needs from a search result (everything else is dropped)."""
    repo = item.get("repository") if isinstance(item, dict) else None
    if not isinstance(repo, dict):
        return None
    full_name, path, sha, rid = repo.get("full_name"), item.get("path"), item.get("sha"), repo.get("id")
    if not (valid_full_name(full_name) and valid_path(path) and isinstance(sha, str)
            and SHA_RE.fullmatch(sha) and isinstance(rid, int) and not isinstance(rid, bool)):
        return None
    return {"repo": full_name, "repo_id": rid, "fork": bool(repo.get("fork")), "path": path,
            "sha": sha}


def search(client, cache, q, page):
    key = digest("search", q, page, PER_PAGE)
    cached = cache.get("search", key)
    if cached is not None:
        return cached
    status, _, body = client.get(f"{API}/search/code", params={"q": q, "per_page": PER_PAGE,
                                                               "page": page}, search=True)
    record = {"q": q, "page": page, "status": status, "total_count": None, "incomplete": None,
              "items": [], "invalid_items": 0}
    if status == 200:
        try:
            data = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            data = {}
        record["total_count"] = data.get("total_count") if isinstance(data.get("total_count"), int) else None
        record["incomplete"] = bool(data.get("incomplete_results"))
        for item in data.get("items") or []:
            minimal = _minimal_item(item)
            if minimal is None:
                record["invalid_items"] += 1
            else:
                record["items"].append(minimal)
    if status in (200, 404, 422):  # 422: e.g. a repo: qualifier GitHub refuses; cached as is
        cache.put("search", key, record)
    return record


def repo_meta(client, cache, item):
    cached = cache.get("repos", item["repo_id"])
    if cached is not None:
        return cached
    status, _, body = client.get(f"{API}/repos/{item['repo']}")
    meta = {"status": status, "fork": None, "archived": None, "private": None}
    if status == 200:
        try:
            data = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            data = {}
        meta.update(fork=bool(data.get("fork")), archived=bool(data.get("archived")),
                    private=bool(data.get("private")), id=data.get("id"))
    if status < 500:
        cache.put("repos", item["repo_id"], meta)
    return meta


def usable_repo(meta):
    """Kept only if GitHub returned it as a public, non-fork, non-archived repository."""
    return meta.get("status") == 200 and not meta.get("fork") and not meta.get("archived") \
        and not meta.get("private")


def fetch_blob(client, cache, repo, path, sha):
    """Fetch one file through the contents API (raw media type) and cache it by blob sha.
    Secret-like content is never stored: the record says SECRET_LIKE and nothing else."""
    cached = cache.get("blobs", sha)
    if cached is not None:
        return cached
    url = f"{API}/repos/{repo}/contents/{quote(path, safe='/')}"
    status, _, body = client.get(url, accept="application/vnd.github.raw+json",
                                 max_bytes=config.MAX_FILE_BYTES)
    record = {"status": None, "actual_sha": None, "text": None}
    if status != 200:
        record["status"] = f"HTTP_{status}"
    elif len(body) > config.MAX_FILE_BYTES:
        record["status"] = "TOO_LARGE"
    else:
        try:
            text = body.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = None
        record["actual_sha"] = git_blob_sha(body)
        if text is None:
            record["status"] = "NOT_UTF8"
        elif looks_secret(text):
            record["status"] = "SECRET_LIKE"
        else:
            record["status"] = "OK"
            record["text"] = text
    if status < 500:
        cache.put("blobs", sha, record)
    return record


def list_folder(client, cache, repo, folder):
    """Directory listing through the contents API: [{name, path, sha, type}] or None."""
    key = digest("listing", repo, folder)
    cached = cache.get("listings", key)
    if cached is not None:
        return cached.get("entries")
    url = f"{API}/repos/{repo}/contents/{quote(folder, safe='/')}" if folder else \
        f"{API}/repos/{repo}/contents"
    status, _, body = client.get(url)
    entries = None
    if status == 200:
        try:
            data = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            data = None
        if isinstance(data, list):
            entries = []
            for e in data:
                if (isinstance(e, dict) and e.get("type") == "file" and valid_path(e.get("path"))
                        and isinstance(e.get("sha"), str) and SHA_RE.fullmatch(e["sha"])):
                    entries.append({"path": e["path"], "sha": e["sha"]})
    if status < 500:
        cache.put("listings", key, {"status": status, "entries": entries})
    return entries


def _shuffled(values):
    values = sorted(values)
    random.Random(SEED).shuffle(values)
    return values


def collect(client, cache, raw=RAW, per_repo_max=DEFAULT_PER_REPO_MAX, log=print):
    """Collect populations A, B, C into the cache and write raw/manifest.json (names: raw only).
    Deterministic given the cache: a rerun makes only the requests that are still missing."""
    started = client.clock()
    stats = Counter()
    slices = []
    items = {"A": [], "B": []}
    stopped = None
    try:
        for query in build_queries():
            first = search(client, cache, query["q"], 1)
            total = first["total_count"]
            records = [first] + [search(client, cache, query["q"], p)
                                 for p in range(2, pages_for(total) + 1)]
            got = [it for r in records for it in r["items"]]
            slices.append({**query, "total_count": total, "retrieved": len(got),
                           "incomplete": any(r["incomplete"] for r in records),
                           "status": sorted({r["status"] for r in records}),
                           "invalid_items": sum(r["invalid_items"] for r in records)})
            for it in got:
                items[query["population"]].append(dict(it, slice=query["slice"]))
        sample = _select(client, cache, items, stats)
        sample["C"] = _population_c(client, cache, sample, per_repo_max, stats)
        _fetch_all(client, cache, sample, stats)
    except (BudgetExhausted, RateLimitStop) as stop:
        stopped = f"{type(stop).__name__}: {stop}"
        sample = None
    elapsed = client.clock() - started
    manifest = {"date_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
                "complete": stopped is None, "stopped": stopped, "slices": slices,
                "stats": dict(stats), "requests": client.requests, "seconds": round(elapsed),
                "slept_seconds": round(client.slept), "rate_limit_waits": client.rate_limit_waits,
                "sample": sample}
    raw.mkdir(parents=True, exist_ok=True)
    previous = _load_json(raw / "manifest.json") or {}
    manifest["runs"] = previous.get("runs", []) + [
        {"date_utc": manifest["date_utc"], "requests": client.requests, "seconds": round(elapsed),
         "complete": stopped is None}]
    (raw / "manifest.json").write_text(json.dumps(manifest, indent=1, ensure_ascii=True),
                                       encoding="utf-8")
    log(f"[study] requests this run: {client.requests}; time {round(elapsed)} s; "
        f"complete: {stopped is None}" + (f" ({stopped}; rerun to continue)" if stopped else ""))
    return manifest


def _select(client, cache, items, stats):
    """Filters in order: valid path -> forks/archived removed -> deduplicated -> sampled."""
    # Population A: workflow files directly in .github/workflows/ (GitHub runs only those).
    a_by_repo = defaultdict(list)
    for it in items["A"]:
        stats["A_items_retrieved"] += 1
        parts = it["path"].split("/")
        if len(parts) != 3 or parts[:2] != [".github", "workflows"] or \
                not parts[2].lower().endswith((".yml", ".yaml")):
            stats["A_items_not_a_workflow_path"] += 1
            continue
        a_by_repo[(it["repo"], it["repo_id"])].append(it)
    stats["A_repos_distinct"] = len(a_by_repo)
    a_repos = []
    for key in _shuffled(a_by_repo):
        if len(a_repos) >= TARGET_A_REPOS:
            break
        stats["A_repos_checked"] += 1
        first = a_by_repo[key][0]
        if first["fork"]:
            stats["A_repos_fork"] += 1
            continue
        meta = repo_meta(client, cache, first)
        if not usable_repo(meta):
            stats["A_repos_fork_archived_or_gone"] += 1
            continue
        a_repos.append(key)
    a_files, seen = [], set()
    for key in a_repos:
        files = {it["path"]: it for it in a_by_repo[key]}  # one entry per path
        for path in sorted(files)[:MAX_WORKFLOWS_PER_REPO]:
            it = files[path]
            if it["sha"] in seen:
                stats["A_files_duplicate_sha"] += 1
            seen.add(it["sha"])
            a_files.append({k: it[k] for k in ("repo", "repo_id", "path", "sha", "slice")})
    stats["A_repos_kept"] = len(a_repos)
    stats["A_files_kept"] = len(a_files)
    stats["A_files_unique_sha"] = len(seen)

    # Population B: trust-policy candidate files (.tf / .json), deduplicated by blob sha.
    b_unique, b_files = {}, []
    b_items = {}
    for it in items["B"]:
        stats["B_items_retrieved"] += 1
        if not it["path"].lower().endswith((".tf", ".json")):
            stats["B_items_wrong_extension"] += 1
            continue
        b_items[(it["repo"], it["path"])] = it
    stats["B_files_distinct_path"] = len(b_items)
    for key in _shuffled(b_items):
        if len(b_unique) >= TARGET_B_FILES:
            break
        it = b_items[key]
        stats["B_files_checked"] += 1
        if it["fork"]:
            stats["B_files_fork"] += 1
            continue
        meta = repo_meta(client, cache, it)
        if not usable_repo(meta):
            stats["B_files_fork_archived_or_gone"] += 1
            continue
        entry = {k: it[k] for k in ("repo", "repo_id", "path", "sha", "slice")}
        if it["sha"] in b_unique:
            stats["B_files_duplicate_sha"] += 1
            entry["duplicate"] = True
        else:
            b_unique[it["sha"]] = entry
        b_files.append(entry)
    stats["B_files_kept"] = len(b_files)
    stats["B_files_unique_sha"] = len(b_unique)
    return {"A": a_files, "B": b_files, "A_repos": [k[0] for k in a_repos]}


def _population_c(client, cache, sample, per_repo_max, stats):
    """Repositories with both sides: A repos that are also in B, plus a per-repo search for
    trust files in a seeded sample of A repos (within the request cap)."""
    a_ids = {f["repo"]: f["repo_id"] for f in sample["A"]}
    trust = defaultdict(dict)
    for f in sample["B"]:
        if f["repo"] in a_ids:
            trust[f["repo"]][f["path"]] = f["sha"]
    stats["C_repos_in_A_and_B"] = len(trust)
    searched = _shuffled(a_ids)[:per_repo_max]
    for repo in searched:
        record = search(client, cache, C_REPO_QUERY.format(repo=repo), 1)
        stats["C_repo_searches"] += 1
        for it in record["items"]:
            if it["repo"] == repo and it["path"].lower().endswith((".tf", ".json")):
                trust[repo][it["path"]] = it["sha"]
    stats["C_repo_searches_with_trust_file"] = sum(1 for r in searched if trust.get(r))
    repos = []
    for repo in sorted(trust):
        repos.append({"repo": repo, "repo_id": a_ids[repo], "trust": dict(sorted(trust[repo].items())),
                      "per_repo_searched": repo in searched})
    stats["C_repos"] = len(repos)
    return repos


def _fetch_all(client, cache, sample, stats):
    for population in ("A", "B"):
        for f in sample[population]:
            record = fetch_blob(client, cache, f["repo"], f["path"], f["sha"])
            stats[f"{population}_fetch_{record['status']}"] += 1
    for c in sample["C"]:
        files = {}
        listing = list_folder(client, cache, c["repo"], ".github/workflows") or []
        workflows = [e for e in listing if e["path"].lower().endswith((".yml", ".yaml"))
                     and e["path"].count("/") == 2][:MAX_LISTED_FILES]
        for e in workflows:
            files[e["path"]] = e["sha"]
        folders = sorted({p.rsplit("/", 1)[0] if "/" in p else "" for p in c["trust"]
                          if p.lower().endswith(".tf")})
        for folder in folders:
            entries = list_folder(client, cache, c["repo"], folder) or []
            for e in [e for e in entries if e["path"].lower().endswith(".tf")][:MAX_LISTED_FILES]:
                files[e["path"]] = e["sha"]
        files.update(c["trust"])
        c["files"] = dict(sorted(files.items()))
        for path, sha in c["files"].items():
            record = fetch_blob(client, cache, c["repo"], path, sha)
            stats[f"C_fetch_{record['status']}"] += 1


def _load_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


# ------------------------------------------------------------------------------------ analyze
CLASS_ORDER = ["MISSING", "ANY_REPO", "ORG_WILDCARD", "ANY_REF", "BRANCH_PATTERN", "EXACT",
               "JOB_WORKFLOW_REF", "UNKNOWN"]
UNKNOWN_BUCKETS = [  # (label, regex on the PG-T00 message); the message itself is never published
    ("top-level block Terraform does not accept", r"top-level block"),
    ("interpolation or variable in a value", r"interpolation|var\.|local\.|\$\{"),
    ("reference not evaluated (var/local/module/resource)", r"reference .* is not evaluated"),
    ("function not evaluated", r"function .*\(\) is not evaluated"),
    ("policy document not found / merged / dynamic", r"aws_iam_policy_document|merges other|dynamic"),
    ("file() not read", r"file\("),
    ("Terraform or JSON syntax error", r"syntax error|not valid JSON"),
    ("file too large or unreadable", r"too large|cannot read|UTF-8|symlink"),
    ("job_workflow_ref only", r"job_workflow_ref"),
    ("operator or key not recognised", r"operator|Null|wildcard principal|principal"),
]


def unknown_bucket(message):
    for label, pattern in UNKNOWN_BUCKETS:
        if re.search(pattern, message, re.IGNORECASE):
            return label
    return "other reason"


def sub_format(policy):
    """classic / immutable / both / none, from the literal sub values of the GitHub statements."""
    kinds = set()
    for st in policy.get("statements", []):
        if not st.get("github"):
            continue
        for cond in st.get("sub") or []:
            for value in cond.get("values") or []:
                if isinstance(value, str) and value.startswith("repo:"):
                    owner = value[5:].split("/", 1)[0]
                    kinds.add("immutable" if "@" in owner else "classic")
    if not kinds:
        return "none"
    return "both" if len(kinds) == 2 else kinds.pop()


def _scratch_file(work, sha, suffix):
    folder = work / sha
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / ("file" + suffix)
    return path


def analyse_workflow(text, repo):
    """Facts for population A from the unchanged Phase 1 analyzer."""
    try:
        repo = workflow_analyzer.check_repo(repo)
    except ValueError:
        repo = None
    r = workflow_analyzer.analyze_text(text, "workflow.yml", repo=repo)
    out = {"status": r["status"]}
    if r["status"] != "ANALYSED":
        return out
    rules = [f["rule"] for f in r["findings"]]
    roles = [ro for j in r["jobs"] for ro in (j.get("aws") or {}).get("roles", [])]
    keys = "PG-W01" in rules
    oidc = any(ro.get("via") == "OIDC" for ro in roles)
    # P16 (D15.3): a file whose only credentials are an earlier role's session (role chaining)
    chained = any(ro.get("via") == "CHAINED_SESSION" for ro in roles)
    out["mode"] = "BOTH" if keys and oidc else "LONG_LIVED_KEYS" if keys else "OIDC" if oidc \
        else "CHAINED_SESSION" if chained else "NEITHER_VISIBLE"
    uses = [u for j in r["jobs"] for u in j.get("uses", [])]
    caws = [u for u in uses if str(u.get("owner") or "").lower() == "aws-actions"
            and str(u.get("repo") or "").lower() == "configure-aws-credentials"]
    remote = [u for u in uses if u.get("pin") not in ("LOCAL",)]
    third = [u for u in remote if str(u.get("owner") or "").lower() not in ("actions", "github")
             and u.get("pin") != "DOCKER"]
    out["caws_pins"] = [u.get("pin") for u in caws]
    out["remote_pins"] = [u.get("pin") for u in remote]
    out["third_party_pins"] = [u.get("pin") for u in third]
    wf_perm = r["permissions"]["kind"]
    job_blocks = [j for j in r["jobs"] if (j.get("permissions") or {}).get("source") == "job"]
    out["permissions"] = ("workflow and job" if wf_perm != "ABSENT" and job_blocks else
                          "workflow only" if wf_perm != "ABSENT" else
                          "job only" if job_blocks else "none")

    def writes_id_token(perm):
        if not perm:
            return False
        if perm.get("kind") == "WRITE_ALL":
            return True
        return perm.get("kind") == "MAP" and (perm.get("scopes") or {}).get("id-token") == "write"

    wf_id = writes_id_token(r["permissions"])
    job_id = any(writes_id_token(j.get("permissions")) for j in job_blocks)
    out["id_token"] = ("workflow and job" if wf_id and job_id else "workflow level" if wf_id else
                       "job level" if job_id else "not granted in the file")
    pr = {f["fact"].get("trigger") for f in r["findings"] if f["rule"] == "PG-W02" and f.get("fact")}
    out["pull_request_role"] = sorted(t for t in pr if t)
    out["roles"] = len(roles)
    out["roles_unresolved"] = sum(1 for ro in roles if not ro.get("resolved"))
    return out


def analyse_trust(text, suffix, work, sha):
    """Facts for population B from the unchanged Phase 2 analyzer (one file alone, in its own
    empty scratch folder under results/raw/, so file() can never reach another cached file)."""
    path = _scratch_file(work, sha, suffix)
    path.write_text(text, encoding="utf-8")
    r = trust_analyzer.analyze_file(path, "file" + suffix, root=path.parent)
    out = {"status": r["status"], "kind": r["kind"], "policies": []}
    if r["status"] == "REJECTED":
        out["unknown_reasons"] = [unknown_bucket(f["message"]) for f in r["findings"]
                                  if f["rule"] == "PG-T00"]
        return out
    t00 = [f for f in r["findings"] if f["rule"] == "PG-T00"]
    for p in r["policies"]:
        if p.get("class") in (None, "NO_GITHUB_TRUST"):
            continue
        contexts = sorted({c for st in p["statements"] if st.get("class") == "EXACT"
                           for c in (st.get("context") or [])})
        reasons = []
        if p["class"] == "UNKNOWN":
            reasons = [unknown_bucket(f["message"]) for f in t00] or ["other reason"]
        # P15 (D15.2): a GitHub Allow statement with a wildcard in an immutable ID part (PG-T05)
        id_wild = any(trust_analyzer.id_wildcard_value(st) for st in p["statements"]
                      if st.get("class") is not None and st.get("effect") != "Deny")
        out["policies"].append({"class": p["class"], "aud": p.get("aud"), "contexts": contexts,
                                "format": sub_format(p), "unknown_reasons": sorted(set(reasons)),
                                "id_wildcard": id_wild})
    return out


def _materialise(repo_dir, files, cache):
    """Write a C repository's fetched files under results/raw/repos/<hash>/ at safe paths."""
    written = 0
    for path, sha in files.items():
        record = cache.get("blobs", sha)
        if not record or record.get("status") != "OK":
            continue
        target = repo_dir.joinpath(*[_safe_segment(s) for s in path.split("/")])
        try:
            target.resolve().relative_to(repo_dir.resolve())
        except ValueError:
            continue
        if len(str(target)) > 240:
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists():
            continue
        target.write_text(record["text"], encoding="utf-8")
        written += 1
    return written


SAFE_SEGMENT = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,59}$")
WINDOWS_NAMES = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(10)),
                 *(f"lpt{i}" for i in range(10))}


def _safe_segment(segment):
    if segment == ".github" or (SAFE_SEGMENT.fullmatch(segment) and not segment.endswith(".")
                                and segment.split(".")[0].lower() not in WINDOWS_NAMES):
        return segment
    suffix = Path(segment).suffix.lower()
    suffix = suffix if suffix in (".tf", ".json", ".yml", ".yaml") else ""
    return "x" + hashlib.sha256(segment.encode("utf-8", "surrogatepass")).hexdigest()[:16] + suffix


def analyze(raw=RAW, log=print):
    """Offline: run the unchanged analyzers on the cached files; write raw/analysis.json
    (per file, with names: raw only) and raw/aggregate.json (no names)."""
    manifest = _load_json(raw / "manifest.json")
    if not manifest or not manifest.get("sample"):
        raise SystemExit("no complete collection in results/raw/manifest.json: run collect first")
    cache = Cache(raw / "cache")
    work = raw / "work"
    sample = manifest["sample"]
    records = {"A": [], "B": [], "C": []}
    done = {}
    for f in sample["A"]:
        blob = cache.get("blobs", f["sha"]) or {"status": "NOT_FETCHED"}
        rec = {"repo": f["repo"], "path": f["path"], "sha": f["sha"], "fetch": blob["status"],
               "example_like": is_example_like(f["path"]), "duplicate": f["sha"] in done}
        if blob["status"] == "OK":
            done.setdefault(f["sha"], analyse_workflow(blob["text"], f["repo"]))
            rec["facts"] = done[f["sha"]]
        records["A"].append(rec)
    done = {}
    for f in sample["B"]:
        blob = cache.get("blobs", f["sha"]) or {"status": "NOT_FETCHED"}
        suffix = ".tf" if f["path"].lower().endswith(".tf") else ".json"
        rec = {"repo": f["repo"], "path": f["path"], "sha": f["sha"], "fetch": blob["status"],
               "example_like": is_example_like(f["path"]), "duplicate": bool(f.get("duplicate")),
               "suffix": suffix}
        if blob["status"] == "OK":
            done.setdefault(f["sha"], analyse_trust(blob["text"], suffix, work / "b", f["sha"]))
            rec["facts"] = done[f["sha"]]
        records["B"].append(rec)
    for c in sample["C"]:
        repo_dir = raw / "repos" / digest("repo", c["repo"])[:16]
        _materialise(repo_dir, c.get("files", {}), cache)
        rec = {"repo": c["repo"], "dir": repo_dir.name,
               "example_like": any(is_example_like(p) for p in c.get("files", {})),
               "per_repo_searched": c["per_repo_searched"]}
        try:
            scan = linker.scan(repo_dir, c["repo"]) if repo_dir.is_dir() else None
        except (ValueError, OSError, RecursionError) as exc:
            scan, rec["error"] = None, type(exc).__name__
        if scan is not None:
            rec["roles"] = [{"status": ro["status"], "links": len(ro["links"])} for ro in scan["roles"]]
            rec["rules"] = sorted({f["rule"] for f in scan["findings"]})
            rec["rule_severities"] = sorted({(f["rule"], f["severity"]) for f in scan["findings"]})
            rec["l01_links"] = sum(1 for f in scan["findings"] if f["rule"] == "PG-L01")
            rec["linked_links"] = sum(len(ro["links"]) for ro in scan["roles"])
            rec["workflow_files"] = scan["summary"]["workflow_files"]
            rec["trust_files"] = scan["summary"]["trust_files"]
        records["C"].append(rec)
    checkov = _load_json(raw / "checkov.json") or {}
    audit = _read_audit(raw / "audit" / "audit.csv")
    (raw / "analysis.json").write_text(json.dumps(records, indent=1, ensure_ascii=True),
                                       encoding="utf-8")
    agg = aggregate(records, manifest, checkov, audit)
    (raw / "aggregate.json").write_text(json.dumps(agg, indent=1, ensure_ascii=True), encoding="utf-8")
    log(f"[study] analysed A {len(records['A'])} file entries, B {len(records['B'])}, "
        f"C {len(records['C'])} repositories (raw results in results/raw/)")
    return agg


# ------------------------------------------------------------------------------------ statistics
Z95 = 1.959963984540054


def wilson(x, n, z=Z95):
    """95% Wilson score interval for x successes out of n (Wilson 1927; no continuity correction).
    Returns (low, high); (None, None) when n is 0."""
    if n <= 0:
        return None, None
    if not 0 <= x <= n:
        raise ValueError("x must be between 0 and n")
    p = x / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return max(0.0, centre - half), min(1.0, centre + half)


def _rows(counter, n, categories):
    out = []
    for k in categories:
        x = counter.get(k, 0)
        low, high = wilson(x, n)
        out.append({"category": k, "count": x, "n": n, "low": low, "high": high})
    return out


def _table(title, unit, records, key_fn, order=None, multi=False):
    """One aggregate table, overall and excluding example-like paths (same categories in both)."""
    counters, sizes = {}, {}
    for subset, keep in (("all", lambda r: True), ("non_example", lambda r: not r["example_like"])):
        chosen = [r for r in records if keep(r)]
        counter = Counter()
        for r in chosen:
            values = key_fn(r)
            if multi:
                for v in set(values):
                    counter[v] += 1
            elif values is not None:
                counter[values] += 1
        counters[subset], sizes[subset] = counter, len(chosen)
    order = list(order or [])
    categories = order + sorted({k for c in counters.values() for k in c} - set(order))
    return {"title": title, "unit": unit,
            "subsets": {s: _rows(counters[s], sizes[s], categories) for s in counters}}


def aggregate(records, manifest, checkov=None, audit=None):
    """Counts only: no repository name, path, sha, account, ARN or sub value leaves this function."""
    checkov = checkov or {}
    stats = dict(manifest.get("stats", {}))
    tables = []
    a_unique = [r for r in records["A"] if r.get("facts") and not r["duplicate"]]
    a_ok = [r for r in a_unique if r["facts"]["status"] == "ANALYSED"]
    tables.append(_table("A1. Credential mode of workflow files that use configure-aws-credentials",
                         "workflow file", a_ok, lambda r: r["facts"]["mode"],
                         ["OIDC", "LONG_LIVED_KEYS", "BOTH", "NEITHER_VISIBLE"]))
    a_caws = [r for r in a_ok if r["facts"]["caws_pins"]]
    tables.append(_table("A2. configure-aws-credentials pinned to a full commit SHA (every use in the file)",
                         "workflow file", a_caws,
                         lambda r: "all FULL_SHA" if all(p == "FULL_SHA" for p in r["facts"]["caws_pins"])
                         else "not all FULL_SHA", ["all FULL_SHA", "not all FULL_SHA"]))
    tables.append(_table("A3. Pin kinds of configure-aws-credentials (files with at least one use of each kind)",
                         "workflow file", a_caws, lambda r: r["facts"]["caws_pins"],
                         ["FULL_SHA", "SHORT_SHA", "TAG_OR_BRANCH", "UNKNOWN"], multi=True))
    a_third = [r for r in a_ok if r["facts"]["third_party_pins"]]
    tables.append(_table("A4. Third-party actions (not actions/*, github/*) all pinned to a full SHA",
                         "workflow file", a_third,
                         lambda r: "all FULL_SHA" if all(p == "FULL_SHA" for p in r["facts"]["third_party_pins"])
                         else "not all FULL_SHA", ["all FULL_SHA", "not all FULL_SHA"]))
    tables.append(_table("A5. Where a permissions block is written", "workflow file", a_ok,
                         lambda r: r["facts"]["permissions"],
                         ["none", "workflow only", "job only", "workflow and job"]))
    a_oidc = [r for r in a_ok if r["facts"]["mode"] in ("OIDC", "BOTH")]
    tables.append(_table("A6. Where id-token: write is granted (OIDC files)", "workflow file", a_oidc,
                         lambda r: r["facts"]["id_token"],
                         ["job level", "workflow level", "workflow and job", "not granted in the file"]))
    tables.append(_table("A7. Role assumed in a job triggered by pull_request / pull_request_target (PG-W02)",
                         "workflow file", a_oidc,
                         lambda r: r["facts"]["pull_request_role"] or ["neither"],
                         ["pull_request", "pull_request_target", "neither"], multi=True))
    a_roles = [r for r in a_ok if r["facts"]["roles"]]
    tables.append(_table("A8. Role ARN from an expression (secrets, vars, matrix: UNRESOLVED, PG-L05)",
                         "workflow file with a role", a_roles,
                         lambda r: "at least one unresolved" if r["facts"]["roles_unresolved"]
                         else "all literal", ["at least one unresolved", "all literal"]))

    b_unique = [r for r in records["B"] if r.get("facts") and not r["duplicate"]]
    tables.append(_table("B1. Trust-candidate files by result", "file", b_unique,
                         lambda r: r["facts"]["status"], ["ANALYSED", "NOT_A_POLICY", "REJECTED"]))
    policies = [dict(p, example_like=r["example_like"], kind=r["facts"]["kind"])
                for r in b_unique for p in r["facts"].get("policies", [])]
    tables.append(_table("B2. sub class of GitHub trust policies", "policy", policies,
                         lambda p: p["class"], CLASS_ORDER))
    for kind in ("terraform", "json"):
        tables.append(_table(f"B2{'a' if kind == 'terraform' else 'b'}. sub class, {kind} files only",
                             "policy", [p for p in policies if p["kind"] == kind],
                             lambda p: p["class"], CLASS_ORDER))
    exact = [p for p in policies if p["class"] == "EXACT"]
    tables.append(_table("B3. Context of EXACT policies", "EXACT policy", exact,
                         lambda p: p["contexts"] or ["none recorded"],
                         ["BRANCH", "TAG", "ENVIRONMENT", "PULL_REQUEST", "OTHER"], multi=True))
    unknown = [p for p in policies if p["class"] == "UNKNOWN"]
    tables.append(_table("B4. Reasons of UNKNOWN policies", "UNKNOWN policy", unknown,
                         lambda p: p["unknown_reasons"], multi=True))
    tables.append(_table("B5. aud condition", "policy", policies, lambda p: p["aud"] or "none"))
    tables.append(_table("B6. sub format written in the policy", "policy", policies,
                         lambda p: p["format"], ["classic", "immutable", "both", "none"]))
    tables.append(_table("B7. File kind of GitHub trust policies", "policy", policies,
                         lambda p: p["kind"], ["terraform", "json"]))
    rejected = [r for r in b_unique if r["facts"]["status"] == "REJECTED"]
    tables.append(_table("B8. Reasons of rejected files", "rejected file", rejected,
                         lambda r: r["facts"].get("unknown_reasons") or ["other reason"], multi=True))
    tables.append(_table("B9. Wildcard in an immutable ID part with literal names (PG-T05, D15)",
                         "policy", policies, lambda p: "yes" if p.get("id_wildcard") else "no",
                         ["yes", "no"]))

    c_ok = [r for r in records["C"] if "rules" in r]
    tables.append(_table("C1. Link findings (repositories with at least one)", "repository", c_ok,
                         lambda r: [x for x in r["rules"] if x.startswith("PG-L")] or ["no PG-L finding"],
                         [f"PG-L0{i}" for i in range(10)] + ["no PG-L finding"], multi=True))
    c_roles = [dict(ro, example_like=r["example_like"]) for r in c_ok for ro in r["roles"]]
    tables.append(_table("C2. Role link status", "role (assumed in a workflow)", c_roles,
                         lambda ro: ro["status"]))
    c_linked = [r for r in c_ok if r["linked_links"]]
    tables.append(_table("C3. Repositories where a linked policy accepts more than the workflows need (PG-L01)",
                         "repository with a linked role", c_linked,
                         lambda r: "accepts more (PG-L01)" if r["l01_links"] else "no excess found",
                         ["accepts more (PG-L01)", "no excess found"]))

    confusion = _confusion(records["B"], checkov)
    population = _population(manifest, records)
    return {"schema": "pipeguard.study_aggregate/1", "date_utc": manifest.get("date_utc"),
            "queries": [{"population": s["population"], "slice": s["slice"], "q": s["q"],
                         "total_count": s["total_count"], "retrieved": s["retrieved"],
                         "incomplete": s["incomplete"]} for s in manifest.get("slices", [])],
            "c_repo_query": C_REPO_QUERY, "population": population, "stats": stats,
            "requests": sum(r["requests"] for r in manifest.get("runs", [])) or manifest.get("requests"),
            "seconds": sum(r["seconds"] for r in manifest.get("runs", [])) or manifest.get("seconds"),
            "runs": len(manifest.get("runs", [])), "tables": tables, "checkov": confusion,
            "audit": audit or None}


def _population(manifest, records):
    s = manifest.get("stats", {})

    def fetched(pop, status):
        return sum(1 for r in records[pop] if not r.get("duplicate") and r["fetch"] == status)

    out = {}
    for pop in ("A", "B"):
        uniq = [r for r in records[pop] if not r.get("duplicate")]
        out[pop] = {
            "retrieved_items": s.get(f"{pop}_items_retrieved", 0),
            "kept_files": len(records[pop]),
            "duplicate_files": sum(1 for r in records[pop] if r.get("duplicate")),
            "unique_files": len(uniq),
            "fetched_ok": fetched(pop, "OK"),
            "secret_like_not_stored": fetched(pop, "SECRET_LIKE"),
            "too_large": fetched(pop, "TOO_LARGE"),
            "other_fetch_failure": sum(1 for r in uniq if r["fetch"] not in ("OK", "SECRET_LIKE",
                                                                              "TOO_LARGE")),
            "analysed": sum(1 for r in uniq if r.get("facts") and r["facts"]["status"] != "REJECTED"
                            and r["facts"]["status"] != "NOT_A_WORKFLOW"),
            "rejected_by_analyzer": sum(1 for r in uniq if r.get("facts")
                                        and r["facts"]["status"] in ("REJECTED", "NOT_A_WORKFLOW")),
            "example_like": sum(1 for r in uniq if r["example_like"]),
        }
    out["A"]["repos"] = s.get("A_repos_kept", 0)
    out["C"] = {"repos": len(records["C"]), "scanned": sum(1 for r in records["C"] if "rules" in r),
                "example_like": sum(1 for r in records["C"] if r["example_like"]),
                "from_a_and_b": s.get("C_repos_in_A_and_B", 0),
                "per_repo_searches": s.get("C_repo_searches", 0),
                "per_repo_searches_with_trust_file": s.get("C_repo_searches_with_trust_file", 0)}
    return out


def _confusion(b_records, checkov):
    """PipeGuard class (widest policy of the file) x checkov CKV_AWS_393 result, Terraform files."""
    table = Counter()
    for r in b_records:
        if r.get("duplicate") or not r.get("facts") or r["suffix"] != ".tf":
            continue
        f = r["facts"]
        if f["status"] == "REJECTED":
            pg = "REJECTED"
        elif not f["policies"]:
            pg = "NO_GITHUB_POLICY"
        else:
            pg = min((p["class"] for p in f["policies"]), key=CLASS_ORDER.index)
        table[(pg, checkov.get(r["sha"], "no result"))] += 1
    rows = sorted({k[0] for k in table}, key=lambda c: (CLASS_ORDER + ["REJECTED", "NO_GITHUB_POLICY"]).index(c))
    cols = ["PASSED", "FAILED", "no result"]
    return {"rows": rows, "cols": cols, "cells": {f"{r}|{c}": table.get((r, c), 0) for r in rows for c in cols},
            "files": sum(table.values()),
            "pg_critical_high_checkov_passed": sum(table.get((r, "PASSED"), 0)
                                                   for r in ("MISSING", "ANY_REPO", "ORG_WILDCARD")),
            "checkov_failed_pg_exact": table.get(("EXACT", "FAILED"), 0),
            "ran": bool(checkov)}


# ------------------------------------------------------------------------------------ checkov
def run_checkov(raw=RAW, scratch=None, python=None, log=print):
    """CKV_AWS_393 on every unique Terraform file of population B, offline, each file alone in its
    own folder under a scratch directory OUTSIDE git. Writes raw/checkov.json {sha: PASSED|FAILED}."""
    manifest = _load_json(raw / "manifest.json")
    cache = Cache(raw / "cache")
    scratch = Path(scratch)
    if (config.REPO_ROOT.resolve() in scratch.resolve().parents
            or scratch.resolve() == config.REPO_ROOT.resolve()):
        raise SystemExit("the checkov scratch folder must be outside the repository")
    shas = sorted({f["sha"] for f in manifest["sample"]["B"] if f["path"].lower().endswith(".tf")})
    for sha in shas:
        blob = cache.get("blobs", sha)
        if blob and blob.get("status") == "OK":
            (scratch / sha).mkdir(parents=True, exist_ok=True)
            (scratch / sha / "main.tf").write_text(blob["text"], encoding="utf-8")
    python = python or str(config.REPO_ROOT / ".venv-checkov" / ("Scripts" if os.name == "nt" else "bin")
                           / ("python.exe" if os.name == "nt" else "python"))
    env = dict(os.environ, BC_SKIP_MAPPING="TRUE")
    env.pop(config.TOKEN_VAR, None)  # checkov never sees the GitHub token
    cmd = [python, "-m", "checkov.main", "--skip-download", "--framework", "terraform",
           "--check", "CKV_AWS_393", "-d", str(scratch), "-o", "json"]
    log(f"[study] checkov on {len(shas)} Terraform file(s) in {scratch}")
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                          env=env, timeout=3600)
    data = json.loads(proc.stdout) if proc.stdout.strip().startswith(("{", "[")) else {}
    result = checkov_verdicts(data)
    (raw / "checkov.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
    log(f"[study] checkov exit {proc.returncode}; results for {len(result)} file(s)")
    return result


def checkov_verdicts(data):
    """{blob sha: PASSED | FAILED} from checkov's JSON output (one report or a list). The sha is
    the scratch folder name; a file with several checked blocks is FAILED if any block failed."""
    reports = data if isinstance(data, list) else [data]
    result = {}
    for rep in reports:
        res = (rep or {}).get("results", {}) if isinstance(rep, dict) else {}
        for state, checks in (("PASSED", res.get("passed_checks", [])),
                              ("FAILED", res.get("failed_checks", []))):
            for check in checks:
                if check.get("check_id") != "CKV_AWS_393":
                    continue
                parts = re.split(r"[\\/]", str(check.get("file_path", "")))
                key = next((p for p in parts if SHA_RE.fullmatch(p)), None)
                if key and result.get(key) != "FAILED":
                    result[key] = state
    return result


# ------------------------------------------------------------------------------------ audit
AUDIT_TRUST = 30
AUDIT_WORKFLOWS = 20


def file_label(facts):
    """The label compared in the manual audit: for a trust file its widest class (or status),
    for a workflow file mode / permissions / configure-aws-credentials pin."""
    if "policies" in facts:
        if facts["status"] != "ANALYSED":
            return facts["status"]
        if not facts["policies"]:
            return "NO_GITHUB_POLICY"
        return min((p["class"] for p in facts["policies"]), key=CLASS_ORDER.index)
    if facts["status"] != "ANALYSED":
        return facts["status"]
    pins = facts.get("caws_pins") or ["none"]
    pin = "FULL_SHA" if all(p == "FULL_SHA" for p in pins) else sorted(set(pins) - {"FULL_SHA"})[0]
    return f"{facts['mode']}|perm:{facts['permissions']}|pin:{pin}"


def stratified_sample(items, size, label_fn, seed=SEED, minimum=3):
    """Seeded sample in which every label with at least `minimum` items appears (2 each when
    there is room), the rest drawn at random from what is left."""
    rng = random.Random(seed)
    by_label = defaultdict(list)
    for it in sorted(items, key=lambda i: i["sha"]):
        by_label[label_fn(it)].append(it)
    chosen = []
    eligible = sorted(l for l, v in by_label.items() if len(v) >= minimum)
    per = 2 if 2 * len(eligible) <= size else 1
    for label in eligible:
        chosen += rng.sample(by_label[label], min(per, len(by_label[label])))
    rest = [i for i in sorted(items, key=lambda i: i["sha"]) if i not in chosen]
    chosen += rng.sample(rest, max(0, min(size - len(chosen), len(rest))))
    return chosen[:max(size, len(eligible))]


def audit_sample(raw=RAW, log=print):
    analysis = _load_json(raw / "analysis.json")
    if not analysis:
        raise SystemExit("run analyze first")
    out = raw / "audit"
    (out / "files").mkdir(parents=True, exist_ok=True)
    cache = Cache(raw / "cache")
    trust = [r for r in analysis["B"] if r.get("facts") and not r["duplicate"]]
    wfs = [r for r in analysis["A"] if r.get("facts") and not r["duplicate"]
           and r["facts"]["status"] == "ANALYSED"]
    rows = []
    for pop, items, size in (("B", trust, AUDIT_TRUST), ("A", wfs, AUDIT_WORKFLOWS)):
        for i, r in enumerate(stratified_sample(items, size, lambda x: file_label(x["facts"]))):
            ident = f"{pop}{i + 1:02d}"
            text = cache.get("blobs", r["sha"])["text"]
            (out / "files" / f"{ident}.txt").write_text(text, encoding="utf-8")
            rows.append({"id": ident, "population": pop, "pipeguard": file_label(r["facts"]),
                         "facts": json.dumps(r["facts"], ensure_ascii=True)})
    with (out / "sample.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["id", "population", "pipeguard", "facts"])
        writer.writeheader()
        writer.writerows(rows)
    log(f"[study] audit sample: {len(rows)} files in results/raw/audit/ (fill audit.csv: "
        "id,population,manual,pipeguard,agree,reason)")
    return rows


def _read_audit(path):
    """Counts from the hand-filled audit table (results/raw/audit/audit.csv)."""
    if not Path(path).is_file():
        return None
    with Path(path).open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    out = {"total": len(rows), "agree": sum(1 for r in rows if r.get("agree", "").strip().lower() == "yes")}
    for pop in ("A", "B"):
        sub = [r for r in rows if r.get("population") == pop]
        out[pop] = {"total": len(sub), "agree": sum(1 for r in sub if r.get("agree", "").strip().lower() == "yes")}
    return out


# ------------------------------------------------------------------------------------ report
def _pct(value):
    return "-" if value is None else f"{100 * value:.1f}%"


def _md(text):
    """Escape Markdown / HTML special characters in a table cell (security guidance rule 5)."""
    text = clean(str(text))
    for ch in "\\|*_`<>[]#":
        text = text.replace(ch, "\\" + ch)
    return text


def _csv_cell(value):
    text = "" if value is None else str(value)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        text = "'" + text
    return text


def _tool_version():
    try:
        out = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True,
                             cwd=config.REPO_ROOT, timeout=10)
        return out.stdout.strip() or "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


TABLE_NOTES = {
    "B4. Reasons of UNKNOWN policies": "A policy can have several reasons, so the reasons overlap and "
                                       "their counts do not sum to n.",
}


def report_files(agg, version=None):
    """{relative file name: text} for results/: study_summary.md and one CSV per table.
    Built from the aggregate only, so it cannot contain a repository name or a path."""
    version = version or _tool_version()
    files = {}
    lines = []
    w = lines.append
    w("# PipeGuard study: GitHub-to-AWS trust configurations found in public files")
    w("")
    w(f"- Date of collection (UTC): {_md(agg['date_utc'])}; tool version (git commit): `{_md(version)}`.")
    w("- **Framing:** these are configurations found in public files. A file may be an example, a "
      "template, or no longer deployed: a file found is **not** a vulnerable AWS account.")
    w("- Static analysis of public files only: GitHub REST GET requests, no clone, nothing from a "
      "scanned repository was run, no AWS call, no credential used. No repository name, owner, "
      "path, account ID, role ARN or `sub` value from a scanned repository appears in this folder.")
    w(f"- Requests to api.github.com: {agg['requests']} in {agg['runs']} run(s), "
      f"{agg['seconds']} s in total (including rate-limit waits).")
    w("")
    w("## 1. Queries (GitHub REST code search) and slices")
    w("")
    w("| Population | Query | total_count | Retrieved | Incomplete |")
    w("|---|---|---|---|---|")
    for q in agg["queries"]:
        w(f"| {q['population']} | `{_md(q['q'])}` | {q['total_count']} | {q['retrieved']} | "
          f"{'yes' if q['incomplete'] else 'no'} |")
    w("")
    w(f"Population C per-repository query: `{_md(agg['c_repo_query'])}` (OWNER/REPO filled in; "
      "raw only).")
    w("")
    p = agg["population"]
    w("## 2. Population sizes after each filter")
    w("")
    w("| Step | A (workflows) | B (trust candidates) |")
    w("|---|---|---|")
    s = agg["stats"]
    w(f"| Search results retrieved | {p['A']['retrieved_items']} | {p['B']['retrieved_items']} |")
    w(f"| Not a workflow path / wrong extension | {s.get('A_items_not_a_workflow_path', 0)} | "
      f"{s.get('B_items_wrong_extension', 0)} |")
    w(f"| Distinct repositories (A) / distinct files (B) | {s.get('A_repos_distinct', 0)} | "
      f"{s.get('B_files_distinct_path', 0)} |")
    w(f"| Checked in seeded random order until the target | {s.get('A_repos_checked', 0)} repos | "
      f"{s.get('B_files_checked', 0)} files |")
    w(f"| Removed: fork (search field) | {s.get('A_repos_fork', 0)} repos | {s.get('B_files_fork', 0)} files |")
    w(f"| Removed: fork / archived / gone (repository metadata) | "
      f"{s.get('A_repos_fork_archived_or_gone', 0)} repos | {s.get('B_files_fork_archived_or_gone', 0)} files |")
    w(f"| Kept | {p['A']['repos']} repos, {p['A']['kept_files']} files | {p['B']['kept_files']} files |")
    w(f"| Duplicates (same blob SHA, counted once) | {p['A']['duplicate_files']} | {p['B']['duplicate_files']} |")
    w(f"| Unique files | {p['A']['unique_files']} | {p['B']['unique_files']} |")
    w(f"| Fetched | {p['A']['fetched_ok']} | {p['B']['fetched_ok']} |")
    w(f"| Not stored: secret-like string seen | {p['A']['secret_like_not_stored']} | "
      f"{p['B']['secret_like_not_stored']} |")
    w(f"| Too large / other fetch failure | {p['A']['too_large']} / {p['A']['other_fetch_failure']} | "
      f"{p['B']['too_large']} / {p['B']['other_fetch_failure']} |")
    w(f"| Analysed | {p['A']['analysed']} | {p['B']['analysed']} |")
    w(f"| Unreadable for the analyzer (rejected / not a workflow) | {p['A']['rejected_by_analyzer']} | "
      f"{p['B']['rejected_by_analyzer']} |")
    w(f"| Example-like path | {p['A']['example_like']} | {p['B']['example_like']} |")
    w("")
    c = p["C"]
    w(f"Population C (both sides in the same repository): {c['repos']} repositories "
      f"({c['from_a_and_b']} found in both A and B; per-repository searches: "
      f"{c['per_repo_searches']}, with a trust-candidate file: {c['per_repo_searches_with_trust_file']}); "
      f"scanned: {c['scanned']}; example-like: {c['example_like']}.")
    w("")
    w("## 3. Tables")
    w("")
    w("Every proportion: count / n, with a 95% Wilson score interval. \"all\" = every unique file "
      "(or policy / repository); \"non-example\" = without example-like paths (a path containing "
      "example, sample, demo, test, fixture, docs, tutorial or template). A file can hold several "
      "policies; policies of one file are not independent.")
    for t in agg["tables"]:
        w("")
        w(f"### {_md(t['title'])}")
        w("")
        w(f"Unit: {_md(t['unit'])}.")
        w("")
        w("| Category | all: count / n | all: % (95% CI) | non-example: count / n | non-example: % (95% CI) |")
        w("|---|---|---|---|---|")
        nonr = {r["category"]: r for r in t["subsets"]["non_example"]}
        for r in t["subsets"]["all"]:
            q = nonr[r["category"]]
            w(f"| {_md(r['category'])} | {r['count']} / {r['n']} | {_ci(r)} | {q['count']} / {q['n']} | {_ci(q)} |")
        if t["title"] in TABLE_NOTES:
            w("")
            w(TABLE_NOTES[t["title"]])
        files[_csv_name(t["title"])] = _table_csv(t)
    w("")
    w("## 4. checkov CKV_AWS_393 vs PipeGuard (Terraform files of population B)")
    w("")
    cf = agg["checkov"]
    if not cf["ran"]:
        w("checkov was not run.")
    else:
        w("Rows: PipeGuard (widest class of the file); columns: checkov CKV_AWS_393 (\"no result\" = "
          "checkov reported no CKV_AWS_393 result for the file, i.e. no resource it checks). One verdict "
          "per file: FAILED if any checked resource failed. Neither tool is ground truth; the cells "
          "where they differ are read by hand in DECISIONS D14.")
        w("")
        w("| PipeGuard \\ checkov | " + " | ".join(cf["cols"]) + " |")
        w("|---|" + "---|" * len(cf["cols"]))
        for row in cf["rows"]:
            w(f"| {_md(row)} | " + " | ".join(str(cf["cells"][f"{row}|{col}"]) for col in cf["cols"]) + " |")
        w("")
        w(f"- PipeGuard CRITICAL or HIGH (MISSING, ANY_REPO, ORG_WILDCARD) and checkov PASSED: "
          f"**{cf['pg_critical_high_checkov_passed']}** of {cf['files']} Terraform files.")
        w(f"- checkov FAILED and PipeGuard EXACT: **{cf['checkov_failed_pg_exact']}**.")
        files["checkov_confusion.csv"] = _confusion_csv(cf)
    w("")
    w("## 5. Manual audit")
    w("")
    a = agg.get("audit")
    if not a:
        w("Not done.")
    else:
        w(f"Agreement between the hand-assigned label and PipeGuard: **{a['agree']} / {a['total']}** "
          f"(trust files {a['B']['agree']} / {a['B']['total']}, workflow files "
          f"{a['A']['agree']} / {a['A']['total']}). Seeded, stratified sample; the table with the "
          "reasons stays in results/raw/. The sampler forces at least one file per stratum, so the "
          "sample can be larger than 30 + 20. Every disagreement is explained in DECISIONS D14.")
    w("")
    w("## 6. Limitations")
    w("")
    for item in LIMITATIONS:
        w(f"- {item}")
    w("")
    w("## 7. Ethics statement")
    w("")
    for item in ETHICS:
        w(f"- {item}")
    files["study_summary.md"] = "\n".join(lines) + "\n"
    files["population.csv"] = _population_csv(agg)
    return files


def _ci(row):
    if row.get("low") is None:
        return "-"
    return f"{_pct(row['count'] / row['n'])} ({_pct(row['low'])}-{_pct(row['high'])})"


def _csv_name(title):
    code = title.split(".")[0].strip().lower()
    return f"table_{re.sub(r'[^a-z0-9]+', '_', code)}.csv"


def _write_csv(rows, header):
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(header)
    for row in rows:
        writer.writerow([_csv_cell(v) for v in row])
    return buf.getvalue()


def _table_csv(t):
    rows = []
    for subset, rs in t["subsets"].items():
        for r in rs:
            rows.append([t["title"], t["unit"], subset, r["category"], r["count"], r["n"],
                         None if r["low"] is None else round(r["count"] / r["n"], 4),
                         None if r["low"] is None else round(r["low"], 4),
                         None if r["high"] is None else round(r["high"], 4)])
    return _write_csv(rows, ["table", "unit", "subset", "category", "count", "n", "proportion",
                             "ci95_low", "ci95_high"])


def _confusion_csv(cf):
    return _write_csv([[r, c, cf["cells"][f"{r}|{c}"]] for r in cf["rows"] for c in cf["cols"]],
                      ["pipeguard", "checkov_CKV_AWS_393", "files"])


def _population_csv(agg):
    rows = []
    for pop in ("A", "B", "C"):
        for k, v in agg["population"][pop].items():
            rows.append([pop, k, v])
    for q in agg["queries"]:
        rows.append([q["population"], f"slice {q['slice']} total_count", q["total_count"]])
        rows.append([q["population"], f"slice {q['slice']} retrieved", q["retrieved"]])
    return _write_csv(rows, ["population", "measure", "value"])


LIMITATIONS = [
    "Sampling bias: GitHub code search returns at most 1,000 results per query and ranks them by "
    "its own relevance; only the first pages of each size slice were read, so the sample is not a "
    "random sample of all matching files. Size slices spread it over file sizes, not over owners, "
    "ages or popularity.",
    "Code search indexes only the default branch, files under 384 KB, repositories with activity "
    "in the last year, not archived repositories, and forks only in special cases (GitHub docs).",
    "total_count values are GitHub's figures; measured on 2026-11-27, slice counts do not add up "
    "exactly to the unsliced total.",
    "Example-like paths are tagged by a word list (substring match); the tag is coarse in both "
    "directions (a real workflow named test.yml is tagged; an example in a plain folder is not).",
    "A file found is not proven deployed: it may be an example, a template, a module never "
    "applied, or an old version. Nothing was checked against AWS.",
    "Custom sub templates (repository or organisation level) are not visible in files; expected "
    "sub values use GitHub's default template (D5).",
    "CloudFormation, CDK, Pulumi and policies created in the AWS console are not read; a policy "
    "built by such a tool is not counted.",
    "Terraform is read file by file in population B (a role in another file of the same folder is "
    "not seen there); population C lists the folder and reads its other .tf files.",
    "Population C is small and comes from a per-repository search of a seeded sample of A "
    "repositories; it is not representative of all repositories that deploy to AWS.",
    "Secret-like files are not stored and therefore not analysed (counted in section 2).",
    "Since DECISIONS D15 (P16), temporary session credentials passed from an earlier "
    "configure-aws-credentials step of the same job (step outputs, the AWS_* variables it exports, "
    "role-chaining) are CHAINED_SESSION, not long-lived keys; only the exact references listed in "
    "D15 are recognised, anything else still counts as keys. Since D15 (P15), a wildcard only in an "
    "immutable ID part with literal names is classified like the value without the IDs (table B9).",
    "A7 counts a role step in a job that a pull_request event can run, also when an if: condition "
    "may skip it on pull requests (not separated here; D14).",
]

ETHICS = [
    "Read only: GitHub REST API GET requests with a fine-grained, read-only token; no clone, no "
    "code from a scanned repository was run, no AWS API was called, no role was assumed, no "
    "credential found was used.",
    "Content that looked like a secret (AWS key pattern, private key header, GitHub token) was not "
    "stored; only a counter was kept.",
    "Only aggregate counts are published. Repository lists, fetched files and per-repository "
    "findings stay in results/raw/ (git-ignored, never committed); a test checks the committed "
    "files for repository names from the raw data and for AWS account IDs.",
    "No repository owner was contacted. Whether to disclose anything privately is the student's "
    "decision (DECISIONS D14, Pending).",
]


def write_report(raw=RAW, out=RESULTS, log=print):
    agg = _load_json(raw / "aggregate.json")
    if not agg:
        raise SystemExit("run analyze first (results/raw/aggregate.json missing)")
    files = report_files(agg)
    for name, text in files.items():
        (out / name).write_text(text, encoding="utf-8", newline="\n")
    log(f"[study] wrote {len(files)} file(s) to results/: " + ", ".join(sorted(files)))
    return files


# ------------------------------------------------------------------------------------ CLI
def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m pipeguard study")
    sub = parser.add_subparsers(dest="step", required=True)
    col = sub.add_parser("collect", help="GitHub code search + single-file GETs into results/raw/")
    col.add_argument("--max-requests", type=int, default=DEFAULT_MAX_REQUESTS)
    col.add_argument("--per-repo-max", type=int, default=DEFAULT_PER_REPO_MAX)
    col.add_argument("--dry-run", action="store_true", help="print the queries; no network")
    ck = sub.add_parser("checkov", help="offline CKV_AWS_393 on population B's Terraform files")
    ck.add_argument("--scratch", required=True, help="a folder OUTSIDE the repository")
    sub.add_parser("audit-sample", help="draw the manual-audit sample (offline)")
    sub.add_parser("analyze", help="run the analyzers on the cache (offline)")
    sub.add_parser("report", help="write results/study_summary.md and CSVs (offline)")
    args = parser.parse_args(argv)
    if args.step == "collect":
        print(f"[study] request cap for this run: {args.max_requests}; per-repo searches at most "
              f"{args.per_repo_max}; code search paced to one request per {SEARCH_INTERVAL} s")
        for q in build_queries():
            print(f"[study] query {q['population']}: {q['q']}")
        if args.dry_run:
            return 0
        token = config.load_github_token()
        client = Client(token, max_requests=args.max_requests)
        manifest = collect(client, Cache(RAW / "cache"), per_repo_max=args.per_repo_max)
        return 0 if manifest["complete"] else 4
    if args.step == "checkov":
        run_checkov(scratch=args.scratch)
        return 0
    if args.step == "audit-sample":
        audit_sample()
        return 0
    if args.step == "analyze":
        analyze()
        return 0
    write_report()
    return 0
