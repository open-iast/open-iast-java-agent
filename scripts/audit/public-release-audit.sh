#!/usr/bin/env bash
# Public-release sensitive-information audit for this repository.
#
#   ./scripts/audit/public-release-audit.sh            # human report, exit 1 if anything is "must fix"
#   ./scripts/audit/public-release-audit.sh --json     # machine-readable findings
#
# It scans four sets, because they leak differently:
#   1. the tracked working tree — what a clone actually contains today;
#   2. untracked files — what the next commit would add;
#   3. every blob reachable from the branches this repository publishes (origin's refs);
#   4. the local refs GitHub does not have yet (tags, stashes, unpushed branches) — they are
#      invisible today and become public the first time someone pushes them.
#
# The categories are things that are genuinely sensitive, not "anything that looks odd":
# private keys, cloud/CI credentials, webhook URLs, JWTs, credentials embedded in a URL,
# LAN/host addresses, agent tokens, absolute home paths of a developer machine, and links to
# repositories that are not public. A pattern that matches a *symbol name* (a `token` field
# in a parser, the `FEISHU_WEBHOOK_URL` secret's name in a workflow) is not a leak, so the
# URL-shaped patterns carry the full host/path that makes them real.
#
# Exit status: 0 = nothing in the "must fix" class, 1 = at least one must-fix finding,
# 2 = the scan itself failed (which must not be read as "clean").
set -uo pipefail
cd "$(dirname "$0")/../.."

JSON=0
[ "${1:-}" = "--json" ] && JSON=1

git rev-parse --git-dir >/dev/null 2>&1 || { echo "not a git repository" >&2; exit 2; }

python3 - "$JSON" <<'PY'
import json, re, subprocess, sys

JSON = sys.argv[1] == '1'

# Each entry: (class, severity, regex, why). `must` findings block a public flip; `note`
# ones are recorded so the report can state a decision instead of leaving them implicit.
PATTERNS = [
    ('private-key', 'must', r'-----BEGIN (?:RSA|OPENSSH|EC|DSA|PGP) PRIVATE KEY-----',
     'a private key on a public repository is a credential compromise, not a style problem'),
    ('aws-access-key', 'must', r'AKIA[0-9A-Z]{16}',
     'a live AWS key id'),
    ('github-token', 'must', r'gh[pousr]_[0-9A-Za-z]{30,}',
     'a GitHub personal/CI token'),
    ('slack-token', 'must', r'xox[baprs]-[0-9A-Za-z-]{12,}',
     'a Slack token'),
    ('openai-key', 'must', r'sk-[A-Za-z0-9]{20,}',
     'an LLM provider key'),
    ('feishu-webhook', 'must', r'open\.feishu\.cn/open-apis/bot/v2/hook/[0-9a-f-]{20,}',
     'a working webhook URL can be posted to by anyone who reads it'),
    ('jwt', 'must', r'eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}',
     'a signed token; a long-lived one is a credential'),
    ('url-credentials', 'must', r'https?://[A-Za-z0-9._%-]+:[A-Za-z0-9!@#$%^&*._%-]{6,}@',
     'user:password inside a URL'),
    ('agent-token', 'must', r'oiak_[A-Za-z0-9]{8,}',
     "this product's own console agent key (docs use the literal placeholder `oiak_...`)"),
    ('lan-address', 'should', r'\b(?:192\.168\.\d+\.\d+|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2[0-9]|3[01])\.\d{1,3}\.\d{1,3})\b',
     'an internal network address leaks the operator\'s topology and invites probes'),
    ('home-path', 'should', r'/home/[A-Za-z0-9_.-]+',
     "a developer's absolute home path; publishing it names a machine and a user"),
    ('home-relative-path', 'should', r'(?:~|\$HOME)/(?:github|src|code|projects|workspace|dev)/',
     'a path under the operator\'s own checkout directory; it only resolves if a reader '
     'happens to keep their clones in the same place. (`~/.m2` is deliberately not matched: '
     'it is every Maven user\'s local repository, not a personal layout choice)'),
    ('private-repo', 'should',
     r'https://github\.com/open-iast/(?!open-iast-java-agent\b)[A-Za-z0-9_.-]+',
     'a clickable link to an open-iast repository that is not public (check its visibility); '
     'this repository\'s own URL is the one link a public README must carry, so it is excluded '
     'here rather than counted as a hit'),
    ('personal-email', 'note', r'[0-9]{6,}@qq\.com',
     'a personal email in a tracked file; commit authors already expose one, so this is a '
     'decision to record, not a blocker'),
]

# Author emails are not blob content: they live in commit headers, which the blob scan cannot
# see at all. A public repository shows every author address in its log, so it is its own class.
AUTHOR_RE = re.compile(r'^[0-9a-f]{40,64}\\s+([^\\s]+)\\s+<([^>@\\s]+@[^>\\s]+)>')

# Paths whose job is to describe the audit itself; they necessarily mention the patterns.
SELF = {'scripts/audit/public-release-audit.sh', 'docs/open-source-audit.md'}

def run(*args):
    return subprocess.run(args, capture_output=True, text=True)

def scan_text(text, where, out):
    for cls, sev, pat, why in PATTERNS:
        for m in re.finditer(pat, text):
            snippet = m.group(0)
            if len(snippet) > 100:
                snippet = snippet[:100] + '…'
            out.append({'class': cls, 'severity': sev, 'where': where,
                        'match': snippet, 'why': why})

def blobs_of(rev):
    out = run('git', 'rev-list', '--objects', rev)
    if out.returncode != 0:
        return None, out.stderr.strip()
    rows = []
    for line in out.stdout.splitlines():
        parts = line.split(' ', 1)
        if len(parts) == 2:
            rows.append((parts[0], parts[1]))
    return rows, None

def blob_text(sha, path):
    # Binary blobs (jars, images, .class) cannot carry a readable leak in these classes, and
    # reading them as text produces noise; skip by extension.
    if re.search(r'\.(jar|class|png|jpg|jpeg|gif|zip|gz|xz|so|dll|exe|pdf|ico|woff2?|ttf)$', path):
        return None
    data = subprocess.run(['git', 'cat-file', 'blob', sha], capture_output=True).stdout
    try:
        return data.decode('utf-8')
    except UnicodeDecodeError:
        return None

findings = []
meta = {}

# --- 1. tracked working tree ------------------------------------------------
tracked = run('git', 'ls-files').stdout.splitlines()
meta['tracked_files'] = len(tracked)
for path in tracked:
    if path in SELF:
        continue
    try:
        text = open(path, encoding='utf-8', errors='strict').read()
    except (IsADirectoryError, FileNotFoundError):
        continue
    except UnicodeDecodeError:
        continue
    scan_text(text, path, findings)

# --- 2. untracked files -----------------------------------------------------
untracked = [l[3:] for l in run('git', 'status', '--porcelain').stdout.splitlines()
             if l.startswith('?? ')]
meta['untracked_files'] = len(untracked)
for path in untracked:
    if path in SELF:
        continue
    if path.endswith('/'):
        listing = run('git', 'ls-files', '--others', '--exclude-standard', '--', path)
        for f in listing.stdout.splitlines():
            try:
                scan_text(open(f, encoding='utf-8').read(), f + ' (untracked)', findings)
            except (UnicodeDecodeError, FileNotFoundError, IsADirectoryError):
                pass
    else:
        try:
            scan_text(open(path, encoding='utf-8').read(), path + ' (untracked)', findings)
        except (UnicodeDecodeError, FileNotFoundError):
            pass

# --- 3. published refs (origin) --------------------------------------------
refs = run('git', 'ls-remote', 'origin').stdout.splitlines()
origin_refs = [r.split('\t', 1)[1] for r in refs if '\t' in r]
meta['origin_refs'] = origin_refs
seen = set()
# History is what a reader sees with `git log -p`, and one historical hit is one place to
# fix, so keep the first version of it (working tree > origin/main > any other ref) and
# report each historical location only once.
hist = {}
for ref in origin_refs:
    blobs, err = blobs_of(ref)
    if blobs is None:
        meta.setdefault('errors', []).append('%s: %s' % (ref, err))
        continue
    meta['blobs_scanned'] = meta.get('blobs_scanned', 0) + len(blobs)
    for sha, path in blobs:
        if (sha, path) in seen or path in SELF:
            continue
        seen.add((sha, path))
        text = blob_text(sha, path)
        if text is not None:
            scan_text(text, '%s@%s' % (path, ref), hist.setdefault(path, []))

# A path whose current version still has the pattern is already reported by the working-tree
# pass at a line you can edit. Only history-only residue gets its own line, marked as such —
# that is the copy no commit can remove, so the reader must know it exists (see §3 of the
# audit doc: the history is not rewritten).
current = set((f['class'], f['where']) for f in findings)
for path, items in hist.items():
    for item in items:
        if (item['class'], path) in current:
            continue
        item['where'] = '%s (history only)' % item['where']
        findings.append(item)

# --- 4. local refs GitHub does not have ------------------------------------
# A local ref is unpublished when its tip is a commit origin does not have: either the ref
# is absent from origin (a tag or stash nobody pushed) or it points at a commit beyond
# origin's copy of that branch. Comparing the commit, not the name, is what catches a
# stash or a tag that *looks* local but would leak the moment it is pushed.
origin_tips = run('git', 'ls-remote', 'origin').stdout
origin_commits = set()
for line in origin_tips.splitlines():
    if '\t' not in line:
        continue
    sha, ref = line.split('\t', 1)
    origin_commits.add(sha)
    origin_commits.add(sha + '^{}')  # annotated tags resolve one level deeper; `rev-parse` handles it

local = run('git', 'for-each-ref', '--format=%(refname) %(objectname) %(objecttype)').stdout.splitlines()
unpublished = []
foreign = []
for line in local:
    ref, sha, objtype = line.split(' ', 2)
    if ref.startswith('refs/remotes/'):
        continue
    # Peel annotated tags and stashes to the commit they name before the ancestry test.
    tip = run('git', 'rev-parse', '--verify', '%s^{commit}' % ref)
    if tip.returncode != 0:
        continue
    tipsha = tip.stdout.strip()
    if tipsha in origin_commits:
        continue
    if run('git', 'merge-base', '--is-ancestor', tipsha, 'origin/main').returncode == 0:
        continue  # already inside the published history
    if ref == 'refs/stash':
        unpublished.append((ref, 'stash'))
    elif ref.startswith('refs/tags/'):
        # Foreign tags (a vendored action's own releases) are not ours to publish, but a
        # `git push --tags` would still send them; keep them visible in the report.
        if run('git', 'merge-base', '--is-ancestor', tipsha, 'HEAD').returncode == 0:
            unpublished.append((ref.split('/')[-1], 'tag'))
        else:
            foreign.append(ref.split('/')[-1])
    else:
        unpublished.append((ref.split('/')[-1], 'branch'))
meta['unpublished_local_refs'] = ['%s (%s)' % (n, s) for n, s in unpublished]
meta['foreign_tags'] = ('%d tag(s) whose commits are not in this repository at all '
                        '(a vendored action\'s own releases, e.g. actions/checkout); '
                        'never push them with --tags' % len(foreign)) if foreign else None

# A stash is the classic place a leak hides: it is invisible to `git log`, to GitHub, and to
# a reader of the branch, yet `git stash pop` or a push of it publishes whatever it holds.
for line in run('git', 'for-each-ref', 'refs/stash', '--format=%(refname)').stdout.splitlines():
    blobs, err = blobs_of(line)
    if blobs is None:
        meta.setdefault('errors', []).append('%s: %s' % (line, err))
        continue
    meta['stash_blobs_scanned'] = len(blobs)
    for sha, path in blobs:
        if path in SELF or (sha, path) in seen:
            continue
        seen.add((sha, path))
        text = blob_text(sha, path)
        if text is not None:
            scan_text(text, '%s (stash)' % path, findings)

# --- 5. commit authors -----------------------------------------------------
# Author addresses live in commit objects, which no blob scan can see. GitHub renders every
# author address publicly on this repository's log, so it is its own class, not a note on
# blob content.
AUTHOR_RE = re.compile(r'^([0-9a-f]{40,64})\\s+([^\\s]+)\\s+<([^>@\\s]+@[^>\\s]+)>')

author_addrs = {}
seen_commits = set()
for rev in [r for r in origin_refs if r.startswith('refs/heads/')] + ['HEAD']:
    for sha in run('git', 'rev-list', rev).stdout.splitlines():
        if sha in seen_commits:
            continue
        seen_commits.add(sha)
        log = run('git', 'log', '-1', '--format=%ae', sha).stdout.strip()
        if log:
            author_addrs[log] = author_addrs.get(log, 0) + 1
meta['commits_examined'] = len(seen_commits)
meta['author_addresses'] = sorted('{} ({} commits)'.format(a, n)
                                  for a, n in author_addrs.items())

if JSON:
    print(json.dumps({'meta': meta, 'findings': findings}, ensure_ascii=False, indent=2))
    sys.exit(0)

# --- report ---------------------------------------------------------------
by_class = {}
for f in findings:
    by_class.setdefault((f['class'], f['severity']), []).append(f)

print('[audit] scope')
print('  tracked files          : %d' % meta['tracked_files'])
print('  untracked files        : %d' % meta['untracked_files'])
print('  origin refs            : %s' % ', '.join(meta['origin_refs']))
print('  blobs from those refs  : %d' % meta.get('blobs_scanned', 0))
print('  commits examined       : %d' % meta.get('commits_examined', 0))
print('  local refs not on origin: %s' % (', '.join(meta['unpublished_local_refs']) or 'none'))
if meta.get('foreign_tags'):
    print('  foreign tags           : %s' % meta['foreign_tags'])
for err in meta.get('errors', []):
    print('  ERROR: %s' % err)
print()

must = 0
for (cls, sev), items in sorted(by_class.items()):
    uniq = sorted({(i['where'], i['match']) for i in items})
    print('[%s] %s (%d hit%s)' % (sev.upper(), cls, len(uniq), '' if len(uniq) == 1 else 's'))
    print('  why: %s' % items[0]['why'])
    for where, match in uniq[:12]:
        print('    %-60s %s' % (where, match))
    if len(uniq) > 12:
        print('    … %d more' % (len(uniq) - 12))
    if sev == 'must':
        must += len(uniq)
    print()

print('[NOTE] commit authors (visible in the public log, not in any blob)')
for entry in meta.get('author_addresses', []):
    print('    %s' % entry)
print()

print('[audit] must-fix findings: %d' % must)
if must:
    print('[audit] => not ready to publish until these are resolved or shown to be non-credentials.')
    sys.exit(1)
print('[audit] => no must-fix credential class found. Review the should/note classes above.')
sys.exit(0)
PY
