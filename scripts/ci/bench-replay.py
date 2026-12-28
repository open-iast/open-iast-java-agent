#!/usr/bin/env python3
"""Replay the taint bench's cases against a live instance and report what the engine does today.

Why this exists: `/cases.json`'s `status` (GAP / COVERED / INACCURACY) is a label baked into the
case source when the case was written (`addGap()` in MatrixCases.java, `.gap()` in cases/*.java).
It is what the engine did then, not now. `config/case-golden.json` is the driver's recorded
baseline instead. This script measures directly: it drives every case whose recorded status
matches a filter, reads the findings the request added, and writes one JSON line per case.

Two knobs matter and are easy to get wrong:

  * `S=` — drive-cases.py sends an extra `S=<payload>` parameter for every case, which adds a
    second source to every request and can make a lost flow look reported. `--no-s` drops it so
    the verdict reflects the shape under test. Default: send S (the driver's own behaviour).
  * the quiet window — an async family's finding lands after the response. `--wait` sets it.

Usage:
  ./bench-replay.py PORT [--findings FILE] [--out FILE] [--result FILE] [--status GAP]
                         [--expect REPORT|NO_REPORT] [--id ID[,ID...]] [--no-s] [--wait SECONDS]
  ./bench-replay.py 19292 --out /tmp/t3-replay.jsonl --status GAP --no-s
  ./bench-replay.py 19292 --id serde-part-clean,cf-loop-exit-before --no-s   # pin exact cases
  ./bench-replay.py 19292 --expect NO_REPORT --no-s --result /tmp/fp.json          # false positives
"""
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

AGENT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

PORT = None
FINDINGS = None
OUT = None
OUT_RESULT = None
STATUS = "GAP"
EXPECT = None
ONLY_IDS = None
ALL = False
SEND_S = True
WAIT = 0.2

args = sys.argv[1:]
i = 0
while i < len(args):
    a = args[i]
    if a == "--findings":
        i += 1
        FINDINGS = args[i]
    elif a == "--out":
        i += 1
        OUT = args[i]
    elif a == "--result":
        i += 1
        OUT_RESULT = args[i]
    elif a == "--status":
        i += 1
        STATUS = args[i]
    elif a == "--expect":
        i += 1
        EXPECT = args[i]
    elif a == "--id":
        i += 1
        ONLY_IDS = [s.strip() for s in args[i].split(",") if s.strip()]
    elif a == "--no-s":
        SEND_S = False
    elif a == "--all":
        ALL = True
    elif a == "--wait":
        i += 1
        WAIT = float(args[i])
    elif a.isdigit():
        PORT = int(a)
    else:
        print("unknown argument: %s" % a, file=sys.stderr)
        sys.exit(2)
    i += 1

if PORT is None:
    print("usage: bench-replay.py PORT [--findings FILE] [--out FILE] [--result FILE] "
          "[--status GAP] [--expect REPORT|NO_REPORT] [--id ID[,ID...]] [--no-s] [--wait SEC]",
          file=sys.stderr)
    sys.exit(2)
FINDINGS = FINDINGS or "target/newrun/findings.jsonl"
OUT = OUT or "/tmp/bench-replay-%s.jsonl" % STATUS
BASE = "http://127.0.0.1:%d" % PORT

_fd = open(FINDINGS, "rb")


def offset():
    return os.fstat(_fd.fileno()).st_size


def since(start):
    size = offset()
    if size <= start:
        return []
    _fd.seek(start)
    data = _fd.read(size - start)
    out = []
    for line in data.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except ValueError:
            pass
    return out


def fetch(url, headers=None, body=None, method="GET", timeout=25):
    req = urllib.request.Request(url, data=body, method=method)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        resp = urllib.request.urlopen(req, timeout=timeout)
        return resp.getcode()
    except urllib.error.HTTPError as e:
        return e.code
    except Exception:
        return 0  # connection refused: the JVM died, not a verdict


def case_url(case):
    payload = case.get("payload", "")
    params = []
    if case.get("extraQuery"):
        params.append(case["extraQuery"])
    if SEND_S:
        params.append("S=" + urllib.parse.quote(payload))
    params.append(case.get("paramName", "v") + "=" + urllib.parse.quote(payload))
    sep = "&" if "?" in case["path"] else "?"
    return BASE + case["path"] + sep + "&".join(params)


def matched(case, findings):
    rule = case.get("rule")
    sink = case.get("sink")
    return [f for f in findings
            if (not rule or f.get("ruleId") == rule)
            and (not sink or f.get("sinkKind", f.get("sink")) == sink)]


cases = json.loads(urllib.request.urlopen(BASE + "/cases.json", timeout=60).read().decode())
if ONLY_IDS is not None:
    known = {c["id"] for c in cases}
    missing = [x for x in ONLY_IDS if x not in known]
    if missing:
        print("unknown case id(s): %s" % ", ".join(missing), file=sys.stderr)
        sys.exit(2)
    targets = [c for c in cases if c["id"] in ONLY_IDS]
elif ALL:
    targets = cases
elif EXPECT is not None:
    targets = [c for c in cases if c.get("expect") == EXPECT]
else:
    targets = [c for c in cases if c["status"] == STATUS]
print("%d case(s) selected (%s, S=%s)"
      % (len(targets),
         "ids" if ONLY_IDS else ("all" if ALL else ("expect " + EXPECT if EXPECT else "status " + STATUS)),
         "sent" if SEND_S else "dropped"), file=sys.stderr)

with open(OUT, "w") as out:
    for n, case in enumerate(targets, 1):
        headers = {}
        for h in case.get("headers") or []:
            if ":" in h:
                name, value = h.split(":", 1)
                headers[name.strip()] = value.strip()
        payload = case.get("payload", "")
        if case.get("headerName"):
            headers[case["headerName"]] = payload
        if case.get("cookieName"):
            headers["Cookie"] = "%s=%s" % (case["cookieName"], payload)
        body = None
        if case.get("body"):
            body = case["body"].replace("${payload}", payload).encode("utf-8")
            headers["Content-Type"] = case.get("contentType", "text/plain")
        before = offset()
        http = fetch(case_url(case), headers, body, case.get("method", "GET"))
        time.sleep(WAIT)
        hits = matched(case, since(before))
        out.write(json.dumps(dict(
            id=case["id"], category=case["category"], rule=case["rule"], sink=case["sink"],
            expect=case["expect"], recorded=case["status"], http=http, findings=len(hits),
            actual="REPORT" if len(hits) >= case.get("minFindings", 1) else "NO_REPORT",
            sources=sorted({h.get("source") for h in hits if h.get("source")}),
        ), ensure_ascii=False) + "\n")
        if n % 40 == 0:
            print("  %d/%d" % (n, len(targets)), file=sys.stderr)

rows = [json.loads(line) for line in open(OUT)]
reported = [r for r in rows if r["actual"] == "REPORT"]
still = [r for r in rows if r["actual"] == "NO_REPORT"]
print("%d row(s) -> %s" % (len(rows), OUT))
print("REPORT %d / NO_REPORT %d" % (len(reported), len(still)))
for r in still:
    print("  still silent: %s  [%s]  http=%s" % (r["id"], r["category"], r["http"]))
# A finding on a case whose expect is NO_REPORT is a false positive: the flow under test is
# supposed to stay clean. Count them here so a quiet run cannot hide a noisy one.
fp = [r for r in rows if r["expect"] == "NO_REPORT" and r["actual"] == "REPORT"]
expected_report = [r for r in rows if r["expect"] == "REPORT"]
covered = [r for r in expected_report if r["actual"] == "REPORT"]
if expected_report:
    print("expect REPORT: %d/%d hit; false positives (expect NO_REPORT but reported): %d"
          % (len(covered), len(expected_report), len(fp)))
    for r in fp:
        print("  false positive: %s  [%s]  findings=%d  sources=%s"
              % (r["id"], r["category"], r["findings"], ",".join(r["sources"])))

if OUT_RESULT:
    head = subprocess.run(
        ["git", "-C", AGENT_ROOT, "rev-parse", "HEAD"],
        capture_output=True, text=True).stdout.strip()
    with open(OUT_RESULT, "w") as f:
        f.write(json.dumps(dict(
            measured_at=time.strftime("%Y-%m-%dT%H:%M:%S"),
            agent_head=head or None,
            port=PORT, selected=len(rows), send_s=SEND_S, wait=WAIT,
            report=len(reported), no_report=len(still),
            expected_report=len(expected_report), expected_report_hit=len(covered),
            false_positive=len(fp),
            silent=[r["id"] for r in still],
            false_positive_ids=[r["id"] for r in fp],
        ), ensure_ascii=False, indent=2) + "\n")
    print("readings -> %s" % OUT_RESULT)
