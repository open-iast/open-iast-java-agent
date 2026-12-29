#!/usr/bin/env bash
# Which weaver-girl-api symbols does this product use, and does a given weaver-girl-api jar
# provide them? That is a data question, so it is answered here, once, from the jar itself —
# and the answer is checked in (`core/src/test/resources/base-api/`).
#
#   ./scripts/ci/base-api.sh legend  <weaver-girl-api.jar> > path/to/legend.txt
#   ./scripts/ci/base-api.sh check   <weaver-girl-api.jar>  # exit 1 and name the missing symbols
#
# The requirement itself is not a file: the gate test derives it from the product's sources at
# run time (as `check` does here), so it cannot go stale against the code it guards.
#
# Why this exists: the product compiles against weaver-girl-api as `provided`, and the two
# coordinates of that artifact are not the same API surface — every base release is a different
# jar. The v1.1.0 tag (2026-12-10) predates ThreadStacks, the propagation-observer seam, the
# caller resolver and inheritedScopeId; v1.2.0 (2026-12-28) carries all four.
# A base that lacks a symbol fails the build with a dozen raw "找不到符号" lines that never say
# which flavor of the base is missing what. This script names it, and the gate test
# `BaseApiGateTest` turns the same answer into a red test instead of a compile error.
#
# Granularity is class + member name, not signature: overloads are not told apart, and the
# urn for absent API (a renamed or reshaped method) still fails at compile time. Method bodies
# are not parsed, so a member reached without a dot after an imported simple name is invisible.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export BASE_API_ROOT="$ROOT"

python3 -B - "$@" <<'PY'
import hashlib, os, re, subprocess, sys, zipfile

ROOT = os.environ["BASE_API_ROOT"]
RES = os.path.join(ROOT, "core", "src", "test", "resources", "base-api")
PKG = "com.github.cc11001100.weavergirl"
USAGE = "usage: base-api.sh legend|required|check <weaver-girl-api.jar>\n"


def strip_non_code(text):
    """Drop comments and string/char literals: a base symbol named in javadoc or a message is
    not a dependency, and recording it would make the ledger lie in the safe direction."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
        elif c == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            out.append(" ")
        elif c == '"' or c == "'":
            quote = c
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == quote:
                    i += 1
                    break
                i += 1
            out.append(" ")
        else:
            out.append(c)
            i += 1
    return "".join(out)


def jar_classes(jar):
    with zipfile.ZipFile(jar) as z:
        return {n[:-6].replace("/", ".") for n in z.namelist()
                if n.endswith(".class") and not n.startswith("META-INF/")}


def javap_names(jar, cls):
    """Public member names of one class, as javap prints them."""
    out = subprocess.run(["javap", "-public", "-classpath", jar, cls],
                         capture_output=True, text=True).stdout
    names = set()
    for line in out.splitlines():
        m = re.match(r"^\s+(?:public|protected)?\s*(?:static|final|abstract|synchronized|native|default)?\s*"
                     r"(?:[\w$.<>\[\], ?]+ )?([A-Za-z_$][\w$]*)\s*[\(;]", line)
        if m and m.group(1) not in ("{", "}"):
            names.add(m.group(1))
    return names


def legend(jar):
    classes = jar_classes(jar)
    sha1 = hashlib.sha1(open(jar, "rb").read()).hexdigest()
    print("# weaver-girl-api ledger: class and member names, member granularity (see base-api.sh)")
    print("# artifact: %s" % os.path.basename(jar))
    print("# sha1: %s  size: %s" % (sha1, os.path.getsize(jar)))
    for c in sorted(classes):
        print("C %s" % c)
    for c in sorted(classes):
        for m in sorted(javap_names(jar, c)):
            print("M %s#%s" % (c, m))


def read(path):
    classes, members = set(), set()
    if not os.path.exists(path):
        return classes, members
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if line.startswith("C "):
            classes.add(line[2:])
        elif line.startswith("M "):
            c, m = line[2:].split("#", 1)
            members.add((c, m))
    return classes, members


def published_ledgers():
    """Every base release the product may legitimately be pointed at, oldest first.

    The product is built against the current release but a machine may still be pointing at an
    older one; both are real alternatives that `check` has to classify correctly ("this symbol
    exists in the newer base, so upgrade" is a different fix from "this symbol exists in no
    published base at all"). Adding a release adds a ledger here.
    """
    wanted = sorted((name for name in os.listdir(RES) if name.endswith("-published.txt")),
                    key=lambda name: [int(p) for p in re.findall(r"[0-9]+", name)])
    return [os.path.join(RES, name) for name in wanted]


def read_any_published():
    classes, members = set(), set()
    for path in published_ledgers():
        c, m = read(path)
        classes |= c
        members |= m
    return classes, members


def derive():
    """The class/member pairs the product's own sources name, as (classes, members).

    `Simple.name` after an import is a nested type when the ledger has `Outer$name`, else a
    member. A fully qualified reference is resolved against the longest prefix that is a known
    class, and a class no ledger knows (a genuinely new base API) is recorded whole so the
    check names it instead of silently skipping it.
    """
    pub_classes, _ = read_any_published()
    imports, code = {}, []
    for module in sorted(os.listdir(ROOT)):
        src = os.path.join(ROOT, module, "src", "main", "java")
        if not os.path.isdir(src):
            continue
        for dirpath, _, names in os.walk(src):
            for n in names:
                if n.endswith(".java"):
                    text = open(os.path.join(dirpath, n), encoding="utf-8").read()
                    code.append(strip_non_code(text))
                    for m in re.finditer(r"import\s+(%s\.[\w.]*)\s*;" % re.escape(PKG), text):
                        fq = m.group(1)
                        imports[fq.rsplit(".", 1)[1]] = fq
    classes = set(imports.values())
    members = set()

    def owns_class(prefix):
        if prefix in pub_classes:
            return True
        last = prefix.rfind(".")
        return last > 0 and ("%s$%s" % (prefix[:last], prefix[last + 1:])) in pub_classes

    def record(owner, name):
        if "%s$%s" % (owner, name) in pub_classes:
            classes.add("%s$%s" % (owner, name))
        else:
            members.add((owner, name))

    fq_chain = re.compile(r"%s\.[\w$.]+" % re.escape(PKG))
    for text in code:
        for simple, fq in imports.items():
            for m in re.finditer(r"(?<![\w.])%s\.([A-Za-z_$][\w$]*)" % re.escape(simple), text):
                record(fq, m.group(1))
        for m in fq_chain.finditer(text):
            parts = m.group(0).split(".")
            resolved = False
            for i in range(len(parts) - 1, 2, -1):
                prefix = ".".join(parts[:i])
                if owns_class(prefix):
                    if i < len(parts):
                        record(prefix, parts[i])
                    else:
                        classes.add(prefix)
                    resolved = True
                    break
            if not resolved:
                classes.add(m.group(0))
    return classes, members


def check(jar):
    need_classes, need_members = derive()
    pub_classes, pub_members = read_any_published()
    have = jar_classes(jar)
    by_jar = {}

    def members_of(cls):
        if cls not in by_jar:
            by_jar[cls] = javap_names(jar, cls)
        return by_jar[cls]

    def present_as_nested(owner, name):
        return "%s$%s" % (owner, name) in have

    missing = [("class", c) for c in sorted(need_classes) if c not in have]
    for c, m in sorted(need_members):
        if c not in have:
            continue                    # the class itself is already listed as missing
        # `Outer.Name` in source is a nested type or a member; only the jar can say which
        if m not in members_of(c) and not present_as_nested(c, m):
            missing.append(("member", "%s#%s" % (c, m)))
    total = len(need_classes) + len(need_members)
    if not missing:
        print("[base-api] OK: all %d symbols this product uses are present in %s"
              % (total, os.path.basename(jar)))
        return 0
    print("[base-api] FAIL: %d of %d symbols are absent from %s"
          % (len(missing), total, os.path.basename(jar)))
    for kind, sym in missing:
        print("  missing %-6s %s" % (kind, sym))
    foreign = []
    for kind, sym in missing:
        if kind == "class":
            in_tag = sym in pub_classes
        else:
            c, m = sym.split("#", 1)
            in_tag = (c, m) in pub_members or ("%s$%s" % (c, m)) in pub_classes
        if not in_tag:
            foreign.append(sym)
    if foreign:
        print("[base-api] %d of these never existed in any published base release:" % len(foreign))
        for sym in foreign:
            print("  source-only: %s" % sym)
        print("[base-api] => this product needs a newer weaver-girl than any ledger here records.")
    else:
        print("[base-api] => every missing symbol is in a published base; the jar in use is an older one.")
    return 1


cmd = sys.argv[1] if len(sys.argv) > 1 else ""
if cmd == "legend" and len(sys.argv) > 2:
    legend(sys.argv[2]); sys.exit(0)
elif cmd == "required":
    # The requirement alone, one `C <class>` / `M <class#member>` per line. The floor test reads
    # this to ask "which published base carries everything the sources use?" without a jar.
    need_classes, need_members = derive()
    for c in sorted(need_classes):
        print("C %s" % c)
    for c, m in sorted(need_members):
        print("M %s#%s" % (c, m))
    sys.exit(0)
elif cmd == "check" and len(sys.argv) > 2:
    sys.exit(check(sys.argv[2]))
else:
    sys.stderr.write(USAGE); sys.exit(2)
PY
