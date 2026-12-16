#!/usr/bin/env python3
"""
validate_queries.py - check the SPL, CrowdStrike CQL and SentinelOne PowerQuery files.
None of those languages has an offline parser, so this does the parts that can be checked
without a live tenant:

  1. Every embedded regex compiles in a PCRE-compatible engine (the `regex` module), the
     same family of engine Splunk, LogScale and SentinelOne use. A regex that doesn't compile
     here would error or silently match nothing in the product.
  2. Quotes and brackets balance in every query (comments and strings excluded).

Behaviour of the shared patterns (do they match what they should?) is tested in
scripts/test_patterns.py. KQL is checked by scripts/validate_kql.js.

Run:  pip install regex                         (one time)
      python3 scripts/validate_queries.py
Exit 0 = all good.
"""
import sys, pathlib
try:
    import regex            # PCRE-compatible engine; Python's built-in re can't read these patterns
except ImportError:
    sys.exit("validate_queries.py needs the `regex` module:  pip install regex\n"
             "(If it's installed and you still see this, you may be running python with -I, "
             "which hides user site-packages. Run it without -I.)")
REPO = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parent.parent)
problems = 0
checked = 0

def check_regex(src, pat, flags=0):
    global problems, checked
    checked += 1
    try:
        regex.compile(pat, flags)
    except Exception as e:
        problems += 1
        print(f"BAD REGEX  {src}: {e}\n           {pat}")

# ---------------- SPL ----------------
# match(field, "pat")  |  regex field="pat"  |  rex [field=x] "pat"
def spl_strings(text):
    # Yield (kind, pattern) using a small scanner so escaped quotes (\") inside patterns are handled.
    import re as _re
    for m in _re.finditer(r'(match\([^,]+,\s*|regex\s+[\w\-]+\s*=\s*|rex\s+(?:field=[\w\-]+\s+)?)"', text):
        i = m.end(); buf = []
        while i < len(text):
            c = text[i]
            if c == '\\' and i + 1 < len(text):
                buf.append(text[i:i+2]); i += 2; continue
            if c == '"': break
            buf.append(c); i += 1
        raw = ''.join(buf)
        # SPL string escaping: \" -> ", \\ -> \  (the search language unescapes once before PCRE)
        pat = raw.replace('\\"', '"').replace('\\\\', '\\')
        yield m.group(1).split('(')[0].split()[0], pat

for f in sorted((REPO / 'queries/spl').glob('*.spl')):
    text = f.read_text(encoding='utf-8')
    for kind, pat in spl_strings(text):
        check_regex(f"{f.name} {kind}", pat)

# ---------------- CrowdStrike CQL: /pattern/flags ----------------
import re as _re
for f in sorted((REPO / 'queries/crowdstrike').glob('*.cql')):
    for ln, line in enumerate(f.read_text(encoding='utf-8').splitlines(), 1):
        if line.strip().startswith('//'): continue
        # field=/.../i  or  field!=/.../  or  #event_simpleName=/.../
        for m in _re.finditer(r'[=!]/((?:\\/|[^/])+)/([a-z]*)', line.split(' // ')[0]):
            pat = m.group(1).replace('\\/', '/')
            check_regex(f"{f.name}:{ln}", pat, regex.I if 'i' in m.group(2) else 0)

# ---------------- SentinelOne PowerQuery: matches '...' ----------------
for f in sorted((REPO / 'queries/sentinelone').glob('*.pq')):
    for ln, line in enumerate(f.read_text(encoding='utf-8').splitlines(), 1):
        if line.strip().startswith('//'): continue
        for m in _re.finditer(r"matches\s+'((?:\\'|[^'])*)'", line):
            # PowerQuery single-quoted strings unescape \\ -> \ before the regex engine sees them
            pat = m.group(1).replace('\\\\', '\\')
            check_regex(f"{f.name}:{ln}", pat)

# ---------------- Bracket / quote balance per query block ----------------
def balance(name, text, comment_prefixes):
    global problems, checked
    checked += 1
    stack, q, i = [], None, 0
    pairs = {')': '(', ']': '[', '}': '{'}
    lines = [l for l in text.splitlines() if not l.strip().startswith(comment_prefixes)]
    s = '\n'.join(lines)
    while i < len(s):
        c = s[i]
        if q:
            if c == '\\': i += 2; continue
            if c == q: q = None
        elif c in '"\'': q = c
        elif c == '`' and s[i:i+3] == '```':   # SPL inline comment block
            j = s.find('```', i + 3); i = (j + 3) if j >= 0 else len(s); continue
        elif c in '([{': stack.append(c)
        elif c in ')]}':
            if not stack or stack[-1] != pairs[c]:
                problems += 1; print(f"UNBALANCED {name}: unexpected {c!r} near: {s[max(0,i-40):i+10]!r}"); return
            stack.pop()
        i += 1
    if q or stack:
        problems += 1; print(f"UNBALANCED {name}: open {q or stack}")

for f in sorted((REPO / 'queries/spl').glob('*.spl')):
    t = f.read_text(encoding='utf-8')
    t = t.split('")`', 1)[-1]          # drop the `comment("...")` header macro
    balance(f.name, t, ())
for f in sorted((REPO / 'queries/crowdstrike').glob('*.cql')):
    balance(f.name, f.read_text(encoding='utf-8'), ('//',))
for f in sorted((REPO / 'queries/sentinelone').glob('*.pq')):
    balance(f.name, f.read_text(encoding='utf-8'), ('//',))

print(f"{checked} checks, {problems} problems")
sys.exit(1 if problems else 0)
