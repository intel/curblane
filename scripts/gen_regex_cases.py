# Writes tests/data/safe_regex_cases.inc for tests/test_safe_regex.cpp:  python scripts/gen_regex_cases.py tests/data/safe_regex_cases.inc
import re, json, random, sys

# Cases whose meaning is the same in Python's re and in SafeRegex: ASCII text, no lookaround, no backreferences.
cases = []
def add(pat, text, flags=''):
    f = 0
    if 'i' in flags: f |= re.I
    if 's' in flags: f |= re.S
    if 'm' in flags: f |= re.M
    spans = [(m.start(), m.end()) for m in re.finditer(pat, text, f) if m.end() > m.start()]
    # byte offsets: all text is ASCII here, so character offsets are byte offsets
    cases.append((pat, flags, text, spans))

fixed = [
 (r'\d+', 'a1 22 333'),
 (r'\d+?', 'a1 22 333'),
 (r'<.+>', '<a><b> x <c>'),
 (r'<.+?>', '<a><b> x <c>'),
 (r'a|ab', 'ab abab'),
 (r'ab|a', 'ab abab'),
 (r'(?:a|ab)(?:c|bcd)', 'abcd'),
 (r'\bcat\b', 'cat concat cat. cat_ cat1 (cat)'),
 (r'\Bcat', 'cat concat cat. xcat'),
 (r'\b\d{3}-\d{2}-\d{4}\b', 'ssn 123-45-6789 and 1123-45-6789 and 123-45-67890'),
 (r'[A-Z]{2}\d{6}', 'AB123456 xAB123456 AB1234567 ab123456'),
 (r'\b[A-Z]{2}\d{6}\b', 'AB123456 xAB123456 AB1234567 ab123456'),
 (r'a*', 'baaac'),
 (r'a+?b', 'aaab aab ab b'),
 (r'(a+)+b', 'aaaaaaaaaaaaac aab'),
 (r'(x+x+)+y', 'xxxxxxxxxxxxz xxy'),
 (r'(?:\d{1,3}\.){3}\d{1,3}', 'ip 10.0.0.1 and 192.168.100.200 and 1.2.3'),
 (r'[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}', 'mail bob.smith+x@example.co.uk, or a@b.c and x@y.io.'),
 (r'\w+@\w+\.\w+', 'a@b.cc and c@d.ee'),
 (r'(?:GB|DE|FR)\d{2}[A-Z0-9]{10,30}', 'GB29NWBK60161331926819 and DE89370400440532013000 FR'),
 (r'\$\d+(?:\.\d{2})?', 'cost $5 or $12.50 or $7.5 or $'),
 (r'[^\s,;]+', 'a,b; c  d'),
 (r'x{2,3}', 'x xx xxx xxxx xxxxx'),
 (r'x{2,3}?', 'x xx xxx xxxx xxxxx'),
 (r'x{3}', 'xxxxxxx'),
 (r'(?:ab)*c', 'ababc abc c ab'),
 (r'(?:ab)*?c', 'ababc abc c ab'),
 (r'.*', 'one\ntwo'),
 (r'.+', 'one\ntwo'),
 (r'^\d+$', '123'),
 (r'^\d+$', '123\n456'),
 (r'a.c', 'abc a\nc'),
 (r'[\d-]+', '12-34 56'),
 (r'[a-c\d]+', 'abc123xyz'),
 (r'\S+@\S+', 'x a@b c'),
 (r'(foo|foobar)baz', 'foobarbaz foobaz'),
 (r'(?:foo|foobar)', 'foobar'),
 (r'\s+', 'a  b\tc\nd'),
 (r'\.\.\.', 'wait... what.. ok...'),
 (r'\bEMP-\d{4,8}\b', 'EMP-1234 EMP-123 EMP-123456789 xEMP-1234 EMP-12345678.'),
 (r'(?:\+|00)\d{1,3}[ -]?\d{4,12}', 'call +45 12345678 or 0044 1234567890'),
 (r'(\d)\1', '11 12'),  # replaced below: backreference is not supported, kept out
]
fixed = [f for f in fixed if '\\1' not in f[0]]
for pat, text in fixed:
    add(pat, text)
    add(pat, text, 'i')
    add(pat, text, 's')
    add(pat, text, 'm')
    add(pat, text, 'ism')
# case-insensitive specifics
for pat, text in [(r'abc', 'ABC abc AbC'), (r'[a-f]+', 'ABCDEFG abcdefg'), (r'[^a]+', 'aAbBaA'), (r'\bgb\d+', 'GB123 gb456'),
                  (r'(?:Hello|WORLD)+', 'helloWorldHELLO')]:
    add(pat, text, 'i')

# random: small alphabet, random patterns from a grammar, to catch priority and span mistakes
random.seed(7)
atoms = ['a', 'b', 'c', '.', '[ab]', '[^a]', r'\d', r'\w', r'\b']
def gen(depth=0):
    r = random.random()
    if depth > 2 or r < 0.35:
        return random.choice(atoms)
    if r < 0.55:
        return gen(depth+1) + gen(depth+1)
    if r < 0.7:
        return '(?:' + gen(depth+1) + '|' + gen(depth+1) + ')'
    q = random.choice(['*', '+', '?', '{1,2}', '*?', '+?', '??', '{2}'])
    inner = gen(depth+1)
    if inner in (r'\b',):
        return inner
    return '(?:' + inner + ')' + q
seen = set()
while len(seen) < 150:
    p = gen()
    if p in seen: continue
    try:
        re.compile(p)
    except re.error:
        continue
    seen.add(p)
    alphabet = 'abc1 _.'
    for _ in range(2):
        t = ''.join(random.choice(alphabet) for _ in range(random.randint(0, 14)))
        for fl in ('', 'i'):
            add(p, t, fl)

def cpp_str(s):
    out = '"'
    for ch in s:
        if ch == '\\': out += '\\\\'
        elif ch == '"': out += '\\"'
        elif ch == '\n': out += '\\n'
        elif ch == '\t': out += '\\t'
        elif ch == '?': out += '\\?'   # no trigraphs: "??(" would be one
        else: out += ch
    return out + '"'

lines = []
for pat, fl, text, spans in cases:
    sp = ', '.join('{%d, %d}' % s for s in spans)
    lines.append('    {%s, %s, %s, {%s}},' % (cpp_str(pat), cpp_str(fl), cpp_str(text), sp))
open(sys.argv[1], 'w', encoding='utf-8').write('\n'.join(lines) + '\n')
print(len(cases), 'cases')
