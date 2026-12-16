# Performance

What each check costs, measured, and where the time goes. The short version: the PII detector, the credential scanner, the
action-layer checks and prompt-injection screening take **microseconds to a few milliseconds**. Injection screening
used to be the slow path (about 2 ms per KB); a literal prefilter made it about 60 times faster on ordinary text.
Nothing is quadratic or catastrophic on any input tried.

- [Summary](#summary)
- [Per rail, on a 250 KB text](#per-rail-on-a-250-kb-text)
- [Small calls and the server](#small-calls-and-the-server)
- [Substitution lists](#substitution-lists)
- [Where the time goes](#where-the-time-goes)
- [Robustness: adversarial inputs](#robustness-adversarial-inputs)
- [Direction](#direction)
- [Reproduce](#reproduce)

## Summary

| | Cost | Throughput |
|---|---|---|
| PII detection (`Find` / `Redact` / `Substitute`), the default types | 3-4 µs per KB | ~175 MB/s on prose, ~85 MB/s dense with PII |
| Credential scan (`exfil`) | microseconds per KB | linear; 250 KB in 0.5-7 ms |
| Action-layer checks (`tool-gate`, `destructive`, `restore`) | tens of µs per call | |
| Prompt-injection screening (`inbound`), ordinary text | ~40 µs per KB | ~25 MB/s |
| Engine, all default checks, 1 KB, one core | outbound 3.5 µs, tool call 8.5 µs, inbound 37 µs | |
| HTTP round trip (loopback, 1 KB) | outbound 0.19 ms, tool call 0.23 ms; inbound was 2.5 ms before the prefilter (p50) | 8 clients: ~9,400 req/s for outbound and tool call |

The HTTP round trip and concurrency figures were measured before the injection prefilter and have not been re-measured.
Text that contains the phrases the patterns start with still pays for the patterns that apply (see below).

## Per rail, on a 250 KB text

One `Check` on a text just under the engine's scan window (262,144 characters), one core. "Typical" is prose and prose
with PII; "worst" is the slowest of 16 shapes that include adversarial ones (a single repeated character, a secret's
prefix followed by a long run, a thousand `%41`, base64, hex, `12 34 56 ` repeated).

| Rail | Typical (MSVC / g++ 13, Linux) | Worst shape tried | Dominated by |
|---|---|---|---|
| `inbound` (untrusted) | 2 ms (MSVC; not re-measured on Linux) | 18 ms (`newline x N`, `content-flood`) | `prompt-injection` 1.3 ms |
| `tool_call` | 1.3-4 ms / 1-3 ms | 46 ms (`12 34 56 ` repeated) / 34 ms | `exfil` (PII + credential scan) |
| `outbound` | 0.8-4 ms / 0.5-3 ms | 46 ms (same shape) / 35 ms | `pii` |

The `12 34 56 ` shape is the PII detector's worst case: every group is a candidate for a national phone number that
needs a keyword, and checking for the keyword has a cost. It is linear (about 5 MB/s there) and not a concern, but it
is the next thing to tighten in `pii`.

## Small calls and the server

A typical call is a few hundred bytes to a few KB. Per `Check`, one core:

| 1 KB | MSVC | g++ 13 (Linux) |
|---|---|---|
| `inbound` | 37 µs (was 2,240) | 1,715 µs (not re-measured since the prefilter) |
| `tool_call` | 8.5 µs | 6.4 µs |
| `outbound` | 3.5 µs | 3.0 µs |
| building an engine (`RegisterDefaults`) | 0.2 ms | 0.7 ms |

Over HTTP (`curblane-server`, loopback, keep-alive, 1 KB bodies), median / p99: outbound 0.19 / 0.52 ms, tool call
0.23 / 0.61 ms, inbound 2.5 / 4.4 ms. The HTTP hop costs about 0.15 ms. With 8 concurrent clients: ~9,400 requests per
second for outbound and tool call, ~2,400 for inbound.

An engine is cheap to build (the regular expressions are compiled once per process), which is why the server caches one
per distinct policy and a per-session policy is affordable.

## Substitution lists

A list passed as `CheckContext::substitutions` is indexed into a `SubstitutionMap` on every call, so the call costs time
in proportion to the list. A `Session` (or a host that sets `CheckContext::substitution_map`) indexes it once and shares
it, and the map finds all its stand-ins in one pass over the text instead of scanning the text once per stand-in. A 2 KB
inbound text with 3 emails, and a `tool_call` with one stand-in, MSVC:

| entries | plain list: inbound | plain list: `tool_call` | `Session`: inbound | `Session`: `tool_call` |
|---|---|---|---|---|
| 0 | 120 µs | 4 µs | 38 µs | 5 µs |
| 100 | 180 µs | 50 µs | 38 µs | 6 µs |
| 1,000 | 0.8 ms | 0.7 ms | 0.13 ms | 6 µs |
| 5,000 | 4.3 ms | 3.6 ms | 0.13 ms | 6 µs |

(The `Session` rows also benefit from the session learning the text's 3 emails on the first call, so later calls find
them already known; the plain-list rows start from the same list every time. Read the table for the growth with the
list: flat with a `Session`, linear without.) Use a `Session`, or build the map once, for any
conversation with more than a few dozen stand-ins.

## Where the time goes

`prompt-injection` first canonicalises the text (entities, percent-encoding, homoglyphs, leetspeak, base64, ROT13, Morse,
camel-case splitting) into several *views*. It then runs its 70 patterns over the views with `std::regex_search`, but
only the patterns that can match: each pattern has a short lower-case literal it cannot match without (`ignore `,
`jailbreak`, `vergiss `, ...), one case-folded copy of the views is searched for those literals, and a pattern whose
literals are absent is skipped. A benign text therefore costs the canonicalisation plus a few dozen substring searches;
a regular expression runs only on text that contains its opening words. Before the prefilter every pattern scanned every
view end to end (about 30 ns per byte per pattern), which is where the 2 ms per KB came from.

Where it still costs: text that is full of the opening words (`ignore ` repeated for 250 KB: 13 ms) runs the patterns
those words belong to. The PII detector and the credential scanner are single-pass scanners with no regular
expressions at all.

The prefilter changes no verdict. It was checked against the unfiltered engine (build with
`-DCURBLANE_NO_INJECTION_PREFILTER`) on 60,416 texts (the promptfoo tool-result corpus, the unit-test strings, and 60,000
random sentences made of the patterns' own vocabulary, a third in upper case): identical results, 1.4 s against 14.5 s. A
unit test holds one exemplar per pattern, in plain and upper case. When you add a pattern, add its literal to
`kInjectionLiterals` (same position); the arrays must agree in size.

## Robustness: adversarial inputs

The benchmark's adversarial shapes all stay linear. Reviewing the checks on Linux also found a **crash**, now fixed: the
credential patterns ended in open-ended repeats (`\S{6,}`, `{20,}`, `{36,}`), and libstdc++'s regex executor recurses once
per character, so a tool-call argument of about 30 KB (`API_KEY=` followed by a long run, or `sk-`, `ghp_`, `xoxb-`,
`Authorization: Bearer`) overflowed the 8 MB stack and killed the process. MSVC's executor did not show it. The
credential scan is now a linear scanner with constant stack, checked against the original patterns with a differential
fuzz (40,000 random strings) and by tests that feed it 2 MB runs.

The same crash was found a second time, in the shell-command classifier: its tables (`>>?\s*\S`, `^\s*(ls|cat)`,
shipped and in the documentation) have unbounded repeats and run on a command the model wrote, and a command of about
40 KB (a `>` followed by spaces) segfaulted g++ 13. An earlier version of this page said these patterns had survived every
input tried; they had only been tried on MSVC. A command longer than `argRules[].maxChars` (default 8,192, at most
16,384) is no longer given to the tables: it is treated as the most dangerous class (`destructive` sees a state-changing
command, `exfil` scans it as an egress), so padding cannot make a dangerous command look read-only.

What this means for the other `std::regex` checks (injection, refusal, and the `toolNameMatches`, `sourceMatches` and
`originMatches` patterns of a policy): the built-in ones use bounded repeats and were run on both platforms, under
AddressSanitizer and UBSan on Linux (the unit tests and 60,000 mutated inputs). A pattern of your own that can run on text
the model or a web page controls should have bounded repeats, or run only on short strings; test it with a long run of
each character on Linux. Names, sources and origins are short strings the host sets, so those are not a concern in
practice.

## Direction

Not done yet; ordered by value.

1. **Tighten the PII keyword check** for the `12 34 56` shape (no allocation per candidate).
3. **Injection screening on text full of trigger words.** Running a matching pattern on a window around the literal hit,
   rather than on the whole view, would bound the `ignore ` x N shape; a multi-pattern engine such as Hyperscan or
   Vectorscan is the other route and is no longer needed for ordinary text. Not planned.

## Reproduce

```bash
build/tests/Release/curblane-engine-bench      # the tables above: per rail, per shape, small calls, list scaling
build/tests/Release/curblane-pii-bench 2       # the PII detector alone, in MB/s
```

Numbers above: Windows 11, MSVC Release (`/O2`), and Ubuntu 24.04 on WSL2 with g++ 13 `-O2`, one core of a 20-thread
desktop CPU, 2026-10. Absolute values depend on the machine; the shapes and ratios do not.
