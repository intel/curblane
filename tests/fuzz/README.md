# libFuzzer targets

- `curblane-fuzz-shell` (`fuzz_shell.cpp`): the shell readers and the command classifier. The first byte of an input
  picks the dialect (bash, PowerShell, cmd), the rest is the line. Besides what AddressSanitizer and libFuzzer's limits
  catch (a crash, a read out of bounds, a hang, a blow-up), it checks that the verdict is the same twice and that a
  line a reader says it could not read is never approved.
- `curblane-fuzz-wrap` (`fuzz_wrap.cpp`): `GuardrailEngine::WrapUntrusted`. The first byte is the length of the source
  label, then the label, then the text. It checks that the output is the opening tag, one clean line of label, the body
  and the closing tag; that the body holds no wrapper tag (plain ASCII, any case, with `/` and white space); that the
  result is the same twice; and that wrapping our own output again changes nothing. Build and run it as above with
  `--target curblane-fuzz-wrap`; it needs no corpus, a few hand-written seeds with forged tags are enough.

Built with clang or clang-cl, the whole tree with AddressSanitizer. On Windows, with clang-cl from Visual Studio (from
a "x64 Native Tools" prompt; `RT` is clang's runtime directory, `...\VC\Tools\Llvm\x64\lib\clang\19\lib\windows`):

```
cmake -S . -B build-fuzz -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo -DCMAKE_C_COMPILER=clang-cl -DCMAKE_CXX_COMPILER=clang-cl ^
  "-DCMAKE_CXX_FLAGS=/EHsc -fsanitize=address,fuzzer-no-link" "-DCMAKE_C_FLAGS=-fsanitize=address,fuzzer-no-link" ^
  "-DCMAKE_EXE_LINKER_FLAGS=/LIBPATH:\"%RT%\" clang_rt.asan-x86_64.lib clang_rt.asan_cxx-x86_64.lib clang_rt.fuzzer_no_main-x86_64.lib" ^
  -DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded -DCURBLANE_BUILD_FUZZERS=ON -DCURBLANE_BUILD_TESTS=OFF ^
  -DCURBLANE_BUILD_SERVER=OFF -DCURBLANE_BUILD_SERVER_TESTS=OFF -DCURBLANE_BUILD_ADAPTER_TESTS=OFF ^
  -DCURBLANE_INSTALL=OFF
cmake --build build-fuzz --target curblane-fuzz-shell
```

With clang elsewhere: `-DCMAKE_CXX_COMPILER=clang++ -DCMAKE_CXX_FLAGS=-fsanitize=address,fuzzer-no-link
-DCURBLANE_BUILD_FUZZERS=ON` (the target adds `-fsanitize=fuzzer`).

Seed it with the labelled sets (and any of your own command lines, or the generated variants of
curblane-eval/shell/differential/), then run:

```
python tests/fuzz/make_corpus.py ../curblane-eval/shell/cases.jsonl ../curblane-eval/shell/fresh*.jsonl --out build-fuzz/corpus
cd build-fuzz
set ASAN_OPTIONS=detect_container_overflow=0
tests\fuzz\curblane-fuzz-shell.exe -fork=8 -max_total_time=1200 -timeout=10 -rss_limit_mb=4096 -max_len=8192 ^
  -dict=../tests/fuzz/shell.dict -artifact_prefix=artifacts/ new corpus
```

`detect_container_overflow=0` is what earlier AddressSanitizer runs with this toolchain needed; the run below used it.

## Results

2026-10-18, clang-cl 19, 8 processes for 20 minutes, seeded with the labelled sets, the generated variants (bash and
PowerShell) and 19,401 real agent commands (45,847 seeds): 1.24 million inputs, no crash, out-of-bounds read, hang,
memory blow-up or failed check.

2026-11-11, `curblane-fuzz-wrap`, clang-cl 19, one process for 4 minutes, six hand-written seeds: the first run failed
within seconds. A source label that starts with a trusted identity (`trusted_x`, and likewise `user_upload` or
`admin_console`) was written into the tag as it was, and the wrapper was then not recognised as our own, so wrapping it
again nested it. `WrapUntrusted` now writes such a label with an `untrusted-` prefix. After the fix: 3.26 million
inputs, no failed check.
