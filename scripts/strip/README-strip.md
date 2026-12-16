# Making a branch without some of the files

`scripts/make-stripped-branch.sh` makes a branch that is a base ref with the files in a manifest removed, in one commit
of its own. It exists for a project that wants curblane without a part of it, such as the PII code, and wants the files
gone from the source it reviews and builds. Nothing is pushed.

## Run it

```
scripts/make-stripped-branch.sh <manifest> <new-branch> [base-ref]
scripts/make-stripped-branch.sh scripts/strip/no-pii.txt release/no-pii main
```

The base ref defaults to `HEAD`. A tag works as well (`v0.2.0`). You end up on the new branch, with one commit on top of
the base that says which manifest and which base it came from.

It stops before it changes anything when:

- tracked files in the working tree are modified,
- the branch name is already taken,
- the base ref does not exist,
- the manifest lists nothing, or a line in it matches no file in the base.

The last one keeps a manifest from going stale without notice. If a file is renamed upstream, the script fails and the
manifest gets the new name.

## Check that it builds

The files are gone, so the build has to be told to leave the module out. For the PII manifest:

```
cmake -S . -B build-nopii -DCURBLANE_WITH_PII=OFF -DCMAKE_BUILD_TYPE=Release
cmake --build build-nopii --config Release
```

The base has to be one where the module can be switched off (`CURBLANE_WITH_PII`, with `pii_types.cpp` and
`pii_substitution.cpp` kept in the core). On an older base the build fails at configure or compile time, because the
sources are still listed.

## Push it

```
git push -u origin release/no-pii
```

Do not force-push over an older stripped branch and do not rebase it. For a newer base, delete the old branch and run
the script again:

```
git branch -D release/no-pii
scripts/make-stripped-branch.sh scripts/strip/no-pii.txt release/no-pii v0.3.0
```

## The manifest

One git pathspec per line. Blank lines and lines that start with `#` are ignored. `scripts/strip/no-pii.txt` removes the
PII detector, the `pii` check and their tests: 17 files. It keeps `pii_internal.h`, `entity_internal.h`, `entity_types.cpp`,
`entity_substitution.cpp` and `include/curblane/pii.h`, because the core uses them (`policy.cpp`, the public headers).
Some PII-only test sources and `src/models/entity_http.cpp` stay too; CMake does not compile them with
`-DCURBLANE_WITH_PII=OFF`, and the `embedding-contract` test passes the same switches on to its stand-in host.

To cut something else, add another manifest next to it and pass that one.
