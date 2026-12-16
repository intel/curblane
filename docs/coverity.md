# Coverity / static-analysis checklist

Exception-safety patterns Coverity (and clang-tidy's
`bugprone-exception-escape`) flag, and what to check for before committing.

## Before committing, check for

- **Possible move instead of copy.** Any place a `std::string`/`std::vector`/
  struct-with-containers/`std::function` is copied but the source isn't used
  again afterward — pass/capture/assign it with `std::move` instead. Fewer
  allocations, and one less place a static analyzer can claim an allocation
  exception escapes.
- **Exceptions that aren't handled.** For each function that can throw
  (anything calling `std::regex`, JSON `.get<>()`/`.at()`, `std::stoi`, etc.),
  trace its callers up to where the result is actually used and confirm
  there's a `try/catch` (or an explicit "this is allowed to propagate")
  somewhere on that path. Pay special attention to functions that are
  implicitly assumed not to throw — destructors, move constructors/
  assignment, `noexcept`-marked functions, `swap()` — since an exception
  escaping one of those calls `std::terminate()` instead of just failing.

## Closures / callables (`std::function`, lambdas passed around by value)

A lambda converted to `std::function`, stored in a container, or otherwise
copied/moved gets an implicit copy/move constructor for its closure type. If
that constructor can throw — because it copies a struct that owns
`std::vector`/`std::regex`/`std::string`/another `std::function` by value —
Coverity reports `UNCAUGHT_EXCEPT` (an allocation exception escaping an
implicitly-noexcept context), even though nothing ever actually goes wrong.

Before capturing something into a lambda that will be copied or moved:

- **Don't value-capture a struct that owns `std::vector`/`std::regex`/
  `std::string` members if the closure may be copied.** Build it once, wrap
  it in `std::make_shared<const T>(...)`, and capture the `shared_ptr`
  instead. `shared_ptr`'s copy/move constructors are `noexcept` — nothing to
  allocate.
- **Moving a `std::vector` (or a struct made only of vectors/scalars) is
  always fine** — `vector`'s move constructor never allocates. Capturing via
  `[member = std::move(member)]` doesn't need the `shared_ptr` treatment.
  If a linter still flags it, that's a false positive (it can't prove the
  move ctor is `noexcept` transitively through the STL headers) — suppress
  with `// NOLINT(bugprone-exception-escape)` and a one-line reason instead
  of restructuring working code.
- **A `std::function` member being captured into another closure should be
  captured with `std::move`, not by copy** — copying a non-empty
  `std::function` can allocate.
- **Trivial captures (`int`, `size_t`, `bool`, an enum-only struct) are never
  the problem** — no allocation, no exception path. Don't add `shared_ptr`
  or `NOLINT` there; it's noise.

## General

- Prefer `std::move` over a copy for a local that isn't used again
  afterward (a `std::string`/`std::vector` built up and then only assigned
  or pushed once). Cheap, and it removes an allocation a static analyzer
  would otherwise flag as a possible throw.
- Know which exceptions are already handled vs. which aren't. A `try/catch`
  around *invoking* a callback only covers exceptions thrown while it runs —
  it does nothing for exceptions thrown while *constructing, copying, or
  moving* the callback itself (e.g. at registration time). Those two are
  separate code paths and need separate reasoning.
- A caught exception should actually be handled (fail-open/fail-closed,
  logged, converted to an error return, etc.), not just swallowed silently
  unless there's a one-line comment saying why that's intentional.
