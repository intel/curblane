# C++ Patch Review Guidelines

Use this checklist when writing or reviewing a C++ patch. Inspect changed lines and the nearby ownership, call-site, and error-handling paths. Report actionable findings with a file and line, the concrete risk, and a suggested correction. Do not flag intentional behavior without checking its contract.

## Special member functions: Rule of Three, Five, and Zero

- For each new `struct` or `class`, identify whether it directly owns a resource or defines a destructor, copy constructor, copy assignment, move constructor, or move assignment.
- Prefer the Rule of Zero: use RAII members so compiler-generated special members have the intended behavior.
- If custom lifetime or copy behavior is required, check the Rule of Three (destructor, copy constructor, copy assignment) and the Rule of Five (also move constructor and move assignment). Implement correct ownership transfer or explicitly `= delete` operations that must not be supported. Check self-assignment and exception safety where applicable.
- Do not require all five functions merely because a type exists; verify that implicit generation or deletion matches the intended API.

## Copies and moves

- Inspect copies of owned strings, containers, and other expensive values, especially when storing a by-value parameter, returning an owned value, or transferring a temporary. Suggest `std::move` when the source will not be used again and moving preserves the contract.
- Check that the source is non-`const` and movable; moving a `const` object often still copies. Do not move a local in a return expression when it would prevent copy elision/NRVO. Do not move a value that must be read again.
- Treat lambdas separately: a value capture is normally `const` inside `operator()`, so `std::move(captured)` may copy. Check whether a `mutable` lambda and move init-capture are appropriate, whether the callback can run more than once, and whether changing capture ownership or callable copyability would break its consumer.
- Do not suggest a move where a copy is needed for shared ownership, a retained source value, or a stable public contract.

## Return values

- For every newly added or changed call with a non-`void` result, check the function's contract (`[[nodiscard]]`, status, error code, count, handle, optional, or result type). Trace whether the return value is actually read and whether failure or partial success is handled.
- Flag discarded results that can signal failure or require cleanup; checking a call only for its side effects is not sufficient when its result carries an error. Follow the existing propagation, retry, logging, or recovery pattern.
- If ignoring a result is intentional and safe, document the reason at the call site; do not add a meaningless read solely to silence a warning.

## Exceptions

- Trace calls that can throw through the new control flow, including allocation, parsing, filesystem operations, and callbacks. Check cleanup on early exits and throws using RAII.
- Ensure exceptions cannot escape thread entry points, callbacks crossing C or other non-throwing boundaries, destructors, or other `noexcept` functions. At such boundaries, catch relevant exceptions, retain diagnostic context, and perform the required recovery or failure propagation.
- Do not request blanket `try`/`catch` blocks around every throwing call: propagation is correct when an upstream owner handles the error. Never silently swallow an exception or allow error reporting itself to throw from a `noexcept` boundary.

## Large parameters passed by value

- Review new or changed by-value parameters for avoidable copies, including copies at call sites. For read-only large values, prefer `const T&`; for mutation without ownership transfer, prefer `T&`. Keep by-value for cheap types and for deliberate sink parameters that are moved into storage, when it fits the call patterns.
- Make detection sensitivity adjustable to the target platform and type: suggested **low** sensitivity flags types larger than 128 bytes, **medium** larger than 64 bytes, and **high** larger than 16 bytes (`sizeof(T)` where available). These are review triggers, not automatic rewrite rules: a small `std::vector` or `std::string` may own a large allocation, while an ABI-optimized type may be efficient by value.
- Before recommending a signature change, inspect ownership intent, move availability, call sites, and potential lifetime or API compatibility effects.

## Review output

For each finding, cite the changed location and relevant contract or caller, explain the failure mode or unnecessary copy, and propose the smallest correct fix. State when a check was inconclusive rather than claiming a defect without evidence.