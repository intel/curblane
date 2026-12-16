# Vendored third-party sources

All vendored as single headers so the core library + server build with **no
network access**. Tests pull GoogleTest via `FetchContent` (one-time network, or
point `-DFETCHCONTENT_SOURCE_DIR_GOOGLETEST=` at a local checkout).

| Path | Component | Version | License | Used by |
|---|---|---|---|---|
| `nlohmann_json/nlohmann/json.hpp` (+ `json_fwd.hpp`) | [nlohmann/json](https://github.com/nlohmann/json) | 3.12.0 | MIT | `curblane` (public API), server, tests |
| `httplib/httplib.h` | [cpp-httplib](https://github.com/yhirose/cpp-httplib) | 0.58.0 | MIT | `curblane-server` only |

If the parent project already defines a `nlohmann_json::nlohmann_json` target,
the top-level `CMakeLists.txt` uses that instead of this vendored header.
