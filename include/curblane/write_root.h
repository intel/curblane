// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// A place a shell command may write to, as the host names it (CheckContext::tool_write_roots).
#pragma once

#include <string>

namespace curblane {

/// A directory the host lets a command write to, besides the working tree: an outputs folder, a scratchpad, a project
/// folder the host mounted writable. A write to a path under it is `write-local` where it would be `destructive`.
struct WriteRoot {
    /// Absolute: `/mnt/user-data/outputs` for the POSIX shells, `C:\work\scratch` for PowerShell and cmd. Compared after
    /// `.`, `..` and repeated separators are resolved (Windows paths also without regard to case), so a path that climbs
    /// out of the root is not under it. A relative path, "/" and a bare drive are ignored: a root cannot be the whole
    /// machine. A symbolic link inside a root that points out of it is not followed (the classifier reads text); the
    /// host's sandbox is what holds the line there. Inside a root, `.git` and an agent's own configuration stay as
    /// protected as anywhere else, and the policy's `protectedPaths` still apply.
    std::string path;
    /// Free text the host chooses, handed back in the verdict (`shell_write_kinds`) for the roots a command writes into:
    /// "outputs", "scratch", "project". The classifier does not read it. It lets a host treat places differently without
    /// a new field each time, for example ask nothing for a scratchpad whose content is thrown away.
    std::string kind;
};

}  // namespace curblane
