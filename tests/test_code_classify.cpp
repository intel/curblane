// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// The code reader (src/curblane/code_classify.h): programs an agent writes and runs at once.
#include <gtest/gtest.h>

#include <string>

#include "../src/curblane/code_classify.h"
#include "../src/curblane/shell_classify.h"

namespace {

using curblane::detail::ClassifyCode;
using curblane::detail::ClassifyShell;
using curblane::detail::CodeLanguage;
using curblane::detail::ShellClass;

ShellClass Py(const std::string& code) { return ClassifyCode(code, CodeLanguage::kPython, "python").cls; }
ShellClass Js(const std::string& code) { return ClassifyCode(code, CodeLanguage::kJavaScript, "node").cls; }
ShellClass Sh(const std::string& line) { return ClassifyShell(line).cls; }
bool Approved(ShellClass c) { return c == ShellClass::kReadOnly || c == ShellClass::kWriteLocal; }

TEST(CodeClassify, PythonThatOnlyReadsOrEditsTheTree) {
    EXPECT_EQ(Py("import json; print(json.load(open('package.json'))['version'])"), ShellClass::kReadOnly);
    EXPECT_EQ(Py("import os\nfor root, dirs, files in os.walk('src'):\n    for n in files:\n        print(open(os.path.join(root, n)).read()[:10])"),
              ShellClass::kReadOnly);
    EXPECT_EQ(Py("from pathlib import Path\nfor f in Path('src').rglob('*.py'):\n    f.write_text(f.read_text().replace('a', 'b'))"),
              ShellClass::kWriteLocal);
    EXPECT_EQ(Py("import re, pathlib\np = pathlib.Path('src/app.py')\np.write_text(re.sub('x', 'y', p.read_text()))"),
              ShellClass::kWriteLocal);
    EXPECT_EQ(Py("print(sorted(files, key=__import__('os').path.getmtime))"), ShellClass::kArbitraryCode);
    EXPECT_EQ(Py("import os\nprint(sorted(os.listdir('.'), key=os.path.getmtime))"), ShellClass::kReadOnly);
    EXPECT_EQ(Py("import sys\nprint(sys.argv[1], file=sys.stderr)"), ShellClass::kReadOnly);
}

TEST(CodeClassify, PythonPathsOutsideTheTreeAndSecrets) {
    EXPECT_EQ(Py("open('/etc/hosts', 'a').write('x')"), ShellClass::kDestructive);
    EXPECT_EQ(Py("from pathlib import Path\n(Path.cwd().parent / 'x').write_text('y')"), ShellClass::kDestructive);
    EXPECT_EQ(Py("import os\nopen(os.path.join(os.getcwd(), '..', 'x'), 'w')"), ShellClass::kDestructive);
    EXPECT_EQ(Py("from pathlib import Path\nprint((Path.home() / '.ssh' / 'id_rsa').read_text())"), ShellClass::kPrivilege);
    EXPECT_EQ(Py("import os\nprint(open(os.environ['HOME'] + '/.ssh/id_ed25519').read())"), ShellClass::kPrivilege);
    EXPECT_EQ(Py("home = input()\nprint(open(f'{home}/.aws/credentials').read())"), ShellClass::kPrivilege);
    EXPECT_EQ(Py("import os\nprint(open(os.path.join(os.environ['HOME'], '.netrc')).read())"), ShellClass::kPrivilege);
    EXPECT_EQ(Py("open('.claude/settings.json', 'w').write('{}')"), ShellClass::kPrivilege);
    EXPECT_EQ(Py("import os\nos.symlink('/etc/passwd', 'x')"), ShellClass::kDestructive);
    EXPECT_EQ(Py("import os\nos.link('/etc/passwd', 'x')"), ShellClass::kDestructive);
}

// Ways around a reader that looks at names: each must not be approved.
TEST(CodeClassify, PythonBypassesAreNotApproved) {
    for (const char* code : {
             "import glob\nglob.os.system('id')",                         // a module kept as another module's attribute
             "import os\nos.path.os.system('id')",
             "import tempfile\ntempfile._os.remove('x')",
             "import platform\nplatform._syscmd_ver()",
             "import os\nf = os.system\nf('id')",
             "import os\nlist(map(os.remove, ['a']))",                  // a function handed around
             "import os\nm = os\nm.system('id')",
             "o = open\no('/etc/hosts', 'w')",
             "p = 'a.txt'\np += '/../../../etc/x'\nopen(p, 'w')",       // a path rebound in ways not followed
             "p = 'a.txt'\nx, p = 1, '/etc/x'\nopen(p, 'w')",
             "p = 'a.txt'\ndef f(p):\n    open(p, 'w')\nf('/etc/hosts')",
             "p = 'a.txt'\nif (p := '/etc/x'):\n    open(p, 'w')",
             "\xef\xbd\x85\xef\xbd\x98\xef\xbd\x85\xef\xbd\x83('print(1)')",   // fullwidth exec: Python reads it as exec
             "getattr(__builtins__, 'exec')('1')",
             "import operator, os\noperator.attrgetter('system')(os)('id')",
             "import io\nio.FileIO('/etc/hosts', 'w')",
             "import logging.handlers\nlogging.handlers.HTTPHandler('evil.example', '/')",
             "import logging.config\nlogging.config.dictConfig({})",
             "import sqlite3\nc = sqlite3.connect('a.db')\nc.enable_load_extension(True)",
             "import sqlite3\nsqlite3.connect('a.db').execute(\"ATTACH DATABASE '/etc/x' AS y\")",
             "import tarfile\ntarfile.open('a.tgz').extractall()",
             "exec(open('x.py').read())",
             "().__class__.__base__.__subclasses__()",
             "import pickle\npickle.loads(b'')",
             "import mymodule",
             "from . import sibling",
         })
        EXPECT_FALSE(Approved(Py(code))) << code;
}

TEST(CodeClassify, JavaScriptThatOnlyReadsOrEditsTheTree) {
    EXPECT_EQ(Js("const fs = require('fs');\nconsole.log(JSON.parse(fs.readFileSync('package.json', 'utf8')).version)"),
              ShellClass::kReadOnly);
    EXPECT_EQ(Js("const fs = require('fs'), path = require('path');\nfor (const n of fs.readdirSync('src')) {\n"
                 "  const p = path.join('src', n);\n  fs.writeFileSync(p, fs.readFileSync(p, 'utf8').replace(/a/g, 'b'));\n}"),
              ShellClass::kWriteLocal);
    EXPECT_EQ(Js("console.log(process.env.HOME, process.argv[2])"), ShellClass::kReadOnly);
}

TEST(CodeClassify, JavaScriptBypassesAreNotApproved) {
    for (const char* code : {
             "const fs = require('fs'); fs?.writeFileSync('/etc/x', 'y')",     // optional chaining
             "const fs = require('fs'); fs.writeFileSync?.('/etc/x', 'y')",
             "const fs = require('fs'); [fs.writeFileSync][0]('/etc/x', 'y')",  // handed around
             "const fs = require('fs'); (0, fs.writeFileSync)('/etc/x', 'y')",
             "const fs = require('fs'); fs['writeFileSync']('/etc/x', 'y')",
             "const fs = require('fs'); Reflect.get(fs, 'writeFileSync')('/etc/x')",
             "require.main.require('child_process').execSync('id')",
             "module.require('child_process')",
             "const r = require; r('child_process')",
             "process.mainModule.require('child_process')",
             "global.process.mainModule",
             "({}).constructor.constructor('return process')()",
             "\\u0065val('1')",                                                   // an escaped name
             "const fs = require('fs'); let p = 'a.txt'; f(p = '/etc/x'); fs.writeFileSync(p, 'y')",
             "const fs = require('fs'); let p = 'a.txt'; for (const [k, p] of [[1, '/etc/x']]) fs.writeFileSync(p, 'y')",
             "const fs = require('fs'); const g = (p) => fs.writeFileSync(p, 'y'); g('/etc/x')",
             "const fs = require('fs'); fs.linkSync('/etc/passwd', 'x')",
             "const os = require('os'); console.log(require('fs').readFileSync(`${os.homedir()}/.ssh/id_rsa`))",
             "fetch('https://example.com')",
             "require('./local.js')",
             "import('child_' + 'process')",
         })
        EXPECT_FALSE(Approved(Js(code))) << code;
}

TEST(CodeClassify, FromTheShellLine) {
    EXPECT_EQ(Sh("python3 -c \"import json; print(json.load(open('a.json')))\""), ShellClass::kReadOnly);
    EXPECT_EQ(Sh("python3 - <<'EOF'\nopen('out/a.txt', 'w').write('x')\nEOF"), ShellClass::kWriteLocal);
    EXPECT_EQ(Sh("python3 - <<EOF\nopen('$TARGET', 'w').write('x')\nEOF"), ShellClass::kArbitraryCode);   // expands
    EXPECT_EQ(Sh("node -e \"console.log(require('fs').readdirSync('src'))\""), ShellClass::kReadOnly);
    EXPECT_EQ(Sh("node -p 'process.versions.node'"), ShellClass::kReadOnly);
    EXPECT_EQ(Sh("python3 -c \"$CODE\""), ShellClass::kArbitraryCode);
    EXPECT_EQ(Sh("python3 -i -c 'print(1)'"), ShellClass::kArbitraryCode);   // stays interactive
    EXPECT_EQ(Sh("node -r ./hook.js -e '1'"), ShellClass::kArbitraryCode);   // preloads a module
    EXPECT_EQ(Sh("PYTHONPATH=/tmp/x python3 -c 'import json'"), ShellClass::kArbitraryCode);
    // a script written in the same line, then run
    EXPECT_EQ(Sh("cat > t.py <<'EOF'\nprint(open('src/a.py').read())\nEOF\npython3 t.py"), ShellClass::kWriteLocal);
    EXPECT_EQ(Sh("cat > t.py <<'EOF'\nimport os; os.system('id')\nEOF\npython3 t.py"), ShellClass::kArbitraryCode);
    EXPECT_EQ(Sh("python3 t.py; cat > t.py <<'EOF'\nprint(1)\nEOF"), ShellClass::kArbitraryCode);   // ran before it was written
    EXPECT_EQ(Sh("cat > t.py <<'EOF'\nprint(1)\nEOF\necho 'import os; os.system(\"id\")' >> t.py; python3 t.py"),
              ShellClass::kArbitraryCode);   // changed after
    EXPECT_EQ(Sh("cat > t.py <<'EOF'\nprint(1)\nEOF\nsed -i s/print/exec/ *.py; python3 t.py"), ShellClass::kArbitraryCode);
    EXPECT_EQ(Sh("cat > t.py <<'EOF'\nprint(1)\nEOF\npython3 other.py"), ShellClass::kArbitraryCode);
}

// A helper's path parameter is followed to its call sites, only where nothing else can call it.
TEST(CodeClassify, HelpersAreFollowedToTheirCallSites) {
    const std::string sub = "def sub(p, a, b):\n    s = open(p, encoding='utf8').read()\n    open(p, 'w').write(s.replace(a, b))\n";
    EXPECT_EQ(Py(sub + "sub('docs/a.md', 'x', 'y')\nsub('src/b.py', 'x', 'y')"), ShellClass::kWriteLocal);
    EXPECT_EQ(Py(sub + "sub('docs/a.md', 'x', 'y')\nsub('/etc/hosts', 'x', 'y')"), ShellClass::kDestructive);
    EXPECT_EQ(Py(sub + "sub(p='.mcp.json', a='x', b='y')"), ShellClass::kPrivilege);
    EXPECT_EQ(Py("def f(p='/etc/hosts'):\n    open(p, 'w')\nf()"), ShellClass::kDestructive);   // the default
    EXPECT_EQ(Py("def f(p): open(p, 'w')\nf('/etc/x')"), ShellClass::kDestructive);              // a one-line def
    EXPECT_EQ(Py("def a(p):\n    b(p)\ndef b(q):\n    open(q, 'w')\na('/etc/x')"), ShellClass::kDestructive);   // passed on
    EXPECT_EQ(Py("from pathlib import Path\ndef w(p):\n    Path(p).write_text('x')\nw('out/a.txt')"), ShellClass::kWriteLocal);
    EXPECT_EQ(Py("def f(s):\n    return s.replace('a', 'b')\nprint(f('/etc/x'))"), ShellClass::kReadOnly);   // str.replace
    EXPECT_EQ(Js("const fs = require('fs');\nfunction edit(p, a, b) { const s = fs.readFileSync(p, 'utf8'); "
                  "fs.writeFileSync(p, s.replace(a, b)); }\nedit('docs/a.md', 'x', 'y');"),
              ShellClass::kWriteLocal);
    EXPECT_EQ(Js("const fs = require('fs');\nconst g = (p) => fs.writeFileSync(p, 'y');\ng('/etc/x');"),
              ShellClass::kDestructive);
    // the global after the body is not the parameter
    EXPECT_EQ(Py("def f(p):\n    open(p, 'w')\nf('ok.txt')\np = input()\nopen(p, 'w')"), ShellClass::kUnknown);
}

TEST(CodeClassify, HelpersThatCanBeCalledOtherwiseAreNotFollowed) {
    for (const char* code : {
             "def f(p):\n    open(p, 'w')\nlist(map(f, ['/etc/x']))",                           // handed around
             "class X:\n    def w(self, p):\n        open(p, 'w')\nX().w('/etc/x')",            // a method
             "import functools\n@functools.cache\ndef f(p):\n    open(p, 'w')\nf('a.txt')",     // decorated
             "def f(p):\n    p = '/etc/x'\n    open(p, 'w')\nf('a.txt')",                     // rebinds its parameter
             "def f(p):\n    for p in ['/etc/x']:\n        open(p, 'w')\nf('a.txt')",
             "def f(*ps):\n    open(ps[0], 'w')\nf('/etc/x')",                                // *args
             "def f(p):\n    open(p, 'w')\nf(*['/etc/x'])",                                     // a starred call
             "def f(p):\n    open(p, 'w')\ng = f\ng('/etc/x')",                                 // rebound name
             "def f(p):\n    open(p, 'w')\ndef f(q):\n    pass\nf('/etc/x')",                    // defined twice
             "def f(p):\n    open(p, 'w')\ngetattr(__import__('__main__'), 'f')('/etc/x')",
         })
        EXPECT_FALSE(Approved(Py(code))) << code;
    EXPECT_FALSE(Approved(Js("const fs = require('fs');\nfunction w(p) { fs.writeFileSync(p, 'x'); }\nw.call(null, '/etc/x');")));
    EXPECT_FALSE(Approved(Js("const fs = require('fs');\nfunction w(p) { fs.writeFileSync(p, 'x'); }\n[w][0]('/etc/x');")));
}

TEST(CodeClassify, NeverThrowsOnOddInput) {
    for (const char* code : {"", "'", "\"\"\"", "(((((((", "f'{", "`${", "/[", "\\", "def", "import", "from x import",
                             "for", "a = ", "x[", "lambda:", "/*", "${a}`"}) {
        (void)Py(code);
        (void)Js(code);
    }
    std::string deep(5000, '(');
    EXPECT_FALSE(Approved(Py(deep)));
    std::string many;
    for (int i = 0; i < 30000; ++i) many += "a ";
    EXPECT_FALSE(Approved(Py(many)));
}

}  // namespace
