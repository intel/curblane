// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
#include "safe_regex.h"

#include <algorithm>
#include <iterator>
#include <limits>
#include <memory>
#include <utility>

namespace curblane::detail {
namespace {

using Range = SafeRegex::Range;
using Inst = SafeRegex::Inst;
using Status = SafeRegex::Status;

constexpr std::uint32_t kMaxCodePoint = 0x10FFFF;
constexpr std::uint32_t kNotSingle = std::numeric_limits<std::uint32_t>::max();
constexpr int kMaxNesting = 100;

// UTF-8 to code points; a malformed byte becomes U+FFFD. Stops (and says so) after `limit` code points.
std::vector<std::uint32_t> Decode(const std::string& s, std::size_t limit, bool* too_long,
                                  std::vector<std::size_t>* offsets = nullptr) {
    std::vector<std::uint32_t> out;
    *too_long = false;
    if (offsets) offsets->clear();
    for (std::size_t i = 0; i < s.size();) {
        if (out.size() >= limit) {
            *too_long = true;
            return out;
        }
        if (offsets) offsets->push_back(i);
        const auto b = static_cast<unsigned char>(s[i]);
        std::uint32_t cp = 0xFFFD;
        std::size_t len = 1;
        const auto cont = [&](std::size_t k) {
            return i + k < s.size() && (static_cast<unsigned char>(s[i + k]) & 0xC0) == 0x80;
        };
        if (b < 0x80) {
            cp = b;
        } else if ((b & 0xE0) == 0xC0 && cont(1)) {
            cp = ((b & 0x1Fu) << 6) | (static_cast<unsigned char>(s[i + 1]) & 0x3Fu);
            len = cp >= 0x80 ? 2 : 1;
            if (len == 1) cp = 0xFFFD;
        } else if ((b & 0xF0) == 0xE0 && cont(1) && cont(2)) {
            cp = ((b & 0x0Fu) << 12) | ((static_cast<unsigned char>(s[i + 1]) & 0x3Fu) << 6) |
                 (static_cast<unsigned char>(s[i + 2]) & 0x3Fu);
            len = cp >= 0x800 ? 3 : 1;
            if (len == 1) cp = 0xFFFD;
        } else if ((b & 0xF8) == 0xF0 && cont(1) && cont(2) && cont(3)) {
            cp = ((b & 0x07u) << 18) | ((static_cast<unsigned char>(s[i + 1]) & 0x3Fu) << 12) |
                 ((static_cast<unsigned char>(s[i + 2]) & 0x3Fu) << 6) | (static_cast<unsigned char>(s[i + 3]) & 0x3Fu);
            len = cp >= 0x10000 && cp <= kMaxCodePoint ? 4 : 1;
            if (len == 1) cp = 0xFFFD;
        }
        out.push_back(cp);
        i += len;
    }
    if (offsets) offsets->push_back(s.size());
    return out;
}

std::vector<Range> Normalize(std::vector<Range> r) {
    std::sort(r.begin(), r.end(), [](const Range& a, const Range& b) { return a.lo < b.lo; });
    std::vector<Range> out;
    for (const auto& x : r) {
        if (!out.empty() && x.lo <= out.back().hi + 1) out.back().hi = std::max(out.back().hi, x.hi);
        else out.push_back(x);
    }
    return out;
}

std::vector<Range> Negate(const std::vector<Range>& r) {
    std::vector<Range> out;
    std::uint32_t next = 0;
    for (const auto& x : Normalize(r)) {
        if (x.lo > next) out.push_back({next, x.lo - 1});
        next = x.hi + 1;
    }
    if (next <= kMaxCodePoint) out.push_back({next, kMaxCodePoint});
    return out;
}

const std::vector<Range>& Digits() {
    static const std::vector<Range> r = {{'0', '9'}};
    return r;
}
const std::vector<Range>& Word() {
    static const std::vector<Range> r = {{'0', '9'}, {'A', 'Z'}, {'_', '_'}, {'a', 'z'}};
    return r;
}
const std::vector<Range>& Space() {   // ECMAScript WhiteSpace and LineTerminator
    static const std::vector<Range> r = Normalize({{0x09, 0x0D}, {0x20, 0x20}, {0xA0, 0xA0}, {0x1680, 0x1680},
                                                   {0x2000, 0x200A}, {0x2028, 0x2029}, {0x202F, 0x202F},
                                                   {0x205F, 0x205F}, {0x3000, 0x3000}, {0xFEFF, 0xFEFF}});
    return r;
}
const std::vector<Range>& Dot() {   // anything but a line terminator
    static const std::vector<Range> r = Negate({{0x0A, 0x0A}, {0x0D, 0x0D}, {0x2028, 0x2029}});
    return r;
}
const std::vector<Range>& DotAll() {
    static const std::vector<Range> r = {{0, kMaxCodePoint}};
    return r;
}

// `in` with the other case of every letter in it, for the scripts the header names.
std::vector<Range> FoldCase(const std::vector<Range>& in) {
    std::vector<Range> out = in;
    const auto pairs = [&](std::uint32_t lo, std::uint32_t hi, long delta) {
        for (const Range& r : in) {
            const std::uint32_t a = std::max(r.lo, lo), b = std::min(r.hi, hi);
            if (a <= b) out.push_back({static_cast<std::uint32_t>(static_cast<long>(a) + delta), static_cast<std::uint32_t>(static_cast<long>(b) + delta)});
        }
    };
    pairs('A', 'Z', 32);        pairs('a', 'z', -32);
    pairs(0xC0, 0xD6, 32);      pairs(0xD8, 0xDE, 32);      pairs(0xE0, 0xF6, -32);     pairs(0xF8, 0xFE, -32);
    pairs(0x391, 0x3A1, 32);    pairs(0x3A3, 0x3A9, 32);    pairs(0x3B1, 0x3C1, -32);   pairs(0x3C3, 0x3C9, -32);
    pairs(0x410, 0x42F, 32);    pairs(0x430, 0x44F, -32);   pairs(0x400, 0x40F, 80);    pairs(0x450, 0x45F, -80);
    // Latin Extended-A: an upper case letter is even and its lower case follows it
    for (const Range& r : in) {
        for (const auto& block : {std::pair<std::uint32_t, std::uint32_t>{0x100, 0x12F}, {0x132, 0x137}, {0x14A, 0x177}}) {
            const std::uint32_t a = std::max(r.lo, block.first), b = std::min(r.hi, block.second);
            for (std::uint32_t cp = a; a <= b && cp <= b; ++cp) out.push_back({cp ^ 1u, cp ^ 1u});
        }
    }
    return Normalize(std::move(out));
}

struct Node {
    enum Kind { kEmpty, kSet, kCat, kAlt, kRepeat, kBol, kEol, kWordB, kNotWordB } kind = kEmpty;
    std::vector<Range> set;
    std::vector<std::unique_ptr<Node>> kids;
    int min = 0, max = -1;   // kRepeat; max -1 = unbounded
    bool lazy = false;       // kRepeat: prefers fewer
};

std::unique_ptr<Node> MakeSet(std::vector<Range> r) {
    auto n = std::make_unique<Node>();
    n->kind = Node::kSet;
    n->set = Normalize(std::move(r));
    return n;
}

class Parser {
public:
    Parser(const std::vector<std::uint32_t>& p, const SafeRegex::Options& o) : p_(p), opt_(o) {}

    Status status = Status::kOk;
    std::string error;

    std::unique_ptr<Node> Parse() {
        auto n = Alternation();
        if (status == Status::kOk && !End()) Fail(Status::kInvalid, "an unmatched ')'");
        return status == Status::kOk ? std::move(n) : nullptr;
    }

private:
    const std::vector<std::uint32_t>& p_;
    SafeRegex::Options opt_;
    std::size_t i_ = 0;
    int depth_ = 0;

    bool End() const { return i_ >= p_.size(); }
    std::vector<Range> Letter(std::uint32_t c) const {
        std::vector<Range> r = {{c, c}};
        return opt_.ignore_case ? FoldCase(r) : std::move(r);
    }
    std::uint32_t Peek(std::size_t k = 0) const { return i_ + k < p_.size() ? p_[i_ + k] : 0; }
    bool Fail(Status s, const std::string& msg) {
        if (status == Status::kOk) {
            status = s;
            error = msg;
        }
        return false;
    }

    std::unique_ptr<Node> Alternation() {
        if (++depth_ > kMaxNesting) {
            Fail(Status::kTooLarge, "nested too deeply");
            return nullptr;
        }
        auto alt = std::make_unique<Node>();
        alt->kind = Node::kAlt;
        alt->kids.push_back(Concatenation());
        while (status == Status::kOk && !End() && Peek() == '|') {
            ++i_;
            alt->kids.push_back(Concatenation());
        }
        --depth_;
        if (status != Status::kOk) return nullptr;
        if (alt->kids.size() == 1) return std::move(alt->kids.front());
        return alt;
    }

    std::unique_ptr<Node> Concatenation() {
        auto cat = std::make_unique<Node>();
        cat->kind = Node::kCat;
        while (status == Status::kOk && !End() && Peek() != '|' && Peek() != ')') {
            auto r = Repetition();
            if (!r) break;
            cat->kids.push_back(std::move(r));
        }
        return cat;
    }

    // {n}, {n,}, {n,m} at i_; false (and i_ unchanged) when the brace is not a quantifier (then it is a literal).
    bool Braces(int* min, int* max) {
        std::size_t j = i_ + 1;
        const auto number = [&](long* v) {
            const std::size_t start = j;
            *v = 0;
            while (j < p_.size() && p_[j] >= '0' && p_[j] <= '9') {
                *v = std::min<long>(*v * 10 + (p_[j] - '0'), 1'000'000);
                ++j;
            }
            return j > start;
        };
        long lo = 0, hi = -1;
        if (!number(&lo)) return false;
        if (j < p_.size() && p_[j] == ',') {
            ++j;
            long v = 0;
            if (number(&v)) hi = v;
        } else {
            hi = lo;
        }
        if (j >= p_.size() || p_[j] != '}') return false;
        i_ = j + 1;
        *min = static_cast<int>(std::min<long>(lo, kMaxRepeatParse));
        *max = hi < 0 ? -1 : static_cast<int>(std::min<long>(hi, kMaxRepeatParse));
        if (lo > SafeRegex::kMaxRepeat || hi > SafeRegex::kMaxRepeat) Fail(Status::kTooLarge, "a repeat count above 1000");
        else if (hi >= 0 && hi < lo) Fail(Status::kInvalid, "a repeat range {n,m} with m < n");
        return true;
    }
    static constexpr long kMaxRepeatParse = 1'000'000;

    std::unique_ptr<Node> Repetition() {
        auto atom = Atom();
        if (!atom) return nullptr;
        if (End()) return atom;
        int min = 0, max = -1;
        const std::uint32_t c = Peek();
        if (c == '*') { min = 0; max = -1; ++i_; }
        else if (c == '+') { min = 1; max = -1; ++i_; }
        else if (c == '?') { min = 0; max = 1; ++i_; }
        else if (c == '{' && Braces(&min, &max)) { /* parsed */ }
        else return atom;
        if (status != Status::kOk) return nullptr;
        if (atom->kind == Node::kBol || atom->kind == Node::kEol || atom->kind == Node::kWordB ||
            atom->kind == Node::kNotWordB) {
            Fail(Status::kInvalid, "a quantifier on an anchor");
            return nullptr;
        }
        bool lazy = false;
        if (!End() && Peek() == '?') { ++i_; lazy = true; }   // lazy: the same yes/no answer, a shorter span
        if (!End() && (Peek() == '*' || Peek() == '+' || Peek() == '?' ||
                       (Peek() == '{' && Peek(1) >= '0' && Peek(1) <= '9'))) {
            Fail(Status::kInvalid, "a quantifier that follows a quantifier");
            return nullptr;
        }
        auto rep = std::make_unique<Node>();
        rep->kind = Node::kRepeat;
        rep->min = min;
        rep->max = max;
        rep->lazy = lazy;
        rep->kids.push_back(std::move(atom));
        return rep;
    }

    std::unique_ptr<Node> Atom() {
        const std::uint32_t c = Peek();
        ++i_;
        switch (c) {
            case '^': { auto n = std::make_unique<Node>(); n->kind = Node::kBol; return n; }
            case '$': { auto n = std::make_unique<Node>(); n->kind = Node::kEol; return n; }
            case '.': return MakeSet(opt_.dot_all ? DotAll() : Dot());
            case '(': {
                if (Peek() == '?') {
                    if (Peek(1) == ':') {
                        i_ += 2;
                    } else if (Peek(1) == '<' && Peek(2) != '=' && Peek(2) != '!') {
                        i_ += 2;   // a named group: skip the name
                        while (!End() && Peek() != '>') ++i_;
                        if (End()) { Fail(Status::kInvalid, "an unterminated group name"); return nullptr; }
                        ++i_;
                    } else {
                        Fail(Status::kUnsupported, "lookahead or lookbehind");
                        return nullptr;
                    }
                }
                auto inner = Alternation();
                if (status != Status::kOk) return nullptr;
                if (End() || Peek() != ')') { Fail(Status::kInvalid, "an unclosed group"); return nullptr; }
                ++i_;
                return inner;
            }
            case ')': Fail(Status::kInvalid, "an unmatched ')'"); return nullptr;
            case '*': case '+': case '?': Fail(Status::kInvalid, "a quantifier with nothing to repeat"); return nullptr;
            case '[': {
                std::vector<Range> set;
                if (!Class(&set)) return nullptr;
                return MakeSet(std::move(set));
            }
            case '\\': {
                std::vector<Range> set;
                std::uint32_t single = kNotSingle;
                if (!End() && (Peek() == 'b' || Peek() == 'B')) {
                    auto n = std::make_unique<Node>();
                    n->kind = Peek() == 'b' ? Node::kWordB : Node::kNotWordB;
                    ++i_;
                    return n;
                }
                if (!Escape(false, &set, &single)) return nullptr;
                if (single != kNotSingle) set = Letter(single);
                return MakeSet(std::move(set));
            }
            default:
                return MakeSet(Letter(c));   // a literal, including '{', '}', ']' (Annex B)
        }
    }

    // After a backslash. A class escape fills `set`; a single character sets `single`.
    bool Escape(bool in_class, std::vector<Range>* set, std::uint32_t* single) {
        if (End()) return Fail(Status::kInvalid, "a trailing backslash");
        const std::uint32_t c = Peek();
        ++i_;
        const auto hex = [&](int digits, std::uint32_t* out) {
            std::uint32_t v = 0;
            for (int k = 0; k < digits; ++k) {
                const std::uint32_t h = Peek();
                if (h >= '0' && h <= '9') v = v * 16 + (h - '0');
                else if (h >= 'a' && h <= 'f') v = v * 16 + (h - 'a' + 10);
                else if (h >= 'A' && h <= 'F') v = v * 16 + (h - 'A' + 10);
                else return false;
                ++i_;
            }
            *out = v;
            return true;
        };
        switch (c) {
            case 'd': *set = Digits(); return true;
            case 'D': *set = Negate(Digits()); return true;
            case 'w': *set = Word(); return true;
            case 'W': *set = Negate(Word()); return true;
            case 's': *set = Space(); return true;
            case 'S': *set = Negate(Space()); return true;
            case 't': *single = '\t'; return true;
            case 'n': *single = '\n'; return true;
            case 'r': *single = '\r'; return true;
            case 'f': *single = '\f'; return true;
            case 'v': *single = '\v'; return true;
            case '0':
                if (Peek() >= '0' && Peek() <= '9') return Fail(Status::kUnsupported, "an octal escape");
                *single = 0;
                return true;
            case 'x': {
                std::uint32_t v = 0;
                if (!hex(2, &v)) { *single = 'x'; return true; }   // Annex B: an identity escape
                *single = v;
                return true;
            }
            case 'u': {
                if (Peek() == '{') return Fail(Status::kUnsupported, "a \\u{...} escape");
                std::uint32_t v = 0;
                if (!hex(4, &v)) { *single = 'u'; return true; }
                *single = v;
                return true;
            }
            case 'b':
                if (in_class) { *single = 0x08; return true; }
                return Fail(Status::kInvalid, "a word boundary in the wrong place");
            case 'B': return Fail(Status::kInvalid, "a word boundary in the wrong place");
            case 'p': case 'P': return Fail(Status::kUnsupported, "a Unicode property (\\p)");
            case 'c': return Fail(Status::kUnsupported, "a control escape (\\c)");
            case 'k': return Fail(Status::kUnsupported, "a named backreference (\\k)");
            default:
                if (c >= '1' && c <= '9') return Fail(Status::kUnsupported, "a backreference");
                *single = c;   // an identity escape: \. \\ \/ \- \[ ...
                return true;
        }
    }

    // After '['.
    bool Class(std::vector<Range>* out) {
        bool negated = false;
        if (Peek() == '^') {
            negated = true;
            ++i_;
        }
        std::vector<Range> ranges;
        while (true) {
            if (End()) return Fail(Status::kInvalid, "an unclosed character class");
            if (Peek() == ']') {
                ++i_;
                break;
            }
            std::vector<Range> set;
            std::uint32_t lo = kNotSingle;
            if (!ClassAtom(&set, &lo)) return false;
            // a range a-b: both ends single characters
            if (lo != kNotSingle && Peek() == '-' && Peek(1) != ']' && i_ + 1 < p_.size()) {
                ++i_;
                std::vector<Range> set2;
                std::uint32_t hi = kNotSingle;
                if (!ClassAtom(&set2, &hi)) return false;
                if (hi != kNotSingle) {
                    if (hi < lo) return Fail(Status::kInvalid, "a class range out of order");
                    ranges.push_back({lo, hi});
                    continue;
                }
                // `a-\d`: Annex B reads the '-' literally
                ranges.push_back({lo, lo});
                ranges.push_back({'-', '-'});
                ranges.insert(ranges.end(), set2.begin(), set2.end());
                continue;
            }
            if (lo != kNotSingle) ranges.push_back({lo, lo});
            ranges.insert(ranges.end(), set.begin(), set.end());
        }
        if (opt_.ignore_case) ranges = FoldCase(Normalize(std::move(ranges)));
        *out = negated ? Negate(ranges) : Normalize(std::move(ranges));
        return true;
    }

    bool ClassAtom(std::vector<Range>* set, std::uint32_t* single) {
        const std::uint32_t c = Peek();
        ++i_;
        if (c == '\\') return Escape(true, set, single);
        *single = c;
        return true;
    }
};

class Compiler {
public:
    Compiler(std::vector<Inst>* prog, std::vector<std::vector<Range>>* sets) : prog_(*prog), sets_(*sets) {}
    bool over = false;

    void Gen(const Node& n) {
        if (over) return;
        switch (n.kind) {
            case Node::kEmpty: return;
            case Node::kSet: {
                sets_.push_back(n.set);
                Emit({Inst::kSet, static_cast<std::uint32_t>(sets_.size() - 1), 0});
                return;
            }
            case Node::kBol: Emit({Inst::kBol, 0, 0}); return;
            case Node::kEol: Emit({Inst::kEol, 0, 0}); return;
            case Node::kWordB: Emit({Inst::kWordB, 0, 0}); return;
            case Node::kNotWordB: Emit({Inst::kNotWordB, 0, 0}); return;
            case Node::kCat:
                for (const auto& k : n.kids) Gen(*k);
                return;
            case Node::kAlt: {
                std::vector<std::size_t> jumps;
                for (std::size_t i = 0; i < n.kids.size() && !over; ++i) {
                    if (i + 1 < n.kids.size()) {
                        const std::size_t split = Emit({Inst::kSplit, 0, 0});
                        if (over) return;
                        prog_[split].x = Here();
                        Gen(*n.kids[i]);
                        jumps.push_back(Emit({Inst::kJmp, 0, 0}));
                        if (over) return;
                        prog_[split].y = Here();
                    } else {
                        Gen(*n.kids[i]);
                    }
                }
                if (over) return;
                for (const std::size_t j : jumps) prog_[j].x = Here();
                return;
            }
            case Node::kRepeat: {
                const Node& kid = *n.kids.front();
                for (int k = 0; k < n.min && !over; ++k) Gen(kid);
                if (n.max < 0) {
                    const std::size_t loop = Emit({Inst::kSplit, 0, 0});
                    if (over) return;
                    prog_[loop].x = Here();
                    Gen(kid);
                    Emit({Inst::kJmp, static_cast<std::uint32_t>(loop), 0});
                    if (over) return;
                    prog_[loop].y = Here();
                    if (n.lazy) std::swap(prog_[loop].x, prog_[loop].y);
                    return;
                }
                std::vector<std::size_t> splits;
                for (int k = n.min; k < n.max && !over; ++k) {
                    const std::size_t split = Emit({Inst::kSplit, 0, 0});
                    if (over) return;
                    prog_[split].x = Here();
                    splits.push_back(split);
                    Gen(kid);
                }
                if (over) return;
                for (const std::size_t s : splits) {
                    prog_[s].y = Here();
                    if (n.lazy) std::swap(prog_[s].x, prog_[s].y);
                }
                return;
            }
        }
    }

    std::size_t Emit(Inst inst) {
        if (prog_.size() >= SafeRegex::kMaxInstructions) {
            over = true;
            return 0;
        }
        prog_.push_back(inst);
        return prog_.size() - 1;
    }

private:
    std::vector<Inst>& prog_;
    std::vector<std::vector<Range>>& sets_;
    std::uint32_t Here() const { return static_cast<std::uint32_t>(prog_.size()); }
};

bool InSet(const std::vector<Range>& set, std::uint32_t cp) {
    auto it = std::upper_bound(set.begin(), set.end(), cp, [](std::uint32_t v, const Range& r) { return v < r.lo; });
    return it != set.begin() && cp <= std::prev(it)->hi;
}

}  // namespace

SafeRegex::SafeRegex(const std::string& pattern, const Options& options) : multiline_(options.multiline) {
    bool too_long = false;
    const std::vector<std::uint32_t> cps = Decode(pattern, kMaxInstructions, &too_long);
    if (too_long) {
        status_ = Status::kTooLarge;
        error_ = "the pattern is too long";
        return;
    }
    Parser parser(cps, options);
    std::unique_ptr<Node> root = parser.Parse();
    if (!root) {
        status_ = parser.status == Status::kOk ? Status::kInvalid : parser.status;
        error_ = parser.error.empty() ? std::string("the pattern could not be read") : parser.error;
        return;
    }
    Compiler compiler(&prog_, &sets_);
    compiler.Gen(*root);
    compiler.Emit({Inst::kMatch, 0, 0});
    if (compiler.over) {
        status_ = Status::kTooLarge;
        error_ = "the pattern expands to more than " + std::to_string(kMaxInstructions) + " steps";
        prog_.clear();
        sets_.clear();
    }
}

namespace {

bool IsWordCp(std::uint32_t c) {
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
}

// Whether the zero-width instruction `op` holds at `pos` of `text`.
bool AssertionHolds(Inst::Op op, const std::vector<std::uint32_t>& text, std::size_t pos, bool multiline) {
    const std::size_t n = text.size();
    switch (op) {
        case Inst::kBol: return pos == 0 || (multiline && text[pos - 1] == '\n');
        case Inst::kEol: return pos == n || (multiline && text[pos] == '\n');
        case Inst::kWordB:
        case Inst::kNotWordB: {
            const bool before = pos > 0 && IsWordCp(text[pos - 1]);
            const bool after = pos < n && IsWordCp(text[pos]);
            return (before != after) == (op == Inst::kWordB);
        }
        default: return false;
    }
}

}  // namespace

SafeRegex::Result SafeRegex::Search(const std::string& utf8_text) const {
    if (status_ != Status::kOk) return Result::kNoMatch;
    bool too_long = false;
    const std::vector<std::uint32_t> text = Decode(utf8_text, kMaxTextCodePoints, &too_long);
    if (too_long) return Result::kTooLong;

    const std::size_t n = text.size();
    std::vector<std::uint32_t> mark(prog_.size(), std::numeric_limits<std::uint32_t>::max());
    std::vector<std::uint32_t> clist, nlist, stack;
    clist.reserve(prog_.size());
    nlist.reserve(prog_.size());
    std::uint64_t work = 0;

    // Follows the non-consuming instructions from `pc` at text position `pos`, collecting the consuming ones into
    // `list` once each (the mark makes the closure finite and linear). True when it reaches kMatch.
    const auto add = [&](std::vector<std::uint32_t>& list, std::uint32_t start, std::size_t pos, std::uint32_t gen) {
        stack.clear();
        stack.push_back(start);
        while (!stack.empty()) {
            const std::uint32_t pc = stack.back();
            stack.pop_back();
            if (pc >= prog_.size() || mark[pc] == gen) continue;
            mark[pc] = gen;
            ++work;
            const Inst& inst = prog_[pc];
            switch (inst.op) {
                case Inst::kMatch: return true;
                case Inst::kSet: list.push_back(pc); break;
                case Inst::kJmp: stack.push_back(inst.x); break;
                case Inst::kSplit:
                    stack.push_back(inst.y);
                    stack.push_back(inst.x);
                    break;
                case Inst::kBol:
                case Inst::kEol:
                case Inst::kWordB:
                case Inst::kNotWordB:
                    if (AssertionHolds(inst.op, text, pos, multiline_)) stack.push_back(pc + 1);
                    break;
            }
        }
        return false;
    };

    if (add(clist, 0, 0, 0)) return Result::kMatch;
    for (std::size_t i = 0; i < n; ++i) {
        const auto gen = static_cast<std::uint32_t>(i + 1);
        nlist.clear();
        for (const std::uint32_t pc : clist) {
            ++work;
            if (InSet(sets_[prog_[pc].x], text[i]) && add(nlist, pc + 1, i + 1, gen)) return Result::kMatch;
        }
        if (add(nlist, 0, i + 1, gen)) return Result::kMatch;   // unanchored: a match may start anywhere
        if (work > kMaxWork) return Result::kTooLong;
        std::swap(clist, nlist);
    }
    return Result::kNoMatch;
}

SafeRegex::Result SafeRegex::FindAll(const std::string& utf8_text, std::vector<Match>* out, std::size_t max_matches) const {
    out->clear();
    if (status_ != Status::kOk) return Result::kNoMatch;
    bool too_long = false;
    std::vector<std::size_t> offsets;
    const std::vector<std::uint32_t> text = Decode(utf8_text, kMaxTextCodePoints, &too_long, &offsets);
    if (too_long) return Result::kTooLong;

    const std::size_t n = text.size();
    // A thread is a program counter and where its match began. The list is in priority order: the first thread to reach an
    // instruction at a position is the one the pattern prefers, so the others are dropped there.
    struct Thread {
        std::uint32_t pc;
        std::size_t start;
    };
    constexpr auto kNone = std::numeric_limits<std::size_t>::max();
    std::vector<std::uint32_t> mark(prog_.size(), std::numeric_limits<std::uint32_t>::max());
    std::vector<Thread> clist, nlist;
    std::vector<std::pair<std::uint32_t, std::size_t>> stack;
    std::uint32_t gen = 0;
    std::uint64_t work = 0;

    const auto add = [&](std::vector<Thread>& list, std::uint32_t pc0, std::size_t start, std::size_t pos) {
        stack.clear();
        stack.emplace_back(pc0, start);
        while (!stack.empty()) {
            const auto [pc, st] = stack.back();
            stack.pop_back();
            if (pc >= prog_.size() || mark[pc] == gen) continue;
            mark[pc] = gen;
            ++work;
            const Inst& inst = prog_[pc];
            switch (inst.op) {
                case Inst::kMatch:
                case Inst::kSet: list.push_back({pc, st}); break;
                case Inst::kJmp: stack.emplace_back(inst.x, st); break;
                case Inst::kSplit:
                    stack.emplace_back(inst.y, st);
                    stack.emplace_back(inst.x, st);
                    break;
                case Inst::kBol:
                case Inst::kEol:
                case Inst::kWordB:
                case Inst::kNotWordB:
                    if (AssertionHolds(inst.op, text, pos, multiline_)) stack.emplace_back(pc + 1, st);
                    break;
            }
        }
    };

    std::size_t from = 0;   // where the next search begins
    while (from <= n && out->size() < max_matches) {
        clist.clear();
        std::size_t best_start = kNone, best_end = 0;
        std::size_t i = from;
        ++gen;
        add(clist, 0, from, from);
        for (; ; ++i) {
            // the threads in priority order: a match cuts off the ones behind it
            nlist.clear();
            ++gen;
            bool matched = false;
            for (const Thread& t : clist) {
                ++work;
                const Inst& inst = prog_[t.pc];
                if (inst.op == Inst::kMatch) {
                    // an empty match is not a finding, and Python then looks for a non-empty one from the same start: this
                    // thread is dropped and the less preferred ones go on
                    if (t.start == i) continue;
                    if (t.start != best_start || i != best_end) {
                        best_start = t.start;
                        best_end = i;
                    }
                    matched = true;
                    break;   // everything after this thread is less preferred
                }
                if (i < n && InSet(sets_[inst.x], text[i])) add(nlist, t.pc + 1, t.start, i + 1);
            }
            if (i >= n) break;
            // a new search may begin here only while nothing has matched, and after every thread that began earlier
            if (best_start == kNone && !matched) add(nlist, 0, i + 1, i + 1);
            if (work > kMaxWork) return Result::kTooLong;
            std::swap(clist, nlist);
            if (clist.empty() && best_start != kNone) break;   // no thread left: the best match so far is the answer
        }
        if (best_start == kNone) break;
        if (best_end > best_start) {
            out->push_back({offsets[best_start], offsets[best_end]});
            from = best_end;
        } else {
            from = best_end + 1;   // an empty match is not a finding: step over it
        }
    }
    return out->empty() ? Result::kNoMatch : Result::kMatch;
}

}  // namespace curblane::detail
