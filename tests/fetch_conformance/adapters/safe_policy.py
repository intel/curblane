"""The fetch policy, as pure functions: what a URL may be, which addresses are public, what a scope allows.

This is the reference for docs/safe-web-fetch.md. It uses explicit range tables and not `ipaddress.is_global`,
because that property changes between Python versions and calls some ranges global that a fetch tool must refuse
(multicast, and a NAT64 or 6to4 address that wraps a loopback address, for two).

Standard library only. Python 3.8 or later.
"""

import ipaddress
import os
import re
import unicodedata
from typing import List, NamedTuple
from urllib.parse import urljoin


# Test-only: FETCH_CONFORMANCE_BREAK=rule[,rule] switches one rule off so the self-test can check that the suite notices.
# Rules: is-global, scope-suffix, userinfo, address-check, redirect-check, scope-redirect, deadline, decompress-cap,
# body-cap, cookies, hidden-text, invisible, types.
BREAK = frozenset(x for x in os.environ.get("FETCH_CONFORMANCE_BREAK", "").split(",") if x)


class PolicyError(Exception):
    """The request is refused. The message says why and is safe to show to the model."""


# --- addresses --------------------------------------------------------------------------------------------------

_V4_NON_PUBLIC = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
)]

_V6_NON_PUBLIC = [ipaddress.ip_network(n) for n in (
    "::/96",            # unspecified, loopback and the deprecated IPv4-compatible range
    "100::/64",         # discard-only
    "2001::/23",        # IETF protocol assignments, including Teredo
    "2001:db8::/32",    # documentation
    "3fff::/20",        # documentation
    "5f00::/16",        # segment routing SIDs
    "64:ff9b:1::/48",   # local-use NAT64
    "fc00::/7",         # unique local
    "fe80::/10",        # link-local
    "fec0::/10",        # deprecated site-local
    "ff00::/8",         # multicast
)]

_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_MAPPED = ipaddress.ip_network("::ffff:0:0/96")
_6TO4 = ipaddress.ip_network("2002::/16")


def _in(networks, ip):
    return any(ip in n for n in networks)


def is_public_ip(ip):
    # type: (ipaddress._BaseAddress) -> bool
    """True for a public unicast address. An address that wraps an IPv4 address is judged by the IPv4 address."""
    if "is-global" in BREAK:
        return ip.is_global
    if ip.version == 4:
        return not _in(_V4_NON_PUBLIC, ip)
    if ip in _MAPPED:
        return is_public_ip(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    if ip in _NAT64:
        return is_public_ip(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    if ip in _6TO4:
        return is_public_ip(ipaddress.IPv4Address((int(ip) >> 80) & 0xFFFFFFFF))
    return not _in(_V6_NON_PUBLIC, ip)


def is_public_address(text):
    # type: (str) -> bool
    """True when `text` is a literal public address. False for anything else, including text that is not an address."""
    if not text or text != text.strip() or "%" in text:
        return False
    try:
        if ":" in text:
            return is_public_ip(ipaddress.IPv6Address(text))
        # IPv4Address accepts exactly four decimal parts without leading zeros (Python 3.9.5 and later).
        # Older versions accept leading zeros, so the form is checked here as well.
        if not re.fullmatch(r"(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}", text):
            return False
        return is_public_ip(ipaddress.IPv4Address(text))
    except ValueError:
        return False


# --- URLs -------------------------------------------------------------------------------------------------------

class Url(NamedTuple):
    scheme: str
    host: str       # lower case, IPv6 without brackets
    port: int
    target: str     # path and query, "/" when empty, no fragment

    def origin(self):
        return "%s://%s:%d" % (self.scheme, _bracket(self.host), self.port)

    def normalized(self):
        default = 443 if self.scheme == "https" else 80
        port = "" if self.port == default else ":%d" % self.port
        return "%s://%s%s%s" % (self.scheme, _bracket(self.host), port, self.target)


def _bracket(host):
    return "[%s]" % host if ":" in host else host


_LABEL = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")


def parse_url(url):
    # type: (str) -> Url
    """Parse an absolute http or https URL, strictly. Everything ambiguous is refused."""
    if not isinstance(url, str) or not url:
        raise PolicyError("the url is empty")
    if any(ord(c) <= 0x20 or ord(c) == 0x7F for c in url):
        raise PolicyError("the url contains a space or a control character")
    scheme, sep, rest = url.partition("://")
    scheme = scheme.lower()
    if not sep or scheme not in ("http", "https"):
        raise PolicyError("only absolute http and https urls are allowed")
    end = len(rest)
    for mark in "/?#":
        i = rest.find(mark)
        if i != -1:
            end = min(end, i)
    authority, remainder = rest[:end], rest[end:]
    if not authority:
        raise PolicyError("the url has no host")
    if "\\" in authority:
        raise PolicyError("a backslash in the host part is read differently by different parsers")
    if "@" in authority:
        if "userinfo" not in BREAK:
            raise PolicyError("a url with credentials is refused")
        authority = authority.rsplit("@", 1)[1]
    if authority.startswith("["):
        close = authority.find("]")
        if close == -1:
            raise PolicyError("unterminated IPv6 literal")
        host, tail = authority[1:close], authority[close + 1:]
        if tail and not tail.startswith(":"):
            raise PolicyError("unexpected text after the IPv6 literal")
        if tail == ":":
            raise PolicyError("an empty port")
        port_text = tail[1:]
        if "%" in host:
            raise PolicyError("an IPv6 zone id is refused")
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            raise PolicyError("not a valid IPv6 literal")
        host = host.lower()
    else:
        host, colon, port_text = authority.partition(":")
        if ":" in port_text:
            raise PolicyError("more than one colon in the host part")
        host = _check_host(host)
    default = 443 if scheme == "https" else 80
    if port_text == "":
        if authority.endswith(":") and not authority.startswith("["):
            raise PolicyError("an empty port")
        port = default
    else:
        if not port_text.isdigit() or not port_text.isascii():
            raise PolicyError("the port is not a number")
        port = int(port_text)
        if not 1 <= port <= 65535:
            raise PolicyError("the port is out of range")
    target = remainder.split("#", 1)[0]
    if not target.startswith("/"):
        target = "/" + target
    return Url(scheme, host, port, target)


def _check_host(host):
    if not host:
        raise PolicyError("the url has no host")
    if "%" in host:
        raise PolicyError("a percent-encoded host is refused")
    name = host.lower()
    labels = name.rstrip(".").split(".")
    last = labels[-1]
    # A host whose last label is a number is an IPv4 address in some parser, whatever its notation.
    if last.isdigit() or re.fullmatch(r"0x[0-9a-f]*", last):
        if not re.fullmatch(r"(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}\.?", name):
            raise PolicyError("a numeric host must be four plain decimal parts")
        if any(int(p) > 255 for p in name.rstrip(".").split(".")):
            raise PolicyError("not a valid IPv4 address")
        return name.rstrip(".")
    try:
        ascii_name = name.encode("idna").decode("ascii")
    except UnicodeError:
        raise PolicyError("the host name cannot be encoded")
    ascii_name = ascii_name.rstrip(".")
    if not ascii_name or len(ascii_name) > 253:
        raise PolicyError("the host name has a bad length")
    if not all(_LABEL.match(label) for label in ascii_name.split(".")):
        raise PolicyError("the host name has a bad character or an empty label")
    return ascii_name


def resolve_redirect(base, location):
    # type: (Url, str) -> str
    """The absolute URL a Location header points to, or "" when it cannot be resolved."""
    if not location or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in location):
        return ""
    try:
        return urljoin(base.normalized(), location)
    except ValueError:
        return ""


# --- scope ------------------------------------------------------------------------------------------------------

def host_allowed_by_scope(host, domains):
    # type: (str, List[str]) -> bool
    """No domains: any host. Otherwise the host is one of them or a subdomain of one."""
    if not domains:
        return True
    host = host.lower().rstrip(".")
    for d in domains:
        d = d.lower().lstrip("*").strip(".")
        if "scope-suffix" in BREAK and d and host.endswith(d):
            return True
        if d and (host == d or host.endswith("." + d)):
            return True
    return False


# --- text -------------------------------------------------------------------------------------------------------

# Characters a reader cannot see but a model reads: tag characters, bidi controls, zero-width space and joiners
# that hide text, the word joiner family, the byte order mark. U+200C and U+200D are kept: some scripts need them.
# Code point ranges, removed with str.translate: a regex class with characters above U+FFFF is read wrong by some
# tools.
_INVISIBLE = ((0xE0000, 0xE007F), (0x202A, 0x202E), (0x2066, 0x2069), (0x200B, 0x200B), (0x2060, 0x2064),
              (0xFEFF, 0xFEFF), (0x00AD, 0x00AD), (0xFE00, 0xFE0F), (0xE0100, 0xE01EF))
_DROP_INVISIBLE = {n: None for lo, hi in _INVISIBLE for n in range(lo, hi + 1)}


def strip_invisible(text):
    # type: (str) -> str
    text = text.translate(_DROP_INVISIBLE)
    return "".join(c for c in text if c in "\n\t" or unicodedata.category(c) != "Cc")
