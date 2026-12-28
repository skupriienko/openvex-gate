"""Pure-Python fallback implementation for PURL parsing and SemVer range matching."""

from __future__ import annotations

from dataclasses import dataclass

_LOWERCASE_NAME_TYPES = frozenset({"pypi", "npm", "nuget", "cargo", "gem"})
_LOWERCASE_NS_TYPES = frozenset({"github", "bitbucket", "npm", "golang"})


@dataclass(frozen=True, slots=True)
class ParsedPurl:
    """Normalized Package URL components."""

    ptype: str
    namespace: str | None
    name: str
    version: str | None
    canonical: str

    def to_dict(self) -> dict[str, str | None]:
        """Convert to a JSON-serializable dictionary."""
        return {
            "type": self.ptype,
            "namespace": self.namespace,
            "name": self.name,
            "version": self.version,
            "canonical": self.canonical,
        }


@dataclass(frozen=True, slots=True)
class SemVer:
    """Parsed SemVer 2.0.0 version."""

    major: int
    minor: int
    patch: int
    prerelease: tuple[tuple[int, int | str], ...] = ()


def parse_purl(raw: str) -> ParsedPurl:
    """Parse and canonicalize a Package URL (`pkg:type/ns/name@version`)."""
    trimmed = raw.strip()
    if not trimmed.startswith("pkg:"):
        raise ValueError("PURL must start with 'pkg:'")

    without_scheme = trimmed[4:]
    before_subpath = without_scheme.split("#", 1)[0]
    before_qualifiers = before_subpath.split("?", 1)[0]
    body = before_qualifiers.lstrip("/")

    if "@" in body:
        left, ver = body.rsplit("@", 1)
        version: str | None = ver if ver else None
    else:
        left = body
        version = None

    segments = [seg for seg in left.split("/") if seg]
    if len(segments) < 2:
        raise ValueError("PURL must contain at least type and name")

    ptype = segments[0].lower()
    if not ptype or not all(ch.isalnum() or ch in ".+-" for ch in ptype):
        raise ValueError("Invalid PURL type")

    name_raw = segments[-1]
    name = name_raw.lower() if ptype in _LOWERCASE_NAME_TYPES else name_raw

    namespace: str | None = None
    if len(segments) > 2:
        ns = "/".join(segments[1:-1])
        namespace = ns.lower() if ptype in _LOWERCASE_NS_TYPES else ns

    parts = [f"pkg:{ptype}"]
    if namespace is not None:
        parts.append(f"/{namespace}")
    parts.append(f"/{name}")
    if version is not None:
        parts.append(f"@{version}")

    return ParsedPurl(
        ptype=ptype,
        namespace=namespace,
        name=name,
        version=version,
        canonical="".join(parts),
    )


def parse_semver(raw: str) -> SemVer:
    """Parse a SemVer 2.0.0 string (tolerating optional leading `v`/`V`)."""
    trimmed = raw.strip().lstrip("vV")
    if not trimmed:
        raise ValueError("Empty SemVer string")

    without_build = trimmed.split("+", 1)[0]
    if "-" in without_build:
        core, pre_str = without_build.split("-", 1)
    else:
        core, pre_str = without_build, None

    parts = core.split(".")
    if not parts or len(parts) > 3:
        raise ValueError(f"Invalid SemVer core: {raw}")

    try:
        major = int(parts[0])
        minor = int(parts[1]) if len(parts) >= 2 else 0
        patch = int(parts[2]) if len(parts) == 3 else 0
    except ValueError as exc:
        raise ValueError(f"Invalid numeric SemVer component in '{raw}'") from exc

    if major < 0 or minor < 0 or patch < 0:
        raise ValueError(f"Negative SemVer component in '{raw}'")

    prerelease: list[tuple[int, int | str]] = []
    if pre_str is not None:
        if not pre_str:
            raise ValueError(f"Empty prerelease in '{raw}'")
        for seg in pre_str.split("."):
            if not seg:
                raise ValueError(f"Empty prerelease segment in '{raw}'")
            if seg.isdigit():
                prerelease.append((0, int(seg)))
            else:
                prerelease.append((1, seg))

    return SemVer(major=major, minor=minor, patch=patch, prerelease=tuple(prerelease))


def _cmp_semver(a: SemVer, b: SemVer) -> int:
    core_a = (a.major, a.minor, a.patch)
    core_b = (b.major, b.minor, b.patch)
    if core_a != core_b:
        return -1 if core_a < core_b else 1
    if not a.prerelease and not b.prerelease:
        return 0
    if not a.prerelease:
        return 1
    if not b.prerelease:
        return -1
    if a.prerelease == b.prerelease:
        return 0
    return -1 if a.prerelease < b.prerelease else 1


def _eval_single_constraint(ver: SemVer, token: str) -> bool:
    t = token.strip()
    if not t or t == "*":
        return True
    if t.startswith(">="):
        return _cmp_semver(ver, parse_semver(t[2:])) >= 0
    if t.startswith("<="):
        return _cmp_semver(ver, parse_semver(t[2:])) <= 0
    if t.startswith("=="):
        return _cmp_semver(ver, parse_semver(t[2:])) == 0
    if t.startswith("!="):
        return _cmp_semver(ver, parse_semver(t[2:])) != 0
    if t.startswith(">"):
        return _cmp_semver(ver, parse_semver(t[1:])) > 0
    if t.startswith("<"):
        return _cmp_semver(ver, parse_semver(t[1:])) < 0
    if t.startswith("="):
        return _cmp_semver(ver, parse_semver(t[1:])) == 0
    if t.startswith("^"):
        lower = parse_semver(t[1:])
        if lower.major > 0:
            upper = SemVer(lower.major + 1, 0, 0)
        elif lower.minor > 0:
            upper = SemVer(0, lower.minor + 1, 0)
        else:
            upper = SemVer(0, 0, lower.patch + 1)
        return _cmp_semver(ver, lower) >= 0 and _cmp_semver(ver, upper) < 0
    if t.startswith("~"):
        lower = parse_semver(t[1:])
        upper = SemVer(lower.major, lower.minor + 1, 0)
        return _cmp_semver(ver, lower) >= 0 and _cmp_semver(ver, upper) < 0

    return _cmp_semver(ver, parse_semver(t)) == 0


def semver_matches(version: str, range_expr: str) -> bool:
    """Evaluate whether `version` satisfies a SemVer range expression."""
    ver = parse_semver(version)
    trimmed = range_expr.strip()
    if not trimmed or trimmed == "*":
        return True

    for or_clause in trimmed.split("||"):
        clause = or_clause.strip()
        if not clause:
            continue
        parts = [p for p in clause.replace(",", " ").split(" ") if p]
        if all(_eval_single_constraint(ver, part) for part in parts):
            return True
    return False
