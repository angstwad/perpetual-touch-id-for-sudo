# Copyright (c) 2023-2026 Paul Durivage <pauldurivage+github@gmail.com>
"""Core macOS PAM inspection, precedence enforcement, and remediation engine."""

from __future__ import annotations

import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Final, Literal

if TYPE_CHECKING:
    from collections.abc import Sequence

AuthModeName = Literal["tid", "watch"]
ModeSelection = Literal["tid", "watch", "all"]
ModeStatus = Literal["enabled", "missing", "misordered", "duplicate", "mismatch", "unavailable"]
PrecedenceOrder = tuple[AuthModeName, ...]

DEFAULT_PAM_FILE: Final[Path] = Path("/etc/pam.d/sudo")
DEFAULT_PRECEDENCE: Final[PrecedenceOrder] = ("tid", "watch")
DEFAULT_WATCH_MODULE: Final[str] = "pam_watchid.so"
PAM_FILE_MODE: Final[int] = 0o444

WATCH_SEARCH_DIRS: Final[tuple[Path, ...]] = (
    Path("/usr/local/lib/pam"),
    Path("/usr/lib/pam"),
)
HOMEBREW_PAM_DIR: Final[Path] = Path("/opt/homebrew/lib/pam")
WATCH_BINARY_NAMES: Final[tuple[str, ...]] = ("pam_watchid.so.2", "pam_watchid.so")

_INCLUDE_PATTERN: Final[re.Pattern[str]] = re.compile(r"^\s*auth\s+include\s+(\S+)\s*$")
_REATTACH_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^\s*auth\s+\S+\s+(?:\S*/)?pam_reattach\.so(?:\.\d+)?(?:\s+.*)?$",
)
_AUTH_RULE_PATTERN: Final[re.Pattern[str]] = re.compile(r"^\s*auth\s+(?!include\b)\S+\s+\S+.*$")
_FALLBACK_AUTH_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^\s*auth\s+\S+\s+(?:\S*/)?pam_(?:smartcard|opendirectory|deny|rootok|self|unix)"
    r"\.so(?:\.\d+)?(?:\s+.*)?$",
)
_WHITESPACE_RE: Final[re.Pattern[str]] = re.compile(r"\s+")


class PamConfigError(ValueError):
    """Raised when PAM configuration input or file validation fails."""


class PrecedenceError(PamConfigError):
    """Raised when an invalid PAM precedence specification is provided."""


@dataclass(frozen=True, slots=True)
class AuthModeSpec:
    """Specification for a managed PAM authentication mode."""

    name: AuthModeName
    label: str
    default_module: str
    pattern: re.Pattern[str]


AUTH_MODES: Final[dict[AuthModeName, AuthModeSpec]] = {
    "tid": AuthModeSpec(
        name="tid",
        label="Touch ID",
        default_module="pam_tid.so",
        pattern=re.compile(r"^\s*auth\s+sufficient\s+(?:\S*/)?pam_tid\.so(?:\.\d+)?(?:\s+.*)?$"),
    ),
    "watch": AuthModeSpec(
        name="watch",
        label="Apple Watch",
        default_module=DEFAULT_WATCH_MODULE,
        pattern=re.compile(
            r"^\s*auth\s+sufficient\s+(?:\S*/)?pam_watchid\.so(?:\.\d+)?(?:\s+.*)?$",
        ),
    ),
}


@dataclass(frozen=True, slots=True)
class WatchOptions:
    """Optional customization for the ``pam_watchid.so`` directive."""

    module_path: str | None = None
    reason: str | None = None

    def __post_init__(self) -> None:
        """Validate watch directive parameters against unsafe PAM syntax characters.

        Raises:
            PamConfigError: If ``module_path`` contains whitespace/NUL or ``reason`` contains
                quotes, newlines, or NUL bytes.
        """
        if self.module_path is not None and (
            not self.module_path or any(ch.isspace() or ch == "\x00" for ch in self.module_path)
        ):
            msg = "Watch module path must be non-empty and contain no whitespace."
            raise PamConfigError(msg)
        if self.reason is not None and (
            not self.reason or any(ch in {'"', "\n", "\r", "\x00"} for ch in self.reason)
        ):
            msg = "Watch reason must be non-empty and contain no quotes or newlines."
            raise PamConfigError(msg)

    @property
    def has_overrides(self) -> bool:
        """Whether explicit watch directive overrides were provided."""
        return self.module_path is not None or self.reason is not None


@dataclass(frozen=True, slots=True)
class ModeInspection:
    """Inspection outcome for a single authentication mode in a PAM file."""

    mode: AuthModeName
    label: str
    status: ModeStatus
    line_number: int | None
    line_text: str | None
    detail: str


@dataclass(frozen=True, slots=True)
class PamInspection:
    """Aggregated compliance inspection result for a PAM configuration file."""

    path: Path
    requested_modes: tuple[AuthModeName, ...]
    precedence: PrecedenceOrder
    mode_results: tuple[ModeInspection, ...]
    issues: tuple[str, ...]

    @property
    def is_compliant(self) -> bool:
        """Whether the inspected PAM file satisfies all checks."""
        return len(self.issues) == 0


@dataclass(frozen=True, slots=True)
class PamFixResult:
    """Outcome of applying a PAM remediation to a configuration file."""

    path: Path
    changed: bool
    before_content: str
    after_content: str
    inspection_before: PamInspection
    inspection_after: PamInspection


def parse_precedence(raw: str) -> PrecedenceOrder:
    """Parse and validate a comma-separated PAM precedence order.

    Args:
        raw: Comma-separated mode names (for example, ``"tid,watch"`` or ``"watch,tid"``).

    Returns:
        A validated tuple containing every supported mode name exactly once.

    Raises:
        PrecedenceError: If any mode is unknown, duplicated, or missing.
    """
    parts = [part.strip().lower() for part in raw.split(",") if part.strip()]
    expected_modes: set[str] = set(AUTH_MODES)
    seen: list[AuthModeName] = []

    for part in parts:
        if part not in AUTH_MODES:
            allowed = ", ".join(AUTH_MODES)
            msg = f"Unknown precedence mode {part!r}; expected values from: {allowed}."
            raise PrecedenceError(msg)
        mode_name: AuthModeName = "tid" if part == "tid" else "watch"
        if mode_name in seen:
            msg = f"Duplicate mode {mode_name!r} in precedence {raw!r}."
            raise PrecedenceError(msg)
        seen.append(mode_name)

    missing = expected_modes - set(seen)
    if missing:
        missing_str = ", ".join(sorted(missing))
        msg = f"Precedence {raw!r} must include all modes; missing: {missing_str}."
        raise PrecedenceError(msg)

    return tuple(seen)


def expand_mode_selection(
    selection: ModeSelection,
    precedence: PrecedenceOrder = DEFAULT_PRECEDENCE,
) -> tuple[AuthModeName, ...]:
    """Expand a CLI mode selection into an ordered tuple of concrete auth modes.

    Args:
        selection: ``"tid"``, ``"watch"``, or ``"all"``.
        precedence: Desired ordering when ``selection == "all"``.

    Returns:
        Ordered tuple of concrete authentication mode names.
    """
    if selection == "all":
        return precedence
    return (selection,)


def render_mode_line(mode: AuthModeName, watch_options: WatchOptions | None = None) -> str:
    """Render the canonical PAM configuration line for a mode.

    Args:
        mode: Target authentication mode name.
        watch_options: Optional customization applied when rendering ``watch``.

    Returns:
        A single PAM configuration line without a trailing newline.
    """
    if mode == "tid":
        return f"auth sufficient {AUTH_MODES['tid'].default_module}"

    opts = watch_options or WatchOptions()
    module = opts.module_path or DEFAULT_WATCH_MODULE
    if opts.reason is not None:
        return f'auth sufficient {module} "reason={opts.reason}"'
    return f"auth sufficient {module}"


def _normalize_pam_line(line: str) -> str:
    """Normalize whitespace in a PAM line for comparison while preserving quoted text.

    Returns:
        Whitespace-normalized PAM line.
    """
    stripped = line.strip()
    if '"' not in stripped:
        return _WHITESPACE_RE.sub(" ", stripped)
    prefix, sep, rest = stripped.partition('"')
    return f"{_WHITESPACE_RE.sub(' ', prefix).strip()} {sep}{rest}"


def _scan_pam_lines(
    lines: Sequence[str],
) -> tuple[dict[AuthModeName, list[int]], int, int]:
    """Collect active mode indices alongside ``pam_reattach`` and fallback bounds.

    Returns:
        Tuple of ``(matches_by_mode, reattach_max_idx, fallback_min_idx)``.
    """
    matches: dict[AuthModeName, list[int]] = {"tid": [], "watch": []}
    reattach_max_idx = -1
    fallback_min_idx = len(lines)

    for idx, line in enumerate(lines):
        if _REATTACH_PATTERN.match(line):
            reattach_max_idx = max(reattach_max_idx, idx)
        if _FALLBACK_AUTH_PATTERN.match(line):
            fallback_min_idx = min(fallback_min_idx, idx)
        for mode_name, spec in AUTH_MODES.items():
            if spec.pattern.match(line):
                matches[mode_name].append(idx)

    return matches, reattach_max_idx, fallback_min_idx


@dataclass(frozen=True, slots=True)
class _ScanContext:
    """Internal context passed when evaluating individual PAM modes."""

    lines: Sequence[str]
    reattach_max_idx: int
    fallback_min_idx: int
    watch_options: WatchOptions


def _evaluate_single_mode(
    mode: AuthModeName,
    indices: Sequence[int],
    context: _ScanContext,
    *,
    required: bool,
) -> tuple[ModeInspection, list[str]]:
    """Evaluate presence, duplication, option matching, and anchor placement for one mode.

    Returns:
        Tuple of ``(mode_inspection, issues)``.
    """
    spec = AUTH_MODES[mode]
    lines = context.lines
    reattach_max_idx = context.reattach_max_idx
    fallback_min_idx = context.fallback_min_idx
    watch_options = context.watch_options
    issues: list[str] = []

    if not indices:
        detail = "Not configured" if required else "Not configured (optional)"
        if required:
            issues.append(f"{spec.label} ({spec.default_module}) is missing.")
        return (
            ModeInspection(
                mode=mode,
                label=spec.label,
                status="missing",
                line_number=None,
                line_text=None,
                detail=detail,
            ),
            issues,
        )

    first_idx = indices[0]
    line_num = first_idx + 1
    line_text = lines[first_idx].strip()

    if len(indices) > 1:
        dup_lines = ", ".join(str(i + 1) for i in indices)
        msg = f"Duplicate {spec.label} entries found on lines {dup_lines}."
        issues.append(msg)
        return (
            ModeInspection(
                mode=mode,
                label=spec.label,
                status="duplicate",
                line_number=line_num,
                line_text=line_text,
                detail=f"Duplicate on lines {dup_lines}",
            ),
            issues,
        )

    if first_idx <= reattach_max_idx:
        msg = (
            f"{spec.label} (line {line_num}) appears above pam_reattach.so "
            f"(line {reattach_max_idx + 1})."
        )
        issues.append(msg)
        return (
            ModeInspection(
                mode=mode,
                label=spec.label,
                status="misordered",
                line_number=line_num,
                line_text=line_text,
                detail="Appears above pam_reattach.so",
            ),
            issues,
        )

    if first_idx >= fallback_min_idx:
        msg = (
            f"{spec.label} (line {line_num}) appears after fallback auth module "
            f"(line {fallback_min_idx + 1})."
        )
        issues.append(msg)
        return (
            ModeInspection(
                mode=mode,
                label=spec.label,
                status="misordered",
                line_number=line_num,
                line_text=line_text,
                detail="Appears after fallback auth module",
            ),
            issues,
        )

    if mode == "watch" and watch_options.has_overrides:
        expected = render_mode_line("watch", watch_options)
        if _normalize_pam_line(line_text) != _normalize_pam_line(expected):
            msg = f"Apple Watch entry (line {line_num}) does not match requested options."
            issues.append(msg)
            return (
                ModeInspection(
                    mode=mode,
                    label=spec.label,
                    status="mismatch",
                    line_number=line_num,
                    line_text=line_text,
                    detail=f"Expected: {expected}",
                ),
                issues,
            )

    return (
        ModeInspection(
            mode=mode,
            label=spec.label,
            status="enabled",
            line_number=line_num,
            line_text=line_text,
            detail="Active",
        ),
        issues,
    )


def _check_relative_precedence(
    matches: dict[AuthModeName, list[int]],
    precedence: PrecedenceOrder,
    results_by_mode: dict[AuthModeName, ModeInspection],
) -> list[str]:
    """Verify relative line ordering when multiple managed auth modes are active.

    Returns:
        List of precedence violation messages (empty if order is valid).
    """
    first_mode, second_mode = precedence[0], precedence[1]
    if not (matches[first_mode] and matches[second_mode]):
        return []

    first_idx = matches[first_mode][0]
    second_idx = matches[second_mode][0]
    if first_idx <= second_idx:
        return []

    order_str = " -> ".join(precedence)
    issue = (
        f"Precedence violation: {AUTH_MODES[second_mode].label} (line {second_idx + 1}) "
        f"appears before {AUTH_MODES[first_mode].label} (line {first_idx + 1}); "
        f"expected {order_str}."
    )
    for affected in (first_mode, second_mode):
        existing = results_by_mode[affected]
        if existing.status == "enabled":
            results_by_mode[affected] = ModeInspection(
                mode=existing.mode,
                label=existing.label,
                status="misordered",
                line_number=existing.line_number,
                line_text=existing.line_text,
                detail=f"Out of precedence order ({order_str})",
            )
    return [issue]


def inspect_pam(
    content: str,
    requested_modes: Sequence[AuthModeName],
    *,
    path: Path = DEFAULT_PAM_FILE,
    precedence: PrecedenceOrder = DEFAULT_PRECEDENCE,
    watch_options: WatchOptions | None = None,
) -> PamInspection:
    """Inspect PAM file contents for required modes and intra-file precedence compliance.

    Args:
        content: Raw text content of the PAM configuration file.
        requested_modes: Modes that must be enabled for compliance.
        path: File path associated with ``content`` for reporting.
        precedence: Expected relative order when multiple managed modes are present.
        watch_options: Optional explicit overrides for ``watch`` validation.

    Returns:
        A :class:`PamInspection` summarizing per-mode status and any compliance issues.
    """
    lines = content.splitlines()
    matches, reattach_max_idx, fallback_min_idx = _scan_pam_lines(lines)
    context = _ScanContext(
        lines=lines,
        reattach_max_idx=reattach_max_idx,
        fallback_min_idx=fallback_min_idx,
        watch_options=watch_options or WatchOptions(),
    )
    requested_set = set(requested_modes)

    results_by_mode: dict[AuthModeName, ModeInspection] = {}
    issues: list[str] = []

    for mode in precedence:
        if mode not in requested_set and not matches[mode]:
            continue
        inspection, mode_issues = _evaluate_single_mode(
            mode,
            matches[mode],
            context,
            required=mode in requested_set,
        )
        results_by_mode[mode] = inspection
        issues.extend(mode_issues)

    issues.extend(_check_relative_precedence(matches, precedence, results_by_mode))

    ordered_results = tuple(results_by_mode[m] for m in precedence if m in results_by_mode)
    return PamInspection(
        path=path,
        requested_modes=tuple(requested_modes),
        precedence=precedence,
        mode_results=ordered_results,
        issues=tuple(issues),
    )


def _find_insertion_index(remaining_lines: Sequence[str]) -> int:
    """Compute the canonical insertion index for managed biometric PAM entries.

    Returns:
        Zero-based line index where managed PAM lines should be inserted.
    """
    first_auth_idx: int | None = None
    last_pre_anchor_idx = -1

    for idx, line in enumerate(remaining_lines):
        if _INCLUDE_PATTERN.match(line) or _REATTACH_PATTERN.match(line):
            last_pre_anchor_idx = idx
            continue
        if _AUTH_RULE_PATTERN.match(line):
            first_auth_idx = idx
            break

    if first_auth_idx is not None:
        return first_auth_idx
    if last_pre_anchor_idx >= 0:
        return last_pre_anchor_idx + 1
    return len(remaining_lines)


def apply_pam_fix(
    content: str,
    requested_modes: Sequence[AuthModeName],
    *,
    path: Path = DEFAULT_PAM_FILE,
    precedence: PrecedenceOrder = DEFAULT_PRECEDENCE,
    watch_options: WatchOptions | None = None,
) -> tuple[str, bool]:
    """Compute remediated PAM file contents preserving untouched modes and precedence.

    Args:
        content: Current text content of the PAM file.
        requested_modes: Modes to ensure are present and properly ordered.
        path: Target file path for inspection diagnostics.
        precedence: Desired relative order for managed auth modes.
        watch_options: Optional explicit overrides for the ``watch`` line.

    Returns:
        A ``(new_content, changed)`` tuple. When the file is already compliant,
        ``changed`` is ``False`` and ``content`` is returned verbatim.
    """
    opts = watch_options or WatchOptions()
    inspection = inspect_pam(
        content,
        requested_modes,
        path=path,
        precedence=precedence,
        watch_options=opts,
    )
    if inspection.is_compliant:
        return content, False

    lines = content.splitlines()
    matches, _, _ = _scan_pam_lines(lines)
    present_modes = {mode for mode, idxs in matches.items() if idxs}
    target_modes = [mode for mode in precedence if mode in requested_modes or mode in present_modes]

    lines_to_insert: list[str] = []
    for mode in target_modes:
        if mode == "watch" and opts.has_overrides:
            lines_to_insert.append(render_mode_line("watch", opts))
        elif matches[mode]:
            lines_to_insert.append(lines[matches[mode][0]].strip())
        else:
            lines_to_insert.append(render_mode_line(mode, opts))

    managed_indices = {idx for idxs in matches.values() for idx in idxs}
    remaining = [line for idx, line in enumerate(lines) if idx not in managed_indices]
    insert_at = _find_insertion_index(remaining)
    updated_lines = [*remaining[:insert_at], *lines_to_insert, *remaining[insert_at:]]
    new_content = "\n".join(updated_lines) + "\n"
    return new_content, new_content != content


def _is_loadable_binary(path: Path) -> bool:
    """Return whether ``path`` is a readable, non-empty regular file."""
    try:
        return path.is_file() and path.stat().st_size > 0
    except OSError:
        return False


def find_watch_binary(
    module_path: str | None = None,
    *,
    search_dirs: Sequence[Path] = WATCH_SEARCH_DIRS,
) -> Path | None:
    """Locate a loadable ``pam_watchid`` shared library on disk.

    Args:
        module_path: Optional explicit module path or filename configured for ``pam_watchid``.
        search_dirs: Directories searched by OpenPAM when ``module_path`` is relative or omitted.

    Returns:
        Path to the discovered binary, or ``None`` if not found.
    """
    if module_path is not None:
        candidate = Path(module_path)
        if candidate.is_absolute():
            if _is_loadable_binary(candidate):
                return candidate
            if candidate.suffix == ".so":
                abi_candidate = Path(f"{candidate}.2")
                if _is_loadable_binary(abi_candidate):
                    return abi_candidate
            return None
        names: tuple[str, ...] = (
            (module_path, f"{module_path}.2") if module_path.endswith(".so") else (module_path,)
        )
    else:
        names = WATCH_BINARY_NAMES

    for directory in search_dirs:
        for name in names:
            path = directory / name
            if _is_loadable_binary(path):
                return path
    return None


def find_homebrew_watch_binary() -> Path | None:
    """Check whether ``pam_watchid`` exists under Homebrew's PAM directory.

    macOS OpenPAM does not search ``/opt/homebrew/lib/pam`` for relative module names,
    so callers can use this helper to provide an exact ``--module-path`` hint.

    Returns:
        Path inside ``/opt/homebrew/lib/pam`` if present, else ``None``.
    """
    return find_watch_binary(search_dirs=(HOMEBREW_PAM_DIR,))


def remove_pam_mode(content: str, mode: AuthModeName) -> tuple[str, bool]:
    """Remove all active lines for a single managed mode without disturbing other modes.

    Args:
        content: Current text content of the PAM file.
        mode: Mode name (``"tid"`` or ``"watch"``) to remove.

    Returns:
        A ``(new_content, changed)`` tuple.
    """
    spec = AUTH_MODES[mode]
    lines = content.splitlines()
    kept = [line for line in lines if not spec.pattern.match(line)]
    if len(kept) == len(lines):
        return content, False
    new_content = ("\n".join(kept) + "\n") if kept else ""
    return new_content, True


def remove_mode_from_pam_file(path: Path, mode: AuthModeName) -> tuple[bool, str, str]:
    """Remove a managed mode from a PAM configuration file on disk.

    Args:
        path: Target PAM file path.
        mode: Mode name to remove.

    Returns:
        Tuple of ``(changed, before_content, after_content)``.
    """
    before = load_pam_content(path)
    after, changed = remove_pam_mode(before, mode)
    if changed:
        write_pam_file(path, after)
    return changed, before, after


def check_included_files(
    pam_path: Path,
    target_content: str,
    requested_modes: Sequence[AuthModeName],
    *,
    precedence: PrecedenceOrder = DEFAULT_PRECEDENCE,
) -> tuple[str, ...]:
    """Detect cross-file duplicates or precedence inversions via ``auth include`` directives.

    Args:
        pam_path: Path of the primary PAM file being inspected.
        target_content: Text content of ``pam_path``.
        requested_modes: Modes active or requested in ``pam_path``.
        precedence: Expected relative auth precedence.

    Returns:
        Tuple of human-readable warning strings (empty if no conflicts are found).
    """
    warnings: list[str] = []
    target_matches, _, _ = _scan_pam_lines(target_content.splitlines())
    target_active = {mode for mode, idxs in target_matches.items() if idxs} | set(requested_modes)

    for line in target_content.splitlines():
        include_match = _INCLUDE_PATTERN.match(line)
        if not include_match:
            continue
        include_name = include_match.group(1)
        sibling = pam_path.parent / include_name
        if not sibling.is_file():
            continue
        try:
            sibling_content = sibling.read_text(encoding="utf-8")
        except OSError as exc:
            warnings.append(f"Could not inspect included PAM file {sibling}: {exc}")
            continue

        sibling_matches, _, _ = _scan_pam_lines(sibling_content.splitlines())
        sibling_active = {mode for mode, idxs in sibling_matches.items() if idxs}
        if not sibling_active:
            continue

        for mode in sorted(sibling_active & target_active):
            label = AUTH_MODES[mode].label
            warnings.append(
                f"{label} is configured in both {sibling} (included first) and {pam_path}. "
                f"Consider managing all entries in {sibling} with --file {sibling}.",
            )

        first_mode, second_mode = precedence[0], precedence[1]
        if (
            second_mode in sibling_active
            and first_mode in target_active
            and first_mode not in sibling_active
        ):
            first_label = AUTH_MODES[first_mode].label
            second_label = AUTH_MODES[second_mode].label
            warnings.append(
                f"Cross-file precedence conflict: {sibling} runs before {pam_path} via "
                f"'auth include {include_name}', so {second_label} in {sibling} will preempt "
                f"{first_label} in {pam_path}. Move both to {sibling} or remove {second_label} "
                f"from {sibling}.",
            )

    return tuple(warnings)


def load_pam_content(path: Path, *, allow_create_sudo_local: bool = False) -> str:
    """Read a PAM file, optionally seeding a missing ``sudo_local`` from its template.

    Args:
        path: Target PAM file path.
        allow_create_sudo_local: If ``True`` and ``path.name == "sudo_local"`` does not yet
            exist, seed initial content from a sibling ``sudo_local.template`` when present.

    Returns:
        Text content of the PAM file.

    Raises:
        PamConfigError: If the file does not exist (and cannot be seeded) or is not a file.
    """
    if not path.exists():
        if allow_create_sudo_local and path.name == "sudo_local":
            template = path.parent / "sudo_local.template"
            if template.is_file():
                return template.read_text(encoding="utf-8")
            return "# sudo_local: local config file which survives system update\n"
        msg = f"{path}: does not exist"
        raise PamConfigError(msg)

    if not path.is_file():
        msg = f"{path}: not a regular file"
        raise PamConfigError(msg)

    return path.read_text(encoding="utf-8")


def write_pam_file(path: Path, content: str) -> None:
    """Write updated PAM content while preserving macOS PAM file permissions.

    Args:
        path: Destination PAM file path.
        content: Complete text content to write.
    """
    existed = path.exists()
    original_mode = stat.S_IMODE(path.stat().st_mode) if existed else PAM_FILE_MODE
    path.write_text(content, encoding="utf-8")
    if not existed or stat.S_IMODE(path.stat().st_mode) != original_mode:
        path.chmod(original_mode)


def fix_pam_file(
    path: Path,
    requested_modes: Sequence[AuthModeName],
    *,
    precedence: PrecedenceOrder = DEFAULT_PRECEDENCE,
    watch_options: WatchOptions | None = None,
) -> PamFixResult:
    """Inspect and remediate a PAM configuration file on disk.

    Args:
        path: Target PAM file path.
        requested_modes: Modes to ensure are enabled and properly ordered.
        precedence: Desired relative order for managed auth modes.
        watch_options: Optional explicit overrides for ``watch``.

    Returns:
        A :class:`PamFixResult` detailing before/after states and whether the file changed.
    """
    opts = watch_options or WatchOptions()
    before = load_pam_content(path, allow_create_sudo_local=True)
    inspection_before = inspect_pam(
        before,
        requested_modes,
        path=path,
        precedence=precedence,
        watch_options=opts,
    )
    after, changed = apply_pam_fix(
        before,
        requested_modes,
        path=path,
        precedence=precedence,
        watch_options=opts,
    )
    if changed or not path.exists():
        write_pam_file(path, after)
        changed = True

    inspection_after = inspect_pam(
        after,
        requested_modes,
        path=path,
        precedence=precedence,
        watch_options=opts,
    )
    return PamFixResult(
        path=path,
        changed=changed,
        before_content=before,
        after_content=after,
        inspection_before=inspection_before,
        inspection_after=inspection_after,
    )
