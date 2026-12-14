# Copyright (c) 2023-2026 Paul Durivage <pauldurivage+github@gmail.com>
"""Command-line interface for ``pam_tid``."""

from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Final, Literal

from pam_tid import __version__
from pam_tid.completion import (
    check_completion,
    generate_completion,
    install_completion,
    uninstall_completion,
)
from pam_tid.pam import (
    DEFAULT_PAM_FILE,
    DEFAULT_PRECEDENCE,
    ModeInspection,
    ModeSelection,
    PamConfigError,
    PamFixResult,
    PamInspection,
    PrecedenceOrder,
    WatchOptions,
    check_included_files,
    expand_mode_selection,
    find_homebrew_watch_binary,
    find_watch_binary,
    fix_pam_file,
    inspect_pam,
    load_pam_content,
    parse_precedence,
    remove_mode_from_pam_file,
)
from pam_tid.profile import (
    SUPPORTED_SHELLS,
    ProfileError,
    ProfileOptions,
    ShellName,
    check_profile,
    default_rc_file,
    detect_shell,
    find_unmanaged_sudo_definitions,
    install_profile,
    parse_shell_name,
    render_profile_block,
    uninstall_profile,
)
from pam_tid.ui import UiReporter

if TYPE_CHECKING:
    from collections.abc import Sequence

EXIT_OK: Final[int] = 0
EXIT_NON_COMPLIANT: Final[int] = 1
EXIT_STRICT_WARNING: Final[int] = 2

SubcommandName = Literal["tid", "watch", "all", "profile", "completion"]


class CliNamespace(argparse.Namespace):
    """Typed argparse namespace avoiding untyped dynamic attribute lookups."""

    command: str = ""
    no_color: bool = False
    check: bool = False
    remove: bool = False
    file: str = str(DEFAULT_PAM_FILE)
    precedence: str = ",".join(DEFAULT_PRECEDENCE)
    module_path: str | None = None
    reason: str | None = None
    skip_binary_check: bool = False
    quiet: bool = False
    strict: bool = False
    shell: str | None = None
    rc_file: str | None = None
    mode: str = "all"
    bin_path: str | None = None
    with_completion: bool = False
    uninstall: bool = False
    dry_run: bool = False
    install: bool = False
    path: str | None = None
    completion_shell: str = ""


@dataclass(frozen=True, slots=True)
class PamCommandArgs:
    """Validated arguments for ``tid``, ``watch``, and ``all`` subcommands."""

    selection: ModeSelection
    check: bool
    remove: bool
    pam_file: Path
    precedence: PrecedenceOrder
    watch_options: WatchOptions
    skip_binary_check: bool
    quiet: bool
    strict: bool


def _add_common_pam_args(
    parser: argparse.ArgumentParser,
    *,
    include_watch_opts: bool,
    allow_remove: bool,
) -> None:
    """Attach shared PAM inspection and remediation arguments to a subparser."""
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument(
        "--check",
        action="store_true",
        help="Check PAM compliance without modifying the file (exit 0 if compliant, 1 otherwise).",
    )
    if allow_remove:
        actions.add_argument(
            "--remove",
            action="store_true",
            help="Remove this mode from the PAM file without affecting other modes.",
        )
    parser.add_argument(
        "--file",
        default=str(DEFAULT_PAM_FILE),
        help=f"Target PAM configuration file (default: {DEFAULT_PAM_FILE}).",
    )
    parser.add_argument(
        "--precedence",
        default=",".join(DEFAULT_PRECEDENCE),
        help="Comma-separated auth precedence order (default: tid,watch).",
    )
    if include_watch_opts:
        parser.add_argument(
            "--module-path",
            default=None,
            help="Custom pam_watchid module path (e.g. /usr/local/lib/pam/pam_watchid.so.2).",
        )
        parser.add_argument(
            "--reason",
            default=None,
            help="Optional Apple Watch prompt reason (e.g. 'execute a command as root').",
        )
        parser.add_argument(
            "--skip-binary-check",
            action="store_true",
            help="Skip checking disk for the compiled pam_watchid shared library.",
        )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress non-error output and warnings (ideal for shell sudo wrappers).",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 2 when warnings (missing watch binary or sudo_local conflicts) occur.",
    )


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level ``pam_tid`` argument parser.

    Returns:
        Configured :class:`argparse.ArgumentParser`.
    """
    parser = argparse.ArgumentParser(
        prog="pam_tid",
        description="Manage macOS Touch ID and Apple Watch PAM authentication for sudo.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colors in terminal output.",
    )

    subparsers = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    tid_parser = subparsers.add_parser(
        "tid",
        help="Check or fix Touch ID (pam_tid.so) for sudo.",
        description="Check or fix Touch ID (pam_tid.so) PAM configuration for sudo.",
    )
    _add_common_pam_args(tid_parser, include_watch_opts=False, allow_remove=True)

    watch_parser = subparsers.add_parser(
        "watch",
        help="Check or fix Apple Watch (pam_watchid.so) for sudo without negating Touch ID.",
        description="Check or fix Apple Watch (pam_watchid.so) while preserving Touch ID.",
    )
    _add_common_pam_args(watch_parser, include_watch_opts=True, allow_remove=True)

    all_parser = subparsers.add_parser(
        "all",
        help="Check or fix both Touch ID and Apple Watch in precedence order.",
        description="Check or fix all biometric/watch PAM modes with enforced precedence.",
    )
    _add_common_pam_args(all_parser, include_watch_opts=True, allow_remove=False)

    profile_parser = subparsers.add_parser(
        "profile",
        help="Install, check, preview, or remove the sudo wrapper in your shell profile.",
        description="Manage the pam_tid sudo wrapper block in zsh, bash, fish, or xonsh RC files.",
    )
    profile_parser.add_argument(
        "--shell",
        choices=SUPPORTED_SHELLS,
        default=None,
        help="Target shell (auto-detected from $SHELL when omitted).",
    )
    profile_parser.add_argument(
        "--rc-file",
        default=None,
        help="Explicit shell RC file path (defaults to standard RC for the shell).",
    )
    profile_parser.add_argument(
        "--mode",
        choices=("tid", "watch", "all"),
        default="all",
        help="Auth mode invoked by the generated sudo wrapper (default: all).",
    )
    profile_parser.add_argument(
        "--file",
        default=str(DEFAULT_PAM_FILE),
        help=f"PAM file forwarded to the sudo wrapper (default: {DEFAULT_PAM_FILE}).",
    )
    profile_parser.add_argument(
        "--precedence",
        default=",".join(DEFAULT_PRECEDENCE),
        help="Auth precedence forwarded to the sudo wrapper (default: tid,watch).",
    )
    profile_parser.add_argument(
        "--module-path",
        default=None,
        help="Custom pam_watchid module path forwarded to the sudo wrapper.",
    )
    profile_parser.add_argument(
        "--reason",
        default=None,
        help="Custom Apple Watch prompt reason forwarded to the sudo wrapper.",
    )
    profile_parser.add_argument(
        "--bin-path",
        default=None,
        help="Explicit pam_tid executable path embedded in the shell snippet.",
    )
    profile_parser.add_argument(
        "--with-completion",
        action="store_true",
        help="Also load pam_tid shell completions inside the managed profile block.",
    )
    profile_actions = profile_parser.add_mutually_exclusive_group()
    profile_actions.add_argument(
        "--check",
        action="store_true",
        help="Check whether the managed profile block is installed and up to date.",
    )
    profile_actions.add_argument(
        "--uninstall",
        action="store_true",
        help="Remove the managed profile block from the shell RC file.",
    )
    profile_actions.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview the managed profile block without writing changes.",
    )
    profile_parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress non-error output.",
    )

    completion_parser = subparsers.add_parser(
        "completion",
        help="Print or install native shell completion scripts.",
        description="Generate, install, check, or remove completions for zsh, bash, fish, xonsh.",
    )
    completion_parser.add_argument(
        "completion_shell",
        choices=SUPPORTED_SHELLS,
        metavar="SHELL",
        help="Target shell (zsh, bash, fish, or xonsh).",
    )
    comp_actions = completion_parser.add_mutually_exclusive_group()
    comp_actions.add_argument(
        "--install",
        action="store_true",
        help="Install the completion script into the shell's user completion directory.",
    )
    comp_actions.add_argument(
        "--check",
        action="store_true",
        help="Check whether the installed completion script matches the current CLI.",
    )
    comp_actions.add_argument(
        "--uninstall",
        action="store_true",
        help="Remove the installed completion script.",
    )
    completion_parser.add_argument(
        "--path",
        default=None,
        help="Custom destination file path for --install, --check, or --uninstall.",
    )
    completion_parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress non-error output.",
    )

    return parser


def _parse_mode_selection(raw: str) -> ModeSelection:
    """Narrow a validated CLI mode string to :data:`ModeSelection`.

    Returns:
        Concrete :data:`ModeSelection` literal.
    """
    if raw == "tid":
        return "tid"
    if raw == "watch":
        return "watch"
    return "all"


def _missing_watch_binary_hint(module_path: str | None) -> str:
    """Build an actionable hint when the ``pam_watchid`` binary cannot be resolved.

    Returns:
        Human-readable remediation hint.
    """
    if module_path is None:
        homebrew = find_homebrew_watch_binary()
        if homebrew is not None:
            return (
                f"Found {homebrew}, but macOS OpenPAM does not search /opt/homebrew/lib/pam for "
                f"relative names. Re-run with --module-path {homebrew}."
            )
    return (
        "Writing a missing PAM module to /etc/pam.d/sudo causes macOS OpenPAM to fail "
        "initialization and lock out sudo. Install pam-watchid to "
        "/usr/local/lib/pam/pam_watchid.so.2 first, use 'pam_tid tid' for Touch ID only, "
        "or pass --skip-binary-check only for non-system staging files."
    )


def _watch_binary_missing(cmd: PamCommandArgs) -> bool:
    """Return whether ``watch`` is requested and its PAM binary is missing on disk."""
    requested = expand_mode_selection(cmd.selection, cmd.precedence)
    if "watch" not in requested or cmd.skip_binary_check:
        return False
    return find_watch_binary(cmd.watch_options.module_path) is None


def _with_unavailable_watch(inspection: PamInspection) -> PamInspection:
    """Attach an informational unavailable-watch row to an ``all`` inspection.

    Returns:
        Updated :class:`PamInspection` including the unavailable Apple Watch row.
    """
    has_watch = any(item.mode == "watch" for item in inspection.mode_results)
    if has_watch:
        return inspection
    watch_row = ModeInspection(
        mode="watch",
        label="Apple Watch",
        status="unavailable",
        line_number=None,
        line_text=None,
        detail="Binary not installed (skipped)",
    )
    ordered = (
        (*inspection.mode_results, watch_row)
        if inspection.precedence[0] == "tid"
        else (watch_row, *inspection.mode_results)
    )
    return PamInspection(
        path=inspection.path,
        requested_modes=inspection.requested_modes,
        precedence=inspection.precedence,
        mode_results=ordered,
        issues=inspection.issues,
    )


def _handle_pam_check(cmd: PamCommandArgs, ui: UiReporter) -> int:
    """Execute ``--check`` for ``tid``, ``watch``, or ``all``.

    Returns:
        POSIX exit status code.
    """
    content = load_pam_content(cmd.pam_file)
    missing_binary = _watch_binary_missing(cmd)

    # Always inspect for active watch entries so a broken line in /etc/pam.d/sudo is caught.
    probe = inspect_pam(
        content,
        expand_mode_selection(cmd.selection, cmd.precedence),
        path=cmd.pam_file,
        precedence=cmd.precedence,
        watch_options=cmd.watch_options,
    )
    watch_active = any(
        item.mode == "watch" and item.line_number is not None for item in probe.mode_results
    )

    if missing_binary and watch_active:
        ui.render_pam_status(probe)
        ui.render_error(
            f"Broken PAM configuration: pam_watchid is active in {cmd.pam_file}, "
            "but its binary was not found on disk — sudo will fail to initialize PAM.",
            hint=(
                f"Remove it immediately with 'pam_tid watch --remove --file {cmd.pam_file}' "
                "(or via macOS Directory Utility / su if sudo is locked out)."
            ),
        )
        return EXIT_NON_COMPLIANT

    # In 'all' mode, skip watch gracefully when its binary is not installed on this Mac.
    if cmd.selection == "all" and missing_binary:
        effective_requested: tuple[Literal["tid", "watch"], ...] = ("tid",)
        inspection = _with_unavailable_watch(
            inspect_pam(
                content,
                effective_requested,
                path=cmd.pam_file,
                precedence=cmd.precedence,
                watch_options=cmd.watch_options,
            ),
        )
    else:
        effective_requested = expand_mode_selection(cmd.selection, cmd.precedence)
        inspection = probe

    ui.render_pam_status(inspection)

    warnings = list(
        check_included_files(
            cmd.pam_file,
            content,
            effective_requested,
            precedence=cmd.precedence,
        ),
    )
    if missing_binary:
        target_desc = cmd.watch_options.module_path or "pam_watchid.so(.2)"
        warnings.insert(
            0,
            f"Apple Watch PAM binary ({target_desc}) was not found on disk. "
            f"{_missing_watch_binary_hint(cmd.watch_options.module_path)}",
        )

    ui.render_warnings(warnings)
    if not inspection.is_compliant:
        return EXIT_NON_COMPLIANT
    if cmd.strict and warnings:
        return EXIT_STRICT_WARNING
    return EXIT_OK


def _handle_pam_fix(cmd: PamCommandArgs, ui: UiReporter) -> int:
    """Execute PAM remediation for ``tid``, ``watch``, or ``all``.

    Returns:
        POSIX exit status code.
    """
    missing_binary = _watch_binary_missing(cmd)
    if missing_binary and cmd.selection == "watch":
        target_desc = cmd.watch_options.module_path or "pam_watchid.so(.2)"
        ui.render_error(
            f"Refusing to write Apple Watch ({target_desc}) to {cmd.pam_file}: "
            "PAM binary was not found on disk.",
            hint=_missing_watch_binary_hint(cmd.watch_options.module_path),
        )
        return EXIT_NON_COMPLIANT

    if missing_binary and cmd.selection == "all":
        effective_requested: tuple[Literal["tid", "watch"], ...] = ("tid",)
        raw_result = fix_pam_file(
            cmd.pam_file,
            effective_requested,
            precedence=cmd.precedence,
            watch_options=cmd.watch_options,
        )
        result = PamFixResult(
            path=raw_result.path,
            changed=raw_result.changed,
            before_content=raw_result.before_content,
            after_content=raw_result.after_content,
            inspection_before=_with_unavailable_watch(raw_result.inspection_before),
            inspection_after=_with_unavailable_watch(raw_result.inspection_after),
        )
        target_desc = cmd.watch_options.module_path or "pam_watchid.so(.2)"
        skip_msg = (
            f"Skipped Apple Watch ({target_desc}): PAM binary was not found on disk. "
            "Install pam-watchid to /usr/local/lib/pam/pam_watchid.so.2 to auto-enable it."
        )
        warnings = [
            skip_msg,
            *check_included_files(
                cmd.pam_file,
                result.after_content,
                effective_requested,
                precedence=cmd.precedence,
            ),
        ]
    else:
        requested = expand_mode_selection(cmd.selection, cmd.precedence)
        result = fix_pam_file(
            cmd.pam_file,
            requested,
            precedence=cmd.precedence,
            watch_options=cmd.watch_options,
        )
        warnings = list(
            check_included_files(
                cmd.pam_file,
                result.after_content,
                requested,
                precedence=cmd.precedence,
            ),
        )

    ui.render_pam_fix(result)
    ui.render_warnings(warnings)
    if cmd.strict and warnings:
        return EXIT_STRICT_WARNING
    return EXIT_OK


def _handle_pam_command(ns: CliNamespace, ui: UiReporter) -> int:
    """Execute ``tid``, ``watch``, or ``all`` subcommand.

    Returns:
        POSIX exit status code.
    """
    cmd = PamCommandArgs(
        selection=_parse_mode_selection(ns.command),
        check=ns.check,
        remove=ns.remove,
        pam_file=Path(ns.file),
        precedence=parse_precedence(ns.precedence),
        watch_options=WatchOptions(module_path=ns.module_path, reason=ns.reason),
        skip_binary_check=ns.skip_binary_check,
        quiet=ns.quiet,
        strict=ns.strict,
    )

    if cmd.remove:
        mode = "tid" if cmd.selection == "tid" else "watch"
        changed, _, _ = remove_mode_from_pam_file(cmd.pam_file, mode)
        if changed:
            ui.render_success(f"Removed {mode} from {cmd.pam_file}.")
        else:
            ui.render_info(f"Mode {mode} was not present in {cmd.pam_file}.")
        return EXIT_OK

    if cmd.check:
        return _handle_pam_check(cmd, ui)

    return _handle_pam_fix(cmd, ui)


def _handle_profile_command(ns: CliNamespace, ui: UiReporter) -> int:
    """Execute the ``profile`` subcommand.

    Returns:
        POSIX exit status code.
    """
    shell: ShellName = parse_shell_name(ns.shell) if ns.shell is not None else detect_shell()
    rc_file = Path(ns.rc_file).expanduser() if ns.rc_file is not None else default_rc_file(shell)

    if ns.uninstall:
        removed = uninstall_profile(rc_file)
        if removed:
            ui.render_success(f"Removed pam_tid managed block from {rc_file}.")
        else:
            ui.render_info(f"No pam_tid managed block found in {rc_file}.")
        return EXIT_OK

    options = ProfileOptions(
        shell_name=shell,
        rc_file=rc_file,
        mode=_parse_mode_selection(ns.mode),
        pam_file=Path(ns.file),
        precedence=parse_precedence(ns.precedence),
        watch_options=WatchOptions(module_path=ns.module_path, reason=ns.reason),
        bin_path=Path(ns.bin_path).expanduser() if ns.bin_path is not None else None,
        with_completion=ns.with_completion,
    )

    unmanaged_lines = find_unmanaged_sudo_definitions(rc_file)
    profile_warnings: list[str] = []
    if unmanaged_lines:
        lines_str = ", ".join(str(num) for num in unmanaged_lines)
        profile_warnings.append(
            f"Detected unmanaged 'sudo' function definition(s) in {rc_file} (line {lines_str}). "
            "Remove any legacy v1 sudo wrapper to prevent shadowing or recursion, then run "
            "'unset -f sudo' (or 'del aliases[\"sudo\"]' in xonsh) in active shells.",
        )
    if options.mode == "watch" and find_watch_binary(options.watch_options.module_path) is None:
        profile_warnings.append(
            "Apple Watch PAM binary was not found on disk, so a '--mode watch' wrapper "
            "will not be able to auto-enable watch mode until pam-watchid is installed. "
            "Use '--mode tid' or '--mode all' instead.",
        )

    if ns.dry_run:
        block = render_profile_block(options)
        ui.render_profile_preview(rc_file, shell, block)
        ui.render_warnings(profile_warnings)
        return EXIT_OK

    if ns.check:
        ui.render_warnings(profile_warnings)
        if check_profile(options):
            ui.render_success(f"Shell profile block in {rc_file} is installed and up to date.")
            return EXIT_OK
        ui.render_info(f"Shell profile block in {rc_file} is missing or out of date.")
        return EXIT_NON_COMPLIANT

    changed, block = install_profile(options)
    if changed:
        ui.render_success(f"Installed pam_tid sudo wrapper in {rc_file} ({shell}).")
        ui.render_profile_preview(rc_file, shell, block)
        ui.render_info(f"Restart your shell or source {rc_file} to activate.")
    else:
        ui.render_success(f"Shell profile block in {rc_file} is already up to date.")
    ui.render_warnings(profile_warnings)
    return EXIT_OK


def _handle_completion_command(ns: CliNamespace, ui: UiReporter) -> int:
    """Execute the ``completion`` subcommand.

    Returns:
        POSIX exit status code.
    """
    shell = parse_shell_name(ns.completion_shell)
    target_path = Path(ns.path).expanduser() if ns.path is not None else None

    if ns.check:
        if check_completion(shell, target_path=target_path):
            ui.render_success(f"Completion script for {shell} is installed and up to date.")
            return EXIT_OK
        ui.render_info(f"Completion script for {shell} is missing or out of date.")
        return EXIT_NON_COMPLIANT

    if ns.uninstall:
        dest, removed = uninstall_completion(shell, target_path=target_path)
        if removed:
            ui.render_success(f"Removed {shell} completion script at {dest}.")
        else:
            ui.render_info(f"No {shell} completion script found at {dest}.")
        return EXIT_OK

    if ns.install:
        dest, changed = install_completion(shell, target_path=target_path)
        if changed:
            ui.render_success(f"Installed {shell} completion script to {dest}.")
        else:
            ui.render_success(f"Completion script at {dest} is already up to date.")
        if shell == "zsh":
            ui.render_info(
                f"Ensure {dest.parent} is in your fpath before compinit, or use "
                "'eval \"$(pam_tid completion zsh)\"' in ~/.zshrc.",
            )
        elif shell == "xonsh":
            ui.render_info(
                f"Xonsh automatically loads {dest} from rc.d on startup, or run "
                "'execx($(pam_tid completion xonsh))' in the current session.",
            )
        return EXIT_OK

    # Raw stdout output for eval/source/redirection without ANSI formatting.
    sys.stdout.write(generate_completion(shell))
    return EXIT_OK


def main(argv: Sequence[str] | None = None, *, ui: UiReporter | None = None) -> int:
    """Run the ``pam_tid`` CLI and return a POSIX exit status code.

    Args:
        argv: Optional explicit argument list (defaults to ``sys.argv[1:]``).
        ui: Optional :class:`UiReporter` instance for testing.

    Returns:
        Exit status code (``0`` success, ``1`` non-compliant/error, ``2`` strict warning).
    """
    parser = build_parser()
    ns = parser.parse_args(list(argv) if argv is not None else None, namespace=CliNamespace())
    reporter = ui if ui is not None else UiReporter(quiet=ns.quiet, no_color=ns.no_color)

    try:
        if ns.command in {"tid", "watch", "all"}:
            return _handle_pam_command(ns, reporter)
        if ns.command == "profile":
            return _handle_profile_command(ns, reporter)
        if ns.command == "completion":
            return _handle_completion_command(ns, reporter)
    except PermissionError as exc:
        reporter.render_error(
            f"Permission denied: {exc}",
            hint="Re-run with sudo when modifying system PAM files.",
        )
        return EXIT_NON_COMPLIANT
    except (PamConfigError, ProfileError, OSError) as exc:
        reporter.render_error(str(exc))
        return EXIT_NON_COMPLIANT

    reporter.render_error(f"Unknown command: {ns.command}")
    return EXIT_NON_COMPLIANT
