# Copyright (c) 2023-2026 Paul Durivage <pauldurivage+github@gmail.com>
"""Rich terminal presentation layer for ``pam_tid``."""

from __future__ import annotations

import difflib
from typing import TYPE_CHECKING, Final

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table
from rich.text import Text

if TYPE_CHECKING:
    from collections.abc import Sequence
    from pathlib import Path

    from pam_tid.pam import ModeStatus, PamFixResult, PamInspection

_STATUS_BADGES: Final[dict[ModeStatus, tuple[str, str]]] = {
    "enabled": ("✓ Enabled", "bold green"),
    "missing": ("✗ Missing", "bold red"),
    "misordered": ("⚠ Misordered", "bold yellow"),
    "duplicate": ("⚠ Duplicate", "bold yellow"),
    "mismatch": ("⚠ Mismatch", "bold yellow"),
    "unavailable": ("- Unavailable", "dim"),
}


class UiReporter:
    """Structured Rich console reporter with strict stdout/stderr separation."""

    def __init__(
        self,
        *,
        quiet: bool = False,
        no_color: bool = False,
        out_console: Console | None = None,
        err_console: Console | None = None,
    ) -> None:
        """Initialize the reporter.

        Args:
            quiet: Suppress non-error informational output and warnings.
            no_color: Disable ANSI color output.
            out_console: Optional preconfigured stdout console (useful in tests).
            err_console: Optional preconfigured stderr console (useful in tests).
        """
        self.quiet = quiet
        self.out = out_console or Console(no_color=no_color)
        self.err = err_console or Console(stderr=True, no_color=no_color)

    def render_pam_status(self, inspection: PamInspection) -> None:
        """Render a formatted Rich status table for a PAM inspection result.

        Args:
            inspection: Result returned by :func:`pam_tid.pam.inspect_pam`.
        """
        if self.quiet:
            return

        precedence_text = " -> ".join(inspection.precedence)
        table = Table(
            title=f"PAM Sudo Auth Status ({inspection.path})",
            caption=f"Effective precedence: {precedence_text}",
            box=box.ROUNDED,
            header_style="bold cyan",
            border_style="bright_blue",
            expand=False,
        )
        table.add_column("Mode", style="bold white", no_wrap=True)
        table.add_column("Status", no_wrap=True)
        table.add_column("Line", justify="right", style="dim", no_wrap=True)
        table.add_column("Directive / Detail")

        for item in inspection.mode_results:
            badge_label, badge_style = _STATUS_BADGES[item.status]
            line_col = str(item.line_number) if item.line_number is not None else "-"
            detail_col = (
                item.line_text
                if item.status == "enabled" and item.line_text is not None
                else (
                    f"{item.line_text} ({item.detail})"
                    if item.line_text is not None
                    else item.detail
                )
            )
            table.add_row(
                item.label,
                Text(badge_label, style=badge_style),
                line_col,
                detail_col,
            )

        self.out.print(table)

        if inspection.issues:
            bullets = "\n".join(f"• {issue}" for issue in inspection.issues)
            self.err.print(
                Panel(
                    bullets,
                    title="[bold red]Compliance Issues[/bold red]",
                    border_style="red",
                    expand=False,
                ),
            )

    def render_pam_fix(self, result: PamFixResult) -> None:
        """Render the remediation outcome and a colorized diff when modified.

        Args:
            result: Result returned by :func:`pam_tid.pam.fix_pam_file`.
        """
        if self.quiet:
            return

        if not result.changed:
            self.render_success(f"{result.path} is already compliant; no changes needed.")
            self.render_pam_status(result.inspection_after)
            return

        self.render_success(f"Updated {result.path}.")
        diff_lines = list(
            difflib.unified_diff(
                result.before_content.splitlines(keepends=True),
                result.after_content.splitlines(keepends=True),
                fromfile=f"{result.path} (before)",
                tofile=f"{result.path} (after)",
                n=2,
            ),
        )
        if diff_lines:
            diff_text = "".join(diff_lines).rstrip("\n")
            self.out.print(
                Panel(
                    Syntax(diff_text, "diff", theme="ansi_dark", word_wrap=False),
                    title="[bold green]PAM Changes[/bold green]",
                    border_style="green",
                    expand=False,
                ),
            )
        self.render_pam_status(result.inspection_after)

    def render_warnings(self, warnings: Sequence[str], *, title: str = "Warning") -> None:
        """Render one or more non-fatal warnings in a yellow panel on stderr.

        Args:
            warnings: Warning messages to display.
            title: Panel header title.
        """
        if self.quiet or not warnings:
            return

        body = "\n".join(f"• {warning}" for warning in warnings)
        self.err.print(
            Panel(
                body,
                title=f"[bold yellow]{title}[/bold yellow]",
                border_style="yellow",
                expand=False,
            ),
        )

    def render_error(self, message: str, *, hint: str | None = None) -> None:
        """Render an error panel on stderr (never suppressed by ``quiet``).

        Args:
            message: Primary error description.
            hint: Optional remediation hint displayed below the error.
        """
        body = Text(message, style="bold red")
        if hint is not None:
            body.append(f"\n\nHint: {hint}", style="yellow")
        self.err.print(
            Panel(
                body,
                title="[bold red]Error[/bold red]",
                border_style="red",
                expand=False,
            ),
        )

    def render_profile_preview(self, rc_path: Path, shell: str, block: str) -> None:
        """Display a syntax-highlighted preview of a managed shell profile block.

        Args:
            rc_path: Target shell RC file path.
            shell: Shell lexer name (``zsh``, ``bash``, or ``fish``).
            block: Rendered managed block content.
        """
        if self.quiet:
            return

        if shell == "xonsh":
            lexer = "python"
        elif shell == "fish":
            lexer = "fish"
        else:
            lexer = "bash"
        self.out.print(
            Panel(
                Syntax(block.rstrip("\n"), lexer, theme="ansi_dark", word_wrap=False),
                title=f"[bold cyan]Shell Profile Preview ({rc_path})[/bold cyan]",
                border_style="cyan",
                expand=False,
            ),
        )

    def render_success(self, message: str) -> None:
        """Print a styled success message to stdout unless quiet.

        Args:
            message: Message to display.
        """
        if not self.quiet:
            self.out.print(Text(f"✓ {message}", style="bold green"))

    def render_info(self, message: str) -> None:
        """Print a styled informational message to stdout unless quiet.

        Args:
            message: Message to display.
        """
        if not self.quiet:
            self.out.print(Text(f"▸ {message}", style="cyan"))
