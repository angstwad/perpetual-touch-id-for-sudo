# Copyright (c) 2023-2026 Paul Durivage <pauldurivage+github@gmail.com>
"""End-to-end CLI integration tests for ``pam_tid``."""

from __future__ import annotations

import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from rich.console import Console

from pam_tid.cli import EXIT_NON_COMPLIANT, EXIT_OK, EXIT_STRICT_WARNING, main
from pam_tid.ui import UiReporter

SAMPLE_SUDO = """\
# sudo: auth account password session
auth       include        sudo_local
auth       sufficient     pam_smartcard.so
auth       required       pam_opendirectory.so
"""


def _make_captured_ui(*, quiet: bool = False) -> tuple[UiReporter, io.StringIO, io.StringIO]:
    """Create a no-color UiReporter writing to in-memory StringIO buffers.

    Returns:
        Tuple of ``(reporter, stdout_buffer, stderr_buffer)``.
    """
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    ui = UiReporter(
        quiet=quiet,
        no_color=True,
        out_console=Console(file=out_buf, no_color=True, width=200),
        err_console=Console(file=err_buf, no_color=True, width=200),
    )
    return ui, out_buf, err_buf


class TestCliIntegration(unittest.TestCase):
    """End-to-end tests exercising CLI subcommands, exit codes, and Rich output."""

    def test_tid_watch_all_workflow(self) -> None:
        """Exercises tid, watch, and all subcommands sequentially on a temporary PAM file."""
        with tempfile.TemporaryDirectory() as tmp:
            sudo_path = Path(tmp) / "sudo"
            sudo_path.write_text(SAMPLE_SUDO, encoding="utf-8")

            ui, out_buf, _ = _make_captured_ui()
            rc = main(["tid", "--check", "--file", str(sudo_path)], ui=ui)
            self.assertEqual(rc, EXIT_NON_COMPLIANT)
            self.assertIn("Touch ID", out_buf.getvalue())

            ui, out_buf, _ = _make_captured_ui()
            rc = main(["tid", "--file", str(sudo_path)], ui=ui)
            self.assertEqual(rc, EXIT_OK)
            self.assertIn("Updated", out_buf.getvalue())

            ui, _, _ = _make_captured_ui()
            self.assertEqual(main(["tid", "--check", "--file", str(sudo_path)], ui=ui), EXIT_OK)

            ui, _, err_buf = _make_captured_ui()
            rc = main(["watch", "--file", str(sudo_path), "--skip-binary-check"], ui=ui)
            self.assertEqual(rc, EXIT_OK)
            self.assertEqual(err_buf.getvalue(), "")

            ui, _, _ = _make_captured_ui()
            rc = main(["all", "--check", "--file", str(sudo_path), "--skip-binary-check"], ui=ui)
            self.assertEqual(rc, EXIT_OK)

    def test_watch_refuses_to_write_when_binary_missing(self) -> None:
        """Refuses to write pam_watchid.so when binary is missing on disk to prevent lockout."""
        with tempfile.TemporaryDirectory() as tmp:
            sudo_path = Path(tmp) / "sudo"
            sudo_path.write_text(SAMPLE_SUDO, encoding="utf-8")
            missing_module = str(Path(tmp) / "missing_watchid.so")

            ui, _, err_buf = _make_captured_ui()
            rc = main(
                ["watch", "--file", str(sudo_path), "--module-path", missing_module],
                ui=ui,
            )
            self.assertEqual(rc, EXIT_NON_COMPLIANT)
            self.assertIn("Refusing to write Apple Watch", err_buf.getvalue())
            self.assertEqual(sudo_path.read_text(encoding="utf-8"), SAMPLE_SUDO)

    def test_all_skips_missing_watch_binary_and_stays_silent_when_tid_enabled(self) -> None:
        """In all mode with missing watch binary, fixes tid cleanly and passes quiet checks."""
        with tempfile.TemporaryDirectory() as tmp:
            sudo_path = Path(tmp) / "sudo"
            sudo_path.write_text(SAMPLE_SUDO, encoding="utf-8")
            missing_module = str(Path(tmp) / "pam_watchid.so")

            ui, out_buf, err_buf = _make_captured_ui()
            rc = main(
                ["all", "--file", str(sudo_path), "--module-path", missing_module],
                ui=ui,
            )
            self.assertEqual(rc, EXIT_OK)
            self.assertIn("Unavailable", out_buf.getvalue())
            self.assertIn("Skipped Apple Watch", err_buf.getvalue())
            updated = sudo_path.read_text(encoding="utf-8")
            self.assertIn("auth sufficient pam_tid.so", updated)
            self.assertNotIn("pam_watchid", updated)

            # Subsequent quiet --check succeeds with zero output (no wrapper spam!).
            ui_q, out_q, err_q = _make_captured_ui(quiet=True)
            rc_q = main(
                [
                    "all",
                    "--check",
                    "--quiet",
                    "--file",
                    str(sudo_path),
                    "--module-path",
                    missing_module,
                ],
                ui=ui_q,
            )
            self.assertEqual(rc_q, EXIT_OK)
            self.assertEqual(out_q.getvalue(), "")
            self.assertEqual(err_q.getvalue(), "")

            # Under --strict, the missing binary warning still escalates to exit code 2.
            ui_s, _, _ = _make_captured_ui(quiet=True)
            rc_s = main(
                [
                    "all",
                    "--check",
                    "--strict",
                    "--file",
                    str(sudo_path),
                    "--module-path",
                    missing_module,
                ],
                ui=ui_s,
            )
            self.assertEqual(rc_s, EXIT_STRICT_WARNING)

    def test_watch_check_flags_active_entry_with_missing_binary_and_remove_cleans_it(self) -> None:
        """Flags broken active pam_watchid entry on --check and cleans it via --remove."""
        with tempfile.TemporaryDirectory() as tmp:
            sudo_path = Path(tmp) / "sudo"
            missing_module = str(Path(tmp) / "pam_watchid.so")
            sudo_path.write_text(
                f"auth sufficient pam_tid.so\nauth sufficient {missing_module}\n",
                encoding="utf-8",
            )

            ui, _, err_buf = _make_captured_ui()
            rc = main(
                ["watch", "--check", "--file", str(sudo_path), "--module-path", missing_module],
                ui=ui,
            )
            self.assertEqual(rc, EXIT_NON_COMPLIANT)
            self.assertIn("Broken PAM configuration", err_buf.getvalue())

            ui, out_buf, _ = _make_captured_ui()
            rc_rm = main(["watch", "--remove", "--file", str(sudo_path)], ui=ui)
            self.assertEqual(rc_rm, EXIT_OK)
            self.assertIn("Removed watch", out_buf.getvalue())
            cleaned = sudo_path.read_text(encoding="utf-8")
            self.assertIn("auth sufficient pam_tid.so", cleaned)
            self.assertNotIn("pam_watchid", cleaned)

    def test_strict_mode_escalates_cross_file_sudo_local_warning(self) -> None:
        """Returns exit code 2 under --strict when sudo_local has a cross-file duplicate."""
        with tempfile.TemporaryDirectory() as tmp:
            pam_dir = Path(tmp)
            sudo_path = pam_dir / "sudo"
            sudo_local_path = pam_dir / "sudo_local"
            sudo_local_path.write_text("auth sufficient pam_tid.so\n", encoding="utf-8")
            sudo_path.write_text(
                "auth include sudo_local\n"
                "auth sufficient pam_tid.so\n"
                "auth required pam_opendirectory.so\n",
                encoding="utf-8",
            )

            ui, _, err_buf = _make_captured_ui()
            rc = main(["tid", "--check", "--file", str(sudo_path), "--strict"], ui=ui)
            self.assertEqual(rc, EXIT_STRICT_WARNING)
            self.assertIn("configured in both", err_buf.getvalue())

    def test_quiet_suppresses_output(self) -> None:
        """Produces no stdout or stderr output when --quiet succeeds."""
        with tempfile.TemporaryDirectory() as tmp:
            sudo_path = Path(tmp) / "sudo"
            sudo_path.write_text("auth sufficient pam_tid.so\n", encoding="utf-8")

            ui, out_buf, err_buf = _make_captured_ui(quiet=True)
            rc = main(["tid", "--check", "--file", str(sudo_path), "--quiet"], ui=ui)
            self.assertEqual(rc, EXIT_OK)
            self.assertEqual(out_buf.getvalue(), "")
            self.assertEqual(err_buf.getvalue(), "")

    def test_profile_dry_run_install_check_uninstall(self) -> None:
        """Exercises profile --dry-run, install, --check, and --uninstall via CLI."""
        with tempfile.TemporaryDirectory() as tmp:
            rc_path = Path(tmp) / ".zshrc"

            ui, out_buf, _ = _make_captured_ui()
            code = main(
                [
                    "profile",
                    "--shell",
                    "zsh",
                    "--rc-file",
                    str(rc_path),
                    "--bin-path",
                    "/usr/local/bin/pam_tid",
                    "--dry-run",
                ],
                ui=ui,
            )
            self.assertEqual(code, EXIT_OK)
            self.assertFalse(rc_path.exists())
            self.assertIn("Shell Profile Preview", out_buf.getvalue())

            ui, _, _ = _make_captured_ui()
            self.assertEqual(
                main(
                    [
                        "profile",
                        "--shell",
                        "zsh",
                        "--rc-file",
                        str(rc_path),
                        "--bin-path",
                        "/usr/local/bin/pam_tid",
                    ],
                    ui=ui,
                ),
                EXIT_OK,
            )
            self.assertTrue(rc_path.is_file())

            ui, _, _ = _make_captured_ui()
            self.assertEqual(
                main(
                    [
                        "profile",
                        "--shell",
                        "zsh",
                        "--rc-file",
                        str(rc_path),
                        "--bin-path",
                        "/usr/local/bin/pam_tid",
                        "--check",
                    ],
                    ui=ui,
                ),
                EXIT_OK,
            )

            ui, _, _ = _make_captured_ui()
            self.assertEqual(
                main(
                    ["profile", "--shell", "zsh", "--rc-file", str(rc_path), "--uninstall"],
                    ui=ui,
                ),
                EXIT_OK,
            )

    def test_completion_raw_stdout_and_install(self) -> None:
        """Outputs raw unstyled completion script on stdout and supports --install/--check."""
        raw_stdout = io.StringIO()
        with redirect_stdout(raw_stdout):
            code = main(["completion", "zsh"])
        self.assertEqual(code, EXIT_OK)
        script = raw_stdout.getvalue()
        self.assertTrue(script.startswith("#compdef pam_tid\n"))
        self.assertNotIn("\x1b[", script)

        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "_pam_tid"
            ui, _, _ = _make_captured_ui()
            self.assertEqual(
                main(["completion", "zsh", "--install", "--path", str(dest)], ui=ui),
                EXIT_OK,
            )
            self.assertEqual(
                main(["completion", "zsh", "--check", "--path", str(dest)], ui=ui),
                EXIT_OK,
            )

    def test_missing_file_returns_error(self) -> None:
        """Prints a Rich error panel and exits 1 when the target PAM file does not exist."""
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does_not_exist"
            ui, _, err_buf = _make_captured_ui()
            code = main(["tid", "--check", "--file", str(missing)], ui=ui)
            self.assertEqual(code, EXIT_NON_COMPLIANT)
            self.assertIn("does not exist", err_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
