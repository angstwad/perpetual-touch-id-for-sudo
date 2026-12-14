# Copyright (c) 2023-2026 Paul Durivage <pauldurivage+github@gmail.com>
"""Unit tests for shell completion script generation and installation."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from pam_tid.completion import (
    check_completion,
    default_completion_path,
    generate_completion,
    install_completion,
    uninstall_completion,
)
from pam_tid.profile import SUPPORTED_SHELLS


class TestCompletions(unittest.TestCase):
    """Tests for completion generation and lifecycle across zsh, bash, and fish."""

    def test_all_shells_contain_subcommands_and_flags(self) -> None:
        """Each generated script references every subcommand and key flags."""
        common_tokens = ("tid", "watch", "all", "profile", "completion")
        for shell in SUPPORTED_SHELLS:
            script = generate_completion(shell)
            for token in common_tokens:
                self.assertIn(token, script)
            if shell == "fish":
                self.assertIn("-l precedence", script)
                self.assertIn("-l check", script)
            else:
                self.assertIn("--precedence", script)
                self.assertIn("--check", script)
            self.assertNotIn("\x1b[", script)

    def test_default_completion_paths(self) -> None:
        """Resolves expected standard completion file locations for each shell."""
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            self.assertEqual(
                default_completion_path("zsh", home=home, env={}),
                home / ".zsh" / "completions" / "_pam_tid",
            )
            self.assertEqual(
                default_completion_path("bash", home=home, env={}),
                home / ".local" / "share" / "bash-completion" / "completions" / "pam_tid",
            )
            self.assertEqual(
                default_completion_path("fish", home=home, env={}),
                home / ".config" / "fish" / "completions" / "pam_tid.fish",
            )
            self.assertEqual(
                default_completion_path("xonsh", home=home, env={}),
                home / ".config" / "xonsh" / "rc.d" / "pam_tid.xsh",
            )

    def test_install_check_uninstall_lifecycle(self) -> None:
        """Installs idempotently, checks staleness, and uninstalls cleanly."""
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "completions" / "_pam_tid"
            self.assertFalse(check_completion("zsh", target_path=dest))

            written_path, changed = install_completion("zsh", target_path=dest)
            self.assertEqual(written_path, dest)
            self.assertTrue(changed)
            self.assertTrue(check_completion("zsh", target_path=dest))

            _, changed_again = install_completion("zsh", target_path=dest)
            self.assertFalse(changed_again)

            dest.write_text("# outdated\n", encoding="utf-8")
            self.assertFalse(check_completion("zsh", target_path=dest))

            _, removed = uninstall_completion("zsh", target_path=dest)
            self.assertTrue(removed)
            self.assertFalse(dest.exists())
            _, removed_again = uninstall_completion("zsh", target_path=dest)
            self.assertFalse(removed_again)


if __name__ == "__main__":
    unittest.main()
