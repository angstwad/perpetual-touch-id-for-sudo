# Copyright (c) 2023-2026 Paul Durivage <pauldurivage+github@gmail.com>
"""Unit tests for shell profile detection, rendering, installation, and removal."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from pam_tid.pam import WatchOptions
from pam_tid.profile import (
    BLOCK_END,
    BLOCK_START,
    ProfileOptions,
    UnsupportedShellError,
    check_profile,
    default_rc_file,
    detect_shell,
    find_unmanaged_sudo_definitions,
    install_profile,
    render_profile_block,
    uninstall_profile,
)


class TestShellDetection(unittest.TestCase):
    """Tests for shell and RC path resolution."""

    def test_detect_shell_from_env(self) -> None:
        """Detects zsh, bash, fish, xonsh, defaults to zsh, and rejects unknown shells."""
        self.assertEqual(detect_shell({"SHELL": "/bin/zsh"}), "zsh")
        self.assertEqual(detect_shell({"SHELL": "/opt/homebrew/bin/bash"}), "bash")
        self.assertEqual(detect_shell({"SHELL": "/opt/homebrew/bin/fish"}), "fish")
        self.assertEqual(detect_shell({"SHELL": "/Users/test/.local/bin/xonsh"}), "xonsh")
        self.assertEqual(detect_shell({}), "zsh")
        with self.assertRaises(UnsupportedShellError):
            detect_shell({"SHELL": "/bin/csh"})

    def test_default_rc_file_paths(self) -> None:
        """Respects ZDOTDIR, XDG_CONFIG_HOME, and bash_profile fallback."""
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            self.assertEqual(default_rc_file("zsh", home=home, env={}), home / ".zshrc")
            zdot = home / "zdot"
            self.assertEqual(
                default_rc_file("zsh", home=home, env={"ZDOTDIR": str(zdot)}),
                zdot / ".zshrc",
            )
            self.assertEqual(default_rc_file("bash", home=home, env={}), home / ".bashrc")

            bash_profile = home / ".bash_profile"
            bash_profile.write_text("# profile\n", encoding="utf-8")
            self.assertEqual(default_rc_file("bash", home=home, env={}), bash_profile)

            xdg = home / "xdg"
            self.assertEqual(
                default_rc_file("fish", home=home, env={"XDG_CONFIG_HOME": str(xdg)}),
                xdg / "fish" / "config.fish",
            )
            self.assertEqual(default_rc_file("xonsh", home=home, env={}), home / ".xonshrc")

            xonsh_xdg = xdg / "xonsh" / "rc.xsh"
            xonsh_xdg.parent.mkdir(parents=True)
            xonsh_xdg.write_text("# xonsh\n", encoding="utf-8")
            self.assertEqual(
                default_rc_file("xonsh", home=home, env={"XDG_CONFIG_HOME": str(xdg)}),
                xonsh_xdg,
            )


class TestProfileManagement(unittest.TestCase):
    """Tests for rendering, installing, checking, updating, and removing profile blocks."""

    def test_render_posix_and_fish_blocks_with_options(self) -> None:
        """Renders properly quoted wrappers and optional completion lines for all shells."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            opts_zsh = ProfileOptions(
                shell_name="zsh",
                rc_file=root / ".zshrc",
                mode="all",
                pam_file=Path("/etc/pam.d/sudo_local"),
                precedence=("watch", "tid"),
                watch_options=WatchOptions(reason="execute as root"),
                bin_path=Path("/usr/local/bin/pam_tid"),
                with_completion=True,
            )
            zsh_block = render_profile_block(opts_zsh)
            self.assertIn("sudo() {", zsh_block)
            self.assertIn("--file /etc/pam.d/sudo_local", zsh_block)
            self.assertIn("--precedence watch,tid", zsh_block)
            self.assertIn("--reason 'execute as root'", zsh_block)
            self.assertIn('eval "$(/usr/local/bin/pam_tid completion zsh)"', zsh_block)
            self.assertIn('    "${_sudo_bin}" "$@"', zsh_block)
            self.assertIn("_PAM_TID_WRAPPER_ACTIVE", zsh_block)

            opts_fish = ProfileOptions(
                shell_name="fish",
                rc_file=root / "config.fish",
                mode="watch",
                bin_path=Path("/usr/local/bin/pam_tid"),
                with_completion=True,
            )
            fish_block = render_profile_block(opts_fish)
            self.assertIn("function sudo --wraps=/usr/bin/sudo", fish_block)
            self.assertIn(
                "if not '/usr/local/bin/pam_tid' 'watch' '--check' '--quiet'",
                fish_block,
            )
            self.assertIn("'/usr/local/bin/pam_tid' 'completion' 'fish' | source", fish_block)

            opts_xonsh = ProfileOptions(
                shell_name="xonsh",
                rc_file=root / ".xonshrc",
                mode="all",
                bin_path=Path("/usr/local/bin/pam_tid"),
                with_completion=True,
            )
            xonsh_block = render_profile_block(opts_xonsh)
            self.assertIn('aliases["sudo"] = _pam_tid_sudo', xonsh_block)
            self.assertIn("@unthreadable", xonsh_block)
            self.assertIn("_PAM_TID_WRAPPER_ACTIVE", xonsh_block)
            self.assertIn("completion', 'xonsh'", xonsh_block)

    def test_install_update_check_uninstall_lifecycle(self) -> None:
        """Installs idempotently, updates in place, and uninstalls without harming user config."""
        with tempfile.TemporaryDirectory() as tmp:
            rc_file = Path(tmp) / ".zshrc"
            rc_file.write_text("export EDITOR=vim\n", encoding="utf-8")

            opts_v1 = ProfileOptions(
                shell_name="zsh",
                rc_file=rc_file,
                mode="tid",
                bin_path=Path("/usr/local/bin/pam_tid"),
            )
            self.assertFalse(check_profile(opts_v1))

            changed, _ = install_profile(opts_v1)
            self.assertTrue(changed)
            self.assertTrue(check_profile(opts_v1))

            changed_again, _ = install_profile(opts_v1)
            self.assertFalse(changed_again)

            opts_v2 = ProfileOptions(
                shell_name="zsh",
                rc_file=rc_file,
                mode="all",
                bin_path=Path("/usr/local/bin/pam_tid"),
                with_completion=True,
            )
            self.assertFalse(check_profile(opts_v2))
            updated, _ = install_profile(opts_v2)
            self.assertTrue(updated)
            self.assertTrue(check_profile(opts_v2))

            content = rc_file.read_text(encoding="utf-8")
            self.assertEqual(content.count(BLOCK_START), 1)
            self.assertEqual(content.count(BLOCK_END), 1)
            self.assertIn("export EDITOR=vim", content)

            removed = uninstall_profile(rc_file)
            self.assertTrue(removed)
            self.assertFalse(check_profile(opts_v2))
            self.assertEqual(rc_file.read_text(encoding="utf-8"), "export EDITOR=vim\n")
            self.assertFalse(uninstall_profile(rc_file))

    def test_detects_unmanaged_legacy_sudo_function(self) -> None:
        """Detects legacy unmanaged sudo wrappers while ignoring managed block and comments."""
        with tempfile.TemporaryDirectory() as tmp:
            rc_file = Path(tmp) / ".zshrc"
            rc_file.write_text(
                "# function sudo { echo commented; }\n"
                "function sudo {\n"
                "    pam_tid --check || echo 'Enabling Touch ID for sudo..'\n"
                "}\n",
                encoding="utf-8",
            )
            self.assertEqual(find_unmanaged_sudo_definitions(rc_file), (2,))

            opts = ProfileOptions(
                shell_name="zsh",
                rc_file=rc_file,
                mode="all",
                bin_path=Path("/usr/local/bin/pam_tid"),
            )
            install_profile(opts)
            # Still flags only the unmanaged legacy definition on line 2, not the managed block.
            self.assertEqual(find_unmanaged_sudo_definitions(rc_file), (2,))

            xonsh_rc = Path(tmp) / ".xonshrc"
            xonsh_rc.write_text(
                'aliases["sudo"] = lambda args: None\n',
                encoding="utf-8",
            )
            self.assertEqual(find_unmanaged_sudo_definitions(xonsh_rc), (1,))


if __name__ == "__main__":
    unittest.main()
