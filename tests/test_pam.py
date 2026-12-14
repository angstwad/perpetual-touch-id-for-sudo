# Copyright (c) 2023-2026 Paul Durivage <pauldurivage+github@gmail.com>
"""Unit tests for the core PAM inspection, precedence, and remediation engine."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from pam_tid.pam import (
    PamConfigError,
    PrecedenceError,
    WatchOptions,
    apply_pam_fix,
    check_included_files,
    find_watch_binary,
    fix_pam_file,
    inspect_pam,
    load_pam_content,
    parse_precedence,
    remove_pam_mode,
)

DEFAULT_MACOS_SUDO = """\
# sudo: auth account password session
auth       include        sudo_local
auth       sufficient     pam_smartcard.so
auth       required       pam_opendirectory.so
account    required       pam_permit.so
password   required       pam_deny.so
session    required       pam_permit.so
"""


class TestPrecedenceParsing(unittest.TestCase):
    """Tests for :func:`pam_tid.pam.parse_precedence`."""

    def test_valid_orders(self) -> None:
        """Accepts valid comma-separated orders in both directions."""
        self.assertEqual(parse_precedence("tid,watch"), ("tid", "watch"))
        self.assertEqual(parse_precedence(" watch , tid "), ("watch", "tid"))

    def test_rejects_invalid_orders(self) -> None:
        """Rejects unknown, duplicate, or incomplete mode lists."""
        with self.assertRaises(PrecedenceError):
            parse_precedence("tid,fingerprint")
        with self.assertRaises(PrecedenceError):
            parse_precedence("tid,tid")
        with self.assertRaises(PrecedenceError):
            parse_precedence("tid")


class TestWatchOptions(unittest.TestCase):
    """Tests for :class:`pam_tid.pam.WatchOptions` validation."""

    def test_rejects_unsafe_characters(self) -> None:
        """Rejects whitespace in module_path and quotes/newlines in reason."""
        with self.assertRaises(PamConfigError):
            WatchOptions(module_path="/usr/local/lib/pam/bad path.so")
        with self.assertRaises(PamConfigError):
            WatchOptions(reason='bad "quote"')
        with self.assertRaises(PamConfigError):
            WatchOptions(reason="line1\nline2")


class TestPamEngine(unittest.TestCase):
    """Tests for PAM inspection, non-negation, precedence, and remediation."""

    def test_tid_check_and_fix_on_default_sudo(self) -> None:
        """Inserts pam_tid.so after auth include sudo_local and before pam_smartcard.so."""
        before = inspect_pam(DEFAULT_MACOS_SUDO, ("tid",))
        self.assertFalse(before.is_compliant)

        fixed, changed = apply_pam_fix(DEFAULT_MACOS_SUDO, ("tid",))
        self.assertTrue(changed)
        lines = fixed.splitlines()
        self.assertEqual(lines[1], "auth       include        sudo_local")
        self.assertEqual(lines[2], "auth sufficient pam_tid.so")
        self.assertEqual(lines[3], "auth       sufficient     pam_smartcard.so")

        after = inspect_pam(fixed, ("tid",))
        self.assertTrue(after.is_compliant)

        fixed_again, changed_again = apply_pam_fix(fixed, ("tid",))
        self.assertFalse(changed_again)
        self.assertEqual(fixed_again, fixed)

    def test_watch_does_not_negate_existing_tid_and_respects_precedence(self) -> None:
        """Adding watch preserves pam_tid.so and places pam_watchid.so after it."""
        with_tid, _ = apply_pam_fix(DEFAULT_MACOS_SUDO, ("tid",))
        with_both, changed = apply_pam_fix(with_tid, ("watch",))
        self.assertTrue(changed)

        lines = with_both.splitlines()
        tid_idx = lines.index("auth sufficient pam_tid.so")
        watch_idx = lines.index("auth sufficient pam_watchid.so")
        smartcard_idx = lines.index("auth       sufficient     pam_smartcard.so")
        self.assertLess(tid_idx, watch_idx)
        self.assertLess(watch_idx, smartcard_idx)

        self.assertTrue(inspect_pam(with_both, ("tid",)).is_compliant)
        self.assertTrue(inspect_pam(with_both, ("watch",)).is_compliant)
        self.assertTrue(inspect_pam(with_both, ("tid", "watch")).is_compliant)

    def test_tid_preserves_existing_watch_with_custom_reason(self) -> None:
        """Adding tid preserves an existing watch line including custom reason options."""
        watch_opts = WatchOptions(reason="execute a command as root")
        with_watch, _ = apply_pam_fix(DEFAULT_MACOS_SUDO, ("watch",), watch_options=watch_opts)
        expected_watch = 'auth sufficient pam_watchid.so "reason=execute a command as root"'
        self.assertIn(expected_watch, with_watch)

        with_both, changed = apply_pam_fix(with_watch, ("tid",))
        self.assertTrue(changed)
        lines = with_both.splitlines()
        tid_idx = lines.index("auth sufficient pam_tid.so")
        watch_idx = lines.index(expected_watch)
        self.assertLess(tid_idx, watch_idx)

    def test_inverted_precedence_fails_check_and_reorders_on_fix(self) -> None:
        """Detects watch-before-tid under default precedence and reorders cleanly."""
        inverted = (
            "# sudo\n"
            "auth       include        sudo_local\n"
            'auth sufficient pam_watchid.so "reason=custom"\n'
            "auth sufficient pam_tid.so\n"
            "auth       required       pam_opendirectory.so\n"
        )
        inspection = inspect_pam(inverted, ("watch",), precedence=("tid", "watch"))
        self.assertFalse(inspection.is_compliant)
        self.assertTrue(any("Precedence violation" in issue for issue in inspection.issues))

        fixed, changed = apply_pam_fix(inverted, ("watch",), precedence=("tid", "watch"))
        self.assertTrue(changed)
        lines = fixed.splitlines()
        self.assertLess(
            lines.index("auth sufficient pam_tid.so"),
            lines.index('auth sufficient pam_watchid.so "reason=custom"'),
        )
        self.assertTrue(inspect_pam(fixed, ("tid", "watch")).is_compliant)

    def test_custom_watch_first_precedence(self) -> None:
        """Supports explicit watch,tid precedence ordering."""
        fixed, changed = apply_pam_fix(
            DEFAULT_MACOS_SUDO,
            ("watch", "tid"),
            precedence=("watch", "tid"),
        )
        self.assertTrue(changed)
        lines = fixed.splitlines()
        self.assertLess(
            lines.index("auth sufficient pam_watchid.so"),
            lines.index("auth sufficient pam_tid.so"),
        )
        self.assertTrue(
            inspect_pam(fixed, ("watch", "tid"), precedence=("watch", "tid")).is_compliant,
        )

    def test_pam_reattach_remains_above_biometrics(self) -> None:
        """Keeps pam_reattach.so above pam_tid.so and pam_watchid.so."""
        content = (
            "# sudo\n"
            "auth       optional       pam_reattach.so\n"
            "auth       sufficient     pam_smartcard.so\n"
            "auth       required       pam_opendirectory.so\n"
        )
        fixed, changed = apply_pam_fix(content, ("tid", "watch"))
        self.assertTrue(changed)
        lines = fixed.splitlines()
        reattach_idx = lines.index("auth       optional       pam_reattach.so")
        tid_idx = lines.index("auth sufficient pam_tid.so")
        watch_idx = lines.index("auth sufficient pam_watchid.so")
        self.assertLess(reattach_idx, tid_idx)
        self.assertLess(tid_idx, watch_idx)
        self.assertTrue(inspect_pam(fixed, ("tid", "watch")).is_compliant)

    def test_entry_below_fallback_auth_fails_and_relocates(self) -> None:
        """Flags biometric entry below pam_opendirectory.so and moves it above."""
        broken = (
            "# sudo\nauth       required       pam_opendirectory.so\nauth sufficient pam_tid.so\n"
        )
        self.assertFalse(inspect_pam(broken, ("tid",)).is_compliant)
        fixed, changed = apply_pam_fix(broken, ("tid",))
        self.assertTrue(changed)
        lines = fixed.splitlines()
        self.assertLess(
            lines.index("auth sufficient pam_tid.so"),
            lines.index("auth       required       pam_opendirectory.so"),
        )

    def test_commented_lines_are_ignored(self) -> None:
        """Commented-out PAM lines do not satisfy compliance checks."""
        commented = "#auth sufficient pam_tid.so\n#auth sufficient pam_watchid.so\n"
        self.assertFalse(inspect_pam(commented, ("tid", "watch")).is_compliant)
        fixed, changed = apply_pam_fix(commented, ("tid", "watch"))
        self.assertTrue(changed)
        self.assertTrue(inspect_pam(fixed, ("tid", "watch")).is_compliant)

    def test_duplicate_entries_are_deduplicated(self) -> None:
        """Duplicate active entries fail check and are collapsed on fix."""
        dup = (
            "auth sufficient pam_tid.so\n"
            "auth sufficient pam_tid.so\n"
            "auth required pam_opendirectory.so\n"
        )
        self.assertFalse(inspect_pam(dup, ("tid",)).is_compliant)
        fixed, changed = apply_pam_fix(dup, ("tid",))
        self.assertTrue(changed)
        self.assertEqual(fixed.count("pam_tid.so"), 1)
        self.assertTrue(inspect_pam(fixed, ("tid",)).is_compliant)


class TestWatchBinaryAndCrossFileChecks(unittest.TestCase):
    """Tests for watch binary discovery, sudo_local creation, and cross-file conflicts."""

    def test_find_watch_binary_in_search_dirs_and_abi_fallback(self) -> None:
        """Finds pam_watchid.so.2 via search dirs and .so -> .so.2 absolute path fallback."""
        with tempfile.TemporaryDirectory() as tmp:
            pam_dir = Path(tmp)
            self.assertIsNone(find_watch_binary(search_dirs=(pam_dir,)))

            binary = pam_dir / "pam_watchid.so.2"
            binary.write_bytes(b"")
            self.assertIsNone(find_watch_binary(search_dirs=(pam_dir,)))

            binary.write_bytes(b"binary")
            self.assertEqual(find_watch_binary(search_dirs=(pam_dir,)), binary)

            explicit_so = str(pam_dir / "pam_watchid.so")
            self.assertEqual(find_watch_binary(explicit_so), binary)

    def test_remove_pam_mode_preserves_other_mode(self) -> None:
        """Removes only the targeted mode while leaving other modes intact."""
        both, _ = apply_pam_fix(DEFAULT_MACOS_SUDO, ("tid", "watch"))
        without_watch, changed = remove_pam_mode(both, "watch")
        self.assertTrue(changed)
        self.assertNotIn("pam_watchid.so", without_watch)
        self.assertIn("auth sufficient pam_tid.so", without_watch)

        again, changed_again = remove_pam_mode(without_watch, "watch")
        self.assertFalse(changed_again)
        self.assertEqual(again, without_watch)

    def test_cross_file_sudo_local_conflicts(self) -> None:
        """Warns on cross-file duplicates and watch-in-sudo_local precedence inversion."""
        with tempfile.TemporaryDirectory() as tmp:
            pam_dir = Path(tmp)
            sudo_path = pam_dir / "sudo"
            sudo_local_path = pam_dir / "sudo_local"
            sudo_local_path.write_text("auth sufficient pam_watchid.so\n", encoding="utf-8")
            sudo_content = (
                "auth include sudo_local\n"
                "auth sufficient pam_tid.so\n"
                "auth required pam_opendirectory.so\n"
            )
            sudo_path.write_text(sudo_content, encoding="utf-8")

            warnings = check_included_files(
                sudo_path,
                sudo_content,
                ("tid",),
                precedence=("tid", "watch"),
            )
            self.assertTrue(any("Cross-file precedence conflict" in w for w in warnings))

    def test_seed_missing_sudo_local_from_template(self) -> None:
        """Seeds a new sudo_local from sibling sudo_local.template when fixing."""
        with tempfile.TemporaryDirectory() as tmp:
            pam_dir = Path(tmp)
            template = pam_dir / "sudo_local.template"
            template.write_text(
                "# template header\n#auth sufficient pam_tid.so\n",
                encoding="utf-8",
            )
            sudo_local = pam_dir / "sudo_local"

            with self.assertRaises(PamConfigError):
                load_pam_content(sudo_local, allow_create_sudo_local=False)

            result = fix_pam_file(sudo_local, ("tid", "watch"))
            self.assertTrue(result.changed)
            self.assertTrue(sudo_local.is_file())
            self.assertIn("# template header", result.after_content)
            self.assertTrue(result.inspection_after.is_compliant)


if __name__ == "__main__":
    unittest.main()
