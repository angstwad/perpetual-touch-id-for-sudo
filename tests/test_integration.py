# Copyright (c) 2023-2026 Paul Durivage <pauldurivage+github@gmail.com>
"""Real subprocess integration tests for generated shell wrappers and completions."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from pam_tid.pam import WatchOptions, inspect_pam
from pam_tid.profile import ProfileOptions, ShellName, install_profile

SAMPLE_SUDO = """\
# sudo: auth account password session
auth       include        sudo_local
auth       sufficient     pam_smartcard.so
auth       required       pam_opendirectory.so
"""

POSIX_SHELLS: tuple[ShellName, ...] = ("zsh", "bash")
TESTED_SHELLS: tuple[ShellName, ...] = ("zsh", "bash", "xonsh")
TWO_CALLS = 2


def _make_executable(path: Path, content: str) -> Path:
    """Write a script file and mark it user-executable.

    Returns:
        Path to the created executable script.
    """
    path.write_text(content, encoding="utf-8")
    path.chmod(stat.S_IRWXU)
    return path


def _pam_tid_shim(tmp_dir: Path) -> Path:
    """Create a standalone executable shim running the current repo's pam_tid CLI.

    Returns:
        Path to the executable shim script.
    """
    shim = tmp_dir / "pam_tid"
    src_dir = Path(__file__).resolve().parents[1] / "src"
    return _make_executable(
        shim,
        f"#!/bin/sh\n"
        f'export PYTHONPATH="{src_dir}${{PYTHONPATH:+:$PYTHONPATH}}"\n'
        f'exec "{sys.executable}" -m pam_tid.pam_tid "$@"\n',
    )


def _fake_sudo_script(tmp_dir: Path, log_file: Path, *, fail_code: int | None = None) -> Path:
    """Create a fake sudo binary that logs invocations and executes the command unprivileged.

    Returns:
        Path to the fake sudo script.
    """
    script = tmp_dir / "fake_sudo"
    if fail_code is not None:
        return _make_executable(
            script,
            f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{log_file}"\nexit {fail_code}\n',
        )
    return _make_executable(
        script,
        f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{log_file}"\nexec "$@"\n',
    )


class TestShellWrapperIntegration(unittest.TestCase):
    """End-to-end subprocess integration tests in real ``zsh``, ``bash``, and ``xonsh`` shells."""

    def _run_in_shell(
        self,
        shell_name: ShellName,
        rc_file: Path,
        command: str,
        *,
        env_extra: dict[str, str],
    ) -> subprocess.CompletedProcess[str]:
        """Source ``rc_file`` and execute ``command`` inside a real shell subprocess.

        Returns:
            Completed subprocess result containing return code, stdout, and stderr.
        """
        shell_bin = shutil.which(shell_name)
        if shell_bin is None:
            self.skipTest(f"{shell_name} is not installed")
        env = {**os.environ, **env_extra}
        if shell_name == "xonsh":
            script = f'source "{rc_file}"\n{command}\n'
            args = [shell_bin, "--no-rc", "-c", script]
        else:
            script = f'source "{rc_file}" && {command}'
            args = [shell_bin, "-c", script]
        return subprocess.run(
            args,
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
            check=False,
        )

    def test_auto_remediates_once_then_fast_paths(self) -> None:
        """Remediation runs once when non-compliant, then skips on subsequent sudo calls."""
        for shell_name in TESTED_SHELLS:
            with self.subTest(shell=shell_name), tempfile.TemporaryDirectory() as tmp:
                tmp_dir = Path(tmp)
                pam_file = tmp_dir / "sudo"
                pam_file.write_text(SAMPLE_SUDO, encoding="utf-8")
                rc_file = tmp_dir / f".{shell_name}rc"
                log_file = tmp_dir / "sudo.log"

                pam_tid_bin = _pam_tid_shim(tmp_dir)
                fake_sudo = _fake_sudo_script(tmp_dir, log_file)
                watch_bin = tmp_dir / "pam_watchid.so.2"
                watch_bin.write_bytes(b"fake-mach-o")

                opts = ProfileOptions(
                    shell_name=shell_name,
                    rc_file=rc_file,
                    mode="all",
                    pam_file=pam_file,
                    watch_options=WatchOptions(module_path=str(watch_bin)),
                    bin_path=pam_tid_bin,
                )
                install_profile(opts)

                env_extra = {"PAM_TID_SUDO_BIN": str(fake_sudo)}

                # First call: PAM file is missing tid & watch -> remediates once, then runs command.
                first = self._run_in_shell(
                    shell_name,
                    rc_file,
                    "sudo echo hello world",
                    env_extra=env_extra,
                )
                self.assertEqual(first.returncode, 0, msg=first.stderr)
                self.assertIn("Enabling PAM sudo auth (all)...", first.stdout)
                self.assertIn("hello world", first.stdout)

                first_calls = log_file.read_text(encoding="utf-8").splitlines()
                self.assertEqual(len(first_calls), TWO_CALLS)
                self.assertIn("all --file", first_calls[0])
                self.assertEqual(first_calls[1], "echo hello world")

                # Verify PAM file is now fully compliant with tid before watch.
                updated_pam = pam_file.read_text(encoding="utf-8")
                self.assertTrue(inspect_pam(updated_pam, ("tid", "watch")).is_compliant)

                # Second call: already compliant -> fast path, no remediation message or call.
                log_file.write_text("", encoding="utf-8")
                second = self._run_in_shell(
                    shell_name,
                    rc_file,
                    "sudo echo second run",
                    env_extra=env_extra,
                )
                self.assertEqual(second.returncode, 0, msg=second.stderr)
                self.assertNotIn("Enabling PAM sudo auth", second.stdout)
                self.assertEqual(second.stdout.strip(), "second run")
                self.assertEqual(
                    log_file.read_text(encoding="utf-8").splitlines(),
                    ["echo second run"],
                )

    def test_all_mode_wrapper_is_completely_silent_without_watch_binary(self) -> None:
        """When pam_watchid is not installed and tid is enabled, sudo wrapper emits zero noise."""
        for shell_name in TESTED_SHELLS:
            with self.subTest(shell=shell_name), tempfile.TemporaryDirectory() as tmp:
                tmp_dir = Path(tmp)
                pam_file = tmp_dir / "sudo"
                pam_file.write_text(
                    "auth include sudo_local\n"
                    "auth sufficient pam_tid.so\n"
                    "auth required pam_opendirectory.so\n",
                    encoding="utf-8",
                )
                rc_file = tmp_dir / f".{shell_name}rc"
                log_file = tmp_dir / "sudo.log"

                pam_tid_bin = _pam_tid_shim(tmp_dir)
                fake_sudo = _fake_sudo_script(tmp_dir, log_file)
                missing_watch = tmp_dir / "pam_watchid.so"

                opts = ProfileOptions(
                    shell_name=shell_name,
                    rc_file=rc_file,
                    mode="all",
                    pam_file=pam_file,
                    watch_options=WatchOptions(module_path=str(missing_watch)),
                    bin_path=pam_tid_bin,
                )
                install_profile(opts)

                res = self._run_in_shell(
                    shell_name,
                    rc_file,
                    "sudo echo quiet check",
                    env_extra={"PAM_TID_SUDO_BIN": str(fake_sudo)},
                )
                self.assertEqual(res.returncode, 0, msg=res.stderr)
                self.assertEqual(res.stdout.strip(), "quiet check")
                self.assertEqual(res.stderr, "")
                self.assertEqual(
                    log_file.read_text(encoding="utf-8").splitlines(),
                    ["echo quiet check"],
                )

    def test_sudo_pam_tid_direct_invocation_does_not_double_run_or_recurse(self) -> None:
        """Running ``sudo pam_tid all`` passes through once without pre-check duplication."""
        for shell_name in TESTED_SHELLS:
            with self.subTest(shell=shell_name), tempfile.TemporaryDirectory() as tmp:
                tmp_dir = Path(tmp)
                pam_file = tmp_dir / "sudo"
                pam_file.write_text(SAMPLE_SUDO, encoding="utf-8")
                rc_file = tmp_dir / f".{shell_name}rc"
                log_file = tmp_dir / "sudo.log"

                pam_tid_bin = _pam_tid_shim(tmp_dir)
                fake_sudo = _fake_sudo_script(tmp_dir, log_file)
                watch_bin = tmp_dir / "pam_watchid.so.2"
                watch_bin.write_bytes(b"fake-mach-o")

                opts = ProfileOptions(
                    shell_name=shell_name,
                    rc_file=rc_file,
                    mode="all",
                    pam_file=pam_file,
                    watch_options=WatchOptions(module_path=str(watch_bin)),
                    bin_path=pam_tid_bin,
                )
                install_profile(opts)

                env_extra = {
                    "PAM_TID_SUDO_BIN": str(fake_sudo),
                    "PATH": f"{tmp_dir}:{os.environ.get('PATH', '')}",
                }
                result = self._run_in_shell(
                    shell_name,
                    rc_file,
                    f'sudo pam_tid all --file "{pam_file}" --skip-binary-check',
                    env_extra=env_extra,
                )
                self.assertEqual(result.returncode, 0, msg=result.stderr)
                self.assertNotIn("Enabling PAM sudo auth", result.stdout)
                calls = log_file.read_text(encoding="utf-8").splitlines()
                self.assertEqual(len(calls), 1)
                self.assertTrue(
                    inspect_pam(
                        pam_file.read_text(encoding="utf-8"), ("tid", "watch")
                    ).is_compliant,
                )

    def test_failing_remediation_never_loops_infinitely(self) -> None:
        """A failing sudo remediation terminates cleanly without recursion."""
        for shell_name in TESTED_SHELLS:
            with self.subTest(shell=shell_name), tempfile.TemporaryDirectory() as tmp:
                tmp_dir = Path(tmp)
                pam_file = tmp_dir / "sudo"
                pam_file.write_text(SAMPLE_SUDO, encoding="utf-8")
                rc_file = tmp_dir / f".{shell_name}rc"
                log_file = tmp_dir / "sudo.log"

                pam_tid_bin = _pam_tid_shim(tmp_dir)
                failing_sudo = _fake_sudo_script(tmp_dir, log_file, fail_code=1)

                opts = ProfileOptions(
                    shell_name=shell_name,
                    rc_file=rc_file,
                    mode="all",
                    pam_file=pam_file,
                    bin_path=pam_tid_bin,
                )
                install_profile(opts)

                result = self._run_in_shell(
                    shell_name,
                    rc_file,
                    "sudo true",
                    env_extra={"PAM_TID_SUDO_BIN": str(failing_sudo)},
                )
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout.count("Enabling PAM sudo auth"), 1)
                self.assertEqual(len(log_file.read_text(encoding="utf-8").splitlines()), TWO_CALLS)

    def test_completions_load_in_real_shells(self) -> None:
        """Evaluates generated completion scripts inside real zsh, bash, and xonsh subshells."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            pam_tid_bin = _pam_tid_shim(tmp_dir)

            bash_bin = shutil.which("bash")
            if bash_bin is not None:
                bash_res = subprocess.run(
                    [
                        bash_bin,
                        "-c",
                        f'eval "$("{pam_tid_bin}" completion bash)" && complete -p pam_tid',
                    ],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(bash_res.returncode, 0, msg=bash_res.stderr)
                self.assertIn("_pam_tid_completions", bash_res.stdout)

            zsh_bin = shutil.which("zsh")
            if zsh_bin is not None:
                zsh_res = subprocess.run(
                    [
                        zsh_bin,
                        "-c",
                        (
                            "autoload -Uz compinit && compinit -D && "
                            f'eval "$("{pam_tid_bin}" completion zsh)" && '
                            "(( $+functions[_pam_tid] ))"
                        ),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(zsh_res.returncode, 0, msg=zsh_res.stderr)

            xonsh_bin = shutil.which("xonsh")
            if xonsh_bin is not None:
                xonsh_script = (
                    "import subprocess\n"
                    f"exec(subprocess.check_output([{str(pam_tid_bin)!r}, 'completion', 'xonsh'],"
                    " text=True))\n"
                    "from xonsh.parsers.completion_context import ("
                    "CommandArg, CommandContext, CompletionContext)\n"
                    "comp = __xonsh__.completers['pam_tid']\n"
                    "c1 = CompletionContext(command=CommandContext("
                    "args=(CommandArg('pam_tid'),), arg_index=1, prefix=''))\n"
                    "c2 = CompletionContext(command=CommandContext("
                    "args=(CommandArg('pam_tid'), CommandArg('profile'), CommandArg('--shell')),"
                    " arg_index=3, prefix='x'))\n"
                    "print(sorted(str(x) for x in comp(c1)))\n"
                    "print(sorted(str(x) for x in comp(c2)))\n"
                )
                xonsh_res = subprocess.run(
                    [xonsh_bin, "--no-rc", "-c", xonsh_script],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(xonsh_res.returncode, 0, msg=xonsh_res.stderr)
                self.assertIn("'watch'", xonsh_res.stdout)
                self.assertIn("['xonsh']", xonsh_res.stdout)


if __name__ == "__main__":
    unittest.main()
