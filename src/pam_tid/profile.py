# Copyright (c) 2023-2026 Paul Durivage <pauldurivage+github@gmail.com>
"""Shell profile installation mode for ``zsh``, ``bash``, and ``fish``."""

from __future__ import annotations

import os
import re
import shlex
import shutil
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Final, Literal

from pam_tid.pam import (
    DEFAULT_PAM_FILE,
    DEFAULT_PRECEDENCE,
    ModeSelection,
    PrecedenceOrder,
    WatchOptions,
)

if TYPE_CHECKING:
    from collections.abc import Mapping

ShellName = Literal["zsh", "bash", "fish", "xonsh"]
SUPPORTED_SHELLS: Final[tuple[ShellName, ...]] = ("zsh", "bash", "fish", "xonsh")

BLOCK_START: Final[str] = "# >>> pam_tid managed block >>>"
BLOCK_END: Final[str] = "# <<< pam_tid managed block <<<"
_BLOCK_PATTERN: Final[re.Pattern[str]] = re.compile(
    rf"{re.escape(BLOCK_START)}\n.*?{re.escape(BLOCK_END)}\n?",
    flags=re.DOTALL,
)
_UNMANAGED_SUDO_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^\s*(?:function\s+sudo\b|sudo\s*\(\s*\)|aliases\[['\"]sudo['\"]\]\s*="
    r"|@aliases\.register\(['\"]sudo['\"]\))",
)


class ProfileError(ValueError):
    """Raised when shell profile detection or management fails."""


class UnsupportedShellError(ProfileError):
    """Raised when an unsupported shell is specified or detected."""


@dataclass(frozen=True, slots=True)
class ProfileOptions:
    """Configuration for generating and managing a shell profile block."""

    shell_name: ShellName
    rc_file: Path
    mode: ModeSelection = "all"
    pam_file: Path = DEFAULT_PAM_FILE
    precedence: PrecedenceOrder = DEFAULT_PRECEDENCE
    watch_options: WatchOptions = field(default_factory=WatchOptions)
    bin_path: Path | None = None
    with_completion: bool = False


def parse_shell_name(raw: str) -> ShellName:
    """Validate and normalize a shell name string.

    Args:
        raw: Shell name such as ``"zsh"``, ``"bash"``, or ``"fish"``.

    Returns:
        Validated :data:`ShellName` literal.

    Raises:
        UnsupportedShellError: If ``raw`` is not one of the supported shells.
    """
    normalized = raw.strip().lower()
    if normalized == "zsh":
        return "zsh"
    if normalized == "bash":
        return "bash"
    if normalized == "fish":
        return "fish"
    if normalized == "xonsh":
        return "xonsh"
    supported = ", ".join(SUPPORTED_SHELLS)
    msg = f"Unsupported shell {raw!r}; expected one of: {supported}."
    raise UnsupportedShellError(msg)


def detect_shell(env: Mapping[str, str] | None = None) -> ShellName:
    """Detect the current user's shell from the ``SHELL`` environment variable.

    Args:
        env: Optional environment mapping (defaults to :data:`os.environ`).

    Returns:
        Detected :data:`ShellName` (defaults to ``"zsh"`` if ``SHELL`` is unset).
    """
    source = os.environ if env is None else env
    raw_shell = source.get("SHELL", "").strip()
    if not raw_shell:
        return "zsh"
    return parse_shell_name(Path(raw_shell).name)


def default_rc_file(
    shell: ShellName,
    *,
    home: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Determine the default RC file path for a supported shell.

    Args:
        shell: Target shell name.
        home: Optional home directory override (defaults to :meth:`Path.home`).
        env: Optional environment mapping (defaults to :data:`os.environ`).

    Returns:
        Path to the shell's default RC file.
    """
    base_home = Path.home() if home is None else home
    source = os.environ if env is None else env

    if shell == "zsh":
        zdotdir = source.get("ZDOTDIR", "").strip()
        root = Path(zdotdir) if zdotdir else base_home
        return root / ".zshrc"

    if shell == "bash":
        bashrc = base_home / ".bashrc"
        bash_profile = base_home / ".bash_profile"
        if not bashrc.exists() and bash_profile.exists():
            return bash_profile
        return bashrc

    if shell == "xonsh":
        xonshrc = base_home / ".xonshrc"
        xdg_config = source.get("XDG_CONFIG_HOME", "").strip()
        config_root = Path(xdg_config) if xdg_config else base_home / ".config"
        xdg_rc = config_root / "xonsh" / "rc.xsh"
        if not xonshrc.exists() and xdg_rc.exists():
            return xdg_rc
        return xonshrc

    xdg_config = source.get("XDG_CONFIG_HOME", "").strip()
    config_root = Path(xdg_config) if xdg_config else base_home / ".config"
    return config_root / "fish" / "config.fish"


def resolve_executable(bin_path: Path | None = None) -> str:
    """Resolve the executable path embedded into the generated ``sudo`` wrapper.

    Args:
        bin_path: Optional explicit executable path override.

    Returns:
        Filesystem path string to invoke ``pam_tid``.
    """
    if bin_path is not None:
        return str(bin_path)
    discovered = shutil.which("pam_tid")
    if discovered is not None:
        return discovered
    argv0 = Path(sys.argv[0]) if sys.argv else Path("pam_tid")
    if argv0.exists():
        return str(argv0.resolve())
    return "pam_tid"


def _fish_quote(token: str) -> str:
    """Quote a single command argument safely for Fish shell.

    Returns:
        Fish-escaped single-quoted string.
    """
    escaped = token.replace("\\", "\\\\").replace("'", "\\'")
    return f"'{escaped}'"


def _quote_cmd(tokens: list[str], shell: ShellName) -> str:
    """Join command tokens with shell-appropriate quoting.

    Returns:
        Shell-quoted command string.
    """
    if shell == "fish":
        return " ".join(_fish_quote(token) for token in tokens)
    return " ".join(shlex.quote(token) for token in tokens)


def _build_forwarded_args(options: ProfileOptions) -> list[str]:
    """Build PAM CLI flags forwarded by the generated ``sudo`` wrapper.

    Returns:
        List of CLI arguments passed to ``pam_tid``.
    """
    args: list[str] = [options.mode]
    if options.pam_file != DEFAULT_PAM_FILE:
        args.extend(["--file", str(options.pam_file)])
    if options.precedence != DEFAULT_PRECEDENCE:
        args.extend(["--precedence", ",".join(options.precedence)])
    if options.mode in {"watch", "all"}:
        if options.watch_options.module_path is not None:
            args.extend(["--module-path", options.watch_options.module_path])
        if options.watch_options.reason is not None:
            args.extend(["--reason", options.watch_options.reason])
    return args


def _render_xonsh_block(
    options: ProfileOptions,
    executable: str,
    forwarded: list[str],
) -> str:
    """Render a managed xonsh callable alias block for ``sudo``.

    Returns:
        Rendered xonsh managed block string ending with a newline.
    """
    check_argv = [executable, *forwarded, "--check", "--quiet"]
    fix_argv = ["env", "PYTHONDONTWRITEBYTECODE=1", executable, *forwarded, "--quiet"]
    lines = [
        BLOCK_START,
        "def _pam_tid_install_sudo_alias():",
        "    import os",
        "    import subprocess",
        "    from xonsh.tools import unthreadable",
        "",
        "    @unthreadable",
        "    def _pam_tid_sudo(args, stdin=None, stdout=None, stderr=None):",
        '        sudo_bin = os.environ.get("PAM_TID_SUDO_BIN", "/usr/bin/sudo")',
        '        first_arg = args[0] if args else ""',
        "        if (",
        '            not os.environ.get("_PAM_TID_WRAPPER_ACTIVE")',
        f'            and first_arg not in ("pam_tid", {executable!r})',
        "        ):",
        f"            check = subprocess.run({check_argv!r}, check=False)",
        "            if check.returncode != 0:",
        f'                print("Enabling PAM sudo auth ({options.mode})...")',
        '                env = {**os.environ, "_PAM_TID_WRAPPER_ACTIVE": "1"}',
        f"                subprocess.run([sudo_bin, *{fix_argv!r}], env=env, check=False)",
        "        return subprocess.run(",
        "            [sudo_bin, *args],",
        "            stdin=stdin,",
        "            stdout=stdout,",
        "            stderr=stderr,",
        "            check=False,",
        "        ).returncode",
        "",
        '    aliases["sudo"] = _pam_tid_sudo',
        "",
        "_pam_tid_install_sudo_alias()",
        "del _pam_tid_install_sudo_alias",
    ]
    if options.with_completion:
        comp_argv = [executable, "completion", "xonsh"]
        lines.extend(
            [
                "import subprocess as _pam_tid_sp",
                f"exec(_pam_tid_sp.check_output({comp_argv!r}, text=True))",
                "del _pam_tid_sp",
            ],
        )
    lines.append(BLOCK_END)
    return "\n".join(lines) + "\n"


def render_profile_block(options: ProfileOptions) -> str:
    """Render the managed shell profile snippet for ``sudo`` auto-remediation.

    Args:
        options: Profile generation options.

    Returns:
        Complete managed block delimited by start and end markers, ending with a newline.
    """
    executable = resolve_executable(options.bin_path)
    forwarded = _build_forwarded_args(options)

    if options.shell_name == "xonsh":
        return _render_xonsh_block(options, executable, forwarded)

    check_cmd = _quote_cmd([executable, *forwarded, "--check", "--quiet"], options.shell_name)
    fix_args = _quote_cmd(
        ["env", "PYTHONDONTWRITEBYTECODE=1", executable, *forwarded, "--quiet"],
        options.shell_name,
    )

    if options.shell_name == "fish":
        quoted_exe = _fish_quote(executable)
        lines = [
            BLOCK_START,
            "function sudo --wraps=/usr/bin/sudo",
            "    set -l _sudo_bin /usr/bin/sudo",
            "    if set -q PAM_TID_SUDO_BIN",
            "        set _sudo_bin $PAM_TID_SUDO_BIN",
            "    end",
            "    set -l _first_arg ''",
            "    if test (count $argv) -gt 0",
            "        set _first_arg $argv[1]",
            "    end",
            (
                "    if not set -q _PAM_TID_WRAPPER_ACTIVE; "
                'and test "$_first_arg" != "pam_tid"; '
                f'and test "$_first_arg" != {quoted_exe}'
            ),
            f"        if not {check_cmd}",
            f'            echo "Enabling PAM sudo auth ({options.mode})..."',
            f"            env _PAM_TID_WRAPPER_ACTIVE=1 $_sudo_bin {fix_args}",
            "        end",
            "    end",
            "    $_sudo_bin $argv",
            "end",
        ]
        if options.with_completion:
            comp_cmd = _quote_cmd([executable, "completion", "fish"], "fish")
            lines.append(f"{comp_cmd} | source")
        lines.append(BLOCK_END)
        return "\n".join(lines) + "\n"

    quoted_exe = shlex.quote(executable)
    lines = [
        BLOCK_START,
        "sudo() {",
        '    local _sudo_bin="${PAM_TID_SUDO_BIN:-/usr/bin/sudo}"',
        (
            '    if [[ -z "${_PAM_TID_WRAPPER_ACTIVE:-}" '
            '&& "${1:-}" != "pam_tid" '
            f'&& "${{1:-}}" != {quoted_exe} ]]; then'
        ),
        f"        if ! {check_cmd}; then",
        f'            echo "Enabling PAM sudo auth ({options.mode})..."',
        f'            _PAM_TID_WRAPPER_ACTIVE=1 "${{_sudo_bin}}" {fix_args}',
        "        fi",
        "    fi",
        '    "${_sudo_bin}" "$@"',
        "}",
    ]
    if options.with_completion:
        comp_cmd = _quote_cmd([executable, "completion", options.shell_name], options.shell_name)
        lines.append(f'eval "$({comp_cmd})"')
    lines.append(BLOCK_END)
    return "\n".join(lines) + "\n"


def find_unmanaged_sudo_definitions(rc_file: Path) -> tuple[int, ...]:
    """Find 1-based line numbers of unmanaged ``sudo`` function definitions in an RC file.

    Args:
        rc_file: Path to the shell RC file to inspect.

    Returns:
        Tuple of 1-based line numbers where unmanaged ``sudo`` functions are defined.
    """
    if not rc_file.is_file():
        return ()

    content = rc_file.read_text(encoding="utf-8")

    def _blank_out(match: re.Match[str]) -> str:
        return "\n" * match.group(0).count("\n")

    scrubbed = _BLOCK_PATTERN.sub(_blank_out, content)
    return tuple(
        idx + 1
        for idx, line in enumerate(scrubbed.splitlines())
        if _UNMANAGED_SUDO_PATTERN.match(line)
    )


def check_profile(options: ProfileOptions) -> bool:
    """Check whether the target RC file contains the exact expected managed block.

    Args:
        options: Profile options specifying RC path and expected content.

    Returns:
        ``True`` if the managed block is installed and up to date, else ``False``.
    """
    if not options.rc_file.is_file():
        return False
    expected = render_profile_block(options)
    existing = options.rc_file.read_text(encoding="utf-8")
    match = _BLOCK_PATTERN.search(existing)
    if match is None:
        return False
    return match.group(0).rstrip("\n") == expected.rstrip("\n")


def install_profile(options: ProfileOptions) -> tuple[bool, str]:
    """Install or update the managed block in the target shell RC file.

    Args:
        options: Profile options specifying target RC file and wrapper settings.

    Returns:
        A ``(changed, rendered_block)`` tuple.
    """
    block = render_profile_block(options)
    rc_file = options.rc_file
    existing = rc_file.read_text(encoding="utf-8") if rc_file.is_file() else ""

    if _BLOCK_PATTERN.search(existing):
        updated = _BLOCK_PATTERN.sub(lambda _match: block, existing, count=1)
    elif existing:
        if existing.endswith("\n\n"):
            separator = ""
        elif existing.endswith("\n"):
            separator = "\n"
        else:
            separator = "\n\n"
        updated = f"{existing}{separator}{block}"
    else:
        updated = block

    if updated == existing and rc_file.is_file():
        return False, block

    rc_file.parent.mkdir(parents=True, exist_ok=True)
    rc_file.write_text(updated, encoding="utf-8")
    return True, block


def uninstall_profile(rc_file: Path) -> bool:
    """Remove the managed ``pam_tid`` block from a shell RC file if present.

    Args:
        rc_file: Path to the shell RC file.

    Returns:
        ``True`` if a managed block was found and removed, else ``False``.
    """
    if not rc_file.is_file():
        return False

    existing = rc_file.read_text(encoding="utf-8")
    if not _BLOCK_PATTERN.search(existing):
        return False

    updated = _BLOCK_PATTERN.sub("", existing, count=1)
    updated = re.sub(r"\n{3,}", "\n\n", updated)
    updated = updated.rstrip("\n")
    if updated:
        updated += "\n"
    rc_file.write_text(updated, encoding="utf-8")
    return True
