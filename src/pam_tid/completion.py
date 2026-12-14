# Copyright (c) 2023-2026 Paul Durivage <pauldurivage+github@gmail.com>
"""Native shell completion script generation and installation for ``pam_tid``."""

from __future__ import annotations

import os
from pathlib import Path
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from collections.abc import Mapping

    from pam_tid.profile import ShellName

_ZSH_COMPLETION: Final[str] = """\
#compdef pam_tid

_pam_tid() {
    local -a commands
    commands=(
        'tid:Check or fix Touch ID (pam_tid.so) for sudo'
        'watch:Check or fix Apple Watch (pam_watchid.so) for sudo'
        'all:Check or fix both Touch ID and Apple Watch with precedence'
        'profile:Install, check, or remove the sudo wrapper in a shell profile'
        'completion:Print or install shell completion scripts'
    )

    local context state state_descr line
    typeset -A opt_args

    _arguments -C \\
        '--version[Show program version and exit]' \\
        '--no-color[Disable ANSI color output]' \\
        '(-h --help)'{-h,--help}'[Show help message]' \\
        '1:command:->command' \\
        '*::arg:->args'

    case "$state" in
        command)
            _describe -t commands 'pam_tid command' commands
            ;;
        args)
            case "${words[1]}" in
                tid)
                    _arguments \\
                        '--check[Check compliance without modifying the file]' \\
                        '--remove[Remove Touch ID from the PAM file]' \\
                        '--file[Target PAM file path]:pam file:_files' \\
                        '--precedence[Relative auth precedence]:order:(tid,watch watch,tid)' \\
                        '(-q --quiet)'{-q,--quiet}'[Suppress non-error output]' \\
                        '--strict[Treat warnings as non-zero exit code 2]' \\
                        '(-h --help)'{-h,--help}'[Show help message]'
                    ;;
                watch)
                    _arguments \\
                        '--check[Check compliance without modifying the file]' \\
                        '--remove[Remove Apple Watch from the PAM file]' \\
                        '--file[Target PAM file path]:pam file:_files' \\
                        '--module-path[Custom pam_watchid module path]:module path:_files' \\
                        '--reason[Custom Apple Watch prompt reason]:reason:' \\
                        '--precedence[Relative auth precedence]:order:(tid,watch watch,tid)' \\
                        '--skip-binary-check[Skip checking disk for pam_watchid binary]' \\
                        '(-q --quiet)'{-q,--quiet}'[Suppress non-error output]' \\
                        '--strict[Treat warnings as non-zero exit code 2]' \\
                        '(-h --help)'{-h,--help}'[Show help message]'
                    ;;
                all)
                    _arguments \\
                        '--check[Check compliance without modifying the file]' \\
                        '--file[Target PAM file path]:pam file:_files' \\
                        '--module-path[Custom pam_watchid module path]:module path:_files' \\
                        '--reason[Custom Apple Watch prompt reason]:reason:' \\
                        '--precedence[Relative auth precedence]:order:(tid,watch watch,tid)' \\
                        '--skip-binary-check[Skip checking disk for pam_watchid binary]' \\
                        '(-q --quiet)'{-q,--quiet}'[Suppress non-error output]' \\
                        '--strict[Treat warnings as non-zero exit code 2]' \\
                        '(-h --help)'{-h,--help}'[Show help message]'
                    ;;
                profile)
                    _arguments \\
                        '--shell[Target shell]:shell:(zsh bash fish xonsh)' \\
                        '--rc-file[Target shell RC file]:rc file:_files' \\
                        '--mode[Auth mode used by sudo wrapper]:mode:(tid watch all)' \\
                        '--file[Target PAM file forwarded to wrapper]:pam file:_files' \\
                        '--precedence[Auth precedence for wrapper]:order:(tid,watch watch,tid)' \\
                        '--module-path[Watch module path for wrapper]:module path:_files' \\
                        '--reason[Watch reason forwarded to wrapper]:reason:' \\
                        '--bin-path[Explicit pam_tid executable path]:binary:_files' \\
                        '--with-completion[Include shell completion hook in profile block]' \\
                        '--check[Check whether profile block is installed and current]' \\
                        '--uninstall[Remove managed block from shell profile]' \\
                        '--dry-run[Preview profile block without writing]' \\
                        '(-q --quiet)'{-q,--quiet}'[Suppress non-error output]' \\
                        '(-h --help)'{-h,--help}'[Show help message]'
                    ;;
                completion)
                    _arguments \\
                        '1:shell:(zsh bash fish xonsh)' \\
                        '--install[Install completion script to shell completion directory]' \\
                        '--check[Check whether installed completion script is current]' \\
                        '--uninstall[Remove installed completion script]' \\
                        '--path[Custom destination path for completion script]:path:_files' \\
                        '(-q --quiet)'{-q,--quiet}'[Suppress non-error output]' \\
                        '(-h --help)'{-h,--help}'[Show help message]'
                    ;;
            esac
            ;;
    esac
}

if [ "${funcstack[1]}" = "_pam_tid" ]; then
    _pam_tid "$@"
else
    compdef _pam_tid pam_tid
fi
"""

_BASH_COMPLETION: Final[str] = """\
# Bash completion for pam_tid

_pam_tid_completions() {
    local cur prev opts
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev=""
    if (( COMP_CWORD > 0 )); then
        prev="${COMP_WORDS[COMP_CWORD-1]}"
    fi

    local subcmd=""
    local i
    for (( i=1; i < COMP_CWORD; i++ )); do
        case "${COMP_WORDS[i]}" in
            tid|watch|all|profile|completion)
                subcmd="${COMP_WORDS[i]}"
                break
                ;;
        esac
    done

    case "${prev}" in
        --file|--module-path|--rc-file|--bin-path|--path)
            COMPREPLY=( $(compgen -f -- "${cur}") )
            return 0
            ;;
        --precedence)
            COMPREPLY=( $(compgen -W "tid,watch watch,tid" -- "${cur}") )
            return 0
            ;;
        --shell)
            COMPREPLY=( $(compgen -W "zsh bash fish xonsh" -- "${cur}") )
            return 0
            ;;
        --mode)
            COMPREPLY=( $(compgen -W "tid watch all" -- "${cur}") )
            return 0
            ;;
    esac

    if [[ -z "${subcmd}" ]]; then
        opts="tid watch all profile completion --version --no-color --help"
        COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
        return 0
    fi

    case "${subcmd}" in
        tid)
            opts="--check --remove --file --precedence --quiet --strict --help"
            ;;
        watch)
            opts="--check --remove --file --module-path --reason --precedence"
            opts+=" --skip-binary-check --quiet --strict --help"
            ;;
        all)
            opts="--check --file --module-path --reason --precedence"
            opts+=" --skip-binary-check --quiet --strict --help"
            ;;
        profile)
            opts="--shell --rc-file --mode --file --precedence --module-path"
            opts+=" --reason --bin-path --with-completion --check --uninstall"
            opts+=" --dry-run --quiet --help"
            ;;
        completion)
            opts="zsh bash fish xonsh --install --check --uninstall --path --quiet --help"
            ;;
        *)
            opts=""
            ;;
    esac
    COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
    return 0
}

complete -F _pam_tid_completions pam_tid
"""

_FISH_RULES: Final[tuple[tuple[str, str, str], ...]] = (
    # Top-level subcommands and global flags
    ("__fish_use_subcommand", "-a tid", "Check or fix Touch ID (pam_tid.so) for sudo"),
    ("__fish_use_subcommand", "-a watch", "Check or fix Apple Watch (pam_watchid.so) for sudo"),
    ("__fish_use_subcommand", "-a all", "Check or fix Touch ID and Apple Watch with precedence"),
    ("__fish_use_subcommand", "-a profile", "Manage the sudo wrapper in a shell profile"),
    ("__fish_use_subcommand", "-a completion", "Print or install shell completion scripts"),
    ("__fish_use_subcommand", "-l version", "Show program version and exit"),
    ("__fish_use_subcommand", "-l no-color", "Disable ANSI color output"),
    # tid subcommand
    ("__fish_seen_subcommand_from tid", "-l check", "Check compliance without modifying"),
    ("__fish_seen_subcommand_from tid", "-l remove", "Remove Touch ID from the PAM file"),
    ("__fish_seen_subcommand_from tid", "-l file -r -F", "Target PAM file path"),
    (
        "__fish_seen_subcommand_from tid",
        '-l precedence -x -a "tid,watch watch,tid"',
        "Relative auth precedence",
    ),
    ("__fish_seen_subcommand_from tid", "-s q -l quiet", "Suppress non-error output"),
    ("__fish_seen_subcommand_from tid", "-l strict", "Treat warnings as exit code 2"),
    # watch and all subcommands
    ("__fish_seen_subcommand_from watch", "-l remove", "Remove Apple Watch from the PAM file"),
    ("__fish_seen_subcommand_from watch all", "-l check", "Check compliance without modifying"),
    ("__fish_seen_subcommand_from watch all", "-l file -r -F", "Target PAM file path"),
    (
        "__fish_seen_subcommand_from watch all",
        "-l module-path -r -F",
        "Custom pam_watchid module path",
    ),
    ("__fish_seen_subcommand_from watch all", "-l reason -r", "Custom Apple Watch prompt reason"),
    (
        "__fish_seen_subcommand_from watch all",
        '-l precedence -x -a "tid,watch watch,tid"',
        "Relative auth precedence",
    ),
    (
        "__fish_seen_subcommand_from watch all",
        "-l skip-binary-check",
        "Skip checking disk for pam_watchid binary",
    ),
    ("__fish_seen_subcommand_from watch all", "-s q -l quiet", "Suppress non-error output"),
    ("__fish_seen_subcommand_from watch all", "-l strict", "Treat warnings as exit code 2"),
    # profile subcommand
    ("__fish_seen_subcommand_from profile", '-l shell -x -a "zsh bash fish xonsh"', "Target shell"),
    ("__fish_seen_subcommand_from profile", "-l rc-file -r -F", "Target shell RC file"),
    ("__fish_seen_subcommand_from profile", '-l mode -x -a "tid watch all"', "Wrapper auth mode"),
    ("__fish_seen_subcommand_from profile", "-l file -r -F", "PAM file forwarded to wrapper"),
    (
        "__fish_seen_subcommand_from profile",
        '-l precedence -x -a "tid,watch watch,tid"',
        "Precedence forwarded to wrapper",
    ),
    (
        "__fish_seen_subcommand_from profile",
        "-l module-path -r -F",
        "Watch module path for wrapper",
    ),
    ("__fish_seen_subcommand_from profile", "-l reason -r", "Watch reason for wrapper"),
    ("__fish_seen_subcommand_from profile", "-l bin-path -r -F", "Explicit pam_tid binary path"),
    (
        "__fish_seen_subcommand_from profile",
        "-l with-completion",
        "Include shell completion hook in profile block",
    ),
    ("__fish_seen_subcommand_from profile", "-l check", "Check if profile block is current"),
    ("__fish_seen_subcommand_from profile", "-l uninstall", "Remove managed block from profile"),
    ("__fish_seen_subcommand_from profile", "-l dry-run", "Preview profile block without writing"),
    ("__fish_seen_subcommand_from profile", "-s q -l quiet", "Suppress non-error output"),
    # completion subcommand
    ("__fish_seen_subcommand_from completion", '-x -a "zsh bash fish xonsh"', "Target shell"),
    ("__fish_seen_subcommand_from completion", "-l install", "Install completion script"),
    ("__fish_seen_subcommand_from completion", "-l check", "Check installed completion script"),
    (
        "__fish_seen_subcommand_from completion",
        "-l uninstall",
        "Remove installed completion script",
    ),
    ("__fish_seen_subcommand_from completion", "-l path -r -F", "Custom destination path"),
    ("__fish_seen_subcommand_from completion", "-s q -l quiet", "Suppress non-error output"),
)


def _build_fish_completion() -> str:
    """Assemble the Fish completion script from declarative completion rules.

    Returns:
        Complete Fish completion script text.
    """
    header = ["# Fish completion for pam_tid", ""]
    lines = [
        f'complete -c pam_tid -n "{cond}" {spec} -d "{desc}"' for cond, spec, desc in _FISH_RULES
    ]
    return "\n".join([*header, *lines]) + "\n"


_XONSH_COMPLETION: Final[str] = """\
# Xonsh completion for pam_tid

def _pam_tid_register_completer():
    from xonsh.completers.completer import add_one_completer
    from xonsh.completers.tools import RichCompletion, contextual_command_completer

    subcommands = {
        "tid": "Check or fix Touch ID (pam_tid.so) for sudo",
        "watch": "Check or fix Apple Watch (pam_watchid.so) for sudo",
        "all": "Check or fix Touch ID and Apple Watch with precedence",
        "profile": "Manage the sudo wrapper in a shell profile",
        "completion": "Print or install shell completion scripts",
        "--version": "Show program version and exit",
        "--no-color": "Disable ANSI color output",
        "--help": "Show help message",
    }
    subcommand_flags = {
        "tid": {
            "--check": "Check compliance without modifying",
            "--remove": "Remove Touch ID from the PAM file",
            "--file": "Target PAM file path",
            "--precedence": "Relative auth precedence",
            "--quiet": "Suppress non-error output",
            "--strict": "Treat warnings as exit code 2",
            "--help": "Show help message",
        },
        "watch": {
            "--check": "Check compliance without modifying",
            "--remove": "Remove Apple Watch from the PAM file",
            "--file": "Target PAM file path",
            "--module-path": "Custom pam_watchid module path",
            "--reason": "Custom Apple Watch prompt reason",
            "--precedence": "Relative auth precedence",
            "--skip-binary-check": "Skip checking disk for pam_watchid binary",
            "--quiet": "Suppress non-error output",
            "--strict": "Treat warnings as exit code 2",
            "--help": "Show help message",
        },
        "all": {
            "--check": "Check compliance without modifying",
            "--file": "Target PAM file path",
            "--module-path": "Custom pam_watchid module path",
            "--reason": "Custom Apple Watch prompt reason",
            "--precedence": "Relative auth precedence",
            "--skip-binary-check": "Skip checking disk for pam_watchid binary",
            "--quiet": "Suppress non-error output",
            "--strict": "Treat warnings as exit code 2",
            "--help": "Show help message",
        },
        "profile": {
            "--shell": "Target shell",
            "--rc-file": "Target shell RC file",
            "--mode": "Auth mode used by sudo wrapper",
            "--file": "PAM file forwarded to wrapper",
            "--precedence": "Precedence forwarded to wrapper",
            "--module-path": "Watch module path forwarded to wrapper",
            "--reason": "Watch reason forwarded to wrapper",
            "--bin-path": "Explicit pam_tid executable path",
            "--with-completion": "Include shell completion hook in profile block",
            "--check": "Check whether profile block is current",
            "--uninstall": "Remove managed block from shell profile",
            "--dry-run": "Preview profile block without writing",
            "--quiet": "Suppress non-error output",
            "--help": "Show help message",
        },
        "completion": {
            "zsh": "Zsh completion",
            "bash": "Bash completion",
            "fish": "Fish completion",
            "xonsh": "Xonsh completion",
            "--install": "Install completion script",
            "--check": "Check installed completion script",
            "--uninstall": "Remove installed completion script",
            "--path": "Custom destination path",
            "--quiet": "Suppress non-error output",
            "--help": "Show help message",
        },
    }
    value_choices = {
        "--precedence": {
            "tid,watch": "Touch ID first, then Apple Watch",
            "watch,tid": "Apple Watch first, then Touch ID",
        },
        "--shell": {
            "zsh": "Zsh shell",
            "bash": "Bash shell",
            "fish": "Fish shell",
            "xonsh": "Xonsh shell",
        },
        "--mode": {
            "tid": "Touch ID only",
            "watch": "Apple Watch only",
            "all": "Touch ID and Apple Watch",
        },
    }
    path_flags = {"--file", "--module-path", "--rc-file", "--bin-path", "--path"}

    @contextual_command_completer
    def _pam_tid_completer(command):
        if not command.args:
            return None
        cmd_name = command.args[0].value.rsplit("/", 1)[-1]
        if cmd_name != "pam_tid":
            return None

        prefix = command.prefix
        prior = [arg.value for arg in command.args[1 : command.arg_index]]
        prev = prior[-1] if prior else ""

        if prev in path_flags:
            return None
        if prev in value_choices:
            return {
                RichCompletion(val, description=desc)
                for val, desc in value_choices[prev].items()
                if val.startswith(prefix)
            }

        active_subcmd = next((tok for tok in prior if tok in subcommand_flags), None)
        if active_subcmd is None:
            return {
                RichCompletion(val, description=desc)
                for val, desc in subcommands.items()
                if val.startswith(prefix)
            }

        return {
            RichCompletion(val, description=desc)
            for val, desc in subcommand_flags[active_subcmd].items()
            if val.startswith(prefix)
        }

    add_one_completer("pam_tid", _pam_tid_completer, loc="start")


_pam_tid_register_completer()
del _pam_tid_register_completer
"""

_COMPLETION_SCRIPTS: Final[dict[ShellName, str]] = {
    "zsh": _ZSH_COMPLETION,
    "bash": _BASH_COMPLETION,
    "fish": _build_fish_completion(),
    "xonsh": _XONSH_COMPLETION,
}


def generate_completion(shell: ShellName) -> str:
    """Return the native completion script for the given shell.

    Args:
        shell: Target shell (``zsh``, ``bash``, or ``fish``).

    Returns:
        Completion script source text.
    """
    return _COMPLETION_SCRIPTS[shell]


def default_completion_path(
    shell: ShellName,
    *,
    home: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Resolve the default user completion install path for a shell.

    Args:
        shell: Target shell name.
        home: Optional home directory override.
        env: Optional environment mapping (defaults to :data:`os.environ`).

    Returns:
        Destination file path for the completion script.
    """
    base_home = Path.home() if home is None else home
    source = os.environ if env is None else env

    if shell == "zsh":
        return base_home / ".zsh" / "completions" / "_pam_tid"

    if shell == "bash":
        xdg_data = source.get("XDG_DATA_HOME", "").strip()
        data_root = Path(xdg_data) if xdg_data else base_home / ".local" / "share"
        return data_root / "bash-completion" / "completions" / "pam_tid"

    if shell == "xonsh":
        xdg_config = source.get("XDG_CONFIG_HOME", "").strip()
        config_root = Path(xdg_config) if xdg_config else base_home / ".config"
        return config_root / "xonsh" / "rc.d" / "pam_tid.xsh"

    xdg_config = source.get("XDG_CONFIG_HOME", "").strip()
    config_root = Path(xdg_config) if xdg_config else base_home / ".config"
    return config_root / "fish" / "completions" / "pam_tid.fish"


def check_completion(shell: ShellName, *, target_path: Path | None = None) -> bool:
    """Check whether the installed completion file exists and matches current output.

    Args:
        shell: Target shell name.
        target_path: Optional custom destination file path.

    Returns:
        ``True`` if installed and up to date, else ``False``.
    """
    dest = default_completion_path(shell) if target_path is None else target_path
    if not dest.is_file():
        return False
    return dest.read_text(encoding="utf-8") == generate_completion(shell)


def install_completion(shell: ShellName, *, target_path: Path | None = None) -> tuple[Path, bool]:
    """Install or update the completion script for a shell.

    Args:
        shell: Target shell name.
        target_path: Optional custom destination file path.

    Returns:
        A ``(destination_path, changed)`` tuple.
    """
    dest = default_completion_path(shell) if target_path is None else target_path
    script = generate_completion(shell)
    if dest.is_file() and dest.read_text(encoding="utf-8") == script:
        return dest, False
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(script, encoding="utf-8")
    return dest, True


def uninstall_completion(shell: ShellName, *, target_path: Path | None = None) -> tuple[Path, bool]:
    """Remove an installed completion script if it exists.

    Args:
        shell: Target shell name.
        target_path: Optional custom destination file path.

    Returns:
        A ``(destination_path, removed)`` tuple.
    """
    dest = default_completion_path(shell) if target_path is None else target_path
    if not dest.is_file():
        return dest, False
    dest.unlink()
    return dest, True
