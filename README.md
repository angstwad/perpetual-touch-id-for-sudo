# perpetual-touch-id-for-sudo

![Screenshot 2023-11-22 at 4.26.55 PM.png](./readme/sudo.png)

Consider reading my (probably redundant) [Medium post](https://medium.com/@durivage/automatically-enable-touch-id-for-sudo-on-macos-0369ad1f114f) about this.

## Purpose

macOS supports **Touch ID** (`pam_tid.so`) and **Apple Watch** (`pam_watchid.so`) for `sudo` authentication. macOS updates overwrite `/etc/pam.d/sudo` and remove custom entries.

`pam_tid` checks and repairs your `sudo` PAM file, keeps authentication precedence in the correct order, and installs shell wrappers and completion scripts for `zsh`, `bash`, `fish`, and `xonsh`.

## Requirements

- macOS
- Python `>= 3.14` (development environment uses Python `3.15`)

## Installation

Install with `uv` (recommended):

```bash
uv tool install --python 3.15 git+https://github.com/angstwad/perpetual-touch-id-for-sudo
```

Or install with `pip`:

```bash
pip3 install --user git+https://github.com/angstwad/perpetual-touch-id-for-sudo
```

### Apple Watch Prerequisite (`pam_watchid.so`)

macOS includes `pam_tid.so` by default. Apple Watch `sudo` authentication requires the third-party [`pam-watchid`](https://github.com/mostpinkest/pam-watchid) module, typically installed at `/usr/local/lib/pam/pam_watchid.so.2`.

macOS OpenPAM fails to start `sudo` if `/etc/pam.d/sudo` references a missing `.so` file. To prevent `sudo` lockouts:

- `pam_tid watch` refuses to modify the PAM file if the `pam_watchid` binary does not exist on disk.
- `pam_tid all` skips Apple Watch when the binary is absent and manages Touch ID only. Once you install `pam_watchid`, `pam_tid all` enables Apple Watch automatically.
- `pam_tid watch --check` and `pam_tid all --check` report an error if an active `pam_watchid` line points to a missing binary.

## Usage

### Auth Modes (`tid`, `watch`, `all`)

Each auth subcommand supports `--check` (exits `0` if compliant, `1` if non-compliant) and remediation when `--check` is omitted. `tid` and `watch` also support `--remove`.

```bash
# Touch ID only
pam_tid tid --check
sudo pam_tid tid
sudo pam_tid tid --remove

# Apple Watch only (keeps Touch ID if present)
pam_tid watch --check
sudo pam_tid watch
sudo pam_tid watch --reason "execute a command as root"
sudo pam_tid watch --module-path /usr/local/lib/pam/pam_watchid.so.2
sudo pam_tid watch --remove

# All available modes in precedence order
pam_tid all --check
sudo pam_tid all
```

Common options:

- `--file PATH`: Set the target PAM file (default: `/etc/pam.d/sudo`).
- `--precedence ORDER`: Set relative order (`tid,watch` or `watch,tid`; default: `tid,watch`).
- `--strict`: Exit with code `2` when warnings occur.
- `-q`, `--quiet`: Suppress non-error output and warnings.
- `--no-color`: Disable ANSI colors (top-level flag).

#### Precedence and `sudo_local`

OpenPAM evaluates `auth sufficient` lines from top to bottom and stops on the first success:

1. `pam_reattach.so` (kept above biometric entries when present, for `tmux` and `screen`)
2. `auth sufficient pam_tid.so` (default first; responds immediately when Touch ID is available)
3. `auth sufficient pam_watchid.so` (default second; fallback in clamshell mode or on external keyboards)
4. `pam_smartcard.so` and `pam_opendirectory.so` (password fallback)

To write to macOS's update-persistent file instead of `/etc/pam.d/sudo`, pass `--file /etc/pam.d/sudo_local`. When targeting `/etc/pam.d/sudo`, `pam_tid` also inspects `/etc/pam.d/sudo_local` (via `auth include sudo_local`) and warns about cross-file duplicates or precedence conflicts.

### Shell Profile Mode (`profile`)

Install, check, preview, or remove a managed `sudo` wrapper block in your shell RC file (`zsh`, `bash`, `fish`, or `xonsh`). The wrapper includes a re-entrancy guard, passes `sudo pam_tid ...` calls through directly, sets `PYTHONDONTWRITEBYTECODE=1` during `sudo` remediation, and warns if an unmanaged `sudo` function or alias already exists in the RC file.

```bash
# Preview the managed block without writing
pam_tid profile --mode all --with-completion --dry-run

# Install or update the block in your detected shell RC file
pam_tid profile --mode all --with-completion

# Specify a shell explicitly (zsh, bash, fish, or xonsh)
pam_tid profile --shell xonsh --mode all --with-completion

# Check or remove the managed block
pam_tid profile --check
pam_tid profile --uninstall
```

### Shell Completion Mode (`completion`)

Print a completion script to `stdout` or install it into your shell's completion directory (`~/.zsh/completions/_pam_tid`, `~/.local/share/bash-completion/completions/pam_tid`, `~/.config/fish/completions/pam_tid.fish`, or `~/.config/xonsh/rc.d/pam_tid.xsh`).

```bash
# Zsh
eval "$(pam_tid completion zsh)"
pam_tid completion zsh --install

# Bash
eval "$(pam_tid completion bash)"
pam_tid completion bash --install

# Fish
pam_tid completion fish | source
pam_tid completion fish --install

# Xonsh (rc.d loads automatically on startup)
execx($(pam_tid completion xonsh))
pam_tid completion xonsh --install
```

All shells also support `--check`, `--uninstall`, and `--path PATH`.

## Development

The repository enforces `ruff` (`select = ["ALL"]`, `preview = true`, 100-character line limit, banned `typing.Any` imports) and `ty` (`all = "error"`, `error-on-warning = true`) via `pre-commit`.

```bash
uv sync --python 3.15
uv run ruff check .
uv run ruff format --check .
uv run ty check
uv run python -m unittest discover -s tests -v
uv run pre-commit install
uv run pre-commit run --all-files
```
