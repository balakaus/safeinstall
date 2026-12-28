# OpenSourceIT SafeInstall

**English** | [Português](README.pt.md)

A replacement for the habit of running `curl … | sudo bash`. SafeInstall downloads
the script, quarantines it, analyses it and only runs it after you type your
approval at the terminal. It never calls a script "safe": the result is always
`REVIEW` or `BLOCKED`.

## Installation

Packages are on the [Releases page](../../releases/latest), with their hashes in
`SHA256SUMS`.

| System | File | Scripts it can run |
|---|---|---|
| Debian, Ubuntu and derivatives | `safe-install_VERSION_all.deb` | sh, bash, dash, zsh, ksh, Python, Perl |
| macOS (Apple Silicon) | `safe-install-macos-arm64.tar.gz` | same as above |
| macOS (Intel) | `safe-install-macos-x64.tar.gz` | same as above |
| Windows 10/11 (64-bit) | `safe-install-windows-x64.msi` | PowerShell (`.ps1`) |

### Debian and Ubuntu

```bash
sudo apt install ./safe-install_*_all.deb
```

If you previously used `install.sh`, delete `/usr/local/bin/safe-install`;
otherwise that copy is still used instead of the packaged one.

### macOS

```bash
tar -xzf safe-install-macos-*.tar.gz
sudo mkdir -p /usr/local/bin
sudo install -m 755 safe-install /usr/local/bin/safe-install
brew install clamav gnupg
```

ClamAV and GnuPG are optional; without them, those checks are reported as not done.
ClamAV also has to be configured and needs its database, downloaded with
`freshclam`.

### Windows

Open the `.msi` file to install. Administrator approval is required: the program goes
into `C:\Program Files\SafeInstall` and the command is added to the `PATH`. Then open
a new Terminal, without administrator rights:

```powershell
safe-install https://site.com/install.ps1
```

The analysis uses Microsoft Defender, and also ClamAV if it is installed. For Linux
scripts, use the `.deb` package inside WSL.

To update, open the `.msi` of the new version. To uninstall, use Settings > Apps; the
quarantine and the log are not deleted.

### macOS and Windows warnings

The programs do not carry a paid Apple or Microsoft digital signature, so Gatekeeper
or SmartScreen may warn about or prevent the first run. Check the hash against
`SHA256SUMS` first. If you would rather not trust the binary, run the source code:
`python3 safe_install.py` (needs the `requests` package).

### From source, on Debian and Ubuntu

```bash
sudo ./install.sh
```

The installer (its messages are in Portuguese) takes care of the dependencies, the
`safe-install` command, the configuration folders and the VirusTotal key, which it
asks for, tests and saves. Run it again to update the program or change the key.

`cosign` is optional and only needed to verify Cosign signatures.

### VirusTotal key

Get one at <https://www.virustotal.com> (profile > API key). Without a key,
SafeInstall still works but warns that VirusTotal was not consulted. Check that the
terms of the free key allow your intended use.

If you installed one of the packages, this command asks for the key, tests it and
saves it for the current account:

```bash
safe-install --set-vt-key
```

On Windows it is stored in `%APPDATA%\SafeInstall\vt_api_key`. `install.sh` stores it
in two places, readable by the owner only:

| Who runs it | File |
|---|---|
| root / `sudo` | `/etc/safeinstall/vt_api_key` |
| the user who installed it | `~/.config/safeinstall/vt_api_key` |

Other users have to create the file in their own folder or use the `VT_API_KEY`
variable.

## Usage

```bash
safe-install https://site.com/install.sh
```

The script runs as the account that ran `safe-install`. Use `sudo` only if the script
really needs root.

| Option | Effect |
|---|---|
| `--set-vt-key` | Asks for and saves the VirusTotal key, without analysing anything |
| `--check-only` | Analyses and never runs |
| `--sha256 HASH` | Blocks if the hash is different |
| `--signature URL` | Address of the signature (by default, looked for beside the script) |
| `--gpg-key FILE` | Requires a valid GPG signature from this key |
| `--cosign-key FILE` | Requires a valid Cosign signature from this key |
| `--cosign-identity ID --cosign-issuer URL` | Requires a *keyless* Cosign signature from this identity |
| `-- ARGUMENTS` | Everything after `--` is passed to the script |

## What blocks a script

- Any detection by VirusTotal (even 1 engine), ClamAV or Microsoft Defender.
- An invalid, expired or revoked signature.
- A hash different from the one given in `--sha256`.
- A required signature (`--gpg-key`, `--cosign-*`) that is missing or not verified.

There is no option to ignore a block or to approve automatically. Without an
interactive terminal, nothing is run.

A check that could not be done (no key, no network, ClamAV without its database) is
shown as a warning, never as `Clean`.

## GPG signatures

A signature only counts as valid if it comes from a key you trust. Put the public
keys in `/etc/safeinstall/trusted-keys/` or `~/.config/safeinstall/trusted-keys/`
(on Windows, `%APPDATA%\SafeInstall\trusted-keys\`). Get them through a different
channel from the script's own site. A key in that folder is accepted for scripts from
any site; to require a specific key, use `--gpg-key`.

## Where data is stored

`/var/lib/safeinstall/` for root, `~/.local/share/safeinstall/` for everyone else.
On Windows, `%LOCALAPPDATA%\SafeInstall\`:

- `quarantine/`: the downloaded files, read-only. Each time `safe-install` runs, it
  permanently deletes those older than 30 days (`QUARANTINE_DAYS` in
  `safe_install.py`). If it is never run again, nothing is deleted.
- `audit.log`: one JSON line per event (`checked`, `blocked`, `not_approved`,
  `declined`, `approved`, `executed`, `execution_failed`, `purged`, `error`). If the
  log cannot be written, the script is not run.

## Exit codes

`2` error, `3` blocked, `4` not approved. If the script is run, its own exit code is
returned.

## Limitations

- **On Windows, avoid an administrator terminal.** The quarantine is the same with and
  without elevated rights, so another program in your account could alter the files.
- **Only the downloaded file is analysed.** If the script fetches more code, that code
  is not checked. There are warnings for the most common patterns, but they are easy
  to evade.
- **There is no sandbox.** Once approved, the script has all the permissions of the
  account.
- **VirusTotal is only queried by hash.** The file is never uploaded, so new or
  uncommon scripts show up as `Unknown`.
- **Root can alter the log.** For serious auditing, send it to another machine.
- **It does not stop anyone from using `curl … | bash`.** See below.

## Blocking direct execution of remote content

SafeInstall does not do this, because the shell runs `curl | bash` without going
through it. Possible measures, from simplest to strongest:

1. `sudoers` rules that only allow `safe-install` instead of `sudo bash`.
2. An outbound proxy that only accepts approved domains.
3. `fapolicyd`, which controls which programs and scripts can run. It does not see
   content received through a pipe, so it complements the other measures.

A shell alias or hook helps against slips, but it is not a security barrier.

## Development

```bash
/usr/bin/python3 -m unittest -v
packaging/build-deb.sh
```

GitHub Actions tests and builds the packages for all three systems on every change.
To publish a version, update `VERSION` in `safe_install.py` and push the matching tag
(for example, `v0.1.0`).

## License

[MIT](LICENSE)
