#!/usr/bin/python3 -I
"""SafeInstall: download, quarantine, analyse and only then (maybe) run a script.

Nothing is executed without a person typing the approval word at a terminal,
and no result is ever reported as "safe".
"""

import argparse
import datetime
import getpass
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import requests

VERSION = "0.1.0"
MAX_SCRIPT_BYTES = 10 * 1024 * 1024
MAX_SIGNATURE_BYTES = 1024 * 1024
MAX_REDIRECTS = 5
DOWNLOAD_DEADLINE = 120  # seconds, whole transfer
CLAMAV_TIMEOUT = 300
QUARANTINE_DAYS = 30
APPROVAL_WORD = "EXECUTE"
INTERPRETERS = {"sh", "bash", "dash", "zsh", "ksh", "python3", "python", "perl"}
SYSTEM_CONFIG = Path("/etc/safeinstall")
WINDOWS = os.name == "nt"
# Files that are clearly not PowerShell keep their name on Windows and are refused
NOT_POWERSHELL = {".sh", ".bash", ".zsh", ".py", ".pl", ".bat", ".cmd", ".exe", ".msi", ".vbs",
                  ".js"}

# Exit codes (the script's own exit code is returned when it is executed)
EXIT_ERROR, EXIT_BLOCKED, EXIT_DECLINED = 2, 3, 4

# The analysis only covers the downloaded file, so point the reviewer at places
# where it would fetch or unpack more code.
SUSPICIOUS = [
    (re.compile(r"\b(curl|wget)\b[^\n;]*\|\s*(sudo\s+(-\S+\s+)*)?(\S*/)?(env\s+)?"
                r"(ba|da|z|k)?sh\b"), "pipes remote content into a shell"),
    (re.compile(r"\b(ba|da|z|k)?sh\s+(-c\s+)?[\"']?(<\(|\$\(|`)\s*(curl|wget)\b"),
     "runs remote content in a shell"),
    (re.compile(r"(\beval\b|\bsource\b|^\s*\.\s)[^\n]*\b(curl|wget)\b"),
     "evaluates remote content"),
    (re.compile(r"\bbase64\s+(-d|-D|--decode)\b[^\n]*\|\s*(sudo\s+)?(ba|da|z|k)?sh\b"),
     "decodes hidden content into a shell"),
    (re.compile(r"(?i)\b(iex|invoke-expression)\b[^\n]*"
                r"\b(irm|iwr|curl|wget|invoke-restmethod|invoke-webrequest|downloadstring)\b"),
     "evaluates remote content"),
    (re.compile(r"(?i)\b(irm|iwr|curl|wget|invoke-restmethod|invoke-webrequest|downloadstring)\b"
                r"[^\n]*\|\s*(iex|invoke-expression)\b"), "evaluates remote content"),
    (re.compile(r"(?i)\b(powershell|pwsh)(\.exe)?\b[^\n]*\s-e(c|nc|ncodedcommand)?\s"),
     "runs an encoded PowerShell command"),
]
# Characters that can make the displayed text differ from what is executed
DECEPTIVE = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f​-‏‪-‮⁦-⁩]")


class SafeInstallError(Exception):
    pass


class NotFound(SafeInstallError):
    pass


@dataclass
class Check:
    """Result of one check. `block` forbids execution, `warning` is shown."""
    status: str
    detail: str = ""
    warning: str = ""
    block: bool = False


@dataclass
class Report:
    url: str
    final_url: str
    path: Path
    sha256: str
    checks: dict = field(default_factory=dict)
    warnings: list = field(default_factory=list)

    @property
    def blocked(self):
        return any(c.block for c in self.checks.values())


def printable(text):
    """Neutralise control/bidi characters coming from untrusted sources."""
    return "".join(c if c.isprintable() else "?" for c in str(text))


# --- Locations ---------------------------------------------------------------

def is_admin():
    if WINDOWS:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    return os.geteuid() == 0


def windows_dir(variable, default):
    return Path(os.environ.get(variable) or Path.home() / "AppData" / default) / "SafeInstall"


def data_dir():
    if WINDOWS:
        return windows_dir("LOCALAPPDATA", "Local")
    if is_admin():
        return Path("/var/lib/safeinstall")
    return Path.home() / ".local/share/safeinstall"


def config_dirs():
    if WINDOWS:
        # Any user can create folders in ProgramData, so there is no shared one.
        return [windows_dir("APPDATA", "Roaming")]
    if is_admin():
        return [SYSTEM_CONFIG]
    return [Path.home() / ".config/safeinstall", SYSTEM_CONFIG]


def virustotal_key():
    if os.environ.get("VT_API_KEY"):
        return os.environ["VT_API_KEY"].strip()
    for directory in config_dirs():
        try:
            return (directory / "vt_api_key").read_text().strip() or None
        except (FileNotFoundError, PermissionError):
            continue
    return None


def trusted_gpg_keys():
    keys = []
    for directory in config_dirs():
        try:
            keys += sorted(p for p in (directory / "trusted-keys").iterdir() if p.is_file())
        except (FileNotFoundError, PermissionError):
            continue
    return keys


# --- Download and quarantine -------------------------------------------------

def require_https(url):
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise SafeInstallError(f"Only https:// URLs are accepted: {printable(url)}")
    if parts.username or parts.password:
        raise SafeInstallError("URLs containing credentials are not accepted")


def download(url, limit=MAX_SCRIPT_BYTES):
    """Return (content, final_url). Every redirect hop must also be HTTPS."""
    deadline = time.monotonic() + DOWNLOAD_DEADLINE
    headers = {"User-Agent": f"SafeInstall/{VERSION}", "Accept-Encoding": "identity"}
    try:
        for _ in range(MAX_REDIRECTS + 1):
            require_https(url)
            with requests.get(url, headers=headers, stream=True, timeout=20,
                              allow_redirects=False) as response:
                if response.is_redirect:
                    url = urljoin(url, response.headers["Location"])
                    continue
                if response.status_code in (403, 404, 410):
                    raise NotFound(f"HTTP {response.status_code}: {printable(url)}")
                if response.status_code != 200:
                    raise SafeInstallError(f"HTTP {response.status_code}: {printable(url)}")
                content = bytearray()
                for chunk in response.iter_content(65536):
                    content += chunk
                    if len(content) > limit:
                        raise SafeInstallError(f"File is larger than {limit} bytes")
                    if time.monotonic() > deadline:
                        raise SafeInstallError("Download took too long")
                return bytes(content), url
    except requests.RequestException as exc:
        raise SafeInstallError(f"Download failed: {printable(exc)}") from exc
    raise SafeInstallError("Too many redirects")


def safe_name(url):
    name = urlsplit(url).path.rsplit("/", 1)[-1]
    name = re.sub(r"[^A-Za-z0-9._-]", "_", name).lstrip(".-")[:100] or "script"
    if WINDOWS and Path(name).suffix.lower() not in NOT_POWERSHELL | {".ps1"}:
        name += ".ps1"  # PowerShell only runs files with this extension
    return name


def quarantine(content, name):
    """Store content read-only in a private, per-download directory."""
    root = data_dir() / "quarantine"
    root.mkdir(parents=True, exist_ok=True)
    data_dir().chmod(0o700)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S-")
    path = Path(tempfile.mkdtemp(prefix=stamp, dir=root)) / name
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
    with os.fdopen(fd, "wb") as handle:
        handle.write(content)
    return path


def purge_quarantine():
    """Delete downloads older than QUARANTINE_DAYS, going by the date in their name.

    Only directories named by quarantine() are touched. A failure is reported
    but does not stop the analysis.
    """
    root = data_dir() / "quarantine"
    limit = datetime.datetime.now() - datetime.timedelta(days=QUARANTINE_DAYS)
    removed = []
    for path in sorted(root.iterdir()) if root.is_dir() else []:
        match = re.fullmatch(r"(\d{8}-\d{6})-[a-z0-9_]{8}", path.name)
        if not match or path.is_symlink() or not path.is_dir():
            continue
        try:
            if datetime.datetime.strptime(match[1], "%Y%m%d-%H%M%S") >= limit:
                continue
            if WINDOWS:  # read-only files cannot be deleted there
                for file in path.iterdir():
                    file.chmod(0o600)
            shutil.rmtree(path)
        except ValueError:  # not a real date
            continue
        except OSError as exc:
            print(f"Could not delete {path} from quarantine: {exc}", file=sys.stderr)
            continue
        removed.append(path.name)
    if removed:
        audit("purged", removed=removed)
        print(f"Deleted from quarantine (older than {QUARANTINE_DAYS} days): {len(removed)}",
              file=sys.stderr)


def sha256_of(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


# --- Checks ------------------------------------------------------------------

def check_expected_hash(actual, expected):
    if actual == expected.strip().lower():
        return Check("Match")
    return Check("MISMATCH", f"Expected {printable(expected)}", block=True)


def check_virustotal(sha256):
    """Look the hash up. The file itself is never uploaded."""
    key = virustotal_key()
    if not key:
        return Check("Not Checked", warning="VirusTotal API key is not configured.")
    try:
        response = requests.get(f"https://www.virustotal.com/api/v3/files/{sha256}",
                                headers={"x-apikey": key}, timeout=30, allow_redirects=False)
        if response.status_code == 404:
            return Check("Unknown", warning="VirusTotal has never seen this file.")
        if response.status_code == 401:
            return Check("Error", warning="VirusTotal rejected the API key.")
        if response.status_code == 429:
            return Check("Error", warning="VirusTotal quota exceeded.")
        response.raise_for_status()
        stats = response.json()["data"]["attributes"]["last_analysis_stats"]
        flagged = stats.get("malicious", 0) + stats.get("suspicious", 0)
        total = flagged + stats.get("undetected", 0) + stats.get("harmless", 0)
    except (requests.RequestException, ValueError, KeyError, TypeError, AttributeError) as exc:
        return Check("Error", warning=f"VirusTotal lookup failed ({type(exc).__name__}).")
    detail = f"Detection: {flagged}/{total}"
    if flagged:
        return Check("DETECTED", detail, block=True)
    if not total:
        return Check("Unknown", detail, warning="VirusTotal has no engine results for this file.")
    return Check("Clean", detail)


def check_defender(path):
    """Scan with Microsoft Defender. Only its explicit "no threats" counts as clean."""
    scanner = Path(os.environ.get("ProgramFiles", r"C:\Program Files"),
                   "Windows Defender", "MpCmdRun.exe")
    if not scanner.is_file():
        return Check("Not Checked", warning="Microsoft Defender is not available.")
    try:
        result = subprocess.run([str(scanner), "-Scan", "-ScanType", "3", "-File", str(path),
                                 "-DisableRemediation"], capture_output=True, text=True,
                                errors="replace", stdin=subprocess.DEVNULL,
                                timeout=CLAMAV_TIMEOUT)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return Check("Error", warning=f"Microsoft Defender scan failed ({type(exc).__name__}).")
    if result.returncode == 0 and "found no threats" in result.stdout:
        return Check("Clean")
    if re.search(r"found \d+ threat", result.stdout):
        found = re.search(r"Threat\s*: (.+)", result.stdout)
        return Check("INFECTED", printable(found.group(1).strip()) if found else "", block=True)
    return Check("Error", warning="Microsoft Defender did not complete the scan "
                                  f"(code {result.returncode}).")


def check_clamav(path):
    scanner = shutil.which("clamscan")
    if not scanner and WINDOWS:
        scanner = shutil.which("clamscan", path=str(
            Path(os.environ.get("ProgramFiles", r"C:\Program Files"), "ClamAV")))
    if not scanner:
        return Check("Not Checked", warning="ClamAV is not installed.")
    try:
        result = subprocess.run([scanner, "--no-summary", "--stdout", str(path)],
                                capture_output=True, text=True, errors="replace",
                                stdin=subprocess.DEVNULL, timeout=CLAMAV_TIMEOUT)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return Check("Error", warning=f"ClamAV scan failed ({type(exc).__name__}).")
    if result.returncode == 0:
        return Check("Clean")
    if result.returncode == 1:
        found = re.search(r": (.+) FOUND", result.stdout)
        return Check("INFECTED", printable(found.group(1)) if found else "", block=True)
    lines = (result.stderr.strip() or result.stdout.strip()).splitlines()
    reason = printable(lines[-1]) if lines else "unknown error"
    return Check("Error", warning=f"ClamAV scan failed: {reason}")


def fetch_first(urls):
    """Return (content, url) for the first URL that exists, else (None, None)."""
    for url in urls:
        try:
            return download(url, MAX_SIGNATURE_BYTES)[0], url
        except NotFound:
            continue
    return None, None


def beside(url, suffix):
    parts = urlsplit(url)
    return parts._replace(path=parts.path + suffix, fragment="").geturl()


def verify_gpg(path, signature, keys):
    """Verify against the given keys only, never the user's own keyring."""
    gpg = shutil.which("gpg")
    if not gpg:
        return Check("Not Checked", "GPG", warning="gpg is not installed.")
    with tempfile.TemporaryDirectory(prefix="safeinstall-gpg-") as home:
        sig = Path(home) / "signature"
        sig.write_bytes(signature)
        base = [gpg, "--homedir", home, "--batch", "--no-tty", "--no-autostart",
                "--no-auto-key-retrieve"]
        if keys:
            subprocess.run([*base, "--import", *map(str, keys)], capture_output=True, timeout=60)
        result = subprocess.run([*base, "--status-fd", "1", "--verify", str(sig), str(path)],
                                capture_output=True, text=True, errors="replace", timeout=60)
    status = {}
    for line in result.stdout.splitlines():
        words = line.split(" ", 2)
        if len(words) >= 2 and words[0] == "[GNUPG:]":
            status[words[1]] = words[2] if len(words) == 3 else ""
    if "BADSIG" in status:
        return Check("INVALID", "GPG: file does not match its signature", block=True)
    if result.returncode == 0 and "GOODSIG" in status and "VALIDSIG" in status:
        signer = printable(status["GOODSIG"].partition(" ")[2])
        return Check("Valid", f"GPG: {signer} [{status['VALIDSIG'].split()[0]}]")
    if "EXPKEYSIG" in status or "REVKEYSIG" in status or "EXPSIG" in status:
        return Check("INVALID", "GPG: key or signature expired or revoked", block=True)
    if "NO_PUBKEY" in status:
        return Check("Not Verified", f"GPG: unknown key {status['NO_PUBKEY']}",
                     warning="A signature exists, but its key is not one you trust.")
    return Check("Not Verified", "GPG", warning="The signature file could not be verified.")


def verify_cosign(path, url, args):
    cosign = shutil.which("cosign")
    if not cosign:
        return Check("Not Checked", "Cosign", warning="cosign is not installed.")
    candidates = ([args.signature] if args.signature else
                  [beside(url, s) for s in (".sigstore.json", ".bundle")])
    signature, _ = fetch_first(candidates)
    if signature is None:
        return Check("Not Available", "Cosign", warning="No Cosign bundle was found.")
    if args.cosign_key:
        trust = ["--key", args.cosign_key]
    else:
        trust = ["--certificate-identity", args.cosign_identity,
                 "--certificate-oidc-issuer", args.cosign_issuer]
    with tempfile.TemporaryDirectory(prefix="safeinstall-cosign-") as tmp:
        bundle = Path(tmp) / "bundle"
        bundle.write_bytes(signature)
        result = subprocess.run([cosign, "verify-blob", "--bundle", str(bundle), *trust,
                                 str(path)], capture_output=True, text=True, errors="replace",
                                stdin=subprocess.DEVNULL, timeout=120)
    if result.returncode == 0:
        return Check("Valid", f"Cosign: {printable(args.cosign_identity or args.cosign_key)}")
    return Check("INVALID", "Cosign: verification failed", block=True)


def check_signature(path, url, args):
    wants_cosign = bool(args.cosign_key or args.cosign_identity)
    required = wants_cosign or bool(args.gpg_key)
    try:
        if wants_cosign:
            check = verify_cosign(path, url, args)
        else:
            candidates = ([args.signature] if args.signature else
                          [beside(url, s) for s in (".asc", ".sig")])
            signature, _ = fetch_first(candidates)
            if signature is None:
                check = Check("Not Available", warning="No digital signature available.")
            else:
                keys = [args.gpg_key] if args.gpg_key else trusted_gpg_keys()
                check = verify_gpg(path, signature, keys)
    except (SafeInstallError, OSError, subprocess.TimeoutExpired) as exc:
        check = Check("Error", warning=f"Signature check failed: {printable(exc)}")
    # Otherwise an attacker could get past a requested check by removing the signature.
    if required and check.status != "Valid":
        check.block = True
    return check


def review_content(content):
    text = content.decode("utf-8", errors="replace")
    warnings = []
    for number, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        for pattern, reason in SUSPICIOUS:
            if pattern.search(line):
                warnings.append(f"Line {number} {reason}; that content was NOT analysed.")
                break
    if DECEPTIVE.search(text):
        warnings.append("Contains control or invisible characters that can hide code.")
    if WINDOWS and not content.isascii() and not content.startswith(b"\xef\xbb\xbf"):
        warnings.append("Contains non-ASCII text without a BOM; Windows PowerShell may read it "
                        "differently from what is shown here.")
    if len(warnings) > 10:
        warnings[10:] = [f"... and {len(warnings) - 10} more warnings."]
    return warnings


# --- Presentation ------------------------------------------------------------

def print_report(report):
    line = "=" * 32
    print(f"\n{line}\n    OpenSourceIT SafeInstall\n{line}\n")
    print(f"File: {report.path.name}")
    print(f"URL: {printable(report.url)}")
    if report.final_url != report.url:
        print(f"Redirected to: {printable(report.final_url)}")
    print(f"SHA256: {report.sha256}")
    print(f"Quarantine: {report.path}")
    for name, check in report.checks.items():
        print(f"\n{name}:")
        if check.detail:
            print(f"  {check.detail}")
        print(f"  Status: {check.status}")
    verdict = "BLOCKED" if report.blocked else "REVIEW"
    print(f"\n{'-' * 32}\nSecurity Assessment: {verdict}\n{'-' * 32}")
    if report.warnings:
        print("\nWARNING:")
        for warning in report.warnings:
            print(f"- {warning}")
    if not report.blocked:
        print("\nNo detections does not mean the script is safe. Read it before approving.")


def show_script(path):
    less = shutil.which("less")
    if less:
        # No -R: escape sequences are shown, not interpreted. LESSSECURE disables
        # shell escapes and preprocessors.
        env = {k: v for k, v in os.environ.items() if not k.startswith("LESS")}
        subprocess.run([less, "-N", "-L", "-f", "--", str(path)],
                       env={**env, "LESSSECURE": "1"})
        return
    for number, line in enumerate(path.read_text("utf-8", errors="replace").splitlines(), 1):
        print(f"{number:5} {printable(line.expandtabs())}")


def ask_yes_no(question):
    while True:
        answer = input(f"{question}\n[Y/N] ").strip().lower()
        if answer in ("y", "yes", "s", "sim"):
            return True
        if answer in ("n", "no", "nao", "não"):
            return False


# --- Audit log and execution -------------------------------------------------

def audit(event, **fields):
    entry = {"time": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
             "event": event, "user": getpass.getuser(), "uid": None if WINDOWS else os.getuid(),
             "sudo_user": os.environ.get("SUDO_USER"), **fields}
    directory = data_dir()
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(directory / "audit.log", os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    with os.fdopen(fd, "w") as handle:
        handle.write(json.dumps(entry, ensure_ascii=True) + "\n")


def powershell():
    return str(Path(os.environ.get("SystemRoot", r"C:\Windows"),
                    "System32", "WindowsPowerShell", "v1.0", "powershell.exe"))


def windows_command(path, content):
    """Windows only runs PowerShell scripts; others belong in WSL."""
    if path.suffix.lower() != ".ps1" or content.startswith(b"#!"):
        raise SafeInstallError("Only PowerShell scripts can be executed on Windows. "
                               "Use SafeInstall inside WSL for Linux scripts")
    if b"\0" in content or content.lstrip()[:1] == b"<" and content.lstrip()[:2] != b"<#":
        raise SafeInstallError("This is not a script (binary or HTML content)")
    # The policy applies to this process only; a Group Policy still takes precedence.
    return [powershell(), "-NoProfile", "-ExecutionPolicy", "RemoteSigned", "-File", str(path)]


def interpreter_command(content):
    """Command prefix that runs this script, using our PATH rather than its paths."""
    first = content.split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
    if first.startswith("#!"):
        words = first[2:].split()
        if words and Path(words[0]).name == "env":
            words = [w for w in words[1:] if w != "-S"]
        name = Path(words[0]).name if words else ""
        if name not in INTERPRETERS:
            raise SafeInstallError(f"Unsupported interpreter: {printable(first)}")
        options = words[1:]
    else:
        if b"\0" in content or content.lstrip()[:1] == b"<":
            raise SafeInstallError("This is not a script (binary or HTML content)")
        name, options = "bash", []
    binary = shutil.which(name)
    if not binary:
        raise SafeInstallError(f"Interpreter not installed: {name}")
    return [binary, *options]


def execute(report, script_args):
    if sha256_of(report.path) != report.sha256:
        raise SafeInstallError("The quarantined file changed after it was analysed")
    content = report.path.read_bytes()
    if WINDOWS:
        command = [*windows_command(report.path, content), *script_args]
    else:
        command = [*interpreter_command(content), str(report.path), *script_args]
    env = {k: v for k, v in os.environ.items()
           if k.upper() not in ("VT_API_KEY", "NODEFAULTCURRENTDIRECTORYINEXEPATH")}
    return subprocess.run(command, env=env).returncode


# --- Main flow ---------------------------------------------------------------

def analyse(args):
    print(f"Downloading {printable(args.url)} (it will not be executed)...", file=sys.stderr)
    content, final_url = download(args.url)
    if not content:
        raise SafeInstallError("The downloaded file is empty")
    path = quarantine(content, safe_name(args.url))
    report = Report(args.url, final_url, path, hashlib.sha256(content).hexdigest())
    print("Analysing (ClamAV can take a while)...", file=sys.stderr)
    if args.sha256:
        report.checks["Expected SHA256"] = check_expected_hash(report.sha256, args.sha256)
    report.checks["VirusTotal"] = check_virustotal(report.sha256)
    if WINDOWS:
        report.checks["Microsoft Defender"] = check_defender(path)
    clamav = check_clamav(path)
    if not WINDOWS or clamav.status != "Not Checked":  # optional next to Defender
        report.checks["ClamAV"] = clamav
    report.checks["Digital Signature"] = check_signature(path, args.url, args)
    report.warnings = [c.warning for c in report.checks.values() if c.warning]
    report.warnings += review_content(content)
    return report


def run(args):
    purge_quarantine()
    report = analyse(args)
    print_report(report)
    record = {"url": report.url, "final_url": report.final_url, "sha256": report.sha256,
              "file": str(report.path), "warnings": report.warnings,
              "checks": {n: f"{c.status} {c.detail}".strip() for n, c in report.checks.items()}}
    if report.blocked:
        audit("blocked", **record)
        print("\nExecution refused. The file stays in quarantine.")
        return EXIT_BLOCKED
    if args.check_only:
        audit("checked", **record)
        return 0
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        audit("not_approved", **record)
        print("\nApproval needs an interactive terminal. Nothing was executed.")
        return EXIT_DECLINED

    inspected = approved = False
    try:
        inspected = ask_yes_no("\nDo you want to inspect the script?")
        if inspected:
            show_script(report.path)
        account = getpass.getuser()
        if is_admin():
            account = f"{account} (ADMINISTRATOR)" if WINDOWS else "root"
        print(f"\nThe script will run as: {account}")
        answer = input(f"Type {APPROVAL_WORD} to run it, anything else to cancel: ")
        approved = answer.strip() == APPROVAL_WORD
    except (EOFError, KeyboardInterrupt):
        print()
    record["inspected"] = inspected
    if not approved:
        audit("declined", **record)
        print("Cancelled. Nothing was executed.")
        return EXIT_DECLINED

    # Recorded first: if the log cannot be written, the script does not run.
    audit("approved", **record)
    exit_code = None
    try:
        exit_code = execute(report, args.script_args)
    finally:
        audit("executed" if exit_code is not None else "execution_failed",
              url=report.url, sha256=report.sha256, exit_code=exit_code)
    print(f"\nScript finished with exit code {exit_code}.")
    return exit_code if exit_code >= 0 else 128 - exit_code


def set_virustotal_key():
    """Ask for the key, test it and store it readable by this account only."""
    key = getpass.getpass("VirusTotal API key (not shown): ").strip()
    if not key:
        print("Nothing was changed.")
        return EXIT_DECLINED
    os.environ["VT_API_KEY"] = key
    warning = check_virustotal("0" * 64).warning
    if "rejected" in warning:
        raise SafeInstallError("VirusTotal rejected the API key; it was not saved")
    directory = config_dirs()[0]
    directory.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(dir=directory)  # created with mode 0600
    with os.fdopen(handle, "w") as file:
        file.write(key + "\n")
    os.replace(temporary, directory / "vt_api_key")
    print(f"Saved in {directory / 'vt_api_key'}")
    return 0


def parse_args(argv):
    parser = argparse.ArgumentParser(
        prog="safe-install",
        description="Download, quarantine and analyse an install script before running it.",
        epilog="Arguments for the script itself go after --")
    parser.add_argument("url", nargs="?", help="https:// address of the script")
    parser.add_argument("--set-vt-key", action="store_true",
                        help="ask for the VirusTotal API key, test it and save it")
    parser.add_argument("--check-only", action="store_true", help="analyse, never execute")
    parser.add_argument("--sha256", help="expected SHA256; a mismatch blocks execution")
    parser.add_argument("--signature", metavar="URL",
                        help="signature or Cosign bundle URL (default: looked for beside the script)")
    parser.add_argument("--gpg-key", metavar="FILE",
                        help="require a valid GPG signature from this public key")
    parser.add_argument("--cosign-key", metavar="FILE",
                        help="require a valid Cosign signature from this public key")
    parser.add_argument("--cosign-identity", metavar="ID",
                        help="require a keyless Cosign signature from this identity")
    parser.add_argument("--cosign-issuer", metavar="URL", help="OIDC issuer of that identity")
    parser.add_argument("--version", action="version", version=f"SafeInstall {VERSION}")
    argv = list(argv)
    script_args = []
    if "--" in argv:
        split = argv.index("--")
        argv, script_args = argv[:split], argv[split + 1:]
    args = parser.parse_args(argv)
    args.script_args = script_args
    if bool(args.url) == args.set_vt_key:
        parser.error("give the URL of a script (or only --set-vt-key)")
    if bool(args.cosign_identity) != bool(args.cosign_issuer):
        parser.error("--cosign-identity and --cosign-issuer must be used together")
    if sum(map(bool, (args.gpg_key, args.cosign_key, args.cosign_identity))) > 1:
        parser.error("choose only one of --gpg-key, --cosign-key and --cosign-identity")
    for key in (args.gpg_key, args.cosign_key):
        if key and not Path(key).is_file():
            parser.error(f"key file not found: {key}")
    return args


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(errors="replace")
    if WINDOWS:
        # Otherwise programs in the current folder would be found before the real ones
        os.environ["NoDefaultCurrentDirectoryInExePath"] = "1"
        if getattr(sys, "frozen", False):
            import ctypes  # do not let child programs load the DLLs bundled in the .exe
            ctypes.windll.kernel32.SetDllDirectoryW(None)
            if not argv:  # probably double-clicked: keep the window open
                print("SafeInstall is used from a terminal:\n\n"
                      "  safe-install https://site.com/install.ps1\n")
                input("Press Enter to close.")
                return EXIT_ERROR
    args = parse_args(argv)
    try:
        return set_virustotal_key() if args.set_vt_key else run(args)
    except (SafeInstallError, OSError) as exc:
        print(f"\nError: {printable(exc)}", file=sys.stderr)
        try:
            audit("error", url=args.url, error=printable(exc))
        except OSError as log_exc:
            print(f"Could not write the audit log: {log_exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
