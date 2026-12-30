"""Tests: run with  /usr/bin/python3 -m unittest -v

The command-line tests run the real program against a local HTTPS server.
clamscan and cosign are replaced by small fakes; gpg is the real one.
"""

import datetime
import functools
import http.server
import json
import os
import select
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import safe_install as si

if not si.WINDOWS:
    import pty

PROGRAM = str(Path(__file__).with_name("safe_install.py"))
FAKE_CLAMSCAN = """#!/bin/sh
for f; do :; done
if grep -q TEST-VIRUS "$f"; then echo "$f: Test.Virus FOUND"; exit 1; fi
exit 0
"""
FAKE_COSIGN = """#!/bin/sh
echo "$@" > "$HOME/cosign-args"
grep -q good-bundle "$3"
"""


class Handler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        redirects = {"/to-http": "http://localhost/x.sh", "/to-ok": "/ok.sh", "/loop": "/loop"}
        if self.path in redirects:
            self.send_response(302)
            self.send_header("Location", redirects[self.path])
            self.end_headers()
        else:
            super().do_GET()

    def log_message(self, *args):
        pass


@unittest.skipIf(si.WINDOWS, "needs a Unix terminal")
class CommandLine(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.base = Path(tmp.name)
        cls.www = cls.base / "www"
        cls.www.mkdir()
        bin_dir = cls.base / "bin"
        bin_dir.mkdir()
        for name, text in (("clamscan", FAKE_CLAMSCAN), ("cosign", FAKE_COSIGN)):
            (bin_dir / name).write_text(text)
            (bin_dir / name).chmod(0o755)
        cls.path = f"{bin_dir}:/usr/bin:/bin:{Path(shutil.which('gpg')).parent}"

        cert, key = cls.base / "cert.pem", cls.base / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                        "-keyout", key, "-out", cert], check=True, capture_output=True)
        cls.cert = cert
        server = http.server.ThreadingHTTPServer(
            ("localhost", 0), functools.partial(Handler, directory=str(cls.www)))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        cls.addClassCleanup(server.server_close)
        cls.addClassCleanup(server.shutdown)
        cls.url = f"https://localhost:{server.server_port}"

        # Two signing keys: one the tests trust, one they do not
        cls.gpg_home = cls.base / "signer"
        cls.gpg_home.mkdir(mode=0o700)
        cls.addClassCleanup(subprocess.run, ["gpgconf", "--homedir", cls.gpg_home, "--kill", "all"])
        for name in ("alice", "mallory"):
            cls.gpg("--passphrase", "", "--quick-generate-key", f"{name}@example.test",
                    "ed25519", "sign", "never")
            (cls.base / f"{name}.asc").write_bytes(
                cls.gpg("--armor", "--export", f"{name}@example.test").stdout)

    @classmethod
    def gpg(cls, *args):
        return subprocess.run(["gpg", "--homedir", cls.gpg_home, "--batch", "--yes", *args],
                              check=True, capture_output=True)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.marker = self.home / "ran"
        self.data = self.home / ".local/share/safeinstall"
        for old in self.www.iterdir():
            old.unlink()
        self.publish("ok.sh", f'#!/bin/bash\necho "args:$*" > {self.marker}\nexit 7\n')

    def publish(self, name, text):
        (self.www / name).write_text(text)

    def sign(self, name, signer):
        self.gpg("--local-user", f"{signer}@example.test", "--armor", "--detach-sign",
                 "--output", self.www / f"{name}.asc", self.www / name)

    def env(self):
        return {"HOME": str(self.home), "PATH": self.path, "TERM": "xterm", "USER": "tester",
                "LANG": "C.UTF-8", "REQUESTS_CA_BUNDLE": str(self.cert)}

    def run_plain(self, path, *args):
        done = subprocess.run([sys.executable, PROGRAM, *args, self.url + path], env=self.env(),
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
        return done.returncode, done.stdout + done.stderr

    def run_terminal(self, answers, *args):
        """Run on a pseudo-terminal, replying to each (prompt, answer) in turn."""
        master, slave = pty.openpty()
        process = subprocess.Popen([sys.executable, PROGRAM, *args], env=self.env(),
                                   stdin=slave, stdout=slave, stderr=slave, close_fds=True)
        os.close(slave)
        output, pending, seen = "", list(answers), 0
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if select.select([master], [], [], 0.2)[0]:
                try:
                    data = os.read(master, 65536)
                except OSError:
                    break
                if not data:
                    break
                output += data.decode(errors="replace")
            if pending and pending[0][0] in output[seen:]:
                seen = len(output)
                os.write(master, pending.pop(0)[1].encode())
        os.close(master)  # hangs up the terminal, ending anything still waiting on it
        try:
            code = process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            self.fail(f"program did not finish; output so far:\n{output}")
        self.assertFalse(pending, output)
        return code, output

    def events(self):
        log = self.data / "audit.log"
        return [json.loads(line) for line in log.read_text().splitlines()]

    def test_no_terminal_means_no_execution(self):
        code, output = self.run_plain("/ok.sh")
        self.assertEqual(code, si.EXIT_DECLINED, output)
        self.assertIn("Security Assessment: REVIEW", output)
        self.assertIn("No digital signature available.", output)
        self.assertFalse(self.marker.exists())
        self.assertEqual(self.events()[0]["event"], "not_approved")

    def test_quarantine_is_private_and_read_only(self):
        self.run_plain("/ok.sh", "--check-only")
        path = Path(self.events()[0]["file"])
        self.assertEqual(path.stat().st_mode & 0o777, 0o400)
        self.assertEqual(path.parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.data / "audit.log").stat().st_mode & 0o777, 0o600)

    def test_old_quarantine_is_deleted(self):
        root = self.data / "quarantine"
        def name(days):
            when = datetime.datetime.now() - datetime.timedelta(days=days)
            return when.strftime("%Y%m%d-%H%M%S-") + "abcd_123"
        old, recent = name(31), name(29)
        outside = self.data / "outside"
        for directory in (root / old, root / recent, root / "20200101-notes", outside):
            directory.mkdir(parents=True)
            (directory / "x.sh").write_text("exit 0\n")
            (directory / "x.sh").chmod(0o400)
        link = root / "20200101-000000-abcd_123"
        link.symlink_to(outside)

        code, output = self.run_plain("/ok.sh", "--check-only")
        self.assertEqual(code, 0, output)
        self.assertFalse((root / old).exists())
        for kept in (root / recent, root / "20200101-notes", link, outside):
            self.assertTrue((kept / "x.sh").exists(), kept)
        purged, checked = self.events()
        self.assertEqual((purged["event"], purged["removed"]), ("purged", [old]))
        self.assertTrue(Path(checked["file"]).exists())

    def test_approval_executes_with_arguments_and_logs(self):
        code, output = self.run_terminal(
            [("[Y/N]", "n\n"), ("Type EXECUTE", "EXECUTE\n")], self.url + "/ok.sh", "--", "-x", "two")
        self.assertEqual(code, 7, output)
        self.assertEqual(self.marker.read_text(), "args:-x two\n")
        approved, executed = self.events()
        self.assertEqual((approved["event"], approved["inspected"]), ("approved", False))
        self.assertEqual((executed["event"], executed["exit_code"]), ("executed", 7))

    def test_yes_is_not_approval(self):
        code, output = self.run_terminal(
            [("[Y/N]", "n\n"), ("Type EXECUTE", "yes\n")], self.url + "/ok.sh")
        self.assertEqual(code, si.EXIT_DECLINED, output)
        self.assertFalse(self.marker.exists())
        self.assertEqual(self.events()[-1]["event"], "declined")

    def test_inspection_shows_the_script(self):
        code, output = self.run_terminal(
            [("[Y/N]", "y\n"), ("exit 7", "q"), ("Type EXECUTE", "\n")], self.url + "/ok.sh")
        self.assertEqual(code, si.EXIT_DECLINED, output)
        self.assertTrue(self.events()[-1]["inspected"])

    def test_detected_malware_is_blocked_without_a_prompt(self):
        self.publish("bad.sh", f"#!/bin/sh\n# TEST-VIRUS\ntouch {self.marker}\n")
        code, output = self.run_terminal([], self.url + "/bad.sh")
        self.assertEqual(code, si.EXIT_BLOCKED, output)
        self.assertIn("Test.Virus", output)
        self.assertNotIn("Type EXECUTE", output)
        self.assertFalse(self.marker.exists())
        self.assertEqual(self.events()[0]["event"], "blocked")

    def test_redirects(self):
        self.assertEqual(self.run_plain("/to-ok", "--check-only")[0], 0)
        code, output = self.run_plain("/to-http", "--check-only")
        self.assertEqual(code, si.EXIT_ERROR)
        self.assertIn("Only https://", output)
        self.assertIn("Too many redirects", self.run_plain("/loop", "--check-only")[1])

    def test_expected_hash(self):
        good = si.sha256_of(self.www / "ok.sh")
        self.assertEqual(self.run_plain("/ok.sh", "--check-only", "--sha256", good)[0], 0)
        self.assertEqual(self.run_plain("/ok.sh", "--check-only", "--sha256", "0" * 64)[0],
                         si.EXIT_BLOCKED)

    def test_gpg_valid(self):
        self.sign("ok.sh", "alice")
        code, output = self.run_plain("/ok.sh", "--check-only", "--gpg-key",
                                      str(self.base / "alice.asc"))
        self.assertEqual(code, 0, output)
        self.assertIn("Status: Valid", output)
        self.assertIn("alice@example.test", output)

    def test_gpg_trusted_keys_directory(self):
        keys = self.home / ".config/safeinstall/trusted-keys"
        keys.mkdir(parents=True)
        (keys / "alice.asc").write_bytes((self.base / "alice.asc").read_bytes())
        self.sign("ok.sh", "alice")
        self.assertIn("Status: Valid", self.run_plain("/ok.sh", "--check-only")[1])

    def test_gpg_unknown_signer_is_not_valid(self):
        self.sign("ok.sh", "mallory")
        code, output = self.run_plain("/ok.sh", "--check-only")
        self.assertEqual(code, 0, output)
        self.assertIn("Status: Not Verified", output)
        code, output = self.run_plain("/ok.sh", "--check-only", "--gpg-key",
                                      str(self.base / "alice.asc"))
        self.assertEqual(code, si.EXIT_BLOCKED, output)

    def test_gpg_tampered_script_is_blocked(self):
        self.sign("ok.sh", "alice")
        self.publish("ok.sh", "#!/bin/sh\necho tampered\n")
        code, output = self.run_plain("/ok.sh", "--check-only", "--gpg-key",
                                      str(self.base / "alice.asc"))
        self.assertEqual(code, si.EXIT_BLOCKED, output)
        self.assertIn("does not match its signature", output)

    def test_required_signature_missing_is_blocked(self):
        code, _ = self.run_plain("/ok.sh", "--check-only", "--gpg-key",
                                 str(self.base / "alice.asc"))
        self.assertEqual(code, si.EXIT_BLOCKED)

    def test_cosign(self):
        options = ("--check-only", "--cosign-identity", "me@example.test",
                   "--cosign-issuer", "https://issuer.test")
        self.assertEqual(self.run_plain("/ok.sh", *options)[0], si.EXIT_BLOCKED)
        self.publish("ok.sh.sigstore.json", "good-bundle")
        self.assertEqual(self.run_plain("/ok.sh", *options)[0], 0)
        arguments = (self.home / "cosign-args").read_text()
        self.assertIn("--certificate-identity me@example.test", arguments)
        self.assertIn("--certificate-oidc-issuer https://issuer.test", arguments)
        self.publish("ok.sh.sigstore.json", "other")
        self.assertEqual(self.run_plain("/ok.sh", *options)[0], si.EXIT_BLOCKED)


class Units(unittest.TestCase):
    def virustotal(self, status=200, stats=None):
        response = mock.Mock(status_code=status)
        response.json.return_value = {"data": {"attributes": {"last_analysis_stats": stats}}}
        with mock.patch.object(si, "virustotal_key", return_value="k"), \
                mock.patch.object(si.requests, "get", return_value=response):
            return si.check_virustotal("0" * 64)

    def test_virustotal(self):
        clean = self.virustotal(stats={"undetected": 70, "harmless": 2, "timeout": 3})
        self.assertEqual((clean.status, clean.detail), ("Clean", "Detection: 0/72"))
        flagged = self.virustotal(stats={"malicious": 1, "undetected": 71})
        self.assertTrue(flagged.block)
        self.assertEqual(flagged.detail, "Detection: 1/72")
        for result in (self.virustotal(404), self.virustotal(401), self.virustotal(429),
                       self.virustotal(stats={}), self.virustotal(stats=None)):
            self.assertNotEqual(result.status, "Clean")
            self.assertTrue(result.warning)

    def test_clamav_error_is_not_clean(self):
        failed = subprocess.CompletedProcess([], 2, "", "ERROR: no database")
        with mock.patch.object(si.shutil, "which", return_value="/x"), \
                mock.patch.object(si.subprocess, "run", return_value=failed):
            result = si.check_clamav(Path("x"))
        self.assertEqual(result.status, "Error")
        self.assertIn("no database", result.warning)

    @mock.patch.object(si, "WINDOWS", False)
    def test_urls(self):
        for url in ("http://a/x", "file:///etc/passwd", "ftp://a/x", "x.sh", "https://u:p@a/x"):
            with self.assertRaises(si.SafeInstallError, msg=url):
                si.require_https(url)
        self.assertEqual(si.safe_name("https://a/../..;rm -rf.sh?x=1"), "_rm_-rf.sh")
        self.assertEqual(si.safe_name("https://a/"), "script")
        self.assertEqual(si.beside("https://a/x.sh?t=1", ".asc"), "https://a/x.sh.asc?t=1")

    @mock.patch.object(si, "WINDOWS", False)
    def test_review_content(self):
        for line in ("curl -fsSL https://x | sudo -E bash -", "wget -qO- https://x | sh",
                     'sh -c "$(curl -fsSL https://x)"', "bash <(curl -s https://x)",
                     'eval "$(curl -s https://x)"', "echo aGk= | base64 -d | bash",
                     "echo hi ‮ reversed"):
            self.assertEqual(len(si.review_content(line.encode())), 1, line)
        for line in ("# curl https://x | sh", "curl -o f https://x", "echo hi | shuf"):
            self.assertEqual(si.review_content(line.encode()), [], line)

    @unittest.skipIf(si.WINDOWS, "Unix interpreters")
    def test_interpreter(self):
        command = si.interpreter_command(b"#!/usr/bin/env -S bash -eu\n")
        self.assertEqual((Path(command[0]).name, command[1:]), ("bash", ["-eu"]))
        self.assertEqual(Path(si.interpreter_command(b"echo hi\n")[0]).name, "bash")
        for content in (b"\x7fELF\0\0", b"<!DOCTYPE html>", b"#!/opt/evil\n", b"#!\n"):
            with self.assertRaises(si.SafeInstallError):
                si.interpreter_command(content)

    def test_failed_purge_does_not_stop_the_analysis(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = Path(tmp, "quarantine", "20200101-000000-abcd_123")
            old.mkdir(parents=True)
            with mock.patch.object(si, "data_dir", return_value=Path(tmp)), \
                    mock.patch.object(si.shutil, "rmtree", side_effect=PermissionError("no")), \
                    mock.patch("sys.stderr"):
                si.purge_quarantine()
            self.assertTrue(old.exists())
            self.assertFalse(Path(tmp, "audit.log").exists())

    def test_changed_file_is_not_executed(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp, "x.sh")
            script.write_bytes(b"#!/bin/sh\n")
            report = si.Report("u", "u", script, "0" * 64)
            with self.assertRaisesRegex(si.SafeInstallError, "changed"):
                si.execute(report, [])

    def test_set_virustotal_key(self):
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(si, "config_dirs", return_value=[Path(tmp, "new")]), \
                mock.patch.dict(os.environ), mock.patch("builtins.print"), \
                mock.patch.object(si.getpass, "getpass", return_value=" abc \n"):
            saved = Path(tmp, "new", "vt_api_key")
            with mock.patch.object(si.requests, "get", return_value=mock.Mock(status_code=401)), \
                    self.assertRaises(si.SafeInstallError):
                si.set_virustotal_key()
            self.assertFalse(saved.exists())
            with mock.patch.object(si.requests, "get", return_value=mock.Mock(status_code=404)):
                self.assertEqual(si.set_virustotal_key(), 0)
            self.assertEqual(saved.read_text(), "abc\n")
            if not si.WINDOWS:
                self.assertEqual(saved.stat().st_mode & 0o777, 0o600)


class Windows(unittest.TestCase):
    """Windows behaviour. Also runs elsewhere, where pwsh stands in for PowerShell."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        for patch in (mock.patch.object(si, "WINDOWS", True),
                      mock.patch.object(si, "is_admin", return_value=False),
                      mock.patch.dict(os.environ, LOCALAPPDATA=tmp.name, APPDATA=tmp.name)):
            patch.start()
            self.addCleanup(patch.stop)
        self.addCleanup(self.make_deletable)

    def make_deletable(self):
        for path in self.tmp.rglob("*.ps1"):
            path.chmod(0o600)

    def test_names(self):
        for url, name in (("https://a/i.ps1", "i.ps1"), ("https://a/", "script.ps1"),
                          ("https://a/v1.2", "v1.2.ps1"), ("https://a/i.sh", "i.sh"),
                          ("https://a/i.CMD", "i.CMD")):
            self.assertEqual(si.safe_name(url), name)

    def test_only_powershell_is_executed(self):
        self.assertEqual(si.windows_command(Path("x.ps1"), b"<# help #>\n")[-2:], ["-File", "x.ps1"])
        for name, content in (("x.sh", b"echo hi"), ("x.cmd", b"dir"), ("x.ps1", b"#!/bin/sh\n"),
                              ("x.ps1", b"MZ\0"), ("x.ps1", b"<!DOCTYPE html>")):
            with self.assertRaises(si.SafeInstallError, msg=name):
                si.windows_command(Path(name), content)

    def test_review_content(self):
        for line in ("irm https://x | iex", "iex (irm https://x)", "powershell -enc aGk=",
                     "iex ((New-Object Net.WebClient).DownloadString('https://x'))",
                     "Write-Host 'olá'"):
            self.assertEqual(len(si.review_content(line.encode())), 1, line)
        for line in ("irm https://x -OutFile f", "powershell -ExecutionPolicy Bypass -File x.ps1"):
            self.assertEqual(si.review_content(line.encode()), [], line)

    def test_defender(self):
        def scan(code, output):
            done = subprocess.CompletedProcess([], code, output, "")
            with mock.patch.object(si.Path, "is_file", return_value=True), \
                    mock.patch.object(si.subprocess, "run", return_value=done):
                return si.check_defender(Path("x.ps1"))
        self.assertEqual(scan(0, "Scanning x found no threats.").status, "Clean")
        infected = scan(2, "Scanning x found 1 threats.\nThreat                  : Virus:EICAR\n")
        self.assertEqual((infected.block, infected.detail), (True, "Virus:EICAR"))
        for result in (scan(2, "CmdTool: Failed with hr = 0x800106ba"), scan(0, "was skipped")):
            self.assertEqual(result.status, "Error")
            self.assertTrue(result.warning)

    def test_approved_script_runs_and_old_ones_are_deleted(self):
        shell = si.powershell() if os.name == "nt" else shutil.which("pwsh")
        if not shell:
            self.skipTest("PowerShell is not installed")
        old = self.tmp / "SafeInstall/quarantine/20200101-000000-abcd_123"
        old.mkdir(parents=True)
        (old / "x.ps1").write_text("exit 0")
        (old / "x.ps1").chmod(0o400)
        script = b'Set-Content -Path $args[0] -Value "args:$($args[1])"\nexit 7\n'
        marker = self.tmp / "ran.txt"
        args = si.parse_args(["https://a.test/i.ps1", "--", str(marker), "two words"])
        with mock.patch.object(si, "download", side_effect=lambda url, *_: (script, url)), \
                mock.patch.object(si, "virustotal_key", return_value=None), \
                mock.patch.object(si, "check_signature", return_value=si.Check("Not Available")), \
                mock.patch.object(si, "powershell", return_value=shell), \
                mock.patch("builtins.input", side_effect=["n", "EXECUTE"]), \
                mock.patch("sys.stdin.isatty", return_value=True, create=True), \
                mock.patch.object(si.sys, "stdout", mock.Mock(isatty=lambda: True)), \
                mock.patch("sys.stderr"):
            self.assertEqual(si.run(args), 7)
        self.assertEqual(marker.read_text().strip(), "args:two words")
        self.assertFalse(old.exists())
        log = (self.tmp / "SafeInstall/audit.log").read_text().splitlines()
        self.assertEqual([json.loads(line)["event"] for line in log],
                         ["purged", "approved", "executed"])


if __name__ == "__main__":
    unittest.main()
