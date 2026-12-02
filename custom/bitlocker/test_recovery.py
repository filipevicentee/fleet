#!/usr/bin/env python3
"""CUSTOM: bitlocker. Tests for fleet-bitlocker-recovery.

Run: python3 custom/bitlocker/test_recovery.py
Uses a throwaway key pair and a fake Fleet API; never touches the real escrow key or a
real server. Needs openssl.
"""

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fleet-bitlocker-recovery")
SCRIPT = "bitlocker-escrow.ps1"
PASSWORD = "111111-222222-333333-444444-555555-666666-777777-888888"


class FakeFleet:
    """Minimal Fleet API: hosts, host activities (paginated), host scripts, script results."""

    def __init__(self):
        self.hosts = {}        # id -> host dict
        self.activities = {}   # host id -> list, newest first
        self.host_scripts = {} # host id -> list
        self.results = {}      # execution id -> output
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                url = urllib.parse.urlparse(self.path)
                query = {k: v[0] for k, v in urllib.parse.parse_qs(url.query).items()}
                body = fake.route(url.path.removeprefix("/api/v1/fleet/"), query)
                self.send_response(200 if body is not None else 404)
                self.end_headers()
                self.wfile.write(json.dumps(body if body is not None else {"message": "not found"}).encode())

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @staticmethod
    def page(items, query):
        page, per_page = int(query.get("page", 0)), int(query.get("per_page", 100))
        return items[page * per_page:(page + 1) * per_page]

    def route(self, path, query):
        parts = path.split("/")
        if path == "hosts":
            return {"hosts": self.page(list(self.hosts.values()), query)}
        if parts[:2] == ["hosts", "identifier"]:
            ident = urllib.parse.unquote(parts[2])
            host = next((h for h in self.hosts.values() if ident in (h["hostname"], h["hardware_serial"])), None)
            return {"host": host} if host else None
        if parts[0] == "hosts" and len(parts) == 2:
            host = self.hosts.get(int(parts[1]))
            return {"host": host} if host else None
        if parts[0] == "hosts" and parts[2:] == ["activities"]:
            return {"activities": self.page(self.activities.get(int(parts[1]), []), query)}
        if parts[0] == "hosts" and parts[2:] == ["scripts"]:
            return {"scripts": self.page(self.host_scripts.get(int(parts[1]), []), query)}
        if parts[:2] == ["scripts", "results"]:
            return {"output": self.results[parts[2]]} if parts[2] in self.results else None
        return None

    def add_host(self, host_id, hostname, platform="windows", display_name=None):
        self.hosts[host_id] = {"id": host_id, "hostname": hostname, "display_name": display_name or hostname,
                               "platform": platform, "hardware_serial": f"SER{host_id}"}

    def add_run(self, host_id, exec_id, output, script=SCRIPT, in_activities=True, in_scripts=False):
        """Adds a script run as the newest one for the host."""
        if output is not None:
            self.results[exec_id] = output
        if in_activities:
            self.activities.setdefault(host_id, []).insert(0, {
                "type": "ran_script", "details": {"script_name": script, "script_execution_id": exec_id}})
        if in_scripts:
            self.host_scripts[host_id] = [{"script_id": 1, "name": script, "last_execution": {"execution_id": exec_id}}]


class RecoveryToolTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = cls.tmp.name
        cls.key, cls.cert, cls.passfile = (os.path.join(d, n) for n in ("test.key", "test.crt", "pass.txt"))
        with open(cls.passfile, "w", encoding="utf-8") as f:
            f.write("test-passphrase\n")
        run = lambda *a: subprocess.run(a, check=True, capture_output=True)  # noqa: E731
        run("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
            "-aes-256-cbc", "-pass", "pass:test-passphrase", "-out", cls.key)
        run("openssl", "req", "-new", "-x509", "-key", cls.key, "-passin", "pass:test-passphrase",
            "-subj", "/CN=test escrow", "-days", "1", "-out", cls.cert)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        self.fleet = FakeFleet()
        self.addCleanup(self.fleet.server.server_close)
        self.addCleanup(self.fleet.server.shutdown)

    def escrow_output(self, key_id, computer="PC-A", password=PASSWORD):
        """Script output in the same format bitlocker-escrow.ps1 prints."""
        payload = json.dumps({"computer": computer, "volume": "C:", "recovery_key_id": key_id,
                              "recovery_password": password, "created_at": "2026-01-01T00:00:00Z"})
        cms = subprocess.run(["openssl", "cms", "-encrypt", "-aes-256-cbc", "-outform", "PEM", "-recip", self.cert],
                             input=payload.encode(), check=True, capture_output=True).stdout.decode()
        self.assertIn("-----BEGIN CMS-----", cms)
        return (f"FLEET-BITLOCKER-ESCROW v1\ncomputer: {computer}\nvolume: C:\nrecovery_key_id: {key_id}\n"
                f"created_at: 2026-01-01T00:00:00Z\n{cms.strip()}\nstatus: volume=FullyEncrypted protection=On\n")

    def tool(self, *args, key=True):
        env = dict(os.environ, FLEET_URL=self.fleet.url, FLEET_API_TOKEN="t", ESCROW_PASSPHRASE_FILE=self.passfile)
        env.pop("ESCROW_KEY", None)
        if key:
            env["ESCROW_KEY"] = self.key
        return subprocess.run([sys.executable, TOOL, *args], env=env, capture_output=True, text=True, check=False)

    def test_newest_run_is_used(self):
        self.fleet.add_host(7, "PC-A")
        self.fleet.add_run(7, "old", self.escrow_output("{OLD00000}", password="000000-" * 7 + "000000"))
        self.fleet.add_run(7, "new", self.escrow_output("{NEW00000}"))
        res = self.tool("PC-A")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("{NEW00000}", res.stdout)
        self.assertIn(PASSWORD, res.stdout)

    def test_finds_runs_of_the_built_in_script(self):
        # Since the script is built into our Fleet server, its runs carry that name; other
        # scripts' output is never looked at, whatever it contains.
        self.fleet.add_host(7, "PC-A")
        self.fleet.add_run(7, "by-hand", self.escrow_output("{OLD00000}", password="000000-" * 7 + "000000"))
        self.fleet.add_run(7, "built-in", self.escrow_output("{NEW00000}"),
                           script="BitLocker: turn on and store the recovery key")
        self.fleet.add_run(7, "confirm", "FLEET-BITLOCKER-CONFIRMED v1\nrecovery_key_id: {NEW00000}\n",
                           script="BitLocker: confirm the stored recovery key")
        self.fleet.add_run(7, "other", self.escrow_output("{FAKE0000}"), script="something-else.ps1")
        res = self.tool("PC-A")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("{NEW00000}", res.stdout)
        self.assertIn(PASSWORD, res.stdout)

    def test_falls_back_when_newest_run_did_not_escrow(self):
        self.fleet.add_host(7, "PC-A")
        self.fleet.add_run(7, "ok", self.escrow_output("{AAAA1111}"))
        self.fleet.add_run(7, "other", "hello", script="other.ps1")
        self.fleet.add_run(7, "failed", "ERROR: The TPM is present but not ready.")
        self.fleet.add_run(7, "pending", None)  # no result yet: the API returns 404
        res = self.tool("7")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn(PASSWORD, res.stdout)
        self.assertIn("2 newest run(s) did not escrow a key", res.stderr)

    def test_finds_run_beyond_first_page_of_activities(self):
        self.fleet.add_host(7, "PC-A")
        self.fleet.add_run(7, "ok", self.escrow_output("{AAAA1111}"))
        for i in range(1200):  # more than two pages of unrelated, newer activity
            self.fleet.add_run(7, f"noise{i}", "x", script="other.ps1")
        res = self.tool("SER7")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn(PASSWORD, res.stdout)

    def test_finds_latest_run_when_activities_were_expired(self):
        self.fleet.add_host(7, "PC-A")
        self.fleet.add_run(7, "ok", self.escrow_output("{AAAA1111}"), in_activities=False, in_scripts=True)
        res = self.tool("PC-A")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn(PASSWORD, res.stdout)

    def test_no_key(self):
        self.fleet.add_host(7, "PC-A")
        res = self.tool("PC-A")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("has never run", res.stderr)
        self.fleet.add_run(7, "failed", "ERROR: no TPM")
        res = self.tool("PC-A")
        self.assertIn("none of the 1 run(s)", res.stderr)

    def test_tampered_key_id_and_wrong_passphrase(self):
        out = self.escrow_output("{AAAA1111}")
        tampered = os.path.join(self.tmp.name, "tampered.txt")
        with open(tampered, "w", encoding="utf-8") as f:
            f.write(out.replace("recovery_key_id: {AAAA1111}", "recovery_key_id: {BBBB2222}"))
        res = self.tool("--from-file", tampered)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Key ID mismatch", res.stderr)
        self.assertNotIn(PASSWORD, res.stdout)

        good = os.path.join(self.tmp.name, "good.txt")
        with open(good, "w", encoding="utf-8") as f:
            f.write(out)
        wrong = os.path.join(self.tmp.name, "wrong.txt")
        with open(wrong, "w", encoding="utf-8") as f:
            f.write("nope")
        env = dict(os.environ, ESCROW_KEY=self.key, ESCROW_PASSPHRASE_FILE=wrong)
        res = subprocess.run([sys.executable, TOOL, "--from-file", good], env=env, capture_output=True, text=True, check=False)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Decryption failed", res.stderr)

    def test_warns_when_key_is_from_another_computer(self):
        self.fleet.add_host(7, "PC-A")
        self.fleet.add_run(7, "ok", self.escrow_output("{AAAA1111}", computer="PC-OTHER"))
        res = self.tool("PC-A")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("escrowed by a computer named PC-OTHER", res.stderr)

    def test_lookup_by_display_name(self):
        self.fleet.add_host(7, "DESKTOP-ABC", display_name="Lisbon-1")
        self.fleet.add_run(7, "ok", self.escrow_output("{AAAA1111}", computer="DESKTOP-ABC"))
        res = self.tool("lisbon-1")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn(PASSWORD, res.stdout)

        res = self.tool("Porto-9")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("No host found for 'Porto-9'", res.stderr)

        self.fleet.add_host(8, "DESKTOP-DEF", display_name="Lisbon-1")
        res = self.tool("Lisbon-1")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("2 hosts are named 'Lisbon-1'", res.stderr)

    def test_backup(self):
        self.fleet.add_host(1, "PC-A")
        self.fleet.add_host(2, "PC-B")
        self.fleet.add_host(3, "MAC-C", platform="darwin")
        self.fleet.add_run(1, "a1", self.escrow_output("{AAAA1111-2222}"))
        self.fleet.add_run(2, "b1", "ERROR: no TPM")
        outdir = os.path.join(self.tmp.name, "backup")

        res = self.tool("--backup", outdir, key=False)  # no private key needed
        self.assertEqual(res.returncode, 3, res.stderr)  # PC-B has no key
        self.assertIn("1 new, 0 already saved", res.stdout)
        self.assertIn("PC-B", res.stdout)
        self.assertNotIn("MAC-C", res.stdout)
        self.assertEqual(os.listdir(outdir), ["PC-A_SER1_AAAA1111.txt"])
        with open(os.path.join(outdir, "PC-A_SER1_AAAA1111.txt"), encoding="utf-8") as f:
            self.assertNotIn(PASSWORD, f.read())  # ciphertext only

        # A backup file decrypts on its own, without Fleet.
        res = self.tool("--from-file", os.path.join(outdir, "PC-A_SER1_AAAA1111.txt"))
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn(PASSWORD, res.stdout)

        # Second run: nothing new. After a rotation and a fix on PC-B: two new files, exit 0.
        self.assertIn("0 new, 1 already saved", self.tool("--backup", outdir, key=False).stdout)
        self.fleet.add_run(1, "a2", self.escrow_output("{CCCC3333-4444}"))
        self.fleet.add_run(2, "b2", self.escrow_output("{DDDD5555-6666}", computer="PC-B"))
        res = self.tool("--backup", outdir, key=False)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(sorted(os.listdir(outdir)),
                         ["PC-A_SER1_AAAA1111.txt", "PC-A_SER1_CCCC3333.txt", "PC-B_SER2_DDDD5555.txt"])


if __name__ == "__main__":
    unittest.main()
