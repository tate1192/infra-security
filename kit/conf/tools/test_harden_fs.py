#!/usr/bin/env python3
"""harden_fs.py icin regresyon testleri (stdlib unittest, Python 3.12+ baz).

Calistirma:
    python3 -m unittest discover -s kit/conf/tools -p "test_*.py" -v
    # ya da
    python3 kit/conf/tools/test_harden_fs.py
"""
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import harden_fs  # noqa: E402

SSHD_HARDENING = """\
PermitRootLogin prohibit-password
PasswordAuthentication no
MaxAuthTries 3
ClientAliveInterval 300
"""


class Fixture(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="harden-fs-test.")
        for sub in ("etc/nginx/sites-enabled", "etc/nginx/sites-available", "etc/fail2ban"):
            os.makedirs(os.path.join(self.root, sub))
        self.sshd = os.path.join(self.root, "etc/sshd_config")
        self.hardening = os.path.join(self.root, "00-hardening.conf")
        with open(self.hardening, "w", encoding="utf-8") as fh:
            fh.write(SSHD_HARDENING)

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def write(self, path, text, newline=None):
        with open(path, "w", encoding="utf-8", newline=newline) as fh:
            fh.write(text)

    def read(self, path, newline=None):
        with open(path, encoding="utf-8", newline=newline) as fh:
            return fh.read()

    def vhost(self, text, newline=None, name="example.conf"):
        available = os.path.join(self.root, "etc/nginx/sites-available", name)
        enabled = os.path.join(self.root, "etc/nginx/sites-enabled", name)
        self.write(available, text, newline=newline)
        os.symlink(available, enabled)
        return available


class TestSshdApply(Fixture):
    def test_missing_keys_land_before_match_block(self):
        self.write(
            self.sshd,
            "Port 22\nPasswordAuthentication yes\n"
            "Match User backup\n    PasswordAuthentication yes\n",
        )
        harden_fs.sshd_apply(self.hardening, self.sshd)
        lines = self.read(self.sshd).splitlines()
        match_at = lines.index("Match User backup")
        for key in ("MaxAuthTries 3", "ClientAliveInterval 300"):
            self.assertIn(key, lines, "anahtar yazilmadi")
            self.assertLess(
                lines.index(key), match_at, "%s Match blogunun icinde kaldi" % key
            )
        # Var olan satir korunur, yalniz degeri degisir.
        self.assertIn("PasswordAuthentication no", lines)
        self.assertIn("    PasswordAuthentication yes", lines)

    def test_no_match_block_appends_at_end(self):
        self.write(self.sshd, "Port 22\nPasswordAuthentication yes\n")
        harden_fs.sshd_apply(self.hardening, self.sshd)
        text = self.read(self.sshd)
        self.assertIn("MaxAuthTries 3", text)
        self.assertLess(text.index("PasswordAuthentication no"), text.index("MaxAuthTries 3"))

    def test_crlf_sshd_config_keeps_line_endings(self):
        self.write(self.sshd, "Port 22\r\nPasswordAuthentication yes\r\n", newline="")
        harden_fs.sshd_apply(self.hardening, self.sshd)
        raw = self.read(self.sshd, newline="")
        self.assertNotIn("\r\r", raw)
        head = raw.splitlines(True)[1]
        self.assertTrue(head.endswith("\r\n"), "degistirilen satir CR kaybetti")


class TestBlocklistInclude(Fixture):
    def test_crlf_vhost_keeps_line_endings(self):
        path = self.vhost(
            "server {\r\n    listen 80;\r\n    server_name example.com;\r\n}\r\n",
            newline="",
        )
        harden_fs.blocklist_include(self.root)
        raw = self.read(path, newline="")
        self.assertNotIn("\r\r", raw)
        self.assertIn("include snippets/blocklist.conf;", raw)
        for line in raw.splitlines(True):
            self.assertTrue(line.endswith("\r\n"), "LF-only satir: %r" % line)

    def test_include_goes_into_every_server_block(self):
        path = self.vhost(
            "server {\n    listen 80;\n}\nserver {\n    listen 443 ssl;\n}\n"
        )
        harden_fs.blocklist_include(self.root)
        self.assertEqual(self.read(path).count("include snippets/blocklist.conf;"), 2)


class TestLoginLimitInclude(Fixture):
    ODOO = ("server {\n    listen 80;\n"
            "    location / { proxy_pass http://127.0.0.1:8069; }\n}\n")

    def test_copies_location_root_body_into_exact_block(self):
        # Govde kopyalanmazsa exact blok location /'i golgeler ve login 404 olur.
        path = self.vhost(self.ODOO)
        harden_fs.login_limit_include(self.root)
        text = self.read(path)
        self.assertEqual(text.count("location = /web/login {"), 1)
        self.assertEqual(text.count("include snippets/login-limit.conf;"), 1)
        self.assertEqual(text.count("proxy_pass http://127.0.0.1:8069;"), 2)
        # Ikinci gecis duplicate location uretmemeli.
        harden_fs.login_limit_include(self.root)
        self.assertEqual(self.read(path), text)

    def test_wires_into_existing_exact_location(self):
        path = self.vhost(
            "server {\n    listen 80;\n"
            "    location = /web/login { proxy_pass http://127.0.0.1:8069; }\n}\n")
        harden_fs.login_limit_include(self.root)
        text = self.read(path)
        self.assertEqual(text.count("location = /web/login {"), 1)
        self.assertIn("include snippets/login-limit.conf;", text)
        self.assertIn("proxy_pass http://127.0.0.1:8069;", text)

    def test_skips_vhost_without_location_root(self):
        body = "server {\n    listen 80;\n    root /var/www;\n}\n"
        path = self.vhost(body)
        harden_fs.login_limit_include(self.root)
        self.assertEqual(self.read(path), body)

    def test_rejects_relative_path(self):
        self.vhost("server {\n    listen 80;\n}\n")
        self.assertEqual(harden_fs.login_limit_include(self.root, "web/login"), 1)


class TestFail2banLogFile(Fixture):
    def test_creates_missing_file(self):
        path = os.path.join(self.root, "etc/fail2ban/fail2ban.local")
        harden_fs.fail2ban_log_file(path)
        text = self.read(path)
        self.assertIn("[Definition]", text)
        self.assertIn("logtarget = /var/log/fail2ban.log", text)
        self.assertIn("dbpurgeage = 604800", text)

    def test_replaces_syslog_and_keeps_other_sections(self):
        path = os.path.join(self.root, "etc/fail2ban/fail2ban.local")
        self.write(path, "[Definition]\nlogtarget = SYSLOG\nloglevel = INFO\n\n[Thread]\nstacksize = 1\n")
        harden_fs.fail2ban_log_file(path)
        text = self.read(path)
        self.assertIn("logtarget = /var/log/fail2ban.log", text)
        self.assertNotIn("SYSLOG", text)
        self.assertIn("loglevel = INFO", text)
        self.assertIn("[Thread]", text)
        self.assertIn("dbpurgeage = 604800", text)  # eksikti, eklendi

    def test_keeps_existing_dbpurgeage_and_is_idempotent(self):
        path = os.path.join(self.root, "etc/fail2ban/fail2ban.local")
        self.write(path, "[Definition]\ndbpurgeage = 2592000\n")
        harden_fs.fail2ban_log_file(path)
        first = self.read(path)
        self.assertIn("dbpurgeage = 2592000", first)
        harden_fs.fail2ban_log_file(path)
        self.assertEqual(self.read(path), first)


class TestNoOpOnSecondRun(Fixture):
    def test_all_transforms_are_idempotent(self):
        self.vhost(
            "server {\r\n    listen 80 default_server;\r\n    server_name example.com;\r\n}\r\n",
            newline="",
        )
        self.write(self.sshd, "Port 22\nMatch User backup\n    X11Forwarding yes\n")
        jail = os.path.join(self.root, "etc/fail2ban/jail.local")
        self.write(jail, "[DEFAULT]\nbantime = 10m\n\n[sshd]\nenabled = true\n")
        flocal = os.path.join(self.root, "etc/fail2ban/fail2ban.local")
        self.write(flocal, "[Definition]\nlogtarget = SYSLOG\n")

        def one_pass():
            harden_fs.default_server_strip(self.root)
            harden_fs.blocklist_include(self.root)
            harden_fs.login_limit_include(self.root)
            harden_fs.fail2ban_log_file(flocal)
            harden_fs.fail2ban_defaults(jail, "203.0.113.7")
            harden_fs.sshd_apply(self.hardening, self.sshd)

        one_pass()
        snap = {}
        for path in (os.path.join(self.root, "etc/nginx/sites-available/example.conf"), self.sshd, jail, flocal):
            snap[path] = self.read(path, newline="")
        one_pass()
        for path, before in snap.items():
            self.assertEqual(before, self.read(path, newline=""), "%s ikinci gecisde degisti" % path)


if __name__ == "__main__":
    unittest.main()
