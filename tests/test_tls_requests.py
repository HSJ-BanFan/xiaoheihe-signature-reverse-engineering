"""Exercise the live scripts with intercepted requests and in-memory TLS only."""
import contextlib
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import runpy
import ssl
import tempfile
import unittest
from unittest.mock import Mock, patch
import urllib.error
import urllib.parse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = {
    "run_complete_live_request.py": 1,
    "verify_confirmed_bbs_suite.py": 10,
}

def tls_fixture():
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Offline test CA")])
    now = datetime.now(timezone.utc)

    def certificate(subject, key, ca, hostname=None):
        builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
                   .public_key(key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(now - timedelta(days=1))
                   .not_valid_after(now + timedelta(days=1))
                   .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
        if hostname:
            builder = (builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), False)
                       .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False))
        return builder.sign(root_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode()

    fixture = {"ca": certificate(issuer, root_key, True), "key": server_key}
    for field, hostname in (("cert", "api.xiaoheihe.cn"),
                            ("wrong_host_cert", "offline.invalid")):
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
        fixture[field] = certificate(subject, server_key, False, hostname)
    return fixture


def handshake(client_context, server_context, hostname):
    client_in, client_out = ssl.MemoryBIO(), ssl.MemoryBIO()
    server_in, server_out = ssl.MemoryBIO(), ssl.MemoryBIO()
    client = client_context.wrap_bio(client_in, client_out, server_hostname=hostname)
    server = server_context.wrap_bio(server_in, server_out, server_side=True)
    complete = [False, False]
    for _ in range(20):
        for index, peer in enumerate((client, server)):
            if not complete[index]:
                try:
                    peer.do_handshake()
                    complete[index] = True
                except ssl.SSLWantReadError:
                    pass
        server_in.write(client_out.read())
        client_in.write(server_out.read())
        if all(complete):
            return
    raise AssertionError("In-memory TLS handshake did not complete")


class RemoteTLS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = tls_fixture()

    def exercise(self, script, trusted, wrong_hostname):
        observations = []
        local_requests = []
        process = Mock()
        with tempfile.TemporaryDirectory() as directory:
            cert_path = Path(directory) / "server.pem"
            cert = self.fixture["wrong_host_cert" if wrong_hostname else "cert"]
            key = self.fixture["key"].private_bytes(serialization.Encoding.PEM,
                                                    serialization.PrivateFormat.PKCS8,
                                                    serialization.NoEncryption()).decode()
            cert_path.write_text(cert + key)
            server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server.load_cert_chain(cert_path)

            def urlopen(request, *, timeout, context=None):
                if isinstance(request, str):
                    url = urllib.parse.urlsplit(request)
                    self.assertEqual((url.scheme, url.hostname, url.port, url.path),
                                     ("http", "127.0.0.1", 8089, "/sign"))
                    self.assertIsNone(context)
                    local_requests.append(request)
                    return io.BytesIO(json.dumps({"data": {
                        "_time": "1790643100", "nonce": "offline",
                        "hkey": "B21EE788", "_rnd": "14:00000000",
                    }}).encode())
                url = urllib.parse.urlsplit(request.full_url)
                self.assertEqual((url.scheme, url.hostname),
                                 ("https", "api.xiaoheihe.cn"))
                self.assertTrue("YOUR_TEST_PKEY" in request.get_header("Cookie", ""))
                self.assertIsNotNone(context)
                if trusted:
                    context.load_verify_locations(cadata=self.fixture["ca"])
                try:
                    handshake(context, server, url.hostname)
                except ssl.SSLCertVerificationError as error:
                    observations.append(error)
                    raise urllib.error.URLError(error) from error
                observations.append(None)
                self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
                self.assertTrue(context.check_hostname)
                response = io.BytesIO(b'{"status":"ok","result":{}}')
                response.status = 200
                return response

            with patch("subprocess.Popen", return_value=process), \
                    patch("time.sleep"), patch("urllib.request.urlopen", side_effect=urlopen), \
                    patch("socket.socket", side_effect=AssertionError("Network forbidden")), \
                    patch("socket.create_connection", side_effect=AssertionError("Network forbidden")), \
                    contextlib.redirect_stdout(io.StringIO()):
                try:
                    namespace = runpy.run_path(str(ROOT / script))
                except urllib.error.URLError as error:
                    self.assertIsInstance(error.reason, ssl.SSLCertVerificationError)
                    self.assertEqual(script, "run_complete_live_request.py")
                else:
                    if script == "verify_confirmed_bbs_suite.py":
                        expected = "ERR" if not trusted or wrong_hostname else 200
                        self.assertEqual([item["code"] for item in namespace["results"]],
                                         [expected] * SCRIPTS[script])
        process.terminate.assert_called_once()
        process.wait.assert_called_once()
        self.assertEqual(len(local_requests), SCRIPTS[script])
        self.assertEqual(len(observations), SCRIPTS[script])
        return observations

    def test_untrusted_certificate_is_rejected(self):
        for script in SCRIPTS:
            with self.subTest(script=script):
                errors = self.exercise(script, trusted=False, wrong_hostname=False)
                self.assertTrue(all(isinstance(error, ssl.SSLCertVerificationError)
                                    for error in errors), "Untrusted certificate was accepted")

    def test_trusted_wrong_hostname_is_rejected(self):
        for script in SCRIPTS:
            with self.subTest(script=script):
                errors = self.exercise(script, trusted=True, wrong_hostname=True)
                self.assertTrue(all(isinstance(error, ssl.SSLCertVerificationError)
                                    for error in errors), "Wrong hostname was accepted")
                self.assertTrue(all(error.verify_code == 62 for error in errors))

    def test_trusted_matching_hostname_is_accepted(self):
        for script in SCRIPTS:
            with self.subTest(script=script):
                self.assertEqual(self.exercise(script, trusted=True, wrong_hostname=False),
                                 [None] * SCRIPTS[script])
