"""Exercise process locks, package trust changes, and live TLS verification."""
import contextlib
import importlib.util
import io
import json
import multiprocessing
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tarfile
import tempfile
import threading
import time
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location(
    "publish_client", Path(__file__).resolve().parents[1] / "scripts/publish_client.py")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class FakePublisher(MODULE.Publisher):
    def resolve_head(self):
        return "a" * 40

    def read_target(self):
        return {"join_key": "test-only-enrollment",
                "ca": self.config.get("test_ca", "test-only-ca") if self.tls_ca_file else "",
                "latest": MODULE.read_json(self.root / "remote.json")}

    def build_publish(self, commit, key, target):
        count_path = self.root / "build-count"
        count = int(count_path.read_text()) if count_path.exists() else 0
        count_path.write_text(str(count + 1))
        time.sleep(0.25)
        if self.config.get("fail"):
            raise RuntimeError("injected build failure")
        result = {"commit": commit, "release_key": key, "sha256": "test-digest", "bytes": 123}
        MODULE.atomic_json(self.root / "remote.json", result)
        return result


def worker(directory, barrier, queue, fail=False):
    publisher = FakePublisher({"work_dir": directory, "server": "test.example:24443", "fail": fail})
    barrier.wait(timeout=10)
    try:
        queue.put(publisher.run(check_now=True)["status"])
    except RuntimeError as error:
        queue.put(str(error))


def hold_until_killed(lock, ready):
    with MODULE.singleflight(lock):
        ready.set()
        time.sleep(20)


class PublisherConcurrencyTest(unittest.TestCase):
    def group(self, directory, fail=False):
        context = multiprocessing.get_context("fork")
        barrier = context.Barrier(8)
        queue = context.Queue()
        children = [context.Process(target=worker, args=(directory, barrier, queue, fail))
                    for _ in range(8)]
        for child in children:
            child.start()
        outcomes = [queue.get(timeout=15) for _ in children]
        for child in children:
            child.join(timeout=5)
            self.assertEqual(child.exitcode, 0)
        self.assertEqual((Path(directory) / "build-count").read_text(), "1")
        return outcomes

    def test_eight_processes_share_one_build(self):
        with tempfile.TemporaryDirectory() as directory:
            results = self.group(directory)
            self.assertEqual(results.count("published"), 1)
            self.assertEqual(results.count("reused"), 7)
            self.assertEqual(os.stat(Path(directory) / "state.json").st_mode & 0o777, 0o600)

    def test_failed_build_is_shared_and_previous_release_survives(self):
        with tempfile.TemporaryDirectory() as directory:
            old = {"commit": "b" * 40, "release_key": "previous", "sha256": "previous-digest"}
            MODULE.atomic_json(Path(directory) / "remote.json", old)
            results = self.group(directory, fail=True)
            self.assertEqual(results.count("injected build failure"), 1)
            self.assertEqual(results.count("shared build failure; retry cooldown is active"), 7)
            self.assertEqual(MODULE.read_json(Path(directory) / "remote.json"), old)

    def test_lock_recovers_after_leader_is_killed(self):
        with tempfile.TemporaryDirectory() as directory:
            lock = Path(directory) / "publisher.lock"
            context = multiprocessing.get_context("fork")
            ready = context.Event()
            child = context.Process(target=hold_until_killed, args=(lock, ready))
            child.start()
            self.assertTrue(ready.wait(timeout=5))
            child.terminate()
            child.join(timeout=5)
            with MODULE.singleflight(lock, timeout=2):
                self.assertTrue(lock.exists())

    def test_remote_success_recovers_missing_local_state_without_rebuild(self):
        with tempfile.TemporaryDirectory() as directory:
            publisher = FakePublisher({"work_dir": directory, "server": "test.example:24443"})
            self.assertEqual(publisher.run(True)["status"], "published")
            publisher.state_path.unlink()
            self.assertEqual(publisher.run(True)["status"], "reused")
            self.assertEqual((Path(directory) / "build-count").read_text(), "1")

    def test_changed_endpoint_name_or_trust_republishes_the_same_commit(self):
        with tempfile.TemporaryDirectory() as directory:
            config = {"work_dir": directory, "server": "test.example:24443"}
            changes = [{}, {"server": "other.example:24443"},
                       {"tls_server_name": "crow.toolcalls.org"}, {"tls_ca_file": None},
                       {"tls_ca_file": "/etc/crow/other-ca.pem"},
                       {"tls_ca_file": "/etc/crow/third-ca.pem"}, {"test_ca": "rotated-ca"}]
            keys = set()
            for index, change in enumerate(changes, 1):
                config.update(change)
                publisher = FakePublisher(config.copy())
                result = publisher.run(True)
                self.assertEqual(result["status"], "published")
                keys.add(result["release_key"])
                self.assertEqual((Path(directory) / "build-count").read_text(), str(index))
                self.assertEqual(publisher.run(True)["status"], "reused")
            self.assertEqual(len(keys), len(changes))

    def test_null_and_empty_ca_path_share_system_trust(self):
        with tempfile.TemporaryDirectory() as directory:
            config = {"work_dir": directory, "server": "test.example:24443", "tls_ca_file": None}
            first = FakePublisher(config).run(True)
            config["tls_ca_file"] = ""
            self.assertEqual(FakePublisher(config).run(True)["release_key"], first["release_key"])
            self.assertEqual((Path(directory) / "build-count").read_text(), "1")


class PackagePublisher(MODULE.Publisher):
    """Keep the real packager; replace its compiler and external publication."""
    def checkout(self, commit):
        return Path(__file__).resolve().parents[1]

    def command(self, args, **kwargs):
        if args[0] != "test-go":
            return super().command(args, **kwargs)
        if args[1] == "build":
            artifact = bytearray(64)
            artifact[:5] = b"\x7fELF\x02"
            artifact[18:20] = b"\x3e\x00"
            Path(args[args.index("-o") + 1]).write_bytes(artifact)
        return b""

    def ssh(self, code, args=(), data=None, **kwargs):
        self.archive = data
        self.expected_tls = json.loads(args[1])
        metadata = json.loads(args[0])
        return MODULE.json_bytes({"published": True, "sha256": metadata["sha256"]})


class PublisherPackageTest(unittest.TestCase):
    def package(self, directory, **settings):
        publisher = PackagePublisher({"work_dir": directory, "server": "test.example:24443",
                                      "go": "test-go", **settings})
        publisher.build_publish("a" * 40, "release-key", {"join_key": "package-test-key", "ca": "test-ca"})
        with tarfile.open(fileobj=io.BytesIO(publisher.archive), mode="r:gz") as archive:
            entries = {Path(entry.name).name: archive.extractfile(entry).read()
                       for entry in archive.getmembers() if entry.isfile()}
        for line in entries["SHA256SUMS"].decode().splitlines():
            checksum, name = line.split("  ")
            self.assertEqual(MODULE.digest(entries[name]), checksum)
        return publisher, entries

    def test_legacy_package_keeps_bundled_ca(self):
        with tempfile.TemporaryDirectory() as directory:
            publisher, files = self.package(directory)
            self.assertEqual(json.loads(files["client.json"])["tls"],
                             {"server_name": "crow-b.internal", "ca_file": "ca.pem"})
            self.assertEqual(files["ca.pem"], b"test-ca")
            self.assertIn("crow-b.internal", files["README.md"].decode())
            self.assertEqual(publisher.expected_tls["ca_file"], "/etc/crow/ca.pem")

    def test_public_package_uses_named_server_and_system_roots(self):
        with tempfile.TemporaryDirectory() as directory:
            publisher, files = self.package(directory, tls_server_name="crow.toolcalls.org", tls_ca_file=None)
            self.assertEqual(json.loads(files["client.json"])["tls"], {"server_name": "crow.toolcalls.org"})
            self.assertNotIn("ca.pem", files)
            self.assertIn("crow.toolcalls.org", files["README.md"].decode())
            self.assertIn("ca-certificates", files["README.md"].decode())
            self.assertNotIn("@TLS_", files["README.md"].decode())
            self.assertIsNone(publisher.expected_tls["ca_file"])


@unittest.skipUnless(ssl.HAS_TLSv1_3, "test runtime has no TLS 1.3")
class PublisherLiveTLSTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.root = Path(cls.directory.name)
        cls.certificate = cls.root / "server.pem"
        cls.key = cls.root / "server.key"
        config = cls.root / "openssl.conf"
        config.write_text("""[req]
distinguished_name=dn
x509_extensions=ext
prompt=no
[dn]
CN=crow.test
[ext]
basicConstraints=critical,CA:TRUE
keyUsage=critical,digitalSignature,keyCertSign
subjectAltName=DNS:crow.test
""")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-config", str(config), "-keyout", str(cls.key), "-out", str(cls.certificate)],
                       check=True, capture_output=True, timeout=15)
        namespace = {}
        exec(MODULE.TLS_PROBE, namespace)
        cls.verify = staticmethod(namespace["verify_live_tls"])

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    @contextlib.contextmanager
    def server(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(str(self.certificate), str(self.key))
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(5)
        port = listener.getsockname()[1]

        def accept():
            try:
                with listener.accept()[0] as connection:
                    with context.wrap_socket(connection, server_side=True):
                        pass
            except ssl.SSLError:
                pass  # The expected rejection alert in the negative cases.

        thread = threading.Thread(target=accept, daemon=True)
        thread.start()
        try:
            yield "0.0.0.0:" + str(port)
        finally:
            listener.close()
            thread.join(timeout=6)
            self.assertFalse(thread.is_alive(), "TLS test server did not finish")

    def test_accepts_valid_live_certificate_and_name(self):
        with self.server() as endpoint:
            self.verify(endpoint, "crow.test", str(self.certificate))

    def test_accepts_port_only_listener(self):
        with self.server() as endpoint:
            self.verify(endpoint.replace("0.0.0.0:", ":"), "crow.test", str(self.certificate))

    def test_rejects_live_hostname_mismatch(self):
        with self.server() as endpoint:
            with self.assertRaises(ssl.SSLCertVerificationError):
                self.verify(endpoint, "wrong.test", str(self.certificate))

    def test_rejects_live_untrusted_certificate(self):
        with self.server() as endpoint:
            with self.assertRaises(ssl.SSLCertVerificationError):
                self.verify(endpoint, "crow.test", None)

    def test_system_trust_uses_platform_root_selection(self):
        with mock.patch.dict(os.environ, {"SSL_CERT_FILE": str(self.certificate),
                                         "SSL_CERT_DIR": str(self.root / "empty")}):
            with self.server() as endpoint:
                self.verify(endpoint, "crow.test", None)


if __name__ == "__main__":
    unittest.main()
