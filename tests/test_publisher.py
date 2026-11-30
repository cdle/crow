"""Exercise real process locks, shared outcomes, and crash recovery."""
import importlib.util
import json
import multiprocessing
import os
from pathlib import Path
import tempfile
import time
import unittest

SPEC = importlib.util.spec_from_file_location(
    "publish_client", Path(__file__).resolve().parents[1] / "scripts/publish_client.py")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class FakePublisher(MODULE.Publisher):
    def resolve_head(self):
        return "a" * 40

    def read_target(self):
        return {"join_key": "test-only-enrollment", "ca": "test-only-ca",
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


if __name__ == "__main__":
    unittest.main()
