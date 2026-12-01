#!/usr/bin/env python3
"""Exercise the actual Crow CLI in an isolated Linux network namespace.

Build on any supported build host, then run on Linux:
  sudo python3 tests/e2e_linux.py --binary ./bin/crow

The parent re-execs via unshare. No host network configuration is changed.
A runs as UID/GID 65534 with no supplementary groups or capabilities.
Only standard-library Python, iproute2, util-linux and openssl are needed.
"""

import argparse
import concurrent.futures
import contextlib
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid


def command(*args, **kwargs):
    return subprocess.run(args, check=True, capture_output=True, text=True, **kwargs)


def wait_for(check, timeout=10):
    end = time.monotonic() + timeout
    last = None
    while time.monotonic() < end:
        try:
            result = check()
            if result:
                return result
        except (OSError, AssertionError, subprocess.CalledProcessError) as error:
            last = error
        time.sleep(0.05)
    raise AssertionError(f"condition timed out: {last}")


def read_exact(conn, length):
    result = b""
    while len(result) < length:
        chunk = conn.recv(length - len(result))
        if not chunk:
            raise EOFError("unexpected stream EOF")
        result += chunk
    return result


def address(host, port):
    return b"\x01" + socket.inet_aton(host) + struct.pack("!H", port)


def read_address(conn):
    kind = read_exact(conn, 1)[0]
    if kind == 1:
        host = socket.inet_ntoa(read_exact(conn, 4))
    elif kind == 4:
        host = socket.inet_ntop(socket.AF_INET6, read_exact(conn, 16))
    elif kind == 3:
        host = read_exact(conn, read_exact(conn, 1)[0]).decode()
    else:
        raise AssertionError(f"invalid SOCKS address: {kind}")
    return host, struct.unpack("!H", read_exact(conn, 2))[0]


def socks_connect(port, host, target_port, udp=False):
    conn = socket.create_connection(("127.0.0.1", port), timeout=5)
    conn.sendall(b"\x05\x01\x00")
    assert read_exact(conn, 2) == b"\x05\x00"
    conn.sendall(bytes([5, 3 if udp else 1, 0]) + address(host, target_port))
    header = read_exact(conn, 3)
    assert header == b"\x05\x00\x00", header
    bound = read_address(conn)
    return conn, bound


def free_port():
    with socket.socket() as conn:
        conn.bind(("127.0.0.1", 0))
        return conn.getsockname()[1]


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff


def ping(host, timeout=4):
    # Only this privileged B-side runner opens a raw socket. The A process
    # remains UID 65534 with no capabilities and answers over its Crow stream.
    body = os.urandom(36)
    header = struct.pack("!BBHHH", 8, 0, 0, os.getpid() & 0xffff, 1)
    packet = header[:2] + struct.pack("!H", checksum(header + body)) + header[4:] + body
    deadline = time.monotonic() + timeout
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as conn:
        conn.sendto(packet, (host, 0))
        while time.monotonic() < deadline:
            conn.settimeout(deadline - time.monotonic())
            try:
                response, source = conn.recvfrom(65535)
            except socket.timeout:
                return False
            length = (response[0] & 15) * 4
            message = response[length:]
            if source[0] == host and len(message) >= 8 and message[:2] == b"\0\0" \
                    and message[4:] == packet[4:] and checksum(message) == 0:
                return True
    return False


class Echo:
    def __init__(self, host, udp=False, banner=b""):
        self.socket = socket.socket(type=socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
        self.socket.bind((host, 0))
        self.port = self.socket.getsockname()[1]
        self.banner = banner
        if not udp:
            self.socket.listen(64)
        threading.Thread(target=self.run_udp if udp else self.run_tcp, daemon=True).start()

    def run_udp(self):
        with contextlib.suppress(OSError):
            while True:
                data, peer = self.socket.recvfrom(65535)
                self.socket.sendto(data, peer)

    def run_tcp(self):
        def handle(conn):
            with conn, contextlib.suppress(OSError):
                if self.banner:
                    conn.sendall(self.banner)
                while True:
                    data = conn.recv(65536)
                    if not data:
                        return
                    conn.sendall(data)
        with contextlib.suppress(OSError):
            while True:
                conn, _ = self.socket.accept()
                threading.Thread(target=handle, args=(conn,), daemon=True).start()

    def close(self):
        self.socket.close()


def verify_tcp(conn, payload):
    with conn:
        conn.sendall(payload)
        got = read_exact(conn, len(payload))
        assert hashlib.sha256(got).digest() == hashlib.sha256(payload).digest()


def run_inner(binary):
    assert os.geteuid() == 0, "test runner requires root inside its private namespace"
    assert os.environ["CROW_E2E_PARENT_NS"] != os.readlink("/proc/self/ns/net"), \
        "refusing to change the parent network namespace"
    command("ip", "link", "set", "lo", "up")
    processes, logs, backends = [], [], []
    with tempfile.TemporaryDirectory(prefix="crow-e2e-") as directory:
        root = Path(directory)
        root.chmod(0o755)
        # Copy the executable so UID 65534 can reach it even if the caller's
        # source/build directory is private.
        import shutil
        executable = root / "crow"
        shutil.copyfile(binary, executable)
        executable.chmod(0o755)
        try:
            command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", str(root / "key.pem"), "-out", str(root / "cert.pem"),
                    "-days", "1", "-subj", "/CN=crow.test",
                    "-addext", "subjectAltName=DNS:crow.test")
            (root / "key.pem").chmod(0o600)
            (root / "cert.pem").chmod(0o644)
            join_key = str(uuid.uuid4())
            network = ipaddress.ip_network("10.253.240.0/24")
            server_vip = str(network[1])
            server_state = root / "server.json.state.json"
            client_state_dir = root / "client-state"
            client_state_dir.mkdir(mode=0o700)
            os.chown(client_state_dir, 65534, 65534)
            client_state = client_state_dir / "identity.json"
            listen_port, socks_port = free_port(), free_port()
            a_tcp, a_udp = Echo("127.0.0.2"), Echo("127.0.0.2", udp=True)
            a_banner = Echo("127.0.0.2", banner=b"SSH-2.0-crow-test\r\n")
            b_tcp, b_udp = Echo("127.0.0.3"), Echo("127.0.0.3", udp=True)
            backends.extend([a_tcp, a_udp, a_banner, b_tcp, b_udp])
            server = {
                "mode": "server", "listen": f"127.0.0.1:{listen_port}",
                "network": str(network), "join_key": join_key, "target_host": "127.0.0.3",
                "tls": {"cert_file": str(root / "cert.pem"), "key_file": str(root / "key.pem")},
                "tun": {"enabled": True, "name": "crow0", "mtu": 1400},
            }
            client = {
                "mode": "client", "server": f"127.0.0.1:{listen_port}", "join_key": join_key,
                "state_file": "client-state/identity.json",
                "target_host": "127.0.0.2", "socks_listen": f"127.0.0.1:{socks_port}",
                "tls": {"server_name": "crow.test", "ca_file": str(root / "cert.pem")},
            }
            outputs = {}
            for name, config in (("server", server), ("client", client)):
                path = root / f"{name}.json"
                path.write_text(json.dumps(config))
                path.chmod(0o600)
                if name == "client":
                    os.chown(path, 65534, 65534)
                command(str(executable), "check", "-config", str(path))
                output = open(root / f"{name}.log", "w+")
                logs.append((name, output))
                outputs[name] = output

            def start(name):
                options = {"user": 65534, "group": 65534, "extra_groups": []} if name == "client" else {}
                process = subprocess.Popen(
                    [str(executable), "run", "-config", str(root / f"{name}.json")],
                    stdout=outputs[name], stderr=outputs[name],
                    start_new_session=True, cwd=root, **options)
                processes.append(process)
                if name == "client":
                    status = Path(f"/proc/{process.pid}/status").read_text()
                    fields = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
                    assert all(int(uid) == 65534 for uid in fields["Uid"].split()), fields["Uid"]
                    assert int(fields["CapEff"].strip(), 16) == 0
                return process

            def stop(process):
                process.send_signal(signal.SIGTERM)
                assert process.wait(timeout=5) == 0

            def registration():
                identity = json.loads(client_state.read_text())
                leases = json.loads(server_state.read_text())
                assert identity["version"] == 1 and leases["version"] == 1
                client_id = identity["uuid"]
                assert uuid.UUID(client_id).version == 4, client_id
                assert leases["network"] == str(network), leases
                assert set(leases["leases"]) == {client_id}, leases
                client_vip = leases["leases"][client_id]
                assert ipaddress.ip_address(client_vip) in network, leases
                assert client_vip not in (str(network[0]), str(network[-1]), server_vip,
                                          str(network[-2])), leases
                for path in (client_state, server_state):
                    assert stat.S_IMODE(path.stat().st_mode) == 0o600, path
                assert client_state.stat().st_uid == 65534
                return client_id, client_vip

            def check_route(client_vip):
                wait_for(lambda: command("ip", "link", "show", "crow0").returncode == 0)
                route = json.loads(command("ip", "-json", "route", "get", client_vip).stdout)[0]
                assert route["dev"] == "crow0", route
                routes = json.loads(command("ip", "-json", "route", "show", "dev", "crow0").stdout)
                assert len(routes) == 1 and routes[0]["dst"] == str(network), routes

            def check_cleanup():
                interfaces = json.loads(command("ip", "-json", "link", "show").stdout)
                assert all(link["ifname"] != "crow0" for link in interfaces), interfaces
                routes = json.loads(command("ip", "-json", "route", "show", "table", "all").stdout)
                assert all(route.get("dev") != "crow0" and route.get("dst") != str(network)
                           for route in routes), routes

            b_process, a_process = start("server"), start("client")
            client_id, client_vip = wait_for(registration)
            check_route(client_vip)

            def probe():
                with socket.create_connection((client_vip, a_tcp.port), timeout=1) as conn:
                    conn.sendall(b"ready")
                    return read_exact(conn, 5) == b"ready"
            wait_for(probe)
            assert ping(client_vip), "online A did not answer ICMP Echo through Crow"
            assert not ping(str(network[-3])), "unallocated VIP answered ICMP Echo"
            payload = bytes(range(256)) * 256
            def reverse(_):
                verify_tcp(socket.create_connection((client_vip, a_tcp.port), timeout=5), payload)
            with concurrent.futures.ThreadPoolExecutor(max_workers=24) as pool:
                list(pool.map(reverse, range(24)))
            with socket.create_connection((client_vip, a_banner.port), timeout=5) as conn:
                banner = b"SSH-2.0-crow-test\r\n"
                assert read_exact(conn, len(banner)) == banner
            with socket.socket(type=socket.SOCK_DGRAM) as conn:
                conn.settimeout(5)
                for data in (b"", b"reverse-udp", bytes(range(256)) * 4):
                    conn.sendto(data, (client_vip, a_udp.port))
                    received, source = conn.recvfrom(65535)
                    assert received == data and source == (client_vip, a_udp.port)
            forward, _ = socks_connect(socks_port, server_vip, b_tcp.port)
            verify_tcp(forward, payload)
            control, bound = socks_connect(socks_port, "0.0.0.0", 0, udp=True)
            with control, socket.socket(type=socket.SOCK_DGRAM) as conn:
                conn.settimeout(5)
                for host, data in ((server_vip, b""), ("127.0.0.3", b"literal"),
                                   (server_vip, b"mapped-again")):
                    request = b"\0\0\0" + address(host, b_udp.port) + data
                    conn.sendto(request, bound)
                    received, _ = conn.recvfrom(65535)
                    assert received == request, (received, request)

            stop(a_process)
            assert not ping(client_vip), "offline A still answered ICMP Echo"
            stop(b_process)
            check_cleanup()
            b_process, a_process = start("server"), start("client")
            assert wait_for(registration) == (client_id, client_vip)
            check_route(client_vip)
            wait_for(probe)
            assert ping(client_vip), "restarted A did not answer ICMP Echo"
            verify_tcp(socket.create_connection((client_vip, a_tcp.port), timeout=5), payload)
            forward, _ = socks_connect(socks_port, server_vip, b_tcp.port)
            verify_tcp(forward, payload)
            with socket.socket(type=socket.SOCK_DGRAM) as conn:
                conn.settimeout(5)
                for data in (b"", b"after-process-restart"):
                    conn.sendto(data, (client_vip, a_udp.port))
                    received, source = conn.recvfrom(65535)
                    assert received == data and source == (client_vip, a_udp.port)
            # Re-read after traffic succeeds: existing files alone cannot prove
            # that the restarted processes successfully loaded the saved state.
            assert registration() == (client_id, client_vip)
            stop(a_process)
            stop(b_process)
            check_cleanup()
            print(json.dumps({
                "result": "PASS", "a_uid": 65534, "a_cap_eff": "0",
                "b_interface": "crow0", "network_route": str(network),
                "automatic_uuid": True, "automatic_enrollment": True,
                "state_mode": "0600", "restart_preserves_uuid_ip": True,
                "reverse_tcp_streams": 24, "payload_bytes_each": len(payload),
                "reverse_udp": True, "forward_socks_tcp_udp": True,
                "tls": True, "server_first": True, "empty_udp": True,
                "icmp_echo_online": True, "icmp_echo_offline_silent": True,
                "icmp_echo_unallocated_silent": True, "icmp_echo_after_restart": True,
                "sigterm_cleanup": True,
            }, indent=2))
        except Exception:
            for name, log in logs:
                log.flush()
                log.seek(0)
                # Configuration credentials are never logged by Crow.
                print(f"{name} log:\n{log.read()}", file=sys.stderr)
            raise
        finally:
            for process in processes:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
            for _, log in logs:
                log.close()
            for backend in backends:
                backend.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True)
    parser.add_argument("--inner", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    binary = str(Path(args.binary).resolve())
    if sys.platform != "linux":
        parser.error("run on Linux; cross-compilation may happen on another host")
    if not args.inner:
        env = dict(os.environ, CROW_E2E_PARENT_NS=os.readlink("/proc/self/ns/net"))
        return subprocess.run(
            ["unshare", "--net", "--", sys.executable, str(Path(__file__).resolve()),
             "--binary", binary, "--inner"], env=env, timeout=90).returncode
    run_inner(binary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
