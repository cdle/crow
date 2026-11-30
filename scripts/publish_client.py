#!/usr/bin/env python3
"""Build on a1708 and atomically publish a configured Linux amd64 A package.

Only standard-library Python is required. Never log the target snapshot: it
contains the enrollment secret. The installed copy uses a private JSON config.
"""

import argparse
import contextlib
import datetime
import fcntl
import hashlib
import json
import logging
import logging.handlers
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time


def digest(data):
    return hashlib.sha256(data).hexdigest()


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def atomic_json(path, value):
    path = Path(path)
    fd, temporary = tempfile.mkstemp(prefix=".state-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(json_bytes(value))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def read_json(path):
    try:
        return json.loads(Path(path).read_text())
    except FileNotFoundError:
        return {}


@contextlib.contextmanager
def singleflight(path, timeout=1800):
    """Process-wide lock; waiters consume durable results after the leader.

    flock releases automatically on exit/crash. Never unlink a lock file: that
    would let contenders lock different inodes and build concurrently.
    """
    fd = os.open(str(path), os.O_CREAT | os.O_RDWR, 0o600)
    deadline = time.monotonic() + timeout
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise RuntimeError("publisher is still busy; timed out waiting")
                time.sleep(0.2)
        yield
    finally:
        os.close(fd)


TLS_PROBE = r'''
import socket,ssl

def split_endpoint(endpoint):
 host,separator,port=endpoint.rpartition(':')
 if not separator or not port.isdigit() or not 0<int(port)<65536:
  raise ValueError('TLS listener must include a valid port')
 if host.startswith('[') and host.endswith(']'):
  host=host[1:-1]
 return host,int(port)

def verify_live_tls(endpoint,server_name,ca_file):
 host,port=split_endpoint(endpoint)
 # Check the listener on B without depending on its public DNS or hairpin NAT.
 if host in ('','0.0.0.0'):host='127.0.0.1'
 elif host=='::':host='::1'
 context=ssl.create_default_context(cafile=ca_file)
 context.minimum_version=ssl.TLSVersion.TLSv1_3
 with socket.create_connection((host,port),timeout=10) as raw:
  with context.wrap_socket(raw,server_hostname=server_name) as secured:
   if secured.version()!='TLSv1.3':
    raise RuntimeError('live B did not negotiate TLS 1.3')
'''


SNAPSHOT = r'''
import hashlib,json,pathlib,sys
tls=json.loads(sys.argv[1])
c=json.loads(pathlib.Path('/etc/crow/server.json').read_text())
d=json.loads(pathlib.Path('/etc/crow/downloads.json').read_text())
root=pathlib.Path(d['root'])/d['token']
latest={}
if (root/'latest.json').exists():
 latest=json.loads((root/'latest.json').read_text())
 archive=root/'crow-a-linux-amd64.tar.gz'
 if not archive.is_file() or hashlib.sha256(archive.read_bytes()).hexdigest()!=latest.get('sha256'):
  latest={}
ca=pathlib.Path(tls['ca_file']).read_text() if tls['ca_file'] else ''
print(json.dumps({'join_key':c['join_key'],'ca':ca,'download':d,'latest':latest}))
'''


# Input is a private archive over SSH stdin, never a command-line credential.
PUBLISH = TLS_PROBE + r'''
import grp,hashlib,json,os,pathlib,shutil,subprocess,sys,tarfile,tempfile
metadata=json.loads(sys.argv[1])
expected=json.loads(sys.argv[2])
d=json.loads(pathlib.Path('/etc/crow/downloads.json').read_text())
root=pathlib.Path(d['root'])/d['token']
assert root.parent==pathlib.Path('/srv/crow-downloads') and root.is_dir()
gid=grp.getgrnam('www-data').gr_gid
fd,temporary=tempfile.mkstemp(prefix='.upload-',dir=str(root))
try:
 with os.fdopen(fd,'wb') as out:
  shutil.copyfileobj(sys.stdin.buffer,out)
  out.flush();os.fsync(out.fileno())
 archive=pathlib.Path(temporary)
 assert hashlib.sha256(archive.read_bytes()).hexdigest()==metadata['sha256'],'upload checksum mismatch'
 # /run is commonly mounted noexec. Use the same executable filesystem as B.
 with tempfile.TemporaryDirectory(prefix='crow-package-check-',dir='/opt') as unpack:
  destination=pathlib.Path(unpack)
  with tarfile.open(archive,'r:gz') as tar:
   for member in tar.getmembers():
    assert (member.isdir() or member.isfile()) and not member.issym() and not member.islnk()
    resolved=(destination/member.name).resolve()
    assert destination in resolved.parents,'unsafe archive path'
   tar.extractall(destination,**({'filter':'data'} if hasattr(tarfile,'data_filter') else {}))
  package=destination/'crow-a-linux-amd64'
  assert not (package/'state').exists() and not list(package.glob('*.key'))
  config=json.loads((package/'client.json').read_text())
  assert 'uuid' not in config and config['mode']=='client'
  assert config['server']==expected['server'],'A endpoint changed during build'
  expected_tls={'server_name':expected['server_name']}
  if expected['ca_file']:expected_tls['ca_file']='ca.pem'
  assert config['tls']==expected_tls,'A TLS configuration differs from publisher settings'
  live=json.loads(pathlib.Path('/etc/crow/server.json').read_text())
  assert config['join_key']==live['join_key'],'B key changed during build; retry next check'
  if expected['ca_file']:
   assert (package/'ca.pem').read_bytes()==pathlib.Path(expected['ca_file']).read_bytes(),'B CA changed during build'
  else:
   assert not (package/'ca.pem').exists(),'system trust package contains an unexpected private CA'
  subprocess.run(['sha256sum','-c','SHA256SUMS'],cwd=package,check=True,capture_output=True)
  subprocess.run([str(package/'crow'),'check','-config',str(package/'client.json')],cwd=package,check=True,capture_output=True)
  # Refuse publication if B's actual running identity cannot be verified with
  # this package's hostname and trust roots, including after a certificate change.
  verify_live_tls(live['listen'],expected['server_name'],str(package/'ca.pem') if expected['ca_file'] else None)
 os.chmod(archive,0o640);os.chown(archive,0,gid)
 version='crow-a-linux-amd64-'+metadata['commit'][:12]+'-'+metadata['release_key'][:8]+'.tar.gz'
 os.replace(archive,root/version)
 def write(name,content):
  fd,p=tempfile.mkstemp(prefix='.publish-',dir=str(root))
  try:
   with os.fdopen(fd,'wb') as f:
    f.write(content);f.flush();os.fsync(f.fileno())
   os.chmod(p,0o640);os.chown(p,0,gid);os.replace(p,root/name)
  finally:
   if os.path.exists(p):os.unlink(p)
 latest=root/'crow-a-linux-amd64.tar.gz'
 pending=root/('.latest-'+str(os.getpid()))
 try:
  os.link(root/version,pending);os.replace(pending,latest)
 finally:
  if pending.exists():pending.unlink()
 write('crow-a-linux-amd64.tar.gz.sha256',(metadata['sha256']+'  crow-a-linux-amd64.tar.gz\n').encode())
 write(version+'.sha256',(metadata['sha256']+'  '+version+'\n').encode())
 # Metadata is the completion marker, written after the complete archive.
 write('latest.json',(json.dumps(metadata,sort_keys=True,indent=2)+'\n').encode())
 versions=sorted(root.glob('crow-a-linux-amd64-*.tar.gz'),key=lambda p:p.stat().st_mtime,reverse=True)
 for old in versions[3:]:
  old.unlink();old.with_name(old.name+'.sha256').unlink(missing_ok=True)
 print(json.dumps({'published':True,'sha256':metadata['sha256'],'bytes':latest.stat().st_size}))
finally:
 if os.path.exists(temporary):os.unlink(temporary)
'''


class Publisher:
    def __init__(self, config):
        self.config = config
        self.tls_server_name = config.get("tls_server_name", "crow-b.internal")
        self.tls_ca_file = config.get("tls_ca_file", "/etc/crow/ca.pem")
        if not isinstance(self.tls_server_name, str) or not self.tls_server_name:
            raise ValueError("tls_server_name must be a nonempty hostname")
        if self.tls_ca_file is not None and not isinstance(self.tls_ca_file, str):
            raise ValueError("tls_ca_file must be a path, null, or empty")
        self.tls_ca_file = self.tls_ca_file or None
        self.root = Path(config["work_dir"]).expanduser()
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.state_path = self.root / "state.json"
        self.log = logging.getLogger("crow.publisher")

    def command(self, args, cwd=None, env=None, timeout=300, data=None):
        process = subprocess.run(args, cwd=cwd, env=env, input=data,
                                 capture_output=True, timeout=timeout)
        if process.returncode:
            # No credential-bearing commands are passed to this helper.
            detail = process.stderr.decode(errors="replace")[-4000:]
            raise RuntimeError("%s failed (%d): %s" %
                               (Path(args[0]).name, process.returncode, detail))
        return process.stdout

    def ssh(self, code, args=(), data=None, timeout=60):
        command = shlex.join(["python3", "-c", code, *args])
        return self.command(["/usr/bin/ssh", "-o", "BatchMode=yes", "-o",
                             "ConnectTimeout=15", self.config["ssh_host"], command],
                            data=data, timeout=timeout)

    def resolve_head(self):
        environment = os.environ.copy()
        environment.update(GIT_TERMINAL_PROMPT="0",
                           GIT_SSH_COMMAND="ssh -o BatchMode=yes -o ConnectTimeout=15")
        self.git_environment = environment
        result = self.command(["/usr/bin/git", "ls-remote", self.config["repository"],
                               "refs/heads/" + self.config.get("branch", "main")],
                              env=environment, timeout=60).decode().split()
        if not result or not re.fullmatch(r"[0-9a-f]{40}", result[0]):
            raise RuntimeError("GitHub branch did not resolve to a commit")
        return result[0]

    def read_target(self):
        return json.loads(self.ssh(SNAPSHOT, [json.dumps(self.tls_settings())]))

    def tls_settings(self):
        return {"server": self.config["server"], "server_name": self.tls_server_name,
                "ca_file": self.tls_ca_file}

    def run(self, check_now=False):
        with singleflight(self.root / "publisher.lock"):
            state = read_json(self.state_path)
            now = time.time()
            if not check_now and now < state.get("next_check_after", 0):
                return {"status": "reused", "commit": state.get("commit")}
            commit = self.resolve_head()
            target = self.read_target()
            # Enrollment, endpoint, name, and trust changes rebuild the package.
            # Never log the key or contents of its trust snapshot.
            enrollment = digest(json_bytes({"join_key": target["join_key"],
                                            "ca": target["ca"],
                                            "tls": self.tls_settings()}))
            key = digest((commit + ":" + enrollment).encode())
            if target.get("latest", {}).get("release_key") == key:
                result = dict(target["latest"])
                result.update(next_check_after=now + 30, status="reused")
                atomic_json(self.state_path, result)
                self.log.info("unchanged %s; reuse published package", commit[:12])
                return result
            if state.get("failure_key") == key and now < state.get("retry_after", 0):
                raise RuntimeError("shared build failure; retry cooldown is active")
            try:
                self.log.info("building %s", commit[:12])
                result = self.build_publish(commit, key, target)
                result.update(status="published", next_check_after=time.time() + 30)
                atomic_json(self.state_path, result)
                return result
            except Exception:
                # Waiters share a failed attempt, too, instead of retry storms.
                atomic_json(self.state_path, {"failure_key": key,
                            "retry_after": time.time() + 60, "commit": commit,
                            "last_success": state.get("sha256")})
                self.log.exception("build/publish failed for %s; previous release retained", commit[:12])
                raise

    def checkout(self, commit):
        source = self.root / "source"
        if not (source / ".git").exists():
            source.mkdir(exist_ok=True)
            self.command(["/usr/bin/git", "init", str(source)])
            self.command(["/usr/bin/git", "remote", "add", "origin", self.config["repository"]], cwd=source)
        origin = self.command(["/usr/bin/git", "remote", "get-url", "origin"], cwd=source).decode().strip()
        if origin != self.config["repository"]:
            raise RuntimeError("build cache origin differs from configured repository")
        self.command(["/usr/bin/git", "fetch", "--depth=1", "origin", commit], cwd=source,
                     env=self.git_environment, timeout=180)
        self.command(["/usr/bin/git", "switch", "--detach", "--force", commit], cwd=source)
        self.command(["/usr/bin/git", "clean", "-fdx"], cwd=source)
        return source

    def build_publish(self, commit, key, target):
        source = self.checkout(commit)
        go = self.config["go"]
        environment = os.environ.copy()
        environment.update(GOMAXPROCS="4", TMPDIR="/tmp")
        self.command([go, "test", "-mod=readonly", "-tags", "with_gvisor", "-race",
                      "-count=1", "-timeout", "120s", "./..."], cwd=source, env=environment, timeout=300)
        self.command([go, "vet", "-mod=readonly", "-tags", "with_gvisor", "./..."],
                     cwd=source, env=environment, timeout=180)
        version = "0.1.0-dev." + commit[:12]
        built_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with tempfile.TemporaryDirectory(prefix="crow-release-", dir=str(self.root)) as temporary:
            package = Path(temporary) / "crow-a-linux-amd64"
            package.mkdir(mode=0o700)
            trust_description = ("使用随包 `ca.pem` 作为信任根。" if self.tls_ca_file else
                                 "使用运行主机的系统信任根；请确保系统已安装并更新 `ca-certificates`。")
            ca_location = ("CA 公共证书：`/etc/crow/ca.pem`" if self.tls_ca_file else
                           "TLS 根证书：使用主机系统信任库，无需单独安装 `ca.pem`")
            for item in (source / "packaging/client").iterdir():
                if item.is_file():
                    if item.name.endswith(".template"):
                        content = item.read_text().replace("@SOURCE_COMMIT@", commit).replace(
                            "@BUILD_DATE@", built_at).replace("@VERSION@", version).replace(
                            "@TLS_SERVER_NAME@", self.tls_server_name).replace(
                            "@TLS_TRUST_DESCRIPTION@", trust_description).replace(
                            "@TLS_CA_LOCATION@", ca_location)
                        (package / item.name[:-9]).write_text(content)
                    else:
                        shutil.copy2(item, package / item.name)
            shutil.copy2(source / "LICENSE", package / "LICENSE")
            config = {"mode": "client", "server": self.config["server"],
                      "join_key": target["join_key"], "state_file": "state/identity.state.json",
                      "socks_listen": "127.0.0.1:1080", "target_host": "127.0.0.1",
                      "tls": {"server_name": self.tls_server_name},
                      "mux": {"max_connections": 1, "min_streams": 16},
                      "reconnect": {"min_delay_ms": 200, "max_delay_ms": 10000}}
            if self.tls_ca_file:
                config["tls"]["ca_file"] = "ca.pem"
            (package / "client.json").write_bytes(json_bytes(config))
            os.chmod(package / "client.json", 0o600)
            if self.tls_ca_file:
                (package / "ca.pem").write_text(target["ca"])
            environment.update(GOOS="linux", GOARCH="amd64", CGO_ENABLED="0")
            self.command([go, "build", "-mod=readonly", "-tags", "with_gvisor", "-trimpath",
                          "-ldflags", "-s -w -X main.version=" + version,
                          "-o", str(package / "crow"), "./cmd/crow"],
                         cwd=source, env=environment, timeout=300)
            elf = (package / "crow").read_bytes()[:20]
            if elf[:5] != b"\x7fELF\x02" or elf[18:20] != b"\x3e\x00":
                raise RuntimeError("built artifact is not ELF amd64")
            for script in ["install.sh", "run.sh"]:
                self.command(["/bin/sh", "-n", str(package / script)])
                os.chmod(package / script, 0o755)
            manifest = "".join(digest(p.read_bytes()) + "  " + p.name + "\n"
                               for p in sorted(package.iterdir()) if p.is_file())
            (package / "SHA256SUMS").write_text(manifest)
            archive = Path(temporary) / "crow-a-linux-amd64.tar.gz"
            with tarfile.open(archive, "w:gz") as output:
                def normalize(info):
                    info.uid = info.gid = 0
                    info.uname = info.gname = "root"
                    return info
                output.add(package, arcname=package.name, filter=normalize)
            data = archive.read_bytes()
            metadata = {"commit": commit, "release_key": key, "version": version,
                        "built_at": built_at, "sha256": digest(data), "bytes": len(data)}
            receipt = json.loads(self.ssh(PUBLISH, [json.dumps(metadata), json.dumps(self.tls_settings())],
                                          data=data, timeout=180))
            if not receipt.get("published") or receipt.get("sha256") != metadata["sha256"]:
                raise RuntimeError("remote publication was not confirmed")
            self.log.info("published %s, %d bytes, sha256=%s", commit[:12], len(data), metadata["sha256"])
            return metadata


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True)
    parser.add_argument("--check-now", action="store_true", help="bypass check cache, never the singleflight lock")
    args = parser.parse_args()
    config = read_json(args.config)
    publisher = Publisher(config)
    handler = logging.handlers.RotatingFileHandler(publisher.root / "publisher.log",
                                                  maxBytes=1048576, backupCount=3)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
                        handlers=[handler, logging.StreamHandler()])
    os.chmod(publisher.root / "publisher.log", 0o600)
    try:
        result = publisher.run(check_now=args.check_now)
        print(json.dumps({k: result.get(k) for k in ["status", "commit", "sha256", "bytes"]}))
        return 0
    except Exception as error:
        logging.error("publisher stopped: %s", error)
        return 1


if __name__ == "__main__":
    sys.exit(main())
