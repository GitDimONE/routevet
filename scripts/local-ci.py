#!/usr/bin/env python3
"""Test trusted HEAD with local XCTest and a disposable Tart build guest."""
import os
import signal
import socket
import subprocess as sp
import sys
import threading
import tempfile
import time
import uuid
from pathlib import Path

os.chdir(Path(__file__).resolve().parents[1])
base = os.environ.get("ROUTEVET_TART_BASE", "factory-macos-base")
vm = "routevet-" + uuid.uuid4().hex[:12]


def discard_frames(sock):
    with sock:
        while sock.recv(65535):
            pass


def verify():
    # No uplink, host mounts, GitHub credentials or persistent runner.
    nic, sink = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    threading.Thread(target=discard_frames, args=(sink,), daemon=True).start()
    with nic:
        boot = sp.Popen(["tart", "run", "--no-graphics", "--net-fd", str(nic.fileno()), vm],
                        pass_fds=(nic.fileno(),))
    try:
        guest = ["tart", "exec", vm]
        deadline = time.monotonic() + 150
        while time.monotonic() < deadline:
            if boot.poll() is not None:
                sys.exit("Tart exited during boot")
            try:
                if sp.run(guest + ["/usr/bin/sw_vers"], stderr=sp.DEVNULL, timeout=30).returncode == 0:
                    break
            except sp.TimeoutExpired:
                continue
            time.sleep(2)
        else:
            sys.exit("Tart guest agent unavailable")
        folder = sp.check_output(guest + ["/usr/bin/mktemp", "-d", "/tmp/routevet.XXXXXXXX"],
                                 text=True, timeout=15).strip()
        sp.run(["tart", "exec", "-i", vm, "/usr/bin/tar", "-xf", "-", "-C", folder],
               input=archive, check=True, timeout=60)
        # Parse and execute workflow commands only inside the disposable guest.
        runner = """
require 'yaml'
Dir.chdir(ARGV.fetch(0))
steps = YAML.safe_load(File.read('.github/workflows/ci.yml')).fetch('jobs').fetch('macos').fetch('steps')
abort 'Missing CI commands' unless steps.length > 1 && steps.shift.fetch('uses').start_with?('actions/checkout@')
abort 'Unexpected test step' unless steps.shift.fetch('run') == 'swift test'
steps.each do |step|
  abort 'Unsupported CI step' unless (step.keys - %w[name run]).empty?
  puts step.fetch('name')
  STDOUT.flush
  exit 1 unless system('/bin/bash', '-eo', 'pipefail', '-c', step.fetch('run'))
end
"""
        sp.run(guest + ["/usr/bin/ruby", "-e", runner, folder], check=True, timeout=900)
    finally:
        if boot.poll() is None:
            sp.run(["tart", "stop", vm], timeout=45, check=True)
        boot.wait(timeout=45)


def interrupt(*_):
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupt)
    sha = sp.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    if sys.argv[1:] != ["--trusted", sha]:
        sys.exit("Review HEAD first. To allow macOS host unit tests, run "
                 + "./scripts/local-ci.py --trusted " + sha)
    archive = sp.check_output(["git", "archive", "--format=tar", sha])
    print("Testing committed tree", sha, "in", vm, flush=True)
    with tempfile.TemporaryDirectory(prefix="routevet-tests-") as work:
        sp.run(["/usr/bin/tar", "-xf", "-", "-C", work], input=archive, check=True)
        sp.run(["/usr/bin/xcrun", "swift", "test"], cwd=work, check=True, timeout=600)
    sp.run(["tart", "clone", base, vm], env=dict(os.environ, TART_NO_AUTO_PRUNE="1"), check=True)
    try:
        verify()
    finally:
        sp.run(["tart", "delete", vm], check=True)
    print("Local macOS CI passed for", sha)
