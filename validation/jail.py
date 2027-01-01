"""Runs one command as a guest: without network, without rights, and with nothing in sight but its folder and Python.

    sudo python validation/jail.py FOLDER SECONDS COMMAND...

The programs of others that brillQ Probe is compared with run here. They may do what they like in their folder and nothing
elsewhere. Needs Linux, Python 3.12 or newer and the rights of root, which the command itself does not get.
"""

from __future__ import annotations

import ctypes
import fcntl
import os
import resource
import signal
import socket
import struct
import sys
import sysconfig
import time
from pathlib import Path

NOBODY = 65534
HIDDEN = ("/home", "/root", "/tmp", "/var/tmp", "/mnt")
GIGABYTE = 1 << 30
LIMITS = {resource.RLIMIT_AS: 4 * GIGABYTE, resource.RLIMIT_FSIZE: GIGABYTE // 4, resource.RLIMIT_NPROC: 512, resource.RLIMIT_CORE: 0}
BIND, RECURSIVE, PRIVATE = 1 << 12, 1 << 14, 1 << 18  # the flags of mount(2)
TIME_IS_UP = 124


def mount(source: str, target: str, kind: str, flags: int = 0, options: str = "") -> None:
    library = ctypes.CDLL(None, use_errno=True)
    if library.mount(source.encode(), target.encode(), kind.encode(), ctypes.c_ulong(flags), options.encode()) != 0:
        number = ctypes.get_errno()
        raise OSError(number, os.strerror(number), target)


def hide(shown: list[str]) -> None:
    """Empties the hidden folders, for this process and its children, and puts the folders to be shown back in."""
    places = [place for place in HIDDEN if os.path.isdir(place)]
    kept = {path: os.open(path, os.O_PATH) for path in shown if any(Path(path).is_relative_to(place) for place in places)}
    mount("none", "/", "none", RECURSIVE | PRIVATE)
    for place in places:
        mount("tmpfs", place, "tmpfs", options="mode=1777" if place.endswith("tmp") else "mode=755")
    for path, folder in kept.items():
        os.makedirs(path, exist_ok=True)
        mount(f"/proc/self/fd/{folder}", path, "none", BIND | RECURSIVE)
        os.close(folder)


def own_network() -> None:
    """Switches on the address 127.0.0.1, the only one there is."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as link:
        fcntl.ioctl(link, 0x8914, struct.pack("16sh", b"lo", 1))  # SIOCSIFFLAGS, IFF_UP


def become_guest(folder: str, command: list[str]) -> None:
    mount("proc", "/proc", "proc")
    own_network()
    for limit, most in LIMITS.items():
        resource.setrlimit(limit, (most, most))
    os.setgroups([])
    os.setgid(NOBODY)
    os.setuid(NOBODY)
    os.umask(0)
    os.chdir(folder)
    tools = os.path.dirname(sys.executable)
    os.execvpe(command[0], command, {"PATH": f"{tools}:/usr/bin:/bin", "HOME": "/tmp", "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"})


def main(folder: str, seconds: str, *command: str) -> int:
    folder = os.path.realpath(folder)
    python = {sys.prefix, sys.base_prefix, *(sysconfig.get_path(name) for name in ("stdlib", "purelib", "scripts"))}
    os.unshare(os.CLONE_NEWNS | os.CLONE_NEWNET | os.CLONE_NEWPID | os.CLONE_NEWIPC)
    hide([folder, *sorted(python)])
    guest = os.fork()
    if guest == 0:
        try:
            become_guest(folder, list(command))
        except BaseException as error:
            print(f"{command[0]}: {error}", file=sys.stderr, flush=True)
            os._exit(127)
    end = time.monotonic() + float(seconds)
    while True:
        done, status = os.waitpid(guest, os.WNOHANG)
        if done:
            return os.waitstatus_to_exitcode(status) % 256
        if time.monotonic() > end:
            os.kill(guest, signal.SIGKILL)  # the first process of its own world: all others end with it
            os.waitpid(guest, 0)
            return TIME_IS_UP
        time.sleep(0.005)


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
