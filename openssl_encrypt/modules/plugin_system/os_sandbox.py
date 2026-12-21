#!/usr/bin/env python3
"""Kernel-enforced confinement of the plugin worker process (gitlab#303).

The Python-level guards of ``plugin_sandbox`` (patched ``open`` / ``socket`` /
``Popen``, the import guard, the AST scan) run inside the interpreter that
executes the plugin; plugin code can reach the live ``os`` module around them
(``posixpath.os.open(...)`` needs no blocked import and no capability). They
are a filter against accidents, not a boundary.

This module makes the plugin's capabilities a property of the worker PROCESS
instead. On Linux the worker gives up, irreversibly and before any plugin code
is loaded into it:

- its terminal, its inherited file descriptors and the environment variables
  that name the user's agents (``detach_from_session``);
- with Landlock (kernel 5.13 or newer): every file-system access outside the
  Python runtime, its scratch directory, its own data directory and its code
  directory - unless the plugin holds ``READ_FILES`` (the capability that
  lifts the file restrictions of the Python-level guard as well, for reading
  AND writing); executing any program - unless it holds
  ``EXECUTE_PROCESSES``; TCP bind / connect (Landlock ABI 4, kernel 6.7) -
  unless it holds ``NETWORK_ACCESS``;
- with a seccomp filter (x86-64 and aarch64), what Landlock does not
  mediate: creating sockets of any kind - unless it holds
  ``NETWORK_ACCESS``, and then IPv4 / IPv6 sockets only, so that the user's
  D-Bus, ssh-agent, gpg-agent and display sockets stay out of reach;
  changing permissions, ownership, attributes or timestamps of files by
  path (and truncating them where Landlock is too old to cover that) -
  unless it holds ``READ_FILES``; creating processes - unless it holds
  ``EXECUTE_PROCESSES``; device-control requests (``ioctl``) other than the
  handful the runtime makes - unless it holds ``READ_FILES`` or
  ``EXECUTE_PROCESSES``, which keep a list of refused requests instead; and
  always: making the worker dumpable again (it is not: no core file, closed
  to the user's other processes - the worker process only, a program it
  starts is dumpable again after its ``execve``), disarming the signal that
  ends the worker with the host, signalling, tracing or changing the
  limits and scheduling of any other process, kernel keyrings, System V IPC
  and POSIX message queues, io_uring, new namespaces, and any system call
  newer than the filter's tables.

What it does NOT do: it applies to the spawned worker only (pre- and
post-processor plugins). Every other plugin type, every plugin's
``initialize()`` and module-level code at load time run in the host process
with the user's privileges - the signature gate decides whether that code
runs at all. Other platforms have no equivalent here: ``status()`` says so
and ``OPENSSL_ENCRYPT_PLUGIN_OS_SANDBOX=require`` refuses to run a processor
plugin without it.

No third-party dependency: system calls through ``ctypes``.
"""

import ctypes
import errno
import logging
import os
import platform
import stat
import sys
import sysconfig
from typing import Iterable, List, Optional, Set

logger = logging.getLogger(__name__)

ENV_MODE = "OPENSSL_ENCRYPT_PLUGIN_OS_SANDBOX"
MODES = ("auto", "require", "off")

# Landlock system call numbers are the same on every Linux architecture that
# has Landlock (asm-generic numbering), except alpha.
_SYS_LANDLOCK_CREATE_RULESET = 444
_SYS_LANDLOCK_ADD_RULE = 445
_SYS_LANDLOCK_RESTRICT_SELF = 446
_LANDLOCK_CREATE_RULESET_VERSION = 1
_LANDLOCK_RULE_PATH_BENEATH = 1
_PR_SET_NO_NEW_PRIVS = 38
_PR_SET_PDEATHSIG = 1
_PR_SET_DUMPABLE = 4
_PR_SET_CHILD_SUBREAPER = 36
_SIGKILL = 9

_FS_EXECUTE = 1 << 0
_FS_WRITE_FILE = 1 << 1
_FS_READ_FILE = 1 << 2
_FS_READ_DIR = 1 << 3
_FS_REMOVE_DIR = 1 << 4
_FS_REMOVE_FILE = 1 << 5
_FS_MAKE_CHAR = 1 << 6
_FS_MAKE_DIR = 1 << 7
_FS_MAKE_REG = 1 << 8
_FS_MAKE_SOCK = 1 << 9
_FS_MAKE_FIFO = 1 << 10
_FS_MAKE_BLOCK = 1 << 11
_FS_MAKE_SYM = 1 << 12
_FS_REFER = 1 << 13  # ABI 2
_FS_TRUNCATE = 1 << 14  # ABI 3
_FS_IOCTL_DEV = 1 << 15  # ABI 5

_NET_BIND_TCP = 1 << 0  # ABI 4
_NET_CONNECT_TCP = 1 << 1  # ABI 4
_SCOPE_ABSTRACT_UNIX_SOCKET = 1 << 0  # ABI 6
_SCOPE_SIGNAL = 1 << 1  # ABI 6

_FS_READ = _FS_READ_FILE | _FS_READ_DIR
_FS_WRITE = (
    _FS_WRITE_FILE
    | _FS_REMOVE_DIR
    | _FS_REMOVE_FILE
    | _FS_MAKE_DIR
    | _FS_MAKE_REG
    | _FS_MAKE_SYM
    | _FS_MAKE_FIFO
    | _FS_MAKE_SOCK
)
# rights a rule on a FILE (not a directory) may carry
_FS_FILE_RIGHTS = _FS_EXECUTE | _FS_WRITE_FILE | _FS_READ_FILE | _FS_TRUNCATE | _FS_IOCTL_DEV

# read-only runtime locations next to the interpreter's own directories
_SYSTEM_READ_PATHS = (
    "/usr/lib",
    "/usr/lib64",
    "/usr/lib32",
    "/lib",
    "/lib64",
    "/usr/share/zoneinfo",
    "/usr/share/locale",
    "/etc/ld.so.cache",
    "/etc/localtime",
    "/dev/urandom",
    "/dev/random",
    "/dev/null",
    "/dev/zero",
)
# name resolution and TLS trust, for a plugin that holds the network capability
_NETWORK_READ_PATHS = (
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/nsswitch.conf",
    "/etc/gai.conf",
    "/etc/host.conf",
    "/etc/services",
    "/etc/protocols",
    "/etc/ssl",
    "/etc/pki",
    "/etc/ca-certificates",
    "/usr/share/ca-certificates",
    "/usr/local/share/ca-certificates",
)
_SYSTEM_WRITE_FILES = ("/dev/null",)
_SYSTEM_EXECUTE_PATHS = ("/usr", "/bin", "/sbin", "/lib", "/lib64", "/opt")

# Variables that name the user's agent and display sockets, or point code at
# them. The seccomp filter is what keeps the sockets out of reach; removing
# the names is the second line.
_SESSION_ENVIRONMENT = (
    "SSH_AUTH_SOCK",
    "SSH_AGENT_PID",
    "GPG_AGENT_INFO",
    "DBUS_SESSION_BUS_ADDRESS",
    "DBUS_SYSTEM_BUS_ADDRESS",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
    "XDG_RUNTIME_DIR",
    "DOCKER_HOST",
    "GNOME_KEYRING_CONTROL",
    "KRB5CCNAME",
)

# --- seccomp -------------------------------------------------------------
_SECCOMP_SET_MODE_FILTER = 1
_SECCOMP_FILTER_FLAG_TSYNC = 1
_SECCOMP_RET_ALLOW = 0x7FFF0000
_SECCOMP_RET_ERRNO = 0x00050000
_SECCOMP_RET_KILL_PROCESS = 0x80000000
_BPF_LD_W_ABS = 0x20
_BPF_JEQ_K = 0x15
_BPF_JGE_K = 0x35
_BPF_RET_K = 0x06
_AF_INET = 2
_AF_INET6 = 10

# Per architecture: audit arch value, the seccomp() call number and the calls
# the filter knows. Little-endian only (the argument words are read at their
# low half). The tables are data: tests/test vectors walk them.
_SECCOMP_ARCH = {
    "x86_64": {
        "audit": 0xC000003E,
        "seccomp": 317,
        "x32_bit": 0x40000000,
        "socket": 41,
        "clone": 56,
        "clone3": 435,
        "fcntl": 72,
        "ioctl": 16,
        "prctl": 157,
        # never, whatever the capabilities
        "denied": {
            "ptrace": 101,
            "process_vm_readv": 310,
            "process_vm_writev": 311,
            "pidfd_send_signal": 424,
            "pidfd_open": 434,
            "pidfd_getfd": 438,
            "kcmp": 312,
            "process_madvise": 440,
            "perf_event_open": 298,
            "bpf": 321,
            "userfaultfd": 323,
            "io_uring_setup": 425,
            "io_uring_enter": 426,
            "io_uring_register": 427,
            "tkill": 200,
            "setsid": 112,
            "setpgid": 109,
            "setpriority": 141,
            "ioprio_set": 251,
            "unshare": 272,
            "setns": 308,
            "shmget": 29,
            "shmat": 30,
            "shmctl": 31,
            "shmdt": 67,
            "semget": 64,
            "semop": 65,
            "semctl": 66,
            "semtimedop": 220,
            "msgget": 68,
            "msgsnd": 69,
            "msgrcv": 70,
            "msgctl": 71,
            "mq_open": 240,
            "mq_unlink": 241,
            "add_key": 248,
            "request_key": 249,
            "keyctl": 250,
            "inotify_init": 253,
            "inotify_init1": 294,
            "inotify_add_watch": 254,
            "fanotify_init": 300,
        },
        # only at this process: args[0] must be its pid
        "self_only": {"kill": 62, "tgkill": 234, "rt_sigqueueinfo": 129, "rt_tgsigqueueinfo": 297},
        # only at this process: args[0] must be 0 or its pid
        "self_or_zero": {
            "prlimit64": 302,
            "sched_setaffinity": 203,
            "sched_setscheduler": 144,
            "sched_setparam": 142,
            "sched_setattr": 314,
            "migrate_pages": 256,
            "move_pages": 279,
            "get_robust_list": 274,
        },
        # file metadata and truncation by path - what Landlock does not
        # mediate; denied unless the plugin holds the file capability
        "metadata": {
            "chmod": 90,
            "fchmodat": 268,
            "fchmodat2": 452,
            "chown": 92,
            "lchown": 94,
            "fchownat": 260,
            "setxattr": 188,
            "lsetxattr": 189,
            "removexattr": 197,
            "lremovexattr": 198,
            "setxattrat": 463,
            "removexattrat": 466,
            "utime": 132,
            "utimes": 235,
            "futimesat": 261,
            "utimensat": 280,
            # ... and through a descriptor: a file opened read-only in an
            # allowed directory (the runtime, this package) could otherwise
            # be made world-writable
            "fchmod": 91,
            "fchown": 93,
            "fsetxattr": 190,
            "fremovexattr": 199,
            "file_setattr": 469,
        },
        "truncate": 76,
        "exec": {"execve": 59, "execveat": 322},
        # new processes; denied unless the plugin may execute programs
        "fork": {"fork": 57, "vfork": 58},
    },
    "aarch64": {
        "audit": 0xC00000B7,
        "seccomp": 277,
        "x32_bit": None,
        "socket": 198,
        "clone": 220,
        "clone3": 435,
        "fcntl": 25,
        "ioctl": 29,
        "prctl": 167,
        "denied": {
            "ptrace": 117,
            "process_vm_readv": 270,
            "process_vm_writev": 271,
            "pidfd_send_signal": 424,
            "pidfd_open": 434,
            "pidfd_getfd": 438,
            "kcmp": 272,
            "process_madvise": 440,
            "perf_event_open": 241,
            "bpf": 280,
            "userfaultfd": 282,
            "io_uring_setup": 425,
            "io_uring_enter": 426,
            "io_uring_register": 427,
            "tkill": 130,
            "setsid": 157,
            "setpgid": 154,
            "setpriority": 140,
            "ioprio_set": 30,
            "unshare": 97,
            "setns": 268,
            "shmget": 194,
            "shmctl": 195,
            "shmat": 196,
            "shmdt": 197,
            "semget": 190,
            "semctl": 191,
            "semtimedop": 192,
            "semop": 193,
            "msgget": 186,
            "msgctl": 187,
            "msgrcv": 188,
            "msgsnd": 189,
            "mq_open": 180,
            "mq_unlink": 181,
            "add_key": 217,
            "request_key": 218,
            "keyctl": 219,
            "inotify_init1": 26,
            "inotify_add_watch": 27,
            "fanotify_init": 262,
        },
        "self_only": {
            "kill": 129,
            "tgkill": 131,
            "rt_sigqueueinfo": 138,
            "rt_tgsigqueueinfo": 240,
        },
        "self_or_zero": {
            "prlimit64": 261,
            "sched_setaffinity": 122,
            "sched_setscheduler": 119,
            "sched_setparam": 118,
            "sched_setattr": 274,
            "migrate_pages": 238,
            "move_pages": 239,
            "get_robust_list": 100,
        },
        "metadata": {
            "fchmodat": 53,
            "fchmodat2": 452,
            "fchownat": 54,
            "setxattr": 5,
            "lsetxattr": 6,
            "removexattr": 14,
            "lremovexattr": 15,
            "setxattrat": 463,
            "removexattrat": 466,
            "utimensat": 88,
            "fchmod": 52,
            "fchown": 55,
            "fsetxattr": 7,
            "fremovexattr": 16,
            "file_setattr": 469,
        },
        "truncate": 45,
        "exec": {"execve": 221, "execveat": 281},
        "fork": {},
    },
}
# A system call number above this one did not exist when the tables were
# written: it answers "not implemented" (libraries fall back) rather than
# passing unexamined.
_SECCOMP_HIGHEST_KNOWN_CALL = 469
_CLONE_THREAD = 0x00010000
_CLONE_NEW_NAMESPACES = 0x7E020080
_CLONE_PARENT = 0x00008000
_FS_IOC_SETFLAGS = 0x40086602
_FS_IOC_FSSETXATTR = 0x401C5820
# gitlab#402: both work on a descriptor opened read-only by the file's owner -
# fs-verity makes the file immutable for good, the other rewrites its inode
# generation. _IOW('f', 133, struct fsverity_enable_arg) / _IOW('v', 2, long).
_FS_IOC_ENABLE_VERITY = 0x40806685
_FS_IOC_SETVERSION = 0x40087602
# More of the same kind, each permitted to the owner through a descriptor that
# was only opened for reading, so the file-access capability does not make
# them harmless and they are refused for every plugin: ext4's own name for the
# generation ioctl, _IOW('f', 4, long) (fs/ext4/ext4.h); setting an encryption
# policy on a directory, _IOR('f', 19, struct fscrypt_policy_v1)
# (linux/fscrypt.h); flipping a btrfs subvolume read-only,
# _IOW(0x94, 26, __u64) (linux/btrfs.h).
_EXT4_IOC_SETVERSION = 0x40086604
_FS_IOC_SET_ENCRYPTION_POLICY = 0x800C6613
_BTRFS_IOC_SUBVOL_SETFLAGS = 0x4008941A
_IOCTLS_REFUSED_FOR_EVERY_PLUGIN = (
    _FS_IOC_ENABLE_VERITY,
    _FS_IOC_SETVERSION,
    _EXT4_IOC_SETVERSION,
    _FS_IOC_SET_ENCRYPTION_POLICY,
    _BTRFS_IOC_SUBVOL_SETFLAGS,
)
# gitlab#405: a worker that holds neither the file nor the execute capability
# gets a list of the requests the runtime itself makes, and nothing else: what
# a descriptor's driver would do with an unlisted request is then not the
# filter's to know. Measured over the plugin test suites (CPython 3.11 and
# 3.13, glibc) and read from the sources of both: terminal attributes and
# window size (isatty() of every open(), answered "not a terminal" by anything
# the worker can hold), bytes waiting, non-blocking mode, close-on-exec.
# asm-generic values: the same on x86-64 and aarch64.
_TCGETS = 0x5401
_TIOCGWINSZ = 0x5413
_FIONREAD = 0x541B
_FIONBIO = 0x5421
_FIONCLEX = 0x5450
_FIOCLEX = 0x5451
_TCGETS2 = 0x802C542A
_IOCTLS_OF_THE_RUNTIME = (
    _TCGETS,
    _TCGETS2,
    _TIOCGWINSZ,
    _FIONREAD,
    _FIONBIO,
    _FIONCLEX,
    _FIOCLEX,
)
# ... and, with the network capability, the two lookups between an interface's
# name and its index that address resolution makes for scoped IPv6 addresses.
_SIOCGIFNAME = 0x8910
_SIOCGIFINDEX = 0x8933
_IOCTLS_OF_THE_RESOLVER = (_SIOCGIFNAME, _SIOCGIFINDEX)
_F_SETOWN = 8
_F_SETOWN_EX = 15
# gitlab#402: a lease delivers a signal when another process opens the file and
# delays that open; the pipe size counts against the user's pipe-buffer quota.
_F_SETLEASE = 1024
_F_SETPIPE_SZ = 1031
_FIOSETOWN = 0x8901
_SIOCSPGRP = 0x8902
_BPF_JGT_K = 0x25
_BPF_JSET_K = 0x45


class OSSandboxError(RuntimeError):
    """The kernel-level confinement was required or attempted and could not be applied."""


class _PathBeneathAttr(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


class _RulesetAttr(ctypes.Structure):
    _fields_ = [
        ("handled_access_fs", ctypes.c_uint64),
        ("handled_access_net", ctypes.c_uint64),
        ("scoped", ctypes.c_uint64),
    ]


class _SockFilter(ctypes.Structure):
    _fields_ = [
        ("code", ctypes.c_uint16),
        ("jt", ctypes.c_uint8),
        ("jf", ctypes.c_uint8),
        ("k", ctypes.c_uint32),
    ]


class _SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_uint16), ("filter", ctypes.POINTER(_SockFilter))]


def _libc():
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    libc.prctl.restype = ctypes.c_int
    return libc


def _syscall(libc, number: int, *args) -> int:
    """``syscall(2)`` with every argument passed as a full machine word."""
    words = []
    for arg in args:
        if isinstance(arg, int):
            words.append(ctypes.c_long(arg))
        else:
            words.append(arg)  # a byref()/pointer/None
    return int(libc.syscall(ctypes.c_long(number), *words))


def _machine() -> str:
    machine = platform.machine().lower()
    return {"amd64": "x86_64", "arm64": "aarch64"}.get(machine, machine)


def landlock_abi() -> int:
    """The Landlock ABI version of the running kernel, 0 when unavailable."""
    if not sys.platform.startswith("linux") or _machine().startswith("alpha"):
        return 0
    try:
        version = _syscall(
            _libc(), _SYS_LANDLOCK_CREATE_RULESET, None, 0, _LANDLOCK_CREATE_RULESET_VERSION
        )
    except Exception:
        return 0
    return int(version) if version > 0 else 0


def seccomp_supported() -> bool:
    """True when this module has a syscall filter for the running system."""
    return (
        sys.platform.startswith("linux")
        and sys.byteorder == "little"
        and _machine() in _SECCOMP_ARCH
        and ctypes.sizeof(ctypes.c_void_p) == 8
    )


def mode() -> str:
    """The requested mode: ``auto`` (default), ``require`` or ``off``.

    Raises:
        OSSandboxError: The variable holds another value. A misspelt
            ``require`` must not silently mean ``auto``.
    """
    value = os.environ.get(ENV_MODE, "").strip().lower()
    if not value:
        return "auto"
    if value not in MODES:
        raise OSSandboxError(f"{ENV_MODE} must be one of {', '.join(MODES)} (got an unknown value)")
    return value


def status() -> dict:
    """What the worker confinement can do on this host (for diagnostics and docs).

    Returns:
        dict: the mechanisms available and which classes they enforce.
    """
    abi = landlock_abi()
    filtered = seccomp_supported()
    try:
        requested = mode()
    except OSSandboxError:
        requested = "invalid"
    return {
        "mechanism": "+".join(name for name, on in (("landlock", abi), ("seccomp", filtered)) if on)
        or "none",
        "available": abi > 0,
        "abi": abi,
        "mode": requested,
        "filesystem": abi >= 1,
        "tcp": abi >= 4,
        "sockets": filtered,
        "signals": filtered or abi >= 6,
    }


def _handled_fs(abi: int) -> int:
    handled = (1 << 13) - 1  # ABI 1: bits 0..12
    if abi >= 2:
        handled |= _FS_REFER
    if abi >= 3:
        handled |= _FS_TRUNCATE
    if abi >= 5:
        handled |= _FS_IOCTL_DEV
    return handled


def _too_wide(real: str) -> bool:
    """True for a path whose rule would expose the user's files: ``/``, the home
    directory or one of its ancestors."""
    if real == os.sep:
        return True
    try:
        home = os.path.realpath(os.path.expanduser("~"))
    except (OSError, ValueError):
        return False
    return bool(home) and (home == real or home.startswith(real.rstrip(os.sep) + os.sep))


def _existing(paths: Iterable[str], refuse_wide: bool = True) -> List[str]:
    """Resolved, existing, de-duplicated paths (order kept)."""
    seen: Set[str] = set()
    result = []
    for path in paths:
        if not path:
            continue
        try:
            real = os.path.realpath(path)
        except (OSError, ValueError):
            continue
        if real in seen or not os.path.exists(real):
            continue
        if refuse_wide and _too_wide(real):
            continue
        seen.add(real)
        result.append(real)
    return result


def _loaded_library_directories() -> List[str]:
    """Directories of the shared objects this process has loaded.

    An interpreter or a library outside the usual places (a Flatpak's
    ``/app/lib``, ``/usr/local/lib``, a conda or nix prefix) is found this
    way, so that the worker can load the rest of it after it is confined.
    """
    directories = []
    try:
        with open("/proc/self/maps", "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                path = line.rstrip("\n").split(None, 5)[-1] if line.count(" ") >= 5 else ""
                if path.startswith("/") and (".so" in os.path.basename(path)):
                    directories.append(os.path.dirname(path))
    except OSError:
        return []
    try:
        home = os.path.realpath(os.path.expanduser("~")).rstrip(os.sep) + os.sep
    except (OSError, ValueError):
        home = None
    kept = []
    for directory in directories:
        real = os.path.realpath(directory)
        if home and (real + os.sep).startswith(home):
            # under the home directory only inside an interpreter's own tree
            # (a venv or user site) - never a directory that merely got
            # there through LD_LIBRARY_PATH or LD_PRELOAD
            if not any(part in real.split(os.sep) for part in ("site-packages", "dist-packages")):
                if "lib-dynload" not in real.split(os.sep):
                    continue
        kept.append(real)
    return kept


def runtime_read_paths() -> List[str]:
    """What a Python worker must be able to read to keep importing.

    The standard library, the site-packages directories and the
    ``openssl_encrypt`` package - not the interpreter's whole prefix (a
    prefix of ``~/.local`` or ``/`` would expose user files) and not every
    ``sys.path`` entry (a source checkout or ``python -m`` puts the working
    directory there). A path that is ``/``, the home directory or one of
    its ancestors is never added.
    """
    candidates = [os.path.dirname(os.__file__)]
    for name in ("stdlib", "platstdlib", "purelib", "platlib"):
        try:
            candidates.append(sysconfig.get_path(name))
        except (KeyError, OSError):  # pragma: no cover - unusual builds
            pass
    try:
        import site

        candidates.extend(site.getsitepackages())
        user_site = site.getusersitepackages()
        if isinstance(user_site, str):
            candidates.append(user_site)
    except Exception:  # pragma: no cover - interpreter without site
        pass
    package_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    candidates.append(package_dir)
    for entry in sys.path:
        if not entry:
            continue
        try:
            real = os.path.realpath(entry)
        except (OSError, ValueError):
            continue
        if os.path.basename(real) in ("site-packages", "dist-packages", "lib-dynload"):
            candidates.append(real)
    candidates.extend(_SYSTEM_READ_PATHS)
    candidates.extend(_loaded_library_directories())
    return _existing(candidates)


def _add_rule(libc, ruleset_fd: int, path: str, access: int) -> None:
    try:
        fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
    except OSError:
        return  # vanished meanwhile: nothing to allow (never widens access)
    try:
        if not stat.S_ISDIR(os.fstat(fd).st_mode):
            access &= _FS_FILE_RIGHTS
        if not access:
            return
        attr = _PathBeneathAttr(allowed_access=access, parent_fd=fd)
        if _syscall(
            libc,
            _SYS_LANDLOCK_ADD_RULE,
            ruleset_fd,
            _LANDLOCK_RULE_PATH_BENEATH,
            ctypes.byref(attr),
            0,
        ):
            raise OSSandboxError(f"landlock_add_rule failed: {os.strerror(ctypes.get_errno())}")
    finally:
        os.close(fd)


def _no_new_privs(libc) -> None:
    if libc.prctl(
        ctypes.c_int(_PR_SET_NO_NEW_PRIVS),
        ctypes.c_ulong(1),
        ctypes.c_ulong(0),
        ctypes.c_ulong(0),
        ctypes.c_ulong(0),
    ):
        raise OSSandboxError(
            f"prctl(PR_SET_NO_NEW_PRIVS) failed: {os.strerror(ctypes.get_errno())}"
        )


def set_dumpable(dumpable: bool) -> None:
    """Set or clear the dumpable flag of THIS process (gitlab#402). Linux only.

    A process that is not dumpable writes no core file, and its ``/proc``
    entries (memory, environment, descriptors) and ``ptrace`` are closed to
    the other processes of the user - also where Landlock is absent and the
    worker is in no domain. The worker clears the flag first thing and
    ``confine_worker`` clears it again; the filter then refuses setting it.

    The flag belongs to the process image: a program the worker starts
    (a plugin with ``EXECUTE_PROCESSES``) is dumpable again after its
    ``execve``. The guarantee covers the worker process, not such programs.

    Args:
        dumpable: False in the worker; True only to hand a worker back to
            the debugger when the confinement is switched off.

    Raises:
        OSSandboxError: The kernel refused.
    """
    if not sys.platform.startswith("linux"):
        return
    if _libc().prctl(
        ctypes.c_int(_PR_SET_DUMPABLE),
        ctypes.c_ulong(1 if dumpable else 0),
        ctypes.c_ulong(0),
        ctypes.c_ulong(0),
        ctypes.c_ulong(0),
    ):
        raise OSSandboxError(f"prctl(PR_SET_DUMPABLE) failed: {os.strerror(ctypes.get_errno())}")


def thread_count() -> int:
    """Number of threads of this process (0 when it cannot be told)."""
    try:
        return len(os.listdir("/proc/self/task"))
    except OSError:
        return 0


def detach_from_session(keep_fds: Iterable[int] = (), output_fd: Optional[int] = None) -> None:
    """Cut the worker off from the user's terminal, descriptors and agents.

    Called first thing in the worker, before any plugin code is loaded.

    - A new session: the terminal is no controlling terminal any more
      (keystroke injection through TIOCSTI needs one).
    - Standard input reads ``/dev/null``; standard output and error go to
      ``output_fd`` (a pipe the host reads and sanitises) or ``/dev/null`` -
      never to the terminal, where escape sequences could fake output.
    - Every other inherited descriptor is closed except ``keep_fds``.
    - The variables naming the user's agent and display sockets are removed.

    Args:
        keep_fds: Descriptors to keep open (the result channel).
        output_fd: Where standard output and error go, or None.
    """
    try:
        os.setsid()
    except OSError:
        pass  # already a session leader
    if sys.platform.startswith("linux"):
        try:
            # a worker never outlives the host that started it
            _libc().prctl(
                ctypes.c_int(_PR_SET_PDEATHSIG),
                ctypes.c_ulong(9),
                ctypes.c_ulong(0),
                ctypes.c_ulong(0),
                ctypes.c_ulong(0),
            )
        except Exception:  # pragma: no cover - best effort
            pass
    null_fd = os.open(os.devnull, os.O_RDWR)
    try:
        os.dup2(null_fd, 0)
        target = output_fd if output_fd is not None else null_fd
        os.dup2(target, 1)
        os.dup2(target, 2)
    finally:
        if null_fd > 2:
            os.close(null_fd)
    keep = {0, 1, 2} | {int(fd) for fd in keep_fds}
    try:
        open_fds = [int(name) for name in os.listdir("/proc/self/fd") if name.isdigit()]
    except OSError:
        open_fds = None
    if open_fds is None:
        # no /proc: close every range between the descriptors that are kept
        try:
            limit = os.sysconf("SC_OPEN_MAX")
        except (ValueError, OSError):
            limit = 4096
        previous = 2
        for fd in sorted(keep - {0, 1, 2}) + [max(limit, 4096)]:
            if fd > previous + 1:
                os.closerange(previous + 1, fd)
            previous = fd
    else:
        for fd in open_fds:
            if fd not in keep:
                try:
                    os.close(fd)
                except OSError:
                    pass
    for name in _SESSION_ENVIRONMENT:
        os.environ.pop(name, None)


def _syscall_filter(
    arch: dict,
    allow_network: bool,
    own_pid: int,
    allow_all_files: bool = False,
    allow_execute: bool = False,
    truncate_unmediated: bool = False,
):
    """The seccomp program as (code, jt, jf, k) tuples.

    Default allow, with the calls denied that reach outside the worker and
    that Landlock does not mediate. Every block either returns or falls
    through with the system call number still loaded, so the blocks are
    independent of each other.

    Args:
        arch: The entry of ``_SECCOMP_ARCH``.
        allow_network: IPv4 / IPv6 sockets stay possible.
        own_pid: The worker's pid (signals and limits: itself only).
        allow_all_files: The plugin holds the file capability (metadata
            changes by path stay possible).
        allow_execute: The plugin may execute programs (it may fork).
        truncate_unmediated: Landlock does not cover ``truncate`` on this
            kernel (ABI < 3) or is absent.
    """
    deny = _SECCOMP_RET_ERRNO | errno.EPERM
    not_implemented = _SECCOMP_RET_ERRNO | errno.ENOSYS
    allow = _SECCOMP_RET_ALLOW
    pid = own_pid & 0xFFFFFFFF
    program = [
        (_BPF_LD_W_ABS, 0, 0, 4),  # seccomp_data.arch
        (_BPF_JEQ_K, 1, 0, arch["audit"]),
        (_BPF_RET_K, 0, 0, _SECCOMP_RET_KILL_PROCESS),  # a foreign ABI: no call at all
        (_BPF_LD_W_ABS, 0, 0, 0),  # seccomp_data.nr
    ]
    if arch.get("x32_bit"):
        program += [(_BPF_JGE_K, 0, 1, arch["x32_bit"]), (_BPF_RET_K, 0, 0, deny)]
    program += [
        (_BPF_JGT_K, 0, 1, _SECCOMP_HIGHEST_KNOWN_CALL),
        (_BPF_RET_K, 0, 0, not_implemented),
    ]

    def refuse(number, result=deny):
        return [(_BPF_JEQ_K, 0, 1, number), (_BPF_RET_K, 0, 0, result)]

    def unless_argument_is(number, index, accepted):
        """Allow ``number`` only when args[index] is one of ``accepted``."""
        block = [(_BPF_LD_W_ABS, 0, 0, 16 + 8 * index)]
        for position, value in enumerate(accepted):
            last = position == len(accepted) - 1
            # a match jumps to the ALLOW; the last mismatch to the DENY
            block.append(
                (_BPF_JEQ_K, len(accepted) - 1 - position, 1 if last else 0, value & 0xFFFFFFFF)
            )
        block += [(_BPF_RET_K, 0, 0, allow), (_BPF_RET_K, 0, 0, deny)]
        return [(_BPF_JEQ_K, 0, len(block), number)] + block

    def if_argument_is(number, index, refused):
        """Deny ``number`` when args[index] is one of ``refused``."""
        block = [(_BPF_LD_W_ABS, 0, 0, 16 + 8 * index)]
        for position, value in enumerate(refused):
            # a match jumps over the remaining tests and the ALLOW
            block.append((_BPF_JEQ_K, len(refused) - position, 0, value & 0xFFFFFFFF))
        block += [(_BPF_RET_K, 0, 0, allow), (_BPF_RET_K, 0, 0, deny)]
        return [(_BPF_JEQ_K, 0, len(block), number)] + block

    def if_argument_has(number, index, mask, refuse_when_set):
        """Decide ``number`` on a bit mask of args[index]."""
        block = [
            (_BPF_LD_W_ABS, 0, 0, 16 + 8 * index),
            (_BPF_JSET_K, 1, 0, mask) if refuse_when_set else (_BPF_JSET_K, 0, 1, mask),
            (_BPF_RET_K, 0, 0, allow),
            (_BPF_RET_K, 0, 0, deny),
        ]
        return [(_BPF_JEQ_K, 0, len(block), number)] + block

    for number in sorted(arch["denied"].values()):
        program += refuse(number)
    for number in sorted(arch["self_only"].values()):
        program += unless_argument_is(number, 0, [pid])
    for number in sorted(arch["self_or_zero"].values()):
        program += unless_argument_is(number, 0, [0, pid])
    # The worker is not dumpable (no core file, closed to the user's other
    # processes) and dies with the host: the plugin does not get to switch
    # either back, and it does not become the reaper of orphaned processes.
    # Arming the parent-death signal with SIGKILL - what the worker has
    # already - stays possible for the programs an execute-capable plugin
    # starts.
    prctl_block = [
        (_BPF_LD_W_ABS, 0, 0, 16),  # the option
        (_BPF_JEQ_K, 5, 0, _PR_SET_DUMPABLE),
        (_BPF_JEQ_K, 4, 0, _PR_SET_CHILD_SUBREAPER),
        (_BPF_JEQ_K, 0, 2, _PR_SET_PDEATHSIG),
        (_BPF_LD_W_ABS, 0, 0, 24),  # the signal
        (_BPF_JEQ_K, 0, 1, _SIGKILL),
        (_BPF_RET_K, 0, 0, allow),
        (_BPF_RET_K, 0, 0, deny),
    ]
    program += [(_BPF_JEQ_K, 0, len(prctl_block), arch["prctl"])] + prctl_block
    # signal delivery set up on a descriptor (to any process of the user)
    program += if_argument_is(
        arch["fcntl"], 1, [_F_SETOWN, _F_SETOWN_EX, _F_SETLEASE, _F_SETPIPE_SZ]
    )
    if allow_all_files:
        program += if_argument_is(
            arch["ioctl"], 1, [_FIOSETOWN, _SIOCSPGRP, *_IOCTLS_REFUSED_FOR_EVERY_PLUGIN]
        )
    else:
        if allow_execute:
            # ... and the inode flags / attributes of a file it merely opened
            # (the programs it starts make requests of their own: no list of
            # the permitted ones here)
            program += if_argument_is(
                arch["ioctl"],
                1,
                [
                    _FIOSETOWN,
                    _SIOCSPGRP,
                    _FS_IOC_SETFLAGS,
                    _FS_IOC_FSSETXATTR,
                    *_IOCTLS_REFUSED_FOR_EVERY_PLUGIN,
                ],
            )
        else:
            # gitlab#405: what the runtime needs, nothing else
            program += unless_argument_is(
                arch["ioctl"],
                1,
                [
                    *_IOCTLS_OF_THE_RUNTIME,
                    *(_IOCTLS_OF_THE_RESOLVER if allow_network else ()),
                ],
            )
        for number in sorted(arch["metadata"].values()):
            program += refuse(number)
        if truncate_unmediated:
            program += refuse(arch["truncate"])
    if allow_execute:
        # may fork and exec, but not into new namespaces and not as a child
        # of the host
        program += if_argument_has(arch["clone"], 0, _CLONE_NEW_NAMESPACES | _CLONE_PARENT, True)
    else:
        # no program at all: Landlock does not see a program held in memory
        # (memfd), and may be absent
        for number in sorted(arch["exec"].values()):
            program += refuse(number)
        for number in sorted(arch["fork"].values()):
            program += refuse(number)
        # threads only: a process left behind would outlive the run
        program += if_argument_has(arch["clone"], 0, _CLONE_THREAD, False)
    # clone3 takes its flags in memory, where a filter cannot look: "not
    # implemented" makes the C library fall back to clone
    program += refuse(arch["clone3"], not_implemented)
    if allow_network:
        program += unless_argument_is(arch["socket"], 0, [_AF_INET, _AF_INET6])
    else:
        program += refuse(arch["socket"])
    program.append((_BPF_RET_K, 0, 0, allow))
    return program


def apply_syscall_filter(
    allow_network: bool,
    allow_all_files: bool = False,
    allow_execute: bool = False,
    truncate_unmediated: bool = True,
) -> bool:
    """Install the seccomp filter on every thread of this process.

    Args:
        allow_network: The plugin holds the network capability (IPv4 / IPv6
            sockets stay possible; nothing else, in particular no unix
            sockets).
        allow_all_files: The plugin holds the file capability.
        allow_execute: The plugin may execute programs.
        truncate_unmediated: ``truncate`` by path is not covered by Landlock
            here and is refused by the filter instead.

    Returns:
        bool: True when installed, False when this system has no filter here.

    Raises:
        OSSandboxError: The kernel refused the filter.
    """
    if not seccomp_supported():
        return False
    arch = _SECCOMP_ARCH[_machine()]
    program = _syscall_filter(
        arch, allow_network, os.getpid(), allow_all_files, allow_execute, truncate_unmediated
    )
    filters = (_SockFilter * len(program))(*[_SockFilter(*insn) for insn in program])
    prog = _SockFprog(len=len(program), filter=filters)
    libc = _libc()
    _no_new_privs(libc)
    if _syscall(
        libc,
        arch["seccomp"],
        _SECCOMP_SET_MODE_FILTER,
        _SECCOMP_FILTER_FLAG_TSYNC,
        ctypes.byref(prog),
    ):
        raise OSSandboxError(f"seccomp filter refused: {os.strerror(ctypes.get_errno())}")
    return True


def confine_worker(
    *,
    allow_all_files: bool,
    allow_network: bool,
    allow_execute: bool,
    read_paths: Iterable[str] = (),
    write_paths: Iterable[str] = (),
    requested_mode: Optional[str] = None,
    confirm_current_process: bool = False,
) -> dict:
    """Confine the CURRENT process for good. Call in the spawned worker only.

    Args:
        allow_all_files: The plugin holds the file capability: file access
            is not restricted (execution still is, see ``allow_execute``).
        allow_network: The plugin holds the network capability.
        allow_execute: The plugin may execute programs.
        read_paths: Extra directories/files readable besides the runtime.
        write_paths: Directories/files readable and writable.
        requested_mode: The mode the host read from the environment
            (``auto`` / ``require`` / ``off``); read here when None.
        confirm_current_process: Must be True. What this function does to
            the calling process cannot be undone; the flag keeps a call
            from a host process (a tool, a test with mocks) from being an
            accident.

    Returns:
        dict: ``applied`` (bool, Landlock), ``syscall_filter`` (bool),
        ``abi`` and ``reason`` when Landlock was not applied.

    Raises:
        OSSandboxError: The confinement is required and unavailable, the
            process has more than one thread (Landlock would leave the
            others unconfined), or a step failed half-way.
    """
    if confirm_current_process is not True:
        raise OSSandboxError(
            "confine_worker restricts the calling process for good; pass "
            "confirm_current_process=True in the worker process"
        )
    requested = requested_mode if requested_mode is not None else mode()
    if requested not in MODES:
        raise OSSandboxError(f"unknown confinement mode {requested!r}")
    if requested == "off":
        return {"applied": False, "syscall_filter": False, "abi": 0, "reason": f"{ENV_MODE}=off"}
    abi = landlock_abi()
    if not abi:
        if requested == "require":
            raise OSSandboxError(
                f"no kernel sandbox (Landlock) on this system and {ENV_MODE}=require is set"
            )
        set_dumpable(False)
        filtered = apply_syscall_filter(allow_network, allow_all_files, allow_execute, True)
        return {
            "applied": False,
            "syscall_filter": filtered,
            "abi": 0,
            "reason": "Landlock is not available",
        }
    if requested == "require" and not seccomp_supported():
        raise OSSandboxError(
            f"no syscall filter for this architecture and {ENV_MODE}=require is set"
        )
    threads = thread_count()
    if threads != 1:
        # landlock_restrict_self confines the calling thread and the threads
        # it creates later - one that exists already would stay free
        raise OSSandboxError(
            f"cannot confine a process with {threads or 'an unknown number of'} threads"
        )

    libc = _libc()
    all_fs = _handled_fs(abi)
    if allow_all_files:
        handled_fs = 0 if allow_execute else _FS_EXECUTE
    else:
        handled_fs = all_fs
    handled_net = (_NET_BIND_TCP | _NET_CONNECT_TCP) if (abi >= 4 and not allow_network) else 0
    scoped = (_SCOPE_ABSTRACT_UNIX_SOCKET | _SCOPE_SIGNAL) if abi >= 6 else 0
    if not (handled_fs or handled_net or scoped):
        # Every worker gets a domain, also one whose capabilities allow all
        # of the above: a process in a Landlock domain cannot ptrace, or read
        # the memory of, a process outside it - the host. Creating block
        # devices needs a privilege anyway; handling it costs nothing.
        handled_fs = _FS_MAKE_BLOCK
    landlocked = True
    if landlocked:
        attr = _RulesetAttr(
            handled_access_fs=handled_fs, handled_access_net=handled_net, scoped=scoped
        )
        size = 8 if abi < 4 else (16 if abi < 6 else 24)
        ruleset_fd = _syscall(libc, _SYS_LANDLOCK_CREATE_RULESET, ctypes.byref(attr), size, 0)
        if ruleset_fd < 0:
            raise OSSandboxError(
                f"landlock_create_ruleset failed: {os.strerror(ctypes.get_errno())}"
            )
        try:
            if not allow_all_files:
                read = _FS_READ & all_fs
                write = (_FS_READ | _FS_WRITE | _FS_TRUNCATE) & all_fs
                for path in runtime_read_paths():
                    _add_rule(libc, ruleset_fd, path, read)
                if allow_network:
                    for path in _existing(_NETWORK_READ_PATHS):
                        _add_rule(libc, ruleset_fd, path, read)
                for path in _existing(read_paths):
                    _add_rule(libc, ruleset_fd, path, read)
                for path in _existing(write_paths):
                    _add_rule(libc, ruleset_fd, path, write)
                for path in _existing(_SYSTEM_WRITE_FILES):
                    _add_rule(libc, ruleset_fd, path, _FS_WRITE_FILE | _FS_READ_FILE)
                if allow_execute:
                    for path in _existing(_SYSTEM_EXECUTE_PATHS):
                        _add_rule(libc, ruleset_fd, path, (_FS_EXECUTE | _FS_READ) & all_fs)
            _no_new_privs(libc)
            if _syscall(libc, _SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0):
                raise OSSandboxError(
                    f"landlock_restrict_self failed: {os.strerror(ctypes.get_errno())}"
                )
        finally:
            os.close(ruleset_fd)
    set_dumpable(False)
    filtered = apply_syscall_filter(allow_network, allow_all_files, allow_execute, abi < 3)
    return {
        "applied": landlocked,
        "syscall_filter": filtered,
        "abi": abi,
        "reason": "" if landlocked else "the plugin's capabilities allow all file access",
    }


def is_denied(error: BaseException) -> bool:
    """True for the errors the kernel raises for a confined operation."""
    return isinstance(error, OSError) and error.errno in (errno.EACCES, errno.EPERM)


_warned: Optional[bool] = None


def warn_once_if_unavailable() -> None:
    """Host side: say once per process, on stderr, that processor plugins run unconfined."""
    global _warned
    if _warned:
        return
    _warned = True
    try:
        requested = mode()
    except OSSandboxError:
        return  # the caller refuses to run the plugin and says why
    message = None
    if requested == "off":
        message = f"{ENV_MODE}=off: plugin worker processes run without kernel-level confinement"
    elif not landlock_abi():
        message = (
            "No kernel sandbox (Landlock) on this system: plugin worker processes are "
            "restricted by in-interpreter guards only, which plugin code can bypass. "
            "Only enroll plugins you trust."
        )
    elif not seccomp_supported():
        message = (
            "No syscall filter for this architecture: a plugin worker process is confined "
            "to its files (Landlock) but can still reach the unix sockets of your session "
            "(D-Bus, ssh-agent, gpg-agent). Only enroll plugins you trust."
        )
    if message:
        logger.warning(message)
        try:
            sys.stderr.write(f"WARNING: {message}\n")
        except Exception:  # pragma: no cover - stderr closed
            pass
