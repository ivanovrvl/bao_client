"""Stores secrets in the Linux kernel keyring (add_key/keyctl) via ctypes.

The secret is stored as a "user" key in the process session keyring (@s).
For an SSH login it is created by pam_keyinit, and with the `revoke` option it is
destroyed when the session closes, so the secret lives exactly as long as the SSH session.

Key permissions are minimal: possessor read+search only. The possessor is the process
that owns the session keyring, i.e. descendants of this particular SSH session. Other
processes of the same user (other SSH sessions, cron, systemd --user) can neither
read, find, nor even view the key description (no user/group/other permissions
and no possessor view/write/link/setattr). The key is immutable: to replace it,
the old key is invalidated and a new one is created.

If there is no separate session keyring (pam_keyinit is not configured), the kernel
substitutes the shared user-session keyring (@us), which all of the user's sessions
share and which survives logout. In that case storing is refused.
To create a keyring manually: `keyctl new_session` (a shell with a new session
keyring). To create one automatically at every login, add to /etc/pam.d/sshd:
    session    optional     pam_keyinit.so force revoke
"""
import ctypes
import os
import platform

# system call numbers (add_key, keyctl) per architecture
_SYSCALLS = {
    "x86_64": (248, 250),
    "amd64": (248, 250),
    "aarch64": (217, 219),
    "arm64": (217, 219),
    "riscv64": (217, 219),
    "i386": (286, 288),
    "i686": (286, 288),
    "armv7l": (309, 311),
    "armv6l": (309, 311),
}

KEY_SPEC_SESSION_KEYRING = -3
KEY_SPEC_USER_SESSION_KEYRING = -5

KEYCTL_GET_KEYRING_ID = 0
KEYCTL_SETPERM = 5
KEYCTL_UNLINK = 9
KEYCTL_SEARCH = 10
KEYCTL_READ = 11
KEYCTL_SET_TIMEOUT = 15
KEYCTL_INVALIDATE = 21

KEY_POS_READ = 0x02000000
KEY_POS_SEARCH = 0x08000000
# possessor only: read data and search (needed for KEYCTL_SEARCH and KEYCTL_INVALIDATE)
KEY_PERM = KEY_POS_READ | KEY_POS_SEARCH

ENOKEY, EKEYEXPIRED, EKEYREVOKED = 126, 127, 128
_MISSING = (ENOKEY, EKEYEXPIRED, EKEYREVOKED)

KEY_TYPE = b"user"


class KeyringError(Exception):
    pass


_sys = None


def _syscalls():
    global _sys
    if _sys is None:
        if platform.system() != "Linux":
            raise KeyringError("keyctl is only available on Linux")
        nrs = _SYSCALLS.get(platform.machine())
        if nrs is None:
            raise KeyringError(f"Unknown architecture for keyctl: {platform.machine()}")
        libc = ctypes.CDLL(None, use_errno=True)
        libc.syscall.restype = ctypes.c_long
        _sys = (libc.syscall, *nrs)
    return _sys


def _check(res: int) -> int:
    if res == -1:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))
    return res


def _add_key(desc: bytes, payload: bytes, keyring: int) -> int:
    syscall, nr_add_key, _ = _syscalls()
    return _check(syscall(ctypes.c_long(nr_add_key), ctypes.c_char_p(KEY_TYPE), ctypes.c_char_p(desc),
                          ctypes.c_char_p(payload), ctypes.c_size_t(len(payload)), ctypes.c_long(keyring)))


def _keyctl(op: int, *args) -> int:
    syscall, _, nr_keyctl = _syscalls()
    cargs = [a if isinstance(a, (ctypes._SimpleCData, ctypes.Array)) else
             ctypes.c_char_p(a) if isinstance(a, bytes) else ctypes.c_long(a) for a in args]
    return _check(syscall(ctypes.c_long(nr_keyctl), ctypes.c_long(op), *cargs))


def session_keyring() -> int:
    """ID of the separate session keyring; error if there is none (the shared @us is in use)."""
    try:
        ses = _keyctl(KEYCTL_GET_KEYRING_ID, KEY_SPEC_SESSION_KEYRING, 0)
    except OSError as e:
        if e.errno not in _MISSING:
            raise KeyringError(f"keyctl is unavailable: {e}") from e
        ses = None
    try:
        us = _keyctl(KEYCTL_GET_KEYRING_ID, KEY_SPEC_USER_SESSION_KEYRING, 0)
    except OSError:
        us = None
    if ses is None or ses == us:
        raise KeyringError(
            "No session keyring bound to the SSH session (the shared user-session keyring is in use).\n"
            "Create one yourself - start a shell with a new session keyring (keyutils package):\n"
            "    keyctl new_session\n"
            "and repeat the command in that shell. The keyring is destroyed when you exit it.\n"
            "To create the keyring automatically at every login, add to /etc/pam.d/sshd:\n"
            "    session    optional     pam_keyinit.so force revoke")
    return ses


def _find(desc: bytes, keyring: int):
    try:
        return _keyctl(KEYCTL_SEARCH, keyring, KEY_TYPE, desc, 0)
    except OSError as e:
        if e.errno in _MISSING:
            return None
        raise


def _destroy(key_id: int, ring: int):
    try:
        _keyctl(KEYCTL_INVALIDATE, key_id)       # kernel >= 3.5, needs the search permission
    except OSError as e:
        if e.errno not in _MISSING:
            raise
    try:
        _keyctl(KEYCTL_UNLINK, key_id, ring)     # write permission on the keyring, not on the key
    except OSError:
        pass


def store(name: str, secret: str, timeout: int = 0):
    """Stores the secret in the session keyring (replacing the previous one). timeout - lifetime in seconds, 0 - no expiry."""
    ring = session_keyring()
    desc = name.encode()
    old = _find(desc, ring)
    if old is not None:
        _destroy(old, ring)                      # the old key has no write permission - it cannot be updated
    key_id = _add_key(desc, secret.encode(), ring)
    try:
        # timeout needs setattr, so set it before restricting permissions
        if timeout > 0:
            _keyctl(KEYCTL_SET_TIMEOUT, key_id, int(timeout))
        _keyctl(KEYCTL_SETPERM, key_id, KEY_PERM)
    except Exception:
        _destroy(key_id, ring)
        raise


def load(name: str):
    """Secret from the session keyring, or None."""
    try:
        ring = session_keyring()
    except KeyringError:
        return None
    key_id = _find(name.encode(), ring)
    if key_id is None:
        return None
    size = 256
    while True:
        buf = ctypes.create_string_buffer(size)
        try:
            n = _keyctl(KEYCTL_READ, key_id, buf, size)
        except OSError as e:
            if e.errno in _MISSING:
                return None
            raise
        if n <= size:
            value = buf.raw[:n].decode()
            ctypes.memset(buf, 0, size)
            return value
        ctypes.memset(buf, 0, size)
        size = n


def remove(name: str) -> bool:
    """Destroys the secret. True if it existed."""
    try:
        ring = session_keyring()
    except KeyringError:
        return False
    key_id = _find(name.encode(), ring)
    if key_id is None:
        return False
    _destroy(key_id, ring)
    return True
