"""One-shot Linux launcher. Run in a separate process, never preexec_fn in threads."""
import ctypes
import ctypes.util
import errno
import os
import resource
import sys


def main():
    binary, sample = sys.argv[1:]
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (3, 3))
    resource.setrlimit(resource.RLIMIT_AS, (256 * 1024**2,) * 2)
    resource.setrlimit(resource.RLIMIT_FSIZE, (4 * 1024**2,) * 2)
    resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
    # Linux-only, fail closed if process hardening cannot be installed.
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
        raise OSError(ctypes.get_errno(), 'no_new_privs')
    seccomp = ctypes.CDLL(ctypes.util.find_library('seccomp') or 'libseccomp.so.2')
    seccomp.seccomp_init.argtypes = [ctypes.c_uint32]
    seccomp.seccomp_init.restype = ctypes.c_void_p
    seccomp.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    seccomp.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    seccomp.seccomp_load.argtypes = [ctypes.c_void_p]
    seccomp.seccomp_release.argtypes = [ctypes.c_void_p]
    ctx = seccomp.seccomp_init(0x7fff0000)  # SCMP_ACT_ALLOW
    if not ctx:
        raise RuntimeError('seccomp_init failed')
    try:
        for name in ('socket', 'socketpair', 'connect', 'bind', 'listen', 'accept',
                     'accept4', 'ptrace', 'process_vm_readv', 'process_vm_writev',
                     'fork', 'vfork', 'clone', 'clone3', 'unshare', 'setns', 'mount',
                     'bpf', 'keyctl', 'io_uring_setup'):
            number = seccomp.seccomp_syscall_resolve_name(name.encode())
            if number >= 0 and seccomp.seccomp_rule_add(ctx, 0x50000 | errno.EPERM, number, 0) != 0:
                raise RuntimeError('seccomp_rule_add failed')
        if seccomp.seccomp_load(ctx) != 0:
            raise RuntimeError('seccomp_load failed')
    finally:
        seccomp.seccomp_release(ctx)
    os.execve(binary, [binary, sample, '-json'], {'LANG': 'C.UTF-8', 'PATH': '/usr/bin:/bin'})


if __name__ == '__main__':
    main()
