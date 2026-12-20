"""Fixed post-fork transition to a login-user process in a protected root."""


def confined_child(root, identity, account, argv, environment, terminal, proof, gate):
    # The root supervisor calls this only after checking the sealed root and
    # original machine owner. No project imports occur in this root process.
    import fcntl
    import json
    import os
    import resource
    import termios

    if os.getuid() != 0 or os.geteuid() != 0 or account['uid'] <= 0 or account['gid'] < 0:
        raise ValueError('isolated child requires an administrator and a nonroot account')
    maximum = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
    if maximum == resource.RLIM_INFINITY or not 5 <= maximum <= 1024 * 1024:
        raise ValueError('isolated child descriptor limit exceeds its native bound')
    if proof == gate or min(proof, gate) < 3 or max(terminal, proof, gate) >= maximum:
        raise ValueError('isolated child control descriptors are invalid')
    def progress(stage):
        packet = (json.dumps({'schema': 1, 'stage': stage}) + '\n').encode()
        if os.write(proof, packet) != len(packet):
            raise ValueError('isolated child could not publish its transition phase')
    progress('session')
    os.setsid()
    fcntl.ioctl(terminal, termios.TIOCSCTTY, 0)
    for descriptor in (0, 1, 2):
        os.dup2(terminal, descriptor, inheritable=True)
    os.tcsetpgrp(0, os.getpgrp())
    progress('descriptors')
    # Retain only the two anonymous control pipes until the parent admits exec.
    # Each other inherited descriptor, including the root journal lock, closes.
    beginning = 3
    for descriptor in sorted((proof, gate)):
        os.closerange(beginning, descriptor)
        os.set_inheritable(descriptor, False)
        beginning = descriptor + 1
    os.closerange(beginning, maximum)
    progress('root')
    os.chdir(root)
    os.chroot('.')
    os.chdir('/work')
    observed = os.stat('/')
    if (observed.st_dev, observed.st_ino) != (identity['device'], identity['inode']):
        raise ValueError('isolated child root differs from its sealed identity')
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    progress('identity')
    os.setgroups([])
    os.setgid(account['gid'])
    os.setuid(account['uid'])
    # DragonFly retains the effective primary GID in getgroups(), even after
    # setgroups([]). That primary GID grants no supplementary membership.
    groups = os.getgroups()
    if ((os.getuid(), os.geteuid(), os.getgid(), os.getegid()) != (
            account['uid'], account['uid'], account['gid'], account['gid']) or groups not in ([], [account['gid']])):
        raise ValueError('isolated child did not remove its administrator identity')
    for name, expected in (('getresuid', account['uid']), ('getresgid', account['gid'])):
        function = getattr(os, name, None)
        if function is not None and function() != (expected, expected, expected):
            raise ValueError('isolated child retained a saved administrator identity')
    try:
        os.setuid(0)
    except PermissionError:
        pass
    else:
        raise ValueError('isolated child can regain administrator identity')
    progress('terminal')
    if not all(os.isatty(descriptor) for descriptor in (0, 1, 2)) or os.tcgetpgrp(0) != os.getpgrp():
        raise ValueError('isolated child has no private controlling terminal')
    progress('cwd')
    result = {'schema': 1, 'pid': os.getpid(), 'uid': os.getuid(), 'gid': os.getgid(), 'groups': groups,
              'supplementary_groups': [],
              'root': {'device': observed.st_dev, 'inode': observed.st_ino}, 'cwd': os.getcwd(),
              'terminal': True, 'administrator_removed': True, 'exec_descriptors': [0, 1, 2]}
    packet = (json.dumps(result, sort_keys=True) + '\n').encode()
    if len(packet) > 4096 or os.write(proof, packet) != len(packet):
        raise ValueError('isolated child could not publish its pre-execution identity')
    os.close(proof)
    admitted = os.read(gate, 2)
    os.close(gate)
    if admitted != b'X':
        raise ValueError('isolated child execution was not admitted by its original supervisor')
    os.execve(argv[0], argv, environment)
