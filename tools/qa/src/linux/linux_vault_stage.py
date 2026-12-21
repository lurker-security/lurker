"""Identify the private container held by the installed Linux workflow."""

from lurker_lab.common.mount_paths import open_mount_directory
from .linux_loop_identity import observe_linux_loop, storage_source_record


def vault_stage(image, uid, *, descriptor=None, pid=None, stage=None):
    """Resolve the pinned file. Require one private directory and one link."""
    import os
    from pathlib import Path
    import re

    image = Path(image)
    if descriptor is not None:
        if (type(pid) is not int or pid <= 0 or not isinstance(descriptor, str)
                or not re.fullmatch(rf'/proc/{pid}/fd/[1-9][0-9]{{0,6}}', descriptor)):
            raise ValueError('Format must use an open file in the original workflow.')
        target = os.readlink(descriptor)
        if stage is not None and stage != target:
            raise ValueError('The format descriptor changed its target.')
        stage = target
    if stage is None:
        parent = open_mount_directory(str(image.parent))
        try:
            names = os.listdir(parent)
        finally:
            os.close(parent)
        matches = [name for name in names if re.fullmatch(r'\.lurker-vault-[A-Za-z0-9]{6}', name)]
        if len(matches) != 1:
            raise ValueError('The workflow must have one private vault directory.')
        stage = str(image.parent / matches[0] / 'container')
    path = Path(stage)
    if (str(path) != stage or path.name != 'container' or path.parent.parent != image.parent
            or not re.fullmatch(r'\.lurker-vault-[A-Za-z0-9]{6}', path.parent.name)):
        raise ValueError('The staged vault is outside its private source directory.')

    directory = open_mount_directory(str(path.parent))
    try:
        private = os.fstat(directory)
        if private.st_uid != uid or private.st_mode != 0o40700:
            raise ValueError('The vault directory has a different owner or mode.')
        def identity(info):
            return storage_source_record(info), info.st_mtime_ns, info.st_ctime_ns
        before = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
        source = storage_source_record(before)
        if (source['mode'] != 0o100600 or source['uid'] != uid or source['links'] != 1
                or source['bytes'] != 536870912):
            raise ValueError('The staged vault must be one private 512 MiB file.')
        if descriptor is not None and (identity(os.stat(descriptor)) != identity(before)
                                       or os.readlink(descriptor) != stage):
            raise ValueError('The descriptor does not hold the original file.')
        if (identity(os.stat(path.name, dir_fd=directory, follow_symlinks=False)) != identity(before)
                or not os.path.samestat(private, os.lstat(path.parent))):
            raise ValueError('The staged vault changed during inspection.')
        return stage, source
    finally:
        os.close(directory)


def vault_target(arguments, process, stage, source, phase, owner, *, prompt=None,
                 allow_confirmed_reboot=False, helper=False):
    """Check the file descriptor for format and its kernel loop for initial open."""
    import os
    from pathlib import Path
    import re

    image = Path(stage).parent.parent / 'image'
    uid = 0 if helper else owner['uid']
    if phase == 'initialize':
        if len(arguments) < 3:
            raise ValueError('Missing initial loop device.')
        target = os.fsdecode(arguments[-2])
        if not re.fullmatch(r'/dev/loop(?:0|[1-9][0-9]{0,6})', target):
            raise ValueError('Initialization requires a whole loop device.')
        descriptor = None
    else:
        index = arguments.index(b'luksFormat')
        if index + 1 >= len(arguments):
            raise ValueError('Missing format descriptor.')
        target = descriptor = os.fsdecode(arguments[index + 1])
    if prompt is not None and prompt not in (target, stage):
        raise ValueError('The prompt and native command have different targets.')
    _, actual = vault_stage(image, uid, descriptor=descriptor, pid=process['pid'], stage=stage)
    if actual != source:
        raise ValueError('The original private file changed.')
    if phase == 'initialize':
        request = dict(schema=1, lock=owner, image=stage, loop=target, expected_image=source)
        observed = observe_linux_loop(request, allow_confirmed_reboot=allow_confirmed_reboot,
                                      helper_stage=helper)
        if observed['readonly'] or not observed['autoclear']:
            raise ValueError('The initialization loop has different access or ownership.')
    return target
