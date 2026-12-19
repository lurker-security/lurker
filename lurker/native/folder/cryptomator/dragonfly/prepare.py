"""Build the native jFUSE module using upstream's header-generation procedure."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import zipfile


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def extract(archive, output, platform=False):
    with zipfile.ZipFile(archive) as source:
        for name in source.namelist():
            path = Path(name)
            if path.is_absolute() or '..' in path.parts:
                raise SystemExit('Unsafe jFUSE source archive path')
            if not name.endswith('.java') or (platform and '/extr/' in name):
                continue
            text = source.read(name).decode().replace('\r\n', '\n')
            if platform:
                name = name.replace('/mac/', '/dragonfly/').replace('MacFuseBuilder', 'DragonFlyFuseBuilder').replace('MacErrno', 'DragonFlyErrno')
                text = text.replace('org.cryptomator.jfuse.mac', 'org.cryptomator.jfuse.dragonfly').replace('MacFuseBuilder', 'DragonFlyFuseBuilder').replace('MacErrno', 'DragonFlyErrno')
            target = output / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text)


def build(project, stage, java_home, maven, env, jars, lock):
    adapter = project / 'dragonfly'
    work = project / 'target/dragonfly'
    work.mkdir()
    modules = stage / 'mods'
    release, date = jars.build_settings(project)
    api_jar, nio_jar = jars.bindings(lock)
    provider = jars.provider(lock, 'dragonfly')
    helper = jars.helper_jar(project)
    crypto_names = [jars.jar(lock, name) for name in ('cryptofs', 'cryptolib', 'siv-mode')]
    crypto = {n: digest(modules / n) for n in crypto_names}
    commands = []

    def run(argv, cwd=None):
        commands.append(list(map(str, argv)))
        subprocess.run(commands[-1], cwd=cwd, env=env, check=True)

    inputs = json.loads((adapter / 'sources.json').read_bytes())
    artifacts = {}
    for name, entry in inputs.items():
        artifact, expected = entry['artifact'], entry['sha256']
        artifacts[artifact.split(':')[1]] = work / name
        run([maven, '-B', '-q', '-f', project / 'pom.xml',
             'dependency:copy',
             '-Dartifact=' + artifact, '-DoutputDirectory=' + str(work)])
        if digest(work / name) != expected:
            raise SystemExit('DragonFly source checksum mismatch: ' + name)

    api, platform, nio = (work / n for n in ['api-source', 'platform-source', 'nio-source'])
    extract(artifacts['jfuse-api'], api)
    extract(artifacts['jfuse-mac'], platform, platform=True)
    extract(artifacts['fuse-nio-adapter'], nio)
    info = api / 'module-info.java'
    info.write_text(info.read_text().replace('org.cryptomator.jfuse.mac,', 'org.cryptomator.jfuse.mac, org.cryptomator.jfuse.dragonfly,'))
    os_enum = api / 'org/cryptomator/jfuse/api/platforms/OperatingSystem.java'
    text = os_enum.read_text().replace('\tUNKNOWN;', '\tDRAGONFLY,\n\tUNKNOWN;')
    text = text.replace('if (OS_NAME.contains("linux")) {',
                        'if (OS_NAME.equals("dragonfly") || OS_NAME.equals("dragonflybsd")) {\n'
                        '\t\t\treturn DRAGONFLY;\n\t\t} else if (OS_NAME.contains("linux")) {')
    os_enum.write_text(text)
    for patch in ['native-layout.patch', 'loop-completion.patch']:
        run(['patch', '--batch', '--forward', '--fuzz=0', '-p1', '-i', adapter / patch], cwd=platform)
    info = platform / 'module-info.java'
    info.write_text(info.read_text().replace('\tprovides FuseBuilder',
                    '\texports org.cryptomator.jfuse.dragonfly to org.cryptomator.frontend.fuse;\n\n\tprovides FuseBuilder'))
    for name in ['DragonFlyNative.java', 'DragonFlyMountControl.java']:
        shutil.copy2(adapter / name, platform / 'org/cryptomator/jfuse/dragonfly' / name)

    jextract = shutil.which('jextract', path=env['PATH'])
    if not jextract:
        raise SystemExit('Native DragonFly jextract is a build prerequisite')
    generated = platform / 'org/cryptomator/jfuse/dragonfly/extr'
    specifications = [
        ('fuse', '/usr/local/include/fuse/fuse.h',
         {'function': ['fuse_parse_cmdline', 'fuse_mount', 'fuse_new', 'fuse_loop', 'fuse_loop_mt', 'fuse_exit', 'fuse_unmount', 'fuse_destroy'],
          'typedef': ['fuse_fill_dir_t'],
          'struct': ['fuse_operations', 'fuse_file_info', 'stat', 'statvfs', 'timespec', 'uuid', 'fuse_conn_info', 'fuse_args']}),
        ('errno', '/usr/include/errno.h',
         {'constant': ['ENOENT', 'ENOSYS', 'ENOMEM', 'EACCES', 'EIO', 'EROFS', 'EBADF', 'EEXIST', 'ENOTDIR', 'EISDIR', 'ENOTEMPTY', 'ENOTSUP', 'EINVAL', 'ERANGE', 'ENOLCK', 'ENAMETOOLONG', 'ENOATTR', 'E2BIG']}),
        ('stat', '/usr/include/sys/stat.h', {'constant': ['UTIME_NOW', 'UTIME_OMIT']}),
        ('fcntl', '/usr/include/fcntl.h', {'constant': ['O_RDONLY', 'O_WRONLY', 'O_RDWR', 'O_APPEND', 'O_CREAT', 'O_TRUNC', 'O_EXCL', 'O_SYNC']}),
    ]
    for package, header, selections in specifications:
        argv = [jextract, '-I', '/usr/include', '-D_FILE_OFFSET_BITS=64', '-DFUSE_USE_VERSION=29',
                '--output', str(platform), '--target-package', 'org.cryptomator.jfuse.dragonfly.extr.' + package,
                '--header-class-name', package + '_h']
        for kind, names in selections.items():
            for name in names:
                argv.extend(['--include-' + kind, name])
        run([*argv, header])

    info = nio / 'module-info.java'
    text = info.read_text().replace('requires org.cryptomator.jfuse;',
            'requires org.cryptomator.jfuse;\n\trequires org.cryptomator.jfuse.dragonfly;\n\trequires org.cryptomator.cryptofs;')
    info.write_text(text.replace('provides MountService with ',
            'provides MountService with org.cryptomator.frontend.fuse.mount.DragonFlyFuseMountProvider, '))
    for name in ['DragonFlyFuseMountProvider.java', 'DragonFlyDeferredAdapter.java', 'DragonFlyDirectorySync.java']:
        shutil.copy2(adapter / name, nio / 'org/cryptomator/frontend/fuse/mount' / name)

    def compile_module(source, name):
        classes = work / (name + '-classes')
        classes.mkdir()
        listing = work / (name + '-sources.txt')
        listing.write_text('\n'.join(str(f) for f in sorted(source.rglob('*.java'))) + '\n')
        run([java_home / 'bin/javac', '--release', release, '-proc:none', '--module-path',
             str(modules) + ':' + str(artifacts['annotations']), '-d', classes, '@' + str(listing)])
        run([java_home / 'bin/jar', '--create', '--date=' + date, '--file', modules / name, '-C', classes, '.'])

    compile_module(api, api_jar)
    compile_module(platform, provider)
    compile_module(nio, nio_jar)
    classes = work / 'entry-classes'
    classes.mkdir()
    run([java_home / 'bin/javac', '--release', release, '--module-path', modules,
         '--patch-module', 'org.lurker.cryptomator=' + str(adapter), '-d', classes, adapter / 'DragonFlyMain.java'])
    run([java_home / 'bin/jar', '--update', '--date=' + date, '--file', modules / helper, '-C', classes, '.'])
    if crypto != {n: digest(modules / n) for n in crypto_names}:
        raise SystemExit('DragonFly integration changed a locked crypto library')
    return {'sources': inputs,
            'commands': commands, 'jextract': subprocess.check_output([jextract, '--version'], env=env, stderr=subprocess.STDOUT, text=True).strip(),
            'headers': {h: digest(h) for _, h, _ in specifications},
            'generated': {str(f.relative_to(platform)): digest(f) for f in sorted(generated.rglob('*.java'))},
            'crypto_unchanged': crypto,
            'jars': {n: digest(modules / n) for n in (api_jar, provider, nio_jar, helper)}}
