"""Bind native Mac packaging inputs without importing product build modules."""

from pathlib import Path, PurePosixPath

from lurker_build.common.dependencies import inputs
from lurker_build.common.recipes import folders
from lurker_build.common.recipes.veracrypt import macos_sources
from lurker_build.common.recipes.desktop_assets import EXPORTS, MANIFEST, MASTER
from lurker_build.common.records import sha256_file
from lurker_build.common.records import load_json
from lurker_build.common.formats.mach_o import inspect_macho
from lurker_build.common.formats.macos_app import MACHO_MAGIC, resolve_member, tree_files
from lurker_build.common.validation import digest, evidence_path


ASSETS = ('LICENSE', MASTER, MANIFEST, *EXPORTS.values(),
          'assets/macos/dmg-background.tiff', 'lurker/native/macos/cryptomator-launcher.c')


def metadata(root, name):
    path = Path(root) / evidence_path(name)
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= 16 * 1024**2:
        raise ValueError('native build metadata is absent, linked or oversized')
    return load_json(path.read_bytes())


def verify_hashes(inventory, declared, *, resolve_links=False):
    if not isinstance(declared, dict) or not declared:
        raise ValueError('backend build lacks its digest inventory')
    for name, sha in declared.items():
        evidence_path(name)
        actual = resolve_member(name, inventory) if resolve_links else name
        if inventory.get(actual, {}).get('sha256') != digest(sha):
            raise ValueError('backend input differs from its build provenance')


def verify_veracrypt(source, root, architecture, inventory):
    manifest = metadata(root, 'provenance.json')
    release = inputs('veracrypt', source)
    patches = {name: sha256_file(Path(source) / 'lurker' / evidence_path(name))
               for name in release['patch_series']['Darwin']}
    if (manifest.get('veracrypt_revision') != release['veracrypt']['revision']
            or manifest.get('source_archives') != macos_sources(release)
            or any(release['patches'][name] != value for name, value in patches.items())
            or manifest.get('patches') != patches or manifest.get('architecture') != architecture
            or manifest.get('fuse_runtime', {}).get('implementation') != 'macfuse'
            or manifest.get('fuse_runtime', {}).get('library') != '/usr/local/lib/libfuse.2.dylib'
            or manifest.get('external_libraries') != ['/usr/local/lib/libfuse.2.dylib']):
        raise ValueError('VeraCrypt build differs from the frozen native source or transport')
    artifacts = manifest.get('artifacts', {})
    if 'lurker-veracrypt' not in artifacts:
        raise ValueError('VeraCrypt build does not bind its engine')
    verify_hashes(inventory, artifacts)
    if not {'licenses/VeraCrypt-LICENSE.txt', 'licenses/wxWidgets-LICENSE.txt'}.issubset(inventory):
        raise ValueError('VeraCrypt build lacks required notices')
    if set(inventory) != set(artifacts) | {'provenance.json'} | {name for name in inventory if name.startswith('licenses/')}:
        raise ValueError('VeraCrypt build has unmanifested inputs')
    return manifest


def verify_folder(source, root, backend, architecture, inventory):
    manifest = metadata(root, backend + '.json')
    release = inputs('folders', source)
    folders.verify_source(release, backend, 'Darwin', manifest, lambda name: (source / name).read_bytes())
    if backend == 'gocryptfs' and manifest.get('external_libraries') != []:
        raise ValueError('gocryptfs lacks its native FSKit transport')
    target = manifest.get('target')
    targets = ({'GOOS': 'darwin', 'GOARCH': {'arm64': 'arm64', 'x86_64': 'amd64'}[architecture]}, {'os': 'Darwin', 'machine': architecture})
    if target not in targets or manifest.get('mount') != release['macos_mount']:
        raise ValueError('folder backend differs from its frozen native source, target or transport')
    private = manifest.get('private_libraries', {})
    if any(not name.startswith(backend + '-libs/') or PurePosixPath(name).suffix != '.dylib' for name in private):
        raise ValueError('folder backend has unrelated private libraries')
    verify_hashes(inventory, {backend: manifest['sha256'], **private})
    notices = {name.removeprefix('licenses/' + backend + '/'): record for name, record in inventory.items() if name.startswith('licenses/' + backend + '/')}
    verify_hashes(notices, manifest.get('license_files'))
    if set(notices) != set(manifest['license_files']):
        raise ValueError('folder backend has unmanifested notices')
    if any(PurePosixPath(name).name == 'libomp.dylib' for name in private) and 'native/llvm-openmp/LICENSE.TXT' not in notices:
        raise ValueError('folder backend lacks its LLVM OpenMP notice')
    if backend == 'cryfs' and (manifest.get('fuse_runtime', {}).get('implementation') != 'fuse-t'
            or manifest.get('fuse_runtime', {}).get('library') != '/usr/local/lib/libfuse-t.dylib'
            or manifest.get('external_libraries') != ['/usr/local/lib/libfuse-t.dylib']):
        raise ValueError('CryFS lacks its native external FUSE-T library')
    return manifest


def verify_cryptomator(source, root, architecture, inventory):
    manifest = metadata(root, 'manifest.json')
    mount = inputs('folders', source)['macos_mount']
    source = Path(source) / 'lurker/native/folder/cryptomator'
    if (manifest.get('os') != 'Darwin' or manifest.get('architecture') != architecture
            or manifest.get('sources') != metadata(source, 'dependencies.lock.json')
            or manifest.get('mount') != {'provider': 'org.cryptomator.frontend.fuse.mount.FuseTMountProvider', **mount}
            or manifest.get('fenced_mountpoint_protocol') != 1):
        raise ValueError('Cryptomator differs from its reviewed native sources or FSKit profile')
    verify_hashes(inventory, manifest.get('files'), resolve_links=True)
    if set(manifest['files']) != {name for name, record in inventory.items() if 'directory' not in record} - {'manifest.json'}:
        raise ValueError('Cryptomator build omits payload files from its manifest')
    for name in ('pom.xml', 'src/main/java/module-info.java', 'src/main/java/org/lurker/cryptomator/Main.java'):
        if manifest['files'].get('source/' + name) != sha256_file(source / name):
            raise ValueError('Cryptomator helper source differs from the frozen source')
    if (not {'runtime/bin/java', 'lurker-cryptomator'}.issubset(inventory)
            or not any(name.startswith('licenses/') and 'sha256' in record and record.get('bytes', 0) > 0
                       for name, record in inventory.items())):
        raise ValueError('Cryptomator build lacks its runtime, helper or notices')
    return manifest


def input_record(path, observed, architecture, executable=False):
    if 'symlink' in observed or observed == {'directory': True}:
        return dict(observed)
    # Bind the destination mode before signing, independent of the checkout umask.
    mode = observed['mode'] if observed['mode'] & 0o111 else 0o644
    with Path(path).open('rb') as stream:
        magic = stream.read(4)
    if magic in MACHO_MAGIC:
        return {'native': inspect_macho(path, architecture), 'mode': 0o755 if executable else mode}
    if executable:
        raise ValueError('native backend or product is not a Mach-O executable')
    return dict(observed, mode=mode)


def snapshot_inputs(source, target, references, architecture, commit, assets):
    """Map verified pre-package inputs to their specified app destinations."""
    source, target, references = Path(source), Path(target), Path(references)
    digest(commit, git=True)
    if set(assets) != set(ASSETS) or architecture not in {'arm64', 'x86_64'}:
        raise ValueError('Mac build requires the complete frozen integration inputs')
    for name, sha in assets.items():
        if sha256_file(source / name) != digest(sha):
            raise ValueError('Mac integration input differs from the frozen source')
    expected, provenance = {}, {}

    def add(name, path, observed, native=False):
        evidence_path(name)
        if name in expected:
            raise ValueError('private app input paths collide')
        expected[name] = input_record(path, observed, architecture, executable=native)

    reference_files = tree_files(references)
    for product in ('lurker', 'lurker-helper', 'lurker-desktop'):
        add('Contents/MacOS/' + product, references / product, reference_files[product], True)
    add('Contents/Helpers/lurker-cryptomator', references / 'lurker-cryptomator', reference_files['lurker-cryptomator'], True)
    root = target / 'release/macos-backends'
    inventory = tree_files(root)
    provenance['veracrypt'] = verify_veracrypt(source, root, architecture, inventory)
    for name, record in inventory.items():
        if name == 'provenance.json':
            destination = 'Contents/Resources/backend-provenance.json'
        elif name.startswith('licenses/'):
            destination = 'Contents/Resources/backend-licenses/' + name.removeprefix('licenses/')
        elif name == 'lurker-veracrypt':
            destination = 'Contents/Helpers/lurker-veracrypt'
        elif name.startswith('Frameworks/') and name.count('/') == 1:
            destination = 'Contents/' + name
        else:
            raise ValueError('VeraCrypt input has no defined app destination')
        add(destination, root / name, record, name in provenance['veracrypt']['artifacts'])
    root = target / 'release/backends'
    inventory = tree_files(root)
    for backend in ('gocryptfs', 'cryfs'):
        manifest = verify_folder(source, root, backend, architecture, inventory)
        provenance[backend] = manifest
        for name in [backend, *manifest.get('private_libraries', {})]:
            destination = 'Contents/Helpers/' + name if name == backend else 'Contents/Frameworks/' + PurePosixPath(name).name
            add(destination, root / name, inventory[name], True)
        for name in manifest['license_files']:
            original = 'licenses/' + backend + '/' + name
            add('Contents/Resources/backend-licenses/' + backend + '/' + name, root / original, inventory[original])
        name = backend + '.json'
        add('Contents/Resources/' + backend + '-provenance.json', root / name, inventory[name])
    root = root / 'cryptomator'
    inventory = tree_files(root, include_empty=True)
    provenance['cryptomator'] = verify_cryptomator(source, root, architecture, inventory)
    for name, record in inventory.items():
        prefix, separator, suffix = name.partition('/')
        moved = {'source': 'backend-sources', 'licenses': 'backend-licenses', 'build-evidence': 'backend-build-evidence'}
        if prefix in moved and (separator or record == {'directory': True}):
            destination = 'Contents/Resources/' + moved[prefix] + '/cryptomator' + ('/' + suffix if separator else '')
        else:
            destination = 'Contents/Resources/backends/cryptomator/' + name
        add(destination, root / name, record)
    license_path = source / 'LICENSE'
    expected['Contents/Resources/LICENSE.txt'] = {'sha256': assets['LICENSE'], 'bytes': license_path.stat().st_size, 'mode': 0o644}
    return {'schema': 1, 'source_commit': commit, 'architecture': architecture, 'files': expected, 'provenance': provenance,
            'backends': ['apple', 'cryfs', 'cryptomator', 'gocryptfs', 'veracrypt'], 'assets': assets}
