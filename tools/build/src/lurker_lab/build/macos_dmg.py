"""Audit a native DMG read-only and retain uncertain attachment ownership."""

import argparse
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
from xml.parsers.expat import ExpatError

from lurker_lab.common.records import atomic_json, read_json, sha256_file
from lurker_lab.common.source import private_directory
from lurker_lab.common.formats.macos_app import FILESYSTEM_HELPERS, inspect_app, tree_files
from lurker_lab.common.formats.macos_images import attachment, image_inventory, readonly_volume
from lurker_lab.common.recipes.macos_inputs import ASSETS
from lurker_lab.common.commands import native_command
from lurker_lab.common.validation import digest, fields


ERRORS = (OSError, ValueError, KeyError, TypeError, OverflowError, ExpatError, subprocess.SubprocessError)


def same_attachment(inventory, candidate, attached):
    owned = [item for item in inventory if item['image'] == str(candidate)]
    if len(owned) != 1 or owned[0]['devices'] != attached['devices']:
        raise ValueError('audit attachment changed its image or owned device identities')
    return owned[0]


def distribution_layout(mount, assets):
    mount = Path(mount)
    required = {'Lurker.app', 'Applications', '.background', '.DS_Store'}
    allowed = required | {'.fseventsd', '.Trashes', '.Spotlight-V100', '.HFS+ Private Directory Data\r'}
    names = set(os.listdir(mount))
    if not required.issubset(names) or names - allowed:
        raise ValueError('Mac distribution has missing or unexpected top-level entries')
    app = mount / 'Lurker.app'
    background = mount / '.background'
    if app.is_symlink() or not app.is_dir() or background.is_symlink() or not background.is_dir():
        raise ValueError('Mac distribution app or background directory is linked or absent')
    if not (mount / 'Applications').is_symlink() or os.readlink(mount / 'Applications') != '/Applications':
        raise ValueError('Mac distribution Applications link differs from its installation target')
    expected = {'background.tiff', 'Install Lurker.txt'}
    if set(os.listdir(background)) != expected:
        raise ValueError('Mac distribution background has unexpected resources')
    files = {}
    for name in ('.DS_Store', '.background/background.tiff', '.background/Install Lurker.txt'):
        path = mount / name
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o7022 or not 0 < info.st_size <= 16 * 1024**2:
            raise ValueError('Mac distribution layout resource is linked, special or oversized')
        files[name] = {'sha256': sha256_file(path), 'bytes': info.st_size}
    if files['.background/background.tiff']['sha256'] != digest(assets['assets/macos/dmg-background.tiff']):
        raise ValueError('Mac distribution background differs from the frozen source')
    (background / 'Install Lurker.txt').read_text(encoding='utf-8', errors='strict')
    # Record Finder metadata bytes. This check grants no semantic Finder-layout
    # credit; interactive installer checks remain separate native cases.
    return files


def validate_inputs(expected, request):
    fields(expected, 'schema source_commit architecture files provenance backends assets')
    if (expected['schema'] != 1 or expected['source_commit'] != digest(request['commit'], git=True)
            or expected['architecture'] != request['architecture'] or set(request['assets']) != set(ASSETS)
            or expected['assets'] != request['assets']
            or expected['backends'] != ['apfs', 'apple', 'cryfs', 'cryptomator', 'gocryptfs', 'veracrypt']
            or expected['files']['Contents/Resources/LICENSE.txt']['sha256'] != request['assets']['LICENSE']):
        raise ValueError('DMG input manifest differs from its frozen source and backend selection')
    files = expected['files']
    for name in ('lurker-veracrypt', 'gocryptfs', 'cryfs', 'lurker-cryptomator', *FILESYSTEM_HELPERS):
        if 'native' not in files.get('Contents/Helpers/' + name, {}):
            raise ValueError('DMG input manifest omits a selected native private engine')
    if 'native' not in files.get('Contents/Resources/backends/cryptomator/runtime/bin/java', {}):
        raise ValueError('DMG input manifest omits its private Java runtime')
    for name in ('backend-provenance.json', 'gocryptfs-provenance.json', 'cryfs-provenance.json',
                 'filesystems-provenance.json', 'backend-sources/filesystems/lkl.tar.gz',
                 'backend-sources/filesystems/exfat.tar.gz',
                 'backends/cryptomator/manifest.json', 'backends/cryptomator/lurker-cryptomator',
                 'backend-licenses/VeraCrypt-LICENSE.txt', 'backend-licenses/wxWidgets-LICENSE.txt'):
        record = files.get('Contents/Resources/' + name, {})
        if 'sha256' not in record or record.get('bytes', 0) <= 0:
            raise ValueError('DMG input manifest omits a private backend manifest, helper or notice')
    for name in ('gocryptfs', 'cryfs', 'cryptomator', 'filesystems'):
        if not any(path.startswith('Contents/Resources/backend-licenses/' + name + '/') and 'sha256' in record
                   and record.get('bytes', 0) > 0 for path, record in files.items()):
            raise ValueError('DMG input manifest omits selected backend notices')


def inspect_dmg(request, journal):
    fields(request, 'candidate sha256 bytes inputs inputs_sha256 version architecture commit assets')
    if os.geteuid() == 0 or sys.platform != 'darwin' or os.uname().machine != request['architecture']:
        raise ValueError('DMG inspection requires the native nonroot Mac account')
    candidate, input_path = Path(request['candidate']), Path(request['inputs'])
    for path in (candidate, input_path):
        if not path.is_absolute() or path.is_symlink() or path != path.resolve():
            raise ValueError('DMG audit inputs require complete real file paths')
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError('DMG audit input is linked or special')
    if (type(request['bytes']) is not int or not 0 < request['bytes'] <= 8 * 1024**3
            or candidate.stat().st_size != request['bytes'] or sha256_file(candidate) != digest(request['sha256'])
            or input_path.stat().st_size > 32 * 1024**2 or sha256_file(input_path) != digest(request['inputs_sha256'])):
        raise ValueError('DMG candidate or input manifest differs from its build identity')
    expected = read_json(input_path)
    validate_inputs(expected, request)
    journal = Path(journal)
    private_directory(journal.parent)
    journal.mkdir(mode=0o700)
    atomic_json(journal / 'request.json', request)
    mount = journal / 'mounted'
    mount.mkdir(mode=0o700)
    environment = {'HOME': str(Path.home()), 'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LC_ALL': 'C', 'LANG': 'C', 'TZ': 'UTC'}

    def run(label, argv, *, capture=False):
        return native_command(journal, label, argv, journal, environment, capture=capture)

    def images(label):
        return image_inventory(run(label, ['/usr/bin/hdiutil', 'info', '-plist'], capture=True))

    result, baseline, attached, volume, pending = {'schema': 1, 'valid': False, 'retained': False}, None, None, None, False
    try:
        baseline = images('images-before')
        if any(item['image'] == str(candidate) for item in baseline):
            raise ValueError('candidate image already has an attachment outside this audit')
        run('verify-image', ['/usr/bin/hdiutil', 'verify', str(candidate)])
        atomic_json(journal / 'attachment-intent.json', {'schema': 1, 'candidate': str(candidate), 'sha256': request['sha256'], 'mount': str(mount), 'baseline': baseline})
        pending = True
        attached = attachment(run('attach', ['/usr/bin/hdiutil', 'attach', '-readonly', '-nobrowse', '-noautoopen', '-mountpoint', str(mount), '-plist', str(candidate)], capture=True), str(mount))
        atomic_json(journal / 'attachment.json', attached)
        same_attachment(images('images-attached'), candidate, attached)
        volume = readonly_volume(run('volume-info', ['/usr/sbin/diskutil', 'info', '-plist', str(mount)], capture=True), attached)
        layout = distribution_layout(mount, request['assets'])
        app = mount / 'Lurker.app'
        audited = inspect_app(app, request['architecture'], request['version'], expected['files'])
        run('verify-mounted-signature', ['/usr/bin/codesign', '--verify', '--deep', '--strict', str(app)])
        run('signing-identity', ['/usr/bin/codesign', '--display', '--verbose=4', str(app)], capture=True)
        identity_path = journal / 'signing-identity/stderr.log'
        if identity_path.stat().st_size > 65536:
            raise ValueError('Mac app signing identity exceeds its bound')
        identity = identity_path.read_text(encoding='utf-8', errors='strict').splitlines()
        if 'Signature=adhoc' not in identity or 'Identifier=org.lurker.desktop' not in identity:
            raise ValueError('Mac candidate does not have the frozen ad-hoc app signing identity')
        copy = journal / 'Lurker.app'
        shutil.copytree(app, copy, symlinks=True)
        if tree_files(copy, include_empty=True) != audited['files']:
            raise ValueError('copied Mac app differs from the audited read-only image')
        atomic_json(journal / 'app-audit.json', audited)
        result.update(valid=True, sha256=request['sha256'], bytes=request['bytes'], source_commit=request['commit'],
                      app=str(copy), app_audit=str(journal / 'app-audit.json'), products=audited['products'],
                      backends=expected['backends'], volume=volume, layout=layout,
                      signer={'scheme': 'ad-hoc', 'identifier': 'org.lurker.desktop', 'display': identity})
    except ERRORS as error:
        result.update(valid=False, error=str(error))
    finally:
        if pending:
            result['retained'] = True
            try:
                if attached is None or volume is None:
                    raise ValueError('attachment ownership was not established; preserve its original intent')
                same_attachment(images('images-before-detach'), candidate, attached)
                if readonly_volume(run('volume-before-detach', ['/usr/sbin/diskutil', 'info', '-plist', str(mount)], capture=True), attached) != volume:
                    raise ValueError('owned volume UUID changed before the declared detach')
                atomic_json(journal / 'detach-intent.json', attached)
                run('detach', ['/usr/bin/hdiutil', 'detach', attached['whole']])
                if images('images-after') != baseline:
                    raise ValueError('native image inventory differs after the owned image was detached')
                result['retained'] = False
            except ERRORS as error:
                result.update(valid=False, cleanup_error=str(error))
        if result['valid']:
            try:
                run('verify-detached-copy', ['/usr/bin/codesign', '--verify', '--deep', '--strict', result['app']])
                if sha256_file(candidate) != request['sha256'] or sha256_file(input_path) != request['inputs_sha256']:
                    raise ValueError('Mac candidate or input manifest changed during the audit')
                result['detached'] = True
            except ERRORS as error:
                result.update(valid=False, error=str(error))
    atomic_json(journal / 'result.json', result)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--request', type=Path, required=True)
    parser.add_argument('--sha256', required=True)
    parser.add_argument('--journal', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    if args.output.exists() or args.output.is_symlink():
        parser.error('DMG inspection output must be a new file')
    try:
        if args.request.stat().st_size > 1024**2 or sha256_file(args.request) != digest(args.sha256):
            raise ValueError('DMG inspection request differs from its recorded digest')
        result = inspect_dmg(read_json(args.request), args.journal)
    except ERRORS as error:
        result = {'schema': 1, 'valid': False, 'retained': False, 'error': str(error)}
    atomic_json(args.output, result)
    for key in ('error', 'cleanup_error'):
        if key in result:
            print(result[key], file=sys.stderr)
    return 0 if result['valid'] and not result['retained'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
