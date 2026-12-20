"""Select development files for the exact running openSUSE kernel cohort."""

import hashlib
from pathlib import Path
import re
import subprocess
import xml.etree.ElementTree as ET

from lurker_lab.common.records import atomic_json, sha256_file
from lurker_lab.common.linux_kernel import headers
from .packages import command
from .protected_install import trusted_path


TARGETS = {'kernel-devel', 'kernel-default-devel', 'kernel-source'}
DEPENDENCIES = {'cpp13', 'gcc13', 'dwarves', 'libdwarves1', 'libelf-devel', 'kernel-macros', 'fipscheck', 'libfipscheck1',
                'mozilla-nss-tools', 'pesign', 'pesign-obs-integration'}
EDITION = r'[0-9][a-zA-Z0-9.+_~:-]*'


def kernel_cohort(provides, release):
    if not re.fullmatch(r'[0-9][a-zA-Z0-9_.+-]*-default', release):
        raise ValueError('openSUSE header selection requires the native default kernel')
    lines = set(provides.splitlines())
    if 'kernel-uname-r = '+release not in lines:
        raise ValueError('openSUSE kernel package does not provide the running release')
    editions = {match[1] for line in lines if (match := re.fullmatch(r'kernel-default\(x86-64\) = ('+EDITION+r')', line))}
    sources = {match[1] for line in lines if (match := re.fullmatch(r'kernel-srchash-([a-f0-9]{40})', line))}
    if len(editions) != 1 or len(sources) != 1:
        raise ValueError('openSUSE kernel source and package identities are ambiguous')
    return {'release': release, 'edition': editions.pop(), 'source_revision': sources.pop()}


def header_plan(data, cohort, present=()):
    present = set(present)
    if not present <= TARGETS:
        raise ValueError('openSUSE header plan has an unknown installed target')
    if not isinstance(data, str) or len(data.encode()) > 4*1024**2:
        raise ValueError('openSUSE header plan exceeds its input bound')
    root = ET.fromstring(data)
    summaries = root.findall('.//install-summary')
    if len(summaries) != 1 or summaries[0].get('need-reboot') != '0':
        raise ValueError('openSUSE header plan has no unique transaction without a reboot')
    summary = summaries[0]
    for child in summary:
        if child.tag != 'to-install' and list(child):
            raise ValueError('openSUSE header plan would change existing native packages')
    records = {}
    for item in summary.findall('./to-install/solvable'):
        name, edition, arch = (item.get(field, '') for field in ('name', 'edition', 'arch'))
        if (item.get('type') != 'package' or not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9+_.-]*', name)
                or not re.fullmatch(EDITION, edition) or arch not in {'x86_64', 'noarch'} or name in records):
            raise ValueError('openSUSE header plan has an invalid or duplicate package')
        if name.startswith('kernel-') and name not in TARGETS | {'kernel-macros'}:
            raise ValueError('openSUSE header plan would install a boot kernel')
        if name not in TARGETS | DEPENDENCIES:
            raise ValueError('openSUSE header plan contains an unapproved dependency')
        if name in TARGETS:
            revision = re.findall(r'^GIT Revision:\s*([a-f0-9]{40})\s*$', item.findtext('description', ''), re.MULTILINE)
            if edition != cohort['edition'] or revision != [cohort['source_revision']]:
                raise ValueError('openSUSE development files do not match the running kernel source')
        records[name] = {'name': name, 'edition': edition, 'arch': arch}
    if not TARGETS <= records.keys() | present or not summary.get('packages-to-change', '').isdigit():
        raise ValueError('openSUSE header plan omits required development files')
    if int(summary.get('packages-to-change')) != len(records):
        raise ValueError('openSUSE header plan package count is incomplete')
    return [records[name] for name in sorted(records)]


def native_cohort(identity):
    image = Path('/usr/lib/modules') / identity.release / 'vmlinuz'
    trusted_path(image)
    trusted_path('/usr/bin/rpm')
    result = command(['/usr/bin/rpm', '-qf', str(image), '--qf', '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n'])
    owners = result.stdout.splitlines()
    if len(owners) != 1 or not re.fullmatch(r'kernel-default(?:-base)?-[0-9][a-zA-Z0-9.+_~-]*\.x86_64', owners[0]):
        raise ValueError('openSUSE running kernel image has no unique native package owner')
    provides = command(['/usr/bin/rpm', '-q', '--provides', owners[0]]).stdout
    return kernel_cohort(provides, identity.release) | {
        'image': str(image), 'image_sha256': sha256_file(image), 'package': owners[0],
        'provides_sha256': hashlib.sha256(provides.encode()).hexdigest()}


def installed_targets(cohort):
    present = set()
    for name in sorted(TARGETS):
        result = command(['/usr/bin/rpm', '-q', '--qf', '%{VERSION}-%{RELEASE}\n', name], check=False)
        if result.returncode == 0 and cohort['edition'] in result.stdout.splitlines():
            present.add(name)
    return present


def package_state(records):
    if not isinstance(records, list):
        raise ValueError('openSUSE managed header packages must be a list')
    observed = {}
    for item in records:
        if (not isinstance(item, dict) or set(item) != {'name', 'edition', 'arch'}
                or not all(isinstance(value, str) for value in item.values()) or item['name'] not in TARGETS | DEPENDENCIES
                or not re.fullmatch(EDITION, item['edition']) or item['arch'] not in {'x86_64', 'noarch'}
                or item['name'] in observed):
            raise ValueError('openSUSE managed header package identity is invalid')
        result = command(['/usr/bin/rpm', '-q', '--qf', '%{VERSION}-%{RELEASE}\t%{ARCH}\n', item['name']], check=False)
        wanted = item['edition']+'\t'+item['arch']
        observed[item['name']] = {'expected': item, 'ready': result.returncode == 0 and wanted in result.stdout.splitlines()}
    return observed


def prepare(identity, journal, lock, owner, *, apply, expected=None):
    if identity.host_id != 'opensuse' or identity.system != 'Linux' or identity.arch != 'x86_64':
        raise ValueError('openSUSE kernel header setup requires its native host profile')
    before = headers(identity.release)
    record = {'schema': 1, 'id': 'opensuse-kernel-headers', 'owner': 'root', 'before': before,
              'status': 'ready' if before['status'] == 'ready' else 'blocked', 'packages_ready': True}
    managed = []
    if expected and expected.get('cohort', {}).get('release') == identity.release:
        managed = expected.get('managed_packages', expected.get('requested', []))
        record.update(managed_packages=managed, cohort=expected['cohort'])
    state = package_state(managed)
    missing = [item['expected'] for item in state.values() if not item['ready']]
    record.update(before_packages=state, package_state=state, packages_ready=not missing)
    path = Path(journal) / 'opensuse-kernel-headers.json'

    def save(reason, **fields):
        record.update(reason=reason, **fields)
        atomic_json(path, record)
        return [], record

    if managed:
        try:
            observed_cohort = native_cohort(identity)
            record['observed_cohort'] = observed_cohort
            if observed_cohort != expected['cohort']:
                return save('The managed kernel package changed. Reconcile its development cohort.', status='blocked', packages_ready=False)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            return save(str(error), status='blocked', packages_ready=False)
    # Leap ships the UFS and NTFS3 sources separately from its prepared headers.
    source = Path('/lib/modules') / identity.release / 'source/fs'
    if not apply or (before['status'] == 'ready' and not missing and
                     all((source / fs / 'super.c').is_file() for fs in ('ufs', 'ntfs3'))):
        return save('Apply setup to restore the frozen native development packages.' if missing else
                    'The matching native development files are present.' if before['status'] == 'ready' else
                    'Apply setup to install available development files for the running kernel.',
                    status='blocked' if missing else record['status'])
    try:
        cohort = native_cohort(identity)
        record['cohort'] = cohort
        present = installed_targets(cohort)
        if present == TARGETS and before['status'] != 'ready':
            return save('The native development packages are installed but their prepared files are missing. Reconcile their installation.')
        trusted_path('/usr/bin/zypper')
        requested = [name+'='+cohort['edition'] for name in sorted(TARGETS)]
        requested += [item['name']+'='+item['edition'] for item in missing if item['name'] not in TARGETS]
        result = command([identity.sudo, '-n', '/usr/bin/zypper', '--non-interactive', '--xmlout', '--no-refresh',
                          'install', '--dry-run', '--no-recommends', *requested], check=False, timeout=180)
        plan_path = Path(journal) / 'opensuse-kernel-headers-plan.xml'
        plan_path.write_text(result.stdout)
        record['plan_sha256'] = sha256_file(plan_path)
        if result.returncode != 0:
            return save('The native repository cannot supply the running kernel development cohort.', plan_exit=result.returncode)
        selected = header_plan(result.stdout, cohort, present)
        managed = list({item['name']: item for item in [*managed, *selected]}.values())
        record['managed_packages'] = managed
        record.update(requested=selected, installed_targets=sorted(present))
        if not selected:
            return save('The native package plan cannot restore the missing prepared development files.')
        if native_cohort(identity) != cohort:
            return save('The running kernel package changed during header planning.')
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, ET.ParseError) as error:
        return save(str(error))
    if lock.inspect() != owner:
        raise RuntimeError('openSUSE kernel header installation lost its machine lock')
    record['status'] = 'started'
    atomic_json(path, record)
    result = command([identity.sudo, '-n', '/usr/bin/zypper', '--non-interactive', '--no-refresh',
                      'install', '--no-recommends', *[r['name']+'='+r['edition'] for r in selected]], timeout=3600)
    (Path(journal) / 'opensuse-kernel-headers-install.log').write_text(result.stdout+result.stderr)
    if lock.inspect() != owner or native_cohort(identity) != cohort:
        raise RuntimeError('openSUSE kernel or machine lock changed during header installation')
    after = headers(identity.release)
    if after['status'] != 'ready' or installed_targets(cohort) != TARGETS:
        raise RuntimeError('openSUSE development files do not match the running kernel after installation')
    state = package_state(managed)
    if not all(item['ready'] for item in state.values()):
        raise RuntimeError('openSUSE managed header package versions differ after installation')
    record.update(status='ready', observed=after, package_state=state, packages_ready=True)
    atomic_json(path, record)
    return [record], record
