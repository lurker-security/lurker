"""Bind an OpenBSD disklabel partition to its assigned SCSI disk and GPT UUID."""

import hashlib
import inspect
import os
import re

from .openbsd_assigned_disk import (administrator_openbsd_whole_disk_source, inspect_openbsd_whole_disk,
                                   openbsd_disk_node, openbsd_disk_query, openbsd_whole_assignment)
from .openbsd_crypto_devices import node_identity
from lurker_lab.common.openbsd_guard import guard_owner
from lurker_lab.suites.storage.storage_source_digest import VERACRYPT_HEADER_REGION


GPT_UUID = r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}'


def openbsd_partition_assignment(assignment):
    return (isinstance(assignment, dict) and isinstance(assignment.get('partition_uuid'), str)
            and re.fullmatch(GPT_UUID, assignment['partition_uuid'].lower()) is not None
            and assignment['partition_uuid'] != '00000000-0000-0000-0000-000000000000'
            and openbsd_whole_assignment({key: value for key, value in assignment.items() if key != 'partition_uuid'}))


def openbsd_gpt_extent(listing, disk, sectors, partition_uuid):
    primary, split, rest = listing.removeprefix('Primary GPT:\n').partition('\nSecondary GPT:\n')
    secondary, mbr, _ = rest.partition('\nMBR:\n')
    if not listing.startswith('Primary GPT:\n') or not split or not mbr or primary.strip() != secondary.strip():
        raise ValueError('OpenBSD primary and secondary GPT entries do not agree')
    geometry = re.match(rf'Disk: {re.escape(disk)}[ \t]+Usable LBA: ([0-9]+) to ([0-9]+) \[([0-9]+) Sectors\]\n'
                        rf'GUID: ({GPT_UUID})\n', primary)
    if (geometry is None or int(geometry[3]) != sectors or geometry[4] == '00000000-0000-0000-0000-000000000000'
            or not 1 < int(geometry[1]) < int(geometry[2]) < sectors - 1):
        raise ValueError('OpenBSD GPT geometry differs from its assigned disk')
    rows = re.findall(rf'^[ \t]*([0-9]+):[ \t]+([^\[\n]+?)[ \t]+\[[ \t]*([0-9]+):[ \t]*([0-9]+)[ \t]*\]\n'
                      rf'[ \t]+({GPT_UUID})(?:[ \t][^\n]*)?$', primary, re.M)
    if len(rows) != len(re.findall(r'^[ \t]*[0-9]+:', primary, re.M)):
        raise ValueError('OpenBSD GPT contains an incomplete partition entry')
    if (len({row[0] for row in rows}) != len(rows) or len({row[4] for row in rows}) != len(rows)
            or any(row[4] == '00000000-0000-0000-0000-000000000000' for row in rows)):
        raise ValueError('OpenBSD GPT partition indices and UUIDs must be unique')
    extents = sorted((int(start), int(count), kind, uuid) for _, kind, start, count, uuid in rows)
    end = int(geometry[1])
    for start, count, _, _ in extents:
        if start < end or count <= 0 or start + count > int(geometry[2]) + 1:
            raise ValueError('OpenBSD GPT partitions overlap or extend outside the usable disk')
        end = start + count
    selected = [(start, length) for start, length, kind, uuid in extents
                if uuid == partition_uuid and kind == 'Microsoft basic data']
    if len(selected) != 1:
        raise ValueError('OpenBSD GPT does not contain the assigned basic data partition')
    (start, length), = selected
    return {'gpt_disk_uuid': geometry[4], 'partition_uuid': partition_uuid, 'offset': start, 'sectors': length}


def openbsd_gpt_disklabel(label, extent, duid):
    if duid is None or re.findall(r'^duid:[ \t]*([a-f0-9]{16})[ \t]*$', label, re.M) != [duid]:
        raise ValueError('OpenBSD partition requires its persistent disklabel DUID')
    boundary = re.findall(r'^boundstart:[ \t]*([0-9]+)[ \t]*$', label, re.M)
    offset, length = extent['offset'], extent['sectors']
    rows = re.findall(r'^ +([a-p]):[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]+(\S+)', label, re.M)
    if len(boundary) != 1 or offset <= int(boundary[0]) + 1 < offset + length:
        raise ValueError('OpenBSD assigned GPT extent overlaps its disklabel sector')
    matches = [part for part, count, start, kind in rows if part != 'c'
               and int(count) == length and int(start) == offset and kind == 'MSDOS']
    if len(matches) != 1:
        raise ValueError('OpenBSD disklabel partition does not match the assigned GPT extent')
    part, = matches
    if any(name not in {'c', part} and int(count) > 0 and int(start) < offset + length
           and int(start) + int(count) > offset for name, count, start, _ in rows):
        raise ValueError('OpenBSD another disklabel partition overlaps the assigned GPT extent')
    return part


def inspect_openbsd_gpt_partition(assignment, *, idle=True):
    if not openbsd_partition_assignment(assignment):
        raise ValueError('Provide an assigned OpenBSD SCSI disk and data partition UUID')
    whole = {key: value for key, value in assignment.items() if key != 'partition_uuid'}
    disk = inspect_openbsd_whole_disk(whole, idle=idle)
    disk_name, sector = disk['disk'], disk['sector_bytes']

    def snapshot():
        gpt = openbsd_gpt_extent(openbsd_disk_query(['/sbin/fdisk', '-v', disk_name]), disk_name, disk['bytes'] // sector,
                                 assignment['partition_uuid'].lower())
        label = openbsd_disk_query(['/sbin/disklabel', disk_name])
        part = openbsd_gpt_disklabel(label, gpt, disk['duid'])
        source, raw = '/dev/' + disk_name + part, '/dev/r' + disk_name + part
        block_node, raw_node = openbsd_disk_node(source, raw=False), openbsd_disk_node(raw, raw=True)
        displacement = ord(part) - ord('c')
        for node, parent in ((block_node, disk['block_node']), (raw_node, disk['raw_node'])):
            if (os.major(node[4]) != os.major(parent[4]) or os.minor(node[4]) != os.minor(parent[4]) + displacement):
                raise ValueError('OpenBSD partition node does not belong to the assigned disk')
        if gpt['sectors'] * sector < 128 * 1024**2:
            raise ValueError('OpenBSD data partition is too small for the assigned VeraCrypt workload')
        return gpt | {'disk': disk, 'source': source, 'raw': raw, 'block_node': block_node, 'raw_node': raw_node,
                      'bytes': gpt['sectors'] * sector, 'sector_bytes': sector}

    partition = snapshot()
    if inspect_openbsd_whole_disk(whole, idle=idle) != disk or snapshot() != partition:
        raise ValueError('OpenBSD assigned GPT partition identity changed during observation')
    return partition


def openbsd_partition_header_digests(partition):
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
    descriptor = os.open(partition['raw'], flags)
    try:
        original = partition['raw_node']
        if list(node_identity(os.fstat(descriptor))) != original:
            raise ValueError('OpenBSD partition changed before the header read')
        region = VERACRYPT_HEADER_REGION
        offsets = {'primary': 0, 'backup': partition['bytes'] - region}
        result = {}
        for name, offset in offsets.items():
            data = os.pread(descriptor, region, offset)
            if len(data) != region or os.pread(descriptor, region, offset) != data:
                raise ValueError('OpenBSD VeraCrypt header read was incomplete or changed')
            result[name] = hashlib.sha256(data).hexdigest()
        if (list(node_identity(os.fstat(descriptor))) != original
                or openbsd_disk_node(partition['raw'], raw=True) != original):
            raise ValueError('OpenBSD partition changed while its header digests were verified')
        return result
    finally:
        os.close(descriptor)


def observe_openbsd_gpt_partition(request):
    if (not isinstance(request, dict) or set(request) != {'schema', 'lock', 'assignment', 'action'}
            or type(request['schema']) is not int or request['schema'] != 1
            or request['action'] not in ('idle', 'identity', 'headers')):
        raise ValueError('OpenBSD GPT partition observation request is invalid')
    owner = guard_owner(request['lock'])
    action = request['action']
    partition = inspect_openbsd_gpt_partition(request['assignment'], idle=action != 'identity')
    result = {'partition': partition}
    if action == 'headers':
        result['headers'] = openbsd_partition_header_digests(partition)
        if inspect_openbsd_gpt_partition(request['assignment']) != partition:
            raise ValueError('OpenBSD VeraCrypt header read did not retain its assigned partition')
    guard_owner(owner)
    return result


def administrator_openbsd_gpt_partition_source():
    source = administrator_openbsd_whole_disk_source().rsplit('\ntry:\n', 1)[0]
    source += f'\nimport hashlib\nGPT_UUID={GPT_UUID!r}\nVERACRYPT_HEADER_REGION={VERACRYPT_HEADER_REGION}\n'
    functions = (openbsd_partition_assignment, openbsd_gpt_extent, openbsd_gpt_disklabel, inspect_openbsd_gpt_partition,
                 openbsd_partition_header_digests, observe_openbsd_gpt_partition)
    source += '\n'.join(inspect.getsource(function) for function in functions)
    return source + '''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('OpenBSD GPT partition observation exceeds its bound')
 print(json.dumps(observe_openbsd_gpt_partition(load_json(raw)),sort_keys=True,allow_nan=False),flush=True)
except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as error:
 print(json.dumps({'state':'refused','problem':str(error)},sort_keys=True),flush=True)
 raise SystemExit(1)
'''
