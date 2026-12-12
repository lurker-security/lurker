"""Capture a single Mac window and compare two fixed startup-text regions."""

import hashlib
from importlib.resources import files
from pathlib import Path
import subprocess

from lurker_lab.common.assets import source_path
from lurker_lab.common.records import atomic_bytes
from .bundles import load_json
from .mount_probe import library_record
from .schema import digest, fields
from .startup_text import compare_start_text, validate_reference


CAPTURE_SOURCE = '_assets/macos-window-capture.swift'
REFERENCE = '_assets/macos-startup-text.json'
GEOMETRY = ('points_width', 'points_height', 'width', 'height', 'scale')


class ScreenCaptureApprovalError(PermissionError):
    pass


def geometry(record):
    scale = record['scale']
    if (type(scale) not in {int, float} or not 1 <= scale <= 4
            or any(type(record[name]) is not int or not 100 <= record[name] <= 4096 for name in GEOMETRY[:-1])
            or any(abs(record[axis] - record['points_' + axis] * scale) > 3 for axis in ('width', 'height'))):
        raise ValueError('Mac startup reference or frame has invalid dimensions or display scale')
    return tuple(record[name] for name in GEOMETRY)


def startup_references():
    resource = files('lurker_lab').joinpath(REFERENCE)
    data = resource.read_bytes() if resource.is_file() else source_path(Path(__file__).resolve().parents[1], REFERENCE).read_bytes()
    record = fields(load_json(data), 'schema references')
    if type(record['schema']) is not int or record['schema'] != 1 or not isinstance(record['references'], list):
        raise ValueError('Mac startup reference catalog has an invalid schema')
    references = {}
    for reference in record['references']:
        fields(reference, 'points_width points_height width height scale dark_channel_max lines')
        validate_reference(reference)
        key = geometry(reference)
        if key in references:
            raise ValueError('Mac startup reference catalog has duplicate window geometry')
        references[key] = reference
    return references


def build_capture_probe(directory, query):
    directory.mkdir(mode=0o700)
    source, executable = directory / 'capture.swift', directory / 'window-capture'
    source_bytes = files('lurker_lab').joinpath(CAPTURE_SOURCE).read_bytes()
    source_hash = hashlib.sha256(source_bytes).hexdigest()
    atomic_bytes(source, source_bytes)
    result = query(['/usr/bin/xcrun', 'swiftc', '-target', 'arm64-apple-macosx14.0',
                    '-parse-as-library', str(source), '-o', str(executable)])
    if result['status'] != 'completed' or result['exit'] != 0 or result['retained']:
        raise ValueError('Mac window capture probe did not compile')
    if library_record(source)['sha256'] != source_hash:
        raise ValueError('Mac window capture source changed during compilation')
    return {'source_sha256': source_hash, 'binary_sha256': library_record(executable)['sha256']}


def approved_capture_probe(compiled, directory):
    fields(compiled, 'source_sha256 binary_sha256')
    expected_source = hashlib.sha256(files('lurker_lab').joinpath(CAPTURE_SOURCE).read_bytes()).hexdigest()
    binary = directory / 'window-capture'
    if expected_source != compiled['source_sha256'] or library_record(binary)['sha256'] != compiled['binary_sha256']:
        raise ValueError('Mac capture probe differs from the original compile result')
    return binary


def capture_approved(binary):
    result = subprocess.run([str(binary), '--preflight'], capture_output=True, check=False, timeout=10)
    if result.returncode not in {0, 2} or result.stdout or result.stderr:
        raise ValueError('Mac capture approval preflight did not complete')
    return result.returncode == 0


def observe_start_text(binary, root, window, references):
    destination = root / 'startup-frame.ppm'
    result = subprocess.run([str(binary), str(window['pid']), str(window['window']), str(destination)],
                            capture_output=True, check=False, timeout=20)
    if result.returncode == 2 and not result.stdout and not result.stderr:
        raise ScreenCaptureApprovalError('screen-recording-approval-unavailable')
    if result.returncode or result.stderr or not 0 < len(result.stdout) <= 4096:
        raise ValueError('Mac startup frame capture did not complete')
    receipt = fields(load_json(result.stdout), 'schema pid window points_width points_height width height scale sha256')
    if (type(receipt['schema']) is not int or receipt['schema'] != 1
            or any(type(receipt[name]) is not int or receipt[name] != window[name] for name in ('pid', 'window'))
            or (receipt['points_width'], receipt['points_height']) != (window['width'], window['height'])):
        raise ValueError('Mac startup frame differs from the original owned window')
    key = geometry(receipt)
    frame_digest = digest(receipt['sha256'])
    reference = references.get(key)
    if reference is None:
        return {'frame': receipt, 'status': 'reference-unavailable'}
    result = compare_start_text(destination, frame_digest, REFERENCE, reference)
    return {'frame': receipt, 'status': 'readable' if result['readable'] else 'unreadable', **result}
