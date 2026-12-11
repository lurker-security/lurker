"""Read the assigned Sway window and fixed Wayland input events."""

import re


def owned_wayland_window(tree, pid):
    if type(pid) is not int or pid <= 1 or not isinstance(tree, dict) or tree.get('type') != 'root':
        raise ValueError('Wayland window observation requires its original process and compositor root')
    pending, candidates, count = [tree], [], 0
    while pending:
        node = pending.pop()
        count += 1
        if count > 1024 or not isinstance(node, dict):
            raise ValueError('Wayland compositor tree exceeds its observation bound')
        for name in ('nodes', 'floating_nodes'):
            children = node.get(name, [])
            if not isinstance(children, list) or len(children) + len(pending) + count > 1024:
                raise ValueError('Wayland compositor tree has an unexpected child inventory')
            pending.extend(children)
        if node.get('pid') == pid:
            candidates.append(node)
    if not candidates:
        return None
    if len(candidates) != 1:
        raise ValueError('Wayland compositor mapped more than one original application window')
    window = candidates[0]
    rect = window.get('rect')
    if (window.get('type') != 'con' or window.get('shell') != 'xdg_shell' or window.get('name') != 'Lurker'
            or type(window.get('id')) is not int or window['id'] <= 0 or window.get('visible') is not True
            or not isinstance(rect, dict) or any(type(rect.get(key)) is not int for key in ('x', 'y', 'width', 'height'))
            or not 1 <= rect['width'] <= 8192 or not 1 <= rect['height'] <= 8192):
        raise ValueError('the original application did not map its visible native Wayland toplevel')
    return {'id': window['id'], 'pid': pid, 'title': window['name'], 'shell': window['shell'], 'size': [rect['width'], rect['height']]}


TRACE_PREFIX = rb'^\[(?:[\d .]+|\d{2}:\d{2}:\d{2}\.\d{6})\]\s+(?:\{[^{}\r\n]+\}\s+)?'
KEY_EVENT = re.compile(TRACE_PREFIX + rb'wl_keyboard[@#](\d+)\.key\(\s*(\d+),\s*(\d+),\s*(\d+),\s*([01])\s*\)$')
SENT_KEY_EVENT = re.compile(TRACE_PREFIX + rb'->\s+zwp_virtual_keyboard_v1[@#]\d+\.key\(\s*\d+,\s*(\d+),\s*([01])\s*\)$')
CLOSE_EVENT = re.compile(TRACE_PREFIX + rb'xdg_toplevel[@#]\d+\.close\(\s*\)$')
TOPLEVEL_SURFACE = re.compile(rb'->\s+xdg_wm_base[@#]\d+\.get_xdg_surface\(new id xdg_surface[@#](\d+),\s*wl_surface[@#](\d+)\)')
TOPLEVEL = re.compile(rb'->\s+xdg_surface[@#](\d+)\.get_toplevel\(')
SHM_BUFFER = re.compile(rb'->\s+wl_shm_pool[@#]\d+\.create_buffer\(new id wl_buffer[@#](\d+),')
ATTACH_BUFFER = re.compile(rb'->\s+wl_surface[@#](\d+)\.attach\(wl_buffer[@#](\d+),')
DESTROY_BUFFER = re.compile(rb'->\s+wl_buffer[@#](\d+)\.destroy\(')


def software_toplevel_presented(trace):
    if not isinstance(trace, bytes) or len(trace) > 1024**2:
        raise ValueError('Wayland render observation exceeds its log bound')
    xdg, toplevels, buffers = {}, set(), set()
    for line in trace.splitlines():
        surface = TOPLEVEL_SURFACE.search(line)
        toplevel = TOPLEVEL.search(line)
        buffer = SHM_BUFFER.search(line)
        attach = ATTACH_BUFFER.search(line)
        destroyed = DESTROY_BUFFER.search(line)
        if surface:
            xdg[surface[1]] = surface[2]
        elif toplevel and toplevel[1] in xdg:
            toplevels.add(xdg[toplevel[1]])
        elif buffer:
            buffers.add(buffer[1])
        elif destroyed:
            buffers.discard(destroyed[1])
        elif attach and attach[1] in toplevels and attach[2] in buffers:
            return True
    return False


def wayland_input_events(trace):
    if not isinstance(trace, bytes) or len(trace) > 1024**2:
        raise ValueError('Wayland protocol observation exceeds its log bound')
    keys, sent, closes, observations, deliveries = [], [], 0, {}, 0
    for line in trace.splitlines():
        received = KEY_EVENT.fullmatch(line)
        emitted = SENT_KEY_EVENT.fullmatch(line)
        if received or emitted:
            deliveries += 1
            if deliveries > 32:
                raise ValueError('Wayland native input exceeds the fixed action count')
        if received:
            observer, serial, timestamp, code, state = map(int, received.groups())
            event = (serial, timestamp, code, state)
            copies = observations.setdefault(event, set())
            if observer in copies:
                raise ValueError('one Wayland keyboard received the same native input serial twice')
            if not copies:
                keys.append([code, state])
            copies.add(observer)
        elif emitted:
            sent.append([int(emitted[1]), int(emitted[2])])
        closes += CLOSE_EVENT.fullmatch(line) is not None
    return {'keys': keys, 'sent': sent, 'closes': closes}
