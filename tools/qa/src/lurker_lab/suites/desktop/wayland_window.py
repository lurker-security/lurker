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
CLOSE_EVENT = re.compile(TRACE_PREFIX + rb'xdg_toplevel[@#](\d+)\.close\(\s*\)$')
REQUEST = TRACE_PREFIX + rb'->\s+'
TOPLEVEL_SURFACE = re.compile(REQUEST + rb'xdg_wm_base[@#]\d+\.get_xdg_surface\(new id xdg_surface[@#](\d+),\s*wl_surface[@#](\d+)\)')
TOPLEVEL = re.compile(REQUEST + rb'xdg_surface[@#](\d+)\.get_toplevel\(new id xdg_toplevel[@#](\d+)\)')
SHM_BUFFER = re.compile(REQUEST + rb'wl_shm_pool[@#]\d+\.create_buffer\(new id wl_buffer[@#](\d+),')
ATTACH_BUFFER = re.compile(REQUEST + rb'wl_surface[@#](\d+)\.attach\((?:wl_buffer[@#](\d+)|[^,]*),')
COMMIT = re.compile(REQUEST + rb'wl_surface[@#](\d+)\.commit\(\)')
DESTROY = re.compile(REQUEST + rb'(wl_buffer|wl_surface|xdg_surface|xdg_toplevel)[@#](\d+)\.destroy\(')


def software_toplevel_presented(trace, *, closed=False):
    if not isinstance(trace, bytes) or len(trace) > 1024**2:
        raise ValueError('Wayland render observation exceeds its log bound')
    xdg, toplevels, buffers, pending, presented = {}, {}, set(), {}, set()
    for line in trace.splitlines():
        if surface := TOPLEVEL_SURFACE.match(line):
            xdg[surface[1]] = surface[2]
        elif top := TOPLEVEL.match(line):
            if top[1] in xdg:
                toplevels[xdg[top[1]]] = top[2]
        elif buffer := SHM_BUFFER.match(line):
            buffers.add(buffer[1])
        elif attach := ATTACH_BUFFER.match(line):
            # A later attach, including a null buffer, replaces the pending one.
            pending[attach[1]] = attach[2] if attach[2] in buffers else None
        elif commit := COMMIT.match(line):
            surface = commit[1]
            if pending.pop(surface, None) in buffers and surface in toplevels:
                if not closed:
                    return True
                presented.add(toplevels[surface])
        elif destroyed := DESTROY.match(line):
            kind, identifier = destroyed.groups()
            if kind == b'wl_buffer':
                buffers.discard(identifier)
                pending = {surface: value for surface, value in pending.items() if value != identifier}
            elif kind == b'wl_surface':
                pending.pop(identifier, None)
                presented.discard(toplevels.pop(identifier, None))
                xdg = {key: value for key, value in xdg.items() if value != identifier}
            elif kind == b'xdg_surface':
                xdg.pop(identifier, None)
            else:
                presented.discard(identifier)
                toplevels = {surface: top for surface, top in toplevels.items() if top != identifier}
        elif closed and (event := CLOSE_EVENT.fullmatch(line)):
            return event[1] in presented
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
