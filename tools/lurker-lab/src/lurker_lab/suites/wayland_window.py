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


KEY_EVENT = re.compile(rb'^\[[\d .]+\]\s+wl_keyboard[@#]\d+\.key\(\s*\d+,\s*\d+,\s*(\d+),\s*([01])\s*\)$')
SENT_KEY_EVENT = re.compile(rb'^\[[\d .]+\]\s+->\s+zwp_virtual_keyboard_v1[@#]\d+\.key\(\s*\d+,\s*(\d+),\s*([01])\s*\)$')
CLOSE_EVENT = re.compile(rb'^\[[\d .]+\]\s+xdg_toplevel[@#]\d+\.close\(\s*\)$')


def wayland_input_events(trace):
    if not isinstance(trace, bytes) or len(trace) > 1024**2:
        raise ValueError('Wayland protocol observation exceeds its log bound')
    keys, sent, closes = [], [], 0
    for line in trace.splitlines():
        received = KEY_EVENT.fullmatch(line)
        emitted = SENT_KEY_EVENT.fullmatch(line)
        event = received or emitted
        if event:
            if len(keys) + len(sent) >= 32:
                raise ValueError('Wayland native input exceeds the fixed action count')
            (keys if received else sent).append([int(event[1]), int(event[2])])
        closes += CLOSE_EVENT.fullmatch(line) is not None
    return {'keys': keys, 'sent': sent, 'closes': closes}
