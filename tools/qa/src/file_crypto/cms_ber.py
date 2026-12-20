"""Bounded BER structure reader for CMS metadata, including streamed envelopes."""

from dataclasses import dataclass


MAX_BYTES = 16 * 1024**2
MAX_NODES = 8192
MAX_DEPTH = 24


@dataclass(frozen=True, slots=True)
class Node:
    tag: int
    value: memoryview
    children: tuple
    encoded_bytes: int


def decode(data):
    if type(data) is not bytes or not 0 < len(data) <= MAX_BYTES:
        raise ValueError('CMS BER input exceeds its bound')
    view, count = memoryview(data), 0

    def parse(position, limit, depth):
        nonlocal count
        count += 1
        if count > MAX_NODES or depth > MAX_DEPTH or position + 2 > limit:
            raise ValueError('CMS BER structure exceeds its bound')
        start, tag = position, view[position]
        if tag == 0 or tag & 31 == 31:
            raise ValueError('unsupported CMS BER tag')
        length = view[position + 1]
        position += 2
        indefinite = length == 128
        if indefinite:
            if not tag & 32:
                raise ValueError('indefinite primitive CMS value')
            end = limit
        else:
            if length & 128:
                width = length & 127
                if not 1 <= width <= 4 or position + width > limit:
                    raise ValueError('invalid CMS BER length')
                length = int.from_bytes(view[position:position + width], 'big')
                position += width
            end = position + length
            if end > limit:
                raise ValueError('truncated CMS BER value')
        body, children = position, []
        if tag & 32:
            while position < end:
                if indefinite and position + 2 <= end and view[position] == view[position + 1] == 0:
                    value_end = position
                    position += 2
                    break
                child, position = parse(position, end, depth + 1)
                children.append(child)
            else:
                if indefinite:
                    raise ValueError('unterminated CMS BER value')
                value_end = end
        else:
            position, value_end = end, end
        return Node(tag, view[body:value_end], tuple(children), position - start), position

    node, end = parse(0, len(view), 0)
    if end != len(view):
        raise ValueError('trailing CMS BER values')
    return node


def integer(node):
    if node.tag != 2 or not 1 <= len(node.value) <= 8 or node.value[0] & 128:
        raise ValueError('invalid bounded CMS integer')
    return int.from_bytes(node.value, 'big')


def oid(node):
    if node.tag != 6 or not 1 <= len(node.value) <= 64:
        raise ValueError('invalid bounded CMS object identifier')
    values, current = [], 0
    for value in node.value:
        current = (current << 7) | (value & 127)
        if current >= 2**64:
            raise ValueError('CMS object identifier component exceeds its bound')
        if not value & 128:
            values.append(current)
            current = 0
    if node.value[-1] & 128 or not values:
        raise ValueError('truncated CMS object identifier')
    first = min(2, values[0] // 40)
    return '.'.join(map(str, (first, values[0] - 40 * first, *values[1:])))
