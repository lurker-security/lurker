"""Minimum versions shared by environment checks and Build."""

from lurker_lab.common.dependencies import inputs


JDK_MINIMUM = inputs("setup")["jdk"]["minimum"]


def at_least(value, minimum):
    return tuple(map(int, value.split("."))) >= tuple(map(int, minimum.split(".")))
