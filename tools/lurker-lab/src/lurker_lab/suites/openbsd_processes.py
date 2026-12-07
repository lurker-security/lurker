"""Observe OpenBSD native mapped files and open descriptors before removal."""

from .bsd_vnodes import bsd_active_references


def active_references(paths, query):
    return bsd_active_references(paths, query, 'OpenBSD')
