"""Retain one fixed open observer while credentials stay in the helper pipe."""

from pathlib import PurePosixPath

from lurker_lab.common.records import json_bytes
from .helper_create_client import HelperCreateObserverClient
from .helper_open_facts import helper_open_completed_valid, helper_open_ready_valid, validate_helper_open_context
from lurker_lab.suites.linux.linux_helper_open_observer import administrator_helper_open_observer_source
from lurker_lab.suites.storage.storage_commands import storage_helper_request
from lurker_lab.suites.storage.storage_helper_input import validate_helper_admission


def validate_helper_open_request(request,opening,context):
    opening=validate_helper_open_context(opening);context=validate_helper_admission(context)
    if (not isinstance(request,dict) or not isinstance(request.get('passphrase'),str)
            or opening['source']['uid']!=context['lock']['uid']):
        raise ValueError('helper open requires its frozen private request and assigned source owner')
    action=('open-write','open-append','open-verify')[opening['phase']]
    mountpoint=str(PurePosixPath(opening['image']).parents[1]/'mnt')
    expected=storage_helper_request(context['lock']['host_id'],action,opening['image'],mountpoint,
                                    request['passphrase'].encode('ascii'))
    if json_bytes(request)!=json_bytes(expected):raise ValueError('helper open request changed its original source, mountpoint or phase')
    return opening


class HelperOpenObserverClient(HelperCreateObserverClient):
    kind='open'

    def _activity(self,value):
        opening=validate_helper_open_context(value)
        if opening['source']['uid']!=self.context['lock']['uid']:
            raise ValueError('helper open source belongs to a different assigned user')
        return opening

    def _ready_frame(self,value):
        return helper_open_ready_valid(value,self.context,self.guardian,self.launcher,self.deadline_text)

    def _completed_frame(self,value):
        return helper_open_completed_valid(value,self.context,self.operation_context,self.ready)

    def _source(self):
        return administrator_helper_open_observer_source()

    def _request(self):
        return super()._request()|{name:self.operation_context[name] for name in ('source','phase')}
