"""Fixed metadata channel for one persistent helper-open lifetime observer."""

import inspect

from .linux_helper_observer_channel import helper_observer_frame, read_helper_observer_initial, serve_helper_lifetime_observer
from .linux_helper_open_lifetime import HelperOpenLifetime, helper_open_lifetime_primitives_source


def serve_helper_open_observer(packet,control_fd=0,output_fd=1):
    return serve_helper_lifetime_observer(packet,HelperOpenLifetime,'helper-open',control_fd,output_fd)


def administrator_helper_open_observer_source():
    source=helper_open_lifetime_primitives_source()+'\n'
    source+='\n'.join(inspect.getsource(function) for function in
        (helper_observer_frame,read_helper_observer_initial,serve_helper_lifetime_observer,serve_helper_open_observer))
    source+='''
try:
 packet=read_helper_observer_initial(0)
except BaseException as error:
 helper_observer_frame(1,{'schema':1,'state':'refused','error_type':type(error).__name__,
  'error':'helper open observer initial frame refused','retained':False,'resources_unproven':True,'pending':[]})
 raise SystemExit(1)
raise SystemExit(serve_helper_open_observer(packet))
'''
    if len(source.encode())>=128*1024:raise ValueError('helper open observer program exceeds its byte bound')
    return source
