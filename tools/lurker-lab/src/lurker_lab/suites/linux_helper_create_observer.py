"""Fixed metadata channel for a persistent helper-create lifetime observer."""

import inspect

from .bundles import load_json
from .linux_helper_create_lifetime import HelperCreateLifetime, helper_create_lifetime_primitives_source


def helper_create_observer_frame(descriptor,value):
    import json
    import os
    data=(json.dumps(value,sort_keys=True,allow_nan=False)+'\n').encode('utf-8')
    if len(data)>65536:raise ValueError('helper create observer frame exceeds its byte bound')
    pending=memoryview(data)
    while pending:
        count=os.write(descriptor,pending)
        if count<=0:raise ValueError('helper create observer output did not advance')
        pending=pending[count:]


def read_helper_create_observer_initial(descriptor):
    import os
    pending=bytearray()
    while b'\n' not in pending:
        block=os.read(descriptor,min(4096,32769-len(pending)))
        if not block:raise ValueError('helper create observer initial frame is incomplete')
        pending.extend(block)
        if len(pending)>32768:raise ValueError('helper create observer initial frame exceeds its byte bound')
    frame,_,extra=pending.partition(b'\n')
    if extra:raise ValueError('helper create observer received control before readiness')
    return load_json(bytes(frame))


def serve_helper_create_observer(packet,control_fd=0,output_fd=1):
    from datetime import datetime,timezone
    import os
    import select
    import time
    observer=None
    try:
        if (not isinstance(packet,dict) or set(packet)!={'schema','request','deadline'}
                or type(packet['schema']) is not int or packet['schema']!=1
                or not isinstance(packet['request'],dict) or not isinstance(packet['deadline'],str)
                or len(packet['deadline'])>64 or not packet['deadline'].endswith('Z')):
            raise ValueError('helper create observer initial packet has unknown fields')
        remaining=(datetime.fromisoformat(packet['deadline'])-datetime.now(timezone.utc)).total_seconds()
        if not 0<remaining<=600:raise ValueError('helper create observer deadline is unavailable or excessive')
        deadline=time.monotonic()+remaining
        observer=HelperCreateLifetime(packet['request'])
        if time.monotonic()>=deadline:raise TimeoutError('helper create observer admission exceeded its deadline')
        helper_create_observer_frame(output_fd,{'schema':1,'state':'ready','scope':'helper-create-observer-ready',
            'observer':observer.observer,'guardian':observer.request['guardian'],'launcher':observer.request['launcher'],
            'deadline':packet['deadline']})
        os.set_blocking(control_fd,False);pending=bytearray()
        while True:
            if time.monotonic()>=deadline:raise TimeoutError('helper create observer deadline passed')
            observer.advance()
            if time.monotonic()>=deadline:raise TimeoutError('helper create observer observation exceeded its deadline')
            ready,_,_=select.select([control_fd],[],[],min(0.01,max(0,deadline-time.monotonic())))
            if not ready:continue
            try:block=os.read(control_fd,4097-len(pending))
            except BlockingIOError:continue
            if not block:raise ValueError('helper create observer control closed before finish')
            pending.extend(block)
            if len(pending)>4096:raise ValueError('helper create observer finish frame exceeds its byte bound')
            if b'\n' not in pending:continue
            frame,_,extra=pending.partition(b'\n')
            if extra:raise ValueError('helper create observer received multiple finish frames')
            control=load_json(bytes(frame))
            if (not isinstance(control,dict) or set(control)!={'schema','action'} or type(control['schema']) is not int
                    or control['schema']!=1 or control['action']!='finish'):
                raise ValueError('helper create observer accepts only its fixed finish action')
            proof=observer.finish()
            helper_create_observer_frame(output_fd,{'schema':1,'state':'completed','observation':proof,
                                                   'retained':False,'resources_unproven':False,'pending':[]})
            return 0
    except BaseException as error:
        pending=observer.pending() if observer is not None else []
        helper_create_observer_frame(output_fd,{'schema':1,'state':'timeout' if isinstance(error,TimeoutError) else 'refused',
            'error_type':type(error).__name__,'error':'helper create original lifetime is unproven',
            'retained':bool(pending),'resources_unproven':True,'pending':pending})
        if observer is not None and pending:
            observer.wait()
            helper_create_observer_frame(output_fd,{'schema':1,'state':'eventual','original_handles_terminal':True})
        return 1


def administrator_helper_create_observer_source():
    source=helper_create_lifetime_primitives_source()+'\n'
    source+='\n'.join(inspect.getsource(function) for function in
                      (helper_create_observer_frame,read_helper_create_observer_initial,serve_helper_create_observer))
    source+='''
try:
 packet=read_helper_create_observer_initial(0)
except BaseException as error:
 helper_create_observer_frame(1,{'schema':1,'state':'refused','error_type':type(error).__name__,
  'error':'helper create observer initial frame refused','retained':False,'resources_unproven':True,'pending':[]})
 raise SystemExit(1)
raise SystemExit(serve_helper_create_observer(packet))
'''
    if len(source.encode())>=128*1024:raise ValueError('helper create observer program exceeds its byte bound')
    return source
