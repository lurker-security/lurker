"""Fixed metadata-only pipe driver for original helper lifetime observers."""

from lurker_lab.suites.bundles import load_json


def helper_observer_frame(descriptor,value):
    import json
    import os
    data=(json.dumps(value,sort_keys=True,allow_nan=False)+'\n').encode('utf-8')
    if len(data)>65536:raise ValueError('helper observer frame exceeds its byte bound')
    pending=memoryview(data)
    while pending:
        count=os.write(descriptor,pending)
        if count<=0:raise ValueError('helper observer output did not advance')
        pending=pending[count:]


def read_helper_observer_initial(descriptor):
    import os
    pending=bytearray()
    while b'\n' not in pending:
        block=os.read(descriptor,min(4096,32769-len(pending)))
        if not block:raise ValueError('helper observer initial frame is incomplete')
        pending.extend(block)
        if len(pending)>32768:raise ValueError('helper observer initial frame exceeds its byte bound')
    frame,_,extra=pending.partition(b'\n')
    if extra:raise ValueError('helper observer received control before readiness')
    return load_json(bytes(frame))


def serve_helper_lifetime_observer(packet,lifetime,scope,control_fd=0,output_fd=1):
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
            raise ValueError('helper observer initial packet has unknown fields')
        remaining=(datetime.fromisoformat(packet['deadline'])-datetime.now(timezone.utc)).total_seconds()
        if not 0<remaining<=600:raise ValueError('helper observer deadline is unavailable or excessive')
        deadline=time.monotonic()+remaining
        observer=lifetime(packet['request'])
        if time.monotonic()>=deadline:raise TimeoutError('helper observer admission exceeded its deadline')
        helper_observer_frame(output_fd,{'schema':1,'state':'ready','scope':scope+'-observer-ready',
            'observer':observer.observer,'guardian':observer.request['guardian'],'launcher':observer.request['launcher'],
            'deadline':packet['deadline']})
        os.set_blocking(control_fd,False);pending=bytearray()
        while True:
            if time.monotonic()>=deadline:raise TimeoutError('helper observer deadline passed')
            observer.advance()
            if time.monotonic()>=deadline:raise TimeoutError('helper observer observation exceeded its deadline')
            ready,_,_=select.select([control_fd],[],[],min(0.01,max(0,deadline-time.monotonic())))
            if not ready:continue
            try:block=os.read(control_fd,4097-len(pending))
            except BlockingIOError:continue
            if not block:raise ValueError('helper observer control closed before finish')
            pending.extend(block)
            if len(pending)>4096:raise ValueError('helper observer finish frame exceeds its byte bound')
            if b'\n' not in pending:continue
            frame,_,extra=pending.partition(b'\n')
            if extra:raise ValueError('helper observer received multiple finish frames')
            control=load_json(bytes(frame))
            if (not isinstance(control,dict) or set(control)!={'schema','action'} or type(control['schema']) is not int
                    or control['schema']!=1 or control['action']!='finish'):
                raise ValueError('helper observer accepts only its fixed finish action')
            proof=observer.finish()
            helper_observer_frame(output_fd,{'schema':1,'state':'completed','observation':proof,
                                                   'retained':False,'resources_unproven':False,'pending':[]})
            return 0
    except BaseException as error:
        pending=observer.pending() if observer is not None else []
        trace=error.__traceback__
        while trace.tb_next is not None:trace=trace.tb_next
        helper_observer_frame(output_fd,{'schema':1,'state':'timeout' if isinstance(error,TimeoutError) else 'refused',
            'error_type':type(error).__name__,'error':'helper observer original lifetime is unproven',
            'retained':bool(pending),'resources_unproven':True,'pending':pending,
            'failure_site':{'function':trace.tb_frame.f_code.co_name,'line':trace.tb_lineno}})
        if observer is not None and pending:
            observer.wait()
            helper_observer_frame(output_fd,{'schema':1,'state':'eventual','original_handles_terminal':True})
        return 1
