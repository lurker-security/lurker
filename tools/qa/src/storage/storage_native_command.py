"""Frozen administrator command supervision with private input and withheld output."""

from lurker_lab.suites.linux.linux_guard import root_path,save_record

_storage_children=[]


def storage_native_command(journal, label, argv, secret=None, timeout=120, *, allow_executable_hardlinks=False):
    from datetime import datetime,timezone
    import json
    import os
    from pathlib import Path
    import re
    import subprocess
    import sys
    import time

    if (os.geteuid()!=0 or not isinstance(argv,list) or not argv or any(not isinstance(v,str) or '\0' in v for v in argv)
            or not isinstance(label,str) or re.fullmatch('[a-z0-9][a-z0-9-]{0,95}',label) is None
            or type(timeout) is not int or not 1<=timeout<=600
            or type(allow_executable_hardlinks) is not bool
            or (secret is not None and (type(secret) is not bytes or not 16<=len(secret)<=64
                                       or any(v<32 or v>126 for v in secret)))):
        raise ValueError('native storage command has invalid private inputs')
    executable=root_path(argv[0],single=False) if allow_executable_hardlinks else root_path(argv[0])
    python=root_path(Path(sys.executable).resolve(strict=True))
    journal=root_path(journal,True)
    if str(executable)!=argv[0]:raise ValueError('native storage command executable is not canonical')
    if secret is not None:
        forms=(secret.decode('ascii'),json.dumps(secret.decode('ascii'))[1:-1])
        if any(form in value for form in forms for value in [*argv,str(journal),label,str(python)]):
            raise ValueError('native storage credential occurs in public command metadata')
    root=journal/label;root.mkdir(mode=0o700)
    beginning=time.monotonic()
    save_record(root/'intent.json',{'schema':1,'argv':argv,'started':datetime.now(timezone.utc).isoformat(),
                                   'timeout_seconds':timeout,'stdin':'private-pipe' if secret is not None else 'closed',
                                   'output':'withheld'})
    gate_in,gate_out=os.pipe()
    bootstrap='''import os,sys
gate=int(sys.argv[1])
if os.read(gate,1)!=b'X':os._exit(125)
os.close(gate)
try:os.execve(sys.argv[2],sys.argv[2:],os.environ)
except BaseException:os._exit(127)
'''
    process=None
    try:
        environment={'HOME':str(root),'TMPDIR':str(root),'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C','LANG':'C','TZ':'UTC'}
        process=subprocess.Popen([str(python),'-I','-S','-B','-c',bootstrap,str(gate_in),*argv],
                                  stdin=subprocess.PIPE if secret is not None else subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env=environment,cwd=root,
                                  pass_fds=(gate_in,),start_new_session=True,close_fds=True)
        _storage_children.append(process);os.close(gate_in);gate_in=None
        save_record(root/'pid.json',{'pid':process.pid})
        birth=subprocess.run(['/bin/ps','-p',str(process.pid),'-o','lstart='],stdin=subprocess.DEVNULL,
                             capture_output=True,text=True,env=environment)
        if birth.returncode!=0 or not birth.stdout.strip() or birth.stderr:
            raise ValueError('native storage command lacks its original process birth')
        identity={'pid':process.pid,'signature':birth.stdout.strip(),'signature_tz':'UTC'}
        save_record(root/'process.json',identity)
        input_complete=True
        if secret is not None:
            try:process.stdin.write(secret);process.stdin.close()
            except BrokenPipeError:input_complete=False
        if not input_complete:raise ValueError('native storage command input closed before dispatch')
        os.write(gate_out,b'X');os.close(gate_out);gate_out=None
        try:code=process.wait(timeout=max(0,timeout-(time.monotonic()-beginning)))
        except subprocess.TimeoutExpired:
            save_record(root/'observation.json',{'schema':1,'state':'timeout','process':identity,'exit':None})
            code=process.wait()  # Keep the original process; never signal or restart it.
            save_record(root/'eventual.json',{'schema':1,'process':identity,'exit':code})
            raise RuntimeError('native storage command exceeded its original observation deadline')
        result={'schema':1,'state':'completed','process':identity,'exit':code,'input_complete':input_complete}
        save_record(root/'observation.json',result)
        if code!=0:raise RuntimeError('native storage command failed')
        return result
    finally:
        if gate_in is not None:os.close(gate_in)
        if gate_out is not None:os.close(gate_out)
        if process is not None:
            if process.stdin is not None and not process.stdin.closed:
                try:process.stdin.close()
                except BrokenPipeError:pass
            process.wait()
