"""Collect bounded log updates without holding a permanent SSH connection."""

import base64
import json
from pathlib import Path
import time

from . import console
from .records import atomic_json, read_json


READ_LOGS = r'''
import base64,json,os,pathlib,stat,sys
root=pathlib.Path(sys.argv[1])
offsets=json.loads(sys.argv[2])
result={'chunks':[], 'progress':{}, 'more':False}
budget=2*1024**2
def logs(directory, depth):
 if depth < 0 or not directory.is_dir() or directory.is_symlink(): return
 for entry in sorted(directory.iterdir()):
  if entry.is_symlink(): continue
  if entry.is_file() and (entry.name.endswith('.log') or entry.parent.name=='logs' and entry.suffix=='.txt'):
   yield entry
  elif entry.is_dir() and entry.name not in {'source','sources','checkout','evidence','downloads','cache'}:
   # The Mac build journal holds each step's native.log one level deeper.
   extra = entry == root/'work/b04/native-build-pipeline'
   yield from logs(entry, depth-1+int(extra))
for path in logs(root, 3):
 name=str(path.relative_to(root))
 try:
  fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
  with os.fdopen(fd,'rb') as stream:
   info=os.fstat(stream.fileno())
   if not stat.S_ISREG(info.st_mode): continue
   offset=offsets.get(name,0)
   if offset>info.st_size: offset=0
   stream.seek(offset)
   data=stream.read(min(budget,256*1024))
   end=stream.tell()
   if data and end<info.st_size and (newline:=data.rfind(b'\n'))>=0:
    data=data[:newline+1]
    end=offset+len(data)
  if data: result['chunks'].append({'path':name,'offset':end,'data':base64.b64encode(data).decode()})
  budget-=len(data)
  if end<info.st_size: result['more']=True
 except (FileNotFoundError,PermissionError): continue
 if budget<=0:
  result['more']=True
  break
progress=root/'progress.json'
if progress.is_file() and not progress.is_symlink() and progress.stat().st_size<=8192:
 result['progress']=json.loads(progress.read_bytes())
print(json.dumps(result))
'''


class HostLogs:
    def __init__(self, output, host, transport, python, remote_root):
        self.output, self.host = output, host
        self.transport, self.python, self.remote_root = transport, python, str(remote_root)
        self.state = output.root / "hosts" / host / "log-offsets.json"
        self.offsets = read_json(self.state) if self.state.exists() else {}
        self.last = float("-inf")
        self.warning = None

    def sync(self, *, final=False):
        if not final and time.monotonic() - self.last < 5:
            return
        self.last = time.monotonic()
        deadline = time.monotonic() + (30 if final else 5)
        try:
            while True:
                response = self.transport.python(self.python, READ_LOGS,
                    [self.remote_root, json.dumps(self.offsets)], timeout=max(0.1, min(5, deadline - time.monotonic())))
                result = json.loads(response.stdout)
                for chunk in result["chunks"]:
                    name = chunk["path"]
                    path = Path(name)
                    if path.is_absolute() or ".." in path.parts:
                        raise ValueError("invalid collected log path")
                    data = base64.b64decode(chunk["data"], validate=True)
                    self.output.detail(self.host, f"--- {self.remote_root}/{name} ---\n" +
                                       data.decode("utf-8", errors="replace"))
                    self.offsets[name] = chunk["offset"]
                atomic_json(self.state, self.offsets)
                progress = result.get("progress", {})
                if progress.get("detail"):
                    self.output.progress(self.host, progress["detail"],
                                         current=progress.get("current"), total=progress.get("total"))
                if not final or not result["more"]:
                    if self.warning:
                        self.output.note("INFO", "Host log collection resumed.", self.host)
                        self.warning = None
                    break
                if time.monotonic() >= deadline:
                    raise TimeoutError("Final log collection reached its 30-second limit; remaining logs stay on the host.")
        except (OSError, RuntimeError, ValueError, KeyError) as error:
            message = f"Host logs are incomplete. Remote logs remain at {self.remote_root}. {console.cause(error)}"
            if message != self.warning:
                self.output.note("WARNING", message, self.host)
                self.warning = message
