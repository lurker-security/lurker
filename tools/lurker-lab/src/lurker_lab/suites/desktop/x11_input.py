"""Construct fixed desktop input commands; typed bytes remain private stdin."""

from dataclasses import dataclass, field
from pathlib import PurePosixPath
import re


KEYS={'tab':'Tab','reverse-tab':'shift+Tab','return':'Return','escape':'Escape',
      'backspace':'BackSpace','select-all':'ctrl+a','copy':'ctrl+c','up':'Up','down':'Down','home':'Home','end':'End',
      'create-view':'ctrl+1','manage-view':'ctrl+2','submit-form':'ctrl+Return'}


@dataclass(frozen=True)
class X11InputCommand:
    argv: tuple[str,...]
    stdin: bytes | None = field(default=None,repr=False)


def x11_input_command(tool,window,request):
    """Require a fresh owned-window snapshot; this builder proves no UI outcome.

    The desktop guardian must verify the original app, display and tool before
    dispatch. Keep stdin and all native output in memory. Retain original process
    handles on timeout. Never serialize this object as public evidence.
    """
    if (not isinstance(tool,str) or not tool.startswith('/') or tool.startswith('//')
            or str(PurePosixPath(tool))!=tool or '..' in PurePosixPath(tool).parts
            or any(ord(char)<32 for char in tool) or PurePosixPath(tool).name!='xdotool'
            or not isinstance(window,dict) or set(window)!={'found','pid','window','visible','width','height','completed'}
            or any(window[name] is not True for name in ('found','visible','completed'))
            or type(window['pid']) is not int or not 1<window['pid']<=2147483647
            or not isinstance(window['window'],str) or re.fullmatch(r'0x[1-9a-f][a-f0-9]{0,7}',window['window']) is None
            or any(type(window[name]) is not int or not 300<=window[name]<=4096 for name in ('width','height'))
            or not isinstance(request,dict) or not isinstance(request.get('action'),str)):
        raise ValueError('desktop input requires its fixed tool and complete owned-window snapshot')
    action=request['action'];expected={'action'};stdin=None
    argv=[tool,'windowfocus','--sync',window['window']]
    if action=='focus':pass
    elif action=='text':
        expected.add('text');stdin=request.get('text')
        if type(stdin) is not bytes or not 1<=len(stdin)<=4096 or any(char<32 or char>126 for char in stdin):
            raise ValueError('desktop typing requires bounded printable private bytes')
        # An empty window stack makes type use XTEST. --window would instead
        # select XSendEvent. No typed byte or credential file enters argv.
        argv+=['type','--clearmodifiers','--delay','8','--file','-']
    elif action=='key':
        expected.add('key');key=request.get('key')
        if not isinstance(key,str) or key not in KEYS:raise ValueError('desktop input key is outside its fixed list')
        argv+=['key','--clearmodifiers','--delay','8',KEYS[key]]
    elif action in {'click','scroll'}:
        expected.update({'x','y'})
        if any(type(request.get(name)) is not int or not 0<=request[name]<window[dimension]
               for name,dimension in (('x','width'),('y','height'))):
            raise ValueError('desktop pointer coordinates are outside the original window')
        argv+=['mousemove','--sync','--window',window['window'],str(request['x']),str(request['y'])]
        if action=='click':argv+=['click','1']
        else:
            expected.update({'direction','count'})
            if (not isinstance(request.get('direction'),str) or request['direction'] not in {'up','down'}
                    or type(request.get('count')) is not int or not 1<=request['count']<=10):
                raise ValueError('desktop scroll differs from its fixed direction or bound')
            argv+=['click','--repeat',str(request['count']),'--delay','20','4' if request['direction']=='up' else '5']
    else:raise ValueError('desktop input action is outside its fixed list')
    if set(request)!=expected:raise ValueError('desktop input request has unknown or missing fields')
    return X11InputCommand(tuple(argv),stdin)
