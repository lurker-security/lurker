"""Fixed command/privacy controls; these do not prove desktop input delivery."""

import unittest

from lurker_lab.suites.desktop.x11_input import KEYS,x11_input_command


class X11InputCommandControls(unittest.TestCase):
    def setUp(self):
        self.window={'found':True,'pid':123,'window':'0xabc','visible':True,'width':1340,'height':860,'completed':True}
        self.tool='/usr/bin/xdotool'

    def command(self,request):return x11_input_command(self.tool,self.window,request)

    def test_private_text_reaches_only_stdin_with_no_temporary_file_or_explicit_send_event_window(self):
        secret=b'Private-X11-Secret-47119!_-'
        command=self.command({'action':'text','text':secret})
        self.assertEqual(command.stdin,secret);self.assertNotIn(secret.decode(),repr(command))
        self.assertEqual(command.argv,(self.tool,'windowfocus','--sync','0xabc','type','--clearmodifiers','--delay','8','--file','-'))
        self.assertNotIn('--window',command.argv)
        with self.assertRaises(AttributeError):command.stdin=b'replacement'

    def test_only_fixed_released_key_sequences_are_available(self):
        for key,native in KEYS.items():
            command=self.command({'action':'key','key':key})
            self.assertIsNone(command.stdin);self.assertEqual(command.argv[-5:],('key','--clearmodifiers','--delay','8',native))
        for key in ('exec','keydown','ctrl+alt+Delete',[],None):
            with self.assertRaises(ValueError):self.command({'action':'key','key':key})

    def test_pointer_coordinates_are_relative_to_the_observed_window(self):
        command=self.command({'action':'click','x':20,'y':30})
        self.assertEqual(command.argv[-8:],('mousemove','--sync','--window','0xabc','20','30','click','1'))
        self.assertIsNone(command.stdin)
        for x,y in ((-1,0),(1340,0),(0,860),(True,0),(0,1.5)):
            with self.assertRaises(ValueError):self.command({'action':'click','x':x,'y':y})

    def test_desktop_view_and_submit_shortcuts_are_fixed_released_key_commands(self):
        for name, native in (('create-view', 'ctrl+1'), ('manage-view', 'ctrl+2'), ('submit-form', 'ctrl+Return')):
            command = self.command({'action': 'key', 'key': name})
            self.assertEqual(command.argv[-1], native)
            self.assertNotIn('--window', command.argv)
            self.assertIsNone(command.stdin)

    def test_scroll_direction_and_repetition_are_bounded(self):
        for direction,button in (('up','4'),('down','5')):
            command=self.command({'action':'scroll','x':20,'y':30,'direction':direction,'count':2})
            self.assertEqual(command.argv[-6:],('click','--repeat','2','--delay','20',button))
        for change in ({'count':True},{'count':11},{'count':0},{'direction':'left'}):
            with self.assertRaises(ValueError):self.command({'action':'scroll','x':20,'y':30,'direction':'down','count':1}|change)

    def test_unknown_fields_or_actions_cannot_become_an_arbitrary_command(self):
        for request in ({'action':'exec','command':'arbitrary'},{'action':'focus','text':b'private'},
                        {'action':'text','text':b'private','file':'/tmp/credential'},{'action':[]},None):
            with self.assertRaises(ValueError):self.command(request)

    def test_incomplete_hidden_or_changed_window_metadata_refuses_before_dispatch(self):
        for change in ({'found':False},{'pid':True},{'window':'0x0'},{'window':'relative'},{'visible':False},
                       {'width':True},{'height':4097},{'completed':False},{'extra':'unknown'}):
            with self.subTest(change=change),self.assertRaises(ValueError):
                x11_input_command(self.tool,self.window|change,{'action':'focus'})

    def test_unbounded_control_or_nonprintable_text_is_not_admitted(self):
        for text in ('a',b'',b'a'*4097,b'line\nnext',b'\0',b'\x7f',b'\xff'):
            with self.assertRaises(ValueError):self.command({'action':'text','text':text})
        self.assertEqual(self.command({'action':'text','text':b'8'}).stdin,b'8')

    def test_tool_path_is_explicit_and_cannot_contain_options_or_parent_traversal(self):
        for tool in ('xdotool','/usr/bin/other','/usr/bin/../bin/xdotool','//usr/bin/xdotool','/usr/bin/xdotool\n'):
            with self.assertRaises(ValueError):x11_input_command(tool,self.window,{'action':'focus'})


if __name__=='__main__':unittest.main()
