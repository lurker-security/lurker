"""Observe the native exit status of an admitted BSD test process."""


def bsd_process_matches(session, observed, uid):
    if not isinstance(session, dict) or not isinstance(observed, dict):
        return False
    birth = observed.get('birth_sec'), observed.get('birth_usec')
    return (type(uid) is int and uid >= 0 and type(session.get('pid')) is int and session['pid'] > 1
            and type(observed.get('pid')) is int and observed['pid'] == session['pid']
            and all(type(value) is int for value in birth) and birth[0] > 0 and 0 <= birth[1] < 1_000_000
            and session.get('birth') == f'{birth[0]}:{birth[1]}' and observed.get('zombie') is False
            and all(type(observed.get(name)) is int and observed[name] == uid for name in ('uid', 'ruid', 'svuid')))


def observe_bsd_sigkill(pid, revalidate):
    from contextlib import closing
    import os
    import select
    import signal

    if type(pid) is not int or pid <= 1:
        raise ValueError('BSD process loss requires an assigned test PID')
    with closing(select.kqueue()) as exits:
        event = select.kevent(pid, filter=select.KQ_FILTER_PROC,
                              flags=select.KQ_EV_ADD | select.KQ_EV_ONESHOT, fflags=select.KQ_NOTE_EXIT)
        exits.control([event], 0)
        if not revalidate() or exits.control(None, 1, 0):
            raise ValueError('BSD process loss could not revalidate the original live process')
        os.kill(pid, signal.SIGKILL)
        observed = exits.control(None, 1, 8)
        if (len(observed) != 1 or observed[0].ident != pid or not observed[0].fflags & select.KQ_NOTE_EXIT
                or os.waitstatus_to_exitcode(observed[0].data) != -signal.SIGKILL):
            raise ValueError('BSD process loss did not observe SIGKILL for the original process')
    return int(signal.SIGKILL)
