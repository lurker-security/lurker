"""Observe the native exit status of an admitted BSD test process."""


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
