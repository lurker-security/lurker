"""Independent observation and collection retries for one detached SSH job."""

from .ssh import RemoteCommandError, RemoteError


def poll(attempt, deadline, *, now, sleep, changed=None):
    """Observe the same job until verified completion or its monotonic deadline.

    The caller bounds each attempt by the remaining time and returns (done, value).
    Only transient transport errors should escape as RemoteError or OSError.
    """
    attempts = 0
    last_contact = None
    last_error = None
    retry_delay = 30
    while now() < deadline:
        attempts += 1
        try:
            done, value = attempt()
        except RemoteCommandError:
            # A reachable host rejected the operation.
            raise
        except (RemoteError, OSError) as error:
            last_error = f"{type(error).__name__}: {error}"
            delay = retry_delay
            retry_delay = min(300, retry_delay * 2)
        else:
            if done:
                return value
            last_contact = now()
            retry_delay = 30
            delay = 5

        remaining = deadline - now()
        if remaining <= 0:
            break
        duration = min(delay, remaining)
        if changed is None:
            sleep(duration)
        else:
            while duration > 0 and not changed():
                step = min(duration, 0.5)
                sleep(step)
                duration -= step

    raise TimeoutError(
        f"SSH polling deadline {deadline} reached, attempts={attempts}, "
        f"last contact={last_contact}, last error={last_error}"
    )
