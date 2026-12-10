"""What a test that forks needs: the children it leaves, and an end.

A forked child keeps the test's stdout open, so a suite that reads the output waits for that child,
not only for the test. So no child may outlive the test, and no read may wait for a byte a dead
process will never send: every process closes the pipe ends it does not use, and a test that can
wait on a child arms expire().
"""
import os
import signal

children = []


def fork():
    """os.fork(), the child remembered so that the deadline below can kill it."""
    pid = os.fork()
    if pid:
        children.append(pid)
    else:
        signal.signal(signal.SIGALRM, signal.SIG_DFL)  # the deadline is this process's, a child's alarm its own
    return pid


def expire(seconds):
    """The test ends after `seconds`: a FAIL line, the children killed, exit 1."""
    def expired(signum, frame):
        print("FAIL no answer in %d s: the test is stopped here" % seconds, flush=True)
        for pid in children:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        os._exit(1)

    signal.signal(signal.SIGALRM, expired)
    signal.alarm(seconds)
