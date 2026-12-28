/* SPDX-License-Identifier: CDDL-1.0 */
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t cancelled;

static void
cancel_create(int sig)
{
	cancelled = sig;
}

/*
 * Run inside the administrator-authorized process. An unprivileged caller
 * cannot reliably signal a root zpool through sudo. Keep the group leader
 * unreaped until the last group signal, so the PGID cannot be recycled.
 * The login process holds the write end of an otherwise empty pipe.
 */
static int
supervise(int (*worker)(int, char **), int argc, char **argv, int watch,
    int seconds)
{
	struct pollfd owner = {watch ? STDIN_FILENO : -1, POLLIN, 0};
	struct timespec start, now;
	if (signal(SIGHUP, cancel_create) == SIG_ERR ||
	    signal(SIGINT, cancel_create) == SIG_ERR ||
	    signal(SIGTERM, cancel_create) == SIG_ERR ||
	    signal(SIGCHLD, SIG_DFL) == SIG_ERR ||
	    clock_gettime(CLOCK_MONOTONIC, &start) || poll(&owner, 1, 0))
		return (125);

	pid_t pid = fork();
	if (pid < 0)
		return (125);
	if (!pid) {
		if (setpgid(0, 0) < 0)
			_exit(125);
		signal(SIGHUP, SIG_DFL);
		signal(SIGINT, SIG_DFL);
		signal(SIGTERM, SIG_DFL);
		return (worker(argc, argv));
	}
	int status;
	if (setpgid(pid, pid) < 0 && getpgid(pid) != pid) {
		kill(pid, SIGKILL);
	} else {
		while (!cancelled) {
			pid_t exited = waitpid(pid, &status, WNOHANG);
			if (exited == pid)
				return (WIFEXITED(status) ? WEXITSTATUS(status) : 125);
			if (exited < 0 && errno != EINTR)
				return (125);
			if (clock_gettime(CLOCK_MONOTONIC, &now) ||
			    now.tv_sec - start.tv_sec >= seconds ||
			    poll(&owner, 1, 50) != 0)
				break;
		}
		kill(-pid, SIGTERM);
		poll(NULL, 0, 300);
		kill(-pid, SIGKILL);
	}
	while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
		;
	/* A disconnected stderr may raise SIGPIPE. Report only after cleanup. */
	fprintf(stderr, "OpenZFS create cancelled or timed out\n");
	return (124);
}
