/* SPDX-License-Identifier: CDDL-1.0 */
/* Private to libdiskmgt/diskutil.c in the Lurker macOS zpool build. */
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

/*
 * diskutil emits a plist on stdout, sometimes larger than the pipe itself.
 * Consume both pipes while it runs. Keep only a complete, successful plist.
 * The enclosing create supervisor owns the deadline and the process group.
 */
static int
run_command(char *argv[], unsigned char **output, size_t *length)
{
	const size_t limit = 16 * 1024 * 1024;
	int fd[4] = {-1, -1, -1, -1};
	unsigned char *data = NULL;
	size_t used = 0, capacity = 0;
	posix_spawn_file_actions_t actions;
	char *env[] = {"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", NULL};
	pid_t pid = -1;
	int status, ok = 0;

	*output = NULL;
	*length = 0;
	if (pipe(fd) || pipe(fd + 2) || fd[0] <= STDERR_FILENO ||
	    posix_spawn_file_actions_init(&actions) != 0)
		goto done;
	int err = posix_spawn_file_actions_adddup2(&actions, fd[1], STDOUT_FILENO);
	if (!err)
		err = posix_spawn_file_actions_adddup2(&actions, fd[3], STDERR_FILENO);
	for (int i = 0; !err && i < 4; ++i)
		err = posix_spawn_file_actions_addclose(&actions, fd[i]);
	if (!err)
		err = posix_spawn(&pid, argv[0], &actions, NULL, argv, env);
	posix_spawn_file_actions_destroy(&actions);
	if (err)
		goto done;
	close(fd[1]);
	close(fd[3]);
	fd[1] = fd[3] = -1;

	struct pollfd pipes[] = {{fd[0], POLLIN, 0}, {fd[2], POLLIN, 0}};
	while (pipes[0].fd >= 0 || pipes[1].fd >= 0) {
		if (poll(pipes, 2, -1) < 0) {
			if (errno == EINTR)
				continue;
			goto abort_child;
		}
		for (int i = 0; i < 2; i++) {
			unsigned char buf[16384];
			if (!pipes[i].revents)
				continue;
			ssize_t n = read(pipes[i].fd, buf, sizeof (buf));
			if (n < 0) {
				if (errno == EINTR)
					continue;
				goto abort_child;
			}
			if (n == 0) {
				pipes[i].fd = -1;
				continue;
			}
			if (i != 0)
				continue;
			if ((size_t)n > limit - used)
				goto abort_child;
			if (used + n > capacity) {
				capacity = capacity ? capacity * 2 : sizeof (buf);
				unsigned char *p = realloc(data, capacity);
				if (!p)
					goto abort_child;
				data = p;
			}
			memcpy(data + used, buf, n);
			used += n;
		}
	}
	ok = 1;
abort_child:
	if (!ok)
		kill(pid, SIGKILL);
	while (waitpid(pid, &status, 0) < 0) {
		if (errno != EINTR) {
			ok = 0;
			break;
		}
	}
	if (ok && used && WIFEXITED(status) && WEXITSTATUS(status) == 0) {
		*output = data;
		*length = used;
		data = NULL;
	}
done:
	for (int i = 0; i < 4; ++i)
		if (fd[i] >= 0)
			close(fd[i]);
	free(data);
	return (*output != NULL);
}
