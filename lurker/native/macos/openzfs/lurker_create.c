/* SPDX-License-Identifier: CDDL-1.0 */
/* Entry point for the signed, non-setuid, create-only macOS zpool. */
#include <fcntl.h>
#include <stdint.h>
#include <libzfs.h>
#include <mach-o/dyld.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include "supervisor.h"

extern int lurker_zpool_main(int, char **);

#define LURKER_ZFS_VERSION "2.4.1-p3"
#define PROGRAM "/Library/Lurker/OpenZFS/zpool-create"

static int
compatible(void)
{
	/* All OpenZFS code is linked into the signed Mach-O. */
	for (uint32_t i = 1; i < _dyld_image_count(); ++i) {
		const char *name = _dyld_get_image_name(i);
		if (!name || (strncmp(name, "/usr/lib/", 9) &&
		    strncmp(name, "/System/Library/", 16)))
			return (0);
	}
	char *kernel = zfs_version_kernel();
	int ok = kernel && !strcmp(kernel, LURKER_ZFS_VERSION) &&
	    !strcmp(zfs_version_userland(), "zfs-" LURKER_ZFS_VERSION);
	free(kernel);
	return (ok);
}

static int
target(int image, const char *name, const char *path, const char *expected)
{
	const char *prefix = image ? "lurker_" : "lurker_qa_";
	if (strncmp(name, prefix, strlen(prefix)))
		return (0);
	name += strlen(prefix);
	struct stat st;
	if (strlen(name) != 32 || strspn(name, "0123456789abcdef") != 32 ||
	    path[0] != '/' || lstat(path, &st))
		return (0);
	/* Recheck the target after authorization, before zpool can write. */
	char identity[80];
	snprintf(identity, sizeof (identity), "%llu:%llu:%llu",
	    (unsigned long long)st.st_dev, (unsigned long long)st.st_ino,
	    (unsigned long long)st.st_rdev);
	if (strcmp(identity, expected))
		return (0);
	if (!image)
		return (S_ISREG(st.st_mode) && st.st_nlink == 1 &&
		    (st.st_mode & 07777) == 0600 && st.st_size == 256 * 1024 * 1024);
	return (S_ISBLK(st.st_mode) && !strncmp(path, "/dev/disk", 9) &&
	    path[9] && strspn(path + 9, "0123456789") == strlen(path + 9));
}

int
main(int argc, char **argv)
{
	if (!compatible()) {
		fprintf(stderr, "Requires matching OpenZFS " LURKER_ZFS_VERSION " driver and libraries\n");
		return (125);
	}
	if (argc == 2 && !strcmp(argv[1], "--check")) {
		puts("lurker-zpool-create-v2 zfs-" LURKER_ZFS_VERSION);
		return (0);
	}
	if (geteuid() != 0 || argc != 5)
		return (125);
	int image = !strcmp(argv[1], "--image");
	if (!image && strcmp(argv[1], "--file"))
		return (125);
	/* Recovery probes this lock before interpreting any partial labels. */
	struct stat owner;
	if (image && (fstat(STDIN_FILENO, &owner) || !S_ISFIFO(owner.st_mode)))
		return (125);
	int guard = open(PROGRAM, O_RDONLY | O_NOFOLLOW);
	if (guard < 0 || flock(guard, LOCK_EX | LOCK_NB) ||
	    !target(image, argv[2], argv[3], argv[4]))
		return (125);
	char *args[] = {"zpool", "create", "-m", "legacy", "-o",
	    "cachefile=none", argv[2], argv[3], NULL};
	/* Finish cancellation before the corresponding 90s / 30s case cuts. */
	return (supervise(lurker_zpool_main, 8, args, image, image ? 60 : 20));
}
