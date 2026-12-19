/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef LURKER_LUKS_STORAGE_H
#define LURKER_LUKS_STORAGE_H

#include <stddef.h>
#include <stdint.h>

/*
 * The caller owns a pinned regular file under exclusive flock. Hold it until
 * after storage_close. The credential is borrowed only during storage_open.
 * All errors are negative errno. Offsets are relative to the clear payload.
 * Serialize all requests, including whole-unit read/modify/write, and sync
 * the backing descriptor at barriers and before close.
 */
struct storage;
/* Before Landlock, after identity validation and before credential input. */
int storage_prepare(void);
int storage_open(struct storage **out, int fd, int version, const void *secret, size_t len);
uint64_t storage_size(const struct storage *s);
uint32_t storage_unit(const struct storage *s);
int storage_read(struct storage *s, uint64_t offset, void *buffer, size_t len);
int storage_write(struct storage *s, uint64_t offset, const void *buffer, size_t len);
void storage_close(struct storage *s);

#endif
