/* Exercise the patched private API 29 adapter before publishing it.
 * No device, mount or filesystem worker is involved. */
#include <assert.h>
#include <limits.h>
#include <puffs.h>
#include <puffs_priv.h>
#include "refuse.c"

static int opens, releases, file_syncs, dir_syncs;
static int open_result, sync_result, want_data;
static uint64_t want_handle;
static const char *want_path;

static int
test_open(const char *path, struct fuse_file_info *fi)
{
	assert(path && strcmp(path, want_path) == 0);
	assert(fi && fi->fh == 0);
	opens++;
	fi->fh = want_handle;
	return open_result;
}

static int
test_release(const char *path, struct fuse_file_info *fi)
{
	assert(path && strcmp(path, want_path) == 0);
	assert(fi && fi->fh == want_handle);
	releases++;
	return 0;
}

static int
check_sync(const char *path, int data, struct fuse_file_info *fi)
{
	assert(path && strcmp(path, want_path) == 0);
	assert(fi && fi->fh == want_handle && data == want_data);
	assert(fuse_get_context()->uid == geteuid());
	assert(fuse_get_context()->gid == getegid());
	return sync_result;
}

static int
file_sync(const char *path, int data, struct fuse_file_info *fi)
{
	file_syncs++;
	return check_sync(path, data, fi);
}

static int
dir_sync(const char *path, int data, struct fuse_file_info *fi)
{
	dir_syncs++;
	return check_sync(path, data, fi);
}

int
main(int argc, char **argv)
{
	struct fuse_operations_v29 op = {
		.open = test_open, .opendir = test_open,
		.release = test_release, .releasedir = test_release,
		.fsync = file_sync, .fsyncdir = dir_sync,
	};
	char *opts[] = {"control", "-ofsname=control,default_permissions", NULL};
	struct fuse_args args = FUSE_ARGS_INIT(2, opts);
	struct puffs_kcred kc = { .pkcr_type = PUFFCRED_TYPE_UUC };
	const struct puffs_cred *cr = (const void *)&kc;
	struct refusenode rn = {0};
	struct puffs_node pn = { .pn_data = &rn };

	assert(argc == 2 && strcmp(argv[1], getprogname()) == 0);
	assert(refuse_access_policy_version() == 2 && refuse_cryfs_sync_version() == 1);
	bool cryfs = strcmp(argv[1], "cryfs") == 0;
	if (cryfs) {
		assert(__fuse_new(&args, &op, 28, NULL) == NULL);
		op.fsyncdir = NULL;
		assert(__fuse_new(&args, &op, 29, NULL) == NULL);
		op.fsyncdir = dir_sync;
	}
	struct fuse *f = __fuse_new(&args, &op, 29, NULL);
	assert(f && f->default_permissions && !f->allow_other && !f->allow_root);
	struct puffs_usermount *pu = f->pu;
	struct puffs_ops *ops = &pu->pu_ops;
	assert(!!pu->pu_kargp->pa_vnopmask[PUFFS_VN_FSYNC] == cryfs);
	assert((ops->puffs_node_fsync != NULL) == cryfs);
	kc.pkcr_uuc.cr_uid = geteuid();
	kc.pkcr_uuc.cr_gid = getegid();
	pn.pn_va.va_type = VREG;
	pn.pn_po.po_path = "/file";
	want_path = "/file";
	if (!cryfs) {
		assert(strcmp(argv[1], "mount.exfat-fuse") == 0);
		assert(!ops->puffs_node_open(pu, &pn, 1, cr));
		assert(exfat_open_file(&pn));
		assert(!ops->puffs_node_close(pu, &pn, 0, cr));
		assert(!exfat_open_file(&pn));
		return 0;
	}

	int (*sync_node)(struct puffs_usermount *, void *, const struct puffs_cred *,
	    int, off_t, off_t) = ops->puffs_node_fsync;
	rn.file_info.fh = 999; /* Released create handle. */
	want_handle = 42;
	open_result = -EACCES;
	assert(ops->puffs_node_open(pu, &pn, 1, cr) == EACCES);
	assert(sync_node(pu, &pn, cr, 0, 0, 0) == EBADF);
	open_result = 0;
	assert(!ops->puffs_node_open(pu, &pn, 1, cr));
	assert(!ops->puffs_node_open(pu, &pn, 1, cr));
	assert(opens == 2 && !exfat_open_file(&pn));
	assert(!ops->puffs_node_close(pu, &pn, 0, cr) && releases == 0);
	pn.pn_po.po_path = "/moved/file";
	want_path = "/moved/file";
	assert(!sync_node(pu, &pn, cr, 0, 1, 42) && file_syncs == 1);
	want_data = 1;
	sync_result = -ENOSPC;
	assert(sync_node(pu, &pn, cr, PUFFS_FSYNC_DATAONLY, 0, 0) == ENOSPC);
	assert(file_syncs == 2 && dir_syncs == 0);
	kc.pkcr_uuc.cr_uid ^= 1;
	assert(sync_node(pu, &pn, cr, 0, 0, 0) == EACCES);
	kc.pkcr_uuc.cr_uid = geteuid();
	assert(!ops->puffs_node_close(pu, &pn, 0, cr) && releases == 1);
	assert(sync_node(pu, &pn, cr, 0, 0, 0) == EBADF);
	assert(ops->puffs_node_close(pu, &pn, 0, cr) == EBADF);

	want_handle = 0; /* Zero is a valid descriptor. */
	want_data = sync_result = 0;
	assert(!ops->puffs_node_open(pu, &pn, 1, cr));
	assert(!sync_node(pu, &pn, cr, 0, 0, 0) && file_syncs == 3);
	assert(!ops->puffs_node_close(pu, &pn, 0, cr));
	pn.pn_va.va_type = VDIR;
	for (int root = 0; root < 2; root++) {
		pn.pn_po.po_path = root ? "/" : "/payload";
		want_path = pn.pn_po.po_path;
		assert(!ops->puffs_node_open(pu, &pn, 1, cr));
		sync_result = 0;
		assert(!sync_node(pu, &pn, cr, 0, 0, 0));
		sync_result = -ENOSYS;
		assert(sync_node(pu, &pn, cr, 0, 0, 0) == ENOSYS);
		sync_result = 1;
		assert(sync_node(pu, &pn, cr, 0, 0, 0) == EIO);
		sync_result = INT_MIN;
		assert(sync_node(pu, &pn, cr, 0, 0, 0) == EIO);
		assert(!ops->puffs_node_close(pu, &pn, 0, cr));
	}
	assert(!ops->puffs_node_open(pu, &pn, 1, cr));
	assert(sync_node(pu, &pn, NULL, 0, 0, 0) == EACCES);
	assert(sync_node(pu, NULL, cr, 0, 0, 0) == EBADF);
	rn.opencount = 0;
	assert(sync_node(pu, &pn, cr, 0, 0, 0) == EBADF);
	rn.opencount = 1;
	rn.flags &= ~RN_OPEN;
	assert(sync_node(pu, &pn, cr, 0, 0, 0) == EBADF);
	rn.flags |= RN_OPEN;
	pn.pn_va.va_type = VLNK;
	assert(sync_node(pu, &pn, cr, 0, 0, 0) == EOPNOTSUPP);
	pn.pn_va.va_type = VDIR;
	pn.pn_po.po_path = NULL;
	assert(sync_node(pu, &pn, cr, 0, 0, 0) == ESTALE);
	pn.pn_po.po_path = "relative";
	assert(sync_node(pu, &pn, cr, 0, 0, 0) == ESTALE);
	pn.pn_po.po_path = "/";
	assert(!ops->puffs_node_close(pu, &pn, 0, cr));
	assert(!ops->puffs_fs_sync(pu, 0, cr));
	assert(file_syncs == 3 && dir_syncs == 8);
	return 0;
}
