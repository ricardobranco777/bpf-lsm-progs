// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "common.bpf.h"

#define CAP_FSETID	4
#define EPERM	1
#define S_ISUID	0004000
#define S_ISGID	0002000
#define S_IFMT	0170000
#define S_IFDIR	0040000
#define __O_TMPFILE	020000000

char LICENSE[] SEC("license") = "Dual BSD/GPL";

static __always_inline void log_deny(const char *prog, umode_t mode,
				      bool is_dir, bool privileged)
{
#if LOGGING
	__u64 uid_gid = bpf_get_current_uid_gid();
	uid_t uid = uid_gid;
	gid_t gid = uid_gid >> 32;
	struct task_struct *task = bpf_get_current_task_btf();
	pid_t ppid = BPF_CORE_READ(task, real_parent, tgid);
	unsigned int userns = BPF_CORE_READ(task, cred, user_ns, ns.inum);
	char comm[16], pcomm[16];

	bpf_get_current_comm(&comm, sizeof(comm));
	BPF_CORE_READ_STR_INTO(&pcomm, task, real_parent, comm);
	sanitize_comm(comm, sizeof(comm));
	sanitize_comm(pcomm, sizeof(pcomm));

	/* Keep comm & pcomm last so they can't spoof previous fields. */
	bpf_printk("%s: denied mode=%x dir=%d userns=%u privileged=%d "
		   "pid=%d uid=%d gid=%d ppid=%d cgroup=%llu pcomm=%s comm=%s",
		   prog, mode, is_dir, userns, privileged,
		   bpf_get_current_pid_tgid() >> 32,
		   uid, gid, ppid, bpf_get_current_cgroup_id(), pcomm, comm);
#endif
}

static __always_inline int deny_setuid_mode(const char *prog, umode_t mode,
					     bool is_dir, int ret)
{
	if (ret != 0)
		return ret;

	umode_t forbidden = is_dir ? S_ISUID : (S_ISUID | S_ISGID);
	if (!(mode & forbidden))
		return 0;

	/*
	 * Exempt CAP_FSETID in the init user namespace, not real UID 0:
	 * smbd and proftpd keep real UID 0 when they act for a client.
	 */
	struct task_struct *task = bpf_get_current_task_btf();
	const struct cred *cred = BPF_CORE_READ(task, cred);
	kernel_cap_t cap_eff = BPF_CORE_READ(cred, cap_effective);
	bool nested = BPF_CORE_READ(cred, user_ns, level) != 0;
	bool privileged = cap_eff.val & (1ULL << CAP_FSETID);

	if (!nested && privileged)
		return 0;

	log_deny(prog, mode, is_dir, privileged);
	return -EPERM;
}

/*
 * chmod/fchmod/fchmodat: setuid/setgid on existing files. setgid on a
 * directory only makes new entries inherit its group -- no privilege
 * escalation risk, so only setuid is restricted there.
 */
SEC("lsm/path_chmod")
int BPF_PROG(setuid_restrict, const struct path *path, umode_t mode, int ret)
{
	umode_t imode = BPF_CORE_READ(path, dentry, d_inode, i_mode);

	return deny_setuid_mode("setuid_restrict.chmod", mode,
				 (imode & S_IFMT) == S_IFDIR, ret);
}

/*
 * open(O_CREAT)/creat: setuid/setgid in initial mode at creation. Always a
 * regular file -- vfs_create() never creates a directory.
 */
SEC("lsm/inode_create")
int BPF_PROG(setuid_restrict_create, struct inode *dir, struct dentry *dentry,
	     umode_t mode, int ret)
{
	return deny_setuid_mode("setuid_restrict.create", mode, false, ret);
}

/*
 * mknod: setuid/setgid on special files. Never a directory -- mknod(2)
 * rejects S_IFDIR.
 */
SEC("lsm/path_mknod")
int BPF_PROG(setuid_restrict_mknod, const struct path *dir,
	     struct dentry *dentry, umode_t mode, unsigned int dev, int ret)
{
	return deny_setuid_mode("setuid_restrict.mknod", mode, false, ret);
}

/*
 * open(O_TMPFILE): setuid/setgid in initial mode. vfs_tmpfile() does not call
 * inode_create, and linkat() can name the file later. Always a regular file.
 */
SEC("lsm/file_open")
int BPF_PROG(setuid_restrict_tmpfile, struct file *file, int ret)
{
	if (ret != 0 || !(file->f_flags & __O_TMPFILE))
		return ret;

	umode_t imode = BPF_CORE_READ(file, f_inode, i_mode);

	return deny_setuid_mode("setuid_restrict.tmpfile", imode, false, ret);
}
