/*
 *   VUOS: view OS project
 *   Copyright (C) 2017-2023 Renzo Davoli <renzo@cs.unibo.it>, Antonio Cardace <anto.cardace@gmail.com>
 *   VirtualSquare team.
 *
 *   This program is free software: you can redistribute it and/or modify
 *   it under the terms of the GNU General Public License as published by
 *   the Free Software Foundation, either version 2 of the License, or
 *   (at your option) any later version.
 *
 *   This program is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *   GNU General Public License for more details.
 *
 *   You should have received a copy of the GNU General Public License
 *   along with this program.  If not, see <http://www.gnu.org/licenses/>.
 *
 */

#include <unistd.h>
#include <stdlib.h>
#include <fcntl.h>
#include <errno.h>
#include <limits.h>
#include <string.h>
#include <utime.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <sys/sysmacros.h>
#include <stdio.h>

#include <vu_log.h>
#include <xcommon.h>
#include <r_table.h>
#include <umvu_peekpoke.h>
#include <hashtable.h>
#include <arch_table.h>
#include <vu_fd_table.h>
#include <vu_file_table.h>
#include <vu_fs.h>
#include <syscall_defs.h>
#include <vu_execute.h>
#include <service.h>
#include <path_utils.h>
#include <canonicalize.h>
#include <vu_wrapper_utils.h>
#include <vu_access_emu.h>

/* several similar system calls are processed by the same wrapper.
 * e.g. lstat stat fstat fstatat/newfstatat use the same wrapper.
 * the arg, fetching section of the wrapper takes the specific arguments of each system call */
/* lstat stat fstat fstatat/newfstatat */
void wi_lstat(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	if (ht) {
		/* standard args */
		int nested = sd->extra->nested;
		int syscall_number = sd->syscall_number;
		int ret_value;
		/* args */
		syscall_arg_t bufaddr;
		int flags = AT_SYMLINK_NOFOLLOW;
		int sfd = -1;
		void *private = NULL;
		/* local bufs */
		struct vu_stat *statbuf;
		/* fetch args */
		switch (syscall_number) {
			case __NR_stat:
			case __NR_lstat:
				bufaddr = sd->syscall_args[1];
				break;
			case __NR_fstat:
				bufaddr = sd->syscall_args[1];
				sfd = sd->syscall_args[0];
				sfd = (vu_fd_get_sfd(sfd, &private, nested));
				break;
			case __NR_fstatat:
			case __NR_newfstatat:
				bufaddr = sd->syscall_args[2];
				flags |= sd->syscall_args[3];
				break;
			default: default_nosys(sd);
		}
		vu_alloc_local_arg(bufaddr, statbuf, sizeof(*statbuf), nested);
		/* call */
		sd->action = SKIPIT;
		ret_value = service_syscall(ht, __VU_lstat)(sd->extra->mpath, statbuf, flags, sfd, private);
		if (ret_value < 0) {
			sd->ret_value = -errno;
			return;
		}
		/* update st_size of currently open files */
		if (S_ISREG(statbuf->st_mode) && (service_getflags(ht) & VU_USE_PRW)) {
			off_t opensize = vu_fnode_getset_size(ht, statbuf, -1);
			if (opensize >= 0)
				statbuf->st_size = opensize;
		}
		/* store results */
		vu_poke_arg(bufaddr, statbuf, sizeof(*statbuf), nested);
		sd->ret_value = ret_value;
	}
}

/* statx */
void wi_statx(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	if (ht) {
		/* standard args */
		int nested = sd->extra->nested;
		int syscall_number = sd->syscall_number;
		int ret_value;
		(void) syscall_number;
		/* args */
		int flags = sd->syscall_args[2] | AT_SYMLINK_NOFOLLOW;
		int mask =  sd->syscall_args[3];
		syscall_arg_t bufaddr = sd->syscall_args[4];
		/* local bufs */
		struct statx *statxbuf;
		vu_alloc_local_arg(bufaddr, statxbuf, sizeof(*statxbuf), nested);

		/* call */
		/* emulation mode. XXX - future module support? */
		sd->action = SKIPIT;
		struct vu_stat statbuf;
		ret_value = service_syscall(ht, __VU_lstat)(sd->extra->mpath, &statbuf, flags, -1, NULL);
		if (ret_value < 0) {
			sd->ret_value = -errno;
			return;
		}
		(void) mask; // unused in emulation mode

		statxbuf->stx_mask = STATX_BASIC_STATS;
		statxbuf->stx_blksize = statbuf.st_blksize;
		statxbuf->stx_attributes = 0;
		statxbuf->stx_nlink = statbuf.st_nlink;
		statxbuf->stx_uid = statbuf.st_uid;
		statxbuf->stx_gid = statbuf.st_gid;
		statxbuf->stx_mode = statbuf.st_mode;
		statxbuf->stx_ino = statbuf.st_ino;
		statxbuf->stx_size = statbuf.st_size;
		statxbuf->stx_blocks = statbuf.st_blocks;
		statxbuf->stx_attributes_mask = 0;
		statxbuf->stx_atime.tv_sec = statbuf.st_atim.tv_sec;
		statxbuf->stx_atime.tv_nsec = statbuf.st_atim.tv_nsec;
		/* mtime -> btime */
		statxbuf->stx_btime.tv_sec = statbuf.st_mtim.tv_sec;
		statxbuf->stx_btime.tv_nsec = statbuf.st_mtim.tv_nsec;
		statxbuf->stx_ctime.tv_sec = statbuf.st_ctim.tv_sec;
		statxbuf->stx_ctime.tv_nsec = statbuf.st_ctim.tv_nsec;
		statxbuf->stx_mtime.tv_sec = statbuf.st_mtim.tv_sec;
		statxbuf->stx_mtime.tv_nsec = statbuf.st_mtim.tv_nsec;
		statxbuf->stx_rdev_major = major(statbuf.st_rdev);
		statxbuf->stx_rdev_minor = minor(statbuf.st_rdev);
		statxbuf->stx_dev_major = major(statbuf.st_dev);
		statxbuf->stx_dev_minor = minor(statbuf.st_dev);

		/* store results */
		vu_poke_arg(bufaddr, statxbuf, sizeof(*statxbuf), nested);
		sd->ret_value = ret_value;
	}
}

/* readlink, readlinkat */
/* is the path argument at addr an empty string? */
static int is_empty_path(uintptr_t addr, int nested) {
	char firstchar;
	if (nested)
		return *((char *) addr) == 0;
	else
		return umvu_peek_data(addr, &firstchar, 1) == 0 && firstchar == 0;
}

void wi_readlink(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	if (ht) {
		/* standard args */
		int nested = sd->extra->nested;
		int syscall_number = sd->syscall_number;
		ssize_t ret_value;
		/* args */
		syscall_arg_t bufaddr;
		size_t bufsize;
		/* local bufs */
		char *buf;
		size_t len;
		/* fetch args */
		switch (syscall_number) {
			case __NR_readlink:
				bufaddr = sd->syscall_args[1];
				bufsize = sd->syscall_args[2];
				break;
			case __NR_readlinkat:
				bufaddr = sd->syscall_args[2];
				bufsize = sd->syscall_args[3];
				break;
			default: default_nosys(sd);
		}
		vu_alloc_local_arg(bufaddr, buf, PATH_MAX + 1, nested);
		/* call */
		sd->action = SKIPIT;
		ret_value = service_syscall(ht, __VU_readlink)(sd->extra->mpath, buf, PATH_MAX + 1);
		if (ret_value < 0) {
			/* as in Linux: readlinkat with an empty path on a file which is not
				 a symbolic link fails with ENOENT */
			if (errno == EINVAL && syscall_number == __NR_readlinkat &&
					is_empty_path(sd->syscall_args[1], nested))
				errno = ENOENT;
			sd->ret_value = -errno;
			return;
		}
		/* store results */
		len = strlen(buf) + 1;
		if (len > bufsize)
			len = bufsize;
		vu_poke_arg(bufaddr, buf, len, nested);
		sd->ret_value = ret_value;
	}
}

/* access, faccessat, faccessat2 */
void wi_access(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	if (ht) {
		/* standard args */
		int syscall_number = sd->syscall_number;
		int ret_value;
		/* args */
		int mode;
		int flags = 0;
		/* local bufs */
		/* fetch args */
		switch (syscall_number) {
			case __NR_access:
				mode = sd->syscall_args[1];
				break;
			case __NR_faccessat:
				mode = sd->syscall_args[2];
				break;
			case __NR_faccessat2:
				mode = sd->syscall_args[2];
				/* AT_EMPTY_PATH has been already processed by the path resolution */
				flags = sd->syscall_args[3] & ~AT_EMPTY_PATH;
				break;
			default: default_nosys(sd);
		}
		/* call */
		sd->action = SKIPIT;
		/* Alternative #1: try the module's implementation of access and
			 fall back on access emu if the module does not implement it. */
		ret_value = service_syscall(ht, __VU_access)(sd->extra->mpath, mode, flags);
		if (ret_value < 0) {
			if (errno == ENOSYS)
				ret_value = vu_access_emu(&sd->extra->statbuf, mode, flags);
			else {
				sd->ret_value = -errno;
				return;
			}
		}
		/* Alternative #2: use the emulator anyway. */
#if 0
		ret_value = vu_access_emu(&sd->extra->statbuf, mode, flags);
#endif
		/* store results */
		sd->ret_value = ret_value;
	}
}

/* unlink, unlinkat */
/* unlink of a directory fails with EISDIR, rmdir of a file that is not a
 * directory fails with ENOTDIR. (mode == 0: the file does not exist, the module
 * returns the error) */
static inline int unlink_wrong_type(mode_t mode, syscall_arg_t *ret_value) {
	if (S_ISDIR(mode)) {
		*ret_value = -EISDIR;
		return 1;
	}
	return 0;
}

static inline int rmdir_wrong_type(mode_t mode, syscall_arg_t *ret_value) {
	if (mode != 0 && !S_ISDIR(mode)) {
		*ret_value = -ENOTDIR;
		return 1;
	}
	return 0;
}

void wi_unlink(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	if (ht) {
		/* standard args */
		int syscall_number = sd->syscall_number;
		int ret_value;
		/* args */
		int flags;
		/* local bufs */
		/* fetch args */
		switch (syscall_number) {
			case __NR_unlink:
				flags = 0;
				break;
			case __NR_unlinkat:
				flags = sd->syscall_args[2];
				break;
			default: default_nosys(sd);
		}
		/* call */
		sd->action = SKIPIT;
		/* the kernel VFS checks the type of the file: modules may not */
		if ((flags & AT_REMOVEDIR) ?
				rmdir_wrong_type(sd->extra->statbuf.st_mode, &sd->ret_value) :
				unlink_wrong_type(sd->extra->statbuf.st_mode, &sd->ret_value))
			return;
		/* If the AT_REMOVEDIR flag is specified, the unlink syscall acts as a rmdir */
		if (flags & AT_REMOVEDIR)
			ret_value = service_syscall(ht, __VU_rmdir)(sd->extra->mpath);
		else
			ret_value = service_syscall(ht, __VU_unlink)(sd->extra->mpath);
		if (ret_value < 0) {
			sd->ret_value = -errno;
			return;
		}
		/* store results */
		sd->ret_value = ret_value;
	}
}

/* truncate, ftruncate */
void wi_truncate(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	if (ht) {
		/* standard args */
		int nested = sd->extra->nested;
		int syscall_number = sd->syscall_number;
		int ret_value;
		/* args */
		off_t length = sd->syscall_args[1];
		int sfd = -1;
		void *private = NULL;
		switch (syscall_number) {
			case __NR_truncate:
				sfd = -1;
				private = NULL;
				break;
			case __NR_ftruncate:
				sfd = sd->syscall_args[0];
				sfd = (vu_fd_get_sfd(sfd, &private, nested));
				break;
		}
		/* call */
		sd->action = SKIPIT;
		ret_value = service_syscall(ht, __VU_truncate)(sd->extra->mpath, length, sfd, private);
		if (ret_value < 0) {
			sd->ret_value = -errno;
			return;
		}
		struct vu_stat *stat = &sd->extra->statbuf;
		/* update the size of open files */
		if (S_ISREG(stat->st_mode) && (service_getflags(ht) & VU_USE_PRW))
			vu_fnode_getset_size(ht, stat, length);
		sd->ret_value = ret_value;
	}
}

/* mkdir */
void wi_mkdir(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	if (ht) {
		/* standard args */
		int syscall_number = sd->syscall_number;
		int ret_value;
		/* args */
		int mode;
		/* local bufs */
		/* fetch args */
		switch (syscall_number) {
			case __NR_mkdir:
				mode = sd->syscall_args[1];
				break;
			case __NR_mkdirat:
				mode = sd->syscall_args[2];
				break;
			default: default_nosys(sd);
		}
		mode = mode & ~vu_fs_get_umask();
		/* call */
		sd->action = SKIPIT;
		if (sd->extra->statbuf.st_mode != 0) {
			sd->ret_value = -EEXIST;
			return;
		}
		ret_value = service_syscall(ht, __VU_mkdir)(sd->extra->mpath, mode);
		if (ret_value < 0) {
			sd->ret_value = -errno;
			return;
		}
		/* store results */
		sd->ret_value = ret_value;
	}
}

/* mknod */
void wi_mknod(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	if (ht) {
		/* standard args */
		int syscall_number = sd->syscall_number;
		int ret_value;
		/* args */
		int mode;
		dev_t dev;
		/* local bufs */
		/* fetch args */
		switch (syscall_number) {
			case __NR_mknod:
				mode = sd->syscall_args[1];
				dev = sd->syscall_args[2];
				break;
			case __NR_mknodat:
				mode = sd->syscall_args[2];
				dev = sd->syscall_args[3];
				break;
			default: default_nosys(sd);
		}
		mode = mode & ~vu_fs_get_umask();
		/* call */
		sd->action = SKIPIT;
		if (sd->extra->statbuf.st_mode != 0) {
			sd->ret_value = -EEXIST;
			return;
		}
		ret_value = service_syscall(ht, __VU_mknod)(sd->extra->mpath, mode, dev);
		if (ret_value < 0) {
			sd->ret_value = -errno;
			return;
		}
		/* store results */
		sd->ret_value = ret_value;
	}
}

/* rmdir */
void wi_rmdir(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	if (ht) {
		/* standard args */
		int ret_value;
		/* call */
		sd->action = SKIPIT;
		/* the kernel VFS checks the type of the file: modules may not */
		if (rmdir_wrong_type(sd->extra->statbuf.st_mode, &sd->ret_value))
			return;
		ret_value = service_syscall(ht, __VU_rmdir)(sd->extra->mpath);
		if (ret_value < 0) {
			sd->ret_value = -errno;
			return;
		}
		/* store results */
		sd->ret_value = ret_value;
	}
}

/* lchown, fchown, chown, fchownat */
void wi_lchown(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	if (ht) {
		/* standard args */
		int nested = sd->extra->nested;
		int syscall_number = sd->syscall_number;
		int ret_value;
		/* args */
		uid_t owner;
		gid_t group;
		/* __NR_fchownat flag AT_SYMLINK_NOFOLLOW has been already
			 processes by the path resolution */
		int sfd = -1;
		void *private = NULL;
		/* fetch args */
		switch (syscall_number) {
			case __NR_lchown:
			case __NR_chown:
				owner = sd->syscall_args[1];
				group = sd->syscall_args[2];
				break;
			case __NR_fchown:
				owner = sd->syscall_args[1];
				group = sd->syscall_args[2];
				sfd = sd->syscall_args[0];
				sfd = vu_fd_get_sfd(sfd, &private, nested);
				break;
			case __NR_fchownat:
				owner = sd->syscall_args[2];
				group = sd->syscall_args[3];
				/* flags = sd->syscall_args[4]; */
				break;
			default: default_nosys(sd);
		}
		/* call */
		sd->action = SKIPIT;
		ret_value = service_syscall(ht, __VU_lchown)(sd->extra->mpath, owner, group, sfd, private);
		if (ret_value < 0) {
			sd->ret_value = -errno;
			return;
		}
		/* store results */
		sd->ret_value = ret_value;
	}
}

/* chmod fchmod fchmodat fchmodat2 */
void wi_chmod(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	if (ht) {
		/* standard args */
		int nested = sd->extra->nested;
		int syscall_number = sd->syscall_number;
		int ret_value;
		/* args */
		mode_t mode;
		/* __NR_fchmodat2 flag AT_SYMLINK_NOFOLLOW has been already
			 processes by the path resolution (fchmodat has no flags) */
		int sfd = -1;
		void *private = NULL;
		/* fetch args */
		switch (syscall_number) {
			case __NR_chmod:
				mode = sd->syscall_args[1];
				break;
			case __NR_fchmod:
				mode = sd->syscall_args[1];
				sfd = sd->syscall_args[0];
				sfd = vu_fd_get_sfd(sfd, &private, nested);
				break;
			case __NR_fchmodat:
#ifdef __NR_fchmodat2
			case __NR_fchmodat2:
#endif
				mode = sd->syscall_args[2];
				/* flags = sd->syscall_args[3]; */
				break;
			default: default_nosys(sd);
		}
		sd->action = SKIPIT;
		ret_value = service_syscall(ht, __VU_chmod)(sd->extra->mpath, mode, sfd, private);
		if (ret_value < 0) {
			sd->ret_value = -errno;
			return;
		}
		/* store results */
		sd->ret_value = ret_value;
	}
}

static void utime2utimen(struct utimbuf *in_times, struct timespec *out_times) {
	out_times[0].tv_sec = in_times->actime;
	out_times[1].tv_sec = in_times->modtime;
	out_times[0].tv_nsec = out_times[1].tv_nsec = 0;
}

static void utimes2utimen(struct timeval *in_times, struct timespec *out_times) {
	out_times[0].tv_sec = in_times[0].tv_sec;
	out_times[1].tv_sec = in_times[1].tv_sec;
	out_times[0].tv_nsec = in_times[0].tv_usec * 1000;
	out_times[1].tv_nsec = in_times[1].tv_usec * 1000;
}

/*  utimensat, utime, utimes, futimesat */
void wi_utimensat(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	if (ht) {
		/* standard args */
		int nested = sd->extra->nested;
		int syscall_number = sd->syscall_number;
		int ret_value;
		/* args */
		int inarg = 1;
		struct timespec times[2];
		int flags = 0;
		int sfd = -1;
		void *private = NULL;
		/* fetch args */
		switch (syscall_number) {
			case __NR_utime:
			case __NR_utimes:
				break;
			case __NR_futimesat:
				inarg = 2;
				break;
			case __NR_utimensat: {
														 uintptr_t pathaddr = sd->syscall_args[1];
														 if (pathaddr == (uintptr_t) NULL) {
															 vu_fd_get_sfd(sfd, &private, nested);
															 sfd = vu_fd_get_sfd(sfd, &private, nested);
														 }
														 inarg = 2;
														 flags = sd->syscall_args[3];
													 }
													 break;
		}
		if (sd->syscall_args[inarg] == (uintptr_t) NULL) {
			clock_gettime(CLOCK_REALTIME, &times[0]);
			times[1] = times[0];
		} else {
			if (nested) {
				switch (syscall_number) {
					case __NR_utime: {
														 struct utimbuf *in_times = (struct utimbuf *) sd->syscall_args[inarg];
														 utime2utimen(in_times, times);
													 }
													 break;
					case __NR_utimes:
					case __NR_futimesat: {
																 struct timeval *in_times = (struct timeval *) sd->syscall_args[inarg];
																 utimes2utimen(in_times, times);
															 }
															 break;
					case __NR_utimensat: {
																 struct timespec *in_times = (struct timespec *) sd->syscall_args[inarg];
																 times[0] = in_times[0];
																 times[1] = in_times[1];
															 }
															 break;
				}
			} else {
				uintptr_t addr = sd->syscall_args[inarg];
				switch (syscall_number) {
					case __NR_utime: {
														 struct utimbuf in_times;
														 umvu_peek_data(addr, &in_times, sizeof(in_times));
														 utime2utimen(&in_times, times);
													 }
													 break;
					case __NR_utimes:
					case __NR_futimesat: {
																 struct timeval in_times[2];
																 umvu_peek_data(addr, in_times, sizeof(in_times));
																 utimes2utimen(in_times, times);
															 }
															 break;
					case __NR_utimensat: umvu_peek_data(addr, times, sizeof(times));
															 break;

				}
			}
		}
		sd->action = SKIPIT;
		ret_value = service_syscall(ht,__VU_utimensat)(AT_FDCWD, sd->extra->mpath, times, flags, sfd, private);
		if (ret_value < 0) {
			sd->ret_value = -errno;
			return;
		}
		/* store results */
		sd->ret_value = ret_value;
	}
}

/* link/rename (and their *at variants) have two pathnames: the core
 * rewrites only the new/dst path (patharg). When the new path is not virtual
 * (ht == NULL) the kernel processes the syscall, so the old/src path must be
 * canonicalized and rewritten too (e.g. in a virtual chroot) */
static void rewrite_oldpath(struct syscall_descriptor_t *sd, int dirfd, int oldarg, int flags) {
	uint8_t need_rewrite = 0;
	struct vuht_entry_t *htold;
	epoch_t e = set_vepoch(sd->extra->epoch);
	char *oldpath = get_path(dirfd, sd->syscall_args[oldarg], NULL, flags, &need_rewrite, NULL, VU_NOT_NESTED);
	if (oldpath == NULL) {
		set_vepoch(e);
		return;
	}
	htold = vuht_pick(CHECKPATH, oldpath, NULL, 0);
	vuht_drop(htold);
	set_vepoch(e);
	if (htold != NULL) {
		/* oldpath is virtual, newpath is not: as for paths on different
		 * mounted partitions, return EXDEV */
		sd->action = SKIPIT;
		sd->ret_value = -EXDEV;
	} else if ((flags & PERMIT_EMPTY_PATH) && is_empty_path(sd->syscall_args[oldarg], VU_NOT_NESTED)) {
		/* AT_EMPTY_PATH and empty oldpath: the kernel uses dirfd,
		 * oldpath must not be rewritten */
	} else if (vu_fs_is_chroot() || need_rewrite)
		rewrite_syspath_arg(sd, oldarg, oldpath);
	xfree(oldpath);
}

/*  link, linkat */
void wi_link(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	int pathflags = 0;
	if (sd->syscall_number == __NR_linkat) {
		/* linkat dereferences oldpath if it is a symlink only if AT_SYMLINK_FOLLOW */
		if (sd->syscall_args[4] & AT_SYMLINK_FOLLOW)
			pathflags |= FOLLOWLINK;
		/* AT_EMPTY_PATH: an empty oldpath refers to the file open as olddirfd.
		 * get_path returns the path of that file */
		if (sd->syscall_args[4] & AT_EMPTY_PATH)
			pathflags |= PERMIT_EMPTY_PATH;
	}
	if (ht) {
		int nested = sd->extra->nested;
		int syscall_number = sd->syscall_number;
		int ret_value;
		char *oldpath;
		struct vuht_entry_t *htold;
		/* args */
		int dirfd;
		uintptr_t oldaddr;
		epoch_t e;
		switch (syscall_number) {
			case __NR_link: dirfd = AT_FDCWD;
											oldaddr = sd->syscall_args[0];
											break;
			case __NR_linkat: dirfd = sd->syscall_args[0];
												oldaddr = sd->syscall_args[1];
												break;
			default: default_nosys(sd);
		}
		sd->action = SKIPIT;
		if (sd->extra->statbuf.st_mode != 0) {
			sd->ret_value = -EEXIST;
			return;
		}
		/* a file open by O_TMPFILE | O_EXCL cannot be linked (see wi_open) */
		if ((pathflags & PERMIT_EMPTY_PATH) && is_empty_path(oldaddr, nested)) {
			int flflags = vu_fd_get_flflags(dirfd, nested);
			if (flflags != -1 && (flflags & (O_TMPFILE | O_EXCL)) == (O_TMPFILE | O_EXCL)) {
				sd->ret_value = -ENOENT;
				return;
			}
		}
		e = set_vepoch(sd->extra->epoch);
		/* old/src path must be canonicalized */
		oldpath = get_path(dirfd, oldaddr, NULL, pathflags, NULL, NULL, nested);
		if (oldpath == NULL) {
			sd->ret_value = -errno;
			set_vepoch(e);
			return;
		}
		htold = vuht_pick(CHECKPATH, oldpath, NULL, 0);
		vuht_drop(htold);
		/* oldpath and newpath are managed by different service modules.
		 * link returns EXDEV as for paths on different mounted partitions */
		set_vepoch(e);
		if (ht != htold) {
			xfree(oldpath);
			sd->ret_value = -EXDEV;
			return;
		}
		ret_value = service_syscall(ht, __VU_link)(vuht_path2mpath(ht, oldpath), sd->extra->mpath);
		xfree(oldpath);
		if (ret_value < 0) {
			sd->ret_value = -errno;
			return;
		}
		/* store results */
		sd->ret_value = ret_value;
	} else if (!sd->extra->nested) {
		switch (sd->syscall_number) {
			case __NR_link: rewrite_oldpath(sd, AT_FDCWD, 0, 0);
											break;
			case __NR_linkat: rewrite_oldpath(sd, sd->syscall_args[0], 1, pathflags);
												break;
			default: default_nosys(sd);
		}
	}
}

/*  symlink, symlinkat */
void wi_symlink(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	if (ht) {
		int nested = sd->extra->nested;
		int ret_value;
		char *target;
		sd->action = SKIPIT;
		if (sd->extra->statbuf.st_mode != 0) {
			sd->ret_value = -EEXIST;
			return;
		}
		if (nested)
			target = (char *) sd->syscall_args[0];
		else
			target = umvu_peekdup_path(sd->syscall_args[0]);
		ret_value = service_syscall(ht, __VU_symlink)(target, sd->extra->mpath);
		if (!nested)
			xfree(target);
		if (ret_value < 0) {
			sd->ret_value = -errno;
			return;
		}
		/* store results */
		sd->ret_value = ret_value;
	}
}

/* path is a descendant of dir (both canonicalized) */
static int is_descendant(const char *path, const char *dir) {
	size_t len = strlen(dir);
	return strncmp(path, dir, len) == 0 && path[len] == '/';
}

/*  rename, renameat, renameat2 */
void wi_rename(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	if (ht) {
		int nested = sd->extra->nested;
		int syscall_number = sd->syscall_number;
		int ret_value;
		char *oldpath;
		struct vuht_entry_t *htold;
		/* args */
		int dirfd;
		uintptr_t oldaddr;
		int flags = 0;
		struct vu_stat oldstat;
		epoch_t e;
		switch (syscall_number) {
			case __NR_rename: dirfd = AT_FDCWD;
												oldaddr = sd->syscall_args[0];
												break;
			case __NR_renameat: dirfd = sd->syscall_args[0];
													oldaddr = sd->syscall_args[1];
													break;
			case __NR_renameat2: dirfd = sd->syscall_args[0];
													 oldaddr = sd->syscall_args[1];
													 flags = sd->syscall_args[4];
													 break;
			default: default_nosys(sd);
		}
		sd->action = SKIPIT;
		if ((flags & ~(RENAME_NOREPLACE | RENAME_EXCHANGE | RENAME_WHITEOUT)) ||
				((flags & RENAME_EXCHANGE) && (flags & (RENAME_NOREPLACE | RENAME_WHITEOUT)))) {
			sd->ret_value = -EINVAL;
			return;
		}
		e = set_vepoch(sd->extra->epoch);
		/* old/src path must be canonicalized */
		oldpath = get_path(dirfd, oldaddr, &oldstat, TRAILING_SLASH_NOFOLLOW, NULL, NULL, nested);
		if (oldpath == NULL) {
			sd->ret_value = -errno;
			set_vepoch(e);
			return;
		}
		htold = vuht_pick(CHECKPATH, oldpath, NULL, 0);
		vuht_drop(htold);
		set_vepoch(e);
		/* oldpath and newpath are managed by different service modules.
		 * rename returns EXDEV as for paths on different mounted partitions */
		if (ht != htold) {
			xfree(oldpath);
			sd->ret_value = -EXDEV;
			return;
		}
		/* the kernel VFS checks these conditions: modules may not */
		if (oldstat.st_mode == 0) {
			xfree(oldpath);
			sd->ret_value = -ENOENT;
			return;
		}
		if ((flags & RENAME_NOREPLACE) && sd->extra->statbuf.st_mode != 0) {
			xfree(oldpath);
			sd->ret_value = -EEXIST;
			return;
		}
		if ((flags & RENAME_EXCHANGE) && sd->extra->statbuf.st_mode == 0) {
			xfree(oldpath);
			sd->ret_value = -ENOENT;
			return;
		}
		/* newpath has trailing slashes: oldpath must be a directory */
		if (sd->extra->path_trailing_slash && !(flags & RENAME_EXCHANGE) &&
				!S_ISDIR(oldstat.st_mode)) {
			xfree(oldpath);
			sd->ret_value = -ENOTDIR;
			return;
		}
		/* a directory cannot be moved into its own subtree, nor can a
		 * file replace a directory containing it (daemons rely on it:
		 * e.g. libfuse waits forever for the locks of these paths) */
		if (is_descendant(sd->extra->path, oldpath)) {
			xfree(oldpath);
			sd->ret_value = -EINVAL;
			return;
		}
		if (is_descendant(oldpath, sd->extra->path)) {
			xfree(oldpath);
			sd->ret_value = (flags & RENAME_EXCHANGE) ? -EINVAL : -ENOTEMPTY;
			return;
		}
		/* a directory can replace only a directory, and vice versa */
		if (!(flags & RENAME_EXCHANGE) && sd->extra->statbuf.st_mode != 0 &&
				S_ISDIR(oldstat.st_mode) != S_ISDIR(sd->extra->statbuf.st_mode)) {
			xfree(oldpath);
			sd->ret_value = S_ISDIR(oldstat.st_mode) ? -ENOTDIR : -EISDIR;
			return;
		}
		ret_value = service_syscall(ht, __VU_rename)(vuht_path2mpath(ht, oldpath), sd->extra->mpath, flags);
		if (ret_value < 0 && errno == ENOSYS) {
			if (sd->extra->statbuf.st_mode == 0 && (flags & ~RENAME_NOREPLACE) == 0 &&
					!S_ISDIR(oldstat.st_mode)) {
				/* workaround if rename is not available:
				 * link + unlink. Only when newpath does not exist:
				 * otherwise link would add a second entry for newpath
				 * (or fail) instead of replacing it.
				 * Not for directories: they cannot be linked */
				ret_value = service_syscall(ht, __VU_link)(vuht_path2mpath(ht, oldpath), sd->extra->mpath);
				if (ret_value == 0)
					ret_value = service_syscall(ht, __VU_unlink)(vuht_path2mpath(ht, oldpath), oldpath);
			} else if (flags != 0)
				/* flags are not supported by the module */
				errno = EINVAL;
		}
		xfree(oldpath);
		if (ret_value < 0) {
			sd->ret_value = -errno;
			return;
		}
		/* store results */
		sd->ret_value = ret_value;
	} else if (!sd->extra->nested) {
		switch (sd->syscall_number) {
			case __NR_rename: rewrite_oldpath(sd, AT_FDCWD, 0, 0);
												break;
			case __NR_renameat:
			case __NR_renameat2: rewrite_oldpath(sd, sd->syscall_args[0], 1, 0);
													 break;
			default: default_nosys(sd);
		}
	}
}

void wi_statfs(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	if (ht) {
		/* standard args */
		int nested = sd->extra->nested;
		int syscall_number = sd->syscall_number;
		int ret_value;
		/* args */
		syscall_arg_t bufaddr = sd->syscall_args[1];
		/* local bufs */
		struct statfs *buf;
		int sfd = -1;
		void *private = NULL;
		/* fetch args */
		switch (syscall_number) {
			case __NR_statfs:
				break;
			case __NR_fstatfs:
				sfd = sd->syscall_args[0];
				sfd = (vu_fd_get_sfd(sfd, &private, nested));
				break;
		}
		vu_alloc_local_arg(bufaddr, buf, sizeof(*buf), nested);
		/* call */
		sd->action = SKIPIT;
		ret_value = service_syscall(ht, __VU_statfs)(sd->extra->mpath, buf, sfd, private);
		if (ret_value < 0) {
			sd->ret_value = -errno;
			return;
		}
		/* store results */
		vu_poke_arg(bufaddr, buf, sizeof(*buf), nested);
		sd->ret_value = ret_value;
	}
}
