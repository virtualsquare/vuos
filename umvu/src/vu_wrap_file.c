/*
 *   VUOS: view OS project
 *   Copyright (C) 2017  Renzo Davoli <renzo@cs.unibo.it>, Antonio Cardace <anto.cardace@gmail.com>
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

#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
#include <errno.h>
#include <limits.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <fcntl.h>
#include <dirent.h>

#include <linux_32_64.h>
#include <vu_log.h>
#include <r_table.h>
#include <umvu_peekpoke.h>
#include <hashtable.h>
#include <arch_table.h>
#include <syscall_defs.h>
#include <vu_execute.h>
#include <service.h>
#include <epoch.h>
#include <path_utils.h>
#include <vu_fs.h>
#include <vu_file_table.h>
#include <vu_fd_table.h>
#include <vu_wrap_rw_multiplex.h>
#include <vu_wrapper_utils.h>
#include <vu_slow_calls.h>
#include <vu_access_emu.h>

#ifndef PIDFD_THREAD
#define PIDFD_THREAD O_EXCL
#endif

/* open, creat, openat */
/* all open files are registered in the file tables.
 * if the file is virtualized:
 *    wi_open creates the f-node and then wo_open registers it in the fdtable.
 *    the path of the real opensystem call is diverted to the tmpfile (see vnode.c)
 * otherwise:
 *    if the real syscall request succeeds: wo_open creates an fnode and
 *    registers it in the fdtable
 */

/* O_TMPFILE in a virtual directory.
 * Modules do not support unnamed files: the file is created with a hidden
 * unique name in the directory, and that name is unlinked when the file is
 * closed (see file_unlink_tmpfile_upcall). The name is needed to support
 * linkat(fd, "", ..., AT_EMPTY_PATH) by the module's link operation.
 * This function checks the args and replaces the path of the directory
 * with the hidden name of the file. It returns 0 or -errno */
static int tmpfile_setpath(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd, int flags) {
	static unsigned int tmpfile_count;
	char *dir = sd->extra->path;
	char *tmppath;
	if (sd->extra->statbuf.st_mode == 0)
		return -ENOENT;
	if (!S_ISDIR(sd->extra->statbuf.st_mode))
		return -ENOTDIR;
	if ((flags & O_ACCMODE) == O_RDONLY)
		return -EINVAL;
	if (asprintf(&tmppath, "%s/.vu_tmpfile_%d_%u", strcmp(dir, "/") == 0 ? "" : dir,
				getpid(), __atomic_fetch_add(&tmpfile_count, 1, __ATOMIC_RELAXED)) < 0)
		return -ENOMEM;
	xfree(sd->extra->path);
	sd->extra->path = tmppath;
	sd->extra->mpath = vuht_path2mpath(ht, tmppath);
	sd->extra->statbuf.st_mode = 0;
	return 0;
}

/* O_PATH: as in the kernel the file is not opened, the module is not involved.
 * The file must exist, all the flags but O_DIRECTORY, O_NOFOLLOW and O_CLOEXEC
 * are ignored (O_NOFOLLOW has already been used to get the path). */
static int opath_open(struct syscall_descriptor_t *sd, int flags, void **private) {
	int mode = sd->extra->statbuf.st_mode;
	if (mode == 0)
		return errno = (sd->extra->path_errno != 0) ? sd->extra->path_errno : ENOENT, -1;
	if ((flags & O_DIRECTORY) && !S_ISDIR(mode))
		return errno = ENOTDIR, -1;
	*private = VU_FNODE_OPATH;
	return 0;
}

/* FIFOs: as in Linux, the pipe is provided by the kernel, not by the file system.
 * The module does not open the file: the process opens a real FIFO, the tmp file
 * of the vnode (see vu_fnode_create_fifo). The kernel implements the open
 * (e.g. it waits for the other end, ENXIO), read, write, poll, SIGPIPE... */
static void fifo_open(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd, int flags) {
	static const int access_mode[] = {
		[O_RDONLY] = R_OK, [O_WRONLY] = W_OK, [O_RDWR] = R_OK | W_OK, [O_ACCMODE] = R_OK | W_OK};
	int nested = sd->extra->nested;
	struct vu_fnode_t *fnode;
	char *fifopath;
	int ret_value;
	if ((flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL)) {
		sd->ret_value = -EEXIST;
		return;
	}
	/* the module does not open the file: umvu checks the permission */
	ret_value = vu_access_emu(&sd->extra->statbuf, access_mode[flags & O_ACCMODE], AT_EACCESS);
	if (ret_value < 0) {
		sd->ret_value = ret_value;
		return;
	}
	/* the f-node holds the vnode (and its real FIFO) also while open waits */
	fnode = vu_fnode_create_fifo(ht, sd->extra->path, &sd->extra->statbuf);
	fifopath = vu_fnode_get_vpath(fnode);
	if (r_mknodat(AT_FDCWD, fifopath, S_IFIFO | 0600, 0) < 0 && errno != EEXIST) {
		sd->ret_value = -errno;
		vu_fnode_close(fnode);
		return;
	}
	flags &= ~(O_CREAT | O_EXCL);
	if (nested) {
		int fd = r_open(fifopath, flags);
		if (fd >= 0) {
			sd->ret_value = fd;
			vu_fd_set_fnode(fd, nested, fnode, (flags & O_CLOEXEC) ? FD_CLOEXEC : 0);
		} else {
			sd->ret_value = -errno;
			vu_fnode_close(fnode);
		}
	} else {
		sd->inout = fnode;
		/* change the call to "openat(AT_FDCWD, fifopath, flags)" */
		sd->syscall_number = __NR_openat;
		sd->syscall_args[0] = AT_FDCWD;
		rewrite_syspath(sd, fifopath);
		sd->syscall_args[2] = flags;
		sd->syscall_args[3] = 0;
		sd->action = DOIT_CB_AFTER;
	}
}

void wi_open(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	int nested = sd->extra->nested;
	if (ht) {
		/* standard args */
		int syscall_number = sd->syscall_number;
		int ret_value;
		/* args */
		int flags;
		int mode;
		int openflags;
		void *private = NULL;
		/* local bufs */
		/* fetch args */
		switch (syscall_number) {
			case __NR_open:
				flags = sd->syscall_args[1];
				mode = (flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE ?
					sd->syscall_args[2] : 0;
				break;
			case __NR_creat:
				flags = O_CREAT|O_WRONLY|O_TRUNC;
				mode = sd->syscall_args[1];
				break;
			case __NR_openat:
				flags = sd->syscall_args[2];
				mode = (flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE ?
					sd->syscall_args[3] : 0;
				break;
			default: default_nosys(sd);
		}
		mode = mode & ~vu_fs_get_umask();
		/* call */
		sd->action = SKIPIT;
		if (flags & O_PATH)
			flags &= O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
		/* as in Linux: an existing directory cannot be opened for writing,
		 * nor with O_TRUNC or O_CREAT (O_PATH and O_TMPFILE are permitted) */
		else if (S_ISDIR(sd->extra->statbuf.st_mode) &&
				(flags & O_TMPFILE) != O_TMPFILE &&
				((flags & O_ACCMODE) != O_RDONLY || (flags & (O_TRUNC | O_CREAT)))) {
			sd->ret_value = -EISDIR;
			return;
		} else if (S_ISFIFO(sd->extra->statbuf.st_mode)) {
			fifo_open(ht, sd, flags);
			return;
		}
		openflags = flags;
		if ((flags & O_TMPFILE) == O_TMPFILE) {
			if ((ret_value = tmpfile_setpath(ht, sd, flags)) < 0) {
				sd->ret_value = ret_value;
				return;
			}
			openflags = (flags & ~O_TMPFILE) | O_CREAT | O_EXCL;
		}
		if (flags & O_PATH)
			ret_value = opath_open(sd, flags, &private);
		else
			ret_value = service_syscall(ht, __VU_open)(sd->extra->mpath, openflags, mode, &private);
		if (ret_value < 0) {
			sd->ret_value = -errno;
			return;
		} else {
			struct vu_fnode_t *fnode;
			/* if the file has just been created by the service's open, the stat info must be updated */
			if (sd->extra->statbuf.st_mode == 0)
				service_syscall(ht, __VU_lstat)(sd->extra->mpath, &sd->extra->statbuf, AT_SYMLINK_NOFOLLOW, ret_value, private);
			if ((flags & O_TRUNC) && ((flags & O_ACCMODE) != O_RDONLY))
				sd->extra->statbuf.st_size = 0;
			/* O_PATH: sfd is -1 (the module has not opened the file) */
			fnode = vu_fnode_create(ht, sd->extra->path, &sd->extra->statbuf, flags,
					(flags & O_PATH) ? -1 : ret_value, private);
			vuht_pick_again(ht);
			if (nested) {
				/* do not use DOIT_CB_AFTER: open must be real, not further virtualized, wo_open won't be called. */
				int fd;
				sd->ret_value = fd = r_open(vu_fnode_get_vpath(fnode), O_CREAT | O_RDWR, 0600);
				if (fd >= 0)
					vu_fd_set_fnode(fd, nested, fnode, flags);
				else
					vu_fnode_close(fnode);
			} else {
				sd->inout = fnode;
				sd->ret_value = ret_value;
				/* The user process opens a fake file in /tmp/.vu_... */
				/* change the call to "openat(AT_FDCWD, vopen, O_CREAT | O_RDWR, 0600)" */
				sd->syscall_number = __NR_openat;
				sd->syscall_args[0] = AT_FDCWD;
				rewrite_syspath(sd, vu_fnode_get_vpath(fnode));
				sd->syscall_args[2] = O_CREAT | O_RDWR | (flags & O_CLOEXEC);
				sd->syscall_args[3] = 0600;
				sd->action = DOIT_CB_AFTER;
			}
		}
	} else
		sd->action = DOIT_CB_AFTER;
}

/* stat of a real file open by the user process (or by umvu, if nested).
 * Not nested: the stat of /proc/<tid>/fd/<fd> (default), or (FD_STAT_PIDFD)
 * fstat of a copy of the file descriptor (pidfd_open + pidfd_getfd) */
static int fd_stat(int fd, int nested, struct vu_stat *buf) {
	if (nested)
		return r_fstat(fd, buf);
	else {
#ifdef FD_STAT_PIDFD
		int ret_value;
		int pidfd = native_syscall(SYS_pidfd_open, umvu_gettid(), PIDFD_THREAD);
		if (pidfd < 0)
			return -1;
		int lfd = native_syscall(SYS_pidfd_getfd, pidfd, fd, 0);
		close(pidfd);
		if (lfd < 0)
			return -1;
		ret_value = r_fstat(lfd, buf);
		close(lfd);
		return ret_value;
#else
		char procfdpath[64];
		snprintf(procfdpath, sizeof(procfdpath), "/proc/%d/fd/%d", umvu_gettid(), fd);
		return r_stat(procfdpath, buf);
#endif
	}
}

void wo_open(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	int fd = sd->orig_ret_value;
	if (ht) {
		struct vu_fnode_t *fnode = sd->inout;
		/* wi_open has converted the call to openat: flags are in args[2] */
		int fdflags = sd->syscall_args[2] & O_CLOEXEC ? FD_CLOEXEC : 0;
		if (fd >= 0) {
			/* the user process has opened the fake file in /tmp/.vu....
			 * update the fdtable */
			vu_fd_set_fnode(fd, VU_NOT_NESTED, fnode, fdflags);
		} else {
			/* the user process failed to open the fake file. close the virt-file
			 * (the f-node of a FIFO is not virtual, see fifo_open) */
			int virtual = vu_fnode_get_ht(fnode) != NULL;
			vu_fnode_close(fnode);
			if (virtual)
				vuht_drop(ht);
		}
	} else {
		/* an entry in the file table is kept also when the user process opens real files.
		 * the pathname of an open file is needed to support fchdir or the *at system calls
		 * (like openat, fstatat...) */
		if (fd >= 0) {
			struct vu_fnode_t *fnode;
			int flags;
			int nested = sd->extra->nested;
			switch (sd->syscall_number) {
				case __NR_open: flags = sd->syscall_args[1];
												break;
				case __NR_openat: flags = sd->syscall_args[2];
													break;
				default: flags = 0;
			}
			if ((flags & O_TMPFILE) == O_TMPFILE) {
				/* O_TMPFILE: the new file has no name, sd->extra->path is its directory */
				if (fd_stat(fd, nested, &sd->extra->statbuf) < 0) {
					sd->extra->statbuf.st_mode = S_IFREG;
					sd->extra->statbuf.st_size = 0;
				}
			} else if (sd->extra->statbuf.st_mode == 0) /* new file just created */
				r_lstat(sd->extra->path, &sd->extra->statbuf);
			fnode = vu_fnode_create(NULL, sd->extra->path, &sd->extra->statbuf, 0, -1, NULL);
			vu_fd_set_fnode(fd, nested, fnode, flags & O_CLOEXEC ? FD_CLOEXEC : 0);
		}
	}
	sd->ret_value = sd->orig_ret_value;
}

/* close */
/* the kernel must effectilvely close the file anyway. it does not matter if the file is
 * real or virtual. When it is virtual it coses the fake file in /tmp/.vu.... */
/* vu_fd_close closes the fd in the fd table, then it cleans the element in the
 * file table if no more fds point to the file, then again the vnode is deallocated
 * and the fake file removed if no file table entries refer to the file */
void wi_close(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	int nested = sd->extra->nested;
	if (nested) {
		/* do not use DOIT_CB_AFTER: close must be real, not further virtualized */
		int fd = sd->syscall_args[0];
		int ret_value = vu_fd_close(fd, VU_NESTED);
		int close_errno = errno;
		/* the fd table has no entry for some file descriptors of the modules
		 * (e.g. eventfd): vu_fd_close fails with EBADF, it is not an error.
		 * EBADF only if the real file descriptor is not valid. */
		if (r_close(fd) < 0)
			sd->ret_value = -errno;
		else if (ret_value < 0 && close_errno != EBADF)
			sd->ret_value = -close_errno;
		else
			sd->ret_value = 0;
		sd->action = SKIPIT;
	} else {
		sd->action = DOIT_CB_AFTER;
	}
}

void wo_close(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	int fd = sd->syscall_args[0];
	int ret_value = sd->orig_ret_value;
	if (ret_value >= 0)
		vu_fd_close(fd, VU_NOT_NESTED);
	sd->ret_value = sd->orig_ret_value;
}

/* close_range: as close, for all the fds in the range.
 * the fds of virtual files are fake files: the kernel closes them and
 * vu_fd_close_range closes the virtual files */
void wi_close_range(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	int nested = sd->extra->nested;
	if (nested) {
		/* do not use DOIT_CB_AFTER: close_range must be real, not further virtualized */
		unsigned int first = sd->syscall_args[0];
		unsigned int last = sd->syscall_args[1];
		int flags = sd->syscall_args[2];
		if (r_close_range(first, last, flags) < 0)
			sd->ret_value = -errno;
		else {
			vu_fd_close_range(first, last, VU_NESTED, flags);
			sd->ret_value = 0;
		}
		sd->action = SKIPIT;
	} else
		sd->action = DOIT_CB_AFTER;
}

void wo_close_range(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	if (sd->orig_ret_value == 0)
		vu_fd_close_range(sd->syscall_args[0], sd->syscall_args[1], VU_NOT_NESTED,
				sd->syscall_args[2]);
	sd->ret_value = sd->orig_ret_value;
}

static int file_close_upcall(struct vuht_entry_t *ht, int sfd, void *private) {
	if (ht) {
		int ret_value;
		VU_HTWRAP(ht, ret_value = service_syscall(ht, __VU_close)(sfd, private));
		vuht_drop(ht);
		return ret_value;
	} else
		return 0;
}

/* O_TMPFILE in a virtual directory: unlink the hidden name (see tmpfile_setpath) */
static void file_unlink_tmpfile_upcall(struct vuht_entry_t *ht, const char *path) {
	VU_HTWRAP(ht, service_syscall(ht, __VU_unlink)(vuht_path2mpath(ht, path)));
}

static ssize_t _file_read(struct vuht_entry_t *ht, int fd,
		int sfd, void *buf, size_t count, void *private, int nested, int slow) {
	if (slow == 0 && (service_getflags(ht) & VU_USE_PRW)) {
		ssize_t ret_value;
		off_t pos, size;
		vu_fd_get_possize_lock(fd, nested, &pos, &size);
		ret_value = service_syscall(ht, __VU_pread64)(sfd, buf, count, pos, 0, private);
		if (ret_value >= 0)
			pos += ret_value;
		vu_fd_set_possize_unlock(fd, nested, pos, size);
		return ret_value;
	} else
		return service_syscall(ht, __VU_read)(sfd, buf, count, private);
}

/* read, readv */
static void _file_wx_read(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd, int slow) {
	int fd = sd->syscall_args[0];
	int nested = sd->extra->nested;
	void *private = NULL;
	/* sfd is the "service file descriptor": the int value returned by the service
	 * implementation of open */
	int sfd = vu_fd_get_sfd(fd, &private, nested);
	if (sd->syscall_number == __NR_read) {
		uintptr_t addr =  sd->syscall_args[1];
		size_t bufsize = sd->syscall_args[2];
		void *buf;
		ssize_t ret_value;
		vu_alloc_arg(addr, buf, bufsize, nested);
		ret_value = _file_read(ht, fd, sfd, buf, bufsize, private, nested, slow);
		if (ret_value < 0)
			sd->ret_value = -errno;
		else {
			sd->ret_value = ret_value;
			if (ret_value > 0)
				vu_poke_arg(addr, buf, ret_value, nested);
		}
		vu_free_arg(buf, nested);
	} else { // readv
		uintptr_t iovaddr = sd->syscall_args[1];
		int iovcnt = sd->syscall_args[2];
		struct iovec *iov;
		void *buf;
		ssize_t ret_value;
		size_t bufsize;
		vu_alloc_iov_arg(iovaddr, iov, iovcnt, buf, bufsize, nested);
		ret_value = _file_read(ht, fd, sfd, buf, bufsize, private, nested, slow);
		if (ret_value < 0)
			sd->ret_value = -errno;
		else {
			sd->ret_value = ret_value;
			vu_poke_iov_arg(iovaddr, iov, iovcnt, buf, ret_value, nested);
		}
		vu_free_iov_arg(iov, buf, nested);
	}
}

void file_wi_read(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	if (ht) {
		_file_wx_read(ht, sd, 0);
		sd->action = SKIPIT;
	}
}

void slow_wi_read(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	if (ht) {
		int nested = sd->extra->nested;
		if (!nested) {
			int fd = sd->syscall_args[0];
			struct slowcall *sc = vu_slowcall_in(ht, fd, EPOLLIN, nested);
			if (sc != NULL) {
				sd->inout = sc;
				sd->action = BLOCKIT;
				return;
			}
		}
		_file_wx_read(ht, sd, 1);
		sd->action = SKIPIT;
	}
}

void slow_wd_read(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	struct slowcall *sc = sd->inout;
	sd->waiting_pid = vu_slowcall_during(sc);
}

void slow_wo_read(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	int nested = sd->extra->nested;
	struct slowcall *sc = sd->inout;
	int fd = sd->syscall_args[0];
	if (sc != NULL) {
		vu_slowcall_out(sc, ht, fd, EPOLLIN, nested);
		if (sd->waiting_pid != 0) {
			sd->ret_value = -EINTR;
			sd->action = SKIPIT;
			return;
		}
	}
	_file_wx_read(ht, sd, 1);
}

/* write, writev */
static ssize_t _file_write(struct vuht_entry_t *ht, int fd,
		int sfd, const void *buf, size_t count, void *private, int nested, int slow) {
	if (slow == 0 && (service_getflags(ht) & VU_USE_PRW)) {
		ssize_t ret_value;
		off_t pos, size;
		int flflags;
		flflags = vu_fd_get_flflags(fd, nested);
		vu_fd_get_possize_lock(fd, nested, &pos, &size);
		if (flflags > 0 && (flflags & O_APPEND))
			pos = size;
		ret_value = service_syscall(ht, __VU_pwrite64)(sfd, buf, count, pos, 0, private);
		if (ret_value >= 0) {
			pos += ret_value;
			if (pos > size) size = pos;
		}
		vu_fd_set_possize_unlock(fd, nested, pos, size);
		return ret_value;
	} else
		return service_syscall(ht, __VU_write)(sfd, buf, count, private);
}

static void _file_wx_write(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd, int slow) {
	if (ht) {
		int fd = sd->syscall_args[0];
		int nested = sd->extra->nested;
		void *private = NULL;
		int sfd = vu_fd_get_sfd(fd, &private, nested);
		if (sd->syscall_number == __NR_write) {
			uintptr_t addr =  sd->syscall_args[1];
			size_t bufsize = sd->syscall_args[2];
			void *buf;
			ssize_t ret_value;
			vu_alloc_peek_arg(addr, buf, bufsize, nested);
			ret_value = _file_write(ht, fd, sfd, buf, bufsize, private, nested, slow);
			if (ret_value < 0)
				sd->ret_value = -errno;
			else
				sd->ret_value = ret_value;
			vu_free_arg(buf, nested);
		} else { // writev
			uintptr_t iovaddr = sd->syscall_args[1];
			int iovcnt = sd->syscall_args[2];
			struct iovec *iov;
			void *buf;
			ssize_t ret_value;
			size_t bufsize;
			vu_alloc_peek_iov_arg(iovaddr, iov, iovcnt, buf, bufsize, nested);
			ret_value = _file_write(ht, fd, sfd, buf, bufsize, private, nested, slow);
			if (ret_value < 0)
				sd->ret_value = -errno;
			else
				sd->ret_value = ret_value;
			vu_free_iov_arg(iov, buf, nested);
		}
		sd->action = SKIPIT;
	}
}

void file_wi_write(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	if (ht) {
		_file_wx_write(ht, sd, 0);
		sd->action = SKIPIT;
	}
}

void slow_wi_write(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	if (ht) {
		int nested = sd->extra->nested;
		if (!nested) {
			int fd = sd->syscall_args[0];
			struct slowcall *sc = vu_slowcall_in(ht, fd, EPOLLOUT, nested);
			if (sc != NULL) {
				sd->inout = sc;
				sd->action = BLOCKIT;
				return;
			}
		}
		_file_wx_write(ht, sd, 1);
		sd->action = SKIPIT;
	}
}

void slow_wd_write(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	struct slowcall *sc = sd->inout;
	sd->waiting_pid = vu_slowcall_during(sc);
}

void slow_wo_write(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	int nested = sd->extra->nested;
	struct slowcall *sc = sd->inout;
	int fd = sd->syscall_args[0];
	if (sc != NULL) {
		vu_slowcall_out(sc, ht, fd, EPOLLOUT, nested);
		if (sd->waiting_pid != 0) {
			sd->ret_value = -EINTR;
			sd->action = SKIPIT;
			return;
		}
	}
	_file_wx_write(ht, sd, 1);
}

/* pread64, preadv, preadv2 */
void wi_pread(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	if (ht && S_ISDIR(sd->extra->statbuf.st_mode)) {
		sd->ret_value = -EISDIR;
		sd->action = SKIPIT;
	} else if (ht) {
		int fd = sd->syscall_args[0];
		int nested = sd->extra->nested;
		void *private = NULL;
		int sfd = vu_fd_get_sfd(fd, &private, nested);
		int flags = 0;
		if (sd->syscall_number == __NR_pread64) {
			uintptr_t addr =  sd->syscall_args[1];
			size_t bufsize = sd->syscall_args[2];
			off_t offset = sd->syscall_args[3];
			void *buf;
			ssize_t ret_value;
			vu_alloc_arg(addr, buf, bufsize, nested);
			ret_value = service_syscall(ht, __VU_pread64)(sfd, buf, bufsize, offset, flags, private);
			if (ret_value < 0)
				sd->ret_value = -errno;
			else {
				sd->ret_value = ret_value;
				if (ret_value > 0)
					vu_poke_arg(addr, buf, ret_value, nested);
			}
			vu_free_arg(buf, nested);
		} else { // preadv, preadv2
			uintptr_t iovaddr = sd->syscall_args[1];
			int iovcnt = sd->syscall_args[2];
			off_t offset = sd->syscall_args[3];
			if (sd->syscall_number == __NR_preadv2)
				flags = sd->syscall_args[4];
			struct iovec *iov;
			void *buf;
			ssize_t ret_value;
			size_t bufsize;
			vu_alloc_iov_arg(iovaddr, iov, iovcnt, buf, bufsize, nested);
			ret_value = service_syscall(ht, __VU_pread64)(sfd, buf, bufsize, offset, flags, private);
			if (ret_value < 0)
				sd->ret_value = -errno;
			else {
				sd->ret_value = ret_value;
				vu_poke_iov_arg(iovaddr, iov, iovcnt, buf, ret_value, nested);
			}
			vu_free_iov_arg(iov, buf, nested);
		}
		sd->action = SKIPIT;
	}
}

/* pwrite64, pwritev, pwritev2 */
static ssize_t _file_pwrite(struct vuht_entry_t *ht, int fd,
		int sfd, const void *buf, size_t count, off_t pos, int flags, void *private, int nested) {
	if (service_getflags(ht) & VU_USE_PRW) {
		ssize_t ret_value;
		off_t rw_pos, size; /* rw_pos, pos used by read/write. unchanged here */
		int flflags;
		flflags = vu_fd_get_flflags(fd, nested);
		vu_fd_get_possize_lock(fd, nested, &rw_pos, &size);
		if (flflags > 0 && (flflags & O_APPEND))
			pos = size;
		ret_value = service_syscall(ht, __VU_pwrite64)(sfd, buf, count, pos, flags, private);
		if (ret_value >= 0) {
			pos += ret_value;
			if (pos > size) size = pos;
		}
		vu_fd_set_possize_unlock(fd, nested, rw_pos, size);
		return ret_value;
	} else
		return service_syscall(ht, __VU_pwrite64)(sfd, buf, count, pos, flags, private);
}

void wi_pwrite(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	if (ht) {
		int fd = sd->syscall_args[0];
		int nested = sd->extra->nested;
		void *private = NULL;
		int sfd = vu_fd_get_sfd(fd, &private, nested);
		int flags = 0;
		if (sd->syscall_number == __NR_pwrite64) {
			uintptr_t addr =  sd->syscall_args[1];
			size_t bufsize = sd->syscall_args[2];
			off_t offset = sd->syscall_args[3];
			void *buf;
			ssize_t ret_value;
			vu_alloc_peek_arg(addr, buf, bufsize, nested);
			//ret_value = service_syscall(ht, __VU_pwrite64)(sfd, buf, bufsize, offset, flags, private);
			ret_value = _file_pwrite(ht, fd, sfd, buf, bufsize, offset, flags, private, nested);
			vu_free_arg(buf, nested);
			if (ret_value < 0)
				sd->ret_value = -errno;
			else
				sd->ret_value = ret_value;
		} else { // pwritev, pwritev2
			uintptr_t iovaddr = sd->syscall_args[1];
			int iovcnt = sd->syscall_args[2];
			off_t offset = sd->syscall_args[3];
			if (sd->syscall_number == __NR_pwritev2)
				flags = sd->syscall_args[4];
			struct iovec *iov;
			void *buf;
			ssize_t ret_value;
			size_t bufsize;
			vu_alloc_peek_iov_arg(iovaddr, iov, iovcnt, buf, bufsize, nested);
			//ret_value = service_syscall(ht, __VU_pwrite64)(sfd, buf, bufsize, offset, flags, private);
			ret_value = _file_pwrite(ht, fd, sfd, buf, bufsize, offset, flags, private, nested);
			if (ret_value < 0)
				sd->ret_value = -errno;
			else
				sd->ret_value = ret_value;
			vu_free_iov_arg(iov, buf, nested);
		}
		sd->action = SKIPIT;
	}
}

/* getdents64, getdents */
void wi_getdents64(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	if (ht) {
		int fd = sd->syscall_args[0];
		int nested = sd->extra->nested;
		void *private = NULL;
		int sfd = vu_fd_get_sfd(fd, &private, nested);
		uintptr_t addr =  sd->syscall_args[1];
		unsigned int bufsize = sd->syscall_args[2];
		void *buf;
		int ret_value;
		vu_alloc_arg(addr, buf, bufsize, nested);
		ret_value = service_syscall(ht, __VU_getdents64)(sfd, buf, bufsize, private);
		if (ret_value < 0)
			sd->ret_value = -errno;
		else {
			/* The modules implement getdents64 only. umvu supports the (obsolete)
			 * getdent using the mudule's getdents64 and converting the returned buffer */
			if (sd->syscall_number == __NR_getdents)
				dirent64_to_dirent(buf, ret_value);
			vu_poke_arg(addr, buf, ret_value, nested);
			sd->ret_value = ret_value;
		}
		vu_free_arg(buf, nested);
		sd->action = SKIPIT;
	}
}

/* dup, dup2, dup3 */
/* dup is implemented as a builtin functionnality. Nested requests of dup
 * are simply executed and the fd table updated */
void wi_dup3(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	int nested = sd->extra->nested;
	if (nested) {
		int fd = sd->syscall_args[0];
		int newfd;
		int flags;
		switch (sd->syscall_number) {
			case __NR_dup: newfd = r_dup(fd);
										 flags = 0;
										 break;
			case __NR_dup2: newfd = sd->syscall_args[1];
											newfd = r_dup2(fd, newfd);
											flags = 0;
											break;
			case __NR_dup3: newfd = sd->syscall_args[1];
											flags = sd->syscall_args[2];
											newfd = r_dup3(fd, newfd, flags);
											break;
			default: default_nosys(sd);
		}
		sd->action = SKIPIT;
		if (newfd < 0)
			sd->ret_value = -errno;
		else {
			if (newfd != fd)
				vu_fd_dup(newfd, VU_NESTED, fd, flags);
			sd->ret_value = newfd;
		}
	} else {
		sd->action = DOIT_CB_AFTER;
	}
}

void wo_dup3(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	int newfd = sd->orig_ret_value;
	int fd = sd->syscall_args[0];
	/* dup2 does nothing if fd == newfd */
	if (newfd >= 0 && fd != newfd) {
		int flags = 0;
		if (sd->syscall_number == __NR_dup3)
			flags = sd->syscall_args[2];
		vu_fd_dup(newfd, VU_NOT_NESTED, fd, flags);
	}
	sd->ret_value = newfd;
}

/* fcntl:
 *  - F_[GS]ETFD, i.e. FD_CLOEXEC: it is a built-in feature, the fdtable support
 *    closes the files when apporpriate on execs.
 *  - F_[GS]ETFL, request forwarded to the module
 *  - F_DUP*, it is similar to dup/dup2/dup3 here above */
/* F_SETFL on a virtual fd (fcntl, ioctl FIONBIO and FIOASYNC).
	 if the module does not implement fcntl, umvu records the flags */
int vu_wrap_setfl(struct vuht_entry_t *ht, int fd, int nested, int flags) {
	void *private = NULL;
	int sfd = vu_fd_get_sfd(fd, &private, nested);
	if (service_syscall(ht, __VU_fcntl)(sfd, F_SETFL, flags, private) < 0 && errno != ENOSYS)
		return -errno;
	vu_fd_set_flflags(fd, nested, flags);
	return 0;
}

void wi_fcntl(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	int nested = sd->extra->nested;
	int fd = sd->syscall_args[0];
	int cmd = sd->syscall_args[1];
	int ret_value;
	if (ht) {
		void *private = NULL;
		int sfd = vu_fd_get_sfd(fd, &private, nested);
		switch (cmd) { /* common mgmt virtual fd*/
			case F_GETFD:
				ret_value = vu_fd_get_fdflags(fd, nested);
				sd->ret_value = (ret_value < 0) ? -EBADF : ret_value;
				sd->action = SKIPIT;
				return;
			case F_SETFD:
				{
					int flags = sd->syscall_args[2];
					vu_fd_set_fdflags(fd, nested, flags);
					sd->ret_value = 0;
					/* DO IT */
				}
				return;
			case F_GETFL:
				ret_value = vu_fd_get_flflags(fd, nested);
				if (ret_value != -1 && (ret_value & O_PATH)) {
					/* O_PATH: the module has not opened the file */
					sd->ret_value = ret_value;
					sd->action = SKIPIT;
					return;
				}
				ret_value = service_syscall(ht, __VU_fcntl)(sfd, F_GETFL, 0, private);
				if (ret_value < 0) {
					sd->ret_value = -errno;
					if (errno == ENOSYS)
						sd->ret_value = vu_fd_get_flflags(fd, nested);
				}
				else
					sd->ret_value = ret_value;
				sd->action = SKIPIT;
				return;
			case F_SETFL:
				sd->ret_value = vu_wrap_setfl(ht, fd, nested, sd->syscall_args[2]);
				sd->action = SKIPIT;
				return;
		}
	} else {
		switch (cmd) { /* common mgmt real fd*/
			case F_GETFD:
			case F_GETFL:
				return; /* DOIT */
			case F_SETFD:
			case F_SETFL:
				sd->action = DOIT_CB_AFTER;
				return;
		}
	}
	if (nested) {
		switch(cmd) {
			case F_DUPFD:
			case F_DUPFD_CLOEXEC:
				{
					int newfd;
					int arg = sd->syscall_args[2];
					int flags = (cmd == F_DUPFD_CLOEXEC) ? FD_CLOEXEC : 0;
					newfd = fcntl(fd, cmd, arg);
					sd->action = SKIPIT;
					if (newfd < 0)
						sd->ret_value = -errno;
					else {
						if (newfd != fd)
							vu_fd_dup(newfd, VU_NESTED, fd, flags);
						sd->ret_value = newfd;
					}
				}
				return;
		}
	} else {
		switch(cmd) {
			case F_DUPFD:
			case F_DUPFD_CLOEXEC:
				sd->action = DOIT_CB_AFTER;
				return;
		}
	}
}

void wd_fcntl(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
}

void wo_fcntl(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	int nested = sd->extra->nested;
	int fd = sd->syscall_args[0];
	int cmd = sd->syscall_args[1];
	int ret_value = sd->orig_ret_value;
	switch(cmd) {
		case F_DUPFD:
		case F_DUPFD_CLOEXEC:
			{
				int newfd = ret_value;
				int flags = (cmd == F_DUPFD_CLOEXEC) ? FD_CLOEXEC : 0;
				if (newfd >= 0 && fd != newfd)
					vu_fd_dup(newfd, VU_NOT_NESTED, fd, flags);
			}
			break;
		case F_SETFD:
			{
				int flags = sd->syscall_args[2];
				if (ret_value >= 0)
					vu_fd_set_fdflags(fd, nested, flags);
			}
			break;
		case F_SETFL:
			{
				int flags = sd->syscall_args[2];
				if (ret_value >= 0)
					vu_fd_set_flflags(fd, nested, flags);
			}
			break;
	}
	sd->ret_value = ret_value;
}

/* unshare: the thread gets a private copy of its fd table (CLONE_FILES)
	 and of its cwd, root and umask (CLONE_FS) */
void wi_unshare(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	if (!sd->extra->nested)
		sd->action = DOIT_CB_AFTER;
}

void wo_unshare(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	if (sd->orig_ret_value == 0) {
		int flags = sd->syscall_args[0];
		if (flags & CLONE_FILES)
			vu_fd_unshare();
		/* as in the kernel: CLONE_NEWNS and CLONE_NEWUSER imply CLONE_FS */
		if (flags & (CLONE_FS | CLONE_NEWNS | CLONE_NEWUSER))
			vu_fs_unshare();
	}
	sd->ret_value = sd->orig_ret_value;
}

/* umask */
/* umask always succeeds. just copy the value */
void wi_umask(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	int nested = sd->extra->nested;
	if (!nested) {
		int umask = sd->syscall_args[0];
		vu_fs_set_umask(umask);
	}
}

/* lseek */
void wi_lseek(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	if (ht) {
		/* standard args */
		int nested = sd->extra->nested;
		off_t ret_value;
		/* args */
		int fd = sd->syscall_args[0];
		void *private = NULL;
		int sfd = vu_fd_get_sfd(fd, &private, nested);
		off_t offset = sd->syscall_args[1];
		int whence = sd->syscall_args[2];
		/* call */
		sd->action = SKIPIT;
		/* VU_USE_PRW */
		if (service_getflags(ht) & VU_USE_PRW) {
			off_t pos, size;
			off_t modsize;
			vu_fd_get_possize_lock(fd, nested, &pos, &size);
			switch (whence) {
				case SEEK_SET: ret_value = offset;
											 break;
				case SEEK_CUR: ret_value = pos + offset;
											 break;
				case SEEK_END: modsize = service_syscall(ht, __VU_lseek)(sfd, 0, SEEK_END, private);
											 if (modsize >= 0)
												 ret_value = modsize + offset;
											 else
												 ret_value = size + offset;
											 break;
				default: ret_value = -EINVAL;
			}
			if (ret_value >= 0) {
				off_t modpos = service_syscall(ht, __VU_lseek)(sfd, ret_value, SEEK_SET, private);
				if (modpos >= 0)
					ret_value = modpos;
				else if (errno != ENOSYS)
					ret_value = -errno;
			}
			if (ret_value >= 0) pos = ret_value;
			vu_fd_set_possize_unlock(fd, nested, pos, size);
			sd->ret_value = ret_value;
		} else {
			ret_value = service_syscall(ht, __VU_lseek)(sfd, offset, whence, private);
			if (ret_value < 0)
				sd->ret_value = -errno;
			else
				sd->ret_value = ret_value;
		}
	}
}

#ifdef SPLICE_SUPPORT

/* partial implementation of splice(2).
	 off_in, off_out and flags args are currently ignored */

void wi_splice(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	int nested = sd->extra->nested;
	if (ht) {
		int fd_in = sd->syscall_args[0];
		uintptr_t off_in = sd->syscall_args[1];
		int fd_out = sd->syscall_args[2];
		uintptr_t off_out = sd->syscall_args[3];
		size_t len = sd->syscall_args[4];
		unsigned int flags = sd->syscall_args[5];

		(void) flags;
		(void) off_in;
		(void) off_out;

		mode_t modein = vu_fd_get_mode(fd_in, nested);
		mode_t modeout = vu_fd_get_mode(fd_out, nested);

		sd->action = SKIPIT;
		char *buf = malloc(len);
		if (buf == NULL) {
			sd->ret_value = -ENOMEM;
			return;
		}

		if (modein != 0 && !S_ISFIFO(modein)) {
			pid_t pid = umvu_gettid();
			pid_t pidfd = native_syscall(SYS_pidfd_open, pid, PIDFD_THREAD);
			if (pidfd < 0) {
				sd->ret_value = -EFAULT;
				goto splice_err;
			}
			int lfd_out = native_syscall(SYS_pidfd_getfd, pidfd, fd_out, 0);
			close(pidfd);
			if (lfd_out < 0) {
				sd->ret_value = -EFAULT;
				goto splice_err;
			}
			struct stat lfdst;
			if (r_fstat(lfd_out, &lfdst) < 0 || !S_ISFIFO(lfdst.st_mode)) {
				close(lfd_out);
				sd->ret_value = -EFAULT;
				goto splice_err;
			}
			void *private = NULL;
			/* sfd is the "service file descriptor": the int value returned by the service
			 * implementation of open */
			int sfd = vu_fd_get_sfd(fd_in, &private, nested);
			ssize_t n = _file_read(ht, fd_in, sfd, buf, len, private, nested, 0);
			if (n < 0 && errno == ENOSYS)
				n = service_syscall(ht, __VU_read)(sfd, buf, len, private);
			if (n >= 0)
				n = r_write(lfd_out, buf, n);
			sd->ret_value = (n >= 0) ? n : -errno;
			// printk("SPLICE virt2pipe %d %d %d %o %zd -> %d\n",pid,pidfd,lfd_out,lfdst.st_mode,len,sd->ret_value);
			close(lfd_out);
		} else if (modeout != 0 && !S_ISFIFO(modeout)) {
			pid_t pid = umvu_gettid();
			pid_t pidfd = native_syscall(SYS_pidfd_open, pid, PIDFD_THREAD);
			if (pidfd < 0) {
				sd->ret_value = -EFAULT;
				goto splice_err;
			}
			int lfd_in = native_syscall(SYS_pidfd_getfd, pidfd, fd_in, 0);
			close(pidfd);
			if (lfd_in < 0) {
				sd->ret_value = -EFAULT;
				goto splice_err;
			}
			struct stat lfdst;
			if (r_fstat(lfd_in, &lfdst) < 0 || !S_ISFIFO(lfdst.st_mode)) {
				close(lfd_in);
				sd->ret_value = -EFAULT;
				goto splice_err;
			}
			void *private = NULL;
			/* sfd is the "service file descriptor": the int value returned by the service
			 * implementation of open */
			int sfd = vu_fd_get_sfd(fd_out, &private, nested);
			ssize_t nin = r_read(lfd_in, buf, len);
			if (nin >= 0) {
				ssize_t n = _file_write(ht, fd_out, sfd, buf, nin, private, nested, 0);
				if (n < 0 && errno == ENOSYS)
					n = service_syscall(ht, __VU_write)(sfd, buf, nin, private);
				sd->ret_value = (n >= 0) ? n : -errno;
			} else
				sd->ret_value = -errno;
			// printk("SPLICE pipe2virt %d %d %d %o %zd -> %d\n",pid,pidfd,lfd_in,lfdst.st_mode,len,sd->ret_value);
			close(lfd_in);
		}
splice_err:
		xfree(buf);
	}
}
#else
void wi_splice(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	sd->action = SKIPIT;
	sd->ret_value = -ENOSYS;
}
#endif

void wi_sendfile(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	sd->action = SKIPIT;
	sd->ret_value = -ENOSYS;
}

void wi_copy_file_range(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	sd->action = SKIPIT;
	sd->ret_value = -ENOSYS;
}

/* read on a directory fails with EISDIR (the default for unsupported
 * file types is EINVAL) */
static void dir_wi_read(struct vuht_entry_t *ht, struct syscall_descriptor_t *sd) {
	if (ht != NULL) {
		sd->ret_value = -EISDIR;
		sd->action = SKIPIT;
	}
}

__attribute__((constructor))
	static void init(void) {
		vu_fnode_set_close_upcall(S_IFREG, file_close_upcall);
		vu_fnode_set_close_upcall(S_IFDIR, file_close_upcall);
		vu_fnode_set_close_upcall(S_IFCHR, file_close_upcall);
		vu_fnode_set_close_upcall(S_IFBLK, file_close_upcall);
		vu_fnode_set_close_upcall(S_IFLNK, file_close_upcall);
		vu_fnode_set_unlink_tmpfile_upcall(file_unlink_tmpfile_upcall);
		multiplex_read_wrappers(S_IFREG, file_wi_read, NULL, NULL);
		multiplex_read_wrappers(S_IFBLK, file_wi_read, NULL, NULL);
		multiplex_read_wrappers(S_IFDIR, dir_wi_read, NULL, NULL);
		multiplex_read_wrappers(S_IFCHR, slow_wi_read, slow_wd_read, slow_wo_read);
		multiplex_write_wrappers(S_IFREG, file_wi_write, NULL, NULL);
		multiplex_write_wrappers(S_IFBLK, file_wi_write, NULL, NULL);
		multiplex_write_wrappers(S_IFCHR, slow_wi_write, slow_wd_write, slow_wo_write);
	}
