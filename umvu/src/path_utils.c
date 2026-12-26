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

#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <canonicalize.h>
#include <epoch.h>
#include <arch_table.h>
#include <service.h>
#include <hashtable.h>
#include <syscall_defs.h>
#include <sys/mount.h>
#include <umvu_peekpoke.h>
#include <hashtable.h>
#include <r_table.h>
#include <vu_fs.h>
#include <vu_fd_table.h>
#include <linux_32_64.h>
#include <vu_pushpop.h>
#include <vu_log.h>
#include <path_utils.h>
#include <vu_execute.h>
#include <vu_access_emu.h>

#define DEFAULT_REALPATH_FLAGS (PERMIT_NONEXISTENT_LEAF | CHECK_S_IXALL_ON_DIRS)

struct realpath_arg_t {
	int dirfd;
	uint8_t nested;
	uint8_t need_rewrite;
	struct vu_stat *statbuf;
};

static inline int realpath_flags(int flags) {
	return DEFAULT_REALPATH_FLAGS |
		(flags & (FOLLOWLINK | PERMIT_EMPTY_PATH));
}

/* get a pathname from a user space process and canonicalize it.
	 Trailing slashes mean that the pathname must be a directory: they are
	 removed (canonicalized paths have no trailing slash) and symbolic links
	 are followed (unless TRAILING_SLASH_NOFOLLOW). If trailing_slash != NULL, *trailing_slash is set and the
	 caller checks the file (see get_syspath), otherwise the file must be an
	 existing directory (ENOTDIR or ENOENT) */
char *get_path(int dirfd, syscall_arg_t addr, struct vu_stat *buf, int flags,
		uint8_t *need_rewrite, uint8_t *trailing_slash, int nested) {
	char pathbuf[nested ? 0 : PATH_MAX];
	char *path;
	struct vu_stat nullbuf[buf == NULL];
	struct realpath_arg_t realpath_arg = {
		.dirfd = dirfd,
		.nested = nested,
		.need_rewrite = 0,
		.statbuf = (buf == NULL) ? nullbuf : buf};
	char *ret_value;
	size_t len;
	uint8_t slash = 0;
	if (nested)
		path = (char *) addr;
	else {
		path = pathbuf;
		umvu_peek_str(addr, path, PATH_MAX);
	}
	for (len = strlen(path); len > 1 && path[len - 1] == '/'; len--)
		slash = 1;
	if (slash) {
		path = strndupa(path, len);
		if (!(flags & TRAILING_SLASH_NOFOLLOW))
			flags |= FOLLOWLINK;
	}
	ret_value = canon_realpath_dup(path, realpath_flags(flags), &realpath_arg);
	if (ret_value != NULL && slash && trailing_slash == NULL) {
		mode_t mode = realpath_arg.statbuf->st_mode;
		if (mode != 0 && !S_ISDIR(mode)) {
			free(ret_value);
			ret_value = NULL;
			errno = ENOTDIR;
		} else if (mode == 0) {
			free(ret_value);
			ret_value = NULL;
			errno = ENOENT;
		}
	}
	printkdebug(p,"get_%spath %d %s%s->%s errno:%d epoch:0x%lx rewr:%d",
			nested ? "nested_" : "",
			dirfd, path, slash ? "/" : "", ret_value, errno, get_vepoch(), realpath_arg.need_rewrite);
	if (need_rewrite)
		*need_rewrite = realpath_arg.need_rewrite;
	if (trailing_slash)
		*trailing_slash = slash;
	return ret_value;
}

/* special case (type == 3) in vu_arch_table.
 * ARCH_TYPE_SYMLINK_NOFOLLOW can be set on or off depending on a specific flag */
int path_check_exceptions(int syscall_number, syscall_arg_t *args) {
	int nargs = vu_arch_table_nargs(syscall_number);
	switch (syscall_number) {
		case __NR_openat:
			return (args[2] & O_NOFOLLOW) ? 3 : 2;
		case __NR_open:
			return (args[1] & O_NOFOLLOW) ? 1 : 0;
		case __NR_umount2:
			return (args[1] & UMOUNT_NOFOLLOW) ? 1 : 0;
		case __NR_unlinkat:
		case __NR_readlinkat:
			return 3;
		/* the final symlink of the path of a new file (or the new path of
		 * link and rename) is never followed (EEXIST, or rename replaces it) */
		case __NR_mkdirat:
		case __NR_mknodat:
		case __NR_symlinkat:
		case __NR_linkat:
		case __NR_renameat:
		case __NR_renameat2:
			return 3;
		case __NR_statx:
			return (args[2] & AT_SYMLINK_NOFOLLOW) ? 3 : 2;
		default:
			return (args[nargs-1] & AT_SYMLINK_NOFOLLOW) ? 3 : 2;
	}
}

/* Some at- syscalls support AT_EMPTY_PATH flags.
	 If the path is empty these system calls operate on the dirfd file */
static inline int is_at_empty_path(int syscall_number, syscall_arg_t *args) {
	int nargs = vu_arch_table_nargs(syscall_number);
	/* only system calls of type 3 have a flags argument
		 (e.g. for mkdirat or renameat the last argument is a mode or a pathname) */
	if (vu_arch_table_type(syscall_number) != 3)
		return 0;
	switch (syscall_number) {
		case __NR_openat:
		case __NR_open:
		case __NR_umount2:
		case __NR_unlinkat:
		case __NR_readlinkat:
		case __NR_mkdirat:
		case __NR_mknodat:
		case __NR_symlinkat:
		case __NR_renameat:
		case __NR_renameat2:
			return 0;
		case __NR_linkat:
			/* AT_EMPTY_PATH refers to oldpath (see wi_link), not to newpath */
			return 0;
		case __NR_statx:
			return (args[2] & AT_EMPTY_PATH);
		default:
			return (args[nargs-1] & AT_EMPTY_PATH);
	}
}

/* AT_EMPTY_PATH is set and the pathname argument is an empty string:
	 the system call operates on the file referred to by dirfd */
int is_at_empty_syspath(struct syscall_descriptor_t *sd) {
	int syscall_number = sd->syscall_number;
	int patharg = vu_arch_table_patharg(syscall_number);
	if (patharg >= 0) {
		int type = vu_arch_table_type(syscall_number);
		if (type == 3)
			type = path_check_exceptions(syscall_number, sd->syscall_args);
		if ((type & ARCH_TYPE_IS_AT) && is_at_empty_path(syscall_number, sd->syscall_args)) {
			char firstchar;
			return umvu_peek_data(sd->syscall_args[patharg + 1], &firstchar, 1) == 0 && firstchar == 0;
		}
	}
	return 0;
}

/* system calls on the name of a file in its directory: as in Linux,
	 a symbolic link followed by trailing slashes is not followed */
static int trailing_slash_nofollow(int syscall_number) {
	switch (syscall_number) {
		case __NR_mkdir:
		case __NR_mkdirat:
		case __NR_mknod:
		case __NR_mknodat:
		case __NR_symlink:
		case __NR_symlinkat:
		case __NR_link:
		case __NR_linkat:
		case __NR_unlink:
		case __NR_unlinkat:
		case __NR_rmdir:
		case __NR_rename:
		case __NR_renameat:
		case __NR_renameat2:
			return TRAILING_SLASH_NOFOLLOW;
		default:
			return 0;
	}
}

/* a pathname with trailing slashes must be a directory (as in Linux):
	 open with O_CREAT fails with EISDIR, an existing file which is not a
	 directory with ENOTDIR (EEXIST for the system calls creating a file).
	 If the file does not exist, only mkdir and rename (of a directory,
	 see wi_rename) can create it, the others fail with ENOENT */
static char *check_trailing_slash(int syscall_number, syscall_arg_t *args,
		char *path, struct vu_stat *buf) {
	int creat = 0;
	int newfile = 0;
	if (path == NULL)
		return NULL;
	switch (syscall_number) {
		case __NR_open: creat = args[1] & O_CREAT; break;
		case __NR_openat: creat = args[2] & O_CREAT; break;
		case __NR_creat: creat = 1; break;
		case __NR_mkdir:
		case __NR_mkdirat:
		case __NR_mknod:
		case __NR_mknodat:
		case __NR_symlink:
		case __NR_symlinkat:
		case __NR_link:
		case __NR_linkat: newfile = 1; break;
	}
	if (creat)
		errno = EISDIR;
	else if (buf->st_mode != 0) {
		if (S_ISDIR(buf->st_mode))
			return path;
		errno = newfile ? EEXIST : ENOTDIR;
	} else {
		switch (syscall_number) {
			case __NR_mkdir:
			case __NR_mkdirat:
			case __NR_rename:
			case __NR_renameat:
			case __NR_renameat2:
				return path;
		}
		errno = ENOENT;
	}
	free(path);
	return NULL;
}

/* get the pathname argument of a system call, canonicalize it. The return value is
	 a dynamically allocated string */
char *get_syspath(struct syscall_descriptor_t *sd, struct vu_stat *buf,
		uint8_t *need_rewrite, uint8_t *trailing_slash) {
	int syscall_number = sd->syscall_number;
	int patharg = vu_arch_table_patharg(syscall_number);
	int dirfd = AT_FDCWD;

	*trailing_slash = 0;
	if (patharg < 0) {
		errno = 0;
		return NULL;
	} else {
		int flags = FOLLOWLINK;
		int type = vu_arch_table_type(syscall_number);
		if (type == 3)
			type = path_check_exceptions(syscall_number, sd->syscall_args);
		if (type & ARCH_TYPE_SYMLINK_NOFOLLOW)
			flags &= ~FOLLOWLINK;
		if (type & ARCH_TYPE_IS_AT) {
			dirfd = sd->syscall_args[patharg];
			patharg++;
			if (is_at_empty_path(syscall_number, sd->syscall_args))
				flags |= PERMIT_EMPTY_PATH;
		}
		char *path = get_path(dirfd, sd->syscall_args[patharg], buf,
				flags | trailing_slash_nofollow(syscall_number),
				need_rewrite, trailing_slash, VU_NOT_NESTED);
		return *trailing_slash ?
			check_trailing_slash(syscall_number, sd->syscall_args, path, buf) : path;
	}
}

/* get the pathname argument of a *nested* system call, canonicalize it. The return value is
	 a dynamically allocated string */
char *get_nested_syspath(int syscall_number, syscall_arg_t *args, struct vu_stat *buf,
		uint8_t *need_rewrite, uint8_t *trailing_slash) {
	int patharg = vu_arch_table_patharg(syscall_number);
	int dirfd = AT_FDCWD;
	*trailing_slash = 0;
	if (patharg < 0) {
		errno = 0;
		return NULL;
	} else {
		int flags = FOLLOWLINK;
		int type = vu_arch_table_type(syscall_number);
		if (type == 3)
			type = path_check_exceptions(syscall_number, args);
		if (type & ARCH_TYPE_SYMLINK_NOFOLLOW)
			flags &= ~FOLLOWLINK;
		if (type & ARCH_TYPE_IS_AT) {
			dirfd = args[patharg];
			patharg++;
			if (is_at_empty_path(syscall_number, args))
				flags |= PERMIT_EMPTY_PATH;
		}
		char *path = get_path(dirfd, args[patharg], buf,
				flags | trailing_slash_nofollow(syscall_number),
				need_rewrite, trailing_slash, VU_NESTED);
		return *trailing_slash ?
			check_trailing_slash(syscall_number, args, path, buf) : path;
	}
}

/* get the pathname argument of a *virtual* system call, canonicalize it. The return value is
	 a dynamically allocated string */
char *get_vsyspath(struct syscall_descriptor_t *sd, struct vu_stat *buf,
		uint8_t *need_rewrite, uint8_t *trailing_slash) {
	int syscall_number = -sd->syscall_number;
	int patharg = vvu_arch_table_patharg(syscall_number);
	int dirfd = AT_FDCWD;
	*trailing_slash = 0;
	if (patharg < 0) {
		errno = 0;
		return NULL;
	} else {
		int flags = FOLLOWLINK;
		int type = vvu_arch_table_type(syscall_number);
		if (type & ARCH_TYPE_SYMLINK_NOFOLLOW)
			flags &= ~FOLLOWLINK;
		/* virtual system calls: a pathname with trailing slashes must be
			 an existing directory */
		return get_path(dirfd, sd->syscall_args[patharg], buf, flags,
				need_rewrite, NULL, VU_NOT_NESTED);
	}
}

/* rewrite the pathname argument of a system call.
	 newpath must be an absolute pathname */
void rewrite_syspath(struct syscall_descriptor_t *sd, char *newpath) {
	int syscall_number = sd->syscall_number;
	int patharg = vu_arch_table_patharg(syscall_number);

	if (patharg >= 0) {
		int type = vu_arch_table_type(syscall_number);
		if (type == 3)
			type = path_check_exceptions(syscall_number, sd->syscall_args);
		if (type & ARCH_TYPE_IS_AT)
			patharg++;
		rewrite_syspath_arg(sd, patharg, newpath);
	}
}

void rewrite_syspath_arg(struct syscall_descriptor_t *sd, int argno, char *newpath) {
	sd->syscall_args[argno] = vu_push(sd, newpath, strlen(newpath) + 1);
}

/* canonicalize's helper functions */
static inline mode_t get_lmode(struct vuht_entry_t *ht,
		const char *pathname, struct vu_stat *buf) {
	int stat_retval;
	if (ht)
		stat_retval = service_syscall(ht,__VU_lstat)(vuht_path2mpath(ht, pathname), buf, AT_SYMLINK_NOFOLLOW, -1, NULL);
	else
		stat_retval = r_vu_lstat(pathname, buf);
	if (stat_retval < 0)
		buf->st_mode = 0;
	return buf->st_mode;
}

static mode_t vu_lmode(const char *pathname, void *private) {
	struct vuht_entry_t *ht;
	struct realpath_arg_t *arg = private;
	epoch_t e = get_vepoch();
	struct vuht_entry_t *sht = vu_mod_getht();
	mode_t retval;

	ht = vuht_pick(CHECKPATH, (char *)pathname, NULL, SET_EPOCH);
	vu_mod_setht(ht);

	retval = get_lmode(ht, pathname, arg->statbuf);

	/* ALTERNATIVE #1: use vu_access_emu to decide if the dir is XOK */
#if 0
	if (S_ISDIR(retval) && (retval & S_IXALL) != S_IXALL &&
			vu_access_emu(buf, X_OK, AT_EACCESS | AT_SYMLINK_NOFOLLOW) == 0)
		retval |= S_IXALL;
#endif

	/* ALTERNATIVE #2: mimic root
		 ok to cd is it is OKX for somebody */
	if (S_ISDIR(retval) && (retval & S_IXALL) != 0)
		retval |= S_IXALL;

	if (ht) {
		arg->need_rewrite = 1;
		vuht_drop(ht);
	}
	set_vepoch(e);
	vu_mod_setht(sht);
	return retval;
}

/* readlink for path resolution.
 * NOTE (future work): non virtual symlinks are read by umvu itself, so
 * /proc/self (and /proc/thread-self) refer to umvu, not to the user process.
 * e.g. linkat(AT_FDCWD, "/proc/self/fd/N", ..., AT_SYMLINK_FOLLOW), the
 * idiom to give a name to an O_TMPFILE file, works for real files (umvu does
 * not rewrite the path, the kernel resolves it) but returns EXDEV for virtual
 * files (/proc/<pid>/fd/N would refer to the umvu's copy in its tmp dir anyway).
 * Planned solution: a vuproc module mounted on /proc providing the virtual view
 * (self -> the user process, fd/N -> the paths of the umvu fd table, cwd, root,
 * mounts...). No changes would be needed here: readlink is forwarded to the
 * module managing the path. */
static ssize_t vu_readlink(const char *pathname, char *buf, size_t bufsiz, void *private) {
	struct vuht_entry_t *ht;
	epoch_t e = get_vepoch();
	struct vuht_entry_t *sht = vu_mod_getht();
	ssize_t retval;

	ht = vuht_pick(CHECKPATH, (char *)pathname, NULL, SET_EPOCH);
	vu_mod_setht(ht);

	if (ht) {
		retval = service_syscall(ht, __VU_readlink)(vuht_path2mpath(ht, pathname), buf, bufsiz);
		vuht_drop(ht);
	} else
		retval = r_readlink(pathname, buf, bufsiz);
	set_vepoch(e);
	vu_mod_setht(sht);
	return retval;
}

static int vu_getcwd(char *pathname, size_t size, void *private) {
	struct realpath_arg_t *arg = private;
	if (arg->dirfd == AT_FDCWD) {
		if (arg->nested == 0) {
			vu_fs_get_cwd(pathname, size);
			return 0;
		} else
			return getcwd(pathname, size) == 0 ? -1 : 0;
	} else {
		vu_fd_get_path(arg->dirfd, arg->nested, pathname, size);
		if (*pathname == 0)
			strcpy(pathname, "/");
		return 0;
	}
}

static int vu_getroot(char *pathname, size_t size, void *private) {
	struct realpath_arg_t *arg = private;
	if (arg->nested) {
		pathname[0] = '/';
		pathname[1] = '\0';
	} else
		vu_fs_get_rootdir(pathname, size);
	return 0;
}

__attribute__((constructor))
	static void init(void) {
		struct canon_ops ops = {
			.lmode = vu_lmode,
			.readlink = vu_readlink,
			.getcwd = vu_getcwd,
			.getroot = vu_getroot,
		};
		canon_setops(&ops);
		debug_set_name(p, "PATH");
	}
