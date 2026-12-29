/*
 *   VUOS: view OS project
 *   Copyright (C) 2018  Renzo Davoli <renzo@cs.unibo.it>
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

#include <vumodule.h>
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/fsuid.h>
#include <pthread.h>
#include <vufstat.h>
#include <vufs.h>
#include <vufs_path.h>
#include <vufs_getdents.h>
#include <vufsa.h>

#define MAXSIZE ((1ULL<<((sizeof(size_t)*8)-1))-1)
#define CHUNKSIZE 4096

#define log_if_err(S, X) \
	do { \
		if ((X) < 0)  \
		printkdebug(V, "ERR: " #S "errno:%d", errno); \
	} while (0)

static void vufs_copyfile_stat(struct vufs_t *vufs, const char *path,
		struct vu_stat *rstat, struct vu_stat *vstat) {
	uid_t newuid = -1;
	gid_t newgid = -1;
	if (((rstat->st_mode ^ vstat->st_mode) & ~S_IFMT) != 0) {
		if (fchmodat(vufs->vdirfd, path, rstat->st_mode & ~S_IFMT, AT_SYMLINK_NOFOLLOW) < 0) {
			if (((rstat->st_mode ^ vstat->st_mode) & 0777) != 0)
				log_if_err(fchmodat, fchmodat(vufs->vdirfd, path, rstat->st_mode & 0777, AT_SYMLINK_NOFOLLOW));
		}
	}
	if (rstat->st_uid != vstat->st_uid)
		newuid = rstat->st_uid;
	if (rstat->st_gid != vstat->st_gid)
		newgid = rstat->st_gid;
	if (newuid != (uid_t) -1 || newgid != (gid_t) -1)
		log_if_err(fchownat, fchownat(vufs->vdirfd, path, newuid, newgid, AT_SYMLINK_NOFOLLOW));
}

static void vufs_copyfile_vufstat(struct vufs_t *vufs, const char *path,
		struct vu_stat *rstat, struct vu_stat *vstat) {
	uint32_t mask = vufstat_cmpstat(rstat, vstat) & VUFSTAT_COPYMASK;
	vufstat_write(vufs->ddirfd, path, rstat, mask);
}

/* callback of vufs_create_path for the virtual layer:
	 a parent directory can be created only if it is a directory of the
	 real layer (not deleted): its attributes are copied */
static int vufs_copyfile_create_path_cb(void *arg, int dirfd, const char *path) {
	struct vufs_t *vufs = arg;
	struct vu_stat rstat;
	struct vu_stat vstat;
	struct vu_stat newvstat;
	if (fstatat(vufs->rdirfd, path, &rstat, AT_SYMLINK_NOFOLLOW) < 0 ||
			!S_ISDIR(rstat.st_mode) || vufs_vdeleted(vufs, path))
		return -1;
	if (fstatat(vufs->vdirfd, path, &vstat, AT_EMPTY_PATH) == 0) {
		vufstat_merge(vufs->ddirfd, path, &rstat);
		vufs_copyfile_stat(vufs, path, &rstat, &vstat);
		if (fstatat(vufs->vdirfd, path, &newvstat, AT_EMPTY_PATH) == 0) {
			uint32_t mask = vufstat_cmpstat(&rstat, &newvstat) & VUFSTAT_COPYMASK;
			vufstat_write(vufs->ddirfd, path, &rstat, mask);
		}
	}
	return 0;
}

/* copy a regular file of the real layer in the virtual layer.
	 There is nothing to copy (return 0) if path is not a regular file of the real layer */
static int vufs_copyfile(struct vufs_t *vufs, const char *path, size_t truncate) {
	struct vu_stat instat;
	if (fstatat(vufs->rdirfd, path, &instat, AT_SYMLINK_NOFOLLOW) < 0 || !S_ISREG(instat.st_mode))
		return 0;
	int fdin = openat(vufs->rdirfd, path, O_RDONLY | O_NOFOLLOW, 0);
	if (fdin >= 0) {
		fstat(fdin, &instat);
		if (!S_ISREG(instat.st_mode)) {
			close(fdin);
			errno = EIO;
			return -1;
		} else {
			int fdout;
			vufs_create_path(vufs->vdirfd, path, vufs_copyfile_create_path_cb, vufs);
			fdout = openat(vufs->vdirfd, path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
			if (fdout >= 0) {
				struct vu_stat outstat;
				ssize_t n;
				char buf[CHUNKSIZE];
				fstat(fdout, &outstat);
				/* copy (at most truncate bytes) */
				while ((n = read(fdin, buf, truncate < CHUNKSIZE ? truncate : CHUNKSIZE)) > 0) {
					ssize_t nwritten = write(fdout, buf, n);
					if (nwritten != n) {
						if (nwritten >= 0)
							errno = EIO;
						n = -1;
						break;
					}
					truncate -= n;
				}
				if (n == 0) {
					vufstat_merge(vufs->ddirfd, path, &instat);
					vufs_copyfile_stat(vufs, path, &instat, &outstat);
					fstat(fdout, &outstat);
					vufs_copyfile_vufstat(vufs, path, &instat, &outstat);
				} else {
					/* a partial copy must not be used */
					int saved_errno = errno;
					unlinkat(vufs->vdirfd, path, 0);
					errno = saved_errno;
				}
				close(fdin);
				close(fdout);
				return n == 0 ? 0 : -1;
			} else {
				close(fdin);
				errno = EIO;
				return -1;
			}
		}
	}	else
		return -1;
}

/* create in the virtual layer an (empty) copy of a directory of the real layer,
	 with the same attributes */
static void vufs_copydir(struct vufs_t *vufs, const char *path) {
	size_t pathlen = strlen(path);
	char dirpath[pathlen + 2];
	snprintf(dirpath, pathlen + 2, "%s/", path);
	vufs_create_path(vufs->vdirfd, dirpath, vufs_copyfile_create_path_cb, vufs);
}

static void vufs_newopenfilestat(struct vufs_t *vufs, const char *path, int fd, mode_t mode) {
	struct vu_stat vstat;
	struct vu_stat newvstat;
	uint32_t mask;
	newvstat.st_uid = setfsuid(-1);
	newvstat.st_gid = setfsgid(-1); // XXX TBD setgid bit on dir
	newvstat.st_mode = mode & ~vu_mod_getumask();
	log_if_err(fchown, fchown(fd, newvstat.st_uid, newvstat.st_gid));
	if (fchmod(fd, newvstat.st_mode & ~S_IFMT) < 0)
		fchmod(fd, newvstat.st_mode & 0777);
	fstat(fd, &vstat);
	mask = vufstat_cmpstat(&vstat, &newvstat) & VUFSTAT_COPYMASK;
	vufstat_write(vufs->ddirfd, path, &newvstat, mask);
}

static void vufs_newfilestat(struct vufs_t *vufs, const char *path, struct vu_stat *newvstat, uint32_t mask, mode_t mode) {
	struct vu_stat vstat;
	if ((mask & VUFSTAT_UID) == 0)
		newvstat->st_uid = setfsuid(-1);
	if ((mask & VUFSTAT_GID) == 0)
		newvstat->st_gid = setfsgid(-1); // XXX TBD setgid bit on dir
	if ((mask & VUFSTAT_MODE) == 0)
		newvstat->st_mode = mode & ~vu_mod_getumask();
	log_if_err(fchownat, fchownat(vufs->vdirfd, path, newvstat->st_uid, newvstat->st_gid, AT_EMPTY_PATH));
	if (fchmodat(vufs->vdirfd, path, newvstat->st_mode & ~S_IFMT, AT_EMPTY_PATH) < 0)
		log_if_err(fchmodat, fchmodat(vufs->vdirfd, path, newvstat->st_mode & 0777, AT_EMPTY_PATH));
	fstatat(vufs->vdirfd, path, &vstat, AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH);
	mask |= vufstat_cmpstat(&vstat, newvstat) & VUFSTAT_COPYMASK;
	vufstat_write(vufs->ddirfd, path, newvstat, mask);
}

/* RDONLY SYSCALLS */
int vu_vufs_lstat(char *pathname, struct vu_stat *buf, int flags, int sfd, void *fdprivate) {
	struct vufs_t *vufs = vu_get_ht_private_data();
	pathname += 1;
	if (sfd >= 0) {
		int retval = fstat(sfd, buf);
		if (retval == 0)
			vufstat_merge(vufs->ddirfd, pathname, buf);
		return retval;
	} else {
		int retval = 0;
		vufsa_status status = VUFSA_START;
		vufsa_next vufsa_next = vufsa_select(vufs, O_RDONLY);
		while ((status = vufsa_next(status, vufs, pathname, retval)) != VUFSA_EXIT) {
			//printk("LSTAT status %d %d %d\n", status,retval, errno);
			switch (status) {
				case VUFSA_DOREAL:
					retval = fstatat(vufs->rdirfd, pathname, buf, flags | AT_EMPTY_PATH);
					break;
				case VUFSA_DOVIRT:
					retval = fstatat(vufs->vdirfd, pathname, buf, flags | AT_EMPTY_PATH);
					break;
				case VUFSA_FINAL:
					if (retval == 0)
						vufstat_merge(vufs->ddirfd, pathname, buf);
					break;
				case VUFSA_ERR:
					retval = -1;
					break;
			}
		}
		printkdebug(V, "LSTAT path:%s retvalue:%d errno:%d", pathname, retval, retval < 0 ? errno : 0);
		return retval;
	}
}

int vu_vufs_access(char *path, int mode, int flags) {
	struct vufs_t *vufs = vu_get_ht_private_data();
	vufsa_status status = VUFSA_START;
	int retval = 0;
	path += 1;
	vufsa_next vufsa_next = vufsa_select(vufs, O_RDONLY);
	while ((status = vufsa_next(status, vufs, path, retval)) != VUFSA_EXIT) {
		switch (status) {
			case VUFSA_DOREAL:
				retval = faccessat(vufs->rdirfd, path,
						mode, flags | AT_EMPTY_PATH);
				break;
			case VUFSA_DOVIRT:
				retval = faccessat(vufs->vdirfd, path,
						mode, flags | AT_EMPTY_PATH);
				break;
			case VUFSA_ERR:
				retval = -1;
				break;
		}
	}
	printkdebug(V, "ACCESS path:%s mode:%o retvalue:%d", path, mode, retval);
	return retval;
}

ssize_t vu_vufs_readlink(char *path, char *buf, size_t bufsiz) {
	struct vufs_t *vufs = vu_get_ht_private_data();
	vufsa_status status = VUFSA_START;
	int retval = 0;
	path += 1;
	vufsa_next vufsa_next = vufsa_select(vufs, O_RDONLY);
	while ((status = vufsa_next(status, vufs, path, retval)) != VUFSA_EXIT) {
		switch (status) {
			case VUFSA_DOREAL:
				retval = readlinkat(vufs->rdirfd, path, buf, bufsiz);
				break;
			case VUFSA_DOVIRT:
				retval = readlinkat(vufs->vdirfd, path, buf, bufsiz);
				break;
			case VUFSA_ERR:
				retval = -1;
				break;
		}
	}
	printkdebug(V, "READLINK path:%s retvalue:%d", path, retval);
	return retval;
}

int vu_vufs_statfs (const char *path, struct statfs *buf, int sfd, void *fdprivate) {
	if (sfd >= 0) {
		return fstatfs(sfd, buf);
	} else {
		struct vufs_t *vufs = vu_get_ht_private_data();
		vufsa_status status = VUFSA_START;
		int retval = 0;
		path += 1;
		vufsa_next vufsa_next = vufsa_select(vufs, O_RDONLY);
		while ((status = vufsa_next(status, vufs, path, retval)) != VUFSA_EXIT) {
			switch (status) {
				case VUFSA_DOREAL:
					/* openat O_EMPTY_PATH needed here */
					if (*path == 0)
						sfd = dup(vufs->rdirfd);
					else
						sfd = openat(vufs->rdirfd, path, O_PATH);
					if (sfd < 0)
						retval = -1;
					else {
						retval = fstatfs(sfd, buf);
						close(sfd);
					}
					break;
				case VUFSA_DOVIRT:
					/* openat O_EMPTY_PATH needed here */
					if (*path == 0)
						sfd = dup(vufs->vdirfd);
					else
						sfd = openat(vufs->vdirfd, path, O_PATH);
					if (sfd < 0)
						retval = -1;
					else {
						retval = fstatfs(sfd, buf);
						close(sfd);
					}
					break;
				case VUFSA_ERR:
					retval = -1;
					break;
			}
		}
		printkdebug(V, "STATFS path:%s retvalue:%d", path, retval);
		return retval;
	}
}

/* ALWAYS DELETE SYSCALLS */
int vu_vufs_unlink (const char *path) {
	struct vufs_t *vufs = vu_get_ht_private_data();
	vufsa_status status = VUFSA_START;
	int retval = 0;
	path += 1;
	vufsa_next vufsa_next = vufsa_select(vufs, O_UNLINK);
	while ((status = vufsa_next(status, vufs, path, retval)) != VUFSA_EXIT) {
		switch (status) {
			case VUFSA_DOREAL:
				retval = unlinkat(vufs->rdirfd, path, 0);
				break;
			case VUFSA_DOVIRT:
				retval = unlinkat(vufs->vdirfd, path, 0);
				break;
			case VUFSA_VUNLINK:
				retval = vufs_whiteout(vufs->ddirfd, path);
				break;
			case VUFSA_FINAL:
				if (vufs->ddirfd >= 0)
					vufstat_unlink(vufs->ddirfd, path);
				break;
			case VUFSA_ERR:
				retval = -1;
				break;
		}
	}
	printkdebug(V, "UNLINK path:%s retvalue:%d", path, retval);
	return retval;
}

int vu_vufs_rmdir(const char *path) {
	struct vufs_t *vufs = vu_get_ht_private_data();
	vufsa_status status = VUFSA_START;
	int retval = 0;
	path += 1;
	if (vufs_enotempty_ck(vufs, path) < 0)
		retval = -1;
	else {
		vufsa_next vufsa_next = vufsa_select(vufs, O_UNLINK);
		while ((status = vufsa_next(status, vufs, path, retval)) != VUFSA_EXIT) {
			switch (status) {
				case VUFSA_DOREAL:
					retval = unlinkat(vufs->rdirfd, path, AT_REMOVEDIR);
					break;
				case VUFSA_DOVIRT:
					retval = unlinkat(vufs->vdirfd, path, AT_REMOVEDIR);
					break;
				case VUFSA_VUNLINK:
					retval = vufs_whiteout(vufs->ddirfd, path);
					break;
				case VUFSA_FINAL:
					if (vufs->ddirfd >= 0)
						vufstat_unlink(vufs->ddirfd, path);
					break;
				case VUFSA_ERR:
					retval = -1;
					break;
			}
		}
	}
	printkdebug(V, "RMDIR path:%s retvalue:%d", path, retval);
	return retval;
}

/* ALWAYS CREATE SYSCALLS */
int vu_vufs_mkdir (const char *path, mode_t mode) {
	struct vufs_t *vufs = vu_get_ht_private_data();
	vufsa_status status = VUFSA_START;
	int retval = 0;
	size_t created;
	path += 1;
	vufsa_next vufsa_next = vufsa_select(vufs, O_CREAT | O_EXCL);
	while ((status = vufsa_next(status, vufs, path, retval)) != VUFSA_EXIT) {
		switch (status) {
			case VUFSA_DOREAL:
				retval = mkdirat(vufs->rdirfd, path, mode);
				break;
			case VUFSA_DOVIRT:
				created = vufs_create_path(vufs->vdirfd, path, vufs_copyfile_create_path_cb, vufs);
				retval = mkdirat(vufs->vdirfd, path, mode);
				if (retval < 0)
					vufs_destroy_path(vufs->vdirfd, path, created);
				if (retval >= 0 && vufs->ddirfd >= 0) {
					struct vu_stat statbuf;
					vufs_newfilestat(vufs, path, &statbuf, 0, mode);
				}
				break;
			case VUFSA_FINAL:
				// now virt dir exists, the real dir (if any) must stay hidden
				if (retval >=0)
					vufs_dewhiteout_dir(vufs->ddirfd, vufs->rdirfd, path);
				break;
			case VUFSA_ERR:
				retval = -1;
				break;
		}
	}
	printkdebug(V, "MKDIR path:%s mode:%o retvalue:%d", path, mode, retval);
	return retval;
}

int vu_vufs_symlink (const char *target, const char *path) {
	struct vufs_t *vufs = vu_get_ht_private_data();
	vufsa_status status = VUFSA_START;
	int retval = 0;
	size_t created;
	path += 1;
	vufsa_next vufsa_next = vufsa_select(vufs, O_CREAT | O_EXCL);
	while ((status = vufsa_next(status, vufs, path, retval)) != VUFSA_EXIT) {
		switch (status) {
			case VUFSA_DOREAL:
				retval = symlinkat(target, vufs->rdirfd, path);
				break;
			case VUFSA_DOVIRT:
				created = vufs_create_path(vufs->vdirfd, path, vufs_copyfile_create_path_cb, vufs);
				retval = symlinkat(target, vufs->vdirfd, path);
				if (retval < 0)
					vufs_destroy_path(vufs->vdirfd, path, created);
				if (retval >= 0 && vufs->ddirfd >= 0) {
					struct vu_stat statbuf;
					statbuf.st_mode = 0777;
					vufs_newfilestat(vufs, path, &statbuf, VUFSTAT_MODE, 0);
				}
				break;
			case VUFSA_FINAL:
				// now virt file exists, no need for whiteout file
				if (retval >=0)
					vufs_dewhiteout(vufs->ddirfd, path);
				break;
			case VUFSA_ERR:
				retval = -1;
				break;
		}
	}
	printkdebug(V, "SYMLINK path:%s target:%s retvalue:%d", path, target, retval);
	return retval;
}

int vu_vufs_mknod (const char *path, mode_t mode, dev_t dev) {
	struct vufs_t *vufs = vu_get_ht_private_data();
	vufsa_status status = VUFSA_START;
	int retval = 0;
	size_t created;
	path += 1;
	vufsa_next vufsa_next = vufsa_select(vufs, O_CREAT | O_EXCL);
	while ((status = vufsa_next(status, vufs, path, retval)) != VUFSA_EXIT) {
		switch (status) {
			case VUFSA_DOREAL:
				retval = mknodat(vufs->rdirfd, path, mode, dev);
				break;
			case VUFSA_DOVIRT:
				created = vufs_create_path(vufs->vdirfd, path, vufs_copyfile_create_path_cb, vufs);
				retval = mknodat(vufs->vdirfd, path, mode, dev);
				if (retval < 0 && vufs->ddirfd >= 0)
					retval = mknodat(vufs->vdirfd, path,
							(mode & ~S_IFMT) | S_IFREG, 0);
				if (retval < 0)
					vufs_destroy_path(vufs->vdirfd, path, created);
				if (retval >= 0 && vufs->ddirfd >= 0) {
					struct vu_stat buf;
					buf.st_mode = mode;
					buf.st_rdev = dev;
					vufs_newfilestat(vufs, path, &buf, VUFSTAT_TYPE | VUFSTAT_RDEV, mode);
				}
				break;
			case VUFSA_FINAL:
				// now virt file exists, no need for whiteout file
				if (retval >=0)
					vufs_dewhiteout(vufs->ddirfd, path);
				break;
			case VUFSA_ERR:
				retval = -1;
				break;
		}
	}
	printkdebug(V, "MKNOD path:%s mode:%o major:%d minor:%d retval:%d",
			path, mode, major(dev), minor(dev), retval);
	return retval;
}

/* LINK - RENAME */

/* 1 if path exists in the real layer (not deleted) and it is not a regular file:
	 it cannot be copied in the virtual layer */
static int vufs_rnotreg(struct vufs_t *vufs, const char *path) {
	struct vu_stat rstat;
	return vufs->rdirfd >= 0 &&
		fstatat(vufs->rdirfd, path, &rstat, AT_SYMLINK_NOFOLLOW) == 0 &&
		!S_ISREG(rstat.st_mode) && !vufs_vdeleted(vufs, path);
}

int vu_vufs_link (const char *oldpath, const char *newpath) {
	struct vufs_t *vufs = vu_get_ht_private_data();
	vufsa_status status = VUFSA_START;
	int retval = 0;
	size_t created;
	newpath += 1;
	oldpath += 1;
	vufsa_next vufsa_next = vufsa_select(vufs, O_CREAT | O_EXCL);
	while ((status = vufsa_next(status, vufs, newpath, retval)) != VUFSA_EXIT) {
		switch (status) {
			case VUFSA_DOREAL:
				retval = linkat(vufs->rdirfd, oldpath, vufs->rdirfd, newpath, 0);
				break;
			case VUFSA_DOVIRT:
				created = vufs_create_path(vufs->vdirfd, newpath, vufs_copyfile_create_path_cb, vufs);
				retval = linkat(vufs->vdirfd, oldpath, vufs->vdirfd, newpath, 0);
				if (vufs->rdirfd >= 0) {
					if (retval < 0 && errno == ENOENT) {
						if (vufs_rnotreg(vufs, oldpath)) {
							errno = EXDEV;
							retval = -1;
						} else
							retval = vufs_copyfile(vufs, oldpath, MAXSIZE);
						if (retval == 0) {
							retval = linkat(vufs->vdirfd, oldpath, vufs->vdirfd, newpath, 0);
							if (retval < 0) {
								unlinkat(vufs->vdirfd, oldpath, 0);
								vufstat_unlink(vufs->ddirfd, oldpath);
							}
						}
						if (retval == 0)
							vufstat_link(vufs->ddirfd, oldpath, newpath);
					}
				}
				if (retval < 0)
					vufs_destroy_path(vufs->vdirfd, newpath, created);
				break;
			case VUFSA_FINAL:
				// now virt file exists, no need for whiteout file
				if (retval >=0)
					vufs_dewhiteout(vufs->ddirfd, newpath);
				break;
			case VUFSA_ERR:
				retval = -1;
				break;
		}
	}
	printkdebug(V, "LINK oldpath:%s newpath:%s retvalue:%d", oldpath, newpath, retval);
	return retval;
}

int vu_vufs_rename (const char *oldpath, const char *newpath, int flags) {
	struct vufs_t *vufs = vu_get_ht_private_data();
	vufsa_status status = VUFSA_START;
	int retval = 0;
	size_t created;
	newpath += 1;
	oldpath += 1;
	vufsa_next vufsa_next = vufsa_select(vufs, O_RDWR);
	while ((status = vufsa_next(status, vufs, newpath, retval)) != VUFSA_EXIT) {
		switch (status) {
			case VUFSA_DOREAL:
				retval = syscall(__NR_renameat2, vufs->rdirfd, oldpath, vufs->rdirfd, newpath, flags);
				break;
			case VUFSA_DOVIRT:
				if (vufs_rnotreg(vufs, oldpath)) {
					/* real symlinks, fifos... cannot be copied, the entries of a real directory
						 cannot be moved: EXDEV, as in overlayfs (e.g. mv copies and deletes) */
					errno = EXDEV;
					retval = -1;
					break;
				}
				created = vufs_create_path(vufs->vdirfd, newpath, vufs_copyfile_create_path_cb, vufs);
				retval = syscall(__NR_renameat2, vufs->vdirfd, oldpath, vufs->vdirfd, newpath, flags);
				if (vufs->rdirfd >= 0) {
					if (retval < 0 && errno == ENOENT && vufs->rdirfd >= 0) {
						retval = vufs_copyfile(vufs, oldpath, MAXSIZE);
						if (retval == 0) {
							retval = syscall(__NR_renameat2, vufs->vdirfd, oldpath, vufs->vdirfd, newpath, flags);
							if (retval < 0) {
								unlinkat(vufs->vdirfd, oldpath, 0);
								vufstat_unlink(vufs->ddirfd, oldpath);
							}
						}
					}
					if (retval >= 0) {
						struct vu_stat rstat;
						/* the real file must not reappear as oldpath
							 (also when oldpath had already been copied in the virtual layer) */
						if (!(flags & RENAME_EXCHANGE) &&
								fstatat(vufs->rdirfd, oldpath, &rstat, AT_SYMLINK_NOFOLLOW) == 0)
							vufs_whiteout(vufs->ddirfd, oldpath);
						vufstat_rename(vufs->ddirfd, oldpath, newpath, flags);
					}
				}
				if (retval < 0)
					vufs_destroy_path(vufs->vdirfd, newpath, created);
				break;
			case VUFSA_FINAL:
				// now virt file exists, the real dir (if any) must stay hidden
				if (retval >=0)
					vufs_dewhiteout_dir(vufs->ddirfd, vufs->rdirfd, newpath);
				break;
			case VUFSA_ERR:
				retval = -1;
				break;
		}
	}
	printkdebug(V, "RENAME oldpath:%s newpath:%s retvalue:%d", oldpath, newpath, retval);
	return retval;
	//return syscall(__NR_renameat2, vufs->vdirfd, newpath + 1, vufs->vdirfd, oldpath + 1, flags);
}

/* TRUNCATE always modifies never creates */

/* for an unknown reason truncateat is missing */
static int ftruncateat(int dirfd, const char *pathname, off_t length, int flags) {
	if (flags & ~AT_EMPTY_PATH)
		return errno = -EINVAL, -1;
	if (flags & AT_EMPTY_PATH && *pathname == 0)
		return ftruncate(dirfd, length);
	else {
		int fd = openat(dirfd, pathname, O_WRONLY);
		if (fd < 0)
			return fd;
		int rv = ftruncate(fd, length);
		close(fd);
		return rv;
	}
}

int vu_vufs_truncate(const char *path, off_t length, int sfd, void *fdprivate) {
	if (sfd >= 0) {
		return ftruncate(sfd, length);
	} else {
		struct vufs_t *vufs = vu_get_ht_private_data();
		vufsa_status status = VUFSA_START;
		int retval = 0;
		path += 1;
		vufsa_next vufsa_next = vufsa_select(vufs, O_RDWR);
		while ((status = vufsa_next(status, vufs, path, retval)) != VUFSA_EXIT) {
			switch (status) {
				case VUFSA_DOREAL:
					retval = ftruncateat(vufs->rdirfd, path, length, AT_EMPTY_PATH);
					break;
				case VUFSA_DOVIRT:
					retval = ftruncateat(vufs->vdirfd, path, length, AT_EMPTY_PATH);
					break;
				case VUFSA_DOCOPY:
					retval = vufs_copyfile(vufs, path, length);
					// now virt file exists, no need for whiteout file
					// maybe useless?
					if (retval >=0)
						vufs_dewhiteout(vufs->ddirfd, path);
					break;
				case VUFSA_ERR:
					retval = -1;
					break;
			}
		}
		printkdebug(V, "TRUNCATE path:%s len:%zd retvalue:%d", path, length, retval);
		return retval;
	}
}

int vu_vufs_utimensat (int dirfd, const char *path,
		const struct timespec times[2], int flags, int sfd, void *fdprivate) {
	if (sfd >= 0) {
		return futimens(sfd, times);
	} else {
		struct vufs_t *vufs = vu_get_ht_private_data();
		vufsa_status status = VUFSA_START;
		int retval = 0;
		path += 1;
		vufsa_next vufsa_next = vufsa_select(vufs, O_RDWR);
		while ((status = vufsa_next(status, vufs, path, retval)) != VUFSA_EXIT) {
			switch (status) {
				case VUFSA_DOREAL:
					retval = utimensat(vufs->rdirfd, path,
							times, flags | AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH);
					break;
				case VUFSA_DOVIRT:
					retval = utimensat(vufs->vdirfd, path,
							times, flags | AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH);
					break;
				case VUFSA_DOCOPY:
					retval = vufs_copyfile(vufs, path, MAXSIZE);
					/* vufstat does not store times: directories are copied, too */
					if (retval == 0)
						vufs_copydir(vufs, path);
					// now virt file exists, no need for whiteout file
					// maybe useless?
					if (retval >=0)
						vufs_dewhiteout(vufs->ddirfd, path);
					break;
				case VUFSA_ERR:
					retval = -1;
					break;
			}
		}
		printkdebug(V, "UTIMENSAT path:%s retvalue:%d", path, retval);
		return retval;
	}
}

/* MODIFY STAT SYSCALLS */
int vu_vufs_lchown(const char *path, uid_t owner, gid_t group, int fd, void *fdprivate) {
	struct vufs_t *vufs = vu_get_ht_private_data();
	vufsa_status status = VUFSA_START;
	int retval = 0;
	path += 1;
	vufsa_next vufsa_next = vufsa_select(vufs, O_RDWR);
	while ((status = vufsa_next(status, vufs, path, retval)) != VUFSA_EXIT) {
		switch (status) {
			case VUFSA_DOREAL:
				retval = fchownat(vufs->rdirfd, path, owner, group, AT_EMPTY_PATH);
				break;
			case VUFSA_DOVIRT:
				retval = fchownat(vufs->vdirfd, path, owner, group, AT_EMPTY_PATH);
				if (vufs->vdirfd >= 0) {
					struct vu_stat statbuf = {.st_uid = owner, .st_gid = group};
					uint32_t mask = 0;
					if (owner != (uid_t) -1) mask |= VUFSTAT_UID;
					if (group != (gid_t) -1) mask |= VUFSTAT_GID;
					vufstat_update(vufs->ddirfd, path, &statbuf, mask,
							retval < 0 && (errno == EPERM || errno == ENOENT) ? O_CREAT : 0);
					retval = 0;
				}
				break;
			case VUFSA_DOCOPY:
				/* if the file cannot be copied only its metadata are virtualized (as in nochcopy) */
				if ((vufs->flags & VUFS_NOCHCOPY) == 0)
					vufs_copyfile(vufs, path, MAXSIZE);
				retval = 0;
				break;
			case VUFSA_ERR:
				retval = -1;
				break;
		}
	}
	printkdebug(V, "CHOWN path:%s uid:%d gid:%d retvalue:%d", path, owner, group, retval);
	return retval;
}

int vu_vufs_chmod(const char *path, mode_t mode, int fd, void *fdprivate) {
	struct vufs_t *vufs = vu_get_ht_private_data();
	vufsa_status status = VUFSA_START;
	int retval = 0;
	path += 1;
	vufsa_next vufsa_next = vufsa_select(vufs, O_RDWR);
	while ((status = vufsa_next(status, vufs, path, retval)) != VUFSA_EXIT) {
		switch (status) {
			case VUFSA_DOREAL:
				retval = fchmodat(vufs->rdirfd, path, mode, AT_EMPTY_PATH);
				break;
			case VUFSA_DOVIRT:
				retval = fchmodat(vufs->vdirfd, path, mode, AT_EMPTY_PATH);
				if (vufs->vdirfd >= 0) {
					struct vu_stat statbuf = {.st_mode = mode};
					vufstat_update(vufs->ddirfd, path, &statbuf, VUFSTAT_MODE,
							retval < 0 && (errno == EPERM || errno == ENOENT) ? O_CREAT : 0);
					retval = 0;
				}
				break;
			case VUFSA_DOCOPY:
				/* if the file cannot be copied only its metadata are virtualized (as in nochcopy) */
				if ((vufs->flags & VUFS_NOCHCOPY) == 0)
					vufs_copyfile(vufs, path, MAXSIZE);
				retval = 0;
				break;
			case VUFSA_ERR:
				retval = -1;
				break;
		}
	}
	printkdebug(V, "CHMOD path:%s uid:0%o retvalue:%d", path, mode, retval);
	return retval;
}

/* OPEN (can be RDONLY, RDWR CREATE!) */
int vu_vufs_open(const char *pathname, int flags, mode_t mode, void **private) {
	struct vufs_t *vufs = vu_get_ht_private_data();
	vufsa_status status = VUFSA_START;
	int retval = 0;
	const char *filepath;
	mode_t oldmode = vu_mod_getmode();
	pathname += 1;
	if (flags == O_UNLINK) flags = O_PATH; //PATH+EXCL has the special meaning of UNLINK
	vufsa_next vufsa_next = vufsa_select(vufs, flags);
	while ((status = vufsa_next(status, vufs, pathname, retval)) != VUFSA_EXIT) {
		switch (status) {
			case VUFSA_DOREAL:
				/* openat O_EMPTY_PATH needed here */
				filepath = *pathname ? pathname : vufs->target;
				retval = openat(vufs->rdirfd, filepath, flags, mode);
				break;
			case VUFSA_DOVIRT:
				/* openat O_EMPTY_PATH needed here */
				filepath = *pathname ? pathname : vufs->source;
				if ((flags & O_CREAT) && oldmode == 0) {
					size_t created = vufs_create_path(vufs->vdirfd, filepath, vufs_copyfile_create_path_cb, vufs);
					retval = openat(vufs->vdirfd, filepath, flags, mode);
					if (retval < 0)
						vufs_destroy_path(vufs->vdirfd, filepath, created);
				} else
					retval = openat(vufs->vdirfd, filepath, flags, mode);
				break;
			case VUFSA_DOCOPY:
				retval = vufs_copyfile(vufs, pathname, flags & O_TRUNC ? 0 : MAXSIZE);
				break;
			case VUFSA_FINAL:
				// open created this file
				if (retval >=0 && (flags & O_CREAT) && oldmode == 0) {
					// no need for whiteout file
					vufs_dewhiteout(vufs->ddirfd, pathname);
					vufs_newopenfilestat(vufs, pathname, retval, mode);
				}
				// fdprivate for getdents
				if (retval >= 0 && S_ISDIR(oldmode)) {
					int pathlen = strlen(pathname) + 1;
					struct vufs_fdprivate *vufs_fdprivate =
						malloc(sizeof(struct vufs_fdprivate) + pathlen);
					vufs_fdprivate->getdentsf = NULL;
					strcpy(vufs_fdprivate->path, pathname);
					*private = vufs_fdprivate;
				} else
					*private = NULL;
				break;
			case VUFSA_ERR:
				retval = -1;
				break;
		}
	}
	printkdebug(V, "OPEN path:%s flags:%o mode:%o retvalue:%d", pathname, flags, mode, retval);
	return retval;
}

int vu_vufs_close(int fd, void *fdprivate) {
	struct vufs_t *vufs = vu_get_ht_private_data();
	int retval = 0;
	pthread_mutex_lock(&(vufs->mutex));
	retval = close(fd);
	if (retval == 0 && fdprivate != NULL) {
		struct vufs_fdprivate *vufs_fdprivate = fdprivate;
		if (vufs_fdprivate->getdentsf != NULL)
			fclose(vufs_fdprivate->getdentsf);
		free(vufs_fdprivate);
	}
	pthread_mutex_unlock(&(vufs->mutex));
	return retval;
}
