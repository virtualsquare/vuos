/*
 * vudevfuse: /dev/fuse - virtual fuse kernel support
 * Copyright 2022 Renzo Davoli
 *     Virtualsquare & University of Bologna
 *
 * vudevfuse_ops.c: manage calls from user processes
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version 2
 * of the License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; If not, see <http://www.gnu.org/licenses/>.
 *
 */

#include <stdio.h>
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <dirent.h>
#include <sys/statfs.h>
#include <linux/fuse.h>

#include <volatilestream.h>
#include <vumodule.h>

#include <vudevfuse.h>
#include <devfuse.h>
#include <fusenode.h>

#define _O_LARGEFILE 0x8000
#define _O_OPENONLY (O_CREAT | O_EXCL | O_TRUNC)

VU_PROTOTYPES(fuse)

	struct fusefile_t {
		pthread_mutex_t mutex;
		uint64_t nodeid;
		mode_t filemode;
		uint64_t fh;
		int flags;
		uint32_t open_flags;
		FILE *dir;
	};

// for lstat flags arg:
#define LSTAT_THIS 0
#define LSTAT_PARENT 1
// pin the node (see fusenode.h). The caller must unpin it (fuse_unpin)
#define LSTAT_PIN 2

/*heuristics for file system which does not set st_ino */
static inline unsigned long hash_inodeno (const char *s) {
	unsigned long sum = 0;
	while (*s) {
		sum = sum ^ ((sum << 5) + (sum >> 2) + *s);
		s++;
	}
	return sum;
}

/*heuristics for file system which does not set st_dev */
static dev_t fake_dev(void *addr) {
	return (dev_t)(((unsigned long) addr) >> 3);
}

static void fuse2stat(struct vu_stat *buf, struct fuse_attr *fa) {
	memset(buf, 0, sizeof(*buf));
	buf->st_ino = fa->ino;
	buf->st_size = fa->size;
	buf->st_blocks = fa->blocks;
	buf->st_atime = fa->atime;
	buf->st_mtime = fa->mtime;
	buf->st_ctime = fa->ctime;
	buf->st_atim.tv_nsec = fa->atimensec;
	buf->st_mtim.tv_nsec = fa->mtimensec;
	buf->st_ctim.tv_nsec = fa->ctimensec;
	buf->st_mode = fa->mode;
	buf->st_nlink = fa->nlink;
	buf->st_uid = fa->uid;
	buf->st_gid = fa->gid;
	buf->st_rdev = fa->rdev;
	buf->st_blksize = fa->blksize;
}

static void fuse2statfs(struct statfs *buf, struct fuse_kstatfs *fs) {
	buf->f_type = FUSE_SUPER_MAGIC;
	buf->f_blocks = fs->blocks;
	buf->f_bfree = fs->bfree;
	buf->f_bavail = fs->bavail;
	buf->f_files = fs->files;
	buf->f_ffree = fs->ffree;
	buf->f_bsize = fs->bsize;
	buf->f_namelen = fs->namelen;
	buf->f_frsize = fs->frsize;
}

static const char *fuse_basename(const char *path) {
	const char *basename = strrchr(path, '/');
	if (basename == NULL || basename[1] == 0)
		return NULL;
	return basename + 1;
}

static void fuse_unpin(struct fusemount_t *fusemount, uint64_t nodeid);

/* pin: pin the node of path (the caller must unpin it).
 * In any case the node is pinned while GETATTR uses its nodeid
 * (see fusenode.h): the daemon must not have forgotten it. */
static int fuse_getstat(struct fusemount_t *fusemount,  char *path,
		int dirlen, struct fuse_attr *attr, uint64_t dirid, uint64_t *nodeid, int pin) {
	char *name = path + dirlen + 1;
	/* a cache hit with expired attributes needs GETATTR */
	int getpin = pin || attr != NULL;
	//printf("path |%s| dir |%.*s| name |%s| %p\n", path, dirlen, path, name, nodeid);
	*nodeid = getpin ? fn_get_pin(fusemount->fnbuf, path, attr) : fn_get(fusemount->fnbuf, path, attr);
	if (*nodeid == 0) {
		struct fuse_entry_out entryout;
		int err = vu_devfuse_conversation(fusemount, FUSE_LOOKUP, dirid,
				IOV1(name, strlen(name) + 1),
				IOV1(&entryout, sizeof(entryout)), NULL);
		if (err < 0)
			return errno = -err, -1;
		*nodeid = entryout.nodeid;
		if (!pin)
			fn_add(fusemount->fnbuf, path, &entryout);
		else if (fn_add_pin(fusemount->fnbuf, path, &entryout) < 0)
			return errno = ENOMEM, -1;
		if (attr)
			*attr = entryout.attr;
		return 0;
	}
	if (attr != NULL && attr->mode == 0) {
		struct fuse_getattr_in attrin = { 0 };
		struct fuse_attr_out attrout;
		int err = vu_devfuse_conversation(fusemount, FUSE_GETATTR, *nodeid,
				IOV1(&attrin, sizeof(attrin)),
				IOV1(&attrout, sizeof(attrout)), NULL);
		if (err < 0) {
			fuse_unpin(fusemount, *nodeid);
			return errno = -err, -1;
		}
		fn_updatenode(fusemount->fnbuf, *nodeid, &attrout);
		*attr = attrout.attr;
	}
	if (getpin && !pin)
		fuse_unpin(fusemount, *nodeid);
	return 0;
}

/* pin: pin the node of path.
 * As in the path walk of Linux, the node of each directory is pinned
 * (see fusenode.h) from its lookup to the reply to the lookup of the next
 * component: the lookup request uses its nodeid, the daemon must not
 * have forgotten it (e.g. by a concurrent rmdir, or cache eviction). */
static int fuse_recstat(struct fusemount_t *fusemount, char *path,
		struct fuse_attr *attr, uint64_t *nodeid, int pin) {
	char *slash = strrchr(path, '/');
	// printf("rec %s\n", path);
	if (slash) {
		uint64_t dirid;
		*slash = 0;
		if (fuse_recstat(fusemount, path, NULL, &dirid, 1) < 0)
			return -1;
		*slash = '/';
		int retval = fuse_getstat(fusemount, path, slash - path, attr, dirid, nodeid, pin);
		fuse_unpin(fusemount, dirid);
		return retval;
	} else
		return fuse_getstat(fusemount, path, 0, attr, FUSE_ROOT_ID, nodeid, pin);
}

static int path_len(const char *path, int parent) {
	if (parent) {
		const char *slash = strrchr(path, '/');
		if (slash)
			return slash - path;
		else
			return 0;
	} else
		return strlen(path);
}

static int fuse_lstat(struct fusemount_t *fusemount, const char *path,
		struct vu_stat *buf, uint64_t *nodeid, int flags) {
	int pathlen = path_len(path, flags & LSTAT_PARENT);
	char pathbuf[pathlen + 1];
	sprintf(pathbuf, "%.*s", pathlen, path);
	if (pathbuf[1] == 0) pathbuf[0] = 0; // '/' exception
	uint64_t rnodeid;
	struct fuse_attr attr;
	int staterr = fuse_recstat(fusemount, pathbuf, &attr, &rnodeid, flags & LSTAT_PIN);
	if (staterr < 0)
		return staterr;
	if (nodeid)
		*nodeid = rnodeid;
	if (buf) {
		fuse2stat(buf, &attr);
		if (buf->st_ino == 0)
			buf->st_ino = (ino_t)hash_inodeno(path);
		if (buf->st_dev == 0)
			buf->st_dev = fake_dev(fusemount);
	}
	return 0;
}

static void fuse_invalidate_attr(struct fusemount_t *fusemount, uint64_t nodeid)  {
	struct fuse_attr_out attrout = {
		.attr_valid = -1
	};
	fn_updatenode(fusemount->fnbuf, nodeid, &attrout);
}

static void fuse_send_forget(struct fusemount_t *fusemount, uint64_t nodeid, uint64_t nlookup) {
	struct fuse_forget_in forgetin = {
		.nlookup = nlookup
	};
	vu_devfuse_conversation(fusemount, FUSE_FORGET, nodeid,
			IOV1(&forgetin, sizeof(forgetin)),
			IOV_NOREPLY, NULL);
}

/* as in Linux, the node of an open file is not forgotten: FUSE_FORGET is
 * deferred after the last unpin (see fusenode.h) */
static void fuse_forget(struct fusemount_t *fusemount, uint64_t nodeid, uint64_t nlookup) {
	nlookup = fn_forget(fusemount->fnbuf, nodeid, nlookup);
	if (nlookup > 0)
		fuse_send_forget(fusemount, nodeid, nlookup);
}

/* the end of a pin: the deferred FUSE_FORGET, if any.
 * errno is preserved (fuse_unpin is also used in error paths) */
static void fuse_unpin(struct fusemount_t *fusemount, uint64_t nodeid) {
	uint64_t nlookup = fn_unpin(fusemount->fnbuf, nodeid);
	if (nlookup > 0) {
		int saved_errno = errno;
		fuse_send_forget(fusemount, nodeid, nlookup);
		errno = saved_errno;
	}
}

static int fuse_send_release(struct fusemount_t *fusemount, int opcode, uint64_t nodeid,
		uint64_t fh, int flags) {
	struct fuse_release_in releasein = {
		.fh = fh,
		.flags = flags
	};
	return vu_devfuse_conversation(fusemount, opcode, nodeid,
			IOV1(&releasein, sizeof(releasein)),
			IOV0, NULL);
}

/* synthetic stat of the mount point (the daemon cannot be asked) */
/* Directory locks.
 * As the i_rwsem of a directory in Linux, the lock of a directory is held
 * from the lookup of a name to the request which creates, removes or
 * renames it, and the update of the node cache: e.g. two processes cannot
 * both find that a name does not exist and both create it (fuse2fs would
 * add two directory entries with the same name). */
static pthread_mutex_t *fuse_dirmutex(struct fusemount_t *fusemount, uint64_t dirid) {
	return &fusemount->dirlock[dirid % FUSE_DIRLOCKS];
}

static void fuse_dirlock(struct fusemount_t *fusemount, uint64_t dirid) {
	pthread_mutex_lock(fuse_dirmutex(fusemount, dirid));
}

static void fuse_dirunlock(struct fusemount_t *fusemount, uint64_t dirid) {
	pthread_mutex_unlock(fuse_dirmutex(fusemount, dirid));
}

/* lock two directories (rename), always in the same order: no deadlock */
static void fuse_dirlock2(struct fusemount_t *fusemount, uint64_t dirid1, uint64_t dirid2) {
	pthread_mutex_t *m1 = fuse_dirmutex(fusemount, dirid1);
	pthread_mutex_t *m2 = fuse_dirmutex(fusemount, dirid2);
	if (m1 > m2) {
		pthread_mutex_t *tmp = m1; m1 = m2; m2 = tmp;
	}
	pthread_mutex_lock(m1);
	if (m2 != m1)
		pthread_mutex_lock(m2);
}

static void fuse_dirunlock2(struct fusemount_t *fusemount, uint64_t dirid1, uint64_t dirid2) {
	pthread_mutex_t *m1 = fuse_dirmutex(fusemount, dirid1);
	pthread_mutex_t *m2 = fuse_dirmutex(fusemount, dirid2);
	pthread_mutex_unlock(m1);
	if (m2 != m1)
		pthread_mutex_unlock(m2);
}

/* with the lock of its directory: path must not exist (EEXIST) */
static int fuse_newname(struct fusemount_t *fusemount, const char *path) {
	struct vu_stat statbuf;
	if (fuse_lstat(fusemount, path, &statbuf, NULL, LSTAT_THIS) == 0)
		return errno = EEXIST, -1;
	return (errno == ENOENT) ? 0 : -1;
}

/* FUSE_CREATE (with the lock of the directory dirid):
 * the file is created and opened, its node is pinned (see fusenode.h) */
static int fuse_create(struct fusemount_t *fusemount, const char *path, uint64_t dirid,
		int flags, mode_t mode, uint64_t *nodeid, mode_t *filemode,
		struct fuse_open_out *openout) {
	const char *basename = fuse_basename(path);
	if (basename == NULL)
		return errno = EINVAL, -1;

	struct fuse_create_in createin = {
		.flags = flags,
		.mode = S_IFREG | mode,
		.umask = vu_mod_getumask()
	};
	struct fuse_entry_out entryout;

	int err = vu_devfuse_conversation(fusemount, FUSE_CREATE, dirid,
			IOV2(&createin, sizeof(createin), basename, strlen(basename) + 1),
			IOV2(&entryout, sizeof(entryout), openout, sizeof(*openout)), NULL);

	if (err < 0)
		return errno = -err, -1;

	*nodeid = entryout.nodeid;
	*filemode = entryout.attr.mode;
	if (fn_add_pin(fusemount->fnbuf, path, &entryout) < 0) {
		/* the daemon has opened the file: release it */
		fuse_send_release(fusemount, FUSE_RELEASE, entryout.nodeid, openout->fh, flags);
		return errno = ENOMEM, -1;
	}
	return 0;
}

static int fuse_root_stat(struct fusemount_t *fusemount, struct vu_stat *buf, mode_t mode) {
	memset(buf, 0, sizeof(*buf));
	buf->st_mode = mode;
	buf->st_nlink = 2;
	buf->st_uid = fusemount->uid;
	buf->st_gid = fusemount->gid;
	return 0;
}

int vu_fuse_lstat(char *pathname, struct vu_stat *buf, int flags, int sfd, void *fdprivate) {
	struct vuht_entry_t *ht = vu_mod_getht();
	if (ht == devfuse_ht)
		return vu_devfuse_lstat(pathname, buf, flags, sfd, fdprivate);

	printkdebug(U,"LSTAT %s", pathname);

	struct fusemount_t *fusemount = vuht_get_private_data(ht);
	int isroot = pathname[0] == 0 || (pathname[0] == '/' && pathname[1] == 0);

	/* The daemon has not replied to FUSE_INIT yet: the requests wait for
	 * the reply (see vu_devfuse_conversation), but the mount point itself
	 * must be reachable at once, as the root inode of a FUSE mount in Linux:
	 * otherwise umvu's path resolution of the mount point (e.g. by umount)
	 * would wait for a daemon that may never reply. */
	pthread_mutex_lock(&(fusemount->mutex));
	int initdone = fusemount->initdata.major > 0;
	pthread_mutex_unlock(&(fusemount->mutex));
	if (isroot && !initdone)
		return fuse_root_stat(fusemount, buf, S_IFDIR | 0755);

	int retval = fuse_lstat(fusemount, pathname, buf, NULL, LSTAT_THIS);

	/* The daemon has gone: the mount point itself must still be reachable,
	 * otherwise umvu's path resolution fails and the mount cannot be umounted.
	 * All the other paths return ENOTCONN, as in Linux. */
	if (retval < 0 && errno == ENOTCONN && isroot)
		return fuse_root_stat(fusemount, buf, S_IFDIR | 0555);

	/* LRU cleaning of fnbuf.
	 * errno must not change: it is the error of fuse_lstat
	 * (e.g. ENOENT: umvu's path resolution permits a new leaf) */
	int saved_errno = errno;
	uint64_t nodeid, nlookup;
	while ((nodeid = fn_forgetlru(fusemount->fnbuf, &nlookup)) > 0)
		fuse_forget(fusemount, nodeid, nlookup);
	errno = saved_errno;

	return retval;
}

int vu_fuse_open(const char *pathname, int flags, mode_t mode, void **fdprivate) {
	struct vuht_entry_t *ht = vu_mod_getht();
	if (ht == devfuse_ht)
		return vu_devfuse_open(pathname, flags, mode, fdprivate);
	flags |= _O_LARGEFILE;
	printkdebug(U,"OPEN path:%s flags:0x%x", pathname, flags);

	struct fusemount_t *fusemount = vuht_get_private_data(ht);

	if (((flags & O_ACCMODE) != O_RDONLY) && (fusemount->mountflags & MS_RDONLY))
		return errno = EROFS, -1;

	struct vu_stat statbuf;
	uint64_t nodeid;
	mode_t filemode = 0;
	struct fusefile_t *fusefile = malloc(sizeof(*fusefile));

	if (fusefile == NULL)
		return errno = ENOMEM, -1;

	/* the node is pinned from the lookup to the last close (see fusenode.h) */
	int staterr = fuse_lstat(fusemount, pathname, &statbuf, &nodeid, LSTAT_THIS | LSTAT_PIN);
	struct fuse_open_out openout;
	int created = 0;

	if (staterr < 0 && errno == ENOENT && (flags & O_CREAT)) {
		uint64_t dirid;
		if (fuse_lstat(fusemount, pathname, &statbuf, &dirid, LSTAT_PARENT | LSTAT_PIN) < 0)
			return free(fusefile), -1;

		fuse_dirlock(fusemount, dirid);
		/* another process may have created the file after the lookup */
		staterr = fuse_lstat(fusemount, pathname, &statbuf, &nodeid, LSTAT_THIS | LSTAT_PIN);
		if (staterr < 0 && errno == ENOENT) {
			staterr = fuse_create(fusemount, pathname, dirid, flags, mode,
					&nodeid, &filemode, &openout);
			created = (staterr == 0);
		}
		fuse_dirunlock(fusemount, dirid);
		fuse_unpin(fusemount, dirid);
	}

	if (staterr < 0)
		return free(fusefile), -1;

	if (created)
		flags &= ~_O_OPENONLY;
	else {
		if ((flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL)) {
			fuse_unpin(fusemount, nodeid);
			return free(fusefile), errno = EEXIST, -1;
		}

		filemode = statbuf.st_mode;
		if ((flags & O_DIRECTORY) && (!S_ISDIR(filemode))) {
			fuse_unpin(fusemount, nodeid);
			return free(fusefile), errno = ENOTDIR, -1;
		}

		int fuse_open_opendir =
			(S_ISDIR(filemode)) ? FUSE_OPENDIR : FUSE_OPEN;
		/* check flags for opendir? O_RDONLY */
		int trunc = flags & O_TRUNC;

		flags &= ~_O_OPENONLY;

		struct fuse_open_in openin = {
			.flags = flags
		};
		int err = vu_devfuse_conversation(fusemount, fuse_open_opendir, nodeid,
				IOV1(&openin, sizeof(openin)),
				IOV1(&openout, sizeof(openout)), NULL);

		if (err < 0) {
			fuse_unpin(fusemount, nodeid);
			return free(fusefile), errno = -err, -1;
		}

		if (trunc) {
			struct fuse_setattr_in setattrin = {
				.valid = FATTR_SIZE,
				.size = 0
			};

			struct fuse_attr_out attrout;

			int err = vu_devfuse_conversation(fusemount, FUSE_SETATTR, nodeid,
					IOV1(&setattrin, sizeof(setattrin)),
					IOV1(&attrout, sizeof(attrout)), NULL);

			if (err < 0) {
				/* the daemon has opened the file: release it */
				fuse_send_release(fusemount, FUSE_RELEASE, nodeid, openout.fh, flags);
				fuse_unpin(fusemount, nodeid);
				return free(fusefile), errno = -err, -1;
			}

			fn_updatenode(fusemount->fnbuf, nodeid, &attrout);
		}
	}

	pthread_mutex_init(&(fusefile->mutex), NULL);
	fusefile->nodeid = nodeid;
	fusefile->filemode = filemode;
	fusefile->fh = openout.fh;
	fusefile->flags = flags;
	fusefile->open_flags = openout.open_flags;
	fusefile->dir = NULL;

	*fdprivate = fusefile;
	return 0;
}

int vu_fuse_close(int fd, void *fdprivate) {
	struct vuht_entry_t *ht = vu_mod_getht();
	if (ht == devfuse_ht)
		return vu_devfuse_close(fd, fdprivate);
	printkdebug(U,"CLOSE %d", fd);
	struct fusemount_t *fusemount = vuht_get_private_data(ht);
	struct fusefile_t *fusefile = fdprivate;
	/* XXX */
	if (fusefile == NULL) {
		printk("ERR vu_fuse_close\n");
		return errno = EIO, -1;
	}

	pthread_mutex_lock(&(fusefile->mutex));
	int fuse_rel_reldir =
		(S_ISDIR(fusefile->filemode)) ? FUSE_RELEASEDIR : FUSE_RELEASE;

	int err = fuse_send_release(fusemount, fuse_rel_reldir, fusefile->nodeid,
			fusefile->fh, fusefile->flags);
	fuse_unpin(fusemount, fusefile->nodeid);

	/* the file is closed anyway: free fusefile also if FUSE_RELEASE failed
	 * (e.g. ENOTCONN, the daemon has gone) */
	if (fusefile->dir != NULL)
		fclose(fusefile->dir);

	fuse_invalidate_attr(fusemount, fusefile->nodeid);
	pthread_mutex_unlock(&(fusefile->mutex));
	pthread_mutex_destroy(&(fusefile->mutex));
	free(fusefile);

	if (err < 0)
		return errno = -err, -1;
	return 0;
}

int vu_fuse_epoll_ctl(int epfd, int op, int fd, struct epoll_event *event, void *fdprivate) {
	struct vuht_entry_t *ht = vu_mod_getht();
	if (ht == devfuse_ht)
		return vu_devfuse_epoll_ctl(epfd, op, fd, event,fdprivate);
	return errno = ENOSYS, -1;
}

ssize_t vu_fuse_read(int fd, void *buf, size_t count, void *fdprivate) {
	struct vuht_entry_t *ht = vu_mod_getht();
	if (ht == devfuse_ht)
		return vu_devfuse_read(fd, buf, count, fdprivate);
	return vu_devfuse_nosys();
}

ssize_t vu_fuse_write(int fd, const void *buf, size_t count, void *fdprivate) {
	struct vuht_entry_t *ht = vu_mod_getht();
	if (ht == devfuse_ht)
		return vu_devfuse_write(fd, buf, count, fdprivate);
	return vu_devfuse_nosys();
}

static void fuse_filldir(FILE *f, const char *name, unsigned short int namelen,
		unsigned char type, __ino64_t ino) {
	/* glibc hides enries having d_ino == 0 */
	struct dirent64 entry = {
		.d_ino = ino == 0 ? (ino_t) -1 : ino,
		.d_type = type,
		.d_off = ftello(f),
	};
	static char filler[7];
	unsigned short int reclen  = offsetof(struct dirent64, d_name) + namelen + 1;
	snprintf(entry.d_name, 256, "%.*s", namelen, name);
	/* entries are always 8 bytes aligned */
	entry.d_reclen = (reclen + 7) & (~7);
	fwrite(&entry, reclen, 1, f);
	/* add a filler to align the next entry */
	if (entry.d_reclen > reclen)
		fwrite(filler, entry.d_reclen - reclen, 1, f);
}

#define FUSE_INBUF_LEN 4080
static void populate_dir(struct fusemount_t *fusemount, struct fusefile_t *fusefile) {
	if ((fusefile->dir = volstream_open()) == NULL)
		return;

	struct fuse_read_in readin = {
		.fh = fusefile->fh,
		.size = FUSE_INBUF_LEN,
		.offset = 0
	};

	for (;;) {
		char inbuf[FUSE_INBUF_LEN];
		size_t retcount;
		int err = vu_devfuse_conversation(fusemount, FUSE_READDIR, fusefile->nodeid,
				IOV1(&readin, sizeof(readin)),
				IOV1(inbuf, FUSE_INBUF_LEN), &retcount);
		if (retcount <= 0 || err < 0)
			break;

		for (struct fuse_dirent *fde = (void *) inbuf;
				(char *) fde < (inbuf + retcount);
				fde = (void *)(((char *)(fde + 1)) + ((fde->namelen + 7) & (~7))) )  {
			fuse_filldir(fusefile->dir, fde->name, fde->namelen, fde->type, fde->ino);
			readin.offset = fde->off;
		}
	}
}

int vu_fuse_getdents64(unsigned int fd, struct dirent64 *dirp, unsigned int count, void *fdprivate) {
	printkdebug(U,"GETDENTS %d", fd);
	struct vuht_entry_t *ht = vu_mod_getht();
	struct fusemount_t *fusemount = vuht_get_private_data(ht);
	struct fusefile_t *fusefile = fdprivate;
	size_t freadout;

	pthread_mutex_lock(&(fusefile->mutex));
	if (fusefile->dir == NULL) {
		populate_dir(fusemount, fusefile);
		fseek(fusefile->dir, 0, SEEK_SET);
	}
	pthread_mutex_unlock(&(fusefile->mutex));

	freadout = fread(dirp, 1, count, fusefile->dir);
	/* if the buffer is full the last entry might be incomplete.
		 update freadout to drop the last incomplete entry,
		 and seek back the position in the file to reread it
		 from its beginning at the next getdents64 */
	if (freadout == count) {
		unsigned int bpos = 0;
		struct dirent64 *d;
		char *buf = (char *) dirp;
		while (1) {
			d = (struct dirent64 *) (buf + bpos);
			if (count - bpos < offsetof(struct dirent64, d_name))
				break;
			if (bpos + d->d_reclen > count)
				break;
			bpos += d->d_reclen;
		}
		if (bpos < count) {
			fseeko(fusefile->dir, - (int) (count - bpos), SEEK_CUR);
			freadout -= count - bpos;
		}
		/* the buffer is so short that it does not fit one
			 entry. Return EINVAL! */
		if (freadout == 0) {
			errno = EINVAL;
			return -1;
		}
	}
	return freadout;
}

ssize_t vu_fuse_readlink(char *path, char *buf, size_t bufsiz) {
	struct vuht_entry_t *ht = vu_mod_getht();
	if (ht == devfuse_ht)
		return vu_devfuse_nosys();
	printkdebug(U,"READLINK path:%s", path);
	struct fusemount_t *fusemount = vuht_get_private_data(ht);

	struct vu_stat statbuf;
	uint64_t nodeid;

	int staterr = fuse_lstat(fusemount, path, &statbuf, &nodeid, LSTAT_THIS | LSTAT_PIN);
	if (staterr < 0)
		return -1;
	// check if symlink

	size_t retsize;
	int err = vu_devfuse_conversation(fusemount, FUSE_READLINK, nodeid,
			IOV0,
			IOV1(buf, bufsiz), &retsize);
	fuse_unpin(fusemount, nodeid);

	if (err < 0)
		return errno = -err, -1;

	if (retsize < bufsiz) buf[retsize] = 0;

	return retsize;
}

int vu_fuse_statfs (const char *pathname, struct statfs *buf, int fd, void *fdprivate) {
	(void) pathname;
	(void) fd;
	(void) fdprivate;
	struct vuht_entry_t *ht = vu_mod_getht();
	if (ht == devfuse_ht)
		return vu_devfuse_nosys();
	printkdebug(U,"STATFS");
	struct fusemount_t *fusemount = vuht_get_private_data(ht);

	struct fuse_kstatfs fusebuf;
	int err = vu_devfuse_conversation(fusemount, FUSE_STATFS, FUSE_ROOT_ID,
			IOV0,
			IOV1(&fusebuf, sizeof(fusebuf)), NULL);

	if (err < 0)
		return errno = -err, -1;

	fuse2statfs(buf, &fusebuf);
	return 0;
}

/* access could be emulated using stat but local uid/gid may not be
	 consistent with Fuse filesytem's uid/gid */

int vu_fuse_access(char *path, int mode, int flags) {
	struct vuht_entry_t *ht = vu_mod_getht();
	if (ht == devfuse_ht)
		return vu_devfuse_nosys();
	printkdebug(U,"ACCESS %s mode=%zd flags=%d", path, mode, flags);
	struct fusemount_t *fusemount = vuht_get_private_data(ht);
	struct vu_stat statbuf;
	uint64_t nodeid;
	int staterr = fuse_lstat(fusemount, path, &statbuf, &nodeid, LSTAT_THIS | LSTAT_PIN);
	if (staterr < 0)
		return -1;

	struct fuse_access_in accessin = {
		.mask = mode
	};
	int err = vu_devfuse_conversation(fusemount, FUSE_ACCESS, nodeid,
			IOV1(&accessin, sizeof(accessin)),
			IOV0, NULL);
	fuse_unpin(fusemount, nodeid);
	if (err < 0)
		return errno = -err, -1;
	return 0;
}

ssize_t vu_fuse_pread64(int fd, void *buf, size_t count, off_t offset, int flags, void *fdprivate) {
	struct vuht_entry_t *ht = vu_mod_getht();
	if (ht == devfuse_ht)
		return vu_devfuse_nosys();
	printkdebug(U,"PREAD %d count=%zd offset=%zd", fd, count, offset);
	struct fusemount_t *fusemount = vuht_get_private_data(ht);
	struct fusefile_t *fusefile = fdprivate;

	/* split the request: the daemon's buffers are sized for
	 * at most vu_devfuse_max_read() bytes per request */
	size_t max_read = vu_devfuse_max_read(fusemount);
	size_t done = 0;
	while (done < count) {
		size_t chunk = count - done;
		size_t len;
		if (chunk > max_read) chunk = max_read;
		struct fuse_read_in readin = {
			.fh = fusefile->fh,
			.offset = offset + done,
			.size = chunk,
			.flags = flags
		};

		int err = vu_devfuse_conversation(fusemount, FUSE_READ, fusefile->nodeid,
				IOV1(&readin, sizeof(readin)),
				IOV1((char *) buf + done, chunk), &len);

		if (err < 0) {
			if (done > 0) break; // return the partial read
			return errno = -err, -1;
		}
		done += len;
		if (len < chunk) // EOF or short read
			break;
	}

	return done;
}

ssize_t vu_fuse_pwrite64(int fd, const void *buf, size_t count, off_t offset, int flags, void *fdprivate) {
	struct vuht_entry_t *ht = vu_mod_getht();
	if (ht == devfuse_ht)
		return vu_devfuse_nosys();
	printkdebug(U,"PWRITE %d count=%zd offset=%zd", fd, count, offset);
	struct fusemount_t *fusemount = vuht_get_private_data(ht);
	struct fusefile_t *fusefile = fdprivate;

	if ((fusefile->flags & O_ACCMODE) == O_RDONLY)
		return errno = EBADF, -1;

	/* split the request: the daemon's buffers are sized for
	 * at most vu_devfuse_max_write() bytes per request.
	 * A larger request would overflow the daemon's read buffer. */
	size_t max_write = vu_devfuse_max_write(fusemount);
	size_t done = 0;
	while (done < count) {
		size_t chunk = count - done;
		if (chunk > max_write) chunk = max_write;
		struct fuse_write_in writein = {
			.fh = fusefile->fh,
			.offset = offset + done,
			.size = chunk,
			.flags = fusefile->flags
		};
		struct fuse_write_out writeout = {.size = 0};
		size_t replylen = 0;

		int err = vu_devfuse_conversation(fusemount, FUSE_WRITE, fusefile->nodeid,
				IOV2(&writein, sizeof(writein), (const char *) buf + done, chunk),
				IOV1(&writeout, sizeof(writeout)), &replylen);

		/* as the kernel does: a truncated reply, or a daemon claiming
		 * to have written more than requested, is a protocol error */
		if (err >= 0 && (replylen < sizeof(writeout) || writeout.size > chunk))
			err = -EIO;
		if (err < 0) {
			if (done > 0) break; // return the partial write
			return errno = -err, -1;
		}
		done += writeout.size;
		if (writeout.size < chunk) // short write
			break;
	}

	return done;
}

int vu_fuse_mkdir(const char *pathname, mode_t mode) {
	struct vuht_entry_t *ht = vu_mod_getht();
	if (ht == devfuse_ht)
		return vu_devfuse_nosys();
	printkdebug(U,"MKDIR path:%s mode:%x", pathname, mode);

	struct fusemount_t *fusemount = vuht_get_private_data(ht);
	if (fusemount->mountflags & MS_RDONLY)
		return errno = EROFS, -1;

	struct vu_stat statbuf;

	const char *basename = fuse_basename(pathname);
	if (basename == NULL)
		return errno = EINVAL, -1;

	uint64_t dirid;
	int staterr = fuse_lstat(fusemount, pathname, &statbuf, &dirid, LSTAT_PARENT | LSTAT_PIN);
	if (staterr < 0)
		return -1;

	struct fuse_mkdir_in mkdirin = {
		.mode = mode,
		.umask = vu_mod_getumask()
	};
	struct fuse_entry_out entryout;

	fuse_dirlock(fusemount, dirid);
	if (fuse_newname(fusemount, pathname) < 0)
		return fuse_dirunlock(fusemount, dirid), fuse_unpin(fusemount, dirid), -1;

	int err = vu_devfuse_conversation(fusemount, FUSE_MKDIR, dirid,
			IOV2(&mkdirin, sizeof(mkdirin), basename, strlen(basename) + 1),
			IOV1(&entryout, sizeof(entryout)), NULL);

	if (err == 0)
		fn_add(fusemount->fnbuf, pathname, &entryout);
	fuse_dirunlock(fusemount, dirid);
	fuse_unpin(fusemount, dirid);

	if (err < 0)
		return errno = -err, -1;
	return 0;
}

int vu_fuse_mknod(const char *pathname, mode_t mode, dev_t dev) {
	struct vuht_entry_t *ht = vu_mod_getht();
	if (ht == devfuse_ht)
		return vu_devfuse_nosys();
	printkdebug(U,"MKNOD path:%s mode:%x dev=%x", pathname, mode, dev);

	struct fusemount_t *fusemount = vuht_get_private_data(ht);
	if (fusemount->mountflags & MS_RDONLY)
		return errno = EROFS, -1;
	struct vu_stat statbuf;

	const char *basename = fuse_basename(pathname);
	if (basename == NULL)
		return errno = EINVAL, -1;

	uint64_t dirid;
	int staterr = fuse_lstat(fusemount, pathname, &statbuf, &dirid, LSTAT_PARENT | LSTAT_PIN);
	if (staterr < 0)
		return -1;

	struct fuse_mknod_in mknodin = {
		.mode = mode,
		.rdev = dev,
		.umask = vu_mod_getumask()
	};
	struct fuse_entry_out entryout;

	fuse_dirlock(fusemount, dirid);
	if (fuse_newname(fusemount, pathname) < 0)
		return fuse_dirunlock(fusemount, dirid), fuse_unpin(fusemount, dirid), -1;

	int err = vu_devfuse_conversation(fusemount, FUSE_MKNOD, dirid,
			IOV2(&mknodin, sizeof(mknodin), basename, strlen(basename) + 1),
			IOV1(&entryout, sizeof(entryout)), NULL);

	if (err == 0)
		fn_add(fusemount->fnbuf, pathname, &entryout);
	fuse_dirunlock(fusemount, dirid);
	fuse_unpin(fusemount, dirid);

	if (err < 0)
		return errno = -err, -1;
	return 0;
}

int vu_fuse_unlink(const char *pathname) {
	struct vuht_entry_t *ht = vu_mod_getht();
	if (ht == devfuse_ht)
		return vu_devfuse_nosys();
	printkdebug(U,"UNLINK path:%s", pathname);

	struct fusemount_t *fusemount = vuht_get_private_data(ht);
	if (fusemount->mountflags & MS_RDONLY)
		return errno = EROFS, -1;
	struct vu_stat statbuf;

	const char *basename = fuse_basename(pathname);
	if (basename == NULL)
		return errno = EINVAL, -1;

	uint64_t dirid;
	int staterr = fuse_lstat(fusemount, pathname, &statbuf, &dirid, LSTAT_PARENT | LSTAT_PIN);
	if (staterr < 0)
		return -1;

	fuse_dirlock(fusemount, dirid);
	uint64_t nodeid;
	staterr = fuse_lstat(fusemount, pathname, &statbuf, &nodeid, LSTAT_THIS | LSTAT_PIN);
	if (staterr < 0)
		return fuse_dirunlock(fusemount, dirid), fuse_unpin(fusemount, dirid), -1;
	/* the type is checked with the lock held: the file may have been
	 * replaced after the check of umvu (e.g. fuse2fs would remove the
	 * entry of a directory by FUSE_UNLINK, leaving it unconnected) */
	int err;
	if (S_ISDIR(statbuf.st_mode))
		err = -EISDIR;
	else
		err = vu_devfuse_conversation(fusemount, FUSE_UNLINK, dirid,
				IOV1(basename, strlen(basename) + 1),
				IOV0, NULL);

	uint64_t nlookup;
	if (err == 0 && fn_delnode(fusemount->fnbuf, nodeid, &nlookup) > 0)
		fuse_forget(fusemount, nodeid, nlookup);
	fuse_dirunlock(fusemount, dirid);
	fuse_unpin(fusemount, nodeid);
	fuse_unpin(fusemount, dirid);

	if (err < 0)
		return errno = -err, -1;
	return 0;
}

int vu_fuse_rmdir(const char *pathname) {
	struct vuht_entry_t *ht = vu_mod_getht();
	if (ht == devfuse_ht)
		return vu_devfuse_nosys();
	printkdebug(U,"RMDIR path:%s", pathname);

	struct fusemount_t *fusemount = vuht_get_private_data(ht);
	if (fusemount->mountflags & MS_RDONLY)
		return errno = EROFS, -1;
	struct vu_stat statbuf;

	const char *basename = fuse_basename(pathname);
	if (basename == NULL)
		return errno = EINVAL, -1;

	uint64_t dirid;
	int staterr = fuse_lstat(fusemount, pathname, &statbuf, &dirid, LSTAT_PARENT | LSTAT_PIN);
	if (staterr < 0)
		return -1;

	fuse_dirlock(fusemount, dirid);
	uint64_t nodeid;
	staterr = fuse_lstat(fusemount, pathname, &statbuf, &nodeid, LSTAT_THIS | LSTAT_PIN);
	if (staterr < 0)
		return fuse_dirunlock(fusemount, dirid), fuse_unpin(fusemount, dirid), -1;
	/* the type is checked with the lock held: the file may have been
	 * replaced after the check of umvu (see vu_fuse_unlink) */
	int err;
	if (!S_ISDIR(statbuf.st_mode))
		err = -ENOTDIR;
	else
		err = vu_devfuse_conversation(fusemount, FUSE_RMDIR, dirid,
				IOV1(basename, strlen(basename) + 1),
				IOV0, NULL);

	uint64_t nlookup;
	if (err == 0 && fn_delnode(fusemount->fnbuf, nodeid, &nlookup) > 0)
		fuse_forget(fusemount, nodeid, nlookup);
	fuse_dirunlock(fusemount, dirid);
	fuse_unpin(fusemount, nodeid);
	fuse_unpin(fusemount, dirid);

	if (err < 0)
		return errno = -err, -1;
	return 0;
}

int vu_fuse_chmod(const char *pathname, mode_t mode, int fd, void *fdprivate) {
	(void) fd;
	(void) fdprivate;
	struct vuht_entry_t *ht = vu_mod_getht();
	if (ht == devfuse_ht)
		return vu_devfuse_nosys();
	printkdebug(U,"CHMOD path:%s mode:%d", pathname, mode);

	struct fusemount_t *fusemount = vuht_get_private_data(ht);
	if (fusemount->mountflags & MS_RDONLY)
		return errno = EROFS, -1;
	struct vu_stat statbuf;

	uint64_t nodeid;
	int staterr = fuse_lstat(fusemount, pathname, &statbuf, &nodeid, LSTAT_THIS | LSTAT_PIN);
	if (staterr < 0)
		return -1;

	struct fuse_setattr_in setattrin = {
		.valid = FATTR_MODE,
		.mode = (statbuf.st_mode & ~ALLPERMS) | (mode & ALLPERMS)
	};
	struct fuse_attr_out attrout;

	int err = vu_devfuse_conversation(fusemount, FUSE_SETATTR, nodeid,
			IOV1(&setattrin, sizeof(setattrin)),
			IOV1(&attrout, sizeof(attrout)), NULL);

	if (err == 0)
		fn_updatenode(fusemount->fnbuf, nodeid, &attrout);
	fuse_unpin(fusemount, nodeid);

	if (err < 0)
		return errno = -err, -1;
	return 0;
}

int vu_fuse_lchown(const char *pathname, uid_t owner, gid_t group, int fd, void *fdprivate) {
	(void) fd;
	(void) fdprivate;
	struct vuht_entry_t *ht = vu_mod_getht();
	if (ht == devfuse_ht)
		return vu_devfuse_nosys();
	printkdebug(U,"CHOWN path:%s uid:%d gid=%d", pathname, owner, group);

	struct fusemount_t *fusemount = vuht_get_private_data(ht);
	if (fusemount->mountflags & MS_RDONLY)
		return errno = EROFS, -1;
	struct vu_stat statbuf;

	uint64_t nodeid;
	int staterr = fuse_lstat(fusemount, pathname, &statbuf, &nodeid, LSTAT_THIS | LSTAT_PIN);
	if (staterr < 0)
		return -1;

	struct fuse_setattr_in setattrin = {
		.valid = ((owner == ((uid_t) -1)) ? 0 : FATTR_UID) |
			((group == ((uid_t) -1)) ? 0 : FATTR_GID),
		.uid = (owner == ((uid_t) -1)) ? 0 : owner,
		.gid = (group == ((gid_t) -1)) ? 0 : group
	};

	struct fuse_attr_out attrout;

	int err = vu_devfuse_conversation(fusemount, FUSE_SETATTR, nodeid,
			IOV1(&setattrin, sizeof(setattrin)),
			IOV1(&attrout, sizeof(attrout)), NULL);

	if (err == 0)
		fn_updatenode(fusemount->fnbuf, nodeid, &attrout);
	fuse_unpin(fusemount, nodeid);

	if (err < 0)
		return errno = -err, -1;
	return 0;
}

int vu_fuse_utimensat(int dirfd, const char *pathname, \
		const struct timespec times[2], int flags, int fd, void *fdprivate) {
	(void) dirfd;
	(void) flags;
	(void) fd;
	(void) fdprivate;
	struct vuht_entry_t *ht = vu_mod_getht();
	if (ht == devfuse_ht)
		return vu_devfuse_nosys();
	printkdebug(U,"UTIMENSAT path:%s", pathname);

	struct fusemount_t *fusemount = vuht_get_private_data(ht);
	if (fusemount->mountflags & MS_RDONLY)
		return errno = EROFS, -1;
	struct vu_stat statbuf;

	uint64_t nodeid;
	int staterr = fuse_lstat(fusemount, pathname, &statbuf, &nodeid, LSTAT_THIS | LSTAT_PIN);
	if (staterr < 0)
		return -1;

	struct fuse_setattr_in setattrin = {
		.valid = FATTR_ATIME | FATTR_MTIME,
		.atime = times[0].tv_sec,
		.atimensec = times[0].tv_nsec,
		.mtime = times[1].tv_sec,
		.mtimensec = times[1].tv_nsec
	};

	struct fuse_attr_out attrout;

	int err = vu_devfuse_conversation(fusemount, FUSE_SETATTR, nodeid,
			IOV1(&setattrin, sizeof(setattrin)),
			IOV1(&attrout, sizeof(attrout)), NULL);

	if (err == 0)
		fn_updatenode(fusemount->fnbuf, nodeid, &attrout);
	fuse_unpin(fusemount, nodeid);

	if (err < 0)
		return errno = -err, -1;
	return 0;
}

int vu_fuse_truncate(const char *pathname, off_t length, int fd, void *fdprivate) {
	(void) fd;
	(void) fdprivate;
	struct vuht_entry_t *ht = vu_mod_getht();
	if (ht == devfuse_ht)
		return vu_devfuse_nosys();
	printkdebug(U,"TRUNCATE path:%s %llu", pathname, length);

	struct fusemount_t *fusemount = vuht_get_private_data(ht);
	if (fusemount->mountflags & MS_RDONLY)
		return errno = EROFS, -1;
	struct vu_stat statbuf;

	uint64_t nodeid;
	int staterr = fuse_lstat(fusemount, pathname, &statbuf, &nodeid, LSTAT_THIS | LSTAT_PIN);
	if (staterr < 0)
		return -1;

	struct fuse_setattr_in setattrin = {
		.valid = FATTR_SIZE,
		.size = length
	};

	struct fuse_attr_out attrout;

	int err = vu_devfuse_conversation(fusemount, FUSE_SETATTR, nodeid,
			IOV1(&setattrin, sizeof(setattrin)),
			IOV1(&attrout, sizeof(attrout)), NULL);

	if (err == 0)
		fn_updatenode(fusemount->fnbuf, nodeid, &attrout);
	fuse_unpin(fusemount, nodeid);

	if (err < 0)
		return errno = -err, -1;
	return 0;
}

int vu_fuse_symlink(const char *target, const char *linkpath) {
	struct vuht_entry_t *ht = vu_mod_getht();
	if (ht == devfuse_ht)
		return vu_devfuse_nosys();
	printkdebug(U,"SYMLINK target: %s path:%s", target, linkpath);

	struct fusemount_t *fusemount = vuht_get_private_data(ht);
	if (fusemount->mountflags & MS_RDONLY)
		return errno = EROFS, -1;
	struct vu_stat statbuf;

	const char *basename = fuse_basename(linkpath);
	if (basename == NULL)
		return errno = EINVAL, -1;

	uint64_t dirid;
	int staterr = fuse_lstat(fusemount, linkpath, &statbuf, &dirid, LSTAT_PARENT | LSTAT_PIN);
	if (staterr < 0)
		return -1;

	struct fuse_entry_out entryout;

	fuse_dirlock(fusemount, dirid);
	if (fuse_newname(fusemount, linkpath) < 0)
		return fuse_dirunlock(fusemount, dirid), fuse_unpin(fusemount, dirid), -1;

	int err = vu_devfuse_conversation(fusemount, FUSE_SYMLINK, dirid,
			IOV2(basename, strlen(basename) + 1, target, strlen(target) + 1),
			IOV1(&entryout, sizeof(entryout)), NULL);

	if (err == 0)
		fn_add(fusemount->fnbuf, linkpath, &entryout);
	fuse_dirunlock(fusemount, dirid);
	fuse_unpin(fusemount, dirid);

	if (err < 0)
		return errno = -err, -1;
	return 0;
}

int vu_fuse_link(const char *oldpath, const char *newpath) {
	struct vuht_entry_t *ht = vu_mod_getht();
	if (ht == devfuse_ht)
		return vu_devfuse_nosys();
	printkdebug(U,"LINK oldpath: %s newpath:%s", oldpath, newpath);
	struct fusemount_t *fusemount = vuht_get_private_data(ht);
	if (fusemount->mountflags & MS_RDONLY)
		return errno = EROFS, -1;
	struct vu_stat statbuf;

	const char *basename = fuse_basename(newpath);
	if (basename == NULL)
		return errno = EINVAL, -1;

	uint64_t nodeid;
	int staterr = fuse_lstat(fusemount, oldpath, &statbuf, &nodeid, LSTAT_THIS | LSTAT_PIN);
	if (staterr < 0)
		return -1;

	uint64_t dirid;
	staterr = fuse_lstat(fusemount, newpath, &statbuf, &dirid, LSTAT_PARENT | LSTAT_PIN);
	if (staterr < 0)
		return fuse_unpin(fusemount, nodeid), -1;

	struct fuse_link_in linkin = {
		.oldnodeid = nodeid
	};
	struct fuse_entry_out entryout;

	fuse_dirlock(fusemount, dirid);
	if (fuse_newname(fusemount, newpath) < 0)
		return fuse_dirunlock(fusemount, dirid),
				fuse_unpin(fusemount, dirid), fuse_unpin(fusemount, nodeid), -1;

	int err = vu_devfuse_conversation(fusemount, FUSE_LINK, dirid,
			IOV2(&linkin, sizeof(linkin), basename, strlen(basename) + 1),
			IOV1(&entryout, sizeof(entryout)), NULL);

	if (err == 0)
		fn_add(fusemount->fnbuf, newpath, &entryout);
	fuse_dirunlock(fusemount, dirid);
	fuse_unpin(fusemount, dirid);
	fuse_unpin(fusemount, nodeid);

	if (err < 0)
		return errno = -err, -1;
	return 0;

}

int vu_fuse_rename(const char *oldpath, const char *newpath, int flags) {
	struct vuht_entry_t *ht = vu_mod_getht();
	if (ht == devfuse_ht)
		return vu_devfuse_nosys();
	printkdebug(U,"RENAME oldpath: %s newpath:%s", oldpath, newpath);
	struct fusemount_t *fusemount = vuht_get_private_data(ht);
	if (fusemount->mountflags & MS_RDONLY)
		return errno = EROFS, -1;
	struct vu_stat statbuf;

	const char *oldbasename = fuse_basename(oldpath);
	if (oldbasename == NULL)
		return errno = EINVAL, -1;

	const char *newbasename = fuse_basename(newpath);
	if (newbasename == NULL)
		return errno = EINVAL, -1;

	uint64_t olddirid;
	int staterr = fuse_lstat(fusemount, oldpath, &statbuf, &olddirid, LSTAT_PARENT | LSTAT_PIN);
	if (staterr < 0)
		return -1;

	uint64_t newdirid;
	staterr = fuse_lstat(fusemount, newpath, &statbuf, &newdirid, LSTAT_PARENT | LSTAT_PIN);
	if (staterr < 0)
		return fuse_unpin(fusemount, olddirid), -1;

	fuse_dirlock2(fusemount, olddirid, newdirid);
	uint64_t nodeid;
	staterr = fuse_lstat(fusemount, oldpath, &statbuf, &nodeid, LSTAT_THIS | LSTAT_PIN);
	if (staterr < 0) {
		fuse_dirunlock2(fusemount, olddirid, newdirid);
		fuse_unpin(fusemount, newdirid);
		fuse_unpin(fusemount, olddirid);
		return -1;
	}

	/* the node of newpath (if any) has been replaced (or moved to oldpath
	 * by RENAME_EXCHANGE): the cached newpath -> node mapping must be dropped */
	uint64_t newnodeid = 0;
	int err;
	if (fuse_lstat(fusemount, newpath, &statbuf, &newnodeid, LSTAT_THIS | LSTAT_PIN) < 0)
		newnodeid = 0;
	if (newnodeid == nodeid) {
		/* oldpath and newpath are the same file: as in Linux, rename does
		 * nothing, daemons rely on it (e.g. a rename from a path to itself
		 * waits forever for the lock of its node in libfuse). */
		err = (flags & RENAME_NOREPLACE) ? -EEXIST : 0;
	} else if (flags == 0) {
		/* as in Linux: FUSE_RENAME2 only if there are flags; EINVAL if the
		 * daemon does not support them (and the caller, e.g. mv, can use rename
		 * without flags) */
		struct fuse_rename_in renamein = {
			.newdir = newdirid
		};
		err = vu_devfuse_conversation(fusemount, FUSE_RENAME, olddirid,
				IOV3(&renamein, sizeof(renamein),
					oldbasename, strlen(oldbasename) + 1,
					newbasename, strlen(newbasename) + 1),
				IOV0, NULL);
	} else if (fusemount->initdata.minor < 23)
		err = -EINVAL;
	else {
		struct fuse_rename2_in renamein = {
			.newdir = newdirid,
			.flags = flags
		};
		err = vu_devfuse_conversation(fusemount, FUSE_RENAME2, olddirid,
				IOV3(&renamein, sizeof(renamein),
					oldbasename, strlen(oldbasename) + 1,
					newbasename, strlen(newbasename) + 1),
				IOV0, NULL);
		if (err == -ENOSYS)
			err = -EINVAL;
	}

	if (err == 0 && newnodeid != nodeid) {
		uint64_t nlookup;
		if (fn_delnode(fusemount->fnbuf, nodeid, &nlookup) > 0)
			fuse_forget(fusemount, nodeid, nlookup);
		if (newnodeid != 0 &&
				fn_delnode(fusemount->fnbuf, newnodeid, &nlookup) > 0)
			fuse_forget(fusemount, newnodeid, nlookup);
	}
	fuse_dirunlock2(fusemount, olddirid, newdirid);
	if (newnodeid != 0)
		fuse_unpin(fusemount, newnodeid);
	fuse_unpin(fusemount, nodeid);
	fuse_unpin(fusemount, newdirid);
	fuse_unpin(fusemount, olddirid);

	if (err < 0)
		return errno = -err, -1;
	return 0;
}

#if 0
int vu_fuse_ioctl(int fd, unsigned long request, void *buf, uintptr_t addr, void *fdprivate) {
	return vu_devfuse_nosys();
}
#endif
