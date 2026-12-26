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
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <pthread.h>

#include <linux_32_64.h>
#include <r_table.h>
#include <vu_log.h>
#include <vu_tmpdir.h>
#include <vu_vnode.h>
#include <vu_initfini.h>

struct vu_vnode_t {
	pthread_mutex_t mutex;
	struct vuht_entry_t *ht;
	dev_t dev;
	ino_t inode;
	off_t size;
	char *vpath;
	long usage_count;
	long flags;
	struct vu_vnode_t *next;
};

/* XXX flags field has been added for mmap support
	 when mmapped the file must be copied.
	 read and mmap will then take place on the fake file in the tmpdir.

	 a "dirty" bit can be used to support write ops on mmap.
	 if the file is dirty it will need to be copied back.

	 a rwlock seems to be needed to implement mmap.
	 during the file copy (to the tmp dir) any I/O operation on the file
	 need to be suspended */

#define VU_VNODE_HASH_SIZE 256
#define VU_VNODE_HASH_MASK (VU_VNODE_HASH_SIZE - 1)

static pthread_mutex_t vnode_mutex = PTHREAD_MUTEX_INITIALIZER;

static struct vu_vnode_t *vnode_hash[VU_VNODE_HASH_SIZE];

	__attribute__((always_inline))
static inline int vnode_hashfun(struct vuht_entry_t *ht, dev_t dev, ino_t inode)
{
	uintptr_t htint = (uintptr_t) ht;
	return (major(dev) + minor(dev) + inode + ((13 * htint) ^ (htint >> 13))) & VU_VNODE_HASH_MASK;
}

static struct vu_vnode_t **vnode_search(struct vuht_entry_t *ht, dev_t dev, ino_t inode) {
	struct vu_vnode_t **scan;
	for (scan = &vnode_hash[vnode_hashfun(ht, dev, inode)];
			*scan != NULL; scan = &((*scan) -> next)) {
		struct vu_vnode_t *this = *scan;
		if (this->ht == ht && this->dev == dev && this->inode == inode)
			break;
	}
	return scan;
}

struct vu_vnode_t *vu_vnode_open(struct vuht_entry_t *ht, ino_t dev, ino_t inode, off_t size, int trunc) {
	struct vu_vnode_t **vnode_ptr;

	pthread_mutex_lock(&vnode_mutex);
	vnode_ptr = vnode_search(ht, dev, inode);
	if (*vnode_ptr == NULL) {
		struct vu_vnode_t *new_vnode = malloc(sizeof(struct vu_vnode_t));
		fatal(new_vnode);
		pthread_mutex_init(&new_vnode->mutex, NULL);
		new_vnode->ht = ht;
		new_vnode->dev = dev;
		new_vnode->inode = inode;
		new_vnode->size = size;
		if (asprintf(&new_vnode->vpath, "%s/%p_%lx_%lx",
					vu_tmpdirpath(), (void *) ht,
					(unsigned long) dev, (unsigned long) inode) <= 0) {
			errno = ENOMEM;
			fatal(NULL);
		}
		new_vnode->usage_count = 1;
		new_vnode->flags = 0;
		new_vnode->next = NULL;
		*vnode_ptr = new_vnode;
		printkdebug(v, "vnode open %s count 1 (new)", new_vnode->vpath);
	} else {
		struct vu_vnode_t *this = *vnode_ptr;
		this->usage_count++;
		if (trunc) this->size = 0;
		printkdebug(v, "vnode open %s count %d", this->vpath, this->usage_count);
	};
	pthread_mutex_unlock(&vnode_mutex);
	return *vnode_ptr;
}

void vu_vnode_close(struct vu_vnode_t *vnode) {
	pthread_mutex_lock(&vnode_mutex);
	printkdebug(v, "vnode close %s count %d", vnode->vpath, vnode->usage_count);
	if (--vnode->usage_count == 0) {
		struct vu_vnode_t **vnode_ptr = vnode_search(vnode->ht, vnode->dev, vnode->inode);
		struct vu_vnode_t *this = *vnode_ptr;
		fatal(this);
		*vnode_ptr = this->next;
		if (this->vpath) {
			/* XXX update file if mmapped and dirty */
			pthread_mutex_destroy(&this->mutex);
			r_unlink(this->vpath);
			free(this->vpath);
		}
		free(this);
	}
	pthread_mutex_unlock(&vnode_mutex);
}

/* no lock needed, usage count guarantees that there are no risks */
char *vu_vnode_getvpath(struct vu_vnode_t *vnode) {
	return vnode->vpath;
}

int vu_vnode_copyinout (struct vu_vnode_t *vnode, char *path, copyfun cp) {
	int ret_value;
	pthread_mutex_lock(&vnode->mutex);
	ret_value = cp(vnode->ht, path, vnode->vpath);
	pthread_mutex_unlock(&vnode->mutex);
	return ret_value;
}

off_t vu_vnode_get_size_lock(struct vu_vnode_t *vnode) {
	pthread_mutex_lock(&vnode->mutex);
	return vnode->size;
}

void vu_vnode_set_size_unlock(struct vu_vnode_t *vnode, off_t size) {
	vnode->size = size;
	pthread_mutex_unlock(&vnode->mutex);
}

off_t vu_vnode_getset_size(struct vuht_entry_t *ht, ino_t dev, ino_t inode, off_t size) {
	off_t ret_value;
	struct vu_vnode_t **vnode_ptr;
	pthread_mutex_lock(&vnode_mutex);
	vnode_ptr = vnode_search(ht, dev, inode);
	struct vu_vnode_t *this = *vnode_ptr;
	if (this == NULL)
		ret_value = -1;
	else {
		pthread_mutex_lock(&this->mutex);
		ret_value = this->size;
		if (size >= 0) {
			/* r_truncate(this->vpath, size); */ /* truncate the local copy? */
			this->size = size;
		}
		pthread_mutex_unlock(&this->mutex);
	}
	pthread_mutex_unlock(&vnode_mutex);
	return ret_value;
}

/* at termination (e.g. umvu killed by a signal) the vnodes of the files
	 still open are not closed: remove their tmp files, so that the tmpdir can
	 be removed, too. No lock: vu_fini may run in a signal handler */
static void vnode_fini(void) {
	int i;
	struct vu_vnode_t *scan;
	for (i = 0; i < VU_VNODE_HASH_SIZE; i++)
		for (scan = vnode_hash[i]; scan != NULL; scan = scan->next)
			if (scan->vpath)
				r_unlink(scan->vpath);
}

__attribute__((constructor))
	static void init(void) {
		debug_set_name(v, "VNODE");
		vu_destructor_register(vnode_fini);
	}
