#ifndef VU_FILE_TABLE_H
#define VU_FILE_TABLE_H
#include<stdio.h>
#include<linux_32_64.h>
#include<sys/stat.h>

/* This if the table of open files.
 *
 * NB there are three layers of data structures:
 *         fd_table, file_table (this, whose elements are named fnodes), vnode.
 * more elements of fd_table may point to the same fnode, several fnodes to the same vnode.
 *
 * dup/inherited file descriptors from fd_table point the same fnode element.
 *
 * fnodes point to the same vnode element if they refer to the same file.
 *
 * This module perform locking to support multithreading access
 */

struct vuht_entry_t;
struct vu_fnode_t;

/* set the "close" upcall. (one for each file type (see umvu/include/xstat.h) */
typedef int (* close_upcall_t)(struct vuht_entry_t *ht, int sfd, void *private);
void vu_fnode_set_close_upcall(mode_t mode, close_upcall_t close_upcall);

/* set the "unlink tmpfile" upcall: O_TMPFILE in virtual directories is
 * emulated by a hidden file name (see wi_open). This upcall must remove it
 * when the fnode is closed */
typedef void (* unlink_tmpfile_upcall_t)(struct vuht_entry_t *ht, const char *path);
void vu_fnode_set_unlink_tmpfile_upcall(unlink_tmpfile_upcall_t unlink_tmpfile_upcall);

#define VU_FNODE_CLOSED  ((void *) -1)
#define VU_FNODE_OPATH  ((void *) -2)
/* create an f-node:
 *  sfd is the service fd, the file descriptor used by the module to identify the file
 * (private == VU_FNODE_CLOSED) means that the tmp file has no corresponding
 *                              open file. e.g. tmp file for execve
 * (private == VU_FNODE_OPATH) means that the file has been opened by O_PATH:
 *                              the module has not opened it (sfd is -1),
 *                              the f-node holds a reference to ht (dropped at close)
 * vu_fnode_get_sfd returns NULL as private in both cases: the module never
 * receives these values.
 */
struct vu_fnode_t *vu_fnode_create(
		struct vuht_entry_t *ht,
		const char *path,
		struct vu_stat *stat,
		int flags,
		int sfd,
		void *private);

/* create the f-node of a virtual FIFO: the user process opens a real FIFO,
 * the tmp file of the vnode (as in Linux, the pipe is provided by the kernel).
 * The f-node is not virtual (its ht is NULL, the kernel processes the system
 * calls on the file descriptor), the vnode is the one of the virtual FIFO
 * (ht, stat->st_dev, stat->st_ino): the real FIFO is shared by all the processes
 * opening the virtual FIFO, and deleted when the last of them closes it. */
struct vu_fnode_t *vu_fnode_create_fifo(
		struct vuht_entry_t *ht,
		const char *path,
		struct vu_stat *stat);

/* close an fnode: delete the fnodeis the usage counter becomes 0 */
int vu_fnode_close(struct vu_fnode_t *fnode);

/* increment the usage count */
void vu_fnode_dup(struct vu_fnode_t *v);

/* helper functions */

struct vuht_entry_t *vu_fnode_get_ht(struct vu_fnode_t *v);

void vu_fnode_get_path(struct vu_fnode_t *v, char *dest,  size_t n);

char *vu_fnode_get_vpath(struct vu_fnode_t *v);

mode_t vu_fnode_get_mode(struct vu_fnode_t *v);

int vu_fnode_get_flags(struct vu_fnode_t *v);

void vu_fnode_set_flags(struct vu_fnode_t *v, int flags);

int vu_fnode_get_sfd(struct vu_fnode_t *v, void **pprivate);

/* a local copy of the file is required. copyinout calls the callback in 'cp'
	 with the right arguments and opportune locking */
typedef int (*copyfun) (struct vuht_entry_t *ht, char *path, char *tmp_path);
int vu_fnode_copyinout (struct vu_fnode_t *v, copyfun cp);

/* VU_USE_PRW */
void vu_fnode_get_possize_lock(struct vu_fnode_t *v, off_t *pos, off_t *size);
void vu_fnode_set_possize_unlock(struct vu_fnode_t *v, off_t pos, off_t size);
off_t vu_fnode_getset_size(struct vuht_entry_t *ht, struct vu_stat *stat, off_t size);

#endif
