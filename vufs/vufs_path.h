#ifndef VUFS_PATH_H
#define VUFS_PATH_H
#include <stddef.h>

/* callback of vufs_create_path, called for each directory created:
	 if it returns a negative value the directory is removed
	 and vufs_create_path stops */
typedef int (*create_path_cb_t)(void *arg, int dirfd, const char *path);

/* create the missing parent directories of path.
	 It returns the length of the prefix of path that has not been created
	 by this call (strlen(path) if no directory has been created) */
size_t vufs_create_path(int dirfd, const char *path, create_path_cb_t callback, void *arg);
/* remove the empty parent directories of path, up to the prefix of
	 length created (0: all of them) */
void vufs_destroy_path(int dirfd, const char *path, size_t created);
void vufs_destroy_tree(int dirfd, const char *path, int recursive);
int vufs_whiteout(int dirfd, const char *path);
void vufs_dewhiteout(int dirfd, const char *path);
/* path has been created in the virtual layer as a directory (or moved there):
	 the whiteout of path, if any, is replaced by the whiteouts of all the entries of
	 the real directory path (rdirfd), so that they do not reappear in the new
	 directory (opaque directory) */
void vufs_dewhiteout_dir(int dirfd, int rdirfd, const char *path);

#endif
