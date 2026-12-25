#ifndef _FUSENODE_H
#define _FUSENODE_H

#include <stdint.h>
#include <linux/fuse.h>

struct fusenode_buf;

uint64_t fn_get(struct fusenode_buf *ht,
		const char *path, struct fuse_attr *attr);

void fn_add(struct fusenode_buf *ht,
		const char *path, struct fuse_entry_out *entry);

uint64_t fn_getnode(struct fusenode_buf *ht,
		uint64_t nodeid,  struct fuse_attr *attr);

void fn_updatenode(struct fusenode_buf *ht,
		uint64_t nodeid,  struct fuse_attr_out *entry);

uint64_t fn_delnode(struct fusenode_buf *ht,
		uint64_t nodeid, uint64_t *nlookup);

uint64_t fn_forgetlru(struct fusenode_buf *ht, uint64_t *nlookup);

/* Pinned nodes.
 * As in Linux, a node must remain known to the daemon while its nodeid is
 * in use: from the lookup that finds it to the reply to the request that
 * uses it (to the last release for an open file), even if meanwhile
 * the file is unlinked or renamed, or its entry is evicted from the cache:
 * otherwise the daemon could forget the node (libfuse aborts with "node
 * not found" at the next request) or reuse its nodeid for another file.
 * - fn_get_pin and fn_add_pin are fn_get and fn_add that also pin the node,
 *   atomically: no FUSE_FORGET can be sent in between.
 *   fn_get_pin returns 0 (as a cache miss) and fn_add_pin returns -1
 *   if there is no memory to pin the node.
 * - fn_unpin: the end of a pin; it returns the number of lookups to forget
 *   now (FUSE_FORGET), 0 if none or if the node is still pinned.
 * - fn_forget: nlookup lookups of nodeid must be forgotten (the cache
 *   entry has been deleted); it returns the number of lookups to forget now,
 *   0 if the node is pinned: they are deferred after the last fn_unpin. */
uint64_t fn_get_pin(struct fusenode_buf *ht,
		const char *path, struct fuse_attr *attr);

int fn_add_pin(struct fusenode_buf *ht,
		const char *path, struct fuse_entry_out *entry);

uint64_t fn_unpin(struct fusenode_buf *ht, uint64_t nodeid);

uint64_t fn_forget(struct fusenode_buf *ht, uint64_t nodeid, uint64_t nlookup);

struct fusenode_buf *fn_init(int maxlru);

void fn_fini(struct fusenode_buf *ht);

#endif
