/*
 *   VUOS: view OS project
 *   Copyright (C) 2018  Renzo Davoli <renzo@cs.unibo.it>
 *                       Leonardo Frioli <leonardo.frioli@studio.unibo.it>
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
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <dlfcn.h>
#include <string.h>
#include <pthread.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <link.h>
#include <limits.h>
#include <stddef.h>
#include <fuse3/fuse_lowlevel.h>
#include <vufuse.h>
#include <vufuse_startmain.h>
#include <vufuse_default_ops.h>

VU_PROTOTYPES(vufuse)

	struct vu_module_t vu_module = {
		.name = "vufuse",
		.description = "vu virtual file systems (user level FUSE)"
	};

/* values for INUSE and thread synchro */
#define WAITING_FOR_LOOP -1
#define EXITING -2
#define FUSE_ABORT -3
static pthread_mutex_t condition_mutex = PTHREAD_MUTEX_INITIALIZER;

struct fusethreadopt {
	struct fuse *new_fuse;
	struct main_params main_params;
};

/* the module's main returned without entering fuse_loop
	 (e.g. fuse_new failed, wrong options): wake up vu_vufuse_mount */
static void vufuse_abort(struct fuse *f)
{
	pthread_mutex_lock( &condition_mutex );
	if (f->inuse == WAITING_FOR_LOOP) {
		f->inuse = FUSE_ABORT;
		pthread_cond_signal( &f->startloop );
	}
	pthread_mutex_unlock( &condition_mutex );
}

static void *fusethread(void *vsmo) {
	struct fusethreadopt *psmo = (struct fusethreadopt *) vsmo;
	struct fuse *new_fuse = psmo->new_fuse; /* psmo is on the stack of vu_vufuse_mount */

	fusestartmain(&psmo->main_params);
	vufuse_abort(new_fuse);

	pthread_exit(NULL);
	return NULL;
}


/* There are two ways to notify vufuse that the submodule is reentrant:
	 MAIN MODE: there is a symbol "fuse_reentrant_tag" in the library
	 e.g int fuse_reentrant_tag = 0;
	 SECONDARY/BACKUP MODE: add a file vdefusexxxxx.re ins the same directory where
	 vdefusexxxxx.so is loaded */
static int secondary_reentrancy_test(void *handle) {
	struct link_map *lm;
	if (dlinfo(handle, RTLD_DI_LINKMAP, &lm) == 0) {
		int pathlen = strlen(lm->l_name) + 1;
		char tagpath[pathlen];
		struct stat buf;
		snprintf(tagpath, pathlen, "%*.*s.re", pathlen - 4, pathlen - 4, lm->l_name);
		//printk("SECONDARY %s %s\n", lm->l_name, tagpath);
		if (stat(tagpath, &buf) == 0)
			return 1;
	}
	return 0;
}

int vu_vufuse_mount(const char *source, const char *target,
		const char *filesystemtype, unsigned long mountflags,
		const void *data) {
	void *dlhandle;

	if ((dlhandle = vu_mod_dlopen(filesystemtype, RTLD_NOW | RTLD_NOLOAD)) != NULL) {
		if (dlsym(dlhandle, "fuse_reentrant_tag") == NULL &&
				secondary_reentrancy_test(dlhandle) == 0) {
			printk("non-reentrant vufuse submodule %s already loaded\n", filesystemtype);
			errno = EBUSY;
			return -1;
		}
	}

	dlhandle = vu_mod_dlopen(filesystemtype, RTLD_NOW);
	int (*pmain)(int argc, char **argv);

	//printk("vu_vufuse_mount %s %s %s 0x%x %s\n", source, target, filesystemtype, mountflags, data);
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wpedantic"
	if(dlhandle == NULL ||
			(pmain = dlsym(dlhandle,"main")) == NULL) {
#pragma GCC diagnostic pop
		/* print the reason: e.g. submodule not found or undefined symbol */
		const char *err = dlerror();
		printk(KERN_ERR "vufuse: cannot load %s: %s\n", filesystemtype,
				err ? err : "unknown error");
		if (dlhandle != NULL)
			dlclose(dlhandle);
		errno = ENOSYS;
		return -1;
	} else {
		struct fusethreadopt smo;
		struct vu_service_t *s = vu_mod_getservice();
		struct fuse *new_fuse;
		struct vuht_entry_t *ht;
		new_fuse = (struct fuse *)malloc(sizeof(struct fuse));
		if (new_fuse == NULL)
			goto err_nomem_fuse;
		new_fuse->dlhandle = dlhandle;
		new_fuse->fops = vufuse_default_ops;
		new_fuse->mountflags = mountflags;
		new_fuse->fuseflags = 0;
		new_fuse->inuse = WAITING_FOR_LOOP;

		new_fuse->private_data = NULL;

		pthread_mutex_init(&(new_fuse->mutex), NULL);
		pthread_cond_init(&(new_fuse->startloop), NULL);
		pthread_cond_init(&(new_fuse->endloop), NULL);

		pthread_mutex_lock(&(new_fuse->mutex));

		ht = vuht_pathadd(CHECKPATH, source, target, filesystemtype, mountflags, data, s, 0, NULL, new_fuse);
		vu_mod_setht(ht);

		smo.new_fuse = new_fuse;
		smo.main_params.pmain = pmain;
		smo.main_params.filesystemtype = filesystemtype;
		smo.main_params.source = source;
		smo.main_params.target = target;
		smo.main_params.pmountflags = &(new_fuse->mountflags);
		smo.main_params.pfuseflags = &(new_fuse->fuseflags);
		smo.main_params.opts = data ? (char *) data : "";

		pthread_create(&(new_fuse->thread), NULL, fusethread, (void *)&smo);

		pthread_mutex_lock( &condition_mutex );
		while (new_fuse->inuse == WAITING_FOR_LOOP)
			pthread_cond_wait( &(new_fuse->startloop), &condition_mutex);
		pthread_mutex_unlock( &condition_mutex );

		if (new_fuse->inuse == FUSE_ABORT)
			goto err_startloop_fault;

		if (new_fuse->fops.init != NULL) {
			struct fuse_conn_info conn;
			struct fuse_context fcx, *ofcx;
			ofcx = fuse_push_context (&fcx);
			struct fuse_config cfg; /* XXX */
			memset(&conn, 0, sizeof(conn));
			memset(&cfg, 0, sizeof(cfg));
			new_fuse->private_data=new_fuse->fops.init(&conn, &cfg);
			fuse_pop_context(ofcx);
		}

		pthread_mutex_unlock(&(new_fuse->mutex));
		printkdebug(F, "MOUNT source:%s target:%s filesystemtype:%s mountflags:%x data:%s",
				source,target,filesystemtype,mountflags, (data!=NULL)?data:"<NULL>");

		return 0;
err_startloop_fault:
		pthread_mutex_unlock(&(new_fuse->mutex));
		/* do not join the thread here: vuht_del calls vu_vufuse_cleanup ->
			 vufuse_umount_internal which joins the thread, closes dlhandle
			 and frees new_fuse (a second pthread_join -> SIGSEGV) */
		vuht_del(ht,1);
		errno = EFAULT; /* temporary solution */
		return -1;
err_nomem_fuse:
		dlclose(dlhandle);
		errno = ENOMEM;
		return -1;
	}
}

static void vufuse_umount_internal(struct fuse *fuse) {

	/* aborted mount: init was never called, do not call destroy */
	if (fuse->inuse != FUSE_ABORT && fuse->fops.destroy != NULL ) {
		struct fuse_context fcx, *ofcx;
		ofcx = fuse_push_context (&fcx);
		fuse->fops.destroy(fuse->private_data);
		fuse_pop_context(ofcx);
	}

	pthread_mutex_lock( &condition_mutex );
	fuse->inuse= EXITING;
	pthread_cond_signal(&fuse->endloop);
	pthread_mutex_unlock( &condition_mutex );
	pthread_join(fuse->thread, NULL);
	pthread_cond_destroy(&(fuse->startloop));
	pthread_cond_destroy(&(fuse->endloop));
	pthread_mutex_destroy(&(fuse->mutex));

	dlclose(fuse->dlhandle);
	free(fuse);
}

int vu_vufuse_umount2(const char *target, int flags) {
	struct fuse *fuse = vu_get_ht_private_data();

	if (fuse == NULL) {
		errno = EINVAL;
		return -1;
	} else  {
		pthread_mutex_lock(&(fuse->mutex));
		if (fuse->inuse) {
			pthread_mutex_unlock(&(fuse->mutex));
			errno = EBUSY;
			return -1;
		} else {
			int retval;
			/*cleanup and umount_internal will do the right umounting sequence in a lazy way*/
			if ((retval = vuht_del(vu_mod_getht(),flags)) < 0) {;
				errno = -retval;
				retval = -1;
			}
			pthread_mutex_unlock(&(fuse->mutex));
			printkdebug(F,"UMOUNT target:%s flags:%d retval = %d",target,flags,retval);
			return retval;
		}
	}
}

void vu_vufuse_cleanup(uint8_t type, void *arg, int arglen,struct vuht_entry_t *ht) {
	if (type == CHECKPATH) {
		struct fuse *fuse = vuht_get_private_data(ht);
		if (fuse == NULL) {
			errno = EINVAL;
		} else
			vufuse_umount_internal(fuse);
	}
}

/* management of context */
static __thread struct fuse_context *__fuse_context;

struct fuse_context *fuse_push_context(struct fuse_context *new) {
	struct fuse_context *old_fuse_context = __fuse_context;
	struct fuse *fuse = vu_get_ht_private_data();
	new->uid = geteuid();
	new->gid = getegid();
	new->pid = vu_mod_gettid();
	new->umask = vu_mod_getumask();
	new->fuse = fuse;
	new->private_data = fuse->private_data;
	__fuse_context = new;
	return old_fuse_context;
}

void fuse_pop_context(struct fuse_context *old) {
	__fuse_context = old;
}

/*******************************************************************************************/
/* fuse related functions*/

int fuse_version(void) { return FUSE_VERSION;}

struct fuse_context *fuse_get_context(void)
{
	return __fuse_context;
}

/* fuse_getgroups: supplementary group IDs of the process whose request
 * is being served.
 * vufuse serves a request in the umvu thread of the calling process:
 * getgroups(2) is a nested system call, it returns the (virtual)
 * supplementary groups of that process.
 * As in libfuse (and unlike getgroups(2)) the return value is always
 * the total number of groups, even if it is larger than size: at most
 * size entries are stored in list. */
int fuse_getgroups(int size, gid_t list[])
{
	int ngroups;
	gid_t *groups;
	/* no request is being served (e.g. a background thread of the module) */
	if (fuse_get_context() == NULL)
		return -EINVAL;
	if (size < 0)
		return -EINVAL;
	ngroups = getgroups(0, NULL);
	if (ngroups < 0)
		return -errno;
	if (size == 0 || ngroups == 0)
		return ngroups;
	if (size >= ngroups) {
		ngroups = getgroups(size, list);
		return (ngroups < 0) ? -errno : ngroups;
	}
	/* list is too short for getgroups(2): get all the groups, copy the first size */
	groups = malloc(ngroups * sizeof(gid_t));
	if (groups == NULL)
		return -ENOMEM;
	ngroups = getgroups(ngroups, groups);
	if (ngroups < 0)
		ngroups = -errno;
	else
		memcpy(list, groups, ((size < ngroups) ? size : ngroups) * sizeof(gid_t));
	free(groups);
	return ngroups;
}

#if FUSE_VERSION >= FUSE_MAKE_VERSION(3, 17)
/* feature flags (libfuse >= 3.17)
 * capable_ext lists the capabilities offered by the kernel FUSE protocol.
 * vufuse has none to offer: the struct fuse_conn_info passed to init()
 * is all zeros, so fuse_set_feature_flag always returns false, as libfuse
 * does for a capability not supported by the kernel. */
bool fuse_set_feature_flag(struct fuse_conn_info *conn, uint64_t flag)
{
	if (conn->capable_ext & flag) {
		conn->want_ext |= flag;
		return true;
	}
	return false;
}

void fuse_unset_feature_flag(struct fuse_conn_info *conn, uint64_t flag)
{
	conn->want_ext &= ~flag;
}

bool fuse_get_feature_flag(struct fuse_conn_info *conn, uint64_t flag)
{
	return (conn->want_ext & flag) != 0;
}
#endif

struct fuse *__fuse_new(struct fuse_args *args,
		const struct fuse_operations *op, size_t op_size,
		void *user_data);
int __fuse_main_real(int argc, char *argv[], const struct fuse_operations *op,
		size_t op_size, void *user_data)
{
	struct fuse *f = __fuse_new(NULL, op, op_size, user_data);
	if (f == NULL)
		return 3; /* libfuse: "FUSE setup failed" */
	return fuse_loop(f);
}

/* fuse_mount and fuse_unmount are dummy functions,
 * the real mount operation has been done in vufuse_mount */
int fuse_mount(struct fuse *f, const char *mountpoint)
{
	return 0;
}

void fuse_unmount(struct fuse* f) {
	return;
}

/* fopsmerge: set the operations defined by the module (non-NULL),
	 size is the size of the module's struct fuse_operations */
static void fopsmerge (struct fuse_operations *fops, const struct fuse_operations *modfops, size_t size)
{
	void **f = (void **) fops;
	void * const *modf = (void * const *) modfops;
	size_t i;
	for (i = 0; i < size / sizeof(void *); i++) {
		if (modf[i] != NULL)
			f[i] = modf[i];
	}
}

/* vufuse supports the fuse3 API only.
 * fuse3 struct fuse_operations is append-only: a module compiled with
 * older fuse3 headers (op_size < sizeof) is safe, missing ops use defaults.
 * A larger op_size means a fuse2 module or newer fuse3 headers than vufuse's:
 * fuse_new fails (as in libfuse) */
struct fuse *__fuse_new(struct fuse_args *args,
		const struct fuse_operations *op, size_t op_size,
		void *user_data)
{
	struct fuse *fuse = vu_get_ht_private_data();
	if (op_size > sizeof(struct fuse_operations)) {
		printk(KERN_ERR "vufuse: module fuse_operations size %zu > vufuse size %zu: "
				"not a fuse3 module or compiled with newer libfuse3 headers than vufuse\n",
				op_size, sizeof(struct fuse_operations));
		return NULL;
	}
	pthread_mutex_lock( &condition_mutex );
	fuse->private_data = user_data;
	fopsmerge(&fuse->fops, op, op_size);
	pthread_mutex_unlock( &condition_mutex );
	return fuse;
}

void fuse_destroy(struct fuse *f)
{
	/*  **
	 * Destroy the FUSE handle.
	 *
	 * The filesystem is not unmounted.
	 *
	 * @param f the FUSE handle
	 */
}

/* the module's thread waits here until umount */
int fuse_loop(struct fuse *f)
{
	if (f == NULL)
		return -1;
	pthread_mutex_lock( &condition_mutex );
	f->inuse = 0;
	pthread_cond_signal( &f->startloop );
	while (f->inuse != EXITING)
		pthread_cond_wait( &f->endloop, &condition_mutex );
	pthread_mutex_unlock( &condition_mutex );
	return 0;
}

void fuse_exit(struct fuse *f)
{
	/**
	 * Exit from event loop
	 *
	 * @param f the FUSE handle
	 */

}

/* fuse_loop_mt: in libfuse it is the multithreaded event loop,
 * but here everything has multiple threads ;-)
 * fuse.h may turn fuse_loop_mt into a macro: the plain symbol is defined here,
 * the versioned variants (fuse_loop_mt_31, _32, _312) are in vufuse_compat.c */
#undef fuse_loop_mt
int fuse_loop_mt(struct fuse *f, struct fuse_loop_config *config)
{
	return fuse_loop(f);
}

/* other dummy functions. useless for vufuse */
struct fuse_session *fuse_get_session(struct fuse *f) {
	return NULL;
}

int fuse_set_signal_handlers(struct fuse_session *se) {
	return 0;
}

void fuse_remove_signal_handlers(struct fuse_session *se) {
}

int fuse_daemonize(int foreground) {
	return 0;
}

/* fuse3 fuse_parse_cmdline.
 * Under vufuse the module's argv is built by fusestartmain
 * (default "%N -o %O %S %T"): there is nothing to parse for vufuse.
 * Help/version requests are never reported (a standalone usage text
 * would not match vumount's syntax), the file system always runs
 * "in foreground", the mountpoint is the last non-option argument
 * (the vuos mount target), args are left untouched. */
#undef fuse_parse_cmdline
int fuse_parse_cmdline(struct fuse_args *args, struct fuse_cmdline_opts *opts)
{
	const char *mountpoint = "";
	memset(opts, 0, sizeof(*opts));
	opts->foreground = 1;
	opts->max_idle_threads = UINT_MAX;
	opts->max_threads = 10;
	if (args != NULL) {
		int i;
		for (i = 1; i < args->argc; i++) {
			if (strcmp(args->argv[i], "-o") == 0)
				i++; /* skip the option list */
			else if (args->argv[i][0] != '-')
				mountpoint = args->argv[i];
		}
	}
	opts->mountpoint = strdup(mountpoint);
	return opts->mountpoint == NULL ? -1 : 0;
}

int fuse_parse_cmdline_312(struct fuse_args *args, struct fuse_cmdline_opts *opts)
{
	return fuse_parse_cmdline(args, opts);
}

/* libfuse < 3.12: struct fuse_cmdline_opts had no max_threads field */
int fuse_parse_cmdline_30(struct fuse_args *args, struct fuse_cmdline_opts *out_opts)
{
	struct fuse_cmdline_opts opts;
	int rv = fuse_parse_cmdline(args, &opts);
	memcpy(out_opts, &opts, offsetof(struct fuse_cmdline_opts, max_threads));
	return rv;
}

/* constructor / destructor */
__attribute__((constructor))
	static void init(void) {
		debug_set_name(F, "VUFUSE");
	}

__attribute__((destructor))
	static void fini(void) {
		debug_set_name(F, "");
	}
