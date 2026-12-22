#include <stdio.h>
struct fuse_operations;
struct fuse_args;
struct libfuse_version;

int __fuse_main_real(int argc, char *argv[], const struct fuse_operations *op,
		size_t op_size, void *user_data);
int fuse_main_real(int argc, char *argv[], const struct fuse_operations *op,
		size_t op_size, void *user_data) {
	return __fuse_main_real(argc, argv, op, op_size, user_data);
}
int fuse_main_real_versioned(int argc, char *argv[],
           const struct fuse_operations *op, size_t op_size,
           struct libfuse_version *version, void *user_data) {
	return __fuse_main_real(argc, argv, op, op_size, user_data);
}

struct fuse *__fuse_new(struct fuse_args *args,
    const struct fuse_operations *op, size_t op_size,
    void *user_data);
struct fuse *fuse_new(struct fuse_args *args,
    const struct fuse_operations *op, size_t op_size,
    void *user_data) {
	return __fuse_new(args, op, op_size, user_data);
}
struct fuse *_fuse_new_30(struct fuse_args *args,
        const struct fuse_operations *op, size_t op_size,
        struct libfuse_version *version, void *user_data) {
	return __fuse_new(args, op, op_size, user_data);
}
struct fuse *_fuse_new_31(struct fuse_args *args,
        const struct fuse_operations *op, size_t op_size,
        struct libfuse_version *version, void *user_data) {
	return __fuse_new(args, op, op_size, user_data);
}

/* fuse_loop_mt is a macro in fuse.h whose target depends on the
 * FUSE_USE_VERSION used to compile the submodule:
 *   FUSE_USE_VERSION < 32                -> fuse_loop_mt_31
 *   32 <= FUSE_USE_VERSION < 3.12        -> fuse_loop_mt_32
 *   >= 3.12 (libfuse w/o symbol versions) -> fuse_loop_mt_312
 *   >= 3.12 (libfuse with symbol versions) -> fuse_loop_mt (vufuse.c) */
struct fuse;
struct fuse_loop_config;
int fuse_loop(struct fuse *f);
int fuse_loop_mt_31(struct fuse *f, int clone_fd) {
	return fuse_loop(f);
}
int fuse_loop_mt_32(struct fuse *f, struct fuse_loop_config *config) {
	return fuse_loop(f);
}
int fuse_loop_mt_312(struct fuse *f, struct fuse_loop_config *config) {
	return fuse_loop(f);
}

/* fuse_loop_cfg API (libfuse >= 3.12): the configuration is ignored by vufuse */
#include <stdlib.h>
struct fuse_loop_config_v1;
struct fuse_loop_config *fuse_loop_cfg_create(void) {
	/* opaque object: allocate something reasonably sized */
	return calloc(1, 64);
}
void fuse_loop_cfg_destroy(struct fuse_loop_config *config) {
	free(config);
}
void fuse_loop_cfg_set_idle_threads(struct fuse_loop_config *config,
		unsigned int value) {}
void fuse_loop_cfg_set_max_threads(struct fuse_loop_config *config,
		unsigned int value) {}
void fuse_loop_cfg_set_clone_fd(struct fuse_loop_config *config,
		unsigned int value) {}
void fuse_loop_cfg_convert(struct fuse_loop_config *config,
		struct fuse_loop_config_v1 *v1_conf) {}

/* help/version functions */
void fuse_lib_help(struct fuse_args *args) {}
void fuse_cmdline_help(void) {}
void fuse_lowlevel_help(void) {}
void fuse_lowlevel_version(void) {
	printf("vufuse: FUSE high level API emulation for VUOS\n");
}
const char *fuse_pkgversion(void) {
	return "vufuse";
}
