#ifndef PATH_UTILS_H
#define PATH_UTILS_H

/* helper function to get a canonicalized path arguemnts from the user process.
	 return values, if not NULL, are dynamically allocated strings, so their memory must be
	 deallocated by free(3) */

/* trailing_slash (if not NULL) is set if path has trailing slashes (see path_utils.c) */
/* flags: the flags of canon_realpath (see canonicalize.h) and: */
/* a symbolic link followed by trailing slashes is not followed
	 (system calls on the name of the file in its directory, e.g. rmdir) */
#define TRAILING_SLASH_NOFOLLOW 0x100
char *get_path(int dirfd, syscall_arg_t addr, struct stat *buf, int flags,
		uint8_t *need_rewrite, uint8_t *trailing_slash, int nested);

/* get the canonicalized path of the system call described is sd. It uses arch_table to
	 process -at calls, to decide if the system call follow synbolic links or not etc. */
char *get_syspath(struct syscall_descriptor_t *sd, struct stat *buf,
		uint8_t *need_rewrite, uint8_t *trailing_slash);
/* the same as above for nested syscalls */
char *get_nested_syspath(int syscall_number, syscall_arg_t *args, struct stat *buf,
		uint8_t *need_rewrite, uint8_t *trailing_slash);

/* the same as above for virtual syscalls */
char *get_vsyspath(struct syscall_descriptor_t *sd, struct stat *buf,
		uint8_t *need_rewrite, uint8_t *trailing_slash);

/* change the path of a system call: rewrite the path in the user process memory.
	 The hosting kernel receives the system call request using the modified path.
	 The new path string is stored on the stack, just below the stack pointer */
void rewrite_syspath(struct syscall_descriptor_t *sd, char *newpath);

/* return true if AT_EMPTY_PATH is set and the pathname is an empty string:
	 the system call operates on the file referred to by dirfd,
	 the pathname must not be rewritten */
int is_at_empty_syspath(struct syscall_descriptor_t *sd);

/* the same as above for the argument argno of the system call.
	 It is used by system calls having more than one path (e.g. link, rename) */
void rewrite_syspath_arg(struct syscall_descriptor_t *sd, int argno, char *newpath);

#endif
