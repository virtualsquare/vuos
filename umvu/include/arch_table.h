#ifndef _ARCH_TABLE_H
#define _ARCH_TABLE_H
#include<sys/syscall.h>
#include<stdint.h>

/* header file for the file arch_table.c which is automatically generated
	 during the building/compilation process. The source file to generate
	 arch_table.c is vu_syscall.conf */

#define SYSCALL_NR_OVERESTIMATION 512

/* This is the mapping between the system calls numbers as defined
	 by the kernel for the current architecure and the correspondant
	 vuos system call number.
	 Several *real* system calls can be unified, processed and handled by
	 modules as one vuos systems call.
	 e.g. stat, lstat, fstat, fstatat, newfstatat: all are handled as __VU_lstat */
extern const uint16_t vu_arch_table[];

/* vu_arch_args defines for each system call provided by the architecure:
 * i) the number of arguments
 * ii) if the syscall has a pathname arg, and which is the index of the path arg
 * iii) how the path is resolved: if the last symbolic link is followed,
 *      if it is a -at system call (including a dirfd arg, e.g. openat, fstatat)
 * iv) if a flags arg changes the path resolution: its index and its kind
 *
 * all this information is stored in a 16 bit value. Written in octal, its digits are:
 *   K F T P N
 * N = number of args
 * P = index of the path arg, starting from 1 (of the dirfd arg if this is a -at call),
 *     0 = no path
 * T = sum of:
 *     1 (ARCH_TYPE_SYMLINK_NOFOLLOW) l-call: the last symbolic link is not followed
 *     2 (ARCH_TYPE_IS_AT) -at call
 *     4 (ARCH_TYPE_SLASH_NOFOLLOW) the last symbolic link is not followed even if
 *       the path has trailing slashes (calls on the name of a file in its directory,
 *       e.g. rmdir, rename. It requires 1)
 * F = index of the flags arg, starting from 1, 0 = no flags arg
 * K = kind of the flags (if F > 0):
 *     0 (ARCH_FLAGS_AT) AT_SYMLINK_NOFOLLOW (the last symbolic link is not followed)
 *       and AT_EMPTY_PATH
 *     1 (ARCH_FLAGS_OPEN) O_NOFOLLOW
 *     2 (ARCH_FLAGS_UMOUNT) UMOUNT_NOFOLLOW
 *
 * e.g.
 * vu_arch_args[__NR_write] = 03; // 3 args, no path
 * vu_arch_args[__NR_stat] = 012; // 2 args, the first is the path
 * vu_arch_args[__NR_lstat] = 0112; // 2 args, the first is the path, do not follow links
 * vu_arch_args[__NR_rmdir] = 0511; // 1 arg, the path, never follow links
 * vu_arch_args[__NR_mkdirat] = 0713; // 3 args, at-type, the first is the dirfd,
 *                                    // so the second is the path, never follow links
 * vu_arch_args[__NR_faccessat2] = 04214; // 4 args, at-type, the first is dirfd,
 *                                       // the fourth is flags (AT_SYMLINK_NOFOLLOW...)
 * vu_arch_args[__NR_open] = 012013; // 3 args, the first is the path,
 *                                   // the second is flags (O_NOFOLLOW)
 */

extern const uint16_t vu_arch_args[];

/* virtual system calls are those provided by vuos for its services.
	 e.g. insmod, rmmod, vuctl, msocket. umvu uses negative syscall numbers for virtual system calls */
/* vvu_arch_args provides for each *virtual* system call the same information
	 as vu_arch_table. The elements of vvu_arch_args has the same structure of vu_arch_table. */
extern const uint16_t vvu_arch_args[];

#define ARCH_TYPE_SYMLINK_NOFOLLOW 1
#define ARCH_TYPE_IS_AT 2
#define ARCH_TYPE_SLASH_NOFOLLOW 4

#define ARCH_FLAGS_AT 0
#define ARCH_FLAGS_OPEN 1
#define ARCH_FLAGS_UMOUNT 2

/* utility functions to read the (bit)fields of vu_arch_args and vvu_arch_args elements */

static inline int vu_arch_table_nargs(int syscall_number) {
	int argstag = vu_arch_args[syscall_number];
	return (argstag & 0x7);
}

static inline int vu_arch_table_type(int syscall_number) {
	int argstag = vu_arch_args[syscall_number];
	return (argstag >> 6) & 0x7;
}

static inline int vu_arch_table_patharg(int syscall_number) {
	int argstag = vu_arch_args[syscall_number];
	return ((argstag >> 3) & 0x7) - 1;
}

static inline int vu_arch_table_flagsarg(int syscall_number) {
	int argstag = vu_arch_args[syscall_number];
	return ((argstag >> 9) & 0x7) - 1;
}

static inline int vu_arch_table_flagskind(int syscall_number) {
	int argstag = vu_arch_args[syscall_number];
	return (argstag >> 12) & 0x7;
}

static inline int vvu_arch_table_nargs(int syscall_number) {
	int argstag = vvu_arch_args[syscall_number];
	return (argstag & 0x7);
}

static inline int vvu_arch_table_type(int syscall_number) {
	int argstag = vvu_arch_args[syscall_number];
	return (argstag >> 6) & 0x7;
}

static inline int vvu_arch_table_patharg(int syscall_number) {
	int argstag = vvu_arch_args[syscall_number];
	return ((argstag >> 3) & 0x7) - 1;
}
#endif
