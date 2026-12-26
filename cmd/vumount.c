/*
 *   VUOS: view OS project
 *   Copyright (C) 2019  Renzo Davoli <renzo@cs.unibo.it>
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

#include<stdio.h>
#include<stdlib.h>
#include<unistd.h>
#include<string.h>
#include<getopt.h>
#include<sys/mount.h>
#include<errno.h>
#include<sys/wait.h>
#include<limits.h>
#include<stropt.h>
#include<vulib.h>

#define DEFAULT_FILESYSTEMTYPE ""
#define DEFAULT_MOUNTFLAGS (MS_SILENT)
static char default_options[] = "defaults";

struct mountopts_t {
	char *opt;
	unsigned long mountflags_on;
	unsigned long mountflags_off;
};

struct mountopts_t mountopts[] = {
	{"defaults", 0, 0},
	{"user", MS_NOSUID | MS_NODEV | MS_NOEXEC, 0},
	{"group", MS_NOSUID | MS_NODEV, 0},
	{"ro", MS_RDONLY, 0},
	{"rw", 0, MS_RDONLY},
	{"suid", 0, MS_NOSUID},
	{"nosuid", MS_NOSUID, 0},
	{"dev", 0, MS_NODEV},
	{"nodev", MS_NODEV, 0},
	{"exec", 0, MS_NOEXEC},
	{"noexec", MS_NOEXEC, 0},
	{"async", 0, MS_SYNCHRONOUS},
	{"sync", MS_SYNCHRONOUS, 0},
	{"remount", MS_REMOUNT, 0},
	{"mand", MS_MANDLOCK, 0},
	{"nomand", 0, MS_MANDLOCK},
	{"dirsync", MS_DIRSYNC, 0},
	{"atime", 0, MS_NOATIME},
	{"noatime", MS_NOATIME, 0},
	{"diratime", 0, MS_NODIRATIME},
	{"nodiratime", MS_NODIRATIME, 0},
	{"bind", MS_BIND, 0},
	{"move", MS_MOVE, 0},
	{"rbind", MS_BIND | MS_REC, 0},
	{"silent", MS_SILENT, 0},
	{"loud", 0, MS_SILENT},
	{"acl", MS_POSIXACL, 0},
	{"realtime", MS_RELATIME, 0},
	{"norealtime", 0, MS_RELATIME},
	{"iversion", MS_I_VERSION, 0},
	{"noiversion", 0, MS_I_VERSION},
	{"strictatime", MS_STRICTATIME, 0},
	{"nostrictatime", 0, MS_STRICTATIME},
	{"lazytime", MS_LAZYTIME, 0},
	{"nolazytime", 0, MS_LAZYTIME},
};

#define NMO (int)(sizeof(mountopts) / sizeof(*mountopts))

int opt2flag(const char *mountopt, unsigned long *mountflags) {
	int i;
	for (i = 0; i < NMO; i++) {
		if (strcmp(mountopt, mountopts[i].opt) == 0) {
			*mountflags &= ~mountopts[i].mountflags_off;
			*mountflags |= mountopts[i].mountflags_on;
			return 1;
		}
	}
	return 0;
}

void usage(char *argv0)
{
	char *name=basename(argv0);
	fprintf(stderr,
			"Usage:\n"
			" %s [options] <source> <directory>\n\n"
			"Mount a filesystem.\n\n"
			"Options:\n"
			" -o, --options <list>    comma-separated list of mount options\n"
			" -t, --types <list>      limit the set of filesystem types\n"
			" -r, --read-only         mount the filesystem read-only (same as -o ro)\n"
			" -w, --rw, --read-write  mount the filesystem read-write (default)\n"
			" -B, --bind              mount a subtree somewhere else (same as -o bind)\n"
			" -M, --move              move a subtree to some other place\n"
			" -R, --rbind             mount a subtree and all submounts somewhere else\n"
			" -h, --help              display this help\n"
			"\n",
			name);

	exit(1);
}

char *parse_options(char *options, unsigned long *mountflags) {
	int tagc = stropt(options, NULL, NULL, 0);
	if(tagc > 0) {
		char *tags[tagc];
		char *args[tagc];
		stropt(options, tags, args, options);
		for (int i=0; i < tagc; i++) {
			if (args[i] == NULL && tags[i] != NULL &&
					opt2flag(tags[i], mountflags) > 0)
				tags[i] = STROPTX_DELETED_TAG;
		}
		return stropt2str(tags, args, ',', '=');
	} else
		return options;
}


/* umvu chooses the module whose name is a prefix of the file system type
	 (e.g. vudev for vudevpartx, fuse for fuse.fuse2fs).
	 Which module should be loaded? It returns 1 and the name of the module in modname,
	 0 if there is no hint (the module is loaded, or no module matches),
	 -1 if vumount is not running in VUOS */
static int mount_hint(const char *filesystemtype, char *modname, size_t size) {
	long bufsize = vu_lsmod(NULL, 0);
	char *saveptr;
	char *line;
	if (bufsize < 0)
		return -1;
	char buf[bufsize];
	if (vu_lsmod(buf, bufsize) < 0)
		return -1;
	buf[bufsize - 1] = 0;
	/* vu_lsmod: a line "name: description" for each loaded module */
	for (line = strtok_r(buf, "\n", &saveptr); line != NULL;
			line = strtok_r(NULL, "\n", &saveptr)) {
		char *colon = strchr(line, ':');
		if (colon)
			*colon = 0;
		if (*line && strncmp(filesystemtype, line, strlen(line)) == 0)
			return 0;
	}
	/* the module is the shortest prefix of the type which exists:
		 the names of the file system types begin by the name of their module */
	for (size_t n = 1; n <= strlen(filesystemtype) && n < size; n++) {
		snprintf(modname, n + 1, "%s", filesystemtype);
		if (strchr(modname, '/') != NULL)
			break;
		if (vu_module_exists(modname) == 0)
			return 1;
	}
	return 0;
}

/* print the error of a failed mount and a hint, if any */
static void mount_error(const char *progname, const char *filesystemtype, int err) {
	char modname[NAME_MAX + 1];
	switch (mount_hint(filesystemtype, modname, sizeof(modname))) {
		case -1:
			fprintf(stderr, "%s: %s (not running in VUOS)\n", progname, strerror(err));
			return;
		case 1:
			fprintf(stderr, "%s: file system type %s: module %s is not loaded (vu_insmod %s)\n",
					progname, filesystemtype, modname, modname);
			return;
	}
	if (err == ENODEV && *filesystemtype)
		fprintf(stderr, "%s: unknown file system type %s\n", progname, filesystemtype);
	else
		fprintf(stderr, "%s: %s\n", progname, strerror(err));
}

/* file system type module.program: the service of the module is provided by
	 a program which mounts by itself, e.g. -t fuse.fuse2fs: the FUSE daemon
	 fuse2fs mounts using the virtual /dev/fuse of the module fuse.
	 vumount runs: program source target [-o options] */
static int mount_program(const char *progname, const char *filesystemtype,
		const char *program, const char *source, const char *target, char *options) {
	char modname[NAME_MAX + 1];
	pid_t pid;
	int status;
	if (*program == 0 || strchr(program, '/') != NULL) {
		fprintf(stderr, "%s: invalid program name in file system type %s\n", progname, filesystemtype);
		return 1;
	}
	/* not in VUOS or the module is not loaded: the program would fail */
	if (mount_hint(filesystemtype, modname, sizeof(modname)) != 0) {
		mount_error(progname, filesystemtype, ENOSYS);
		return 1;
	}
	if ((pid = fork()) < 0) {
		perror(progname);
		return 1;
	}
	if (pid == 0) {
		char *argv[] = {(char *) program, (char *) source, (char *) target, "-o", options, NULL};
		if (options == NULL)
			argv[3] = NULL;
		execvp(program, argv);
		fprintf(stderr, "%s: %s: %s\n", progname, program,
				errno == ENOENT ? "command not found" : strerror(errno));
		_exit(1);
	}
	if (waitpid(pid, &status, 0) < 0) {
		perror(progname);
		return 1;
	}
	return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : 1;
}

int main(int argc, char *argv[])
{
	char *progname = basename(argv[0]);
	char *source = NULL;
	char *target = NULL;
	char *filesystemtype = DEFAULT_FILESYSTEMTYPE;
	char *options = default_options;
	unsigned long mountflags = DEFAULT_MOUNTFLAGS;
	char *useroptions = NULL;
	char *rwopt = NULL;
	char *program;

	int c;
	static char *short_options = "ht:o:rwBMR";
	static struct option long_options[] = {
		{"types", required_argument, 0, 't'},
		{"options", required_argument, 0, 'o'},
		{"read-only", no_argument, 0, 'r'},
		{"read-write", no_argument, 0, 'w'},
		{"rw", no_argument, 0, 'w'},
		{"bind", no_argument, 0, 'B'},
		{"move", no_argument, 0, 'M'},
		{"rbind", no_argument, 0, 'R'},
		{"help", no_argument, 0, 'h'},
		{0, 0, 0, 0}
	};

	while (1) {
		int option_index = 0;
		c = getopt_long(argc, argv, short_options,
				long_options, &option_index);
		if (c == -1)
			break;
		switch (c) {
			case 't':
				filesystemtype = optarg;
				break;
			case 'o':
				options = useroptions = optarg;
				break;
			case 'r':
				opt2flag("ro", &mountflags);
				rwopt = "ro";
				break;
			case 'w':
				opt2flag("rw", &mountflags);
				rwopt = "rw";
				break;
			case 'B':
				opt2flag("bind", &mountflags);
				break;
			case 'M':
				opt2flag("move", &mountflags);
				break;
			case 'R':
				opt2flag("rbind", &mountflags);
				break;
			case 'h':
			default:
				usage(progname);
				break;
		}
	}
	if ((optind + 2) != argc)
		usage(progname); // this implies exit

	source = argv[optind];
	target = argv[optind + 1];

	if ((program = strchr(filesystemtype, '.')) != NULL) {
		/* the options for the program: those of -o, plus ro/rw for -r/-w */
		char *programopts = useroptions;
		if (rwopt != NULL && asprintf(&programopts, "%s%s%s", useroptions ? useroptions : "",
					useroptions ? "," : "", rwopt) < 0)
			programopts = useroptions;
		return mount_program(progname, filesystemtype, program + 1, source, target, programopts);
	}

	options = parse_options(options, &mountflags);

	if (mount(source, target, filesystemtype, mountflags, options) < 0) {
		mount_error(progname, filesystemtype, errno);
		return 1;
	}
	return 0;
}
