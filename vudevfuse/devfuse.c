/*
 * vudevfuse: /dev/fuse - virtual fuse kernel support
 * Copyright 2022 Renzo Davoli
 *     Virtualsquare & University of Bologna
 *
 * devfuse.c: /dev/fuse I/O management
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
#include <stdlib.h>
#include <errno.h>
#include <string.h>
#include <pthread.h>

#include <vumodule.h>

#include <vudevfuse.h>
#include <fusereqq.h>
#include <eventsem.h>
#include <fusenode.h>
#include <devfuse.h>

// #define DEBUG

static struct vu_stat devfuse_stat = {
	.st_mode = S_IFCHR | 0666,
	.st_nlink = 1
};

static uint64_t newunique(struct fusemount_t *fusemount) {
	fusemount->last_unique += FUSE_REQ_ID_STEP;
	return fusemount->last_unique;
}

static size_t iov_total_len(const struct iovec *iov, int iovcnt) {
	size_t tlen = 0;
	for (int i = 0; i < iovcnt; i++)
		tlen += iov[i].iov_len;
	return tlen;
}

/* The maximum size of a FUSE_READ/FUSE_WRITE request.
 * vudevfuse offers FUSE_MAX_PAGES at FUSE_INIT, as the kernel does.
 * If the daemon accepts, it sizes its buffers for max_pages pages (its reply):
 * at least 1 and at most FUSE_MAX_MAX_PAGES (the kernel's default limit).
 * Otherwise its buffers are sized for FUSE_DEFAULT_MAX_PAGES_PER_REQ pages.
 * Writes are also limited by the max_write of the daemon's FUSE_INIT reply. */
#define FUSE_DEFAULT_MAX_PAGES_PER_REQ 32
#define FUSE_MAX_MAX_PAGES 256
#define FUSE_MIN_IO_SIZE 4096

static size_t fuse_max_pages_size(struct fusemount_t *fusemount) {
	size_t max_pages = FUSE_DEFAULT_MAX_PAGES_PER_REQ;
	if (fusemount->initdata.flags & FUSE_MAX_PAGES) {
		max_pages = fusemount->initdata.max_pages;
		if (max_pages < 1)
			max_pages = 1;
		if (max_pages > FUSE_MAX_MAX_PAGES)
			max_pages = FUSE_MAX_MAX_PAGES;
	}
	return max_pages * (size_t) sysconf(_SC_PAGESIZE);
}

size_t vu_devfuse_max_read(struct fusemount_t *fusemount) {
	size_t max_read = fuse_max_pages_size(fusemount);
	if (fusemount->max_read > 0 && fusemount->max_read < max_read)
		max_read = fusemount->max_read;
	return max_read < FUSE_MIN_IO_SIZE ? FUSE_MIN_IO_SIZE : max_read;
}

size_t vu_devfuse_max_write(struct fusemount_t *fusemount) {
	size_t max_write = fuse_max_pages_size(fusemount);
	if (fusemount->initdata.max_write < max_write)
		max_write = fusemount->initdata.max_write;
	return max_write < FUSE_MIN_IO_SIZE ? FUSE_MIN_IO_SIZE : max_write;
}

int vu_devfuse_lstat(char *pathname, struct vu_stat *buf, int flags, int sfd, void *fdprivate) {
	(void) flags;
	(void) sfd;
	(void) fdprivate;
	if (pathname[1] != 0)
		return errno = ENOENT, -1;
	printkdebug(U,"DEV LSTAT %s", pathname);
	*buf = devfuse_stat;
	return 0;
}

int vu_devfuse_open(const char *pathname, int flags, mode_t mode, void **fdprivate) {
	struct fusemount_t *fusemount = calloc(1, sizeof(struct fusemount_t));
	(void) pathname;
	(void) flags;
	(void) mode; //XXX CK??
	if (fusemount == NULL)
		return errno = ENOMEM, -1;
	fusemount->ht = NULL;
	fusemount->uid = geteuid();
	fusemount->gid = getegid();
	fusemount->fnbuf = fn_init(FUSENODE_BUFSIZE);
	pthread_mutex_init(&(fusemount->mutex), NULL);
	for (int i = 0; i < FUSE_DIRLOCKS; i++)
		pthread_mutex_init(&(fusemount->dirlock[i]), NULL);
	/* interruptible: the daemon's read(2) on /dev/fuse must never block
	 * inside the module, see vu_devfuse_read */
	fusemount->sem = intsem_open(0);
	*fdprivate = fusemount;
	printkdebug(U,"DEV OPEN -> %p sem %d", fusemount, fusemount->sem);
	return 0;
}

void fusemount_free(struct fusemount_t *fusemount) {
	int delete;
	pthread_mutex_lock(&(fusemount->mutex));
	delete = fusemount->ht == NULL && fusemount->sem < 0;
	pthread_mutex_unlock(&(fusemount->mutex));
	if (delete) {
		fn_fini(fusemount->fnbuf);
		for (int i = 0; i < FUSE_DIRLOCKS; i++)
			pthread_mutex_destroy(&(fusemount->dirlock[i]));
		pthread_mutex_destroy(&(fusemount->mutex));
		free(fusemount);
	}
}

int vu_devfuse_close(int fd, void *fdprivate) {
	(void) fd;
	struct fusemount_t *fusemount = fdprivate;
	struct fusereq *req;
	printkdebug(U,"DEV CLOSE -> %p", fusemount);
	pthread_mutex_lock(&(fusemount->mutex));
	if (fusemount->sem >= 0)
		/* intsem_close also wakes up the processes still waiting for
		 * the device to be readable (umvu slow calls of a daemon killed
		 * while reading /dev/fuse) */
		intsem_close(fusemount->sem);
	fusemount->sem = -1;
	/* the daemon has gone (closed /dev/fuse or died):
	 * wake up all the pending requests with ENOTCONN, as the kernel does.
	 * Otherwise the processes waiting for a reply hang forever. */
	while ((req = fusereq_dequeue(&fusemount->reqq)) != NULL) {
		req->error = -ENOTCONN;
		sem_V(req->sem);
	}
	while ((req = fusereq_dequeue(&fusemount->initq)) != NULL) {
		req->error = -ENOTCONN;
		sem_V(req->sem);
	}
	while ((req = fusereq_dequeue(&fusemount->replyq)) != NULL) {
		req->error = -ENOTCONN;
		sem_V(req->sem);
	}
	pthread_mutex_unlock(&(fusemount->mutex));
	fusemount_free(fusemount);
	return 0;
}

int vu_devfuse_epoll_ctl(int epfd, int op, int fd, struct epoll_event *event, void *fdprivate) {
	(void) fd;
	struct fusemount_t *fusemount = fdprivate;
	//printkdebug(U,"DEV EPOLL -> %d %d sem %d", op, event ? event->events : -1, fusemount->sem);
	int retval = epoll_ctl(epfd, op, fusemount->sem, event);
	return retval;
}

#ifdef DEBUG
static void dump(const char *title, const uint8_t *data, size_t bufsize, ssize_t len) {
	ssize_t line, i;
	/* out format:
		 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
		 01234567890123456789012345678901234567890123456789012345678901234
	 */
	char hexbuf[48];
	char charbuf[17];
	printk("%s size %zd len %zd:\n", title, bufsize, len);
	if (bufsize > 0 && len > 0) {
		for (line = 0; line < len; line += 16) {
			for (i = 0; i < 16; i++) {
				ssize_t pos = line + i;
				if (pos < len) {
					sprintf(hexbuf + (3 * i), "%02x ", data[pos]);
					charbuf[i] = data[pos] >= ' ' && data[pos] <= '~' ? data[pos] : '.';
				} else {
					sprintf(hexbuf + (3 * i), "   ");
					charbuf[i] = ' ';
				}
			}
			charbuf[i] = 0;
			printk("  %s %s\n", hexbuf, charbuf);
		}
	}
}
#endif

static ssize_t vu_devfuse_read_init(int fd, void *buf, size_t count, void *fdprivate) {
	(void) fd;
	struct fusemount_t *fusemount = fdprivate;
	if (intsem_P(fusemount->sem) < 0)
		return -1;
	pthread_mutex_lock(&(fusemount->mutex));
	struct {
		struct fuse_in_header reqh;
		struct fuse_init_in init;
	} init = {
		.reqh.len = sizeof(init),
		.reqh.opcode = FUSE_INIT,
		.reqh.unique = newunique(fusemount),
		.reqh.nodeid = FUSE_ROOT_ID,
		.reqh.uid = fusemount->uid,
		.reqh.gid = fusemount->gid,
		.reqh.pid = vu_mod_gettid(),
		.init.major = FUSE_KERNEL_VERSION,
		.init.minor = FUSE_KERNEL_MINOR_VERSION,
		.init.flags = FUSE_MAX_PAGES,
	};
	pthread_mutex_unlock(&(fusemount->mutex));
	if (count < sizeof(init))
		return errno = EINVAL, -1;
#ifdef DEBUG
	dump("vu_devfuse_read init", buf, count, sizeof(init));
#endif
	memcpy(buf, &init, sizeof(init));
	printkdebug(U, "DEV READ INIT maj %d min %d flags %x",
			init.init.major, init.init.minor, init.init.flags);
	return sizeof(init);
}

static ssize_t vu_devfuse_write_init(int fd, const void *buf, size_t count, void *fdprivate) {
	(void) fd;
	struct fusemount_t *fusemount = fdprivate;
	const struct fuse_out_header *outh = buf;
	size_t init_out_len = count - sizeof(*outh);
	// printk("vu_devfuse_write_init init_out_len %d %d\n", init_out_len, outh->error);
	if (init_out_len < 8)
		return errno = EINVAL, -1;
	if (init_out_len > sizeof(fusemount->initdata))
		init_out_len = sizeof(fusemount->initdata);
#ifdef DEBUG
	dump("vu_devfuse_write init", buf, count, count);
#endif
	pthread_mutex_lock(&(fusemount->mutex));
	memcpy(&fusemount->initdata, outh+1, init_out_len);
	printkdebug(U, "DEV WRITE INIT maj %d min %d flags %x max_write %u max_pages %u",
			fusemount->initdata.major,
			fusemount->initdata.minor,
			fusemount->initdata.flags,
			fusemount->initdata.max_write,
			fusemount->initdata.max_pages);
	/* the requests waiting for FUSE_INIT can be sent to the daemon */
	if (fusemount->initdata.major > 0) {
		struct fusereq *req;
		while ((req = fusereq_dequeue(&fusemount->initq)) != NULL) {
			fusereq_enqueue(req, &fusemount->reqq);
			intsem_V(fusemount->sem);
		}
	}
	pthread_mutex_unlock(&(fusemount->mutex));
	return count;
}

ssize_t vu_devfuse_read(int fd, void *buf, size_t count, void *fdprivate) {
	(void) fd;
	struct fusemount_t *fusemount = fdprivate;
	printkdebug(U,"DEV READ %p -> %d", fusemount, count);
	if (fusemount->initdata.major == 0)
		return vu_devfuse_read_init(fd, buf, count, fdprivate);
	if (count < sizeof(struct fuse_in_header))
		return errno = EINVAL, -1;
	/* umvu waits for the device to become readable (slow call: epoll on
	 * fusemount->sem) and only then calls vu_devfuse_read.
	 * All the daemon's threads are woken up by a single request, only one
	 * gets it. If the others blocked here, they could not be interrupted,
	 * not even by SIGKILL: the daemon would never exit and its /dev/fuse
	 * never be closed. The others get EINTR: libfuse restarts the read. */
	struct fusereq *req;
	for (;;) {
		if (intsem_P(fusemount->sem) < 0)
			return -1;

		// printk("sem ok\n");
		pthread_mutex_lock(&(fusemount->mutex));
		req = fusereq_dequeue(&fusemount->reqq);
		// printk("read req %p\n", req);
		if (req == NULL) { // umount-> EOF on dev
			// the fuse library uses several threads (workers)
			// ENODEV must be returned to *all* the pending read reqs
			intsem_V(fusemount->sem);
			pthread_mutex_unlock(&(fusemount->mutex));
			return errno = ENODEV, -1;
		}
		/* The request must fit in the daemon's buffer: the return value
		 * is the number of bytes umvu copies back to the daemon's memory.
		 * Like the kernel: fail the request with EIO and serve the next one. */
		if (req->reqh.len <= count)
			break;
		printkdebug(U,"DEV READ request len %u > buffer %zu: EIO",
				req->reqh.len, count);
		req->error = -EIO;
		sem_V(req->sem);
		pthread_mutex_unlock(&(fusemount->mutex));
	}
	struct fuse_in_header *h = buf;
	*h = req->reqh;
	uint8_t *data = (void *) (h + 1);
	size_t datalen = h->len - sizeof(*h);
	for (int i = 0; i < req->reqcnt && datalen > 0; i++) {
		size_t len = req->reqiov[i].iov_len;
		if (datalen < len) len = datalen;
		memcpy(data, req->reqiov[i].iov_base, len);
		data += len;
		datalen -= len;
	}
	if (req->replycnt == FUSE_NOREPLY)
		sem_V(req->sem);
	else
		fusereq_enqueue(req, &fusemount->replyq);
	pthread_mutex_unlock(&(fusemount->mutex));
#ifdef DEBUG
	dump("vu_devfuse_read", buf, count, h->len);
#endif
	return h->len;
}

ssize_t vu_devfuse_write(int fd, const void *buf, size_t count, void *fdprivate) {
	(void) fd;
	struct fusemount_t *fusemount = fdprivate;
	printkdebug(U,"DEV WRITE %p -> %d", fusemount, count);
	if (fusemount->initdata.major == 0)
		return vu_devfuse_write_init(fd, buf, count, fdprivate);
	const struct fuse_out_header *h = buf;

	if (count < sizeof(*h) || h->len != count)
		return errno = EINVAL, -1;
#ifdef DEBUG
	dump("vu_devfuse_write", buf, count, count);
#endif
	if (h->unique == 0) // notification: unsupported, ignore it
		return count;
	pthread_mutex_lock(&(fusemount->mutex));
	struct fusereq *req = fusereq_outqueue(h->unique & ~FUSE_INT_REQ_BIT, &fusemount->replyq);
	// printk("write req %p\n", req);
	if (req == NULL) { // no pending request with this id: as the kernel does
		pthread_mutex_unlock(&(fusemount->mutex));
		return errno = ENOENT, -1;
	}
	req->error = h->error;
	req->replydatalen = 0;
	if (h->error >= 0) {
		uint8_t *data = (void *) (h + 1);
		size_t datalen = count - sizeof(*h);
		for (int i = 0; i < req->replycnt && datalen > 0; i++) {
			size_t len = req->replyiov[i].iov_len;
			if (datalen < len) len = datalen;
			memcpy(req->replyiov[i].iov_base, data, len);
			req->replydatalen += len;
			data += len;
			datalen -= len;
		}
	}
	sem_V(req->sem);
	pthread_mutex_unlock(&(fusemount->mutex));
	return count;
}

int32_t vu_devfuse_conversation(struct fusemount_t *fusemount,
		uint32_t opcode, uint64_t nodeid,
		struct iovec *reqiov, int reqcnt,
		struct iovec *replyiov, int replycnt,
		size_t *return_len) {
	struct fusereq req = {
		.sem = sem_open(0),
		.reqh.len = sizeof(struct fuse_in_header) + iov_total_len(reqiov, reqcnt),
		.reqh.opcode = opcode,
		.reqh.nodeid = nodeid,
		.reqh.uid = fusemount->uid,
		.reqh.gid = fusemount->gid,
		.reqh.pid = vu_mod_gettid(),
		.reqiov = reqiov,
		.reqcnt = reqcnt,
		.replyiov = replyiov,
		.replycnt = replycnt
	};
	//printk("c0\n");
	if (req.sem < 0)
		return -ENOMEM;
	pthread_mutex_lock(&(fusemount->mutex));
	if (fusemount->sem < 0) { // the daemon has closed /dev/fuse
		pthread_mutex_unlock(&(fusemount->mutex));
		sem_close(req.sem);
		return -ENOTCONN;
	}
	// unique ids must be generated in mutual exclusion
	req.reqh.unique = newunique(fusemount);
	if (fusemount->initdata.major == 0)
		/* the daemon has not replied to FUSE_INIT yet: as the kernel does,
		 * the request waits (vu_devfuse_write_init sends it) */
		fusereq_enqueue(&req, &fusemount->initq);
	else {
		fusereq_enqueue(&req, &fusemount->reqq);
		intsem_V(fusemount->sem);
	}
	pthread_mutex_unlock(&(fusemount->mutex));
	//printk("c1\n");
	sem_P(req.sem);
	sem_close(req.sem);
	//printk("c2\n");
	if (return_len != NULL)
		*return_len = req.replydatalen;
	return req.error;
}
