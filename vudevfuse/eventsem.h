#ifndef _EVENT_SEM_H
#define _EVENT_SEM_H
#include <unistd.h>
#include <stdint.h>
#include <errno.h>
#include <sys/eventfd.h>

/* eventfd based semaphores.
 * sem_*: P blocks until the semaphore is positive.
 * intsem_*: interruptible semaphores, P never blocks. */

static inline int sem_open(int init) {
	return eventfd(init, EFD_SEMAPHORE | EFD_CLOEXEC);
}

static inline size_t sem_P(int fd) {
	uint64_t dummy;
	return read(fd, &dummy, sizeof(dummy));
}

static inline size_t sem_V(int fd) {
	static const uint64_t one = 1LL;
	return write(fd, &one, sizeof(one));
}

static inline int sem_close(int fd) {
	return close(fd);
}

/* Interruptible semaphores: for a resource that is waited for elsewhere
 * (e.g. by epoll/poll, as umvu does for slow system calls).
 * intsem_P never blocks: if the semaphore is zero it fails with EINTR,
 * so the system call can be restarted.
 * intsem_close wakes up the processes waiting for the semaphore (on
 * epoll/poll) before closing it. */
static inline int intsem_open(int init) {
	return eventfd(init, EFD_SEMAPHORE | EFD_CLOEXEC | EFD_NONBLOCK);
}

static inline int intsem_P(int fd) {
	uint64_t dummy;
	if (read(fd, &dummy, sizeof(dummy)) < 0)
		return errno = EINTR, -1;
	return 0;
}

static inline size_t intsem_V(int fd) {
	return sem_V(fd);
}

static inline int intsem_close(int fd) {
	intsem_V(fd);
	return close(fd);
}

#endif
