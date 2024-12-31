#ifndef VU_UIDGID_H
#define VU_UIDGID_H


#include <sys/types.h>

void vu_uidgid_getresuid(uid_t *ruid, uid_t *euid, uid_t *suid);
void vu_uidgid_setresuid(const uid_t ruid, const uid_t euid, const uid_t suid);
void vu_uidgid_getresgid(gid_t *rgid, gid_t *egid, gid_t *sgid);
void vu_uidgid_setresgid(const gid_t rgid, const gid_t egid, const gid_t sgid);
int vu_uidgid_getgroups(int size, gid_t list[]);
int vu_uidgid_setgroups(int size, gid_t list[]);

#endif
