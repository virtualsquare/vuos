#ifndef VU_INITFINI_H
#define VU_INITFINI_H

/* hypervisor constructors/destructors.
	 vu_init calls all the upcalls registered by vu_constructor_register.
	 vu_fini calls all the upcalls registered by vu_destructor_register,
	 in reverse order of registration (as atexit).

	 umvu_main calls vu_init just before starting the tracer and vu_fini
	 as soon as the tracer terminates.

Warning: these functions are *NOT* thread safe. They have been designed
for __attribute__((constructor)) functions (so the call happens before
going multi-threading)

 */

/* sequencing: the constructors of umvu core services can set their priority:
	   __attribute__((constructor(INITFINI_PRIO_EARLY)))
	 constructors with a priority run first (lower values first),
	 those with no priority (i.e. 65535) run last, in link order
	 (the alphabetical order of the source files).
	 Destructors run in reverse order: a service initialized early,
	 used by the other services, is terminated last.
	 (priorities 0-100 are reserved for the implementation) */
#define INITFINI_PRIO_EARLY 1000

typedef void (*voidfun_t)(void);

/* register a constructor/destructor */
void vu_constructor_register(voidfun_t upcall);
void vu_destructor_register(voidfun_t upcall);

/* this functions are for main: start all the constructors (init),
	 and run all the destructors (fini) */
void vu_init(void);
void vu_fini(void);

#endif
