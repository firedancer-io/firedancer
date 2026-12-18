#ifndef HEADER_fd_src_util_sanitize_fd_cbmc_h
#define HEADER_fd_src_util_sanitize_fd_cbmc_h

#include "../fd_util_base.h"

#ifndef CBMC

FD_PROTOTYPES_BEGIN

static inline void __CPROVER_assume( int          cond                   ) { (void)cond;                     }
static inline void __CPROVER_assert( int          cond, char const * msg ) { (void)cond; (void)msg;          }
static inline int  __CPROVER_r_ok  ( void const * ptr,  ulong        sz  ) { (void)ptr;  (void)sz; return 1; }
static inline int  __CPROVER_w_ok  ( void *       ptr,  ulong        sz  ) { (void)ptr;  (void)sz; return 1; }

FD_PROTOTYPES_END

#endif /* !defined(CBMC) */

#endif /* HEADER_fd_src_util_sanitize_fd_cbmc_h */
