/* SPDX-License-Identifier: GPL-2.0 */
/*
 * kcfi_playground/playground_api.h
 *
 * Discovery API exported to the out-of-tree attacker module so it can locate
 * the per-site function pointer and legitimate target list.
 *
 * Including this header from outside the kernel source tree requires the
 * caller to also have access to <linux/types.h>.
 */

#ifndef _KCFI_PLAYGROUND_API_H
#define _KCFI_PLAYGROUND_API_H

#include <linux/types.h>

/*
 * Canonical signature shared by every legitimate target in the playground.
 */
typedef int (*pg_op_fn_t)(int);

/*
 * A "site" is a logical indirect-call group: one shared FP, a fixed pool of
 * legitimate targets, and one or more caller functions that perform the
 * indirect call (possibly via a dispatch helper).
 *
 * Field semantics
 *   name           - short tag, e.g. "t5", "cd50", "ch1"
 *   fp_ptr         - address of the FP variable. The attacker overwrites *fp_ptr.
 *   targets        - array of legitimate targets for this site
 *   n_targets      - length of targets[]
 *   n_callers      - number of caller functions wired to this site
 *   uses_helper    - true if all callers funnel through a single dispatch
 *                    helper before performing the indirect call (ch* sites)
 *   default_target - value the FP holds at boot; used by "restore"
 */
struct pg_site {
	const char	*name;
	pg_op_fn_t	*fp_ptr;
	pg_op_fn_t	*targets;
	unsigned int	n_targets;
	unsigned int	n_callers;
	bool		uses_helper;
	pg_op_fn_t	default_target;
};

/* Return the site with the given name, or NULL. */
struct pg_site *pg_lookup_site(const char *name);

/*
 * Iterate every site. Pass NULL to start; pass the previous return value to
 * advance. Returns NULL after the last site.
 */
struct pg_site *pg_site_iter(struct pg_site *prev);

/*
 * Address of a function whose signature differs from pg_op_fn_t.
 * Used by the attacker to test type-based CFI.
 * Stored as void* because the type is intentionally distinct.
 */
extern void *pg_mismatch_sig_fn_addr;

#endif /* _KCFI_PLAYGROUND_API_H */
