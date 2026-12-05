// SPDX-License-Identifier: GPL-2.0
/*
 * kcfi_playground/playground_main.c
 *
 * A built-in indirect-call playground for evaluating kernel CFI policies.
 * Defines a fixed matrix of sites varying in (a) target-set size and
 * (b) caller-set size & shape (direct vs. dispatch-helper).
 *
 * The indirect-call sites under evaluation are the (*fp)(x) calls inside the
 * caller functions. Every other dispatch path in this file uses direct calls
 * so the test driver does not introduce additional indirect calls into the
 * static analyzer's input.
 */

#define pr_fmt(fmt) "kcfi_playground: " fmt

#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/debugfs.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include <linux/printk.h>
#include <linux/compiler.h>
#include <linux/types.h>
#include <linux/errno.h>
#include <linux/slab.h>
#include <linux/seq_file.h>
#include <linux/fs.h>

#include "playground_api.h"

/* ------------------------------------------------------------------------- */
/* Repetition helpers.                                                        */
/* APPLY_N(M) expands M(0) M(1) ... M(N-1).                                   */
/* ------------------------------------------------------------------------- */

#define APPLY_1(M) M(0)

#define APPLY_5(M) \
	M(0) M(1) M(2) M(3) M(4)

#define APPLY_50(M) \
	M(0)  M(1)  M(2)  M(3)  M(4)  M(5)  M(6)  M(7)  M(8)  M(9)  \
	M(10) M(11) M(12) M(13) M(14) M(15) M(16) M(17) M(18) M(19) \
	M(20) M(21) M(22) M(23) M(24) M(25) M(26) M(27) M(28) M(29) \
	M(30) M(31) M(32) M(33) M(34) M(35) M(36) M(37) M(38) M(39) \
	M(40) M(41) M(42) M(43) M(44) M(45) M(46) M(47) M(48) M(49)

/* -------------------------------------------------------------------------- */
/* Targets.                                                                   */
/*                                                                            */
/* T-family target pools are *disjoint* across sizes so a "different-site"    */
/* attack on a T-site, e.g. redirecting a T5 caller to a T50 target, has a    */
/* clean off-list target with the same signature.                             */
/* C-family target pool is shared; only the first N entries are "legitimate"  */
/* for site cdN / chN.                                                        */
/* -------------------------------------------------------------------------- */

/* Each target encodes a small distinguishing tag in its return so a trace
 * collector / printk can verify which target actually ran. */

#define DEF_T1_TARGET(i)  noinline int pg_t1_target_##i (int x) { return x + 0x10000 + (i); }
#define DEF_T5_TARGET(i)  noinline int pg_t5_target_##i (int x) { return x + 0x20000 + (i); }
#define DEF_T50_TARGET(i) noinline int pg_t50_target_##i(int x) { return x + 0x30000 + (i); }
#define DEF_C_TARGET(i)   noinline int pg_c_target_##i  (int x) { return x + 0x40000 + (i); }

APPLY_1 (DEF_T1_TARGET)
APPLY_5 (DEF_T5_TARGET)
APPLY_50(DEF_T50_TARGET)
APPLY_50(DEF_C_TARGET)

/* Address-taken arrays per site. The static analyzer treats these as the
 * universe of legitimate targets for each site. */

#define LIST_T1_TARGET(i)  [i] = pg_t1_target_##i,
#define LIST_T5_TARGET(i)  [i] = pg_t5_target_##i,
#define LIST_T50_TARGET(i) [i] = pg_t50_target_##i,
#define LIST_C_TARGET(i)   [i] = pg_c_target_##i,

static pg_op_fn_t pg_t1_targets[1]   = { APPLY_1 (LIST_T1_TARGET) };
static pg_op_fn_t pg_t5_targets[5]   = { APPLY_5 (LIST_T5_TARGET) };
static pg_op_fn_t pg_t50_targets[50] = { APPLY_50(LIST_T50_TARGET) };
static pg_op_fn_t pg_c_targets[50]   = { APPLY_50(LIST_C_TARGET) };

/* A function with a deliberately-different signature, used only for the
 * type-mismatch attack. Its address must not appear in any pg_*_targets
 * array. */
noinline long pg_mismatch_sig_fn(long a, long b, long c)
{
	return a ^ b ^ c;
}
void *pg_mismatch_sig_fn_addr = (void *)pg_mismatch_sig_fn;
EXPORT_SYMBOL_GPL(pg_mismatch_sig_fn_addr);

/* -------------------------------------------------------------------------- */
/* Per-site function pointers (the variables an attacker overwrites).         */
/*                                                                            */
/* Declared without const so the compiler does not assume immutability and    */
/* constant-fold the FP load. READ_ONCE() at every load reinforces this.      */
/* -------------------------------------------------------------------------- */

static pg_op_fn_t pg_t1_fp   = pg_t1_target_0;
static pg_op_fn_t pg_t5_fp   = pg_t5_target_0;
static pg_op_fn_t pg_t50_fp  = pg_t50_target_0;
static pg_op_fn_t pg_cd1_fp  = pg_c_target_0;
static pg_op_fn_t pg_cd5_fp  = pg_c_target_0;
static pg_op_fn_t pg_cd50_fp = pg_c_target_0;
static pg_op_fn_t pg_ch1_fp  = pg_c_target_0;
static pg_op_fn_t pg_ch5_fp  = pg_c_target_0;
static pg_op_fn_t pg_ch50_fp = pg_c_target_0;

/* -------------------------------------------------------------------------- */
/* Caller functions.                                                          */
/*                                                                            */
/* Each caller_i is noinline and performs exactly one indirect call. This is  */
/* the unit under test.                                                       */
/* -------------------------------------------------------------------------- */

/* T-family: one caller per site. Userspace varies the target by `select`. */
noinline int pg_t1_caller_0 (int x) { return READ_ONCE(pg_t1_fp )(x); }
noinline int pg_t5_caller_0 (int x) { return READ_ONCE(pg_t5_fp )(x); }
noinline int pg_t50_caller_0(int x) { return READ_ONCE(pg_t50_fp)(x); }

/* C-direct family: multiple callers share the same global FP. Each caller
 * calls the FP directly. */
#define DEF_CD1_CALLER(i)  noinline int pg_cd1_caller_##i (int x) { return READ_ONCE(pg_cd1_fp )(x); }
#define DEF_CD5_CALLER(i)  noinline int pg_cd5_caller_##i (int x) { return READ_ONCE(pg_cd5_fp )(x); }
#define DEF_CD50_CALLER(i) noinline int pg_cd50_caller_##i(int x) { return READ_ONCE(pg_cd50_fp)(x); }
APPLY_1 (DEF_CD1_CALLER)
APPLY_5 (DEF_CD5_CALLER)
APPLY_50(DEF_CD50_CALLER)

/* C-helper family: every caller funnels through a single dispatch helper
 * which performs the indirect call. The helper is the *single* apparent
 * caller from the indirect call site's perspective: this is what collapses
 * "one-level-up" context-sensitive CFI. */
static noinline int pg_ch1_helper (int x) { return READ_ONCE(pg_ch1_fp )(x); }
static noinline int pg_ch5_helper (int x) { return READ_ONCE(pg_ch5_fp )(x); }
static noinline int pg_ch50_helper(int x) { return READ_ONCE(pg_ch50_fp)(x); }

#define DEF_CH1_CALLER(i)  noinline int pg_ch1_caller_##i (int x) { return pg_ch1_helper (x); }
#define DEF_CH5_CALLER(i)  noinline int pg_ch5_caller_##i (int x) { return pg_ch5_helper (x); }
#define DEF_CH50_CALLER(i) noinline int pg_ch50_caller_##i(int x) { return pg_ch50_helper(x); }
APPLY_1 (DEF_CH1_CALLER)
APPLY_5 (DEF_CH5_CALLER)
APPLY_50(DEF_CH50_CALLER)

/* -------------------------------------------------------------------------- */
/* Test-driver dispatch (direct calls only).                                  */
/*                                                                            */
/* Userspace identifies a (site, caller_idx) pair via debugfs; the dispatcher */
/* uses a switch to direct-call the corresponding caller. No indirect calls   */
/* are introduced here.                                                       */
/* -------------------------------------------------------------------------- */

#define CASE_T_CALLER(name) \
	case 0: return pg_##name##_caller_0(arg);

#define CASE_C_CALLER(site, i) \
	case i: return pg_##site##_caller_##i(arg);

#define DISPATCH_T_SITE(name) \
static int pg_dispatch_##name(unsigned int caller, int arg) \
{ \
	switch (caller) { CASE_T_CALLER(name) default: return -EINVAL; } \
}

DISPATCH_T_SITE(t1)
DISPATCH_T_SITE(t5)
DISPATCH_T_SITE(t50)

#define DISPATCH_CD1_CASE(i)  CASE_C_CALLER(cd1,  i)
#define DISPATCH_CD5_CASE(i)  CASE_C_CALLER(cd5,  i)
#define DISPATCH_CD50_CASE(i) CASE_C_CALLER(cd50, i)
#define DISPATCH_CH1_CASE(i)  CASE_C_CALLER(ch1,  i)
#define DISPATCH_CH5_CASE(i)  CASE_C_CALLER(ch5,  i)
#define DISPATCH_CH50_CASE(i) CASE_C_CALLER(ch50, i)

static int pg_dispatch_cd1 (unsigned int c, int arg) { switch (c) { APPLY_1 (DISPATCH_CD1_CASE)  default: return -EINVAL; } }
static int pg_dispatch_cd5 (unsigned int c, int arg) { switch (c) { APPLY_5 (DISPATCH_CD5_CASE)  default: return -EINVAL; } }
static int pg_dispatch_cd50(unsigned int c, int arg) { switch (c) { APPLY_50(DISPATCH_CD50_CASE) default: return -EINVAL; } }
static int pg_dispatch_ch1 (unsigned int c, int arg) { switch (c) { APPLY_1 (DISPATCH_CH1_CASE)  default: return -EINVAL; } }
static int pg_dispatch_ch5 (unsigned int c, int arg) { switch (c) { APPLY_5 (DISPATCH_CH5_CASE)  default: return -EINVAL; } }
static int pg_dispatch_ch50(unsigned int c, int arg) { switch (c) { APPLY_50(DISPATCH_CH50_CASE) default: return -EINVAL; } }

/* -------------------------------------------------------------------------- */
/* Site table.                                                                */
/* -------------------------------------------------------------------------- */

struct pg_site_priv {
	struct pg_site	pub;
	int (*dispatch)(unsigned int caller, int arg);
};

/* default_target is filled in at init (pg_fixup_sites) from *fp_ptr (which
 * is set at module compile time to the canonical default), so we avoid
 * non-const initializer elements like _targets[0] here. */
#define SITE(_name, _fp, _targets, _ncallers, _helper) \
	{ \
		.pub = { \
			.name		= #_name, \
			.fp_ptr		= &_fp, \
			.targets	= _targets, \
			.n_targets	= ARRAY_SIZE(_targets), \
			.n_callers	= _ncallers, \
			.uses_helper	= _helper, \
		}, \
		.dispatch = pg_dispatch_##_name, \
	}

// By default we have something like:
// $ cat /sys/kernel/debug/kcfi_playground/sites
// name    n_targets       n_callers       helper  fp_ptr                  default_target
// t1      1               1               no      ffffffff832bf1c0        pg_t1_target_0
// t5      5               1               no      ffffffff832bf1c8        pg_t5_target_0
// t50     50              1               no      ffffffff832bf1d0        pg_t50_target_0
// cd1     1               1               no      ffffffff832bf1d8        pg_c_target_0
// cd5     5               5               no      ffffffff832bf1e0        pg_c_target_0
// cd50    50              50              no      ffffffff832bf1e8        pg_c_target_0
// ch1     1               1               yes     ffffffff832bf3e8        pg_c_target_0
// ch5     5               5               yes     ffffffff832bf3f0        pg_c_target_0
// ch50    50              50              yes     ffffffff832bf3f8        pg_c_target_0

static struct pg_site_priv pg_sites[] = {
	SITE(t1,   pg_t1_fp,   pg_t1_targets,  1,  false),
	SITE(t5,   pg_t5_fp,   pg_t5_targets,  1,  false),
	SITE(t50,  pg_t50_fp,  pg_t50_targets, 1,  false),
	SITE(cd1,  pg_cd1_fp,  pg_c_targets,   1,  false),
	SITE(cd5,  pg_cd5_fp,  pg_c_targets,   5,  false),
	SITE(cd50, pg_cd50_fp, pg_c_targets,   50, false),
	SITE(ch1,  pg_ch1_fp,  pg_c_targets,   1,  true),
	SITE(ch5,  pg_ch5_fp,  pg_c_targets,   5,  true),
	SITE(ch50, pg_ch50_fp, pg_c_targets,   50, true),
};

/*
 * Two runtime fixups, both run once at init:
 *  - For C-family sites the .targets array is the shared pg_c_targets[50]
 *    pool; only the first n_callers entries are "legitimate" for that site
 *    (one per caller, so context-sensitive policy can be tested), so
 *    override n_targets.
 *  - default_target captures whatever the FP variable was initialized to in
 *    its source-level definition. (We can't initialize it at compile time
 *    because _targets[0] is not a constant expression.)
 */
static void __init pg_fixup_sites(void)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(pg_sites); i++) {
		struct pg_site *s = &pg_sites[i].pub;

		if (s->targets == pg_c_targets)
			s->n_targets = s->n_callers;
		s->default_target = *s->fp_ptr;
	}
}

struct pg_site *pg_lookup_site(const char *name)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(pg_sites); i++)
		if (!strcmp(pg_sites[i].pub.name, name))
			return &pg_sites[i].pub;
	return NULL;
}
EXPORT_SYMBOL_GPL(pg_lookup_site);

struct pg_site *pg_site_iter(struct pg_site *prev)
{
	struct pg_site_priv *p;

	if (!prev)
		return &pg_sites[0].pub;

	p = container_of(prev, struct pg_site_priv, pub);
	if (p + 1 >= pg_sites + ARRAY_SIZE(pg_sites))
		return NULL;
	return &(p + 1)->pub;
}
EXPORT_SYMBOL_GPL(pg_site_iter);

/* -------------------------------------------------------------------------- */
/* debugfs interface for userspace.                                           */
/*                                                                            */
/* Assign the function pointer with a different target in the target list:    */
/*   echo "select <site> <target_idx>"           > .../cmd                    */
/*                                                                            */
/* Trigger the indirect call:                                                 */
/*   echo "call   <site> <caller_idx> <int_arg>" > .../cmd                    */
/*                                                                            */
/* Result of the most recent call is printk'd at KERN_INFO and saved in the   */
/* `last_result` debugfs file.                                                */
/* -------------------------------------------------------------------------- */

static struct dentry *pg_debugfs_dir;
static int pg_last_result;

static int pg_do_select(struct pg_site *s, unsigned int idx)
{
	if (idx >= s->n_targets)
		return -ERANGE;
	// This assignment should let static analyzers learn the legitimate
	// target set, e.g., pg_t5_fp can be assigned to one of pg_t5_targets,
	// which is pg_t5_target_{0,1,2,3,4}.
	//
	// For cd5 and ch5, e.g., there are 5 callers and 5 targets and all
	// 5x5 combinations are legitimate in the current implementation.
	// We may want to make only diagonal combinations legitimate, e.g.,
	// if caller is _3, the target can only be _3 to test context-
	// sensitive policies.
	WRITE_ONCE(*s->fp_ptr, s->targets[idx]);
	return 0;
}

static int pg_do_call(const char *site_name, unsigned int caller, int arg)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(pg_sites); i++) {
		if (!strcmp(pg_sites[i].pub.name, site_name)) {
			int r = pg_sites[i].dispatch(caller, arg);

			pg_last_result = r;
			pr_info("call %s caller=%u arg=%d -> %d\n",
				site_name, caller, arg, r);
			return r;
		}
	}
	return -ENOENT;
}

static ssize_t pg_cmd_write(struct file *f, const char __user *ubuf,
			    size_t cnt, loff_t *off)
{
	char buf[128];
	char verb[16], site[16];
	unsigned int idx;
	int arg;
	int n, ret;
	struct pg_site *s;

	if (cnt == 0 || cnt >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, cnt))
		return -EFAULT;
	buf[cnt] = '\0';

	n = sscanf(buf, "%15s %15s %u %d", verb, site, &idx, &arg);

	if (n == 3 && !strcmp(verb, "select")) {
		s = pg_lookup_site(site);
		if (!s)
			return -ENOENT;
		ret = pg_do_select(s, idx);
		return ret ? ret : cnt;
	}
	if (n == 4 && !strcmp(verb, "call")) {
		ret = pg_do_call(site, idx, arg);
		return ret < 0 ? ret : cnt;
	}
	return -EINVAL;
}

static int pg_last_result_show(struct seq_file *m, void *v)
{
	seq_printf(m, "%d\n", pg_last_result);
	return 0;
}

static int pg_last_result_open(struct inode *inode, struct file *f)
{
	return single_open(f, pg_last_result_show, NULL);
}

static const struct file_operations pg_cmd_fops = {
	.owner = THIS_MODULE,
	.write = pg_cmd_write,
	.open  = simple_open,
	.llseek = no_llseek,
};

static const struct file_operations pg_last_result_fops = {
	.owner = THIS_MODULE,
	.open    = pg_last_result_open,
	.read    = seq_read,
	.llseek  = seq_lseek,
	.release = single_release,
};

/* Expose site addresses as a read-only catalog so userspace can sanity-check
 * what's there without needing the attacker module. */
static int pg_sites_show(struct seq_file *m, void *v)
{
	unsigned int i;

	seq_puts(m, "name\tn_targets\tn_callers\thelper\tfp_ptr\t\t\tdefault_target\n");
	for (i = 0; i < ARRAY_SIZE(pg_sites); i++) {
		struct pg_site *s = &pg_sites[i].pub;

		seq_printf(m, "%s\t%u\t\t%u\t\t%s\t%px\t%ps\n",
			   s->name, s->n_targets, s->n_callers,
			   s->uses_helper ? "yes" : "no",
			   s->fp_ptr, s->default_target);
	}
	return 0;
}

static int pg_sites_open(struct inode *inode, struct file *f)
{
	return single_open(f, pg_sites_show, NULL);
}

static const struct file_operations pg_sites_fops = {
	.owner   = THIS_MODULE,
	.open    = pg_sites_open,
	.read    = seq_read,
	.llseek  = seq_lseek,
	.release = single_release,
};

/* -------------------------------------------------------------------------- */
/* Init.                                                                      */
/* -------------------------------------------------------------------------- */

static int __init pg_init(void)
{
	pg_fixup_sites();

	pg_debugfs_dir = debugfs_create_dir("kcfi_playground", NULL);
	if (IS_ERR(pg_debugfs_dir)) {
		pr_err("debugfs_create_dir failed: %ld\n", PTR_ERR(pg_debugfs_dir));
		return PTR_ERR(pg_debugfs_dir);
	}
	debugfs_create_file("cmd",         0200, pg_debugfs_dir, NULL, &pg_cmd_fops);
	debugfs_create_file("last_result", 0444, pg_debugfs_dir, NULL, &pg_last_result_fops);
	debugfs_create_file("sites",       0444, pg_debugfs_dir, NULL, &pg_sites_fops);

	pr_info("ready: %zu sites\n", ARRAY_SIZE(pg_sites));
	return 0;
}

/* This is built-in only (CONFIG_KCFI_PLAYGROUND is bool), so an exit hook
 * would be unreachable. Keep the entry point as a late_initcall so debugfs
 * is up by the time we run. */
late_initcall(pg_init);
