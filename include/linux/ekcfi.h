/* SPDX-License-Identifier: GPL-2.0 */

#ifndef _LINUX_EKCFI_H
#define _LINUX_EKCFI_H

#include <uapi/linux/ekcfi.h>

void ekcfi_make_call(unsigned long addr);
void ekcfi_make_nop(unsigned long addr);

#endif /* _LINUX_EKCFI_H */