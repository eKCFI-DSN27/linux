# SPDX-License-Identifier: GPL-2.0

obj-$(CONFIG_KCFI_PLAYGROUND) += playground.o
playground-y := playground_main.o

# Each caller / helper / target is already marked `noinline`, so the optimizer
# cannot collapse caller -> FP load -> indirect-call.
# READ_ONCE() on every FP load also prevents constant-folding.
