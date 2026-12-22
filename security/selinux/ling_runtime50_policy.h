/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef LING_RUNTIME50_POLICY_H
#define LING_RUNTIME50_POLICY_H
#include <linux/types.h>
struct policydb;
int ling_runtime50_prepare_policy(struct policydb *, const void *, size_t);
int ling_runtime50_refresh_policy(struct policydb *);
#endif
