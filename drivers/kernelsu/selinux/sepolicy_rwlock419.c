#include "ss/sidtab.h"
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/err.h>
#include <linux/overflow.h>
#include "security.h"
#include "ss/services.h"
#include "sepolicy.h"

struct selinux_policy *ksu_policy419_begin(void)
{
    struct selinux_ss *ss = selinux_state.ss;
    struct selinux_policy *pol;
    struct policy_file fp;
    void *buf;
    size_t cap, ntypes, headroom;
    int rc;

    read_lock(&ss->policy_rwlock);
    cap = ss->policydb.len;
    ntypes = ss->policydb.p_types.nprim;
    read_unlock(&ss->policy_rwlock);

    if (check_mul_overflow(ntypes, (size_t)32, &headroom) ||
        check_add_overflow(cap, headroom, &cap) ||
        check_add_overflow(cap, (size_t)65536, &cap))
        return ERR_PTR(-EOVERFLOW);

    buf = vmalloc(cap);
    pol = kzalloc(sizeof(*pol), GFP_KERNEL);
    if (!buf || !pol) {
        vfree(buf);
        kfree(pol);
        return ERR_PTR(-ENOMEM);
    }

    fp.data = buf;
    fp.len = cap;
    read_lock(&ss->policy_rwlock);
    pol->orig_types_table = ss->policydb.p_types.table;
    rc = policydb_write(&ss->policydb, &fp);
    read_unlock(&ss->policy_rwlock);
    if (rc)
        goto err_free;

    cap -= fp.len;
    fp.data = buf;
    fp.len = cap;
    rc = policydb_read(&pol->policydb, &fp);
    if (rc)
        goto err_free;

    pol->policydb.len = cap;
    vfree(buf);
    return pol;

err_free:
    vfree(buf);
    kfree(pol);
    return ERR_PTR(rc);
}

void ksu_destroy_sepolicy(struct selinux_policy *pol)
{
    if (!pol)
        return;
    if (pol->sidtab) {
        sidtab_destroy(pol->sidtab);
        kfree(pol->sidtab);
    }
    policydb_destroy(&pol->policydb);
    kfree(pol);
}

int ksu_policy419_commit(struct selinux_policy *pol)
{
    struct selinux_ss *ss = selinux_state.ss;
    struct policydb prev;

    write_lock_irq(&ss->policy_rwlock);
    if (ss->policydb.p_types.table != pol->orig_types_table) {
        write_unlock_irq(&ss->policy_rwlock);
        return -EAGAIN;
    }
    prev = ss->policydb;
    ss->policydb = pol->policydb;
    pol->policydb = prev;
    write_unlock_irq(&ss->policy_rwlock);

    ksu_destroy_sepolicy(pol);
    return 0;
}
