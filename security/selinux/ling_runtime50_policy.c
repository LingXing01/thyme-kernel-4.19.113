// SPDX-License-Identifier: GPL-2.0-only
/* Fixed kernel-owned tuning service. This creates no userspace entry point. */
#include <linux/slab.h>
#include <linux/kernel.h>
#include <linux/flex_array.h>
#include <linux/mutex.h>
#include <linux/err.h>
#include "ss/policydb.h"
#include "ss/sidtab.h"
#include "ss/constraint.h"
#include "ling_runtime50_policy.h"
#ifdef CONFIG_LING_ENV_HIDE
#include "ling_env_hide.h"
#elif defined(CONFIG_KSU)
#include "../../drivers/kernelsu/selinux/sepolicy.h"
extern struct selinux_policy *backup_sepolicy;
#endif

#define RT "ling_runtime"
#if defined(CONFIG_KSU) && !defined(CONFIG_LING_ENV_HIDE)
static DEFINE_MUTEX(runtime_snapshot_lock);
#endif

static void *rt_lookup(struct symtab *s, const char *name)
{
    return hashtab_search(s->table, name);
}

/* Called before changing the just-parsed policy, including on policy reload. */
static int rt_snapshot(const void *data, size_t len)
{
#ifdef CONFIG_LING_ENV_HIDE
    ling_env_capture_policy(data, len);
    return 0;
#elif defined(CONFIG_KSU)
    struct selinux_policy *saved;
    struct policy_file fp = { (char *)data, len };
    struct type_datum *kernel;
    int rc = 0;
    mutex_lock(&runtime_snapshot_lock);
    if (READ_ONCE(backup_sepolicy)) goto out;
    saved = kzalloc(sizeof(*saved), GFP_KERNEL);
    if (!saved) { rc = -ENOMEM; goto out; }
    rc = policydb_read(&saved->policydb, &fp);
    if (rc) { kfree(saved); goto out; }
    saved->policydb.len = len;
    saved->sidtab = kzalloc(sizeof(*saved->sidtab), GFP_KERNEL);
    if (!saved->sidtab) { rc = -ENOMEM; goto destroy; }
    rc = policydb_load_isids(&saved->policydb, saved->sidtab);
    if (rc) { kfree(saved->sidtab); goto destroy; }
    kernel = rt_lookup(&saved->policydb.p_types, "kernel");
    if (kernel) ebitmap_set_bit(&saved->policydb.permissive_map, kernel->value, 0);
    rc = policydb_write_size(&saved->policydb, &saved->policydb.len);
    if (rc) {
        sidtab_destroy(saved->sidtab);
        kfree(saved->sidtab);
        goto destroy;
    }
    WRITE_ONCE(backup_sepolicy, saved);
    pr_info("ling_runtime50: saved original policy before runtime domain\n");
    goto out;
destroy:
    policydb_destroy(&saved->policydb);
    kfree(saved);
out:
    mutex_unlock(&runtime_snapshot_lock);
    return rc;
#else
    return 0;
#endif
}

/* 4.19 policydb uses non-extensible flex arrays. Allocate before publishing. */
static int rt_add_named_type(struct policydb *p, const char *runtime_name)
{
    struct type_datum *type;
    struct role_datum *role;
    struct flex_array *attrs = NULL, *types = NULL, *names = NULL;
    struct ebitmap *map;
    char *name = NULL;
    unsigned int oldn = p->p_types.nprim, n = oldn + 1, i;
    int rc = -ENOMEM;
    void *v;
    type = rt_lookup(&p->p_types, runtime_name);
    if (type) return type->attribute ? -EINVAL : 0;
    if (n > 65535) return -E2BIG;
    role = rt_lookup(&p->p_roles, "r");
    if (!role) return -EINVAL;
    type = kzalloc(sizeof(*type), GFP_KERNEL);
    name = kstrdup(runtime_name, GFP_KERNEL);
    attrs = flex_array_alloc(sizeof(struct ebitmap), n, GFP_KERNEL | __GFP_ZERO);
    types = flex_array_alloc(sizeof(struct type_datum *), n, GFP_KERNEL | __GFP_ZERO);
    names = flex_array_alloc(sizeof(char *), n, GFP_KERNEL | __GFP_ZERO);
    if (!type || !name || !attrs || !types || !names) goto fail;
    if (flex_array_prealloc(attrs, 0, n, GFP_KERNEL | __GFP_ZERO) ||
        flex_array_prealloc(types, 0, n, GFP_KERNEL | __GFP_ZERO) ||
        flex_array_prealloc(names, 0, n, GFP_KERNEL | __GFP_ZERO)) goto fail;
    for (i = 0; i < oldn; i++) {
        v = flex_array_get(p->type_attr_map_array, i);
        if (v) flex_array_put(attrs, i, v, GFP_KERNEL);
        v = flex_array_get_ptr(p->type_val_to_struct_array, i);
        if (v) flex_array_put_ptr(types, i, v, GFP_KERNEL);
        v = flex_array_get_ptr(p->sym_val_to_name[SYM_TYPES], i);
        if (v) flex_array_put_ptr(names, i, v, GFP_KERNEL);
    }
    type->value = n;
    type->primary = 1;
    map = flex_array_get(attrs, oldn);
    ebitmap_init(map);
    rc = ebitmap_set_bit(map, oldn, 1);
    if (rc) goto fail;
    rc = ebitmap_set_bit(&role->types, oldn, 1);
    if (rc) { ebitmap_destroy(map); goto fail; }
    rc = hashtab_insert(p->p_types.table, name, type);
    if (rc) {
        ebitmap_set_bit(&role->types, oldn, 0);
        ebitmap_destroy(map);
        goto fail;
    }
    flex_array_put_ptr(types, oldn, type, GFP_KERNEL);
    flex_array_put_ptr(names, oldn, name, GFP_KERNEL);
    flex_array_free(p->type_attr_map_array);
    flex_array_free(p->type_val_to_struct_array);
    flex_array_free(p->sym_val_to_name[SYM_TYPES]);
    p->type_attr_map_array = attrs;
    p->type_val_to_struct_array = types;
    p->sym_val_to_name[SYM_TYPES] = names;
    p->p_types.nprim = n;
    return 0;
fail:
    if (attrs) flex_array_free(attrs);
    if (types) flex_array_free(types);
    if (names) flex_array_free(names);
    kfree(name);
    kfree(type);
    return rc;
}

static int rt_named_attribute(struct policydb *p, const char *runtime_name, const char *attr)
{
    struct type_datum *type = rt_lookup(&p->p_types, runtime_name);
    struct type_datum *a = rt_lookup(&p->p_types, attr);
    struct class_datum *cls;
    struct hashtab_node *h;
    struct constraint_node *cn;
    struct constraint_expr *e;
    struct ebitmap *map;
    unsigned int i;
    int rc;
    if (!a || !a->attribute) return -ENOENT;
    map = flex_array_get(p->type_attr_map_array, type->value - 1);
    rc = ebitmap_set_bit(map, a->value - 1, 1);
    if (rc) return rc;
    /* Attribute membership in constraint expressions is expanded at load. */
    for (i = 0; i < p->p_classes.table->size; i++) {
        for (h = p->p_classes.table->htable[i]; h; h = h->next) {
            cls = h->datum;
            for (cn = cls->constraints; cn; cn = cn->next) {
                for (e = cn->expr; e; e = e->next) {
                    if (e->expr_type == CEXPR_NAMES && e->type_names &&
                        ebitmap_get_bit(&e->type_names->types, a->value - 1)) {
                        rc = ebitmap_set_bit(&e->names, type->value - 1, 1);
                        if (rc) return rc;
                    }
                }
            }
        }
    }
    return 0;
}

/* No NULL/wildcard arguments, no transitions, no permissive domains. */
static int rt_allow(struct policydb *p, const char *src, const char *dst,
                    const char *class, const char *perms)
{
    struct type_datum *s = rt_lookup(&p->p_types, src);
    struct type_datum *t = rt_lookup(&p->p_types, dst);
    struct class_datum *c = rt_lookup(&p->p_classes, class);
    struct perm_datum *perm;
    struct avtab_key key;
    struct avtab_datum datum = { };
    struct avtab_node *node;
    char *copy, *cursor, *word;
    u32 mask = 0;
    if (!s || !t || !c) return 0; /* named optional OEM types */
    copy = kstrdup(perms, GFP_KERNEL);
    if (!copy) return -ENOMEM;
    cursor = copy;
    while ((word = strsep(&cursor, " ")) != NULL) {
        if (!*word) continue;
        perm = rt_lookup(&c->permissions, word);
        if (!perm && c->comdatum) perm = rt_lookup(&c->comdatum->permissions, word);
        if (perm && perm->value && perm->value <= 32) mask |= 1U << (perm->value - 1);
    }
    kfree(copy);
    if (!mask) return 0;
    key.source_type = s->value;
    key.target_type = t->value;
    key.target_class = c->value;
    key.specified = AVTAB_ALLOWED;
    node = avtab_search_node(&p->te_avtab, &key);
    if (!node) {
        node = avtab_insert_nonunique(&p->te_avtab, &key, &datum);
        if (!node || IS_ERR(node)) return -ENOMEM;
    }
    node->datum.u.data |= mask;
    return 0;
}

struct rt_rule { const char *s, *t, *c, *p; };
#define R(t,c,p) { RT,t,c,p }
static const struct rt_rule rt_rules[] = {
    R(RT,"process","fork sigchld signal sigkill getsched setsched getpgid setpgid getcap setcap setrlimit"),
    R(RT,"fd","use"),
    R(RT,"lnk_file","read getattr"),
    R(RT,"fifo_file","create read write open getattr append ioctl lock"),
    R(RT,"unix_stream_socket","create read write connect getattr getopt setopt shutdown"),
    R(RT,"unix_dgram_socket","create read write connect bind getattr getopt setopt shutdown"),
    R(RT,"capability","dac_override dac_read_search fowner chown sys_nice sys_ptrace setpcap kill"),
    R("logdw_socket","sock_file","write getattr"),
    R("logd","unix_dgram_socket","sendto"),
    R("domain","process","getattr getsched setsched"),
    R("domain","dir","search read open getattr"),
    R("domain","file","read open getattr"),
    R("init","fd","use"),
    R("init","process","signal"),
    R("ksu","process","signal sigkill"),
    R("su","process","signal sigkill"),
    R("magisk","process","signal sigkill"),
    R("apatch","process","signal sigkill"),
    R("init","unix_stream_socket","connectto"),
    R("property_socket","sock_file","write"),
    R("property_type","file","read open getattr map"),
    R("properties_device","dir","search read open getattr"),
    R("properties_serial","file","read open getattr map"),
    R("property_info","file","read open getattr map"),
    R("default_prop","property_service","set"),
    R("system_prop","property_service","set"),
    R("file_type","dir","search getattr"),
    R("fs_type","dir","search read open getattr"),
    R("fs_type","file","read open getattr"),
    R("fs_type","lnk_file","read getattr"),
    R("proc_type","dir","search read open getattr"),
    R("proc_type","file","read open getattr"),
    R("proc_type","lnk_file","read getattr"),
    R("sysfs_type","dir","search read open getattr"),
    R("sysfs_type","file","read open getattr"),
    R("sysfs_type","lnk_file","read getattr"),
    R("system_file_type","file","read open getattr map"),
    R("system_lib_file","file","read open getattr map"),
    R("shell_exec","file","read open getattr execute execute_no_trans map"),
    R("toolbox_exec","file","read open getattr execute execute_no_trans map"),
    R("dumpsys_exec","file","read open getattr execute execute_no_trans map"),
    R("cmd_exec","file","read open getattr execute execute_no_trans map"),
    R("system_file","file","read open getattr execute execute_no_trans map"),
    R("apex_file","file","read open getattr execute execute_no_trans map"),
    R("system_linker_exec","file","read open getattr execute execute_no_trans map"),
    R("linker_exec","file","read open getattr execute execute_no_trans map"),
    R("shell_data_file","dir","search getattr"),
    R("shell_data_file","file","getattr"),
    R("device","dir","search read open getattr write add_name create remove_name rmdir"),
    R("device","file","create read write open getattr append setattr unlink"),
    R("null_device","chr_file","read write open getattr ioctl"),
    R("binder_device","chr_file","read write open getattr ioctl map"),
    R("servicemanager","binder","call transfer"),
    { "servicemanager",RT,"binder","transfer" },
    { "servicemanager",RT,"dir","search getattr" },
    { "servicemanager",RT,"file","read open getattr" },
    { "servicemanager",RT,"lnk_file","read getattr" },
    { "servicemanager",RT,"process","getattr" },
    R("system_server","binder","call transfer"),
    { "system_server",RT,"binder","transfer" },
    { "system_server",RT,"fd","use" },
    { "system_server",RT,"fifo_file","read write open getattr append ioctl" },
    { "system_server",RT,"dir","search getattr" },
    { "system_server",RT,"file","read open getattr" },
    { "system_server",RT,"lnk_file","read getattr" },
    { "system_server",RT,"process","getattr" },
    R("system_server","fd","use"),
    R("power_service","service_manager","find"),
    R("activity_service","service_manager","find"),
    R("activity_task_service","service_manager","find"),
    R("content_service","service_manager","find"),
    R("settings_service","service_manager","find"),
    R("sysfs","file","write"),
    R("vendor_sysfs_cpu_boost","file","write"),
    R("sysfs_devices_system_cpu","file","write"),
    R("vendor_sysfs_devices_system_cpu","file","write"),
    R("sysfs_kgsl","file","write"),
    R("vendor_sysfs_kgsl","file","write"),
    R("sysfs_graphics","file","write"),
    R("sysfs_thermal","file","write"),
    R("vendor_sysfs_thermal","file","write"),
    R("sysfs_thermal_message","file","write"),
};


/* The immutable ramdisk watcher alone enters this enforcing boot-only domain.
 * There is no transition from app, shell, su, ksu or Magisk domains. */
#define EARLY "ling_early"
#define E(t,c,p) { EARLY,t,c,p }
static const struct rt_rule early_rules[] = {
 {"kernel","kernel","process","setcurrent"},
 {"kernel",EARLY,"process","dyntransition"},
 {"kernel",EARLY,"process","sigchld"},
 E(EARLY,"process","fork sigchld getcap setcap"),
 E("kernel","fd","use"),
 E("kernel","dir","search read open getattr"),
 E("kernel","file","read write open getattr"),
 E("kernel","lnk_file","read getattr"),
 E(EARLY,"dir","search read open getattr"),
 E(EARLY,"file","read write open getattr"),
 E(EARLY,"lnk_file","read getattr"),
 E(EARLY,"capability","dac_override dac_read_search fowner chown sys_admin sys_chroot sys_ptrace"),
 E(EARLY,"capability2","mac_admin"),
 E("init","dir","search read open getattr"),
 E("init","file","read open getattr"),
 E("init","lnk_file","read getattr"),
 E("init","process","getattr"),
 E("proc","dir","search read open getattr"),
 E("proc","file","read open getattr"),
 E("proc","lnk_file","read getattr"),
 E("proc_type","dir","search read open getattr"),
 E("proc_type","file","read open getattr"),
 E("proc_type","lnk_file","read getattr"),
 E("file_type","dir","search read open getattr"),
 E("fs_type","dir","search read open getattr"),
 E("fs_type","file","read open getattr"),
 E("fs_type","lnk_file","read getattr"),
 E("system_file_type","file","read open getattr map"),
 E("system_file_type","dir","search read open getattr"),
 E("system_file_type","lnk_file","read getattr"),
 E("system_file","file","mounton relabelto"),
 E("system_file","dir","mounton relabelto"),
 E("system_lib_file","file","mounton relabelto"),
 E("system_lib_file","dir","mounton relabelto"),
 E("bpfloader_exec","file","read open getattr mounton relabelto"),
 E("netd_exec","file","read open getattr mounton relabelto"),
 E("same_process_hal_file","file","read open getattr mounton relabelto"),
 E("vendor_file","file","read open getattr mounton relabelto"),
 E("vendor_file","dir","search read open getattr"),
 E("device","dir","search read open getattr write add_name create setattr mounton"),
 E("device","file","create read write open getattr append setattr relabelfrom unlink"),
 E("tmpfs","dir","search read open getattr write add_name create setattr mounton"),
 E("tmpfs","file","create read write open getattr append setattr relabelfrom unlink"),
 E("rootfs","dir","search read open getattr"),
 E("rootfs","file","read open getattr"),
 E("rootfs","lnk_file","read getattr"),
 E("nsfs","file","read open getattr"),
 E("unlabeled","file","read open getattr"),
 E("selinuxfs","dir","search read open getattr"),
 E("selinuxfs","file","read open getattr"),
 E("kmsg_device","chr_file","open write getattr"),
 E("kernel","system","syslog_read syslog_mod"),
 E("system_file","filesystem","associate"),
 E("system_lib_file","filesystem","associate"),
 E("bpfloader_exec","filesystem","associate"),
 E("netd_exec","filesystem","associate"),
 E("same_process_hal_file","filesystem","associate"),
 E("tmpfs","filesystem","associate"),
};
static int ling_early_prepare_policy(struct policydb *p)
{
 struct type_datum *type;
 unsigned int i;
 int rc=rt_add_named_type(p, EARLY);
 if (rc) return rc;
 rc=rt_named_attribute(p, EARLY, "domain"); if (rc) return rc;
 rc=rt_named_attribute(p, EARLY, "mlstrustedsubject"); if(rc && rc!=-ENOENT)return rc;
 type=rt_lookup(&p->p_types,EARLY);
 rc=ebitmap_set_bit(&p->permissive_map,type->value,0); if(rc)return rc;
 for(i=0;i<ARRAY_SIZE(early_rules);i++){
  rc=rt_allow(p,early_rules[i].s,early_rules[i].t,early_rules[i].c,early_rules[i].p);
  if(rc)return rc;
 }
 return 0;
}

int ling_runtime50_refresh_policy(struct policydb *p)
{
    struct type_datum *type;
    size_t bytes;
    unsigned int i;
    int rc;
    rc = rt_add_named_type(p, RT);
    if (rc) return rc;
    rc = rt_named_attribute(p, RT, "domain");
    if (rc) return rc;
    rc = rt_named_attribute(p, RT, "mlstrustedsubject");
    if (rc && rc != -ENOENT) return rc;
    type = rt_lookup(&p->p_types, RT);
    rc = ebitmap_set_bit(&p->permissive_map, type->value, 0);
    if (rc) return rc;
    for (i = 0; i < ARRAY_SIZE(rt_rules); i++) {
        rc = rt_allow(p, rt_rules[i].s, rt_rules[i].t, rt_rules[i].c, rt_rules[i].p);
        if (rc) return rc;
    }
    rc = ling_early_prepare_policy(p);
    if (rc) return rc;
    rc = policydb_write_size(p, &bytes);
    if (rc) return rc;
    p->len = bytes;
    pr_info("ling_runtime50: enforcing runtime policy prepared, bytes=%zu\n", bytes);
    return 0;
}

int ling_runtime50_prepare_policy(struct policydb *p, const void *data, size_t len)
{
    int rc = rt_snapshot(data, len);
    return rc ? rc : ling_runtime50_refresh_policy(p);
}
