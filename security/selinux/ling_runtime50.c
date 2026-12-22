// SPDX-License-Identifier: GPL-2.0-only
/* Fixed built-in runtime policy. No external script or root module is loaded. */
#include <linux/init.h>
#include <linux/kmod.h>
#include <linux/kthread.h>
#include <linux/delay.h>
#include <linux/cred.h>
#include <linux/namei.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/moduleparam.h>
#include <linux/fs_struct.h>
#include <linux/sched/signal.h>
#include "objsec.h"
#include "security.h"
#include "ling_runtime50_payload.h"
static bool enabled = true;
module_param_named(runtime50, enabled, bool, 0400);
struct runtime_launch {
    pid_t pid;
};
static int runtime_root(void)
{
    struct task_struct *init;
    struct path root;
    int rc;
    rcu_read_lock();
    init = find_task_by_vpid(1);
    if (init) get_task_struct(init);
    rcu_read_unlock();
    if (!init) return -ESRCH;
    task_lock(init);
    if (!init->fs) { task_unlock(init); put_task_struct(init); return -ENOENT; }
    get_fs_root(init->fs, &root);
    task_unlock(init);
    put_task_struct(init);
    rc = unshare_fs_struct();
    if (rc) { path_put(&root); return rc; }
    set_fs_root(current->fs, &root);
    set_fs_pwd(current->fs, &root);
    path_put(&root);
    return 0;
}
static int runtime_cred(struct subprocess_info *info, struct cred *new)
{
    struct task_security_struct *security = new->security;
    struct runtime_launch *launch = info->data;
    u32 sid;
    int rc = security_context_to_sid(&selinux_state, "u:r:ling_runtime:s0", 19, &sid, GFP_KERNEL);
    if (rc) return rc;
    rc = runtime_root();
    if (rc) return rc;
    security->sid = sid;
    security->osid = sid;
    WRITE_ONCE(launch->pid, task_pid_nr(current));
    return 0;
}
static int runtime_thread(void *unused)
{
    unsigned int attempt;
    struct path path;
    static char *argv[] = { "/system/bin/sh", "-c", ling_runtime50_payload, NULL };
    static char *envp[] = { "HOME=/", "PATH=/system/bin:/system/xbin:/vendor/bin", NULL };
    struct subprocess_info *info;
    struct runtime_launch launch;
    int rc = -ENOENT;
    for (attempt = 0; attempt < 180; attempt++) {
        if (!enabled) return 0;
        rc = runtime_root();
        if (rc) goto retry;
        rc = kern_path("/system/bin/sh", LOOKUP_FOLLOW, &path);
        if (rc) goto retry;
        path_put(&path);
        /* The ELF interpreter lives in an APEX mounted after /system. */
        rc = kern_path("/system/bin/linker64", LOOKUP_FOLLOW, &path);
        if (rc) goto retry;
        path_put(&path);
        rc = kern_path("/data/system", LOOKUP_FOLLOW, &path);
        if (rc) goto retry;
        path_put(&path);
        launch.pid = 0;
        info = call_usermodehelper_setup(argv[0], argv, envp, GFP_KERNEL,
                                        runtime_cred, NULL, &launch);
        if (!info) return -ENOMEM;
        /* Keep STATIC_USERMODEHELPER for every other kernel helper.  Only
         * this immutable, built-in invocation runs the fixed system shell.
         */
        info->path = argv[0];
        rc = call_usermodehelper_exec(info, UMH_WAIT_EXEC);
        pr_info("ling_runtime50: launch attempt=%u pid=%d result=%d\n",
                attempt + 1, READ_ONCE(launch.pid), rc);
        if (!rc) return 0;
        if (rc != -ENOENT && rc != -EAGAIN) return rc;
retry:
        if (attempt + 1 < 180) msleep(1000);
    }
    pr_warn("ling_runtime50: startup timeout after 180 attempts, last=%d\n", rc);
    return -ETIMEDOUT;
}
static int __init runtime_init(void)
{
    struct task_struct *task;
    if (!enabled) return 0;
    task = kthread_run(runtime_thread, NULL, "ling_runtime50");
    return IS_ERR(task) ? PTR_ERR(task) : 0;
}
late_initcall(runtime_init);
