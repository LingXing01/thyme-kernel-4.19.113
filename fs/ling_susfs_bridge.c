#include "../security/selinux/include/security.h"
#include "../security/selinux/include/objsec.h"
#include <linux/init.h>
#include <linux/susfs.h>
#include <linux/cred.h>
#include <linux/capability.h>
#define KSU_INSTALL_MAGIC1 0xDEADBEEF


int ling_susfs_reboot(int magic1, int magic2, unsigned int cmd, void __user **arg)
{
    if (magic1 != KSU_INSTALL_MAGIC1) {
        return -EINVAL; 
    }

    // If magic2 is susfs and current process is root
    if (magic2 == SUSFS_MAGIC && current_uid().val == 0) {
        switch(cmd) {
#ifdef CONFIG_KSU_SUSFS_SUS_PATH
            case CMD_SUSFS_ADD_SUS_PATH:
                susfs_add_sus_path(arg);
                return 0;
            case CMD_SUSFS_ADD_SUS_PATH_LOOP:
                susfs_add_sus_path_loop(arg);
                return 0;
            case CMD_SUSFS_SET_SUS_PATH_UID_FILTER:
                susfs_set_sus_path_uid_filter(arg);
                return 0;
#endif // #ifdef CONFIG_KSU_SUSFS_SUS_PATH
#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
            case CMD_SUSFS_HIDE_SUS_MNTS_FOR_NON_SU_PROCS:
                susfs_set_hide_sus_mnts_for_non_su_procs(arg);
                return 0;
#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
            case CMD_SUSFS_ADD_SUS_KSTAT:
                susfs_add_sus_kstat(arg);
                return 0;
            case CMD_SUSFS_UPDATE_SUS_KSTAT:
                susfs_update_sus_kstat(arg);
                return 0;
            case CMD_SUSFS_ADD_SUS_KSTAT_STATICALLY:
                susfs_add_sus_kstat(arg);
                return 0;
#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME
            case CMD_SUSFS_SET_UNAME:
                susfs_set_uname(arg);
                return 0;
#endif // #ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME
#ifdef CONFIG_KSU_SUSFS_ENABLE_LOG
            case CMD_SUSFS_ENABLE_LOG:
                susfs_enable_log(arg);
                return 0;
#endif // #ifdef CONFIG_KSU_SUSFS_ENABLE_LOG
#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG
            case CMD_SUSFS_SET_CMDLINE_OR_BOOTCONFIG:
                susfs_set_cmdline_or_bootconfig(arg);
                return 0;
#endif // #ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG
#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT
            case CMD_SUSFS_ADD_OPEN_REDIRECT:
                susfs_add_open_redirect(arg);
                return 0;
#endif // #ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT
#ifdef CONFIG_KSU_SUSFS_SUS_MAP
            case CMD_SUSFS_ADD_SUS_MAP:
                susfs_add_sus_map(arg);
                return 0;
#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MAP
#ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER
            case CMD_SUSFS_SET_PRIORITY_UID_FILTER:
                susfs_set_priority_uid_filter(arg);
                return 0;
#endif // #ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER
            case CMD_SUSFS_ENABLE_AVC_LOG_SPOOFING:
                susfs_set_avc_log_spoofing(arg);
                return 0;
            case CMD_SUSFS_SHOW_ENABLED_FEATURES:
                susfs_get_enabled_features(arg);
                return 0;
            case CMD_SUSFS_SHOW_VARIANT:
                susfs_show_variant(arg);
                return 0;
            case CMD_SUSFS_SHOW_VERSION:
                susfs_show_version(arg);
                return 0;
            default:
                return -EINVAL;
        }
    }

    return -EINVAL;
}

bool susfs_is_current_ksu_domain(void)
{
    static u32 sid_cache[4];
    static const char * const domains[] = {
        "u:r:magisk:s0", "u:r:su:s0", "u:r:ksu:s0", "u:r:apatch:s0"
    };
    struct task_security_struct *sec = current_cred()->security;
    unsigned int i;
    /* Before first policy load unknown contexts resolve to kernel SID. */
    if (!READ_ONCE(selinux_state.initialized)) return false;
    if (!uid_eq(current_euid(), GLOBAL_ROOT_UID) || !capable(CAP_SYS_ADMIN))
        return false;
    for (i = 0; i < ARRAY_SIZE(domains); i++) {
        u32 sid = READ_ONCE(sid_cache[i]);
        if (!sid) {
            if (security_context_to_sid(&selinux_state, domains[i], strlen(domains[i]), &sid, GFP_KERNEL))
                continue;
            if (sid == SECINITSID_UNLABELED || sid == SECINITSID_KERNEL) continue;
            WRITE_ONCE(sid_cache[i], sid);
        }
        if (sid == sec->sid) return true;
    }
    return false;
}
bool ling_susfs_is_manager_uid(void) { return false; }
static int __init ling_susfs_init(void) { susfs_init(); return 0; }
late_initcall(ling_susfs_init);
