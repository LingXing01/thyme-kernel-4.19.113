#include <linux/susfs.h>
#include <linux/cred.h>
#include "uapi/supercall.h"
#include "selinux/selinux.h"
#include "manager/manager_identity.h"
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

bool susfs_is_current_ksu_domain(void) { return is_ksu_domain(); }

bool ling_susfs_is_manager_uid(void) { return is_uid_manager(current_uid().val); }
