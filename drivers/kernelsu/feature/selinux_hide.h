#ifndef __KSU_H_SELINUX_HIDE
#define __KSU_H_SELINUX_HIDE

void ksu_selinux_hide_init(void);
void ksu_selinux_hide_exit(void);
void ksu_selinux_hide_drop_backup_if_unused(void);
void ksu_selinux_hide_handle_second_stage(void);
void ksu_selinux_hide_handle_post_fs_data(void);

#include <linux/types.h>
struct file;
struct page;
bool ksu_selinux_hide_active(void);
ssize_t ksu_selinux_hide_context(struct file *, char *, size_t);
ssize_t ksu_selinux_hide_access(struct file *, char *, size_t);
int ksu_selinux_hide_validate(const char *, size_t);
struct page *ksu_selinux_hide_status_page(void);
#endif
