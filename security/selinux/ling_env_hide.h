#ifndef LING_ENV_HIDE_H
#define LING_ENV_HIDE_H
#include <linux/types.h>
struct file;
struct page;
void ling_env_capture_policy(const void *, size_t);
bool ling_env_active(void);
ssize_t ling_env_context(struct file *, char *, size_t);
ssize_t ling_env_access(struct file *, char *, size_t);
int ling_env_validate(const char *, size_t);
struct page *ling_env_status_page(void);
#endif
