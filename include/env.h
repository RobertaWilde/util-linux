/*
 * No copyright is claimed.  This code is in the public domain; do with
 * it what you wish.
 */
#ifndef UTIL_LINUX_ENV_H
#define UTIL_LINUX_ENV_H

#include "c.h"
#include "nls.h"

struct ul_env_list;

enum ul_env_source {
	UL_ENV_SOURCE_NONE = 0,
	UL_ENV_SOURCE_DEFAULT,
	UL_ENV_SOURCE_LOGINDEFS,
	UL_ENV_SOURCE_CMDLINE,
	UL_ENV_SOURCE_PAM
};

enum ul_env_decision {
	UL_ENV_DECISION_DENY = 0,
	UL_ENV_DECISION_ALLOW = 1
};

enum ul_env_reason {
	UL_ENV_REASON_DEFAULT_ALLOW = 0,
	UL_ENV_REASON_CONFIG_ALLOW,
	UL_ENV_REASON_DANGEROUS_NAME,
	UL_ENV_REASON_PROTECTED_NAME,
	UL_ENV_REASON_UNKNOWN_NAME,
	UL_ENV_REASON_INVALID_VALUE,
	UL_ENV_REASON_DUPLICATE,
	UL_ENV_REASON_INVALID_ENTRY,
	UL_ENV_REASON_COMPAT_ALLOW
};

struct ul_env_audit_entry {
	const char *name;
	size_t name_len;
	size_t value_len;
	enum ul_env_source source;
	enum ul_env_decision decision;
	enum ul_env_reason reason;
	bool dangerous;
};

struct ul_env_audit;

#define UL_ENV_CLEANUP_AUDIT	(1U << 0)
#define UL_ENV_CLEANUP_LOG	(1U << 1)
#define UL_ENV_CLEANUP_COMPAT	(1U << 2)

/*
 * ul_env_cleanup() applies the built-in default-deny policy to environ[].
 * The optional comma-separated whitelist is accepted only from the given
 * source (LOGINDEFS, CMDLINE, ...), and can never override dangerous,
 * protected, or value-invalid decisions.
 *
 * UL_ENV_CLEANUP_COMPAT keeps unknown names (the historical behavior used
 * by non-privileged utilities); dangerous and protected names are still
 * removed.
 */
extern struct ul_env_audit *ul_env_cleanup(struct ul_env_list **removed,
				const char *whitelist,
				enum ul_env_source whitelist_source,
				unsigned int flags);
extern void ul_env_audit_free(struct ul_env_audit *audit);
extern size_t ul_env_audit_count(const struct ul_env_audit *audit);
extern const struct ul_env_audit_entry *ul_env_audit_get(
				const struct ul_env_audit *audit, size_t idx);
extern unsigned int ul_env_audit_kept_count(const struct ul_env_audit *audit);
extern unsigned int ul_env_audit_removed_count(const struct ul_env_audit *audit);
extern unsigned int ul_env_audit_dangerous_count(const struct ul_env_audit *audit);
extern void ul_env_audit_log(const struct ul_env_audit *audit);
extern const char *ul_env_source_name(enum ul_env_source source);
extern const char *ul_env_reason_name(enum ul_env_reason reason);
extern bool ul_env_name_is_dangerous(const char *name);
extern bool ul_env_entry_is_allowed(const char *name, const char *value,
				const char *whitelist,
				enum ul_env_source whitelist_source);

extern void sanitize_env(void);
extern void __sanitize_env(struct ul_env_list **org);

extern struct ul_env_list *env_list_add_variable(struct ul_env_list *ls,
				const char *name, const char *value);

extern struct ul_env_list *env_list_add_getenv(struct ul_env_list *ls,
				const char *name, const char *dflt);
extern struct ul_env_list *env_list_add_getenvs(struct ul_env_list *ls,
				const char *str);
extern struct ul_env_list *env_list_add_getenv_allowed(struct ul_env_list *ls,
				const char *name, const char *dflt,
				enum ul_env_source source);
extern struct ul_env_list *env_list_add_getenvs_allowed(struct ul_env_list *ls,
				const char *str, enum ul_env_source source);

extern int env_list_setenv(struct ul_env_list *ls, int overwrite);
extern void env_list_free(struct ul_env_list *ls);
extern struct ul_env_list *env_list_from_fd(int pid);

extern char *safe_getenv(const char *arg);

#ifndef XSETENV_EXIT_CODE
# define XSETENV_EXIT_CODE EXIT_FAILURE
#endif

static inline void xsetenv(char const *name, char const *val, int overwrite)
{
	if (setenv(name, val, overwrite) != 0)
		err(XSETENV_EXIT_CODE, _("failed to set the %s environment variable"), name);
}

static inline int ul_remove_entry(char **argv, int remove, int last)
{
	memmove(argv + remove, argv + remove + 1, sizeof(char *) * (last - remove));
	return last - 1;
}

#endif /* UTIL_LINUX_ENV_H */
