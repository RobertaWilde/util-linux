/*
 * No copyright is claimed.  This code is in the public domain; do with
 * it what you wish.
 */
#ifndef UTIL_LINUX_ENV_H
#define UTIL_LINUX_ENV_H

#include "c.h"
#include "nls.h"

struct ul_env_list;

extern void sanitize_env(void);
extern void __sanitize_env(struct ul_env_list **org);

extern struct ul_env_list *env_list_add_variable(struct ul_env_list *ls,
				const char *name, const char *value);

extern struct ul_env_list *env_list_add_getenv(struct ul_env_list *ls,
				const char *name, const char *dflt);
extern struct ul_env_list *env_list_add_getenvs(struct ul_env_list *ls,
				const char *str);

extern int env_list_setenv(struct ul_env_list *ls, int overwrite);
extern void env_list_free(struct ul_env_list *ls);
extern struct ul_env_list *env_list_from_fd(int pid);

extern char *safe_getenv(const char *arg);

/*
 * Environment variable validation limits (in bytes, without the
 * terminating zero). Values longer than UL_ENV_VALUE_MAX are truncated,
 * variables with a missing/overlong/malformed name or with invalid
 * encoding in the value are rejected.
 */
#define UL_ENV_NAME_MAX		255
#define UL_ENV_VALUE_MAX	32768

/* Disposition decided by ul_env_check() */
enum {
	UL_ENV_ACCEPT = 0,	/* pass to the child as-is */
	UL_ENV_TRUNCATE,	/* value too long, pass truncated */
	UL_ENV_REJECT		/* do not pass to the child at all */
};

/*
 * Validation verdict for one environment variable: name, lengths,
 * encoding and the resulting disposition.
 */
struct ul_env_verdict {
	const char	*name;		/* variable name */
	size_t		name_len;	/* name length in bytes */
	size_t		value_len;	/* value length in bytes */
	int		encoding_ok;	/* value encoding is well-formed */
	int		action;		/* UL_ENV_* disposition */
};

extern int ul_env_check(const char *name, const char *value,
			struct ul_env_verdict *verdict);
extern int ul_env_check_string(const char *str,
			struct ul_env_verdict *verdict);
extern int env_list_setenv_checked(struct ul_env_list *ls, int overwrite);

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
