/*
 * environ[] array cleanup code and getenv() wrappers
 *
 * No copyright is claimed.  This code is in the public domain; do with
 * it what you wish.
 */
#include <errno.h>
#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <syslog.h>
#include <time.h>
#ifdef HAVE_SYS_PRCTL_H
#include <sys/prctl.h>
#else
#define PR_GET_DUMPABLE 3
#endif
#if (!defined(HAVE_PRCTL) && defined(linux))
#include <sys/syscall.h>
#endif
#include <unistd.h>
#include <sys/types.h>

#include "env.h"
#include "strv.h"
#include "all-io.h"

#ifndef HAVE_ENVIRON_DECL
extern char **environ;
#endif

enum env_match_type {
	ENV_MATCH_EXACT,
	ENV_MATCH_PREFIX
};

enum env_value_check {
	ENV_VALUE_ANY,
	ENV_VALUE_NO_SLASH
};

/*
 * The policy is deliberately table-driven: every built-in decision has a
 * variable name (or prefix), its origin, and whether it is allowed.  There
 * is no implicit "allow" fallback; variables that do not match the table
 * (or an explicitly supplied whitelist) are rejected.
 */
struct ul_env_policy_row {
	const char *name;
	size_t name_len;
	enum ul_env_source source;
	enum env_match_type match;
	enum env_value_check value_check;
	enum ul_env_reason reason;
	bool allow;
	bool case_insensitive;
};

#define ENV_EXACT(_name, _source, _allow, _reason, _check, _ci) \
	{ (_name), sizeof(_name) - 1, (_source), ENV_MATCH_EXACT, \
	  (_check), (_reason), (_allow), (_ci) }
#define ENV_PREFIX(_name, _source, _allow, _reason, _check, _ci) \
	{ (_name), sizeof(_name) - 1, (_source), ENV_MATCH_PREFIX, \
	  (_check), (_reason), (_allow), (_ci) }

static const struct ul_env_policy_row env_decision_table[] = {
	/* Code loading, interpreter startup and tool-chain injection. */
	ENV_PREFIX("LD_", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_PREFIX("DYLD_", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_PREFIX("BASH_FUNC_", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_PREFIX("AFL_", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_PREFIX("SANITIZER_", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("BASH_ENV", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("CDPATH", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("CLASSPATH", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("COMPILER_PATH", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("CPATH", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("CPLUS_INCLUDE_PATH", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("C_INCLUDE_PATH", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("EDITOR", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("ENV", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("GCC_EXEC_PREFIX", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("GCONV_PATH", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("GEM_HOME", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("GEM_PATH", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("GLIBC_TUNABLES", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("HOSTALIASES", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("IFS", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("JAVA_TOOL_OPTIONS", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("JDK_JAVA_OPTIONS", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("KRB5_CONFIG", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("KRB5_KTNAME", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("KRB_CONF", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("LESS", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("LESSCLOSE", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("LESSOPEN", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("LIBPATH", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("LIBRARY_PATH", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("LOCPATH", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("LUA_CPATH", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("LUA_INIT", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("LUA_PATH", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("LV", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("MANPAGER", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("MALLOC_CONF", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("NLSPATH", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("NODE_OPTIONS", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("NODE_PATH", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("OBJC_INCLUDE_PATH", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("OPENSSL_CONF", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("OPENSSL_ENGINES", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("PAGER", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("PERL5DB", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("PERL5LIB", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("PERL5OPT", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("PERLLIB", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("PHPRC", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("PHP_INI_SCAN_DIR", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("PROMPT_COMMAND", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("PS4", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("PYTHONEXECUTABLE", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("PYTHONHOME", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("PYTHONINSPECT", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("PYTHONPATH", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("PYTHONSTARTUP", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("RES_OPTIONS", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("RUBYLIB", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("RUBYOPT", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("SHELLOPTS", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("SHLIB_PATH", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("SSH_ASKPASS", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("SUDO_ASKPASS", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("SUDO_EDITOR", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("SUDO_PAGER", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("TERMINFO", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("TERMINFO_DIRS", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("VISUAL", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("_JAVA_OPTIONS", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("ASAN_OPTIONS", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("LSAN_OPTIONS", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("MSAN_OPTIONS", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("TSAN_OPTIONS", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("UBSAN_OPTIONS", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_DANGEROUS_NAME, ENV_VALUE_ANY, true),

	/* Identity and shell/program lookup variables are never inherited. */
	ENV_EXACT("HOME", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_PROTECTED_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("LOGNAME", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_PROTECTED_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("MAIL", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_PROTECTED_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("PATH", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_PROTECTED_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("SHELL", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_PROTECTED_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("TMPDIR", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_PROTECTED_NAME, ENV_VALUE_ANY, true),
	ENV_EXACT("USER", UL_ENV_SOURCE_DEFAULT, false, UL_ENV_REASON_PROTECTED_NAME, ENV_VALUE_ANY, true),

	/* Minimal useful defaults.  Locale values must not contain '/'. */
	ENV_EXACT("TERM", UL_ENV_SOURCE_DEFAULT, true, UL_ENV_REASON_DEFAULT_ALLOW, ENV_VALUE_NO_SLASH, false),
	ENV_EXACT("COLORTERM", UL_ENV_SOURCE_DEFAULT, true, UL_ENV_REASON_DEFAULT_ALLOW, ENV_VALUE_NO_SLASH, false),
	ENV_EXACT("NO_COLOR", UL_ENV_SOURCE_DEFAULT, true, UL_ENV_REASON_DEFAULT_ALLOW, ENV_VALUE_ANY, false),
	ENV_EXACT("CLICOLOR", UL_ENV_SOURCE_DEFAULT, true, UL_ENV_REASON_DEFAULT_ALLOW, ENV_VALUE_ANY, false),
	ENV_EXACT("CLICOLOR_FORCE", UL_ENV_SOURCE_DEFAULT, true, UL_ENV_REASON_DEFAULT_ALLOW, ENV_VALUE_ANY, false),
	ENV_EXACT("FORCE_COLOR", UL_ENV_SOURCE_DEFAULT, true, UL_ENV_REASON_DEFAULT_ALLOW, ENV_VALUE_ANY, false),
	ENV_EXACT("LANG", UL_ENV_SOURCE_DEFAULT, true, UL_ENV_REASON_DEFAULT_ALLOW, ENV_VALUE_NO_SLASH, false),
	ENV_EXACT("LANGUAGE", UL_ENV_SOURCE_DEFAULT, true, UL_ENV_REASON_DEFAULT_ALLOW, ENV_VALUE_NO_SLASH, false),
	ENV_EXACT("TZ", UL_ENV_SOURCE_DEFAULT, true, UL_ENV_REASON_DEFAULT_ALLOW, ENV_VALUE_NO_SLASH, false),
	ENV_PREFIX("LC_", UL_ENV_SOURCE_DEFAULT, true, UL_ENV_REASON_DEFAULT_ALLOW, ENV_VALUE_NO_SLASH, false)
};

struct env_verdict {
	enum ul_env_source source;
	enum ul_env_decision decision;
	enum ul_env_reason reason;
	bool dangerous;
};

struct ul_env_audit {
	struct ul_env_audit_entry *entries;
	size_t nentries;
	size_t allocated;
	unsigned int kept_count;
	unsigned int removed_count;
	unsigned int dangerous_count;
};


struct ul_env_list {
	char	*name;
	char	*value;

	struct ul_env_list *next;
};

/*
 * Saves to the list and returns a pointer to the new head of the list.
 */
static struct ul_env_list *env_list_add( struct ul_env_list *ls0,
					 const char *name, size_t namesz,
					 const char *value, size_t valsz)
{
	struct ul_env_list *ls;

	ls = calloc(1, sizeof(struct ul_env_list) + namesz + valsz + 2);
	if (!ls)
		return ls0;

	ls->name = ((char *) ls) + sizeof(struct ul_env_list);
	ls->value = ls->name + namesz + 1;

	memcpy(ls->name, name, namesz);
	memcpy(ls->value, value, valsz);

	ls->next = ls0;
	return ls;
}

/*
 * Saves the @str (with the name=value string) to the @ls and returns a pointer
 * to the new head of the list.
 */
static struct ul_env_list *env_list_add_from_string(struct ul_env_list *ls,
						    const char *str)
{
	size_t namesz = 0, valsz = 0;
	const char *val;

	if (!str || !*str)
		return ls;

	val = strchr(str, '=');
	if (!val)
		return ls;
	namesz = val - str;
	if (!namesz)
		return ls;

	val++;
	valsz = strlen(val);

	return env_list_add(ls, str, namesz, val, valsz);
}

/*
 * Saves the @name and @value to @ls0 and returns a pointer to the new head of
 * the list.
 */
struct ul_env_list *env_list_add_variable(
				struct ul_env_list *ls,
				const char *name, const char *value)
{
	if (!name || !*name)
		return ls;

	return env_list_add(ls, name, strlen(name), value, value ? strlen(value) : 0);
}

/*
 * Calls getenv() and adds the result to the list.
 */
struct ul_env_list *env_list_add_getenv(struct ul_env_list *ls,
				const char *name, const char *dflt)
{
	const char *val;

	if (!name)
		return ls;

	val = getenv(name);
	if (!val)
		val= dflt;
	if (val)
		ls = env_list_add_variable(ls, name, val);
	return ls;
}

/*
 * Calls getenv() for each name (comma-separated) in @str and adds the results
 * to the list.
 */
struct ul_env_list *env_list_add_getenvs(struct ul_env_list *ls, const char *str)
{
	char **all, **name;

	if (!str)
		return ls;

	all = ul_strv_split(str, ",");
	if (!all)
		return ls;

	UL_STRV_FOREACH(name, all)
		ls = env_list_add_getenv(ls, *name, NULL);

	ul_strv_free(all);
	return ls;
}

/*
 * Like env_list_add_getenvs(), but reject variables that are not allowed by
 * the built-in policy or by the supplied whitelist.
 */
struct ul_env_list *env_list_add_getenvs_allowed(struct ul_env_list *ls,
				const char *str, enum ul_env_source source)
{
	char **all, **name;

	if (!str)
		return ls;

	all = ul_strv_split(str, ",");
	if (!all)
		return ls;

	UL_STRV_FOREACH(name, all) {
		const char *val = getenv(*name);

		if (val && ul_env_entry_is_allowed(*name, val, str, source))
			ls = env_list_add_variable(ls, *name, val);
	}

	ul_strv_free(all);
	return ls;
}

/*
 * Add one variable only when its name and value pass the policy.  For a
 * non-default source the name itself is treated as an explicit whitelist
 * entry.
 */
struct ul_env_list *env_list_add_getenv_allowed(struct ul_env_list *ls,
				const char *name, const char *dflt,
				enum ul_env_source source)
{
	const char *val;
	const char *wl = NULL;

	if (!name)
		return ls;

	val = getenv(name);
	if (!val)
		val = dflt;

	if (source != UL_ENV_SOURCE_DEFAULT && source != UL_ENV_SOURCE_NONE)
		wl = name;

	if (val && ul_env_entry_is_allowed(name, val, wl, source))
		ls = env_list_add_variable(ls, name, val);
	return ls;
}

/*
 * Use env_list_from_fd() to read environment from @fd.
 *
 * @fd must be /proc/<pid>/environ file.
 *
 * Returns NULL on error as well as for an empty environment; the caller tells
 * the two apart by errno, which is zero in the latter case.
*/
struct ul_env_list *env_list_from_fd(int fd)
{
	char *buf = NULL, *p, *end;
	ssize_t rc = 0;
	struct ul_env_list *ls = NULL;

	errno = 0;
	rc = ul_read_all_alloc(fd, &buf);
	if (rc < 1) {
		if (rc == 0)
			errno = 0;	/* empty file, not an error */
		return NULL;
	}
	buf[rc] = '\0';
	end = buf + rc;

	for (p = buf; p < end; p += strlen(p) + 1)
		ls = env_list_add_from_string(ls, p);

	free(buf);
	return ls;
}

/*
 * Use setenv() for all stuff in @ls.
 */
int env_list_setenv(struct ul_env_list *ls, int overwrite)
{
	int rc = 0;

	while (ls && rc == 0) {
		if (ls->name && ls->value)
			rc = setenv(ls->name, ls->value, overwrite);
		ls = ls->next;
	}
	return rc;
}

void env_list_free(struct ul_env_list *ls)
{
	while (ls) {
		struct ul_env_list *x = ls;
		ls = ls->next;
		free(x);
	}
}

static bool env_policy_match(const struct ul_env_policy_row *row,
			     const char *name, size_t name_len)
{
	if (row->match == ENV_MATCH_EXACT) {
		if (name_len != row->name_len)
			return false;
	} else if (name_len < row->name_len)
		return false;

	if (row->case_insensitive)
		return strncasecmp(name, row->name, row->name_len) == 0;
	return strncmp(name, row->name, row->name_len) == 0;
}

static const struct ul_env_policy_row *env_policy_lookup(const char *name,
							 size_t name_len)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(env_decision_table); i++) {
		const struct ul_env_policy_row *row = &env_decision_table[i];

		if (env_policy_match(row, name, name_len))
			return row;
	}
	return NULL;
}

static bool env_whitelist_has(const char *whitelist,
			      const char *name, size_t name_len)
{
	const char *p;

	if (!whitelist)
		return false;

	for (p = whitelist; *p; ) {
		const char *end = strchr(p, ',');
		const char *start = p;
		const char *stop = end ? end : p + strlen(p);

		while (start < stop && isspace((unsigned char) *start))
			start++;
		while (stop > start && isspace((unsigned char) stop[-1]))
			stop--;

		if ((size_t) (stop - start) == name_len
		    && strncmp(start, name, name_len) == 0)
			return true;

		if (!end)
			break;
		p = end + 1;
	}
	return false;
}

static bool env_value_ok(enum env_value_check check,
			 const char *value, size_t value_len)
{
	size_t i;

	if (check == ENV_VALUE_ANY)
		return true;

	for (i = 0; i < value_len; i++)
		if (value[i] == '/')
			return false;
	return true;
}

static void env_classify(const char *name, size_t name_len,
			 const char *value, size_t value_len,
			 const char *whitelist,
			 enum ul_env_source whitelist_source,
			 bool compat,
			 struct env_verdict *verdict)
{
	const struct ul_env_policy_row *row;
	bool listed;

	memset(verdict, 0, sizeof(*verdict));
	verdict->source = UL_ENV_SOURCE_NONE;
	verdict->decision = UL_ENV_DECISION_DENY;
	verdict->reason = UL_ENV_REASON_INVALID_ENTRY;

	if (!name || !name_len)
		return;

	listed = whitelist_source != UL_ENV_SOURCE_DEFAULT
	      && whitelist_source != UL_ENV_SOURCE_NONE
	      && env_whitelist_has(whitelist, name, name_len);

	verdict->source = UL_ENV_SOURCE_DEFAULT;
	row = env_policy_lookup(name, name_len);

	if (row) {
		verdict->reason = row->reason;
		verdict->dangerous = !row->allow
				  && row->reason == UL_ENV_REASON_DANGEROUS_NAME;

		if (!row->allow) {
			if (listed)
				verdict->source = whitelist_source;
			return;
		}

		if (!env_value_ok(row->value_check, value, value_len)) {
			verdict->reason = UL_ENV_REASON_INVALID_VALUE;
			if (listed)
				verdict->source = whitelist_source;
			return;
		}

		verdict->decision = UL_ENV_DECISION_ALLOW;
		verdict->reason = UL_ENV_REASON_DEFAULT_ALLOW;
		return;
	}

	if (listed) {
		verdict->decision = UL_ENV_DECISION_ALLOW;
		verdict->source = whitelist_source;
		verdict->reason = UL_ENV_REASON_CONFIG_ALLOW;
		return;
	}

	if (compat) {
		verdict->decision = UL_ENV_DECISION_ALLOW;
		verdict->reason = UL_ENV_REASON_COMPAT_ALLOW;
		return;
	}

	verdict->reason = UL_ENV_REASON_UNKNOWN_NAME;
}

const char *ul_env_source_name(enum ul_env_source source)
{
	switch (source) {
	case UL_ENV_SOURCE_DEFAULT:
		return "default";
	case UL_ENV_SOURCE_LOGINDEFS:
		return "login.defs";
	case UL_ENV_SOURCE_CMDLINE:
		return "command-line";
	case UL_ENV_SOURCE_PAM:
		return "PAM";
	case UL_ENV_SOURCE_NONE:
	default:
		return "none";
	}
}

const char *ul_env_reason_name(enum ul_env_reason reason)
{
	switch (reason) {
	case UL_ENV_REASON_DEFAULT_ALLOW:
		return "default allow";
	case UL_ENV_REASON_CONFIG_ALLOW:
		return "config allow";
	case UL_ENV_REASON_DANGEROUS_NAME:
		return "dangerous name";
	case UL_ENV_REASON_PROTECTED_NAME:
		return "protected name";
	case UL_ENV_REASON_UNKNOWN_NAME:
		return "not whitelisted";
	case UL_ENV_REASON_INVALID_VALUE:
		return "invalid value";
	case UL_ENV_REASON_DUPLICATE:
		return "duplicate";
	case UL_ENV_REASON_INVALID_ENTRY:
		return "invalid entry";
	case UL_ENV_REASON_COMPAT_ALLOW:
		return "compatibility allow";
	default:
		return "unknown";
	}
}

bool ul_env_name_is_dangerous(const char *name)
{
	size_t name_len, i;

	if (!name || !*name)
		return true;

	name_len = strcspn(name, "=");
	if (!name_len)
		return true;

	for (i = 0; i < ARRAY_SIZE(env_decision_table); i++) {
		const struct ul_env_policy_row *row = &env_decision_table[i];

		if (!row->allow && env_policy_match(row, name, name_len))
			return true;
	}
	return false;
}

bool ul_env_entry_is_allowed(const char *name, const char *value,
			     const char *whitelist,
			     enum ul_env_source whitelist_source)
{
	struct env_verdict verdict;

	env_classify(name, name ? strlen(name) : 0,
		     value ? value : "", value ? strlen(value) : 0,
		     whitelist, whitelist_source, false, &verdict);
	return verdict.decision == UL_ENV_DECISION_ALLOW;
}

static bool env_audit_reserve(struct ul_env_audit *audit)
{
	struct ul_env_audit_entry *entries;
	size_t allocated;

	if (audit->nentries < audit->allocated)
		return true;

	if (audit->allocated) {
		if (audit->allocated > SIZE_MAX / 2)
			return false;
		allocated = audit->allocated * 2;
	} else
		allocated = 16;

	if (allocated > SIZE_MAX / sizeof(*entries))
		return false;

	entries = realloc(audit->entries, allocated * sizeof(*entries));
	if (!entries)
		return false;

	audit->entries = entries;
	audit->allocated = allocated;
	return true;
}

static void env_audit_add(struct ul_env_audit *audit,
			  const char *name, size_t name_len,
			  size_t value_len,
			  const struct env_verdict *verdict)
{
	struct ul_env_audit_entry *entry;
	char *copy;

	if (!audit || !env_audit_reserve(audit))
		return;

	entry = &audit->entries[audit->nentries];
	copy = malloc(name_len + 1);
	if (!copy)
		return;

	if (name_len)
		memcpy(copy, name, name_len);
	copy[name_len] = '\0';

	entry->name = copy;
	entry->name_len = name_len;
	entry->value_len = value_len;
	entry->source = verdict->source;
	entry->decision = verdict->decision;
	entry->reason = verdict->reason;
	entry->dangerous = verdict->dangerous;

	audit->nentries++;
	if (verdict->decision == UL_ENV_DECISION_ALLOW)
		audit->kept_count++;
	else
		audit->removed_count++;
	if (verdict->dangerous)
		audit->dangerous_count++;
}

static bool env_entry_is_duplicate(char **start, char **end,
				   const char *name, size_t name_len)
{
	char **p;

	for (p = start; p < end; p++) {
		const char *eq = strchr(*p, '=');

		if (eq && (size_t) (eq - *p) == name_len
		    && strncmp(*p, name, name_len) == 0)
			return true;
	}
	return false;
}

struct ul_env_audit *ul_env_cleanup(struct ul_env_list **removed,
				    const char *whitelist,
				    enum ul_env_source whitelist_source,
				    unsigned int flags)
{
	struct ul_env_audit *audit = NULL;
	char **cur, **dst;

	if (flags & UL_ENV_CLEANUP_LOG)
		flags |= UL_ENV_CLEANUP_AUDIT;

	if (flags & UL_ENV_CLEANUP_AUDIT) {
		audit = calloc(1, sizeof(*audit));
		if (!audit)
			flags &= ~UL_ENV_CLEANUP_LOG;
	}

	if (!environ) {
		if (flags & UL_ENV_CLEANUP_LOG)
			ul_env_audit_log(audit);
		return audit;
	}

	dst = environ;
	for (cur = environ; *cur; cur++) {
		const char *entry = *cur;
		const char *eq = strchr(entry, '=');
		const char *value;
		size_t name_len, value_len;
		struct env_verdict verdict;
		bool keep;

		if (!eq || eq == entry) {
			name_len = strlen(entry);
			value = "";
			value_len = 0;
			memset(&verdict, 0, sizeof(verdict));
			verdict.source = UL_ENV_SOURCE_NONE;
			verdict.decision = UL_ENV_DECISION_DENY;
			verdict.reason = UL_ENV_REASON_INVALID_ENTRY;
		} else {
			name_len = eq - entry;
			value = eq + 1;
			value_len = strlen(value);
			env_classify(entry, name_len, value, value_len,
				     whitelist, whitelist_source,
				     flags & UL_ENV_CLEANUP_COMPAT, &verdict);
		}

		keep = verdict.decision == UL_ENV_DECISION_ALLOW;
		if (keep && env_entry_is_duplicate(environ, dst, entry, name_len)) {
			verdict.decision = UL_ENV_DECISION_DENY;
			verdict.reason = UL_ENV_REASON_DUPLICATE;
			verdict.dangerous = false;
			keep = false;
		}

		if (keep)
			*dst++ = *cur;
		else if (removed)
			*removed = env_list_add_from_string(*removed, entry);

		env_audit_add(audit, entry, name_len, value_len, &verdict);
	}
	*dst = NULL;

	if (flags & UL_ENV_CLEANUP_LOG)
		ul_env_audit_log(audit);

	return audit;
}

void ul_env_audit_free(struct ul_env_audit *audit)
{
	size_t i;

	if (!audit)
		return;

	for (i = 0; i < audit->nentries; i++)
		free((char *) audit->entries[i].name);
	free(audit->entries);
	free(audit);
}

size_t ul_env_audit_count(const struct ul_env_audit *audit)
{
	return audit ? audit->nentries : 0;
}

const struct ul_env_audit_entry *ul_env_audit_get(
				const struct ul_env_audit *audit, size_t idx)
{
	if (!audit || idx >= audit->nentries)
		return NULL;
	return &audit->entries[idx];
}

unsigned int ul_env_audit_kept_count(const struct ul_env_audit *audit)
{
	return audit ? audit->kept_count : 0;
}

unsigned int ul_env_audit_removed_count(const struct ul_env_audit *audit)
{
	return audit ? audit->removed_count : 0;
}

unsigned int ul_env_audit_dangerous_count(const struct ul_env_audit *audit)
{
	return audit ? audit->dangerous_count : 0;
}

void ul_env_audit_log(const struct ul_env_audit *audit)
{
	size_t i;
	unsigned int shown = 0;

	if (!audit || !audit->removed_count)
		return;

	syslog(LOG_WARNING,
	       "%s: environment cleanup: kept=%u removed=%u dangerous=%u",
	       program_invocation_short_name, audit->kept_count,
	       audit->removed_count, audit->dangerous_count);

	for (i = 0; i < audit->nentries && shown < 16; i++) {
		const struct ul_env_audit_entry *entry = &audit->entries[i];

		if (entry->decision != UL_ENV_DECISION_DENY)
			continue;
		if (entry->reason != UL_ENV_REASON_DANGEROUS_NAME
		    && entry->reason != UL_ENV_REASON_PROTECTED_NAME)
			continue;

		syslog(LOG_WARNING,
		       "%s: removed environment variable '%s' (%s, source=%s)",
		       program_invocation_short_name,
		       entry->name_len ? entry->name : "(invalid)",
		       ul_env_reason_name(entry->reason),
		       ul_env_source_name(entry->source));
		shown++;
	}
}

/*
 * Removes unwanted variables from environ[]. If @org is not NULL than stores
 * unwanted variables to the list.
 */
void __sanitize_env(struct ul_env_list **org)
{
	unsigned int flags = 0;
	struct ul_env_audit *audit;

	if (is_privileged_execution())
		flags = UL_ENV_CLEANUP_AUDIT | UL_ENV_CLEANUP_LOG;

	audit = ul_env_cleanup(org, NULL, UL_ENV_SOURCE_DEFAULT, flags);
	ul_env_audit_free(audit);
}

void sanitize_env(void)
{
	unsigned int flags = 0;
	struct ul_env_audit *audit;

	if (is_privileged_execution())
		flags = UL_ENV_CLEANUP_AUDIT | UL_ENV_CLEANUP_LOG;

	audit = ul_env_cleanup(NULL, NULL, UL_ENV_SOURCE_DEFAULT, flags);
	ul_env_audit_free(audit);
}

char *safe_getenv(const char *arg)
{
	if (is_privileged_execution())
		return NULL;
#ifdef HAVE_PRCTL
	if (prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) == 0)
		return NULL;
#else
#if (defined(linux) && defined(SYS_prctl))
	if (syscall(SYS_prctl, PR_GET_DUMPABLE, 0, 0, 0, 0) == 0)
		return NULL;
#endif
#endif
#ifdef HAVE_SECURE_GETENV
return secure_getenv(arg);
#elif HAVE___SECURE_GETENV
	return __secure_getenv(arg);
#else
	return getenv(arg);
#endif
}

#ifdef TEST_PROGRAM_ENV
/*
 * Sizes of name=value strings (without the terminating zero) for
 * test_from_fd(); the totals are around the read buffer size.
 */
static const size_t from_fd_small[] = { 3, 7, 5 };
static const size_t from_fd_1k[] = { 600, 421 };
static const size_t from_fd_4k[] = { 3000, 1093 };
static const size_t from_fd_over_1k[] = { 4, 900, 118 };

/*
 * Read @n variables of the given sizes from a pipe by env_list_from_fd() and
 * check that every variable comes back exactly once and nothing else does.
 */
static int test_from_fd(const size_t *sizes, size_t n)
{
	struct ul_env_list *ls, *x;
	size_t i, total = 0, count = 0;
	char *buf, *p, *seen;
	int fds[2], rc = 0;

	for (i = 0; i < n; i++)
		total += sizes[i] + 1;

	p = buf = malloc(total);
	seen = calloc(n, 1);
	if (!buf || !seen || pipe(fds) != 0)
		err(EXIT_FAILURE, "test setup failed");

	for (i = 0; i < n; i++) {
		int len = sprintf(p, "V%zu=", i);

		memset(p + len, 'x', sizes[i] - len);
		p += sizes[i];
		*p++ = '\0';
	}
	if (ul_write_all(fds[1], buf, total) != 0)
		err(EXIT_FAILURE, "test setup failed");
	close(fds[1]);

	ls = env_list_from_fd(fds[0]);
	close(fds[0]);

	for (x = ls; x; x = x->next) {
		size_t idx;

		count++;
		if (sscanf(x->name, "V%zu", &idx) != 1 || idx >= n || seen[idx]
		    || strlen(x->name) + 1 + strlen(x->value) != sizes[idx]) {
			warnx("from_fd: unexpected variable '%s'", x->name);
			rc = 1;
			continue;
		}
		seen[idx] = 1;
	}
	if (count != n) {
		warnx("from_fd: got %zu variables, expected %zu", count, n);
		rc = 1;
	}

	env_list_free(ls);
	free(seen);
	free(buf);
	return rc;
}

/*
 * An empty environment is not an error. Check that env_list_from_fd() says so
 * with errno, this is how nsenter(1) tells the two cases apart.
 */
static int test_from_fd_empty(void)
{
	struct ul_env_list *ls;
	int fds[2], rc = 0;

	if (pipe(fds) != 0)
		err(EXIT_FAILURE, "test setup failed");
	close(fds[1]);

	ls = env_list_from_fd(fds[0]);
	close(fds[0]);

	if (ls) {
		warnx("from_fd: empty input returned variables");
		rc = 1;
	}
	if (errno) {
		warnx("from_fd: empty input reported error %d", errno);
		rc = 1;
	}

	env_list_free(ls);
	return rc;
}

static size_t test_env_count(char **env)
{
	size_t count = 0;

	while (env && env[count])
		count++;
	return count;
}

static bool test_env_has(char **env, const char *entry)
{
	size_t i;

	for (i = 0; env && env[i]; i++)
		if (strcmp(env[i], entry) == 0)
			return true;
	return false;
}

static const struct ul_env_audit_entry *test_audit_find(
				const struct ul_env_audit *audit,
				const char *name, size_t occurrence)
{
	size_t i;

	for (i = 0; i < ul_env_audit_count(audit); i++) {
		const struct ul_env_audit_entry *entry = ul_env_audit_get(audit, i);

		if (entry && entry->name && strcmp(entry->name, name) == 0) {
			if (occurrence == 0)
				return entry;
			occurrence--;
		}
	}
	return NULL;
}

static int test_policy(void)
{
	char *testenv[] = {
		"LANG=C",
		"LANG=POSIX",
		"LC_ALL=en_US.UTF-8",
		"LC_ALL=../../evil",
		"lc_all=../../evil",
		"TERM=",
		"TERM=xterm",
		"LD_PRELOAD=/tmp/x.so",
		"ld_preload=/tmp/x.so",
		"Ld_Preload=",
		"UL_TEST_UNKNOWN=x",
		"BASH_FUNC_x%%=() { :; }",
		"NO_COLOR=",
		"PATH=/tmp",
		"HOme=/tmp",
		"LANG=../../evil",
		"BROKEN",
		"=bad",
		NULL
	};
	char **saved_environ = environ;
	struct ul_env_audit *audit;
	const struct ul_env_audit_entry *entry;
	int rc = 0;

	environ = testenv;
	audit = ul_env_cleanup(NULL, NULL, UL_ENV_SOURCE_DEFAULT,
			       UL_ENV_CLEANUP_AUDIT);
	if (!audit)
		err(EXIT_FAILURE, "test setup failed");

	if (test_env_count(environ) != 4
	    || !test_env_has(environ, "LANG=C")
	    || !test_env_has(environ, "LC_ALL=en_US.UTF-8")
	    || !test_env_has(environ, "TERM=")
	    || !test_env_has(environ, "NO_COLOR=")) {
		warnx("policy: unexpected surviving environment");
		rc = 1;
	}
	if (ul_env_audit_count(audit) != 18
	    || ul_env_audit_kept_count(audit) != 4
	    || ul_env_audit_removed_count(audit) != 14
	    || ul_env_audit_dangerous_count(audit) != 4) {
		warnx("policy: unexpected audit summary");
		rc = 1;
	}

	entry = test_audit_find(audit, "LD_PRELOAD", 0);
	if (!entry || entry->decision != UL_ENV_DECISION_DENY
	    || entry->reason != UL_ENV_REASON_DANGEROUS_NAME
	    || !entry->dangerous) {
		warnx("policy: LD_PRELOAD was not identified as dangerous");
		rc = 1;
	}
	entry = test_audit_find(audit, "ld_preload", 0);
	if (!entry || entry->decision != UL_ENV_DECISION_DENY
	    || entry->reason != UL_ENV_REASON_DANGEROUS_NAME) {
		warnx("policy: case variant of LD_PRELOAD was not rejected");
		rc = 1;
	}
	entry = test_audit_find(audit, "LANG", 1);
	if (!entry || entry->reason != UL_ENV_REASON_DUPLICATE) {
		warnx("policy: duplicate LANG was not rejected");
		rc = 1;
	}
	entry = test_audit_find(audit, "LANG", 2);
	if (!entry || entry->reason != UL_ENV_REASON_INVALID_VALUE) {
		warnx("policy: tampered LANG value was not rejected");
		rc = 1;
	}
	entry = test_audit_find(audit, "UL_TEST_UNKNOWN", 0);
	if (!entry || entry->reason != UL_ENV_REASON_UNKNOWN_NAME) {
		warnx("policy: unknown variable was not rejected by default");
		rc = 1;
	}
	entry = test_audit_find(audit, "TERM", 0);
	if (!entry || entry->decision != UL_ENV_DECISION_ALLOW
	    || entry->value_len != 0) {
		warnx("policy: empty TERM value was not preserved");
		rc = 1;
	}
	entry = test_audit_find(audit, "HOme", 0);
	if (!entry || entry->reason != UL_ENV_REASON_PROTECTED_NAME) {
		warnx("policy: protected variable case variant was not rejected");
		rc = 1;
	}

	ul_env_audit_free(audit);
	environ = saved_environ;
	return rc;
}

static int test_whitelist(void)
{
	static const char whitelist[] =
		"UL_TEST_CONFIG,LD_PRELOAD,LANG,lc_test";
	char *testenv[] = {
		"UL_TEST_CONFIG=",
		"UL_TEST_CONFIG=evil",
		"LD_PRELOAD=/tmp/x.so",
		"ld_preload=",
		"LANG=../../evil",
		"lc_test=1",
		"HOME=/tmp",
		"UL_TEST_CONFIG=x",
		"UL_TEST_CONFIG2=",
		NULL
	};
	char **saved_environ = environ;
	struct ul_env_audit *audit;
	const struct ul_env_audit_entry *entry;
	int rc = 0;

	if (!ul_env_entry_is_allowed("UL_TEST_CONFIG", "", whitelist,
				     UL_ENV_SOURCE_CMDLINE)
	    || !ul_env_entry_is_allowed("lc_test", "1", whitelist,
					UL_ENV_SOURCE_CMDLINE)
	    || ul_env_entry_is_allowed("HOME", "/tmp", whitelist,
				       UL_ENV_SOURCE_CMDLINE)
	    || ul_env_entry_is_allowed("LD_PRELOAD", "/tmp/x.so", whitelist,
				       UL_ENV_SOURCE_CMDLINE)
	    || ul_env_entry_is_allowed("LANG", "../../evil", whitelist,
				       UL_ENV_SOURCE_CMDLINE)) {
		warnx("whitelist: policy helper returned wrong decisions");
		rc = 1;
	}

	environ = testenv;
	audit = ul_env_cleanup(NULL, whitelist, UL_ENV_SOURCE_CMDLINE,
			       UL_ENV_CLEANUP_AUDIT);
	if (!audit)
		err(EXIT_FAILURE, "test setup failed");

	if (test_env_count(environ) != 2
	    || !test_env_has(environ, "UL_TEST_CONFIG=")
	    || !test_env_has(environ, "lc_test=1")) {
		warnx("whitelist: unexpected surviving environment");
		rc = 1;
	}

	entry = test_audit_find(audit, "UL_TEST_CONFIG", 0);
	if (!entry || entry->decision != UL_ENV_DECISION_ALLOW
	    || entry->source != UL_ENV_SOURCE_CMDLINE
	    || entry->reason != UL_ENV_REASON_CONFIG_ALLOW) {
		warnx("whitelist: configuration allow was not audited");
		rc = 1;
	}
	entry = test_audit_find(audit, "LD_PRELOAD", 0);
	if (!entry || entry->reason != UL_ENV_REASON_DANGEROUS_NAME
	    || entry->source != UL_ENV_SOURCE_CMDLINE) {
		warnx("whitelist: dangerous variable was not rejected");
		rc = 1;
	}
	entry = test_audit_find(audit, "LANG", 0);
	if (!entry || entry->reason != UL_ENV_REASON_INVALID_VALUE) {
		warnx("whitelist: tampered whitelisted value was not rejected");
		rc = 1;
	}

	ul_env_audit_free(audit);
	environ = saved_environ;
	return rc;
}

static int test_remove_restore(void)
{
	static const char *bad_names[] = {
		"BASH_ENV", "ENV", "HOME", "IFS", "KRB_CONF",
		"LD_PRELOAD", "LD_LIBRARY_PATH", "LIBPATH", "MAIL",
		"NLSPATH", "PATH", "SHELL", "SHLIB_PATH", NULL
	};
	int retval = EXIT_SUCCESS;
	struct ul_env_list *removed = NULL;
	size_t i;

	/* define env. */
	for (i = 0; bad_names[i]; i++)
		setenv(bad_names[i], "abc", 1);
	setenv("LANG", "../../evil", 1);
	setenv("LC_ALL", "../../evil", 1);

	/* removed */
	__sanitize_env(&removed);

	/* check removal */
	for (i = 0; bad_names[i]; i++) {
		if (getenv(bad_names[i])) {
			warnx("%s was not removed", bad_names[i]);
			retval = EXIT_FAILURE;
		}
	}
	if (getenv("LANG")) {
		warnx("LANG with '/' was not removed");
		retval = EXIT_FAILURE;
	}
	if (getenv("LC_ALL")) {
		warnx("LC_ALL with '/' was not removed");
		retval = EXIT_FAILURE;
	}

	/* restore removed */
	env_list_setenv(removed, 0);

	/* check restore */
	for (i = 0; bad_names[i]; i++) {
		if (!getenv(bad_names[i])) {
			warnx("%s was not restored", bad_names[i]);
			retval = EXIT_FAILURE;
		}
	}

	env_list_free(removed);
	return retval;
}

static int test_sanitize_wrapper(void)
{
	char *testenv[] = {
		"LANG=C",
		"TERM=",
		"UL_TEST_UNKNOWN=x",
		"LD_PRELOAD=/tmp/x.so",
		NULL
	};
	char **saved_environ = environ;
	int rc = 0;

	environ = testenv;
	sanitize_env();
	if (test_env_count(environ) != 2
	    || !test_env_has(environ, "LANG=C")
	    || !test_env_has(environ, "TERM=")) {
		warnx("sanitize_env: strict default-deny policy was not applied");
		rc = 1;
	}
	environ = saved_environ;
	return rc;
}

static int test_performance(void)
{
#define ENV_PERF_ITERATIONS 10000
	static char *template_env[] = {
		"LANG=C", "LC_ALL=C", "TERM=xterm", "NO_COLOR=",
		"X0=1", "X1=1", "X2=1", "X3=1", "X4=1", "X5=1",
		"X6=1", "X7=1", "X8=1", "X9=1", "X10=1", NULL
	};
	char *work[ARRAY_SIZE(template_env)];
	char **saved_environ = environ;
	struct timespec start, end;
	long elapsed_ms;
	unsigned int i;
	int rc = 0;

	clock_gettime(CLOCK_MONOTONIC, &start);
	for (i = 0; i < ENV_PERF_ITERATIONS; i++) {
		memcpy(work, template_env, sizeof(template_env));
		environ = work;
		ul_env_audit_free(ul_env_cleanup(NULL, NULL,
					UL_ENV_SOURCE_DEFAULT, 0));
	}
	clock_gettime(CLOCK_MONOTONIC, &end);
	environ = saved_environ;

	elapsed_ms = (end.tv_sec - start.tv_sec) * 1000
		   + (end.tv_nsec - start.tv_nsec) / 1000000;
	if (elapsed_ms > 100) {
		warnx("performance: %d cleanups took %ld ms", ENV_PERF_ITERATIONS,
		      elapsed_ms);
		rc = 1;
	}
	return rc;
}

int main(void)
{
	int retval = EXIT_SUCCESS;

	if (!ul_env_name_is_dangerous("ld_preload")
	    || !ul_env_name_is_dangerous("Ld_Preload")
	    || ul_env_name_is_dangerous("TERM")
	    || !ul_env_name_is_dangerous("HOME")) {
		warnx("name classification returned wrong result");
		retval = EXIT_FAILURE;
	}
	if (test_policy() || test_whitelist() || test_sanitize_wrapper()
	    || test_remove_restore() || test_performance())
		retval = EXIT_FAILURE;

	/* read environment from fd */
	if (test_from_fd(from_fd_small, ARRAY_SIZE(from_fd_small))
	    || test_from_fd(from_fd_1k, ARRAY_SIZE(from_fd_1k))
	    || test_from_fd(from_fd_4k, ARRAY_SIZE(from_fd_4k))
	    || test_from_fd(from_fd_over_1k, ARRAY_SIZE(from_fd_over_1k))
	    || test_from_fd_empty())
		retval = EXIT_FAILURE;

	return retval;
}
#endif
