/*
 * environ[] array cleanup code and getenv() wrappers
 *
 * No copyright is claimed.  This code is in the public domain; do with
 * it what you wish.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

static char * const forbid[] = {
	"BASH_ENV=",    /* GNU creeping featurism strikes again... */
	"ENV=",
	"HOME=",
	"IFS=",
	"KRB_CONF=",
	"LD_",	  /* anything with the LD_ prefix */
	"LIBPATH=",
	"MAIL=",
	"NLSPATH=",
	"PATH=",
	"SHELL=",
	"SHLIB_PATH=",
	(char *) 0
};

/* these are allowed, but with no slashes inside
   (to work around security problems in GNU gettext) */
static char * const noslash[] = {
	"LANG=",
	"LANGUAGE=",
	"LC_",	  /* anything with the LC_ prefix */
	(char *) 0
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

/*
 * Returns the number of bytes of the well-formed UTF-8 sequence starting
 * at @p, or 0 if the sequence is invalid. Never reads past the
 * terminating zero; an incomplete sequence at the end of the string is
 * invalid.
 */
static size_t env_utf8_seqlen(const unsigned char *p)
{
	if (*p < 0x80)
		return 1;
	if (*p >= 0xc2 && *p <= 0xdf) {
		if ((p[1] & 0xc0) == 0x80)
			return 2;
		return 0;
	}
	if (*p >= 0xe0 && *p <= 0xef) {
		if ((p[1] & 0xc0) != 0x80 || (p[2] & 0xc0) != 0x80)
			return 0;
		if (*p == 0xe0 && p[1] < 0xa0)	/* overlong */
			return 0;
		if (*p == 0xed && p[1] >= 0xa0)	/* surrogate */
			return 0;
		return 3;
	}
	if (*p >= 0xf0 && *p <= 0xf4) {
		if ((p[1] & 0xc0) != 0x80 || (p[2] & 0xc0) != 0x80
		    || (p[3] & 0xc0) != 0x80)
			return 0;
		if (*p == 0xf0 && p[1] < 0x90)	/* overlong */
			return 0;
		if (*p == 0xf4 && p[1] > 0x8f)	/* beyond U+10FFFF */
			return 0;
		return 4;
	}
	return 0;
}

/*
 * Returns non-zero if @s is well-formed UTF-8 (ASCII is a subset).
 */
static int env_value_encoding_ok(const char *s)
{
	const unsigned char *p = (const unsigned char *) s;
	size_t n;

	while (*p) {
		n = env_utf8_seqlen(p);
		if (n == 0)
			return 0;
		p += n;
	}
	return 1;
}

/*
 * Returns the length in bytes of @s capped at @max, shortened as needed
 * so that a multi-byte UTF-8 sequence is never split.
 */
static size_t env_utf8_trunc_len(const char *s, size_t max)
{
	const unsigned char *p = (const unsigned char *) s;
	size_t len = 0, n;

	while (len < max && p[len]) {
		n = env_utf8_seqlen(p + len);
		if (n == 0 || len + n > max)
			break;
		len += n;
	}
	return len;
}

/*
 * Validates one environment variable and fills @verdict (if not NULL)
 * with the name, lengths, encoding status and the disposition. Returns
 * the disposition (UL_ENV_ACCEPT, UL_ENV_TRUNCATE or UL_ENV_REJECT).
 */
int ul_env_check(const char *name, const char *value,
		 struct ul_env_verdict *verdict)
{
	struct ul_env_verdict v;

	v.name = name;
	v.name_len = name ? strlen(name) : 0;
	v.value_len = value ? strlen(value) : 0;
	v.encoding_ok = 1;
	v.action = UL_ENV_ACCEPT;

	if (!name || v.name_len == 0 || v.name_len > UL_ENV_NAME_MAX
	    || strchr(name, '='))
		v.action = UL_ENV_REJECT;
	else if (value && !env_value_encoding_ok(value)) {
		v.encoding_ok = 0;
		v.action = UL_ENV_REJECT;
	} else if (v.value_len > UL_ENV_VALUE_MAX)
		v.action = UL_ENV_TRUNCATE;

	if (verdict)
		*verdict = v;
	return v.action;
}

/*
 * Like ul_env_check(), but takes one "name=value" string.
 */
int ul_env_check_string(const char *str, struct ul_env_verdict *verdict)
{
	const char *val;
	char buf[UL_ENV_NAME_MAX + 1];
	size_t namesz;

	if (!str)
		return ul_env_check(NULL, NULL, verdict);

	val = strchr(str, '=');
	if (!val)
		return ul_env_check(NULL, NULL, verdict);

	namesz = val - str;
	if (namesz > UL_ENV_NAME_MAX) {
		struct ul_env_verdict v = {
			.name		= str,
			.name_len	= namesz,
			.value_len	= strlen(val + 1),
			.encoding_ok	= 1,
			.action		= UL_ENV_REJECT,
		};
		if (verdict)
			*verdict = v;
		return v.action;
	}

	memcpy(buf, str, namesz);
	buf[namesz] = '\0';
	return ul_env_check(buf, val + 1, verdict);
}

/*
 * Like env_list_setenv(), but validates each variable with ul_env_check()
 * first: rejected variables are skipped, overlong values are truncated at
 * a UTF-8 boundary. Intended to be the last step before the environment
 * is handed over to a child process.
 */
int env_list_setenv_checked(struct ul_env_list *ls, int overwrite)
{
	int rc = 0;

	while (ls && rc == 0) {
		if (ls->name && ls->value) {
			switch (ul_env_check(ls->name, ls->value, NULL)) {
			case UL_ENV_REJECT:
				warnx(_("rejected invalid environment variable: %s"),
				      ls->name);
				break;
			case UL_ENV_TRUNCATE: {
				char buf[UL_ENV_VALUE_MAX + 1];
				size_t len;

				len = env_utf8_trunc_len(ls->value, UL_ENV_VALUE_MAX);
				memcpy(buf, ls->value, len);
				buf[len] = '\0';
				rc = setenv(ls->name, buf, overwrite);
				break;
			}
			default:
				rc = setenv(ls->name, ls->value, overwrite);
				break;
			}
		}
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

/*
 * Removes unwanted variables from environ[]. If @org is not NULL than stores
 * unwnated variables to the list.
 */
void __sanitize_env(struct ul_env_list **org)
{
	char **envp = environ;
	char * const *bad;
	char **cur;
	int last = 0;

	for (cur = envp; *cur; cur++)
		last++;

	for (cur = envp; *cur; cur++) {
		for (bad = forbid; *bad; bad++) {
			if (strncmp(*cur, *bad, strlen(*bad)) == 0) {
				if (org)
					*org = env_list_add_from_string(*org, *cur);
				last = ul_remove_entry(envp, cur - envp, last);
				cur--;
				break;
			}
		}
	}

	for (cur = envp; *cur; cur++) {
		for (bad = noslash; *bad; bad++) {
			if (strncmp(*cur, *bad, strlen(*bad)) != 0)
				continue;
			if (!strchr(*cur, '/'))
				continue;  /* OK */
			if (org)
				*org = env_list_add_from_string(*org, *cur);
			last = ul_remove_entry(envp, cur - envp, last);
			cur--;
			break;
		}
	}
}

void sanitize_env(void)
{
	__sanitize_env(NULL);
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
#include <time.h>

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

/*
 * One ul_env_check() call must yield the expected disposition.
 */
static int test_check_one(const char *name, const char *value, int expect)
{
	struct ul_env_verdict v;
	int rc;

	rc = ul_env_check(name, value, &v);
	if (rc != expect || v.action != expect) {
		warnx("check: '%s' got disposition %d, expected %d",
		      name ? name : "(null)", rc, expect);
		return 1;
	}
	if (expect == UL_ENV_REJECT && value && !env_value_encoding_ok(value)
	    && v.encoding_ok) {
		warnx("check: '%s' invalid encoding not reported", name);
		return 1;
	}
	return 0;
}

/*
 * Edge cases: invalid bytes in the value, value exactly at the length
 * limit, value one byte over the limit, empty value, malformed names.
 */
static int test_check_limits(void)
{
	char *name, *value;
	size_t i;
	int rc = 0;

	name = malloc(UL_ENV_NAME_MAX + 2);
	value = malloc(UL_ENV_VALUE_MAX + 3);
	if (!name || !value)
		err(EXIT_FAILURE, "test setup failed");

	/* value with invalid bytes (lone continuation byte, 0xff) */
	rc |= test_check_one("UL_T_BADENC1", "abc\x80xyz", UL_ENV_REJECT);
	rc |= test_check_one("UL_T_BADENC2", "abc\xff" "xyz", UL_ENV_REJECT);
	/* truncated multi-byte sequence at the end of the value */
	rc |= test_check_one("UL_T_BADENC3", "abc\xc3", UL_ENV_REJECT);
	/* overlong encoding and surrogate */
	rc |= test_check_one("UL_T_BADENC4", "a\xe0\x80\x80" "b", UL_ENV_REJECT);
	rc |= test_check_one("UL_T_BADENC5", "a\xed\xa0\x80" "b", UL_ENV_REJECT);

	/* valid UTF-8 and plain ASCII pass */
	rc |= test_check_one("UL_T_UTF8", "h\xc3\xa9llo w\xc3\xb6rld", UL_ENV_ACCEPT);
	rc |= test_check_one("UL_T_ASCII", "plain value", UL_ENV_ACCEPT);

	/* empty value is valid */
	rc |= test_check_one("UL_T_EMPTY", "", UL_ENV_ACCEPT);
	rc |= test_check_one("UL_T_NULLVAL", NULL, UL_ENV_ACCEPT);

	/* value exactly at the limit passes, one byte over is truncated */
	memset(value, 'x', UL_ENV_VALUE_MAX + 2);
	value[UL_ENV_VALUE_MAX] = '\0';
	rc |= test_check_one("UL_T_MAXVAL", value, UL_ENV_ACCEPT);
	value[UL_ENV_VALUE_MAX] = 'x';
	value[UL_ENV_VALUE_MAX + 1] = '\0';
	rc |= test_check_one("UL_T_OVERVAL", value, UL_ENV_TRUNCATE);

	/* name exactly at the limit passes, one byte over is rejected */
	memset(name, 'n', UL_ENV_NAME_MAX + 1);
	name[UL_ENV_NAME_MAX] = '\0';
	rc |= test_check_one(name, "x", UL_ENV_ACCEPT);
	name[UL_ENV_NAME_MAX] = 'n';
	name[UL_ENV_NAME_MAX + 1] = '\0';
	rc |= test_check_one(name, "x", UL_ENV_REJECT);

	/* empty, missing or malformed name */
	rc |= test_check_one("", "x", UL_ENV_REJECT);
	rc |= test_check_one(NULL, "x", UL_ENV_REJECT);
	rc |= test_check_one("UL_T_EQ=NAME", "x", UL_ENV_REJECT);

	/* truncation must not split a multi-byte UTF-8 sequence */
	memset(value, 'a', UL_ENV_VALUE_MAX - 1);
	value[UL_ENV_VALUE_MAX - 1] = '\xc3';
	value[UL_ENV_VALUE_MAX] = '\xa9';	/* one 2-byte char at the edge */
	value[UL_ENV_VALUE_MAX + 1] = 'b';
	value[UL_ENV_VALUE_MAX + 2] = '\0';
	i = env_utf8_trunc_len(value, UL_ENV_VALUE_MAX);
	if (i != UL_ENV_VALUE_MAX - 1) {
		warnx("check: UTF-8 truncation to %zu, expected %d",
		      i, UL_ENV_VALUE_MAX - 1);
		rc = 1;
	}

	free(name);
	free(value);
	return rc;
}

/*
 * env_list_setenv_checked() applies dispositions: rejected variables are
 * skipped, overlong values truncated, duplicate names follow the
 * overwrite flag.
 */
static int test_setenv_checked(void)
{
	struct ul_env_list *ls = NULL;
	char *value;
	const char *p;
	int rc = 0;

	value = malloc(UL_ENV_VALUE_MAX + 2);
	if (!value)
		err(EXIT_FAILURE, "test setup failed");

	/* rejected variable must not reach the environment */
	ls = env_list_add_variable(ls, "UL_T_SC_BAD", "abc\xffxyz");
	if (env_list_setenv_checked(ls, 1) != 0) {
		warnx("setenv_checked: failed on rejected variable");
		rc = 1;
	}
	if (getenv("UL_T_SC_BAD")) {
		warnx("setenv_checked: rejected variable was set");
		rc = 1;
	}
	env_list_free(ls);
	ls = NULL;

	/* overlong value is truncated to the limit */
	memset(value, 'x', UL_ENV_VALUE_MAX + 1);
	value[UL_ENV_VALUE_MAX + 1] = '\0';
	ls = env_list_add_variable(ls, "UL_T_SC_TRUNC", value);
	if (env_list_setenv_checked(ls, 1) != 0) {
		warnx("setenv_checked: failed on truncated variable");
		rc = 1;
	}
	p = getenv("UL_T_SC_TRUNC");
	if (!p || strlen(p) != UL_ENV_VALUE_MAX) {
		warnx("setenv_checked: truncated value has length %zu, expected %d",
		      p ? strlen(p) : 0, UL_ENV_VALUE_MAX);
		rc = 1;
	}

	/* duplicate names: with overwrite the first list entry wins */
	ls = env_list_add_variable(ls, "UL_T_SC_DUP", "first");
	ls = env_list_add_variable(ls, "UL_T_SC_DUP", "second");
	if (env_list_setenv_checked(ls, 1) != 0) {
		warnx("setenv_checked: failed on duplicate names");
		rc = 1;
	}
	p = getenv("UL_T_SC_DUP");
	if (!p || strcmp(p, "first") != 0) {
		warnx("setenv_checked: duplicate name resolved to '%s'",
		      p ? p : "(null)");
		rc = 1;
	}

	/* empty value passes through */
	ls = env_list_add_variable(ls, "UL_T_SC_EMPTY", "");
	if (env_list_setenv_checked(ls, 1) != 0) {
		warnx("setenv_checked: failed on empty value");
		rc = 1;
	}
	p = getenv("UL_T_SC_EMPTY");
	if (!p || *p) {
		warnx("setenv_checked: empty value came back as '%s'",
		      p ? p : "(null)");
		rc = 1;
	}

	unsetenv("UL_T_SC_BAD");
	unsetenv("UL_T_SC_TRUNC");
	unsetenv("UL_T_SC_DUP");
	unsetenv("UL_T_SC_EMPTY");
	env_list_free(ls);
	free(value);
	return rc;
}

/*
 * Performance gate: validating 10000 variables must take less than
 * 100 ms.
 */
#define PERF_NVARS	10000
#define PERF_LIMIT_MS	100

static int test_check_perf(void)
{
	struct timespec start, end;
	char **vars;
	size_t i;
	long ms;
	int sum = 0, rc = 0;

	vars = malloc(PERF_NVARS * sizeof(char *));
	if (!vars)
		err(EXIT_FAILURE, "test setup failed");
	for (i = 0; i < PERF_NVARS; i++) {
		vars[i] = malloc(128);
		if (!vars[i])
			err(EXIT_FAILURE, "test setup failed");
		snprintf(vars[i], 128, "UL_PERF_%06zu=v%072zu", i, i);
	}

	clock_gettime(CLOCK_MONOTONIC, &start);
	for (i = 0; i < PERF_NVARS; i++)
		sum += ul_env_check_string(vars[i], NULL);
	clock_gettime(CLOCK_MONOTONIC, &end);

	ms = (end.tv_sec - start.tv_sec) * 1000
	   + (end.tv_nsec - start.tv_nsec) / 1000000;
	if (ms > PERF_LIMIT_MS) {
		warnx("perf: %d checks took %ld ms, limit is %d ms",
		      PERF_NVARS, ms, PERF_LIMIT_MS);
		rc = 1;
	}
	if (sum != 0) {
		warnx("perf: unexpected disposition for generated variables");
		rc = 1;
	}

	for (i = 0; i < PERF_NVARS; i++)
		free(vars[i]);
	free(vars);
	return rc;
}

int main(void)
{
	char *const *bad;
	char copy[32];
	char *p;
	int retval = EXIT_SUCCESS;
	struct ul_env_list *removed = NULL;

	/* define env. */
	for (bad = forbid; *bad; bad++) {
		strcpy(copy, *bad);
		p = strchr(copy, '=');
		if (p)
			*p = '\0';
		setenv(copy, "abc", 1);
	}

	/* removed */
	__sanitize_env(&removed);

	/* check removal */
	for (bad = forbid; *bad; bad++) {
		strcpy(copy, *bad);
		p = strchr(copy, '=');
		if (p)
			*p = '\0';
		p = getenv(copy);
		if (p) {
			warnx("%s was not removed", copy);
			retval = EXIT_FAILURE;
		}
	}

	/* restore removed */
	env_list_setenv(removed, 0);

	/* check restore */
	for (bad = forbid; *bad; bad++) {
		strcpy(copy, *bad);
		p = strchr(copy, '=');
		if (p)
			*p = '\0';
		p = getenv(copy);
		if (!p) {
			warnx("%s was not restored", copy);
			retval = EXIT_FAILURE;
		}
	}

	env_list_free(removed);

	/* read environment from fd */
	if (test_from_fd(from_fd_small, ARRAY_SIZE(from_fd_small))
	    || test_from_fd(from_fd_1k, ARRAY_SIZE(from_fd_1k))
	    || test_from_fd(from_fd_4k, ARRAY_SIZE(from_fd_4k))
	    || test_from_fd(from_fd_over_1k, ARRAY_SIZE(from_fd_over_1k))
	    || test_from_fd_empty())
		retval = EXIT_FAILURE;

	/* environment variable validation */
	if (test_check_limits()
	    || test_setenv_checked()
	    || test_check_perf())
		retval = EXIT_FAILURE;

	return retval;
}
#endif
