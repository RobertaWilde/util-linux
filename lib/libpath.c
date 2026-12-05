/*
 * Library search path safety validation.
 *
 * See include/libpath.h for the threat model and the
 * "path entry -> type -> safety -> allow/reject" pipeline.  The checker
 * is deliberately dependency-free (only libc + POSIX stat calls) so it
 * can run from the dlopen() gate in lib/dl-utils.c without pulling in
 * anything else.
 *
 * No copyright is claimed.  This code is in the public domain; do with
 * it what you wish.
 */
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>

#include "c.h"
#include "libpath.h"

/*
 * Classify the lexical form of one entry.  Pure string work: no file
 * system access, so the "type" step is both deterministic and fast.
 */
static enum ul_libpath_type classify_type(const char *entry, size_t len)
{
	if (len == 0)
		return UL_LIBPATH_TYPE_EMPTY;
	if (entry[0] != '/') {
		if ((len == 1 && entry[0] == '.') ||
		    (len == 2 && entry[0] == '.' && entry[1] == '/'))
			return UL_LIBPATH_TYPE_DOT;
		return UL_LIBPATH_TYPE_RELATIVE;
	}
	return UL_LIBPATH_TYPE_ABSOLUTE;
}

/*
 * Decide whether a resolved directory is outside the control of an
 * unprivileged attacker.  The attacker is modeled as a non-root
 * principal; the check is based on ownership and permission bits rather
 * than the current process euid so that verdicts are stable for setuid
 * binaries and for test runs performed by different users.
 *
 * A directory owned by a non-root user is always untrusted: its owner
 * can add library files and can chmod() it even if the current mode has
 * no write bit.  A root-owned directory is trusted unless it grants
 * write to "other" or to a non-root group.
 *
 * Returns 1 when trusted, 0 when untrusted or not a directory.
 */
static int directory_is_trusted(const struct stat *st)
{
	if (!S_ISDIR(st->st_mode))
		return 0;
	if (st->st_uid != 0)
		return 0;
	if (st->st_mode & S_IWOTH)
		return 0;
	if ((st->st_mode & S_IWGRP) && st->st_gid != 0)
		return 0;
	return 1;
}

/*
 * Evaluate an absolute entry by walking every path component.  Each
 * prefix is stat()ed (symlinks are followed, so a symlink that redirects
 * to a writable directory is judged by its target) and lstat()ed (to
 * record symlink components).  The walk covers all ancestor directories:
 * a writable parent could rename or replace a component of the path.
 */
static void judge_absolute(const char *path, struct ul_libpath_entry *verdict)
{
	char prefix[PATH_MAX];
	struct stat root_st;
	size_t comp_start = 1;	/* skip the leading '/' */
	int found_bad = 0;

	if (stat("/", &root_st) == 0 && !directory_is_trusted(&root_st)) {
		verdict->safety = UL_LIBPATH_UNSAFE_WRITABLE;
		verdict->flags |= UL_LIBPATH_F_UNTRUSTED_PARENT;
		return;
	}

	while (path[comp_start] != '\0') {
		size_t comp_end = comp_start;
		struct stat st, lst;
		int is_last;

		while (path[comp_end] != '\0' && path[comp_end] != '/')
			comp_end++;
		is_last = path[comp_end] == '\0';

		if (comp_end >= sizeof(prefix)) {
			verdict->err = ENAMETOOLONG;
			verdict->safety = UL_LIBPATH_UNSAFE_ERROR;
			return;
		}
		memcpy(prefix, path, comp_end);
		prefix[comp_end] = '\0';

		if (lstat(prefix, &lst) == 0 && S_ISLNK(lst.st_mode))
			verdict->flags |= UL_LIBPATH_F_HAS_SYMLINK;

		if (stat(prefix, &st) != 0) {
			verdict->err = errno;
			verdict->safety = (errno == ENOENT || errno == ENOTDIR)
					  ? UL_LIBPATH_UNSAFE_MISSING
					  : UL_LIBPATH_UNSAFE_ERROR;
			return;
		}

		if (!directory_is_trusted(&st) && !found_bad) {
			found_bad = 1;
			verdict->safety = UL_LIBPATH_UNSAFE_WRITABLE;
			if (!is_last)
				verdict->flags |= UL_LIBPATH_F_UNTRUSTED_PARENT;
		}

		if (is_last)
			break;
		comp_start = comp_end + 1;
		while (path[comp_start] == '/')
			comp_start++;
	}
}

int ul_libpath_entry_check(const char *entry, struct ul_libpath_entry *verdict)
{
	if (!verdict)
		return -EINVAL;
	memset(verdict, 0, sizeof(*verdict));
	if (!entry)
		return -EINVAL;

	verdict->raw = entry;
	verdict->raw_len = strlen(entry);
	verdict->type = classify_type(entry, verdict->raw_len);

	switch (verdict->type) {
	case UL_LIBPATH_TYPE_EMPTY:
		/* Empty search-path field: the loader uses cwd. */
		verdict->safety = UL_LIBPATH_UNSAFE_EMPTY;
		return 0;
	case UL_LIBPATH_TYPE_DOT:
		verdict->safety = UL_LIBPATH_UNSAFE_CURRENT;
		return 0;
	case UL_LIBPATH_TYPE_RELATIVE:
		verdict->safety = UL_LIBPATH_UNSAFE_RELATIVE;
		return 0;
	case UL_LIBPATH_TYPE_ABSOLUTE:
		break;
	}

	judge_absolute(entry, verdict);

	if (verdict->safety == UL_LIBPATH_UNSAFE_WRITABLE &&
	    (verdict->flags & UL_LIBPATH_F_HAS_SYMLINK))
		verdict->flags |= UL_LIBPATH_F_SYMLINK_UNSAFE;

	return 0;
}

void ul_libpath_entry_free(struct ul_libpath_entry *verdict)
{
	/* The verdict only references the caller's string and scalar data. */
	if (verdict)
		memset(verdict, 0, sizeof(*verdict));
}

bool ul_libpath_entry_is_safe(const char *entry)
{
	struct ul_libpath_entry verdict;

	if (ul_libpath_entry_check(entry, &verdict) != 0)
		return false;
	return verdict.safety == UL_LIBPATH_SAFE;
}

const char *ul_libpath_type_name(enum ul_libpath_type type)
{
	switch (type) {
	case UL_LIBPATH_TYPE_EMPTY:
		return "empty";
	case UL_LIBPATH_TYPE_DOT:
		return "current-dir";
	case UL_LIBPATH_TYPE_RELATIVE:
		return "relative";
	case UL_LIBPATH_TYPE_ABSOLUTE:
		return "absolute";
	}
	return "unknown";
}

const char *ul_libpath_safety_name(enum ul_libpath_safety safety)
{
	switch (safety) {
	case UL_LIBPATH_SAFE:
		return "safe";
	case UL_LIBPATH_UNSAFE_EMPTY:
		return "unsafe-empty-entry";
	case UL_LIBPATH_UNSAFE_CURRENT:
		return "unsafe-current-directory";
	case UL_LIBPATH_UNSAFE_RELATIVE:
		return "unsafe-relative";
	case UL_LIBPATH_UNSAFE_WRITABLE:
		return "unsafe-writable-directory";
	case UL_LIBPATH_UNSAFE_MISSING:
		return "unsafe-missing";
	case UL_LIBPATH_UNSAFE_ERROR:
		return "unsafe-error";
	}
	return "unknown";
}

int ul_libpath_path_check(const char *search_path,
			  struct ul_libpath_report *report)
{
	char *copy, *field;
	const char *p;
	size_t nfields = 1;
	size_t i;

	if (!report)
		return -EINVAL;
	memset(report, 0, sizeof(*report));
	if (!search_path)
		return -EINVAL;

	for (p = search_path; *p != '\0'; p++) {
		if (*p == ':')
			nfields++;
	}

	copy = strdup(search_path);
	if (!copy)
		return -ENOMEM;

	report->input = copy;
	report->nentries = nfields;
	report->entries = calloc(nfields, sizeof(*report->entries));
	if (!report->entries) {
		free(copy);
		report->input = NULL;
		return -ENOMEM;
	}

	/*
	 * Tokenize in place.  Every ':'-separated field is an entry,
	 * including zero-length fields (the empty-path-item boundary).
	 */
	field = copy;
	for (i = 0; i < nfields; i++) {
		char *colon = strchr(field, ':');

		if (colon)
			*colon = '\0';

		ul_libpath_entry_check(field, &report->entries[i]);
		if (report->entries[i].safety != UL_LIBPATH_SAFE)
			report->nunsafe++;

		if (!colon)
			break;
		field = colon + 1;
	}

	return 0;
}

void ul_libpath_report_free(struct ul_libpath_report *report)
{
	if (!report)
		return;
	free(report->entries);
	free(report->input);
	memset(report, 0, sizeof(*report));
}

int ul_libpath_validate(const char *search_path)
{
	struct ul_libpath_report report;
	size_t nunsafe;
	int rc;

	/* No explicit search path: the loader's built-in defaults apply. */
	if (!search_path || *search_path == '\0')
		return 0;

	rc = ul_libpath_path_check(search_path, &report);
	if (rc != 0)
		return rc;

	nunsafe = report.nunsafe;
	ul_libpath_report_free(&report);

	return nunsafe == 0 ? 0 : -EPERM;
}

int ul_libpath_env_validate(const char *name)
{
	const char *value = getenv(name ? name : "LD_LIBRARY_PATH");

	if (!value || *value == '\0')
		return 0;
	return ul_libpath_validate(value);
}

char *ul_libpath_filter_safe(const char *search_path)
{
	struct ul_libpath_report report;
	char *out;
	size_t total = 0, kept = 0, off = 0;
	size_t i;
	int rc;

	if (!search_path) {
		errno = EINVAL;
		return NULL;
	}

	rc = ul_libpath_path_check(search_path, &report);
	if (rc != 0) {
		errno = -rc;
		return NULL;
	}

	for (i = 0; i < report.nentries; i++) {
		if (report.entries[i].safety == UL_LIBPATH_SAFE) {
			total += strlen(report.entries[i].raw);
			kept++;
		}
	}

	out = malloc(total + (kept ? kept - 1 : 0) + 1);
	if (!out) {
		ul_libpath_report_free(&report);
		return NULL;
	}

	for (i = 0; i < report.nentries; i++) {
		const char *raw = report.entries[i].raw;
		size_t len;

		if (report.entries[i].safety != UL_LIBPATH_SAFE)
			continue;
		if (off != 0)
			out[off++] = ':';
		len = strlen(raw);
		memcpy(out + off, raw, len);
		off += len;
	}
	out[off] = '\0';

	ul_libpath_report_free(&report);
	return out;
}

#ifdef TEST_PROGRAM_LIBPATH
#include <dlfcn.h>
#include <time.h>

#include "dl-utils.h"

#define LIBPATH_PERF_ITERS	10000
#define LIBPATH_PERF_LIMIT_MS	100

struct libpath_fixture {
	char *sandbox;
	char *writable_dir;
	char *target_dir;
	char *link_relative;
	char *link_absolute;
	char *link_to_system;
	char *missing_path;
};

static int check_verdict(const char *entry,
			 enum ul_libpath_type expect_type,
			 enum ul_libpath_safety expect_safety,
			 unsigned int expect_flags)
{
	struct ul_libpath_entry verdict;
	int rc;

	rc = ul_libpath_entry_check(entry, &verdict);
	if (rc != 0) {
		warnx("entry '%s': check returned %d", entry ? entry : "(null)", rc);
		return 1;
	}
	if (verdict.type != expect_type || verdict.safety != expect_safety ||
	    (verdict.flags & expect_flags) != expect_flags) {
		warnx("entry '%s': got type=%s safety=%s flags=0x%x; "
		      "expected type=%s safety=%s flags=0x%x",
		      entry ? entry : "(null)",
		      ul_libpath_type_name(verdict.type),
		      ul_libpath_safety_name(verdict.safety),
		      verdict.flags,
		      ul_libpath_type_name(expect_type),
		      ul_libpath_safety_name(expect_safety),
		      expect_flags);
		return 1;
	}
	return 0;
}

/*
 * Boundary 1-2: empty path item and relative/current-directory entries are
 * classified lexically and rejected without touching the file system.
 */
static int test_syntax_boundaries(void)
{
	int rc = 0;

	rc |= check_verdict("", UL_LIBPATH_TYPE_EMPTY,
			     UL_LIBPATH_UNSAFE_EMPTY, 0);
	rc |= check_verdict(".", UL_LIBPATH_TYPE_DOT,
			     UL_LIBPATH_UNSAFE_CURRENT, 0);
	rc |= check_verdict("./", UL_LIBPATH_TYPE_DOT,
			     UL_LIBPATH_UNSAFE_CURRENT, 0);
	rc |= check_verdict("./lib", UL_LIBPATH_TYPE_RELATIVE,
			     UL_LIBPATH_UNSAFE_RELATIVE, 0);
	rc |= check_verdict("lib", UL_LIBPATH_TYPE_RELATIVE,
			     UL_LIBPATH_UNSAFE_RELATIVE, 0);
	rc |= check_verdict("../lib", UL_LIBPATH_TYPE_RELATIVE,
			     UL_LIBPATH_UNSAFE_RELATIVE, 0);

	if (ul_libpath_entry_check(NULL, &(struct ul_libpath_entry) { 0 }) == 0) {
		warnx("NULL entry must be an error");
		rc = 1;
	}
	if (ul_libpath_entry_is_safe(".")) {
		warnx("current directory must not be safe");
		rc = 1;
	}

	/* Trusted root-owned system directories. */
	rc |= check_verdict("/", UL_LIBPATH_TYPE_ABSOLUTE, UL_LIBPATH_SAFE, 0);
	rc |= check_verdict("/usr", UL_LIBPATH_TYPE_ABSOLUTE, UL_LIBPATH_SAFE, 0);
	rc |= check_verdict("/usr/lib", UL_LIBPATH_TYPE_ABSOLUTE, UL_LIBPATH_SAFE, 0);

	/*
	 * /lib is a symlink to usr/lib on usrmerge systems.  It must be
	 * accepted after symlink resolution and flagged as a symlink.
	 * On systems where /lib is a real directory the flag expectation
	 * is adjusted at runtime.
	 */
	{
		struct stat st;
		unsigned int link_flag = 0;

		if (lstat("/lib", &st) == 0 && S_ISLNK(st.st_mode))
			link_flag = UL_LIBPATH_F_HAS_SYMLINK;
		rc |= check_verdict("/lib", UL_LIBPATH_TYPE_ABSOLUTE,
				     UL_LIBPATH_SAFE, link_flag);
	}

	return rc;
}

/*
 * Boundary 3-4: an absolute entry pointing at a writable directory and a
 * path containing symlinks (including a symlink redirecting at a writable
 * target) must be rejected with the right flags.
 */
static int test_filesystem_boundaries(const struct libpath_fixture *fx)
{
	int rc = 0;
	struct ul_libpath_entry verdict;

	/* World-writable directory (mode 0777): rejected regardless of owner. */
	rc |= check_verdict(fx->writable_dir, UL_LIBPATH_TYPE_ABSOLUTE,
			   UL_LIBPATH_UNSAFE_WRITABLE,
			   UL_LIBPATH_F_UNTRUSTED_PARENT);

	/* Relative symlink whose target is the writable directory. */
	rc |= check_verdict(fx->link_relative, UL_LIBPATH_TYPE_ABSOLUTE,
			    UL_LIBPATH_UNSAFE_WRITABLE,
			    UL_LIBPATH_F_HAS_SYMLINK |
			    UL_LIBPATH_F_SYMLINK_UNSAFE);

	/* Absolute symlink pointing straight at the writable directory. */
	rc |= check_verdict(fx->link_absolute, UL_LIBPATH_TYPE_ABSOLUTE,
			    UL_LIBPATH_UNSAFE_WRITABLE,
			    UL_LIBPATH_F_HAS_SYMLINK |
			    UL_LIBPATH_F_SYMLINK_UNSAFE);

	/*
	 * A symlink to a trusted system directory still sits inside the
	 * user-owned sandbox, so the ancestor walk rejects it (a swapped
	 * symlink would be an attack vector) and records the symlink.
	 */
	rc |= check_verdict(fx->link_to_system, UL_LIBPATH_TYPE_ABSOLUTE,
			     UL_LIBPATH_UNSAFE_WRITABLE,
			     UL_LIBPATH_F_HAS_SYMLINK);

	/* Nonexistent entry cannot be attested as safe. */
	rc |= check_verdict(fx->missing_path, UL_LIBPATH_TYPE_ABSOLUTE,
			     UL_LIBPATH_UNSAFE_MISSING, 0);

	/* Explicit flag inspection for the relative symlink case. */
	if (ul_libpath_entry_check(fx->link_relative, &verdict) != 0)
		return 1;
	if (!(verdict.flags & UL_LIBPATH_F_HAS_SYMLINK)) {
		warnx("symlink path was not flagged");
		rc = 1;
	}
	if (verdict.safety != UL_LIBPATH_UNSAFE_WRITABLE) {
		warnx("symlink to writable target verdict: %s",
		      ul_libpath_safety_name(verdict.safety));
		rc = 1;
	}

	return rc;
}

/*
 * Whole-path parsing: empty fields inside a colon list, mixed safe and
 * unsafe entries, the validate() gate and the safe-entry filter.
 */
static int test_path_list(void)
{
	struct ul_libpath_report report;
	char *filtered;
	int rc = 0;

	/* Leading empty field. */
	if (ul_libpath_path_check(":/usr/lib", &report) != 0)
		return 1;
	if (report.nentries != 2 || report.nunsafe != 1) {
		warnx("leading empty: nentries=%zu nunsafe=%zu",
		      report.nentries, report.nunsafe);
		rc = 1;
	}
	if (report.entries[0].type != UL_LIBPATH_TYPE_EMPTY ||
	    report.entries[0].safety != UL_LIBPATH_UNSAFE_EMPTY ||
	    report.entries[1].safety != UL_LIBPATH_SAFE) {
		warnx("leading empty field classified wrong");
		rc = 1;
	}
	ul_libpath_report_free(&report);

	/* Trailing empty field. */
	if (ul_libpath_path_check("/usr/lib:", &report) != 0)
		return 1;
	if (report.nentries != 2 ||
	    report.entries[1].type != UL_LIBPATH_TYPE_EMPTY) {
		warnx("trailing empty field not preserved");
		rc = 1;
	}
	ul_libpath_report_free(&report);

	/* Consecutive separators and relative entries. */
	if (ul_libpath_path_check("a::b", &report) != 0)
		return 1;
	if (report.nentries != 3 || report.nunsafe != 3 ||
	    report.entries[0].type != UL_LIBPATH_TYPE_RELATIVE ||
	    report.entries[1].type != UL_LIBPATH_TYPE_EMPTY ||
	    report.entries[2].type != UL_LIBPATH_TYPE_RELATIVE) {
		warnx("'a::b' parsing wrong: n=%zu unsafe=%zu",
		      report.nentries, report.nunsafe);
		rc = 1;
	}
	ul_libpath_report_free(&report);

	/* Only trusted entries: gate passes. */
	if (ul_libpath_validate("/usr/lib:/usr") != 0) {
		warnx("trusted path rejected");
		rc = 1;
	}
	/* Empty / NULL search path is the loader default: gate passes. */
	if (ul_libpath_validate("") != 0 || ul_libpath_validate(NULL) != 0) {
		warnx("empty search path must be accepted");
		rc = 1;
	}
	/* Any unsafe entry rejects the whole search path. */
	if (ul_libpath_validate("/usr/lib:.") == 0) {
		warnx("path with '.' entry must be rejected");
		rc = 1;
	}
	if (ul_libpath_validate("libs:/usr/lib") == 0) {
		warnx("path with relative entry must be rejected");
		rc = 1;
	}
	if (ul_libpath_validate(":/usr/lib") == 0) {
		warnx("path with empty entry must be rejected");
		rc = 1;
	}

	/* Filter keeps only safe entries, in order. */
	filtered = ul_libpath_filter_safe("/usr/lib:.:/usr");
	if (!filtered || strcmp(filtered, "/usr/lib:/usr") != 0) {
		warnx("filter result: '%s'", filtered ? filtered : "(null)");
		rc = 1;
	}
	free(filtered);

	/* Nothing safe: allocated empty string, not NULL. */
	filtered = ul_libpath_filter_safe(".::relative");
	if (!filtered || *filtered != '\0') {
		warnx("filter with no safe entries: '%s'",
		      filtered ? filtered : "(null)");
		rc = 1;
	}
	free(filtered);

	return rc;
}

/*
 * The gate is the exact check invoked from ul_dlopen_symbols() before
 * dlopen().  Exercise the environment variable wiring and prove that an
 * unsafe LD_LIBRARY_PATH makes the loader wrapper fail with -EPERM
 * without reaching dlopen(), while a trusted path still loads libc.
 */
static int test_load_gate(void)
{
	void *handle = NULL;
	int rc = 0;
	int saved_had;
	const char *saved = getenv("LD_LIBRARY_PATH");
	char *saved_copy = saved ? strdup(saved) : NULL;

	saved_had = saved != NULL;

	unsetenv("LD_LIBRARY_PATH");
	if (ul_libpath_env_validate(NULL) != 0) {
		warnx("unset LD_LIBRARY_PATH must validate");
		rc = 1;
	}

	setenv("LD_LIBRARY_PATH", ".", 1);
	if (ul_libpath_env_validate("LD_LIBRARY_PATH") != -EPERM) {
		warnx("LD_LIBRARY_PATH='.' must be rejected with -EPERM");
		rc = 1;
	}

	/* The dlopen choke point must refuse before calling dlopen(). */
	{
		int dlrc = ul_dlopen_symbols("libul-nonexistent-test.so",
					     RTLD_NOW, NULL, 0, NULL, &handle);
		if (dlrc != -EPERM) {
			warnx("dlopen gate returned %d, expected -EPERM", dlrc);
			rc = 1;
		}
		if (handle)
			dlclose(handle);
	}

	/* Trusted search path: gate passes and a real library loads. */
	setenv("LD_LIBRARY_PATH", "/usr/lib", 1);
	if (ul_libpath_env_validate(NULL) != 0) {
		warnx("LD_LIBRARY_PATH=/usr/lib must validate");
		rc = 1;
	}
	{
		int dlrc = ul_dlopen_symbols("libc.so.6", RTLD_NOW,
					     NULL, 0, NULL, &handle);
		if (dlrc != 0 || !handle) {
			warnx("trusted dlopen of libc failed: %d", dlrc);
			rc = 1;
		}
		if (handle)
			dlclose(handle);
	}

	/* No unsafe path: a missing library reaches dlopen and fails with
	 * the wrapper's normal error (not the security gate). */
	unsetenv("LD_LIBRARY_PATH");
	{
		int dlrc = ul_dlopen_symbols("libul-nonexistent-test.so",
					     RTLD_NOW, NULL, 0, NULL, &handle);
		if (dlrc == 0 || dlrc == -EPERM) {
			warnx("missing library should fail after the gate, got %d",
			      dlrc);
			rc = 1;
		}
		if (handle)
			dlclose(handle);
	}

	if (saved_had)
		setenv("LD_LIBRARY_PATH", saved_copy, 1);
	else
		unsetenv("LD_LIBRARY_PATH");
	free(saved_copy);

	return rc;
}

/*
 * Performance gate: 10000 full entry judgments must stay under 100 ms.
 * The workload mixes lexical short-circuit entries with real file-system
 * checks on system directories and the fixture directories.
 */
static int test_perf(const struct libpath_fixture *fx)
{
	static const char * const static_entries[] = {
		"", ".", "./", "./lib", "relative/path",
		"/", "/usr", "/usr/lib", "/lib",
	};
	const char *entries[16];
	struct timespec start, end;
	long elapsed_ms;
	unsigned int checksum = 0;
	size_t i, n = 0;
	int rc = 0;

	for (i = 0; i < ARRAY_SIZE(static_entries); i++)
		entries[n++] = static_entries[i];
	entries[n++] = fx->writable_dir;
	entries[n++] = fx->link_relative;

	clock_gettime(CLOCK_MONOTONIC, &start);
	for (i = 0; i < LIBPATH_PERF_ITERS; i++) {
		struct ul_libpath_entry verdict;

		ul_libpath_entry_check(entries[i % n], &verdict);
		checksum += (unsigned int) verdict.type + verdict.safety
			    + verdict.flags;
	}
	clock_gettime(CLOCK_MONOTONIC, &end);

	elapsed_ms = (end.tv_sec - start.tv_sec) * 1000
		     + (end.tv_nsec - start.tv_nsec) / 1000000;
	{
		double elapsed_us = (end.tv_sec - start.tv_sec) * 1000000.0
				    + (end.tv_nsec - start.tv_nsec) / 1000.0;
		printf("test_libpath perf: %d entry checks in %.2f ms "
		       "(limit %d ms, checksum=%u)\n",
		       LIBPATH_PERF_ITERS, elapsed_us / 1000.0,
		       LIBPATH_PERF_LIMIT_MS, checksum);
	}

	if (elapsed_ms > LIBPATH_PERF_LIMIT_MS) {
		warnx("perf: %d checks took %ld ms, limit is %d ms",
		      LIBPATH_PERF_ITERS, elapsed_ms, LIBPATH_PERF_LIMIT_MS);
		rc = 1;
	}
	if (checksum == 0) {
		warnx("perf: sanity checksum unexpected");
		rc = 1;
	}

	return rc;
}

static char *test_make_sandbox(void)
{
	const char *tmpdir = getenv("TMPDIR");
	const char *home = getenv("HOME");
	const char *bases[4];
	size_t n = 0;
	size_t i;

	/*
	 * TMPDIR may be unset (the common case for a verify script), so the
	 * candidate list is built with an explicit count instead of a
	 * NULL-terminated array whose first entry could itself be NULL.
	 */
	if (tmpdir && *tmpdir != '\0')
		bases[n++] = tmpdir;
	bases[n++] = "/tmp";
	if (home && *home != '\0')
		bases[n++] = home;
	bases[n++] = ".";

	for (i = 0; i < n; i++) {
		char *template;
		char *sandbox;

		if (asprintf(&template, "%s/libpath-test-XXXXXX", bases[i]) < 0)
			err(EXIT_FAILURE, "asprintf failed");
		sandbox = mkdtemp(template);
		if (sandbox != NULL)
			return template;
		free(template);
	}
	errx(EXIT_FAILURE, "cannot create a temporary sandbox directory");
}

static void test_cleanup_fixture(struct libpath_fixture *fx)
{
	if (!fx->sandbox)
		return;
	if (fx->link_relative)
		unlink(fx->link_relative);
	if (fx->link_absolute)
		unlink(fx->link_absolute);
	if (fx->link_to_system)
		unlink(fx->link_to_system);
	if (fx->writable_dir)
		rmdir(fx->writable_dir);
	if (fx->target_dir)
		rmdir(fx->target_dir);
	rmdir(fx->sandbox);
	free(fx->sandbox);
	free(fx->writable_dir);
	free(fx->target_dir);
	free(fx->link_relative);
	free(fx->link_absolute);
	free(fx->link_to_system);
	free(fx->missing_path);
}

int main(void)
{
	struct libpath_fixture fx;
	int rc = 0;

	memset(&fx, 0, sizeof(fx));
	fx.sandbox = test_make_sandbox();

	if (asprintf(&fx.writable_dir, "%s/writable", fx.sandbox) < 0 ||
	    asprintf(&fx.target_dir, "%s/target", fx.sandbox) < 0 ||
	    asprintf(&fx.link_relative, "%s/link-to-target", fx.sandbox) < 0 ||
	    asprintf(&fx.link_absolute, "%s/link-to-writable", fx.sandbox) < 0 ||
	    asprintf(&fx.link_to_system, "%s/link-to-usrlib", fx.sandbox) < 0 ||
	    asprintf(&fx.missing_path, "%s/does-not-exist", fx.sandbox) < 0)
		err(EXIT_FAILURE, "asprintf failed");

	if (mkdir(fx.writable_dir, 0777) != 0 || chmod(fx.writable_dir, 0777) != 0)
		err(EXIT_FAILURE, "cannot create writable fixture dir: %s",
		    fx.writable_dir);
	if (mkdir(fx.target_dir, 0777) != 0 || chmod(fx.target_dir, 0777) != 0)
		err(EXIT_FAILURE, "cannot create target fixture dir: %s",
		    fx.target_dir);
	if (symlink("target", fx.link_relative) != 0)
		err(EXIT_FAILURE, "cannot create relative symlink");
	if (symlink(fx.writable_dir, fx.link_absolute) != 0)
		err(EXIT_FAILURE, "cannot create absolute symlink");
	if (symlink("/usr/lib", fx.link_to_system) != 0)
		err(EXIT_FAILURE, "cannot create system symlink");

	rc |= test_syntax_boundaries();
	rc |= test_filesystem_boundaries(&fx);
	rc |= test_path_list();
	rc |= test_load_gate();
	rc |= test_perf(&fx);

	test_cleanup_fixture(&fx);

	if (rc != 0) {
		warnx("libpath safety self-test FAILED");
		return EXIT_FAILURE;
	}

	printf("test_libpath: all boundary, gate and perf checks passed "
	       "(%d iterations, %d ms limit)\n",
	       LIBPATH_PERF_ITERS, LIBPATH_PERF_LIMIT_MS);
	return EXIT_SUCCESS;
}
#endif /* TEST_PROGRAM_LIBPATH */
