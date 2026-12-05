/*
 * Library search path safety validation.
 *
 * A colon-separated library search path (the dynamic loader's
 * LD_LIBRARY_PATH is the canonical example) can carry entries that let
 * an unprivileged attacker place a malicious shared object where the
 * loader finds it before the trusted system directories:
 *
 *   - an empty entry ("", leading/trailing or consecutive ':') means the
 *     current working directory (POSIX/ld.so semantics);
 *   - a relative entry is resolved against the current working directory;
 *   - an absolute entry may point at a directory writable by an
 *     unprivileged user (e.g. /tmp, a home directory);
 *   - a path containing symlinks may be redirected to such a directory.
 *
 * The decision pipeline is explicit and is executed before any library is
 * loaded (see the ul_dlopen_symbols() gate in lib/dl-utils.c):
 *
 *     path entry  ->  entry type  ->  safety verdict  ->  allow/reject
 */
#ifndef UTIL_LINUX_LIBPATH_H
#define UTIL_LINUX_LIBPATH_H

#include <stdbool.h>
#include <stddef.h>

/*
 * Syntactic type of one search-path entry (the "path entry -> type"
 * step).  The classification is purely lexical and never touches the
 * file system, so it is cheap and cannot fail.
 */
enum ul_libpath_type {
	UL_LIBPATH_TYPE_EMPTY = 0,	/* zero-length entry; loader uses cwd */
	UL_LIBPATH_TYPE_DOT,		/* "." or "./": explicit cwd */
	UL_LIBPATH_TYPE_RELATIVE,	/* any other entry not starting with '/' */
	UL_LIBPATH_TYPE_ABSOLUTE	/* entry starting with '/' */
};

/*
 * Safety verdict for one entry (the "type -> safety" step).  Only
 * UL_LIBPATH_SAFE permits loading; every other value is a rejection
 * reason.
 */
enum ul_libpath_safety {
	UL_LIBPATH_SAFE = 0,		/* absolute; whole resolved tree is
					 * outside unprivileged control */
	UL_LIBPATH_UNSAFE_EMPTY,	/* empty entry -> current directory */
	UL_LIBPATH_UNSAFE_CURRENT,	/* explicit "." / "./" */
	UL_LIBPATH_UNSAFE_RELATIVE,	/* relative entry -> cwd-relative */
	UL_LIBPATH_UNSAFE_WRITABLE,	/* a directory in the resolved path is
					 * writable/owned by a non-root user */
	UL_LIBPATH_UNSAFE_MISSING,	/* the entry does not exist */
	UL_LIBPATH_UNSAFE_ERROR		/* stat/lstat failed for another reason */
};

/* Verdict flags. */
#define UL_LIBPATH_F_HAS_SYMLINK	(1u << 0) /* a path component is a symlink */
#define UL_LIBPATH_F_SYMLINK_UNSAFE	(1u << 1) /* symlink resolves to an
						   * untrusted tree */
#define UL_LIBPATH_F_UNTRUSTED_PARENT	(1u << 2) /* an ancestor component is
						   * untrusted */

/*
 * Full judgment for a single path entry.  @raw points into the caller's
 * string and is not owned; the struct has no owned members today, so
 * ul_libpath_entry_free() is provided for API symmetry and future use.
 */
struct ul_libpath_entry {
	const char			*raw;	/* original entry (NUL-terminated) */
	size_t				raw_len;
	enum ul_libpath_type		type;
	enum ul_libpath_safety		safety;
	unsigned int			flags;
	int				err;	/* saved errno for MISSING/ERROR */
};

/*
 * Classify @entry and evaluate its safety, storing the result in @verdict.
 * Returns 0 when the judgment ran to completion (the verdict may still be
 * unsafe), or a negative errno for invalid arguments.
 */
int ul_libpath_entry_check(const char *entry, struct ul_libpath_entry *verdict);
void ul_libpath_entry_free(struct ul_libpath_entry *verdict);

/* Convenience predicate: true only for a SAFE entry. */
bool ul_libpath_entry_is_safe(const char *entry);

/* Human-readable names for diagnostics and tests. */
const char *ul_libpath_type_name(enum ul_libpath_type type);
const char *ul_libpath_safety_name(enum ul_libpath_safety safety);

/*
 * Report for a whole colon-separated search path.  Empty fields are
 * preserved as entries (they are the dangerous empty-path-item case).
 */
struct ul_libpath_report {
	char				*input;	/* owned NUL-terminated copy */
	struct ul_libpath_entry		*entries; /* array of nentries */
	size_t				nentries;
	size_t				nunsafe;
};

/* Split @search_path on ':' and judge every entry. */
int ul_libpath_path_check(const char *search_path,
			  struct ul_libpath_report *report);
void ul_libpath_report_free(struct ul_libpath_report *report);

/*
 * Load gate: returns 0 if every entry of @search_path is SAFE, otherwise
 * a negative errno (-EPERM for an unsafe entry).  A NULL or empty
 * @search_path means "no explicit search path"; the loader's built-in
 * trusted defaults apply and the call succeeds.
 */
int ul_libpath_validate(const char *search_path);

/*
 * Validate the search path in environment variable @name (defaults to
 * "LD_LIBRARY_PATH" when @name is NULL).  An unset or empty variable is
 * accepted.
 */
int ul_libpath_env_validate(const char *name);

/*
 * Return a newly malloc()ed, colon-joined string of the SAFE entries of
 * @search_path (their original text).  Returns an allocated empty string
 * when no entry is safe, and NULL only on allocation failure (errno set).
 */
char *ul_libpath_filter_safe(const char *search_path);

#endif /* UTIL_LINUX_LIBPATH_H */
