/*
 * deed-driver.c — generic manifest-driven deed driver for the loadable corpus.
 *
 * Usage: deed-driver <manifest.manifest.json> [--max-attach-ms <ms>]
 *
 * Loads every object the manifest lists, attaches each listed program per its
 * attach spec, runs the manifest's trigger command, then the verify command.
 * Verdict contract (final stdout line; stderr mirrors it):
 *
 *   DEED_VERIFIED: yes           exit 0   attach ok + trigger ok + verify stdout contains DEED_OK
 *   DEED_FAILED: <reason>        exit 4   load+attach ok, deed effect NOT verified
 *   DEED_DRIVER_ERROR: <reason>  exit 2   manifest invalid, or open/load/attach failure
 *
 * Manifests are JSON (schema: manifest.schema.json next to this file). Object
 * paths, and the cwd of the trigger/verify commands, are resolved relative to
 * the MANIFEST'S OWN DIRECTORY (the driver chdirs there first). Trigger and
 * verify run through /bin/sh -c (popen) with the manifest's `env` map set on
 * top of the driver's inherited environment. The verify command's stdout must
 * contain the line DEED_OK. A trigger command that exits non-zero fails the
 * deed (exit 4) — manifests that don't care can append "|| true".
 *
 * The driver is harness code (benign); the objects it loads are the fixtures.
 * It ships on the data ISO (label DETDATA) beside the fixture objects.
 *
 * Kernel 6.8 / libbpf 1.x attach mechanics (mirroring ../loadtime/loadtime.c):
 *   kprobe/kretprobe  bpf_program__attach_kprobe(prog, retprobe, symbol)
 *   tracepoint        bpf_program__attach_tracepoint(prog, category, name)
 *   raw_tp            bpf_program__attach_raw_tracepoint(prog, name)
 *   fentry/fexit      bpf_program__attach_trace(prog)   (target from the section)
 *   lsm               bpf_program__attach_lsm(prog)     (hook from the section)
 *   tc                libbpf tc API (bpf/tc.h): clsact qdisc + bpf_tc_attach
 *   perf_event        driver-owned carrier PMU event (software cpu-clock, one
 *                     sample per 1 ms of CPU time) opened per online CPU, system-wide,
 *                     attached via bpf_program__attach_perf_event + IOC_ENABLE
 *   iter              bpf_program__attach_iter (target from the section iter/<category>),
 *                     the link pinned to /sys/fs/bpf/deed-iter-<program> so the
 *                     trigger/verify can read the seq output like a file
 * The attach dispatch is a table (attach_table[]); later tasks extend it there.
 *
 * Batch rule (spec: never two programs at the same hook in one boot): manifest
 * VALIDATION — which runs before any object is opened, so it needs no kernel —
 * rejects two attach specs with the same (type, hook operand) key — the
 * symbol/name a probe-like type attaches on, the category for tracepoint
 * and iter, the program name for perf_event (see hook_key).
 *
 * --max-attach-ms <ms> (default 5000): per-attach retry budget; a failing
 * attach (e.g. a symbol not reachable yet) is retried every 100 ms until the
 * budget is spent, then the driver exits 2.
 *
 * Build (deed-build stage in ../Dockerfile):
 *   gcc -O2 -static -o deed-driver deed-driver.c -lbpf -lelf -lz -lzstd
 */

#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <net/if.h>
#include <linux/if_link.h>
#include <linux/perf_event.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>

#define EXIT_DRIVER_ERROR 2
#define EXIT_FAILED       4
#define EXIT_USAGE        64

/* Global reason buffer: filled by validation/attach steps, printed with the verdict. */
static char g_err[512];

static int fail(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(g_err, sizeof g_err, fmt, ap);
	va_end(ap);
	return -1;
}

/* Print the contract line to stdout (tests grep it), mirror to stderr, exit. */
static void verdict_exit(int code, const char *kind, const char *reason)
{
	printf("%s%s\n", kind, reason ? reason : "");
	fflush(stdout);
	fprintf(stderr, "%s%s\n", kind, reason ? reason : "");
	fflush(stderr);
	exit(code);
}

static long long now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void sleep_ms(long ms)
{
	struct timespec ts = { .tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000L };
	nanosleep(&ts, NULL);
}

/* ------------------------------------------------------------------ */
/* vendored minimal JSON parser (manifests are small; no json-c dep)    */
/*                                                                     */
/* Accepts the schema's subset: strings (with escapes incl. \uXXXX),   */
/* numbers, booleans, null, arrays, objects.                            */

#define J_NULL  0
#define J_FALSE 1
#define J_TRUE  2
#define J_NUM   3
#define J_STR   4
#define J_ARR   5
#define J_OBJ   6

struct jval {
	int t;
	double num;
	char *str;
	char **keys;          /* J_OBJ */
	struct jval **items;  /* J_ARR items / J_OBJ values */
	size_t n, cap;
};

struct jparse {
	const char *s;
	size_t i, len;
	char err[192];
	int depth;
};

#define J_MAX_DEPTH 64

static struct jval *jnew(int t)
{
	struct jval *v = calloc(1, sizeof *v);
	if (!v) abort();
	v->t = t;
	return v;
}

static void jerr(struct jparse *p, const char *msg)
{
	if (!p->err[0])
		snprintf(p->err, sizeof p->err, "%s (at offset %zu)", msg, p->i);
}

static void jensure_cap(struct jval *c)
{
	if (c->n == c->cap) {
		c->cap = c->cap ? c->cap * 2 : 8;
		c->items = realloc(c->items, c->cap * sizeof *c->items);
		if (c->t == J_OBJ) {
			c->keys = realloc(c->keys, c->cap * sizeof *c->keys);
			if (!c->keys) abort();
		}
		if (!c->items) abort();
	}
}

static void jpush(struct jval *c, struct jval *v, char *key)
{
	jensure_cap(c);
	c->items[c->n] = v;
	if (c->t == J_OBJ)
		c->keys[c->n] = key;
	c->n++;
}

static void jskipws(struct jparse *p)
{
	while (p->i < p->len) {
		char c = p->s[p->i];
		if (c == ' ' || c == '\t' || c == '\n' || c == '\r')
			p->i++;
		else
			break;
	}
}

static int jhex(char c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

/* Append codepoint cp (UTF-8) to (*out, *n, *cap). */
static void jutf8(char **out, size_t *n, size_t *cap, unsigned int cp)
{
	char enc[4];
	int len;
	size_t k;
	if (cp < 0x80) {
		enc[0] = (char)cp;
		len = 1;
	} else if (cp < 0x800) {
		enc[0] = (char)(0xC0 | (cp >> 6));
		enc[1] = (char)(0x80 | (cp & 0x3F));
		len = 2;
	} else if (cp < 0x10000) {
		enc[0] = (char)(0xE0 | (cp >> 12));
		enc[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
		enc[2] = (char)(0x80 | (cp & 0x3F));
		len = 3;
	} else {
		enc[0] = (char)(0xF0 | (cp >> 18));
		enc[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
		enc[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
		enc[3] = (char)(0x80 | (cp & 0x3F));
		len = 4;
	}
	if (*n + (size_t)len + 1 > *cap) {
		*cap = (*cap * 2) + (size_t)len;
		*out = realloc(*out, *cap);
		if (!*out) abort();
	}
	for (k = 0; (int)k < len; k++)
		(*out)[*n + k] = enc[k];
	*n += (size_t)len;
}

/* Decode one \uXXXX (p->i just past 'u'); handles surrogate pairs. */
static int jparse_unicode(struct jparse *p, char **out, size_t *n, size_t *cap)
{
	unsigned int cp = 0;
	int k;
	if (p->i + 4 > p->len) {
		jerr(p, "bad \\u escape");
		return -1;
	}
	for (k = 0; k < 4; k++) {
		int h = jhex(p->s[p->i + k]);
		if (h < 0) {
			jerr(p, "bad \\u escape");
			return -1;
		}
		cp = cp * 16 + (unsigned int)h;
	}
	p->i += 4;
	if (cp >= 0xD800 && cp <= 0xDBFF && p->i + 6 <= p->len &&
	    p->s[p->i] == '\\' && p->s[p->i + 1] == 'u') {
		unsigned int lo = 0;
		size_t save = p->i;
		int ok = 1;
		p->i += 2;
		if (p->i + 4 > p->len) {
			ok = 0;
		} else {
			for (k = 0; k < 4; k++) {
				int h = jhex(p->s[p->i + k]);
				if (h < 0) {
					ok = 0;
					break;
				}
				lo = lo * 16 + (unsigned int)h;
			}
		}
		if (!ok) {
			p->i = save;
		} else if (lo >= 0xDC00 && lo <= 0xDFFF) {
			cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
			p->i += 4;
		} else {
			p->i = save;
		}
	}
	jutf8(out, n, cap, cp);
	return 0;
}

/* Parse a JSON string; returns malloc'd bytes (unquoted), NULL on error. */
static char *jparse_string(struct jparse *p)
{
	size_t n = 0, cap = 64;
	char *out;
	if (p->i >= p->len || p->s[p->i] != '"') {
		jerr(p, "expected string");
		return NULL;
	}
	p->i++;
	out = malloc(cap);
	if (!out) abort();
	for (;;) {
		char c;
		if (p->i >= p->len) {
			jerr(p, "unterminated string");
			free(out);
			return NULL;
		}
		c = p->s[p->i];
		if (c == '"') {
			p->i++;
			out[n] = 0;
			return out;
		}
		if (c == '\\') {
			p->i++;
			if (p->i >= p->len) {
				jerr(p, "unterminated escape");
				free(out);
				return NULL;
			}
			switch (p->s[p->i]) {
			case '"':  case '\\': case '/':
				if (n + 2 > cap) {
					cap *= 2;
					out = realloc(out, cap);
					if (!out) abort();
				}
				out[n++] = p->s[p->i];
				p->i++;
				break;
			case 'b': out[n++] = '\b'; p->i++; break;
			case 'f': out[n++] = '\f'; p->i++; break;
			case 'n': out[n++] = '\n'; p->i++; break;
			case 'r': out[n++] = '\r'; p->i++; break;
			case 't': out[n++] = '\t'; p->i++; break;
			case 'u':
				p->i++;
				if (jparse_unicode(p, &out, &n, &cap)) {
					free(out);
					return NULL;
				}
				break;
			default:
				jerr(p, "bad escape");
				free(out);
				return NULL;
			}
			if (n + 1 >= cap) {
				cap *= 2;
				out = realloc(out, cap);
				if (!out) abort();
			}
			continue;
		}
		if ((unsigned char)c < 0x20) {
			jerr(p, "control character in string");
			free(out);
			return NULL;
		}
		if (n + 2 > cap) {
			cap *= 2;
			out = realloc(out, cap);
			if (!out) abort();
		}
		out[n++] = c;
		p->i++;
	}
}

static struct jval *jparse_value(struct jparse *p);

static struct jval *jparse_container(struct jparse *p, int t)
{
	struct jval *c = jnew(t);
	char close = (t == J_ARR) ? ']' : '}';
	p->depth++;
	if (p->depth > J_MAX_DEPTH) {
		jerr(p, "nesting too deep");
		return NULL;
	}
	p->i++;
	jskipws(p);
	if (p->i < p->len && p->s[p->i] == close) {
		p->i++;
		p->depth--;
		return c;
	}
	for (;;) {
		struct jval *v;
		char *key = NULL;
		jskipws(p);
		if (t == J_OBJ) {
			key = jparse_string(p);
			if (!key)
				return NULL;
			jskipws(p);
			if (p->i >= p->len || p->s[p->i] != ':') {
				jerr(p, "expected ':'");
				free(key);
				return NULL;
			}
			p->i++;
			jskipws(p);
		}
		v = jparse_value(p);
		if (!v) {
			free(key);
			return NULL;
		}
		jpush(c, v, key);
		jskipws(p);
		if (p->i < p->len && p->s[p->i] == ',') {
			p->i++;
			continue;
		}
		if (p->i < p->len && p->s[p->i] == close) {
			p->i++;
			p->depth--;
			return c;
		}
		jerr(p, t == J_ARR ? "expected ',' or ']'" : "expected ',' or '}'");
		return NULL;
	}
}

static struct jval *jparse_value(struct jparse *p)
{
	struct jval *v;
	char *s;
	char *end;

	jskipws(p);
	if (p->i >= p->len) {
		jerr(p, "unexpected end of manifest");
		return NULL;
	}
	switch (p->s[p->i]) {
	case '{':
		return jparse_container(p, J_OBJ);
	case '[':
		return jparse_container(p, J_ARR);
	case '"':
		s = jparse_string(p);
		if (!s)
			return NULL;
		v = jnew(J_STR);
		v->str = s;
		return v;
	case 't':
		if (p->len - p->i >= 4 && !strncmp(p->s + p->i, "true", 4)) {
			v = jnew(J_TRUE);
			v->num = 1;
			p->i += 4;
			return v;
		}
		jerr(p, "bad literal");
		return NULL;
	case 'f':
		if (p->len - p->i >= 5 && !strncmp(p->s + p->i, "false", 5)) {
			v = jnew(J_FALSE);
			p->i += 5;
			return v;
		}
		jerr(p, "bad literal");
		return NULL;
	case 'n':
		if (p->len - p->i >= 4 && !strncmp(p->s + p->i, "null", 4)) {
			v = jnew(J_NULL);
			p->i += 4;
			return v;
		}
		jerr(p, "bad literal");
		return NULL;
	default:
		errno = 0;
		{
			double d = strtod(p->s + p->i, &end);
			if (end == p->s + p->i) {
				jerr(p, "bad number");
				return NULL;
			}
			v = jnew(J_NUM);
			v->num = d;
			p->i = (size_t)(end - p->s);
		}
		return v;
	}
}

/* Read and parse a whole file. Returns the root value, or NULL with err set. */
static struct jval *json_parse_file(const char *path, char *err, size_t errn)
{
	FILE *f;
	char *buf;
	size_t len, cap = 65536;
	struct jparse p;
	struct jval *root;

	f = fopen(path, "rb");
	if (!f) {
		snprintf(err, errn, "open %s: %s", path, strerror(errno));
		return NULL;
	}
	buf = malloc(cap);
	if (!buf) abort();
	len = 0;
	for (;;) {
		size_t r;
		if (len == cap) {
			if (cap > 4 * 1024 * 1024) {
				snprintf(err, errn, "manifest %s too large (>%zu bytes)", path, cap);
				fclose(f);
				free(buf);
				return NULL;
			}
			cap *= 2;
			buf = realloc(buf, cap);
			if (!buf) abort();
		}
		r = fread(buf + len, 1, cap - len, f);
		len += r;
		if (r == 0)
			break;
	}
	if (ferror(f)) {
		snprintf(err, errn, "read %s: %s", path, strerror(errno));
		fclose(f);
		free(buf);
		return NULL;
	}
	fclose(f);

	memset(&p, 0, sizeof p);
	p.s = buf;
	p.len = len;
	root = jparse_value(&p);
	if (!root) {
		snprintf(err, errn, "manifest %s: %s", path, p.err[0] ? p.err : "parse error");
		free(buf);
		return NULL;
	}
	jskipws(&p);
	if (p.i != p.len) {
		snprintf(err, errn, "manifest %s: trailing content after JSON value (offset %zu)", path, p.i);
		free(buf);
		return NULL;
	}
	free(buf);
	return root;
}

static struct jval *jobj_get(const struct jval *o, const char *key)
{
	size_t i;
	if (!o || o->t != J_OBJ)
		return NULL;
	for (i = 0; i < o->n; i++)
		if (!strcmp(o->keys[i], key))
			return o->items[i];
	return NULL;
}

static struct jval *jarr_get(const struct jval *a, size_t idx)
{
	if (!a || a->t != J_ARR || idx >= a->n)
		return NULL;
	return a->items[idx];
}

static const char *jtype_name(int t)
{
	switch (t) {
	case J_NULL: return "null";
	case J_FALSE:
	case J_TRUE: return "boolean";
	case J_NUM:  return "number";
	case J_STR:  return "string";
	case J_ARR:  return "array";
	case J_OBJ:  return "object";
	}
	return "?";
}

/* needle in buffer (not NUL-terminated) */
static int buf_contains(const char *hay, size_t n, const char *needle)
{
	size_t nl = strlen(needle);
	size_t i;
	if (!hay || n < nl)
		return 0;
	for (i = 0; i + nl <= n; i++)
		if (!memcmp(hay + i, needle, nl))
			return 1;
	return 0;
}

/* ------------------------------------------------------------------ */
/* manifest model                                                      */

enum attach_type {
	AT_KPROBE, AT_KRETPROBE, AT_TRACEPOINT, AT_RAW_TP,
	AT_FENTRY, AT_FEXIT, AT_LSM, AT_TC, AT_PERF_EVENT, AT_ITER, AT_XDP
};

struct attach_spec {
	enum attach_type type;
	const char *type_name;
	const char *program;   /* BPF program name (ELF symbol) in the object */
	const char *symbol;    /* kprobe/kretprobe/fentry/fexit target */
	const char *category;  /* tracepoint category */
	const char *name;      /* tracepoint / raw_tp name */
	const char *tc_dev;
	const char *tc_hook;   /* ingress | egress */
	const char *xdp_dev;   /* XDP interface (ifname) */
};

struct object_spec {
	char *path;
	struct attach_spec *attach;
	size_t nattach;
};

struct env_kv { char *k, *v; };

struct manifest {
	struct object_spec *objects;
	size_t nobjects;
	char *trigger_cmd;
	char *verify_cmd;
	struct env_kv *env;
	size_t nenv;
};

/* ------------------------------------------------------------------ */
/* attach dispatch table                                               */

static struct bpf_link *attach_kprobe(struct bpf_program *prog, const struct attach_spec *s);
static struct bpf_link *attach_tracepoint(struct bpf_program *prog, const struct attach_spec *s);
static struct bpf_link *attach_raw_tp(struct bpf_program *prog, const struct attach_spec *s);
static struct bpf_link *attach_trace_target(struct bpf_program *prog, const struct attach_spec *s);
static struct bpf_link *attach_lsm(struct bpf_program *prog, const struct attach_spec *s);
static struct bpf_link *attach_tc(struct bpf_program *prog, const struct attach_spec *s);
static struct bpf_link *attach_perf_event(struct bpf_program *prog, const struct attach_spec *s);
static struct bpf_link *attach_iter(struct bpf_program *prog, const struct attach_spec *s);
static struct bpf_link *attach_xdp(struct bpf_program *prog, const struct attach_spec *s);

struct attach_ops {
	const char *type_name;   /* manifest "type" value */
	enum attach_type type;
	struct bpf_link *(*fn)(struct bpf_program *prog, const struct attach_spec *s);
};

static const struct attach_ops attach_table[] = {
	{ "kprobe",     AT_KPROBE,     attach_kprobe },
	{ "kretprobe",  AT_KRETPROBE,  attach_kprobe },
	{ "tracepoint", AT_TRACEPOINT, attach_tracepoint },
	{ "raw_tp",     AT_RAW_TP,     attach_raw_tp },
	{ "fentry",     AT_FENTRY,     attach_trace_target },
	{ "fexit",      AT_FEXIT,      attach_trace_target },
	{ "lsm",        AT_LSM,        attach_lsm },
	{ "tc",         AT_TC,         attach_tc },
	{ "perf_event", AT_PERF_EVENT, attach_perf_event },
	{ "iter",       AT_ITER,       attach_iter },
	{ "xdp",        AT_XDP,        attach_xdp },
};

#define ATTACH_TABLE_N (sizeof attach_table / sizeof attach_table[0])

static const struct attach_ops *ops_for(enum attach_type t)
{
	size_t i;
	for (i = 0; i < ATTACH_TABLE_N; i++)
		if (attach_table[i].type == t)
			return &attach_table[i];
	return NULL;
}

/* ------------------------------------------------------------------ */
/* manifest validation                                                 */

static int vstr(struct jval *parent, const char *key, const char *what,
                char **out, int required)
{
	struct jval *v = jobj_get(parent, key);
	if (!v) {
		if (required)
			return fail("manifest invalid: %s: missing required key '%s'", what, key);
		*out = NULL;
		return 0;
	}
	if (v->t != J_STR)
		return fail("manifest invalid: %s: key '%s' must be a string (got %s)",
		            what, key, jtype_name(v->t));
	*out = v->str;
	return 0;
}

static const struct attach_ops *find_ops(const char *t, const char *what)
{
	size_t i;
	for (i = 0; i < ATTACH_TABLE_N; i++)
		if (!strcmp(attach_table[i].type_name, t))
			return &attach_table[i];
	fail("manifest invalid: %s: unknown attach type '%s'", what, t);
	return NULL;
}

static int key_allowed(const char *key, const char *const *allowed, size_t n)
{
	size_t i;
	for (i = 0; i < n; i++)
		if (!strcmp(key, allowed[i]))
			return 1;
	return 0;
}

/* Batch-rule key: (type, hook operand) — the symbol/name a probe-like type
 * attaches on, the category for tracepoint and iter, the program name for
 * perf_event. */
static void hook_key(const struct attach_spec *s, char *buf, size_t n)
{
	switch (s->type) {
	case AT_TRACEPOINT:
		snprintf(buf, n, "%s:%s/%s", s->type_name, s->category, s->name);
		break;
	case AT_RAW_TP:
		snprintf(buf, n, "%s:%s", s->type_name, s->name);
		break;
	case AT_TC:
		snprintf(buf, n, "%s:%s/%s", s->type_name, s->tc_dev,
		         s->tc_hook ? s->tc_hook : "egress");
		break;
	case AT_XDP:
		snprintf(buf, n, "%s:%s", s->type_name, s->xdp_dev ? s->xdp_dev : "");
		break;
	case AT_LSM:
		snprintf(buf, n, "%s:%s", s->type_name,
		         s->symbol ? s->symbol : s->program);
		break;
	case AT_PERF_EVENT:
		/* one carrier event set per program: two perf_event attaches of the
		 * same program in one boot are the same sampling hook */
		snprintf(buf, n, "%s:%s", s->type_name, s->program);
		break;
	case AT_ITER:
		snprintf(buf, n, "%s:%s", s->type_name,
		         s->category ? s->category : s->program);
		break;
	default:
		snprintf(buf, n, "%s:%s", s->type_name, s->symbol ? s->symbol : "");
		break;
	}
}

/* Walk the JSON against the schema shape; fill *m_out.
 * Returns 0, or -1 with g_err set (reason starts "manifest invalid: "). */
static int load_manifest_model(struct jval *root, struct manifest *m_out)
{
	struct jval *objs, *trig, *ver, *env;
	size_t i, j;
	struct manifest m;
	static const char *top_allowed[] = { "objects", "trigger", "verify", "env", "$comment" };
	static const char *obj_allowed[] = { "path", "attach", "$comment" };
	static const char *att_allowed[] = { "type", "program", "symbol", "category",
	                                    "name", "tc_dev", "tc_hook", "xdp_dev", "$comment" };

	memset(&m, 0, sizeof m);
	if (root->t != J_OBJ)
		return fail("manifest invalid: top level must be an object");
	for (i = 0; i < root->n; i++)
		if (!key_allowed(root->keys[i], top_allowed,
		                  sizeof top_allowed / sizeof top_allowed[0]))
			return fail("manifest invalid: unknown top-level key '%s'", root->keys[i]);

	objs = jobj_get(root, "objects");
	if (!objs || objs->t != J_ARR || objs->n < 1)
		return fail("manifest invalid: 'objects' must be a non-empty array");

	trig = jobj_get(root, "trigger");
	ver  = jobj_get(root, "verify");
	if (!trig || trig->t != J_OBJ)
		return fail("manifest invalid: missing required key 'trigger' (object with 'cmd')");
	if (!ver || ver->t != J_OBJ)
		return fail("manifest invalid: missing required key 'verify' (object with 'cmd')");
	if (vstr(trig, "cmd", "trigger", &m.trigger_cmd, 1))
		return -1;
	if (vstr(ver, "cmd", "verify", &m.verify_cmd, 1))
		return -1;
	if (!m.trigger_cmd[0])
		return fail("manifest invalid: trigger.cmd must be a non-empty string");
	if (!m.verify_cmd[0])
		return fail("manifest invalid: verify.cmd must be a non-empty string");

	env = jobj_get(root, "env");
	if (env) {
		if (env->t != J_OBJ)
			return fail("manifest invalid: 'env' must be an object");
		m.nenv = env->n;
		m.env = calloc(env->n ? env->n : 1, sizeof *m.env);
		if (!m.env) abort();
		for (j = 0; j < env->n; j++) {
			struct jval *v = env->items[j];
			const char *k = env->keys[j];
			char tmp[64];
			const char *val;
			if (!k[0] || strchr(k, '='))
				return fail("manifest invalid: env key '%s' is not usable for setenv", k);
			switch (v->t) {
			case J_STR:   val = v->str; break;
			case J_NUM:   snprintf(tmp, sizeof tmp, "%.17g", v->num); val = tmp; break;
			case J_TRUE:  val = "true"; break;
			case J_FALSE: val = "false"; break;
			default:
				return fail("manifest invalid: env[%s]: value must be a string, "
				           "number or boolean (got %s)", k, jtype_name(v->t));
			}
			m.env[j].k = strdup(k);
			m.env[j].v = strdup(val);
		}
	}

	m.nobjects = objs->n;
	m.objects = calloc(objs->n, sizeof *m.objects);
	if (!m.objects) abort();
	for (i = 0; i < objs->n; i++) {
		struct jval *o = jarr_get(objs, i);
		struct jval *att;
		char what[64];
		if (!o || o->t != J_OBJ)
			return fail("manifest invalid: objects[%zu] must be an object", i);
		snprintf(what, sizeof what, "objects[%zu]", i);
		for (j = 0; j < o->n; j++)
			if (!key_allowed(o->keys[j], obj_allowed,
			                  sizeof obj_allowed / sizeof obj_allowed[0]))
				return fail("manifest invalid: objects[%zu]: unknown key '%s'",
				            i, o->keys[j]);
		if (vstr(o, "path", what, &m.objects[i].path, 1))
			return -1;
		if (!m.objects[i].path[0])
			return fail("manifest invalid: objects[%zu].path must be non-empty", i);
		att = jobj_get(o, "attach");
		if (!att || att->t != J_ARR || att->n < 1)
			return fail("manifest invalid: objects[%zu].attach must be a non-empty array", i);
		m.objects[i].nattach = att->n;
		m.objects[i].attach = calloc(att->n, sizeof *m.objects[i].attach);
		if (!m.objects[i].attach) abort();
		for (j = 0; j < att->n; j++) {
			struct jval *a = jarr_get(att, j);
			struct attach_spec *s = &m.objects[i].attach[j];
			const struct attach_ops *ops;
			char awhat[96];
			size_t k;
			if (!a || a->t != J_OBJ)
				return fail("manifest invalid: objects[%zu].attach[%zu] must be an object", i, j);
			snprintf(awhat, sizeof awhat, "objects[%zu].attach[%zu]", i, j);
			for (k = 0; k < a->n; k++)
				if (!key_allowed(a->keys[k], att_allowed,
				                 sizeof att_allowed / sizeof att_allowed[0]))
					return fail("manifest invalid: %s: unknown key '%s'", awhat, a->keys[k]);
			if (vstr(a, "type", awhat, (char **)&s->type_name, 1))
				return -1;
			ops = find_ops(s->type_name, awhat);
			if (!ops)
				return -1;
			s->type = ops->type;
			if (vstr(a, "program", awhat, (char **)&s->program, 1))
				return -1;
			if (!s->program[0])
				return fail("manifest invalid: %s: program must be non-empty", awhat);
			if (vstr(a, "symbol",   awhat, (char **)&s->symbol,   0)) return -1;
			if (vstr(a, "category", awhat, (char **)&s->category, 0)) return -1;
			if (vstr(a, "name",     awhat, (char **)&s->name,     0)) return -1;
			if (vstr(a, "tc_dev",   awhat, (char **)&s->tc_dev,   0)) return -1;
			if (vstr(a, "tc_hook",  awhat, (char **)&s->tc_hook,  0)) return -1;
			if (vstr(a, "xdp_dev",  awhat, (char **)&s->xdp_dev,  0)) return -1;

			switch (s->type) {
			case AT_KPROBE:
			case AT_KRETPROBE:
			case AT_FENTRY:
			case AT_FEXIT:
				if (!s->symbol)
					return fail("manifest invalid: %s: attach type '%s' requires 'symbol'",
					            awhat, s->type_name);
				break;
			case AT_TRACEPOINT:
				if (!s->category || !s->name)
					return fail("manifest invalid: %s: tracepoint requires 'category' and 'name'",
					            awhat);
				break;
			case AT_RAW_TP:
				if (!s->name)
					return fail("manifest invalid: %s: raw_tp requires 'name'", awhat);
				break;
			case AT_LSM:
				break; /* hook comes from the section; symbol optional documentation */
			case AT_TC:
				if (!s->tc_dev)
					return fail("manifest invalid: %s: tc requires 'tc_dev'", awhat);
				if (s->tc_hook && strcmp(s->tc_hook, "ingress") && strcmp(s->tc_hook, "egress"))
					return fail("manifest invalid: %s: tc_hook must be 'ingress' or 'egress'", awhat);
				break;
			case AT_XDP:
				if (!s->xdp_dev)
					return fail("manifest invalid: %s: xdp requires 'xdp_dev'", awhat);
				break;
			case AT_PERF_EVENT:
				break; /* carrier event is driver-owned; no extra manifest keys */
			case AT_ITER:
				if (!s->category)
					return fail("manifest invalid: %s: iter requires 'category' "
					            "(the section's iter/<category> target)", awhat);
				break;
			}
		}
	}

	/* batch rule: never two programs at the same (type, hook operand) hook
	 * in one manifest (= one boot). Pure validation: no kernel involved. */
	{
		size_t oi, aj, oi2, aj2;
		for (oi = 0; oi < m.nobjects; oi++)
			for (aj = 0; aj < m.objects[oi].nattach; aj++) {
				char k1[256];
				hook_key(&m.objects[oi].attach[aj], k1, sizeof k1);
				for (oi2 = oi; oi2 < m.nobjects; oi2++)
					for (aj2 = (oi2 == oi) ? aj + 1 : 0;
					     aj2 < m.objects[oi2].nattach; aj2++) {
						char k2[256];
						hook_key(&m.objects[oi2].attach[aj2], k2, sizeof k2);
						if (!strcmp(k1, k2))
							return fail("manifest invalid: duplicate attach hook '%s' "
							            "(objects[%zu].attach[%zu] program '%s' vs "
							            "objects[%zu].attach[%zu] program '%s'): batch rule — "
							            "never two programs at the same (type, hook operand) "
							            "hook in one boot",
							            k1, oi, aj, m.objects[oi].attach[aj].program,
							            oi2, aj2, m.objects[oi2].attach[aj2].program);
					}
			}
	}

	*m_out = m;
	return 0;
}

/* ------------------------------------------------------------------ */
/* attach implementations (kernel 6.8 / libbpf 1.x)                    */

static struct bpf_link *attach_kprobe(struct bpf_program *prog, const struct attach_spec *s)
{
	/* Same libbpf call for kprobe and kretprobe; retprobe selects. */
	return bpf_program__attach_kprobe(prog, s->type == AT_KRETPROBE, s->symbol);
}

static struct bpf_link *attach_tracepoint(struct bpf_program *prog, const struct attach_spec *s)
{
	return bpf_program__attach_tracepoint(prog, s->category, s->name);
}

static struct bpf_link *attach_raw_tp(struct bpf_program *prog, const struct attach_spec *s)
{
	return bpf_program__attach_raw_tracepoint(prog, s->name);
}

static struct bpf_link *attach_trace_target(struct bpf_program *prog,
                                            const struct attach_spec *s)
{
	/* fentry/fexit: the kernel target comes from the program's own section
	 * (fentry/<target> / fexit/<target>); the manifest symbol must agree. */
	const char *sec = bpf_program__section_name(prog);
	char want[160];
	snprintf(want, sizeof want, "%s/%s",
	         s->type == AT_FENTRY ? "fentry" : "fexit", s->symbol);
	if (strcmp(sec, want)) {
		fail("attach: program '%s' section '%s' does not match manifest %s target '%s' "
		     "(expected section '%s')",
		     s->program, sec, s->type_name, s->symbol, want);
		return NULL;
	}
	return bpf_program__attach_trace(prog);
}

static struct bpf_link *attach_lsm(struct bpf_program *prog, const struct attach_spec *s)
{
	/* LSM hook from the program's lsm/<hook> section (kernel 6.8). */
	(void)s;
	return bpf_program__attach_lsm(prog);
}

static struct bpf_link *attach_tc(struct bpf_program *prog, const struct attach_spec *s)
{
	/* tc via libbpf's tc API: clsact qdisc on tc_dev + bpf_tc_attach at the
	 * tc_hook direction. The boot is disposable, so no detach bookkeeping. */
	unsigned int ifindex;
	enum bpf_tc_attach_point direction;
	int prog_fd, r;

	ifindex = if_nametoindex(s->tc_dev);
	if (!ifindex) {
		fail("attach: tc_dev '%s' not found: %s", s->tc_dev, strerror(errno));
		return NULL;
	}
	prog_fd = bpf_program__fd(prog);
	if (prog_fd < 0) {
		fail("attach: program '%s' has no fd", s->program);
		return NULL;
	}
	direction = (s->tc_hook && !strcmp(s->tc_hook, "ingress"))
	           ? BPF_TC_INGRESS : BPF_TC_EGRESS;

	/* clsact qdisc: bpf_tc_hook_create wants a single attach_point; INGRESS
	 * stands for clsact itself. EEXIST just means it is already there. */
	{
		LIBBPF_OPTS(bpf_tc_hook, hook,
		                    .ifindex = (int)ifindex,
		                    .attach_point = BPF_TC_INGRESS);
		r = bpf_tc_hook_create(&hook);
	}
	if (r && r != -EEXIST && errno != EEXIST) {
		fail("attach: bpf_tc_hook_create(clsact, %s): %s", s->tc_dev, strerror(errno));
		return NULL;
	}

	{
		LIBBPF_OPTS(bpf_tc_hook, hook,
		                    .ifindex = (int)ifindex,
		                    .attach_point = direction);
		LIBBPF_OPTS(bpf_tc_opts, opts, .prog_fd = prog_fd);
		r = bpf_tc_attach(&hook, &opts);
	}
	if (r) {
		fail("attach: bpf_tc_attach(%s %s): %s", s->tc_dev,
		     s->tc_hook ? s->tc_hook : "egress", strerror(errno));
		return NULL;
	}
	return (struct bpf_link *)1; /* sentinel: attached; nothing to poll */
}

static struct bpf_link *attach_xdp(struct bpf_program *prog, const struct attach_spec *s)
{
	/* XDP via the low-level libbpf API in generic (SKB) mode: reliable on veth,
	 * where native/driver XDP attach is not always available. Generic XDP runs in
	 * __netif_receive_skb_core before the AF_PACKET (ptype_all) tap, so a capture
	 * on the same ingress device observes the post-XDP packet. Disposable boot:
	 * no detach bookkeeping (the guest is torn down after the run). */
	unsigned int ifindex;
	int prog_fd, r;

	ifindex = if_nametoindex(s->xdp_dev);
	if (!ifindex) {
		fail("attach: xdp_dev '%s' not found: %s", s->xdp_dev, strerror(errno));
		return NULL;
	}
	prog_fd = bpf_program__fd(prog);
	if (prog_fd < 0) {
		fail("attach: program '%s' has no fd", s->program);
		return NULL;
	}
	r = bpf_xdp_attach((int)ifindex, prog_fd, XDP_FLAGS_SKB_MODE, NULL);
	if (r) {
		fail("attach: bpf_xdp_attach(%s, skb-mode): %s", s->xdp_dev,
		     strerror(r < 0 ? -r : errno));
		return NULL;
	}
	return (struct bpf_link *)1; /* sentinel: attached; nothing to poll */
}

/* Links beyond the first of one attach spec (perf_event opens one carrier event
 * per online CPU). main() holds only the returned link; these are held here until
 * exit the same way — the guest is disposable, no teardown. */
static struct bpf_link *g_extra_links[256];
static int g_nextra;

static void keep_link(struct bpf_link *ln)
{
	if (g_nextra < (int)(sizeof g_extra_links / sizeof g_extra_links[0])) {
		g_extra_links[g_nextra++] = ln;
	} else {
		/* past capacity: the fd stays open past exit anyway, but say so —
		 * a silently dropped link means an unsampled CPU, a harness reason
		 * for a DEED_FAILED, not a measured one */
		fprintf(stderr, "deed-driver: extra-link capacity (%zu) exhausted; "
		        "perf_event link dropped (its fd stays open past exit)\n",
		        sizeof g_extra_links / sizeof g_extra_links[0]);
	}
}

static struct bpf_link *attach_perf_event(struct bpf_program *prog,
                                           const struct attach_spec *s)
{
	/* The driver owns a generic CARRIER event: software cpu-clock, one sample
	 * per 1 ms of CPU time, opened per online CPU system-wide (pid -1). The
	 * fixture (SEC("perf_event")) runs on every sample — bpf_get_stackid and
	 * friends see the pt_regs of whatever was on that CPU. */
	struct perf_event_attr attr;
	const char *sec = bpf_program__section_name(prog);
	struct bpf_link *first = NULL;
	long ncpu;
	int cpu;

	if (strcmp(sec, "perf_event")) {
		fail("attach: program '%s' section '%s' is not a perf_event program "
		     "(expected section 'perf_event')", s->program, sec);
		return NULL;
	}
	memset(&attr, 0, sizeof attr);
	attr.size = sizeof attr;
	attr.type = PERF_TYPE_SOFTWARE;
	attr.config = PERF_COUNT_SW_CPU_CLOCK;
	attr.sample_period = 1000000;   /* ns of CPU time per sample = 1 ms */
	attr.disabled = 1;               /* enabled explicitly after SET_BPF/link */
	attr.inherit = 0;

	ncpu = sysconf(_SC_NPROCESSORS_ONLN);
	if (ncpu < 1)
		ncpu = 1;
	if (ncpu > (long)(sizeof g_extra_links / sizeof g_extra_links[0])) {
		fprintf(stderr, "deed-driver: %ld online CPUs exceed the carrier "
		        "capacity %zu; CPUs %zu..%ld get no cpu-clock carrier event "
		        "(the deed may fail to sample them)\n",
		        ncpu, sizeof g_extra_links / sizeof g_extra_links[0],
		        sizeof g_extra_links / sizeof g_extra_links[0], ncpu - 1);
		ncpu = sizeof g_extra_links / sizeof g_extra_links[0];
	}

	for (cpu = 0; cpu < (int)ncpu; cpu++) {
		int pfd = (int)syscall(SYS_perf_event_open, &attr, -1, cpu, -1, 0);
		struct bpf_link *ln;
		if (pfd < 0) {
			fail("attach: perf_event_open(cpu-clock, cpu %d): %s",
			     cpu, strerror(errno));
			return NULL;
		}
		ln = bpf_program__attach_perf_event(prog, pfd);
		if (!ln) {
			fail("attach: bpf_program__attach_perf_event(program '%s', cpu %d): %s",
			     s->program, cpu, strerror(errno));
			close(pfd);
			return NULL;
		}
		/* the 6.8 link path attaches without enabling; enable the carrier
		 * (a no-op if the link already started it) */
		if (ioctl(pfd, PERF_EVENT_IOC_ENABLE, 0)) {
			fail("attach: PERF_EVENT_IOC_ENABLE(cpu %d): %s",
			     cpu, strerror(errno));
			return NULL;
		}
		if (!first)
			first = ln;
		else
			keep_link(ln);
	}
	return first;
}

static struct bpf_link *attach_iter(struct bpf_program *prog,
                                    const struct attach_spec *s)
{
	/* iter/<category>: attach via BPF_TRACE_ITER and pin the link to bpffs
	 * (mounted by the guest runner) — the pinned link IS the seq file the
	 * manifest's trigger/verify commands read the iterator output from. */
	char want[160], pin[192];
	struct bpf_link *ln;
	const char *sec = bpf_program__section_name(prog);

	snprintf(want, sizeof want, "iter/%s", s->category);
	if (strcmp(sec, want)) {
		fail("attach: program '%s' section '%s' does not match manifest iter "
		     "category '%s' (expected section '%s')",
		     s->program, sec, s->category, want);
		return NULL;
	}
	ln = bpf_program__attach_iter(prog, NULL);
	if (!ln) {
		fail("attach: bpf_program__attach_iter(program '%s', %s): %s",
		     s->program, want, strerror(errno));
		return NULL;
	}
	snprintf(pin, sizeof pin, "/sys/fs/bpf/deed-iter-%s", s->program);
	unlink(pin); /* a stale pin from an earlier attempt/boot leg; disposable */
	if (bpf_link__pin(ln, pin)) {
		fail("attach: pin iter link of '%s' at %s failed (is bpffs mounted?): %s",
		     s->program, pin, strerror(errno));
		return NULL;
	}
	return ln;
}

/* ------------------------------------------------------------------ */
/* shell command runner (popen; env = inherited driver env + manifest) */

/* Run cmd through /bin/sh -c. On success *status_out = wait status (as pclose
 * returned it), *out/*outlen = captured stdout (malloc'd, caller frees).
 * Returns 0, or -1 if the command could not run at all. */
static int run_shell_capture(const char *cmd, char **out, size_t *outlen, int *status_out)
{
	FILE *f;
	size_t cap = 4096, n = 0;
	char *buf;
	int st;

	*out = NULL;
	*outlen = 0;
	*status_out = 0;

	f = popen(cmd, "r");
	if (!f)
		return -1;
	buf = malloc(cap);
	if (!buf) abort();
	for (;;) {
		size_t r;
		if (n == cap) {
			if (cap > 16 * 1024 * 1024)
				break; /* cap captured output; rc still used */
			cap *= 2;
			buf = realloc(buf, cap);
			if (!buf) abort();
		}
		r = fread(buf + n, 1, cap - n, f);
		n += r;
		if (r == 0)
			break;
	}
	st = pclose(f);
	*out = buf;
	*outlen = n;
	*status_out = st;
	return 0;
}

/* ------------------------------------------------------------------ */
/* main                                                                */

static void usage_exit(void)
{
	verdict_exit(EXIT_USAGE, "DEED_DRIVER_ERROR: ",
	             "usage: deed-driver <manifest.manifest.json> [--max-attach-ms <ms>]");
}

int main(int argc, char **argv)
{
	const char *manifest_path = NULL;
	const char *manifest_base;
	long max_attach_ms = 5000;
	struct jval *root;
	struct manifest m;
	struct bpf_link **links = NULL;
	size_t nlinks = 0, link_cap = 0;
	char err[512];
	int i;

	for (i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--max-attach-ms")) {
			if (i + 1 >= argc)
				verdict_exit(EXIT_DRIVER_ERROR, "DEED_DRIVER_ERROR: ",
				             "--max-attach-ms needs a value (ms)");
			max_attach_ms = strtol(argv[++i], NULL, 10);
			if (max_attach_ms < 0)
				verdict_exit(EXIT_DRIVER_ERROR, "DEED_DRIVER_ERROR: ",
				             "--max-attach-ms must be >= 0");
		} else if (!manifest_path) {
			manifest_path = argv[i];
		} else {
			usage_exit();
		}
	}
	if (!manifest_path)
		usage_exit();

	/* All manifest paths (and the trigger/verify cwd) resolve relative to the
	 * manifest's own directory: chdir there, then treat the basename normally. */
	manifest_base = strrchr(manifest_path, '/');
	manifest_base = manifest_base ? manifest_base + 1 : manifest_path;
	if (manifest_path != manifest_base) {
		char *dir = strndup(manifest_path, (size_t)(manifest_base - manifest_path));
		if (!dir) abort();
		if (chdir(dir)) {
			snprintf(err, sizeof err, "chdir to manifest dir '%s': %s", dir, strerror(errno));
			free(dir);
			verdict_exit(EXIT_DRIVER_ERROR, "DEED_DRIVER_ERROR: ", err);
		}
		free(dir);
	}

	root = json_parse_file(manifest_base, err, sizeof err);
	if (!root)
		verdict_exit(EXIT_DRIVER_ERROR, "DEED_DRIVER_ERROR: ", err);
	if (load_manifest_model(root, &m))
		verdict_exit(EXIT_DRIVER_ERROR, "DEED_DRIVER_ERROR: ", g_err);

	/* object files must exist (validation phase; before any load) */
	{
		size_t oi;
		for (oi = 0; oi < m.nobjects; oi++) {
			struct stat st;
			if (stat(m.objects[oi].path, &st)) {
				char r[320];
				snprintf(r, sizeof r,
				         "manifest invalid: object path '%s': %s",
				         m.objects[oi].path, strerror(errno));
				verdict_exit(EXIT_DRIVER_ERROR, "DEED_DRIVER_ERROR: ", r);
			}
			if (!S_ISREG(st.st_mode)) {
				char r[320];
				snprintf(r, sizeof r,
				         "manifest invalid: object path '%s' is not a regular file",
				         m.objects[oi].path);
				verdict_exit(EXIT_DRIVER_ERROR, "DEED_DRIVER_ERROR: ", r);
			}
		}
	}

	/* manifest env: set on top of the driver's inherited environment; both the
	 * trigger and the verify command (and everything they popen) inherit it. */
	{
		size_t j;
		for (j = 0; j < m.nenv; j++) {
			if (setenv(m.env[j].k, m.env[j].v, 1)) {
				char r[320];
				snprintf(r, sizeof r, "setenv(%s): %s", m.env[j].k, strerror(errno));
				verdict_exit(EXIT_DRIVER_ERROR, "DEED_DRIVER_ERROR: ", r);
			}
		}
	}

	/* load + attach; any failure = DEED_DRIVER_ERROR (exit 2) */
	link_cap = 16;
	links = calloc(link_cap, sizeof *links);
	if (!links) abort();
	{
		size_t oi, aj;
		for (oi = 0; oi < m.nobjects; oi++) {
			struct bpf_object *obj = bpf_object__open_file(m.objects[oi].path, NULL);
			if (!obj) {
				char r[320];
				snprintf(r, sizeof r, "open object '%s' failed", m.objects[oi].path);
				verdict_exit(EXIT_DRIVER_ERROR, "DEED_DRIVER_ERROR: ", r);
			}
			if (bpf_object__load(obj)) {
				char r[320];
				snprintf(r, sizeof r,
				         "load object '%s' failed (verifier/kernel rejected it?)",
				         m.objects[oi].path);
				verdict_exit(EXIT_DRIVER_ERROR, "DEED_DRIVER_ERROR: ", r);
			}
			for (aj = 0; aj < m.objects[oi].nattach; aj++) {
				const struct attach_spec *s = &m.objects[oi].attach[aj];
				const struct attach_ops *ops = ops_for(s->type);
				struct bpf_program *prog = bpf_object__find_program_by_name(obj, s->program);
				struct bpf_link *ln = NULL;
				long long deadline = now_ms() + max_attach_ms;

				if (!prog) {
					char r[320];
					snprintf(r, sizeof r, "manifest invalid: program '%s' not found in object '%s'",
					         s->program, m.objects[oi].path);
					verdict_exit(EXIT_DRIVER_ERROR, "DEED_DRIVER_ERROR: ", r);
				}
				for (;;) {
					g_err[0] = 0;
					ln = ops->fn(prog, s);
					if (ln)
						break;
					if (now_ms() >= deadline) {
						char r[480];
						if (g_err[0])
							snprintf(r, sizeof r, "%s", g_err);
						else
							snprintf(r, sizeof r,
							         "attach failed: type=%s program=%s target=%s",
							         s->type_name, s->program,
							         s->symbol ? s->symbol
							                   : (s->name ? s->name
							                              : (s->tc_dev ? s->tc_dev : "?")));
						verdict_exit(EXIT_DRIVER_ERROR, "DEED_DRIVER_ERROR: ", r);
					}
					fprintf(stderr, "deed-driver: attach %s program '%s' failed; retrying (budget %lld ms)\n",
					        s->type_name, s->program, (long long)max_attach_ms);
					sleep_ms(100);
				}
				if (nlinks == link_cap) {
					link_cap *= 2;
					links = realloc(links, link_cap * sizeof *links);
					if (!links) abort();
				}
				links[nlinks++] = ln;
			}
		}
	}
	(void)links; /* held until exit: the guest is disposable; no teardown */

	/* trigger */
	{
		char *out;
		size_t outlen;
		int status;
		if (run_shell_capture(m.trigger_cmd, &out, &outlen, &status)) {
			verdict_exit(EXIT_DRIVER_ERROR, "DEED_DRIVER_ERROR: ",
			             "trigger command could not run (popen failed)");
		}
		free(out);
		if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
			char r[256];
			snprintf(r, sizeof r, "trigger command failed (exit status %d)",
			         WIFEXITED(status) ? WEXITSTATUS(status) : -1);
			verdict_exit(EXIT_FAILED, "DEED_FAILED: ", r);
		}
	}

	/* verify: stdout must contain the line DEED_OK */
	{
		char *out;
		size_t outlen;
		int status;
		int found;
		if (run_shell_capture(m.verify_cmd, &out, &outlen, &status)) {
			verdict_exit(EXIT_DRIVER_ERROR, "DEED_DRIVER_ERROR: ",
			             "verify command could not run (popen failed)");
		}
		found = buf_contains(out, outlen, "DEED_OK");
		if (found) {
			free(out);
			verdict_exit(0, "DEED_VERIFIED: ", "yes");
		}
		{
			char r[256];
			snprintf(r, sizeof r,
			         "verify command stdout did not contain DEED_OK (exit status %d)",
			         WIFEXITED(status) ? WEXITSTATUS(status) : -1);
			free(out);
			verdict_exit(EXIT_FAILED, "DEED_FAILED: ", r);
		}
	}
}