// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * Vouch Protocol kernel enforcer.
 *
 * Small checking programs the kernel runs before a file is opened, created,
 * removed or renamed, before a connection is made, and on every packet an
 * agent's socket sends. They act only on processes (and sockets) in a
 * control group (cgroup) that the launcher registered in the `members`
 * table. Everything else passes untouched.
 *
 * For a registered process the answer is "no" unless the rules allow it:
 *
 *   1. Find the rule for the object (a path, or an address and port) in the
 *      caller's own cgroup.
 *   2. Walk up the cgroup tree through `members`, parent by parent, to the
 *      root of the agent's tree. Every level must have a rule that allows the
 *      operation. A level with no rule, or a tree deeper than MAX_DEPTH,
 *      means "no".
 *   3. If any level marks the object single use, reserve room for the report
 *      first, then spend that level's one-use grant with a compare-and-swap
 *      and remove it from the `grants` table. A grant that is already gone
 *      means "no".
 *   4. If any level labels the object (private_data, untrusted_input, exfiltration), run the
 *      two-of-three breaker: add the labels to the tree's state in
 *      `breakers`, and refuse if that would make all three. Bits only grow.
 *   5. Report the decision: allows on the `events` ring buffer, refusals on
 *      the `denials` ring buffer, so a flood of one kind cannot push out the
 *      other. A report that finds no room is counted in `stats`.
 *
 * The rule tables are written by the loader in user space, from a rule set
 * whose digest it has checked.
 */
#include "vouch_kernel.h"
#include "headers/bpf_helpers.h"
#include "headers/bpf_tracing.h"
#include "headers/bpf_core_read.h"
#include "headers/bpf_endian.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define MAX_DEPTH 8
/* Bytes of path the kernel matches, terminating zero included. */
#define PATH_BYTES 248
/* cgroup id (8 bytes) followed by the path. */
#define KEY_BYTES (8 + PATH_BYTES)

#define OP_READ (1U << 0)
#define OP_WRITE (1U << 1)
#define OP_CONNECT (1U << 2)
#define OP_PING (1U << 3)

#define RULE_SINGLE_USE (1U << 0)
/* A folder above a single-use path: moving or removing it would move the
 * single-use path to a name without the limit. */
#define RULE_GUARDED (1U << 1)

/* A labeled path itself: moving it away would give its contents a name
 * without the labels. */
#define RULE_PINNED (1U << 5)

/* The breaker's labels sit in rule flags bits 2 to 4. In the state they are
 * bits 0 to 2. */
#define LABEL_SHIFT 2
#define LABEL_PRIVATE_DATA (1U << 0)
#define LABEL_UNTRUSTED_INPUT (1U << 1)
#define LABEL_EXFILTRATION (1U << 2)
#define LABEL_ALL (LABEL_PRIVATE_DATA | LABEL_UNTRUSTED_INPUT | LABEL_EXFILTRATION)
/* How many times the breaker retries a compare-and-swap that lost a race.
 * Bits only grow and there are three, so three wins are the most a tree
 * ever has. */
#define BREAKER_TRIES 4
/* In an event's breaker word: labels in bits 0-2, the state before in bits
 * 8-10, after in bits 16-18, and this bit for a trip. */
#define BREAKER_TRIPPED (1U << 24)

/* include/uapi/asm-generic/resource.h */
#define RLIMIT_CORE 4

#define NO_RULE 0xffffffffU

/* What a network rule row is for: a port (TCP and UDP), or ICMP echo
 * requests, which have no port. */
#define NET_PORT 0
#define NET_ICMP 1

/* A group whose rules allow ICMP echo requests to some address. */
#define MEMBER_ICMP (1U << 0)

enum hook {
	HOOK_FILE_OPEN = 1,
	HOOK_CREATE = 2,
	HOOK_MKDIR = 3,
	HOOK_RMDIR = 4,
	HOOK_UNLINK = 5,
	HOOK_SYMLINK = 6,
	HOOK_RENAME_FROM = 7,
	HOOK_RENAME_TO = 8,
	HOOK_LINK = 9,
	HOOK_TRUNCATE = 10,
	HOOK_CHMOD = 11,
	HOOK_CHOWN = 12,
	HOOK_CONNECT4 = 13,
	HOOK_CONNECT6 = 14,
	HOOK_SENDMSG4 = 15,
	HOOK_SENDMSG6 = 16,
	HOOK_SOCKET_CONNECT = 17,
	HOOK_SOCKET_SENDMSG = 18,
	HOOK_CHROOT = 19,
	HOOK_USERNS = 20,
	HOOK_SOCKET_CREATE = 21,
	HOOK_SOCK_CREATE = 22,
	HOOK_LISTEN = 23,
	HOOK_SETXATTR = 24,
	HOOK_REMOVEXATTR = 25,
	HOOK_SET_ACL = 26,
	HOOK_REMOVE_ACL = 27,
	HOOK_UTIMES = 28,
	HOOK_TASK_KILL = 29,
	HOOK_RENAME_WHITEOUT = 30,
	HOOK_CONNECT_HANDED_IN = 31,
	HOOK_SENDMSG_HANDED_IN = 32,
	HOOK_BIND = 33,
	HOOK_FCNTL = 34,
	HOOK_IOCTL = 35,
	HOOK_SETNICE = 36,
	HOOK_SETIOPRIO = 37,
	HOOK_SETSCHEDULER = 38,
	HOOK_PRLIMIT = 39,
	HOOK_PTRACE = 40,
	HOOK_SETSOCKOPT = 41,
	HOOK_IPC = 42,
	HOOK_KEY = 43,
	HOOK_NOTIFY = 44,
	HOOK_FILE_SETATTR = 45,
	HOOK_MQUEUE = 46,
	HOOK_EGRESS4 = 47,
	HOOK_EGRESS6 = 48,
	HOOK_INGRESS4 = 49,
	HOOK_INGRESS6 = 50,
	HOOK_SETRLIMIT = 51,
};

enum reason {
	REASON_RULE = 0,	   /* allowed by a rule */
	REASON_GRANT_SPENT = 1,	   /* allowed, and a one-use grant was spent */
	REASON_NO_RULE = 2,	   /* refused: no rule covers the object */
	REASON_OP = 3,		   /* refused: the rule does not list the operation */
	REASON_GRANT_GONE = 4,	   /* refused: the one-use grant was already used */
	REASON_PATH = 5,	   /* refused: the path could not be read or is too long */
	REASON_TREE = 6,	   /* refused: the cgroup tree is broken or too deep */
	REASON_NO_REPORT = 7,	   /* refused: no room to report a one-use spend */
	REASON_NOT_ALLOWED = 8,	   /* refused: never allowed for an agent */
	REASON_FAMILY = 9,	   /* refused: socket family not allowed (local sockets) */
	REASON_GUARDED = 10,	   /* refused: the path holds or is a single-use path */
	REASON_SOCKET = 11,	   /* refused: socket family, type or protocol not allowed */
	REASON_OUTSIDE = 12,	   /* refused: the target process is outside the agent's tree */
	REASON_PACKET = 13,	   /* refused: a packet form agents do not send */
	REASON_BREAKER = 14,	   /* refused: it would give the tree all three labels */
	REASON_BREAKER_BUSY = 15,  /* refused: the breaker state kept changing */
	REASON_SECOND_NAME = 16,   /* refused: a file with a second name, under labels */
	REASON_LINK_OR_FOLDER = 17, /* refused: a link made, or a link or folder moved, under labels */
};

/* A refuse mask has two parts. Its low byte lists rule flags refused as
 * REASON_GUARDED. Its second byte lists flags refused with the reason in
 * its top byte, so a labeled row can say why it refused. */
#define LABEL_BITS (LABEL_ALL << LABEL_SHIFT)
#define REFUSE_LABELED(reason) ((LABEL_BITS << 8) | ((__u32)(reason) << 24))

enum stat {
	STAT_DROPPED_ALLOW = 0, /* allows not reported: the events ring buffer was full */
	STAT_DENIED = 1,
	STAT_ALLOWED = 2,
	STAT_SPENT = 3,
	STAT_DROPPED_DENY = 4, /* refusals not reported: the denials ring buffer was full */
	STAT_TRIPPED = 5,      /* operations the breaker refused */
	STAT_INGRESS = 6,      /* packets kept from a breaker tree, counted only */
	STAT_COUNT = 7,
};

struct member {
	__u64 parent; /* parent cgroup id, 0 at the root of the agent's tree */
	__u32 depth;
	__u32 flags; /* MEMBER_ICMP */
};

struct rule_value {
	__u32 ops;
	__u32 flags;
	__u32 grant; /* rule index whose one-use grant this object spends */
	__u32 rule;  /* rule index of the most specific covering rule */
};

struct path_key {
	__u32 prefixlen;
	__u8 data[KEY_BYTES];
};

struct net_key {
	__u64 cgroup;
	__u8 addr[16]; /* IPv6, or IPv4 written as ::ffff:a.b.c.d */
	__u16 port;    /* host byte order; 0 for ICMP */
	__u16 kind;    /* NET_PORT or NET_ICMP */
	__u32 pad;
};

struct grant_key {
	__u64 cgroup;
	__u32 rule;
	__u32 pad;
};

struct grant_value {
	__u64 cgroup; /* copy of the key, checked before a spend */
	__u32 rule;
	__u32 pad;
	__u64 word; /* serial << 8 | remaining uses */
};

struct event {
	__u64 boot_ns;
	__u64 cgroup;
	__u32 pid;
	__u32 tid;
	__u32 hook;
	__u32 denied;
	__u32 reason;
	__u32 ops;
	__u32 rule;
	__u16 port;
	__u16 family;
	__u32 extra[2]; /* socket type and protocol, target process and signal, or packet protocol */
	__u32 breaker;	/* labels, state before and after, trip (BREAKER_*) */
	__u32 spare;
	__u8 addr[16];
	char comm[16];
	char path[PATH_BYTES];
};

#define MAX_COMPONENTS 32

/* Room to build two path keys, with slack for a name appended past the end,
 * and the folder names found while walking up from a dentry. Each thread has
 * its own, kept with the thread (task storage): a program run that the
 * kernel preempts part way through cannot have its path overwritten by
 * another thread's run on the same processor. */
struct scratch {
	struct path_key key[2];
	__u8 slack[256];
	__u64 names[MAX_COMPONENTS];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, __u64);
	__type(value, struct member);
} members SEC(".maps");

/* The two-of-three breaker state of one agent tree, keyed by the tree's
 * root cgroup id. The loader writes it, with the starting bits, before any
 * labeled rule can be reached; after that only these programs change
 * `bits`, and only by adding to them. */
struct breaker_slot {
	__u64 bits;  /* LABEL_* */
	__u64 trips; /* operations refused by the breaker */
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, __u64);
	__type(value, struct breaker_slot);
} breakers SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 8192);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct path_key);
	__type(value, struct rule_value);
} file_rules SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, struct net_key);
	__type(value, struct rule_value);
} net_rules SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct grant_key);
	__type(value, struct grant_value);
} grants SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, STAT_COUNT);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct scratch);
} scratch_space SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} denials SEC(".maps");

/* The path an agent's utimes() call names, kept for the thread while the
 * kernel runs vfs_utimes, because the attribute hook sees only the dentry. */
struct utimes_target {
	__u64 dentry; /* struct dentry * */
	__u64 mnt;    /* struct vfsmount * */
	__u32 active;
	__u32 decided;
	__s32 result;
	__u32 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct utimes_target);
} utimes_paths SEC(".maps");

/* Keeps the event layout in the object's type information, so the loader's
 * Go type is generated from it. */
const struct event *unused_event __attribute__((unused));

static __always_inline void count(__u32 which)
{
	__u64 *n = bpf_map_lookup_elem(&stats, &which);
	if (n)
		__sync_fetch_and_add(n, 1);
}

static __always_inline struct member *member_of(__u64 cgroup)
{
	return bpf_map_lookup_elem(&members, &cgroup);
}

static __always_inline void put_cgroup(struct path_key *k, __u64 cgroup)
{
	__builtin_memcpy(k->data, &cgroup, sizeof(cgroup));
}

/*
 * Look up the rule for the object at one level of the tree. `kind` is a
 * constant after inlining, so only one branch remains.
 */
static __always_inline struct rule_value *
lookup_rule(int is_file, struct path_key *pk, struct net_key *nk, __u64 cgroup)
{
	if (is_file) {
		put_cgroup(pk, cgroup);
		return bpf_map_lookup_elem(&file_rules, pk);
	}
	nk->cgroup = cgroup;
	return bpf_map_lookup_elem(&net_rules, nk);
}

static __always_inline void fill_event(struct event *e, int is_file, struct path_key *pk,
				       struct net_key *nk, __u64 cgroup, __u32 hook, __u32 want)
{
	__u64 id = bpf_get_current_pid_tgid();
	e->boot_ns = bpf_ktime_get_boot_ns();
	e->cgroup = cgroup;
	e->pid = id >> 32;
	e->tid = (__u32)id;
	e->hook = hook;
	e->ops = want;
	e->rule = NO_RULE;
	e->port = 0;
	e->family = 0;
	e->extra[0] = 0;
	e->extra[1] = 0;
	e->breaker = 0;
	e->spare = 0;
	__builtin_memset(e->addr, 0, sizeof(e->addr));
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	if (is_file) {
		bpf_probe_read_kernel(e->path, sizeof(e->path), &pk->data[8]);
	} else {
		e->path[0] = 0;
		e->port = nk->port;
		__builtin_memcpy(e->addr, nk->addr, sizeof(e->addr));
	}
}

static __always_inline void finish(struct event *e, __u32 denied, __u32 reason, __u32 rule)
{
	if (!e)
		return;
	e->denied = denied;
	e->reason = reason;
	e->rule = rule;
	bpf_ringbuf_submit(e, 0);
}

/* Write one decision to a ring buffer, or count it as unreported. */
static __always_inline void report(void *ring, __u32 dropped, int is_file, struct path_key *pk,
				   struct net_key *nk, __u64 cgroup, __u32 hook, __u32 want,
				   __u32 denied, __u32 reason, __u32 rule, __u32 breaker)
{
	struct event *e = bpf_ringbuf_reserve(ring, sizeof(struct event), 0);

	if (!e) {
		count(dropped);
		return;
	}
	fill_event(e, is_file, pk, nk, cgroup, hook, want);
	e->breaker = breaker;
	finish(e, denied, reason, rule);
}

/*
 * The two-of-three breaker, for an operation whose object carries `labels`
 * in the tree rooted at `root`. Returns 0 to go on, or the refusal reason.
 *
 * It adds the labels to the tree's state with a compare-and-swap. If that
 * would make all three, it refuses and leaves the state as it was. A change
 * is always reported, so room for the report is reserved (in *ep) before
 * the swap; the caller turns it into the operation's report, or discards it
 * on a refusal that left the state unchanged. *word gets the event's
 * breaker word. A refusal adds to the tree's trip count only when it is
 * the tree's own operation (own): a packet arriving from outside is not.
 */
static __always_inline __u32 breaker_step(__u64 root, __u32 labels, struct event **ep, __u32 *word,
					  int own)
{
	struct breaker_slot *b = bpf_map_lookup_elem(&breakers, &root);
	int k;

	if (!b)
		return REASON_TREE;
	for (k = 0; k < BREAKER_TRIES; k++) {
		__u64 old = *(volatile __u64 *)&b->bits;
		__u64 next = old | labels;

		*word = labels | ((__u32)old << 8) | ((__u32)next << 16);
		if ((next & LABEL_ALL) == LABEL_ALL) {
			*word = labels | ((__u32)old << 8) | ((__u32)old << 16) | BREAKER_TRIPPED;
			if (own) {
				__sync_fetch_and_add(&b->trips, 1);
				count(STAT_TRIPPED);
			}
			return REASON_BREAKER;
		}
		if (next == old)
			return 0;
		if (!*ep) {
			*ep = bpf_ringbuf_reserve(&events, sizeof(struct event), 0);
			if (!*ep)
				return REASON_NO_REPORT;
		}
		if (__sync_val_compare_and_swap(&b->bits, old, next) == old)
			return 0;
	}
	return REASON_BREAKER_BUSY;
}

/* True when the state word records a change of the tree's bits. */
static __always_inline bool breaker_changed(__u32 word)
{
	return ((word >> 8) & LABEL_ALL) != ((word >> 16) & LABEL_ALL);
}

/*
 * The decision for one object. Returns 0 to allow and -EPERM to refuse.
 * The caller has checked that `cgroup` is a member. A rule at any level
 * carrying a flag in `refuse` refuses the operation.
 */
static __always_inline int decide(int is_file, struct path_key *pk, struct net_key *nk,
				  __u64 cgroup, __u32 want, __u32 hook, __u32 refuse)
{
	struct event *e = 0;
	__u32 reason = REASON_RULE;
	__u32 rule = NO_RULE;
	__u32 labels = 0;
	__u32 word = 0;
	bool single = false;
	bool reached_root = false;
	__u64 level = cgroup;
	int i;

	/* Every level, child first, must allow the operation. */
	for (i = 0; i < MAX_DEPTH; i++) {
		struct rule_value *v = lookup_rule(is_file, pk, nk, level);
		struct member *m;

		if (!v) {
			reason = REASON_NO_RULE;
			goto deny;
		}
		if (v->flags & refuse & 0xff) {
			reason = REASON_GUARDED;
			rule = v->rule;
			goto deny;
		}
		if (v->flags & (refuse >> 8) & 0xff) {
			reason = refuse >> 24;
			rule = v->rule;
			goto deny;
		}
		if (v->ops == 0) {
			reason = REASON_NO_RULE;
			goto deny;
		}
		if ((v->ops & want) != want) {
			reason = REASON_OP;
			rule = v->rule;
			goto deny;
		}
		if (i == 0)
			rule = v->rule;
		if (v->flags & RULE_SINGLE_USE)
			single = true;
		labels |= (v->flags >> LABEL_SHIFT) & LABEL_ALL;
		m = member_of(level);
		if (!m) {
			reason = REASON_TREE;
			goto deny;
		}
		if (m->parent == 0) {
			reached_root = true;
			break;
		}
		level = m->parent;
	}
	if (!reached_root) {
		reason = REASON_TREE;
		goto deny;
	}

	/* The breaker comes before a one-use grant is spent, so a refusal here
	 * leaves the grant unspent. `level` is the tree's root. */
	if (labels) {
		reason = breaker_step(level, labels, &e, &word, 1);
		if (reason) {
			if (e)
				bpf_ringbuf_discard(e, 0);
			goto deny;
		}
	}

	if (single) {
		/* A spend is always reported, so the report's room comes first. */
		if (!e)
			e = bpf_ringbuf_reserve(&events, sizeof(struct event), 0);
		if (!e) {
			reason = REASON_NO_REPORT;
			goto deny;
		}
		level = cgroup;
		for (i = 0; i < MAX_DEPTH; i++) {
			struct rule_value *v = lookup_rule(is_file, pk, nk, level);
			struct member *m;

			if (!v) {
				reason = REASON_NO_RULE;
				goto late;
			}
			if (v->flags & RULE_SINGLE_USE) {
				struct grant_key gk = { .cgroup = level, .rule = v->grant };
				struct grant_value *g = bpf_map_lookup_elem(&grants, &gk);
				__u64 gw;

				if (!g || g->cgroup != level || g->rule != v->grant) {
					reason = REASON_GRANT_GONE;
					goto late;
				}
				gw = g->word;
				if ((gw & 0xff) == 0) {
					reason = REASON_GRANT_GONE;
					goto late;
				}
				if (__sync_val_compare_and_swap(&g->word, gw, gw - 1) != gw) {
					reason = REASON_GRANT_GONE;
					goto late;
				}
				if (((gw - 1) & 0xff) == 0)
					bpf_map_delete_elem(&grants, &gk);
				if (level == cgroup)
					rule = v->grant;
			}
			m = member_of(level);
			if (!m || m->parent == 0)
				break;
			level = m->parent;
		}
		fill_event(e, is_file, pk, nk, cgroup, hook, want);
		e->breaker = word;
		finish(e, 0, REASON_GRANT_SPENT, rule);
		count(STAT_SPENT);
		count(STAT_ALLOWED);
		return 0;
late:
		/* Refused after the breaker ran. If it changed the state, the
		 * change is reported here, as this refusal. */
		if (breaker_changed(word)) {
			fill_event(e, is_file, pk, nk, cgroup, hook, want);
			e->breaker = word;
			finish(e, 1, reason, rule);
			count(STAT_DENIED);
			return -EPERM;
		}
		bpf_ringbuf_discard(e, 0);
		goto deny;
	}

	if (e) {
		/* The breaker changed the state and reserved this report. */
		fill_event(e, is_file, pk, nk, cgroup, hook, want);
		e->breaker = word;
		finish(e, 0, REASON_RULE, rule);
		count(STAT_ALLOWED);
		return 0;
	}
	report(&events, STAT_DROPPED_ALLOW, is_file, pk, nk, cgroup, hook, want, 0, REASON_RULE, rule,
	       word);
	count(STAT_ALLOWED);
	return 0;

deny:
	report(&denials, STAT_DROPPED_DENY, is_file, pk, nk, cgroup, hook, want, 1, reason, rule,
	       word);
	count(STAT_DENIED);
	return -EPERM;
}

/* Report a refusal that is not about a path or address rule. */
static __always_inline int refuse_event(__u64 cgroup, __u32 hook, __u32 want, __u32 reason,
					__u16 family, __u32 extra0, __u32 extra1)
{
	struct event *e = bpf_ringbuf_reserve(&denials, sizeof(struct event), 0);

	if (e) {
		struct net_key nk = {};
		fill_event(e, 0, 0, &nk, cgroup, hook, want);
		e->family = family;
		e->extra[0] = extra0;
		e->extra[1] = extra1;
		finish(e, 1, reason, NO_RULE);
	} else {
		count(STAT_DROPPED_DENY);
	}
	count(STAT_DENIED);
	return -EPERM;
}

/* This thread's scratch space, made on first use. NULL (no memory) means
 * the caller refuses. */
static __always_inline struct scratch *scratch(void)
{
	return bpf_task_storage_get(&scratch_space, bpf_get_current_task_btf(), 0,
				    BPF_LOCAL_STORAGE_GET_F_CREATE);
}

/* The same space from inside a bpf_loop step, where it already exists. */
static __always_inline struct scratch *scratch_again(void)
{
	return bpf_task_storage_get(&scratch_space, bpf_get_current_task_btf(), 0, 0);
}

/*
 * Write the path of `p` into key `k` and set its prefix length. Returns the
 * path length with its terminating zero, or a negative value.
 */
static __always_inline long path_into(struct path_key *k, struct path *p)
{
	long n = bpf_d_path(p, (char *)&k->data[8], PATH_BYTES);
	if (n <= 0 || n > PATH_BYTES)
		return -1;
	k->prefixlen = (8 + n) * 8;
	return n;
}

/* Write the path of folder `dir` followed by the name of `d` into `k`. */
static __always_inline long child_into(struct path_key *k, struct path *dir, struct dentry *d)
{
	const unsigned char *name = BPF_CORE_READ(d, d_name.name);
	long n = bpf_d_path(dir, (char *)&k->data[8], PATH_BYTES);
	__u32 at;
	long m;

	if (n <= 0 || n > PATH_BYTES)
		return -1;
	at = 8 + n - 1; /* the terminating zero */
	if (n > 2) {
		/* not the root folder: add a separator */
		if (at > KEY_BYTES - 1)
			return -1;
		k->data[at] = '/';
		at++;
	}
	if (at > KEY_BYTES)
		return -1;
	m = bpf_probe_read_kernel_str(&k->data[at], 256, name);
	if (m <= 0)
		return -1;
	n = (long)at - 8 + m;
	if (n > PATH_BYTES)
		return -1;
	k->prefixlen = (8 + n) * 8;
	return n;
}

/*
 * Like child_into, for hooks where the kernel does not offer bpf_d_path:
 * walk from the folder up to the root of the mount namespace, crossing
 * mount points, then write the names out from the top down. Both loops run
 * through bpf_loop, so the verifier checks each step once. With no `last`
 * name, the path is the folder's own.
 */
struct walk {
	struct dentry *d;
	struct mount *mnt;
	struct dentry *last;
	__u32 n;
	__u32 at;
	int top; /* reached the root */
	int bad; /* too deep or too long */
};

static long walk_up(__u64 index, void *data)
{
	struct walk *w = data;
	struct scratch *s = scratch_again();
	/* Copies, so the CO-RE reads below relocate only kernel types. */
	struct dentry *d = w->d;
	struct mount *mnt = w->mnt;
	struct dentry *root, *parent;

	if (!s) {
		w->bad = 1;
		return 1;
	}
	root = BPF_CORE_READ(mnt, mnt.mnt_root);
	if (d == root) {
		struct mount *up = BPF_CORE_READ(mnt, mnt_parent);
		if (up == mnt) {
			w->top = 1;
			return 1;
		}
		w->d = BPF_CORE_READ(mnt, mnt_mountpoint);
		w->mnt = up;
		return 0;
	}
	parent = BPF_CORE_READ(d, d_parent);
	if (parent == d) {
		w->top = 1;
		return 1;
	}
	if (w->n >= MAX_COMPONENTS) {
		w->bad = 1;
		return 1;
	}
	s->names[w->n & (MAX_COMPONENTS - 1)] = (__u64)BPF_CORE_READ(d, d_name.name);
	w->n++;
	w->d = parent;
	return 0;
}

static long write_down(__u64 index, void *data)
{
	struct walk *w = data;
	struct scratch *s = scratch_again();
	const unsigned char *name;
	__u32 at = w->at;
	long m;

	if (!s) {
		w->bad = 1;
		return 1;
	}
	if (index > w->n)
		return 1;
	if (index == w->n) {
		struct dentry *last = w->last;
		if (!last)
			return 1;
		name = BPF_CORE_READ(last, d_name.name);
	}
	else
		name = (const unsigned char *)s->names[(w->n - 1 - index) & (MAX_COMPONENTS - 1)];
	if (at > KEY_BYTES - 1) {
		w->bad = 1;
		return 1;
	}
	/* Keep the bound where the verifier can see it. */
	barrier_var(at);
	at &= KEY_BYTES - 1;
	s->key[0].data[at] = '/';
	at++;
	m = bpf_probe_read_kernel_str(&s->key[0].data[at], 256, name);
	if (m <= 0) {
		w->bad = 1;
		return 1;
	}
	at += m - 1;
	if (at - 8 > PATH_BYTES - 1) {
		w->bad = 1;
		return 1;
	}
	w->at = at;
	return 0;
}

static __always_inline long walk_dentry(struct scratch *s, struct dentry *d, struct vfsmount *vm,
					struct dentry *last)
{
	struct walk w = {
		.d = d,
		.mnt = (void *)vm - bpf_core_field_offset(struct mount, mnt),
		.last = last,
		.at = 8,
	};
	long m;

	bpf_loop(2 * MAX_COMPONENTS, walk_up, &w, 0);
	if (!w.top || w.bad)
		return -1;
	bpf_loop(MAX_COMPONENTS + 1, write_down, &w, 0);
	if (w.bad || w.at > KEY_BYTES - 1)
		return -1;
	if (w.at == 8) {
		/* The root folder itself. */
		s->key[0].data[8] = '/';
		w.at = 9;
	}
	if (w.at < 9)
		return -1;
	m = w.at - 8 + 1; /* with the terminating zero */
	s->key[0].prefixlen = (8 + m) * 8;
	return m;
}

static __always_inline long walk_into(struct scratch *s, struct path *dir, struct dentry *last)
{
	return walk_dentry(s, BPF_CORE_READ(dir, dentry), BPF_CORE_READ(dir, mnt), last);
}

static __always_inline int deny_path(__u64 cgroup, __u32 hook, __u32 want)
{
	return refuse_event(cgroup, hook, want, REASON_PATH, 0, 0, 0);
}

/* The rows where a link may not be made: guarded folders, pinned patterns,
 * and every row that carries breaker labels. */
#define NO_LINK_HERE (RULE_GUARDED | RULE_PINNED | REFUSE_LABELED(REASON_LINK_OR_FOLDER))

static __always_inline __u32 file_type(struct dentry *dentry)
{
	struct inode *inode = BPF_CORE_READ(dentry, d_inode);

	return inode ? (BPF_CORE_READ(inode, i_mode) & S_IFMT) : 0;
}

/* A file with more than one name (a hard link). Its other names may sit
 * where no labels are, so it must not be reached under labels. A folder
 * always has several, so it never counts. */
static __always_inline bool has_other_names(struct dentry *dentry)
{
	struct inode *inode = BPF_CORE_READ(dentry, d_inode);

	if (!inode || (BPF_CORE_READ(inode, i_mode) & S_IFMT) == S_IFDIR)
		return false;
	return BPF_CORE_READ(inode, i_nlink) > 1;
}

static __always_inline int check_path(struct path *p, __u32 want, __u32 hook, __u32 refuse)
{
	__u64 cgroup = bpf_get_current_cgroup_id();
	struct scratch *s;

	if (!member_of(cgroup))
		return 0;
	s = scratch();
	if (!s || path_into(&s->key[0], p) < 0)
		return deny_path(cgroup, hook, want);
	return decide(1, &s->key[0], 0, cgroup, want, hook, refuse);
}

static __always_inline int check_child(struct path *dir, struct dentry *d, __u32 want, __u32 hook,
				       __u32 refuse)
{
	__u64 cgroup = bpf_get_current_cgroup_id();
	struct scratch *s;

	if (!member_of(cgroup))
		return 0;
	s = scratch();
	if (!s || child_into(&s->key[0], dir, d) < 0)
		return deny_path(cgroup, hook, want);
	return decide(1, &s->key[0], 0, cgroup, want, hook, refuse);
}

static __always_inline int deny_always(__u32 hook)
{
	__u64 cgroup = bpf_get_current_cgroup_id();

	if (!member_of(cgroup))
		return 0;
	return refuse_event(cgroup, hook, 0, REASON_NOT_ALLOWED, 0, 0, 0);
}

static __always_inline int refuse_mqueue(void)
{
	__u64 cgroup = bpf_get_current_cgroup_id();

	if (!member_of(cgroup))
		return 0;
	return refuse_event(cgroup, HOOK_MQUEUE, 0, REASON_NOT_ALLOWED, 0, 0, 0);
}

SEC("lsm/file_open")
int BPF_PROG(vouch_file_open, struct file *file, int ret)
{
	unsigned long magic;
	__u32 want = 0;
	fmode_t mode;

	if (ret)
		return ret;
	/* A pidfd, the handle pidfd_open() and clone() give for a process, is a
	 * file in the kernel's own pidfs mount since Linux 6.9, and no rule can
	 * name it. Having one gives no access: signals through it, taking the
	 * process's files and tracing it are judged by the checks below. */
	magic = BPF_CORE_READ(file, f_path.dentry, d_sb, s_magic);
	if (magic == PIDFS_MAGIC)
		return 0;
	mode = BPF_CORE_READ(file, f_mode);
	if (mode & FMODE_READ)
		want |= OP_READ;
	if (mode & FMODE_WRITE)
		want |= OP_WRITE;
	if (!want)
		want = OP_READ;
	/* O_TRUNC empties the file whatever the access mode, so it needs
	 * write. The kernel clears the flag only after this hook. */
	if (BPF_CORE_READ(file, f_flags) & O_TRUNC)
		want |= OP_WRITE;
	/* A POSIX message queue is a file in the kernel's own mqueue mount,
	 * whose paths would read as "/<name>". Agents open none. */
	if (magic == MQUEUE_MAGIC)
		return refuse_mqueue();
	/* A file with a second name is never opened under labels: the agent
	 * could reach the same data under the other, unlabeled name. */
	return check_path(&file->f_path, want, HOOK_FILE_OPEN,
			  has_other_names(BPF_CORE_READ(file, f_path.dentry)) ?
				  REFUSE_LABELED(REASON_SECOND_NAME) : 0);
}

/*
 * POSIX message queues. mq_open() makes a queue without the create hooks
 * above, and mq_unlink() removes one without the remove hooks, so these
 * catch both on the mqueue mount. Every user's queues share one machine-wide
 * limit, so an agent makes none.
 */
SEC("lsm/inode_create")
int BPF_PROG(vouch_inode_create, struct inode *dir, struct dentry *dentry, umode_t mode, int ret)
{
	if (ret)
		return ret;
	if (BPF_CORE_READ(dir, i_sb, s_magic) != MQUEUE_MAGIC)
		return 0;
	return refuse_mqueue();
}

SEC("lsm/inode_unlink")
int BPF_PROG(vouch_inode_unlink, struct inode *dir, struct dentry *dentry, int ret)
{
	if (ret)
		return ret;
	if (BPF_CORE_READ(dir, i_sb, s_magic) != MQUEUE_MAGIC)
		return 0;
	return refuse_mqueue();
}

SEC("lsm/path_mknod")
int BPF_PROG(vouch_path_mknod, const struct path *dir, struct dentry *dentry, umode_t mode,
	     unsigned int dev, int ret)
{
	__u64 cgroup;
	struct scratch *s;

	if (ret)
		return ret;
	/* Creating a file, also through open() with O_CREAT. This hook may not
	 * call bpf_d_path, so the path is found by walking up. */
	cgroup = bpf_get_current_cgroup_id();
	if (!member_of(cgroup))
		return 0;
	s = scratch();
	if (!s || walk_into(s, (struct path *)dir, dentry) < 0)
		return deny_path(cgroup, HOOK_CREATE, OP_WRITE);
	return decide(1, &s->key[0], 0, cgroup, OP_WRITE, HOOK_CREATE, 0);
}

SEC("lsm/path_mkdir")
int BPF_PROG(vouch_path_mkdir, const struct path *dir, struct dentry *dentry, umode_t mode, int ret)
{
	if (ret)
		return ret;
	return check_child((struct path *)dir, dentry, OP_WRITE, HOOK_MKDIR, 0);
}

/* A folder above a single-use path is not removed, so it cannot be made
 * again from a folder prepared elsewhere. */
SEC("lsm/path_rmdir")
int BPF_PROG(vouch_path_rmdir, const struct path *dir, struct dentry *dentry, int ret)
{
	if (ret)
		return ret;
	return check_child((struct path *)dir, dentry, OP_WRITE, HOOK_RMDIR, RULE_GUARDED);
}

SEC("lsm/path_unlink")
int BPF_PROG(vouch_path_unlink, const struct path *dir, struct dentry *dentry, int ret)
{
	if (ret)
		return ret;
	return check_child((struct path *)dir, dentry, OP_WRITE, HOOK_UNLINK, 0);
}


static __always_inline bool is_link(struct dentry *dentry)
{
	return file_type(dentry) == S_IFLNK;
}

SEC("lsm/path_symlink")
int BPF_PROG(vouch_path_symlink, const struct path *dir, struct dentry *dentry,
	     const char *old_name, int ret)
{
	if (ret)
		return ret;
	/* A link made where a guarded folder or a pinned pattern belongs
	 * would send later writers there somewhere else, without the path's
	 * labels, and so would a link made inside a labeled folder: a later
	 * writer's data would land outside it. A real folder (mkdir) keeps the
	 * path, so it stays allowed. */
	return check_child((struct path *)dir, dentry, OP_WRITE, HOOK_SYMLINK, NO_LINK_HERE);
}

SEC("lsm/path_link")
int BPF_PROG(vouch_path_link, struct dentry *old_dentry, const struct path *new_dir,
	     struct dentry *new_dentry, int ret)
{
	__u64 cgroup;
	struct event *e;

	if (ret)
		return ret;
	cgroup = bpf_get_current_cgroup_id();
	if (!member_of(cgroup))
		return 0;
	/* A hard link is a second name for a file, which could carry a file
	 * from a place the agent may only read into one it may write. Agents
	 * never make them. */
	e = bpf_ringbuf_reserve(&denials, sizeof(struct event), 0);
	if (e) {
		struct scratch *s = scratch();
		struct net_key nk = {};
		if (s && child_into(&s->key[0], (struct path *)new_dir, new_dentry) > 0)
			fill_event(e, 1, &s->key[0], &nk, cgroup, HOOK_LINK, OP_WRITE);
		else
			fill_event(e, 0, 0, &nk, cgroup, HOOK_LINK, OP_WRITE);
		finish(e, 1, REASON_NOT_ALLOWED, NO_RULE);
	} else {
		count(STAT_DROPPED_DENY);
	}
	count(STAT_DENIED);
	return -EPERM;
}

/*
 * Moving a file out of a place reads it there and removes it there, so the
 * old name needs read and write. Swapping two names (RENAME_EXCHANGE) moves
 * each file out of its place, so both names need read and write. A
 * single-use path, and every folder above one, stays where it is: moving it
 * would give the path a name without the limit. The same holds for a path
 * the breaker labels, and every folder above one (RULE_PINNED, guarded):
 * moved, its contents would have a name without the labels. Leaving a whiteout behind
 * (RENAME_WHITEOUT) is for overlay file systems, not agents.
 */
SEC("lsm/path_rename")
int BPF_PROG(vouch_path_rename, const struct path *old_dir, struct dentry *old_dentry,
	     const struct path *new_dir, struct dentry *new_dentry, unsigned int flags, int ret)
{
	__u32 to_want = OP_WRITE;
	/* Nothing may be renamed onto a labeled pattern: a link moved there
	 * would send later writers elsewhere, without the pattern's labels. */
	__u32 to_refuse = RULE_GUARDED | RULE_PINNED;
	int err;

	if (ret)
		return ret;
	if (flags & RENAME_WHITEOUT)
		return deny_always(HOOK_RENAME_WHITEOUT);
	__u32 from_refuse = RULE_GUARDED | RULE_SINGLE_USE | RULE_PINNED;

	if (flags & RENAME_EXCHANGE) {
		to_want = OP_READ | OP_WRITE;
		to_refuse = RULE_GUARDED | RULE_SINGLE_USE | RULE_PINNED;
	}
	/* A link may not be moved into, out of or within a labeled place, as
	 * it may not be made there (vouch_path_symlink). With an exchange the
	 * other name moves too. */
	if (is_link(old_dentry) || ((flags & RENAME_EXCHANGE) && is_link(new_dentry))) {
		from_refuse |= NO_LINK_HERE;
		to_refuse |= NO_LINK_HERE;
	}
	/* Nor may a folder be moved into or within a labeled place: it could
	 * hold a link made where no labels are. Only breaker trees have label
	 * bits. */
	if (file_type(old_dentry) == S_IFDIR)
		to_refuse |= NO_LINK_HERE;
	if ((flags & RENAME_EXCHANGE) && file_type(new_dentry) == S_IFDIR)
		from_refuse |= NO_LINK_HERE;
	/* Nor a file with a second name, whose other name has no labels. A
	 * mask carries one labeled reason, so a link or folder keeps its own. */
	if (has_other_names(old_dentry) && !(to_refuse >> 8))
		to_refuse |= REFUSE_LABELED(REASON_SECOND_NAME);
	if ((flags & RENAME_EXCHANGE) && has_other_names(new_dentry) && !(from_refuse >> 8))
		from_refuse |= REFUSE_LABELED(REASON_SECOND_NAME);
	err = check_child((struct path *)old_dir, old_dentry, OP_READ | OP_WRITE, HOOK_RENAME_FROM,
			  from_refuse);
	if (err)
		return err;
	return check_child((struct path *)new_dir, new_dentry, to_want, HOOK_RENAME_TO, to_refuse);
}

SEC("lsm/path_truncate")
int BPF_PROG(vouch_path_truncate, const struct path *path, int ret)
{
	if (ret)
		return ret;
	return check_path((struct path *)path, OP_WRITE, HOOK_TRUNCATE, 0);
}

/*
 * Watching a file or folder for changes (inotify, fanotify) reports the
 * names of files made, opened, changed and removed in it, so it needs read.
 * This hook may not call bpf_d_path, so the path is found by walking up.
 */
SEC("lsm/path_notify")
int BPF_PROG(vouch_path_notify, const struct path *path, __u64 mask, unsigned int obj_type,
	     int ret)
{
	__u64 cgroup;
	struct scratch *s;

	if (ret)
		return ret;
	cgroup = bpf_get_current_cgroup_id();
	if (!member_of(cgroup))
		return 0;
	s = scratch();
	if (!s || walk_into(s, (struct path *)path, 0) < 0)
		return deny_path(cgroup, HOOK_NOTIFY, OP_READ);
	return decide(1, &s->key[0], 0, cgroup, OP_READ, HOOK_NOTIFY, 0);
}

/*
 * file_setattr() (Linux 6.17 and newer) changes a file's extended flags and
 * project id by path, like FS_IOC_FSSETXATTR below, which agents do not
 * use. Loaded only where the kernel has this hook.
 */
SEC("lsm/inode_file_setattr")
int BPF_PROG(vouch_inode_file_setattr, struct dentry *dentry, void *fa, int ret)
{
	if (ret)
		return ret;
	return deny_always(HOOK_FILE_SETATTR);
}

SEC("lsm/path_chmod")
int BPF_PROG(vouch_path_chmod, const struct path *path, umode_t mode, int ret)
{
	if (ret)
		return ret;
	return check_path((struct path *)path, OP_WRITE, HOOK_CHMOD, 0);
}

SEC("lsm/path_chown")
int BPF_PROG(vouch_path_chown, const struct path *path, unsigned int uid, unsigned int gid, int ret)
{
	if (ret)
		return ret;
	return check_path((struct path *)path, OP_WRITE, HOOK_CHOWN, 0);
}

/*
 * Extended attributes and ACLs. The kernel gives these hooks a dentry but
 * not the mount it was reached through, so the path is not known here, and
 * agents do not change them at all. The kernel itself sets attributes while
 * the agent waits, for example an overlay file system copying a file up from
 * a lower layer; it does that with the mounter's credentials in place of the
 * agent's own, which an agent cannot arrange, and that is let through.
 */
static __always_inline bool kernel_on_behalf(void)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	const struct cred *cred = BPF_CORE_READ(task, cred);
	const struct cred *real = BPF_CORE_READ(task, real_cred);
	__u64 caps = 0;

	if (cred == real)
		return false;
	if (bpf_probe_read_kernel(&caps, sizeof(caps),
				  (void *)cred + bpf_core_field_offset(struct cred, cap_effective)))
		return false;
	return caps & (1ULL << CAP_SYS_ADMIN);
}

static __always_inline int deny_attr(__u32 hook)
{
	if (kernel_on_behalf())
		return 0;
	return deny_always(hook);
}

SEC("lsm/inode_setxattr")
int BPF_PROG(vouch_inode_setxattr, void *idmap, struct dentry *dentry, const char *name,
	     const void *value, __u64 size, int flags, int ret)
{
	if (ret)
		return ret;
	return deny_attr(HOOK_SETXATTR);
}

SEC("lsm/inode_removexattr")
int BPF_PROG(vouch_inode_removexattr, void *idmap, struct dentry *dentry, const char *name, int ret)
{
	if (ret)
		return ret;
	return deny_attr(HOOK_REMOVEXATTR);
}

/* Kernels from 6.2 route ACL changes through these two hooks. The loader
 * leaves them out where the kernel does not have them. */
SEC("lsm/inode_set_acl")
int BPF_PROG(vouch_inode_set_acl, void *idmap, struct dentry *dentry, const char *acl_name,
	     void *kacl, int ret)
{
	if (ret)
		return ret;
	return deny_attr(HOOK_SET_ACL);
}

SEC("lsm/inode_remove_acl")
int BPF_PROG(vouch_inode_remove_acl, void *idmap, struct dentry *dentry, const char *acl_name,
	     int ret)
{
	if (ret)
		return ret;
	return deny_attr(HOOK_REMOVE_ACL);
}

/*
 * Changing a file's times (utimes, utimensat, touch) needs write on its
 * path. The attribute hook sees only the dentry, so the path the agent
 * named is kept for its thread while the kernel runs vfs_utimes.
 */
SEC("fentry/vfs_utimes")
int BPF_PROG(vouch_utimes_enter, const struct path *path, void *times)
{
	struct utimes_target *t;

	if (!member_of(bpf_get_current_cgroup_id()))
		return 0;
	t = bpf_task_storage_get(&utimes_paths, bpf_get_current_task_btf(), 0,
				 BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!t)
		return 0;
	t->dentry = (__u64)BPF_CORE_READ((struct path *)path, dentry);
	t->mnt = (__u64)BPF_CORE_READ((struct path *)path, mnt);
	t->decided = 0;
	t->result = 0;
	t->active = 1;
	return 0;
}

SEC("fexit/vfs_utimes")
int BPF_PROG(vouch_utimes_exit, const struct path *path, void *times, int ret)
{
	struct utimes_target *t = bpf_task_storage_get(&utimes_paths, bpf_get_current_task_btf(), 0, 0);

	if (t)
		t->active = 0;
	return 0;
}

static __always_inline int check_setattr(struct iattr *attr)
{
	__u64 cgroup = bpf_get_current_cgroup_id();
	struct utimes_target *t;
	struct scratch *s;
	unsigned int valid;
	int result;

	if (!member_of(cgroup))
		return 0;
	valid = BPF_CORE_READ(attr, ia_valid);
	/* Only a change of times alone. A change of size, mode or owner has
	 * its own path hook above. */
	if (!(valid & (ATTR_ATIME | ATTR_MTIME)) ||
	    (valid & (ATTR_SIZE | ATTR_MODE | ATTR_UID | ATTR_GID)))
		return 0;
	t = bpf_task_storage_get(&utimes_paths, bpf_get_current_task_btf(), 0, 0);
	if (!t || !t->active) {
		/* No utimes() call of the agent's is under way. The kernel
		 * changes times on its own with the mounter's credentials in
		 * place, for example an overlay file system copying a file up.
		 * Anything else (the call's path could not be kept) is refused. */
		if (kernel_on_behalf())
			return 0;
		return deny_path(cgroup, HOOK_UTIMES, OP_WRITE);
	}
	if (t->decided)
		return t->result ? -EPERM : 0;
	s = scratch();
	if (!s || walk_dentry(s, (struct dentry *)t->dentry, (struct vfsmount *)t->mnt, 0) < 0)
		result = deny_path(cgroup, HOOK_UTIMES, OP_WRITE);
	else
		result = decide(1, &s->key[0], 0, cgroup, OP_WRITE, HOOK_UTIMES, 0);
	t->decided = 1;
	t->result = result;
	return result ? -EPERM : 0;
}

/* The attribute hook gained a first argument (the mount's id map) in later
 * kernels. The loader keeps the program that matches the running kernel. */
SEC("lsm/inode_setattr")
int BPF_PROG(vouch_inode_setattr3, void *idmap, struct dentry *dentry, struct iattr *attr, int ret)
{
	if (ret)
		return ret;
	return check_setattr(attr);
}

SEC("lsm/inode_setattr")
int BPF_PROG(vouch_inode_setattr2, struct dentry *dentry, struct iattr *attr, int ret)
{
	if (ret)
		return ret;
	return check_setattr(attr);
}

/* Changing the root folder would change what every path means, and a new
 * user namespace would let the agent do that and more. Agents do neither. */
SEC("lsm/path_chroot")
int BPF_PROG(vouch_path_chroot, const struct path *path, int ret)
{
	if (ret)
		return ret;
	return deny_always(HOOK_CHROOT);
}

SEC("lsm/userns_create")
int BPF_PROG(vouch_userns_create, const struct cred *cred, int ret)
{
	if (ret)
		return ret;
	return deny_always(HOOK_USERNS);
}

/* The root of the agent tree a member cgroup belongs to, or 0. */
static __always_inline __u64 tree_root(__u64 cgroup)
{
	__u64 level = cgroup;
	int i;

	for (i = 0; i < MAX_DEPTH; i++) {
		struct member *m = member_of(level);
		if (!m)
			return 0;
		if (m->parent == 0)
			return level;
		level = m->parent;
	}
	return 0;
}

/* True when task p is outside the agent tree that member cgroup belongs to. */
static __always_inline bool outside_tree(__u64 cgroup, struct task_struct *p)
{
	__u64 target = BPF_CORE_READ(p, cgroups, dfl_cgrp, kn, id);
	__u64 root;

	if (target == cgroup)
		return false;
	root = tree_root(cgroup);
	return root == 0 || tree_root(target) != root;
}

/* Refuse an agent's action on task p when p is outside the agent's tree. */
static __always_inline int stay_in_tree(struct task_struct *p, __u32 hook, __u32 detail)
{
	__u64 cgroup = bpf_get_current_cgroup_id();

	if (!member_of(cgroup) || !outside_tree(cgroup, p))
		return 0;
	return refuse_event(cgroup, hook, 0, REASON_OUTSIDE, 0, BPF_CORE_READ(p, tgid), detail);
}

/*
 * Signals. An agent may signal processes in its own tree. A signal to any
 * other process is refused, so the agent cannot stop or disturb the user's
 * other programs. Signal 0, which only asks whether a process exists, passes.
 */
SEC("lsm/task_kill")
int BPF_PROG(vouch_task_kill, struct task_struct *p, void *info, int sig, const struct cred *cred,
	     int ret)
{
	if (ret)
		return ret;
	if (sig == 0)
		return 0;
	return stay_in_tree(p, HOOK_TASK_KILL, sig);
}

/*
 * Priority and scheduling. An agent may change the nice value, the disk
 * priority and the scheduling (policy, priority, which processors it may
 * run on) of processes in its own tree only. setpriority() and ioprio_set()
 * for a whole user or process group ask once per process, so the processes
 * outside the tree keep their settings.
 */
SEC("lsm/task_setnice")
int BPF_PROG(vouch_task_setnice, struct task_struct *p, int nice, int ret)
{
	if (ret)
		return ret;
	return stay_in_tree(p, HOOK_SETNICE, nice);
}

SEC("lsm/task_setioprio")
int BPF_PROG(vouch_task_setioprio, struct task_struct *p, int ioprio, int ret)
{
	if (ret)
		return ret;
	return stay_in_tree(p, HOOK_SETIOPRIO, ioprio);
}

SEC("lsm/task_setscheduler")
int BPF_PROG(vouch_task_setscheduler, struct task_struct *p, int ret)
{
	if (ret)
		return ret;
	return stay_in_tree(p, HOOK_SETSCHEDULER, 0);
}

/*
 * Resource limits. Lowering another process's limits can end it (a CPU time
 * limit of 0 kills it, a file size limit of 0 stops its next write). The
 * kernel asks here only when the target is another process, and does not
 * say which one, so an agent changes its own limits only. Reading another
 * process's limits passes.
 */
SEC("lsm/task_prlimit")
int BPF_PROG(vouch_task_prlimit, const struct cred *cred, const struct cred *tcred,
	     unsigned int flags, int ret)
{
	__u64 cgroup;

	if (ret)
		return ret;
	if (!(flags & LSM_PRLIMIT_WRITE))
		return 0;
	cgroup = bpf_get_current_cgroup_id();
	if (!member_of(cgroup))
		return 0;
	return refuse_event(cgroup, HOOK_PRLIMIT, 0, REASON_NOT_ALLOWED, 0, 0, flags);
}

/*
 * The core dump size limit, in a tree with the breaker on. A core dump
 * carries the process's memory to a program outside the tree (a pipe in
 * core_pattern) with no check on the way. The launcher sets the limit to 1,
 * the value at which the kernel skips every dump, and no process in the
 * tree may change it.
 */
SEC("lsm/task_setrlimit")
int BPF_PROG(vouch_task_setrlimit, struct task_struct *p, unsigned int resource, void *new_rlim,
	     int ret)
{
	__u64 cgroup, root;

	if (ret)
		return ret;
	if (resource != RLIMIT_CORE)
		return 0;
	cgroup = bpf_get_current_cgroup_id();
	if (!member_of(cgroup))
		return 0;
	root = tree_root(cgroup);
	if (!root || !bpf_map_lookup_elem(&breakers, &root))
		return 0;
	return refuse_event(cgroup, HOOK_SETRLIMIT, 0, REASON_NOT_ALLOWED, 0, 0, resource);
}

/*
 * Reaching into another process: tracing it (ptrace), reading or writing
 * its memory (/proc/PID/mem, process_vm_readv and process_vm_writev),
 * taking its open files (pidfd_getfd), and reading its open files, folders
 * and environment through /proc. The kernel asks here for each of them,
 * except within one process. An agent may do this to processes in its own
 * tree only.
 */
SEC("lsm/ptrace_access_check")
int BPF_PROG(vouch_ptrace_access_check, struct task_struct *child, unsigned int mode, int ret)
{
	__u64 cgroup;

	if (ret)
		return ret;
	cgroup = bpf_get_current_cgroup_id();
	if (!member_of(cgroup) || !outside_tree(cgroup, child))
		return 0;
	/* A check the kernel makes only to decide what to show, such as some
	 * fields of /proc/PID/stat that ps reads, is refused without a report,
	 * so listing processes does not flood the refusal queue. */
	if (mode & PTRACE_MODE_NOAUDIT)
		return -EPERM;
	return refuse_event(cgroup, HOOK_PTRACE, 0, REASON_OUTSIDE, 0, BPF_CORE_READ(child, tgid), mode);
}

/*
 * System V shared memory, semaphores and message queues. They are named by
 * number, not by path, so the file rules do not reach them, and any process
 * of the same user may use another's. Agents use none of them: making,
 * finding, attaching, using and controlling them are all refused.
 */
static __always_inline int refuse_ipc(__u32 which, int cmd)
{
	__u64 cgroup = bpf_get_current_cgroup_id();

	if (!member_of(cgroup))
		return 0;
	return refuse_event(cgroup, HOOK_IPC, 0, REASON_NOT_ALLOWED, 0, which, cmd);
}

enum ipc_kind {
	IPC_SHM_ALLOC = 1,
	IPC_SHM_ASSOCIATE,
	IPC_SHM_CTL,
	IPC_SHM_AT,
	IPC_SEM_ALLOC,
	IPC_SEM_ASSOCIATE,
	IPC_SEM_CTL,
	IPC_SEM_OP,
	IPC_MSG_ALLOC,
	IPC_MSG_ASSOCIATE,
	IPC_MSG_CTL,
	IPC_MSG_SND,
	IPC_MSG_RCV,
};

SEC("lsm/shm_alloc_security")
int BPF_PROG(vouch_shm_alloc, void *perm, int ret)
{
	return ret ? ret : refuse_ipc(IPC_SHM_ALLOC, 0);
}

SEC("lsm/shm_associate")
int BPF_PROG(vouch_shm_associate, void *perm, int flag, int ret)
{
	return ret ? ret : refuse_ipc(IPC_SHM_ASSOCIATE, 0);
}

SEC("lsm/shm_shmctl")
int BPF_PROG(vouch_shm_shmctl, void *perm, int cmd, int ret)
{
	return ret ? ret : refuse_ipc(IPC_SHM_CTL, cmd);
}

SEC("lsm/shm_shmat")
int BPF_PROG(vouch_shm_shmat, void *perm, void *addr, int flag, int ret)
{
	return ret ? ret : refuse_ipc(IPC_SHM_AT, 0);
}

SEC("lsm/sem_alloc_security")
int BPF_PROG(vouch_sem_alloc, void *perm, int ret)
{
	return ret ? ret : refuse_ipc(IPC_SEM_ALLOC, 0);
}

SEC("lsm/sem_associate")
int BPF_PROG(vouch_sem_associate, void *perm, int flag, int ret)
{
	return ret ? ret : refuse_ipc(IPC_SEM_ASSOCIATE, 0);
}

SEC("lsm/sem_semctl")
int BPF_PROG(vouch_sem_semctl, void *perm, int cmd, int ret)
{
	return ret ? ret : refuse_ipc(IPC_SEM_CTL, cmd);
}

SEC("lsm/sem_semop")
int BPF_PROG(vouch_sem_semop, void *perm, void *sops, unsigned int nsops, int alter, int ret)
{
	return ret ? ret : refuse_ipc(IPC_SEM_OP, 0);
}

SEC("lsm/msg_queue_alloc_security")
int BPF_PROG(vouch_msg_queue_alloc, void *perm, int ret)
{
	return ret ? ret : refuse_ipc(IPC_MSG_ALLOC, 0);
}

SEC("lsm/msg_queue_associate")
int BPF_PROG(vouch_msg_queue_associate, void *perm, int flag, int ret)
{
	return ret ? ret : refuse_ipc(IPC_MSG_ASSOCIATE, 0);
}

SEC("lsm/msg_queue_msgctl")
int BPF_PROG(vouch_msg_queue_msgctl, void *perm, int cmd, int ret)
{
	return ret ? ret : refuse_ipc(IPC_MSG_CTL, cmd);
}

SEC("lsm/msg_queue_msgsnd")
int BPF_PROG(vouch_msg_queue_msgsnd, void *perm, void *msg, int flag, int ret)
{
	return ret ? ret : refuse_ipc(IPC_MSG_SND, 0);
}

SEC("lsm/msg_queue_msgrcv")
int BPF_PROG(vouch_msg_queue_msgrcv, void *perm, void *msg, void *target, long type, int mode,
	     int ret)
{
	return ret ? ret : refuse_ipc(IPC_MSG_RCV, 0);
}

/*
 * The kernel keyring. The user's keyrings hold secrets other programs of
 * the user stored (Kerberos tickets, for example), readable and changeable
 * by any process of the user. Agents use no keys: every permission check on
 * a key or keyring is refused.
 */
SEC("lsm/key_permission")
int BPF_PROG(vouch_key_permission, void *key_ref, const struct cred *cred, unsigned int need,
	     int ret)
{
	__u64 cgroup;

	if (ret)
		return ret;
	cgroup = bpf_get_current_cgroup_id();
	if (!member_of(cgroup))
		return 0;
	return refuse_event(cgroup, HOOK_KEY, 0, REASON_NOT_ALLOWED, 0, need, 0);
}

/*
 * Sockets an agent may make: TCP (also Multipath TCP) and UDP over IPv4 and
 * IPv6, whose connections and datagrams the cgroup programs below judge;
 * ping sockets, where every level of the agent's tree has a rule for ICMP;
 * routing netlink, which talks to the kernel only; and Unix sockets, whose
 * connections, addressed sends and names (bind) are refused below, so they
 * serve only pairs made with socketpair(). Everything else (raw and packet
 * sockets, SCTP, CAN, Bluetooth, VSOCK and the rest) is refused. Every
 * packet an agent's Internet socket sends is judged again on its way out
 * (vouch_egress below).
 */
static __always_inline bool inet_socket_allowed(__u32 type, __u32 protocol)
{
	type &= SOCK_TYPE_MASK;
	if (type == SOCK_STREAM)
		return protocol == 0 || protocol == IPPROTO_TCP || protocol == IPPROTO_MPTCP;
	if (type == SOCK_DGRAM)
		return protocol == 0 || protocol == IPPROTO_UDP;
	return false;
}

/* True when every level of the tree above member cgroup `cgroup` has a
 * rule for ICMP echo requests. */
static __always_inline bool icmp_allowed(__u64 cgroup)
{
	__u64 level = cgroup;
	int i;

	for (i = 0; i < MAX_DEPTH; i++) {
		struct member *m = member_of(level);
		if (!m || !(m->flags & MEMBER_ICMP))
			return false;
		if (m->parent == 0)
			return true;
		level = m->parent;
	}
	return false;
}

/* A ping socket: ICMP echo requests over IPv4, or ICMPv6 over IPv6. */
static __always_inline bool ping_socket(int family, __u32 type, __u32 protocol)
{
	if ((type & SOCK_TYPE_MASK) != SOCK_DGRAM)
		return false;
	return (family == AF_INET && protocol == IPPROTO_ICMP) ||
	       (family == AF_INET6 && protocol == IPPROTO_ICMPV6);
}

static __always_inline bool socket_allowed(__u64 cgroup, int family, __u32 type, __u32 protocol)
{
	if (family == AF_INET || family == AF_INET6)
		return inet_socket_allowed(type, protocol) ||
		       (ping_socket(family, type, protocol) && icmp_allowed(cgroup));
	if (family == AF_NETLINK) {
		type &= SOCK_TYPE_MASK;
		return (type == SOCK_RAW || type == SOCK_DGRAM) && protocol == NETLINK_ROUTE;
	}
	return family == AF_UNIX;
}

SEC("lsm/socket_create")
int BPF_PROG(vouch_socket_create, int family, int type, int protocol, int kern, int ret)
{
	__u64 cgroup;

	if (ret)
		return ret;
	if (kern)
		return 0;
	cgroup = bpf_get_current_cgroup_id();
	if (!member_of(cgroup) || socket_allowed(cgroup, family, type, protocol))
		return 0;
	return refuse_event(cgroup, HOOK_SOCKET_CREATE, OP_CONNECT, REASON_SOCKET, family,
			    type & SOCK_TYPE_MASK, protocol);
}

/* An agent does not accept connections: its rules are for connections it
 * makes. */
SEC("lsm/socket_listen")
int BPF_PROG(vouch_socket_listen, struct socket *sock, int backlog, int ret)
{
	if (ret)
		return ret;
	return deny_always(HOOK_LISTEN);
}

/*
 * A Unix socket with a name receives data, and open files, from any process
 * on the machine that knows the name. An agent does not name one, so its
 * Unix sockets stay pairs. This covers asking the kernel to pick a name
 * (autobind through bind).
 */
SEC("lsm/socket_bind")
int BPF_PROG(vouch_socket_bind, struct socket *sock, struct sockaddr *address, int addrlen, int ret)
{
	__u64 cgroup;
	__u16 family;

	if (ret)
		return ret;
	cgroup = bpf_get_current_cgroup_id();
	if (!member_of(cgroup))
		return 0;
	family = BPF_CORE_READ(address, sa_family);
	if (family != AF_UNIX)
		return 0;
	return refuse_event(cgroup, HOOK_BIND, 0, REASON_NOT_ALLOWED, family, 0, 0);
}

/*
 * A Unix socket that carries the sender's credentials (SO_PASSCRED) or a
 * process handle (SO_PASSPIDFD) gets a kernel-chosen name the first time it
 * connects or sends, without bind. An agent does not turn these on for Unix
 * sockets, so its socket pairs never get a name.
 */
SEC("lsm/socket_setsockopt")
int BPF_PROG(vouch_socket_setsockopt, struct socket *sock, int level, int optname, int ret)
{
	__u64 cgroup;

	if (ret)
		return ret;
	if ((level == SOL_IP && (optname == IP_RECVERR || optname == IP_RECVERR_RFC4884)) ||
	    (level == SOL_IPV6 && (optname == IPV6_RECVERR || optname == IPV6_RECVERR_RFC4884))) {
		__u64 root;

		/* In a breaker tree: the error queue takes ICMP errors, with bytes
		 * from any sender, past the ingress program, so no
		 * untrusted_input would be counted. */
		cgroup = bpf_get_current_cgroup_id();
		if (!member_of(cgroup))
			return 0;
		root = tree_root(cgroup);
		if (!root || !bpf_map_lookup_elem(&breakers, &root))
			return 0;
		return refuse_event(cgroup, HOOK_SETSOCKOPT, 0, REASON_NOT_ALLOWED,
				    BPF_CORE_READ(sock, sk, __sk_common.skc_family), level, optname);
	}
	if (level != SOL_SOCKET || (optname != SO_PASSCRED && optname != SO_PASSPIDFD))
		return 0;
	cgroup = bpf_get_current_cgroup_id();
	if (!member_of(cgroup))
		return 0;
	if (BPF_CORE_READ(sock, sk, __sk_common.skc_family) != AF_UNIX)
		return 0;
	return refuse_event(cgroup, HOOK_SETSOCKOPT, 0, REASON_NOT_ALLOWED, AF_UNIX, level, optname);
}

/* Families an agent may connect or send to. Internet sockets are judged by
 * the cgroup programs below, or here for a socket made outside the tree;
 * netlink talks to the kernel only. */
static __always_inline bool family_allowed(__u16 family)
{
	return family == AF_INET || family == AF_INET6 || family == AF_NETLINK || family == AF_UNSPEC;
}

/* The first bytes of an IPv4 and an IPv6 socket address. */
struct in4_head {
	__u16 family;
	__u16 port; /* network byte order */
	__u32 addr;
};

struct in6_head {
	__u16 family;
	__u16 port; /* network byte order */
	__u32 flowinfo;
	__u8 addr[16];
};

/*
 * An Internet connection or addressed send on a socket made outside the
 * agent's tree, for example one handed in as an inherited descriptor. The
 * cgroup programs run only for sockets made inside the tree, so such a
 * socket is judged here, against the same rules. A socket made inside the
 * tree is left to the cgroup programs, so a one-use grant is spent once.
 */
static __always_inline int check_handed_in(__u64 cgroup, struct socket *sock, void *addr, int len,
					   __u16 family, __u32 hook, __u32 kind_hook)
{
	struct net_key nk = {};
	__u32 type, protocol;

	if (member_of(BPF_CORE_READ(sock, sk, sk_cgrp_data.cgroup, kn, id)))
		return 0;
	type = (__u32)BPF_CORE_READ(sock, type);
	protocol = BPF_CORE_READ(sock, sk, sk_protocol);
	if (!inet_socket_allowed(type, protocol))
		return refuse_event(cgroup, kind_hook, OP_CONNECT, REASON_SOCKET, family,
				    type & SOCK_TYPE_MASK, protocol);
	if (family == AF_INET) {
		struct in4_head in;

		if (len < 16 || bpf_probe_read_kernel(&in, sizeof(in), addr))
			return refuse_event(cgroup, kind_hook, OP_CONNECT, REASON_FAMILY, family, 0, 0);
		nk.addr[10] = 0xff;
		nk.addr[11] = 0xff;
		__builtin_memcpy(&nk.addr[12], &in.addr, 4);
		nk.port = bpf_ntohs(in.port);
	} else {
		struct in6_head in6;

		if (len < 24 || bpf_probe_read_kernel(&in6, sizeof(in6), addr))
			return refuse_event(cgroup, kind_hook, OP_CONNECT, REASON_FAMILY, family, 0, 0);
		__builtin_memcpy(nk.addr, in6.addr, 16);
		nk.port = bpf_ntohs(in6.port);
	}
	return decide(0, 0, &nk, cgroup, OP_CONNECT, hook, 0);
}

SEC("lsm/socket_connect")
int BPF_PROG(vouch_socket_connect, struct socket *sock, struct sockaddr *address, int addrlen,
	     int ret)
{
	__u64 cgroup;
	__u16 family;

	if (ret)
		return ret;
	cgroup = bpf_get_current_cgroup_id();
	if (!member_of(cgroup))
		return 0;
	family = BPF_CORE_READ(address, sa_family);
	if (family == AF_INET || family == AF_INET6)
		return check_handed_in(cgroup, sock, address, addrlen, family, HOOK_CONNECT_HANDED_IN,
				       HOOK_SOCKET_CONNECT);
	/* Connecting a Unix datagram socket to AF_UNSPEC drops its peer, so
	 * that, with a name, it would take data from anyone. */
	if (family == AF_UNSPEC && BPF_CORE_READ(sock, sk, __sk_common.skc_family) == AF_UNIX)
		return refuse_event(cgroup, HOOK_SOCKET_CONNECT, OP_CONNECT, REASON_FAMILY, family, 0, 0);
	if (family_allowed(family))
		return 0;
	return refuse_event(cgroup, HOOK_SOCKET_CONNECT, OP_CONNECT, REASON_FAMILY, family, 0, 0);
}

SEC("lsm/socket_sendmsg")
int BPF_PROG(vouch_socket_sendmsg, struct socket *sock, struct msghdr *msg, int size, int ret)
{
	__u64 cgroup;
	void *name;
	__u16 family = 0;

	if (ret)
		return ret;
	cgroup = bpf_get_current_cgroup_id();
	if (!member_of(cgroup))
		return 0;
	name = BPF_CORE_READ(msg, msg_name);
	if (!name)
		return 0;
	if (bpf_probe_read_kernel(&family, sizeof(family), name))
		return refuse_event(cgroup, HOOK_SOCKET_SENDMSG, OP_CONNECT, REASON_FAMILY, 0, 0, 0);
	if (family == AF_INET || family == AF_INET6)
		return check_handed_in(cgroup, sock, name, BPF_CORE_READ(msg, msg_namelen), family,
				       HOOK_SENDMSG_HANDED_IN, HOOK_SOCKET_SENDMSG);
	if (family_allowed(family))
		return 0;
	return refuse_event(cgroup, HOOK_SOCKET_SENDMSG, OP_CONNECT, REASON_FAMILY, family, 0, 0);
}

/*
 * Signal-driven I/O. With O_ASYNC (or FIOASYNC) the kernel signals a file's
 * owner when input arrives, and for a terminal the owner becomes the
 * terminal's foreground job: the user's shell, outside the agent's tree.
 * F_SETSIG picks the signal, and F_SETOWN, FIOSETOWN and SIOCSPGRP pick the
 * owner. Agents use none of them.
 */
static __always_inline int refuse_command(__u32 hook, unsigned int cmd, unsigned long arg)
{
	__u64 cgroup = bpf_get_current_cgroup_id();

	if (!member_of(cgroup))
		return 0;
	return refuse_event(cgroup, hook, 0, REASON_NOT_ALLOWED, 0, cmd, (__u32)arg);
}

SEC("lsm/file_fcntl")
int BPF_PROG(vouch_file_fcntl, struct file *file, unsigned int cmd, unsigned long arg, int ret)
{
	if (ret)
		return ret;
	if (cmd == F_SETOWN || cmd == F_SETOWN_EX || cmd == F_SETSIG ||
	    (cmd == F_SETFL && (arg & O_ASYNC)))
		return refuse_command(HOOK_FCNTL, cmd, arg);
	return 0;
}

/*
 * File controls an agent does not use. Besides signal-driven I/O, these
 * change a file through any descriptor, even one opened only for reading:
 * its flags (what chattr changes), its extended flags and project id, its
 * version number (also ext4's own command for it), its encryption policy,
 * and turning on fs-verity. Also adding and removing the encryption keys of
 * a file system (fscrypt): removing one locks every file under it, for every
 * program of the user, until the user unlocks it again.
 *
 * Also the btrfs and bcachefs commands that make, snapshot or remove a
 * subvolume, or change one. A subvolume looks like a folder, but these
 * commands make and remove it without the folder checks above: a snapshot
 * would copy files the agent wrote into a folder it may only read, and
 * removing a subvolume would delete everything in it. Also bcachefs's
 * command that resets a file's inherited options.
 */
static __always_inline bool ioctl_refused(unsigned int cmd)
{
	switch (cmd) {
	case FIOASYNC:
	case FIOSETOWN:
	case SIOCSPGRP:
	case FS_IOC_SETFLAGS:
	case FS_IOC32_SETFLAGS:
	case FS_IOC_FSSETXATTR:
	case FS_IOC_SETVERSION:
	case FS_IOC32_SETVERSION:
	case FS_IOC_ENABLE_VERITY:
	case FS_IOC_SET_ENCRYPTION_POLICY:
	case EXT4_IOC_SETVERSION:
	case EXT4_IOC32_SETVERSION:
	case BTRFS_IOC_SNAP_CREATE:
	case BTRFS_IOC_SNAP_CREATE_V2:
	case BTRFS_IOC_SUBVOL_CREATE:
	case BTRFS_IOC_SUBVOL_CREATE_V2:
	case BTRFS_IOC_SNAP_DESTROY:
	case BTRFS_IOC_SNAP_DESTROY_V2:
	case BTRFS_IOC_SUBVOL_SETFLAGS:
	case BTRFS_IOC_SET_RECEIVED_SUBVOL:
	case BTRFS_IOC_SET_RECEIVED_SUBVOL_32:
	case BCH_IOCTL_SUBVOLUME_CREATE:
	case BCH_IOCTL_SUBVOLUME_DESTROY:
	case BCHFS_IOC_REINHERIT_ATTRS:
	case FS_IOC_ADD_ENCRYPTION_KEY:
	case FS_IOC_REMOVE_ENCRYPTION_KEY:
	case FS_IOC_REMOVE_ENCRYPTION_KEY_ALL_USERS:
		return true;
	}
	return false;
}

SEC("lsm/file_ioctl")
int BPF_PROG(vouch_file_ioctl, struct file *file, unsigned int cmd, unsigned long arg, int ret)
{
	if (ret)
		return ret;
	if (ioctl_refused(cmd))
		return refuse_command(HOOK_IOCTL, cmd, arg);
	return 0;
}

/* The same for 32-bit callers, on kernels with this hook (6.8 and the
 * stable kernels it was added to). */
SEC("lsm/file_ioctl_compat")
int BPF_PROG(vouch_file_ioctl_compat, struct file *file, unsigned int cmd, unsigned long arg,
	     int ret)
{
	if (ret)
		return ret;
	if (ioctl_refused(cmd))
		return refuse_command(HOOK_IOCTL, cmd, arg);
	return 0;
}

/* Internet connections, judged per cgroup. Return 1 to allow, 0 to refuse. */

static __always_inline int check_net4(struct bpf_sock_addr *ctx, __u32 hook)
{
	__u64 cgroup = bpf_get_current_cgroup_id();
	struct net_key nk = {};
	__u32 ip;

	if (!member_of(cgroup))
		return 1;
	ip = ctx->user_ip4;
	nk.addr[10] = 0xff;
	nk.addr[11] = 0xff;
	__builtin_memcpy(&nk.addr[12], &ip, 4);
	if (ctx->protocol == IPPROTO_ICMP) {
		/* Connecting a ping socket: an ICMP rule, which has no port. */
		nk.kind = NET_ICMP;
		return decide(0, 0, &nk, cgroup, OP_PING, hook, 0) ? 0 : 1;
	}
	nk.port = bpf_ntohs((__u16)ctx->user_port);
	return decide(0, 0, &nk, cgroup, OP_CONNECT, hook, 0) ? 0 : 1;
}

static __always_inline int check_net6(struct bpf_sock_addr *ctx, __u32 hook)
{
	__u64 cgroup = bpf_get_current_cgroup_id();
	struct net_key nk = {};
	__u32 w;

	if (!member_of(cgroup))
		return 1;
	w = ctx->user_ip6[0];
	__builtin_memcpy(&nk.addr[0], &w, 4);
	w = ctx->user_ip6[1];
	__builtin_memcpy(&nk.addr[4], &w, 4);
	w = ctx->user_ip6[2];
	__builtin_memcpy(&nk.addr[8], &w, 4);
	w = ctx->user_ip6[3];
	__builtin_memcpy(&nk.addr[12], &w, 4);
	if (ctx->protocol == IPPROTO_ICMPV6) {
		nk.kind = NET_ICMP;
		return decide(0, 0, &nk, cgroup, OP_PING, hook, 0) ? 0 : 1;
	}
	nk.port = bpf_ntohs((__u16)ctx->user_port);
	return decide(0, 0, &nk, cgroup, OP_CONNECT, hook, 0) ? 0 : 1;
}

SEC("cgroup/connect4")
int vouch_connect4(struct bpf_sock_addr *ctx)
{
	return check_net4(ctx, HOOK_CONNECT4);
}

SEC("cgroup/connect6")
int vouch_connect6(struct bpf_sock_addr *ctx)
{
	return check_net6(ctx, HOOK_CONNECT6);
}

SEC("cgroup/sendmsg4")
int vouch_sendmsg4(struct bpf_sock_addr *ctx)
{
	return check_net4(ctx, HOOK_SENDMSG4);
}

SEC("cgroup/sendmsg6")
int vouch_sendmsg6(struct bpf_sock_addr *ctx)
{
	return check_net6(ctx, HOOK_SENDMSG6);
}

/*
 * Internet sockets, judged when they are made. This program runs on every
 * kernel with cgroup programs, BPF LSM or not, so raw sockets, SCTP and the
 * other protocols the connection programs above do not see are refused
 * everywhere, and ping sockets unless the rules allow ICMP. (The kernel runs
 * it for IPv4 and IPv6 sockets only.)
 */
SEC("cgroup/sock_create")
int vouch_sock_create(struct bpf_sock *ctx)
{
	__u64 cgroup = bpf_get_current_cgroup_id();
	__u32 family = ctx->family;
	__u32 type = ctx->type;
	__u32 protocol = ctx->protocol;

	if (!member_of(cgroup))
		return 1;
	if ((family == AF_INET || family == AF_INET6) && socket_allowed(cgroup, family, type, protocol))
		return 1;
	refuse_event(cgroup, HOOK_SOCK_CREATE, OP_CONNECT, REASON_SOCKET, family, type, protocol);
	return 0;
}

/*
 * The second wall: every packet an agent's Internet socket sends, judged on
 * its way out by its destination. The checks above judge a connection when
 * it is made and a datagram when it is addressed. This one sees the packet
 * itself, so a socket that slipped past them (a ping socket sending to an
 * address its connect never named, a raw socket on a kernel that let one be
 * made) is still held to the same rules. Return 1 to send, 0 to drop; the
 * sender gets EPERM.
 *
 * The kernel runs it for sockets made in the agent's tree, before it splits
 * a packet into fragments, so a packet here is whole. The packet must be:
 *
 *   - IPv4 with no options (options can carry a source route, which sends
 *     the packet somewhere other than its destination address) and not a
 *     piece of a fragmented packet, or
 *   - IPv6 with no extension headers (a routing header would do the same),
 *     except the jumbo payload option the kernel adds to very large TCP
 *     packets;
 *   - carrying TCP or UDP to an address and port a rule allows, or an ICMP
 *     echo request to an address an ICMP rule allows.
 *
 * Anything else is dropped. Allowed packets are not reported (there are far
 * too many); dropped ones are. A one-use rule is spent by the connection or
 * datagram checks above, never here, so a connection it allowed keeps
 * working.
 */
struct ip4_head {
	__u8 version_ihl;
	__u8 tos;
	__u16 tot_len;
	__u16 id;
	__u16 frag_off; /* network byte order */
	__u8 ttl;
	__u8 protocol;
	__u16 check;
	__u32 saddr;
	__u32 daddr;
};

struct ip6_head {
	__u32 version_flow;
	__u16 payload_len;
	__u8 nexthdr;
	__u8 hop_limit;
	__u8 saddr[16];
	__u8 daddr[16];
};

#define IP_FRAG_OFFSET 0x1fff

/* Fill a packet's report. The packet path may run for a timer or another
 * processor, not the agent's own thread, so there is no process to name. */
static __always_inline void fill_packet(struct event *e, __u64 cgroup, __u32 hook, __u32 want,
					struct net_key *nk, __u32 proto, __u32 breaker)
{
	e->boot_ns = bpf_ktime_get_boot_ns();
	e->cgroup = cgroup;
	e->pid = 0;
	e->tid = 0;
	e->hook = hook;
	e->ops = want;
	e->port = nk->port;
	e->family = (hook == HOOK_EGRESS4 || hook == HOOK_INGRESS4) ? AF_INET : AF_INET6;
	e->extra[0] = proto;
	e->extra[1] = nk->kind;
	e->breaker = breaker;
	e->spare = 0;
	__builtin_memcpy(e->addr, nk->addr, sizeof(e->addr));
	__builtin_memset(e->comm, 0, sizeof(e->comm));
	__builtin_memset(e->path, 0, sizeof(e->path));
}

/* Report a dropped packet. */
static __always_inline int drop_packet_word(__u64 cgroup, __u32 hook, __u32 want, __u32 reason,
					    struct net_key *nk, __u32 proto, __u32 rule,
					    __u32 breaker)
{
	struct event *e = bpf_ringbuf_reserve(&denials, sizeof(struct event), 0);

	if (e) {
		fill_packet(e, cgroup, hook, want, nk, proto, breaker);
		finish(e, 1, reason, rule);
	} else {
		count(STAT_DROPPED_DENY);
	}
	count(STAT_DENIED);
	return 0;
}

static __always_inline int drop_packet(__u64 cgroup, __u32 hook, __u32 want, __u32 reason,
				       struct net_key *nk, __u32 proto, __u32 rule)
{
	return drop_packet_word(cgroup, hook, want, reason, nk, proto, rule, 0);
}

/*
 * The last step for a packet whose address every level allows: the
 * breaker, with the labels found on the way up to `root`. A packet that
 * changes the tree's state is reported; one that would complete the three
 * labels is dropped. Returns 1 to pass, 0 to drop.
 */
static __always_inline int packet_breaker(__u64 cgroup, __u64 root, __u32 labels, __u32 hook,
					  __u32 want, struct net_key *nk, __u32 proto, __u32 rule)
{
	struct event *e = 0;
	__u32 word = 0;
	__u32 reason;

	if (!labels)
		return 1;
	reason = breaker_step(root, labels, &e, &word,
			      hook != HOOK_INGRESS4 && hook != HOOK_INGRESS6);
	if (reason) {
		if (e)
			bpf_ringbuf_discard(e, 0);
		/* Anyone can send a packet, with any source address, so an
		 * arriving one the breaker keeps out is counted, not reported. */
		if (hook == HOOK_INGRESS4 || hook == HOOK_INGRESS6) {
			count(STAT_INGRESS);
			return 0;
		}
		nk->cgroup = cgroup;
		return drop_packet_word(cgroup, hook, want, reason, nk, proto, rule, word);
	}
	if (e) {
		fill_packet(e, cgroup, hook, want, nk, proto, word);
		finish(e, 0, REASON_RULE, rule);
	}
	return 1;
}

SEC("cgroup_skb/egress")
int vouch_egress(struct __sk_buff *skb)
{
	__u64 cgroup = bpf_skb_cgroup_id(skb);
	struct net_key nk = {};
	__u32 hook, want = OP_CONNECT, rule = NO_RULE, reason, labels = 0;
	__u32 l4, proto;
	__u64 level;
	int i;

	if (!member_of(cgroup))
		return 1;
	if (skb->protocol == bpf_htons(ETH_P_IP)) {
		struct ip4_head ip;

		hook = HOOK_EGRESS4;
		if (bpf_skb_load_bytes(skb, 0, &ip, sizeof(ip)))
			return drop_packet(cgroup, hook, want, REASON_PACKET, &nk, 0, rule);
		nk.addr[10] = 0xff;
		nk.addr[11] = 0xff;
		__builtin_memcpy(&nk.addr[12], &ip.daddr, 4);
		proto = ip.protocol;
		if (ip.version_ihl != 0x45 || (bpf_ntohs(ip.frag_off) & IP_FRAG_OFFSET))
			return drop_packet(cgroup, hook, want, REASON_PACKET, &nk, proto, rule);
		l4 = sizeof(ip);
	} else if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
		struct ip6_head ip6;

		hook = HOOK_EGRESS6;
		if (bpf_skb_load_bytes(skb, 0, &ip6, sizeof(ip6)))
			return drop_packet(cgroup, hook, want, REASON_PACKET, &nk, 0, rule);
		__builtin_memcpy(nk.addr, ip6.daddr, 16);
		proto = ip6.nexthdr;
		l4 = sizeof(ip6);
		if ((ip6.version_flow & 0xf0) != 0x60)
			return drop_packet(cgroup, hook, want, REASON_PACKET, &nk, proto, rule);
		if (proto == IPPROTO_HOPOPTS) {
			/* Only the jumbo payload option: next header, length 0
			 * (8 bytes), the option's type and length 4. */
			__u8 hbh[4];

			if (bpf_skb_load_bytes(skb, l4, hbh, sizeof(hbh)) || hbh[1] != 0 ||
			    hbh[2] != IPV6_TLV_JUMBO || hbh[3] != 4)
				return drop_packet(cgroup, hook, want, REASON_PACKET, &nk, proto, rule);
			proto = hbh[0];
			l4 += 8;
		}
	} else {
		/* Not IP at all. An agent's sockets send nothing else. */
		hook = HOOK_EGRESS4;
		return drop_packet(cgroup, hook, want, REASON_PACKET, &nk, 0, rule);
	}

	if (proto == IPPROTO_TCP || proto == IPPROTO_UDP) {
		__u16 ports[2];

		if (bpf_skb_load_bytes(skb, l4, ports, sizeof(ports)))
			return drop_packet(cgroup, hook, want, REASON_PACKET, &nk, proto, rule);
		nk.port = bpf_ntohs(ports[1]);
	} else if ((hook == HOOK_EGRESS4 && proto == IPPROTO_ICMP) ||
		   (hook == HOOK_EGRESS6 && proto == IPPROTO_ICMPV6)) {
		__u8 type;

		want = OP_PING;
		nk.kind = NET_ICMP;
		if (bpf_skb_load_bytes(skb, l4, &type, 1) ||
		    type != (hook == HOOK_EGRESS4 ? ICMP_ECHO : ICMPV6_ECHO_REQUEST))
			return drop_packet(cgroup, hook, want, REASON_PACKET, &nk, proto, rule);
	} else {
		return drop_packet(cgroup, hook, want, REASON_PACKET, &nk, proto, rule);
	}

	/* Every level, child first, must have a rule for the destination. */
	level = cgroup;
	for (i = 0; i < MAX_DEPTH; i++) {
		struct rule_value *v;
		struct member *m;

		nk.cgroup = level;
		v = bpf_map_lookup_elem(&net_rules, &nk);
		if (!v || v->ops == 0) {
			reason = REASON_NO_RULE;
			goto drop;
		}
		if ((v->ops & want) != want) {
			reason = REASON_OP;
			rule = v->rule;
			goto drop;
		}
		if (i == 0)
			rule = v->rule;
		labels |= (v->flags >> LABEL_SHIFT) & LABEL_ALL;
		m = member_of(level);
		if (!m) {
			reason = REASON_TREE;
			goto drop;
		}
		if (m->parent == 0)
			return packet_breaker(cgroup, level, labels, hook, want, &nk, proto, rule);
		level = m->parent;
	}
	reason = REASON_TREE;
drop:
	nk.cgroup = cgroup;
	return drop_packet(cgroup, hook, want, reason, &nk, proto, rule);
}

/*
 * What an agent's sockets take in, for a tree with the breaker on. The
 * connection checks only see where an agent sends; an unconnected UDP
 * socket would take datagrams from any host, content no label counts. So
 * here every arriving packet must come from an address and port (or, for an
 * ICMP echo reply, an address) that a rule at every level allows, and its
 * labels go through the breaker. The only other packets let in are the two
 * ICMP errors path MTU discovery needs. Trees without the breaker are left
 * as they are. Return 1 to take the packet in, 0 to drop it.
 *
 * Anyone can send packets, so a dropped one is counted, never reported:
 * a flood from outside cannot crowd the agent's own refusals out of the
 * denials ring buffer.
 */
static __always_inline int ingress_drop(void)
{
	count(STAT_INGRESS);
	return 0;
}

SEC("cgroup_skb/ingress")
int vouch_ingress(struct __sk_buff *skb)
{
	__u64 cgroup = bpf_skb_cgroup_id(skb);
	struct net_key nk = {};
	__u32 hook, want = OP_CONNECT, rule = NO_RULE, labels = 0;
	__u32 l4, proto;
	__u64 level, root;
	int i;

	if (!member_of(cgroup))
		return 1;
	root = tree_root(cgroup);
	if (!root || !bpf_map_lookup_elem(&breakers, &root))
		return 1;
	if (skb->protocol == bpf_htons(ETH_P_IP)) {
		struct ip4_head ip;

		hook = HOOK_INGRESS4;
		if (bpf_skb_load_bytes(skb, 0, &ip, sizeof(ip)))
			return ingress_drop();
		nk.addr[10] = 0xff;
		nk.addr[11] = 0xff;
		__builtin_memcpy(&nk.addr[12], &ip.saddr, 4);
		proto = ip.protocol;
		if ((ip.version_ihl >> 4) != 4 || (bpf_ntohs(ip.frag_off) & IP_FRAG_OFFSET))
			return ingress_drop();
		l4 = (ip.version_ihl & 0xf) * 4;
	} else if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
		struct ip6_head ip6;

		hook = HOOK_INGRESS6;
		if (bpf_skb_load_bytes(skb, 0, &ip6, sizeof(ip6)))
			return ingress_drop();
		__builtin_memcpy(nk.addr, ip6.saddr, 16);
		proto = ip6.nexthdr;
		l4 = sizeof(ip6);
		if ((ip6.version_flow & 0xf0) != 0x60)
			return ingress_drop();
	} else {
		hook = HOOK_INGRESS4;
		return ingress_drop();
	}

	if (proto == IPPROTO_TCP || proto == IPPROTO_UDP) {
		__u16 ports[2];

		if (bpf_skb_load_bytes(skb, l4, ports, sizeof(ports)))
			return ingress_drop();
		nk.port = bpf_ntohs(ports[0]);
	} else if ((hook == HOOK_INGRESS4 && proto == IPPROTO_ICMP) ||
		   (hook == HOOK_INGRESS6 && proto == IPPROTO_ICMPV6)) {
		__u8 tc[2];

		if (bpf_skb_load_bytes(skb, l4, tc, sizeof(tc)))
			return ingress_drop();
		/* Fragmentation needed (3/4) and packet too big (ICMPv6 2). */
		if ((hook == HOOK_INGRESS4 && tc[0] == 3 && tc[1] == 4) ||
		    (hook == HOOK_INGRESS6 && tc[0] == 2))
			return 1;
		want = OP_PING;
		nk.kind = NET_ICMP;
		/* An echo reply (0, or 129 for ICMPv6). */
		if (tc[0] != (hook == HOOK_INGRESS4 ? 0 : 129))
			return ingress_drop();
	} else {
		return ingress_drop();
	}

	level = cgroup;
	for (i = 0; i < MAX_DEPTH; i++) {
		struct rule_value *v;
		struct member *m;

		nk.cgroup = level;
		v = bpf_map_lookup_elem(&net_rules, &nk);
		if (!v || v->ops == 0) {
			goto drop;
		}
		if ((v->ops & want) != want) {
			rule = v->rule;
			goto drop;
		}
		if (i == 0)
			rule = v->rule;
		labels |= (v->flags >> LABEL_SHIFT) & LABEL_ALL;
		m = member_of(level);
		if (!m) {
			goto drop;
		}
		if (m->parent == 0)
			return packet_breaker(cgroup, level, labels, hook, want, &nk, proto, rule);
		level = m->parent;
	}
drop:
	return ingress_drop();
}
