// SPDX-License-Identifier: GPL-2.0 OR MIT
// HardBase enforcer: checks what a container executes, writes and connects to inside the
// kernel, before it happens. The policy arrives through the maps below, filled by
// `sentinel enforce` from the service's policy.yaml. See policies/README.md.
//
// Three groups of programs:
//   lsm_* / mod_*   the same checks on BPF LSM hooks, or (when the kernel was not booted with
//                   the bpf LSM) on the security_* functions with fmod_ret. Only one set is loaded.
//   cg_*            cgroup socket hooks: destinations, UDP listening ports, socket types
//   exit_*          report attempts that the image itself already stopped (no such program,
//                   noexec mount, read-only filesystem). They never change a result.
//
// Paths are read from the kernel's own dentries, not from the program's memory, so a second
// thread cannot swap the name between the check and the use.
//
// Rebuild with `make bpf`. One object serves amd64 and arm64 (CO-RE).
#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>

#define EPERM 1
#define EROFS 30
#define AF_INET 2
#define AF_INET6 10
#define SOCK_DGRAM 2
#define PROTO_TCP 6
#define PROTO_UDP 17
#define PROTO_MPTCP 262
#define FMODE_WRITE 2
#define S_IFMT 00170000
#define S_IFREG 0100000

#define PATH_BUF 1024      // must be a power of two
#define KEY_PATH 128       // longest path in a policy
#define PROC_SUPER_MAGIC 0x9fa0
#define MAX_DEPTH 48       // deepest path that can be checked; deeper is outside the policy

// ---- kernel types: only the fields used, relocated at load time ----
#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)
struct qstr { union { struct { __u32 hash; __u32 len; }; }; const unsigned char *name; };
struct super_block { unsigned long s_magic; };
struct inode { unsigned short i_mode; struct super_block *i_sb; };
struct dentry { struct dentry *d_parent; struct qstr d_name; struct inode *d_inode; };
struct vfsmount { struct dentry *mnt_root; };
struct ns_common { unsigned int inum; };
struct mnt_namespace { struct ns_common ns; };
struct mount { struct mount *mnt_parent; struct dentry *mnt_mountpoint; struct vfsmount mnt; struct mnt_namespace *mnt_ns; };
struct path { struct vfsmount *mnt; struct dentry *dentry; };
struct file { unsigned int f_mode; struct inode *f_inode; struct path f_path; };
struct linux_binprm { struct file *file; };
struct nsproxy { struct mnt_namespace *mnt_ns; };
struct upid { int nr; };
struct pid { unsigned int level; struct upid numbers[1]; };
struct task_struct { struct nsproxy *nsproxy; struct task_struct *group_leader; struct pid *thread_pid; };
struct sock_common { unsigned short skc_family; __u16 skc_num; };
struct sock { struct sock_common __sk_common; __u16 sk_protocol; };
struct socket { struct sock *sk; };
struct pt_regs___x86 { unsigned long di; unsigned long si; };
struct pt_regs___arm64 { __u64 regs[31]; };
#pragma clang attribute pop

// ---- policy (written by userspace, keyed by cgroup id) ----
enum { ACT_BLOCK = 0, ACT_ALLOW = 1 };
enum { KIND_EXEC = 1, KIND_FILE, KIND_CONNECT, KIND_LISTEN, KIND_SOCKET };
enum { RES_ALLOWED = 0, RES_BLOCKED = 1, RES_IMAGE = 2 };
enum { OP_OPEN = 1, OP_CREATE, OP_MKDIR, OP_SYMLINK, OP_LINK, OP_RENAME, OP_TRUNCATE };

struct container {
	__u32 mntns;        // mount namespace of the container
	__u32 exempt[2];    // mount namespaces of the container runtime (runc before it enters the container)
	__u8 exec, file, net, pad;
};

struct path_key { __u64 cgid; __u32 kind; __u32 pad; char path[KEY_PATH]; };
struct listen_key { __u64 cgid; __u16 port; __u8 proto; __u8 pad[5]; };
struct dest_key { __u32 prefixlen; __u64 cgid; __u8 proto; __u8 pad; __u16 port; __u8 addr[16]; } __attribute__((packed));
#define DEST_BASE_BITS 96

struct event {
	__u64 cgid;
	__u32 pid, uid;
	__s32 err;
	__u8 kind, result, op, proto;
	__u16 port;         // host byte order
	__u8 probe, pad[5];
	__u8 addr[16];      // IPv4 as ::ffff:a.b.c.d
	char comm[16];
	char path[256];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u64);
	__type(value, struct container);
} containers SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct path_key);
	__type(value, __u8);
} paths SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, struct listen_key);
	__type(value, __u8);
} listens SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 32768);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct dest_key);
	__type(value, __u8); // 1 = allowed, 0 = not allowed (a hole in a wider range)
} dests SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} lost SEC(".maps"); // events that did not fit in the ring buffer

// Per-task scratch space. Not per-CPU: a preempted task must not lose its path to another one.
struct scratch {
	__u32 off;
	__u32 denied;                  // this execve was stopped by us: exit_exec stays silent
	struct path_key key;
	char buf[PATH_BUF + 256];
};
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct scratch);
} scratches SEC(".maps");

// ---- helpers ----
static __always_inline struct scratch *get_scratch(void)
{
	return bpf_task_storage_get(&scratches, bpf_get_current_task_btf(), 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
}

static __always_inline __u32 current_mntns(void)
{
	struct task_struct *t = (void *)bpf_get_current_task();
	return BPF_CORE_READ(t, nsproxy, mnt_ns, ns.inum);
}

// The policy of the current container, or NULL when there is nothing to check.
static __always_inline struct container *current_container(__u64 *cgid)
{
	*cgid = bpf_get_current_cgroup_id();
	return bpf_map_lookup_elem(&containers, cgid);
}

static __always_inline int is_runtime(struct container *c, __u32 ns)
{
	return ns == c->exempt[0] || ns == c->exempt[1];
}

static __always_inline struct event *new_event(__u64 cgid, __u8 kind, __u8 result)
{
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		__u32 zero = 0;
		__u64 *n = bpf_map_lookup_elem(&lost, &zero);
		if (n)
			__sync_fetch_and_add(n, 1);
		return NULL;
	}
	__builtin_memset(e, 0, sizeof(*e));
	e->cgid = cgid;
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->uid = bpf_get_current_uid_gid();
	e->kind = kind;
	e->result = result;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	return e;
}

static __always_inline int prepend(struct scratch *s, struct dentry *d, int slash)
{
	const unsigned char *name = BPF_CORE_READ(d, d_name.name);
	__u32 len = BPF_CORE_READ(d, d_name.len);
	__u32 off = s->off;

	if (len > 255 || off > PATH_BUF - 1 || off < len + 1)
		return -1;
	off -= len;
	bpf_probe_read_kernel(&s->buf[off & (PATH_BUF - 1)], len & 255, name);
	if (slash) {
		off--;
		s->buf[off & (PATH_BUF - 1)] = '/';
	}
	s->off = off;
	return 0;
}

// Writes the path of `last` (a name about to be created in dentry; may be NULL) below
// mnt/dentry into s->buf, starting at s->off. Returns 1 when the path is inside the
// container's own mount namespace, INTERNAL for objects that are files only inside the kernel
// (pidfd, memfd), and 0 for anything else (detached mount, another namespace, too long to
// check). Only 1 can match a policy.
#define INTERNAL 2
static __always_inline int build_path(struct scratch *s, struct container *c, struct vfsmount *mnt,
				      struct dentry *dentry, struct dentry *last)
{
	long mnt_off = bpf_core_field_offset(struct mount, mnt);

	s->off = PATH_BUF - 1;
	s->buf[PATH_BUF - 1] = 0;
	if (last && prepend(s, last, 1))
		return 0;
	for (int i = 0; i < MAX_DEPTH; i++) {
		struct dentry *parent = BPF_CORE_READ(dentry, d_parent);
		struct dentry *root = BPF_CORE_READ(mnt, mnt_root);

		if (dentry == root || dentry == parent) {
			struct mount *m = (void *)mnt - mnt_off;
			struct mount *up = BPF_CORE_READ(m, mnt_parent);

			if (up == m || dentry != root) { // top of the mount tree
				__u32 ns = 0;
				struct mnt_namespace *mns = BPF_CORE_READ(m, mnt_ns);

				bpf_core_read(&ns, sizeof(ns), &mns->ns.inum); // 0 if detached
				if (s->off == PATH_BUF - 1)
					prepend(s, dentry, 0);
				if ((long)mns < 0 && (long)mns >= -4095) // MNT_NS_INTERNAL
					return INTERNAL;
				return ns == c->mntns && c->mntns != 0;
			}
			dentry = BPF_CORE_READ(m, mnt_mountpoint);
			mnt = (void *)up + mnt_off;
			continue;
		}
		if (prepend(s, dentry, 1))
			return 0;
		dentry = parent;
	}
	return 0;
}

static __always_inline char at(struct scratch *s, __u32 i)
{
	return s->buf[(s->off + i) & (PATH_BUF - 1)];
}

static __noinline int exec_allowed(struct scratch *s, __u64 cgid)
{
	struct path_key *k = &s->key;
	long n;

	__builtin_memset(k, 0, sizeof(*k));
	k->cgid = cgid;
	k->kind = KIND_EXEC;
	n = bpf_probe_read_kernel_str(k->path, sizeof(k->path), &s->buf[s->off & (PATH_BUF - 1)]);
	if (n <= 0 || n >= KEY_PATH)
		return 0;
	return bpf_map_lookup_elem(&paths, k) != NULL;
}

// /proc/<own pid>/...: a process changing its own settings, not a file being written. Judged by the
// filesystem and not by the path, because runc opens it through a private, detached proc mount.
static __always_inline int own_proc(struct dentry *d)
{
	struct task_struct *t = (void *)bpf_get_current_task();
	struct pid *pid = BPF_CORE_READ(t, group_leader, thread_pid);
	__u32 level = BPF_CORE_READ(pid, level), nr = 0, want = 0;
	__u32 sz = bpf_core_type_size(struct upid);
	char name[12] = {};

	if (BPF_CORE_READ(d, d_inode, i_sb, s_magic) != PROC_SUPER_MAGIC)
		return 0;
	for (int i = 0; i < 8; i++) { // up to the entry just below the root of proc
		struct dentry *up = BPF_CORE_READ(d, d_parent);
		if (up == BPF_CORE_READ(up, d_parent))
			break;
		d = up;
	}
	bpf_probe_read_kernel_str(name, sizeof(name), BPF_CORE_READ(d, d_name.name));
	bpf_probe_read_kernel(&want, sizeof(want),
			      (void *)pid + bpf_core_field_offset(struct pid, numbers) + level * sz +
			      bpf_core_field_offset(struct upid, nr));
	for (int i = 0; i < 10; i++) {
		if (name[i] < '0' || name[i] > '9')
			return name[i] == 0 && i > 0 && nr == want;
		nr = nr * 10 + (name[i] - '0');
	}
	return 0;
}

static __noinline int write_allowed(struct scratch *s, __u64 cgid)
{
	struct path_key *k = &s->key;

	if (at(s, 0) == '/' && at(s, 1) == 'd' && at(s, 2) == 'e' && at(s, 3) == 'v' && at(s, 4) == '/')
		return 1;
	__builtin_memset(k, 0, sizeof(*k));
	k->cgid = cgid;
	k->kind = KIND_FILE;
	for (int i = 0; i < KEY_PATH - 1; i++) { // is one of the parent directories writable?
		char ch = at(s, i);
		if (i > 0 && (ch == '/' || ch == 0) && bpf_map_lookup_elem(&paths, k))
			return 1;
		if (ch == 0)
			return 0;
		k->path[i] = ch;
	}
	return 0;
}

static __noinline int report_path(struct scratch *s, __u64 cgid, __u8 kind, __u8 op, __u8 act)
{
	struct event *e = new_event(cgid, kind, act == ACT_ALLOW ? RES_ALLOWED : RES_BLOCKED);

	if (e) {
		e->op = op;
		if (s)
			bpf_probe_read_kernel_str(e->path, sizeof(e->path), &s->buf[s->off & (PATH_BUF - 1)]);
		bpf_ringbuf_submit(e, 0);
	}
	return act == ACT_ALLOW ? 0 : -EPERM;
}

// ---- checks shared by both sets of hooks ----
static __noinline int check_exec(struct linux_binprm *bprm)
{
	__u64 cgid;
	struct container *c = current_container(&cgid);
	struct scratch *s;
	struct file *f;
	int ret;

	if (!c || is_runtime(c, current_mntns()))
		return 0;
	s = get_scratch();
	if (!s) // out of memory: refuse rather than let it through
		return report_path(NULL, cgid, KIND_EXEC, 0, c->exec);
	f = BPF_CORE_READ(bprm, file);
	if (build_path(s, c, BPF_CORE_READ(f, f_path.mnt), BPF_CORE_READ(f, f_path.dentry), NULL) == 1 &&
	    exec_allowed(s, cgid))
		return 0;
	ret = report_path(s, cgid, KIND_EXEC, 0, c->exec);
	s->denied = ret != 0;
	return ret;
}

static __noinline int check_write(struct path *p, struct vfsmount *mnt, struct dentry *dentry,
				       struct dentry *last, __u8 op)
{
	__u64 cgid;
	struct container *c = current_container(&cgid);
	struct scratch *s;
	int where;

	if (!c || is_runtime(c, current_mntns()))
		return 0;
	s = get_scratch();
	if (!s)
		return report_path(NULL, cgid, KIND_FILE, op, c->file);
	if (p) {
		mnt = BPF_CORE_READ(p, mnt);
		dentry = BPF_CORE_READ(p, dentry);
	}
	where = build_path(s, c, mnt, dentry, last);
	if (where == INTERNAL || (where == 1 && write_allowed(s, cgid))) // running a memfd is caught by check_exec
		return 0;
	return report_path(s, cgid, KIND_FILE, op, c->file);
}

static __always_inline int check_open(struct file *f)
{
	struct dentry *d;

	if (!(BPF_CORE_READ(f, f_mode) & FMODE_WRITE))
		return 0;
	if ((BPF_CORE_READ(f, f_inode, i_mode) & S_IFMT) != S_IFREG) // devices, pipes
		return 0;
	d = BPF_CORE_READ(f, f_path.dentry);
	if (own_proc(d))
		return 0;
	return check_write(NULL, BPF_CORE_READ(f, f_path.mnt), d, NULL, OP_OPEN);
}

// open(O_CREAT) asks for permission to create before it has looked the name up, unless the name is
// cached. Nothing can be created in proc, so there the question is always about an existing entry
// (nginx opening /dev/stdout = /proc/self/fd/1); check_open judges the open itself.
static __always_inline int check_create(struct path *dir, struct dentry *d)
{
	if (BPF_CORE_READ(dir, dentry, d_inode, i_sb, s_magic) == PROC_SUPER_MAGIC)
		return 0;
	return check_write(dir, 0, 0, d, OP_CREATE);
}

static __always_inline int port_listed(__u64 cgid, __u8 proto, __u16 port)
{
	struct listen_key k = { .cgid = cgid, .port = port, .proto = proto };
	return bpf_map_lookup_elem(&listens, &k) != NULL;
}

static __always_inline int report_port(struct container *c, __u64 cgid, __u8 proto, __u16 port)
{
	struct event *e = new_event(cgid, KIND_LISTEN, c->net == ACT_ALLOW ? RES_ALLOWED : RES_BLOCKED);
	if (e) {
		e->proto = proto;
		e->port = port;
		bpf_ringbuf_submit(e, 0);
	}
	return c->net == ACT_ALLOW ? 0 : -EPERM;
}

static __noinline int check_listen(struct socket *sock)
{
	__u64 cgid;
	struct container *c = current_container(&cgid);
	struct sock *sk;
	__u16 family, port;

	if (!c)
		return 0;
	sk = BPF_CORE_READ(sock, sk);
	family = BPF_CORE_READ(sk, __sk_common.skc_family);
	if (family != AF_INET && family != AF_INET6)
		return 0;
	port = BPF_CORE_READ(sk, __sk_common.skc_num); // 0: the kernel will pick one
	if (port_listed(cgid, PROTO_TCP, port))
		return 0;
	return report_port(c, cgid, PROTO_TCP, port);
}

#define HOOKS(name, lsm, fn, proto, call)                                      \
	SEC("lsm/" lsm) int BPF_PROG(lsm_##name, proto, int ret)               \
	{ return ret ? ret : call; }                                           \
	SEC("fmod_ret/" fn) int BPF_PROG(mod_##name, proto, int ret)           \
	{ return ret ? ret : call; }
#define ARGS(...) __VA_ARGS__

HOOKS(exec, "bprm_check_security", "security_bprm_check", ARGS(struct linux_binprm *bprm), check_exec(bprm))
HOOKS(open, "file_open", "security_file_open", ARGS(struct file *f), check_open(f))
HOOKS(mknod, "path_mknod", "security_path_mknod",
      ARGS(struct path *dir, struct dentry *d, unsigned short mode, unsigned int dev),
      check_create(dir, d))
HOOKS(mkdir, "path_mkdir", "security_path_mkdir",
      ARGS(struct path *dir, struct dentry *d, unsigned short mode), check_write(dir, 0, 0, d, OP_MKDIR))
HOOKS(symlink, "path_symlink", "security_path_symlink",
      ARGS(struct path *dir, struct dentry *d, const char *old), check_write(dir, 0, 0, d, OP_SYMLINK))
HOOKS(link, "path_link", "security_path_link",
      ARGS(struct dentry *old, struct path *dir, struct dentry *d), check_write(dir, 0, 0, d, OP_LINK))
HOOKS(rename, "path_rename", "security_path_rename",
      ARGS(struct path *odir, struct dentry *od, struct path *dir, struct dentry *d, unsigned int flags),
      check_write(dir, 0, 0, d, OP_RENAME))
HOOKS(truncate, "path_truncate", "security_path_truncate", ARGS(struct path *p),
      check_write(p, 0, 0, NULL, OP_TRUNCATE))
HOOKS(listen, "socket_listen", "security_socket_listen", ARGS(struct socket *sock, int backlog), check_listen(sock))

// ---- network destinations (cgroup hooks: return 1 = allow, 0 = EPERM) ----
static __always_inline int dest_match(struct dest_key *k, __u8 proto, __u16 port)
{
	__u8 *v;

	k->proto = proto;
	k->port = port;
	v = bpf_map_lookup_elem(&dests, k);
	return v && *v;
}

static __always_inline int check_dest(struct bpf_sock_addr *ctx, __u32 a0, __u32 a1, __u32 a2, __u32 a3, int is_connect)
{
	__u64 cgid;
	struct container *c = current_container(&cgid);
	__u32 addr[4] = { a0, a1, a2, a3 };
	__u16 port = bpf_ntohs((__u16)ctx->user_port);
	__u8 proto = ctx->type == SOCK_DGRAM ? PROTO_UDP : PROTO_TCP;
	__u8 probe = 0;
	struct dest_key k = {};
	struct bpf_sock *sk;
	struct event *e;

	if (!c)
		return 1;
	// loopback (includes Docker DNS on 127.0.0.11) and the unspecified address (= loopback)
	if (a0 == 0 && a1 == 0) {
		if (a2 == 0 && (a3 == 0 || a3 == bpf_htonl(1)))
			return 1;
		if (a2 == bpf_htonl(0xffff) && (a3 == 0 || (bpf_ntohl(a3) >> 24) == 127))
			return 1;
	}
	// an answer sent from a UDP port the service listens on
	sk = ctx->sk;
	if (proto == PROTO_UDP && sk) {
		__u32 lport = sk->src_port;
		if (lport && port_listed(cgid, PROTO_UDP, lport))
			return 1;
	}
	k.prefixlen = DEST_BASE_BITS + 128;
	k.cgid = cgid;
	__builtin_memcpy(k.addr, addr, 16);
	if (dest_match(&k, proto, port) || dest_match(&k, 0, 0))
		return 1;
	// Resolvers connect() a UDP socket, without sending, to pick a source address before a
	// permitted TCP connection. Still refused, but not worth a notification.
	if (is_connect && proto == PROTO_UDP && c->net == ACT_BLOCK)
		probe = dest_match(&k, 255, 0);

	e = new_event(cgid, KIND_CONNECT, c->net == ACT_ALLOW ? RES_ALLOWED : RES_BLOCKED);
	if (e) {
		e->proto = proto;
		e->port = port;
		e->probe = probe;
		__builtin_memcpy(e->addr, addr, 16);
		bpf_ringbuf_submit(e, 0);
	}
	return c->net == ACT_ALLOW;
}

SEC("cgroup/connect4") int cg_connect4(struct bpf_sock_addr *ctx)
{ return check_dest(ctx, 0, 0, bpf_htonl(0xffff), ctx->user_ip4, 1); }
SEC("cgroup/sendmsg4") int cg_sendmsg4(struct bpf_sock_addr *ctx)
{ return check_dest(ctx, 0, 0, bpf_htonl(0xffff), ctx->user_ip4, 0); }
SEC("cgroup/connect6") int cg_connect6(struct bpf_sock_addr *ctx)
{ return check_dest(ctx, ctx->user_ip6[0], ctx->user_ip6[1], ctx->user_ip6[2], ctx->user_ip6[3], 1); }
SEC("cgroup/sendmsg6") int cg_sendmsg6(struct bpf_sock_addr *ctx)
{ return check_dest(ctx, ctx->user_ip6[0], ctx->user_ip6[1], ctx->user_ip6[2], ctx->user_ip6[3], 0); }

// UDP has no listen(): a bind to a fixed port is what opens it
static __always_inline int check_bind(struct bpf_sock_addr *ctx)
{
	__u64 cgid;
	struct container *c = current_container(&cgid);
	__u16 port = bpf_ntohs((__u16)ctx->user_port);

	if (!c || ctx->type != SOCK_DGRAM || port == 0 || port_listed(cgid, PROTO_UDP, port))
		return 1;
	return report_port(c, cgid, PROTO_UDP, port) == 0;
}
SEC("cgroup/bind4") int cg_bind4(struct bpf_sock_addr *ctx) { return check_bind(ctx); }
SEC("cgroup/bind6") int cg_bind6(struct bpf_sock_addr *ctx) { return check_bind(ctx); }

// Sockets the policy cannot describe (ICMP echo, raw, SCTP, ...) would bypass the checks above
SEC("cgroup/sock_create") int cg_sock_create(struct bpf_sock *sk)
{
	__u64 cgid;
	struct container *c = current_container(&cgid);
	__u32 proto = sk->protocol;
	struct event *e;

	if (!c || proto == PROTO_TCP || proto == PROTO_UDP || proto == PROTO_MPTCP)
		return 1;
	e = new_event(cgid, KIND_SOCKET, c->net == ACT_ALLOW ? RES_ALLOWED : RES_BLOCKED);
	if (e) {
		e->proto = proto;
		bpf_ringbuf_submit(e, 0);
	}
	return c->net == ACT_ALLOW;
}

// ---- attempts already stopped by the image (fexit on the system calls) ----
static __always_inline const char *arg_ptr(void *regs, int n)
{
	if (bpf_core_type_exists(struct pt_regs___arm64) && bpf_core_field_exists(((struct pt_regs___arm64 *)0)->regs)) {
		struct pt_regs___arm64 *r = regs;
		return (const char *)(n ? BPF_CORE_READ(r, regs[1]) : BPF_CORE_READ(r, regs[0]));
	} else {
		struct pt_regs___x86 *r = regs;
		return (const char *)(n ? BPF_CORE_READ(r, si) : BPF_CORE_READ(r, di));
	}
}

static __noinline int report_failed(void *regs, long ret, int n, __u8 kind)
{
	__u64 cgid;
	struct container *c;
	struct event *e;

	if (ret >= 0 || (kind == KIND_FILE && ret != -EROFS))
		return 0;
	c = current_container(&cgid);
	if (!c || is_runtime(c, current_mntns()))
		return 0;
	if (kind == KIND_EXEC) {
		struct scratch *s = get_scratch();
		if (s && s->denied) { // already reported by check_exec
			s->denied = 0;
			return 0;
		}
	}
	e = new_event(cgid, kind, RES_IMAGE);
	if (e) {
		e->err = -ret;
		e->op = kind == KIND_FILE ? OP_OPEN : 0;
		bpf_probe_read_user_str(e->path, sizeof(e->path), arg_ptr(regs, n));
		bpf_ringbuf_submit(e, 0);
	}
	return 0;
}

// Attached to every system call listed in enforce.go; the target name is set there per architecture.
SEC("fexit/exec0") int BPF_PROG(exit_exec0, void *regs, long ret) { return report_failed(regs, ret, 0, KIND_EXEC); }
SEC("fexit/exec1") int BPF_PROG(exit_exec1, void *regs, long ret) { return report_failed(regs, ret, 1, KIND_EXEC); }
SEC("fexit/file0") int BPF_PROG(exit_file0, void *regs, long ret) { return report_failed(regs, ret, 0, KIND_FILE); }
SEC("fexit/file1") int BPF_PROG(exit_file1, void *regs, long ret) { return report_failed(regs, ret, 1, KIND_FILE); }

char LICENSE[] SEC("license") = "Dual MIT/GPL";
