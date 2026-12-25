// SPDX-License-Identifier: GPL-2.0
/*
 * Argos kernel sensor.
 *
 * Hooks sit on LSM entry points and scheduler tracepoints rather than on
 * syscalls. Two reasons: arguments have already been copied into kernel memory
 * (so another thread cannot swap them after we look), and paths that never
 * issue the classic syscall, such as io_uring, still go through them.
 */
#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "argos.h"

char LICENSE[] SEC("license") = "GPL";

#define AF_UNIX 1
#define AF_INET 2
#define AF_INET6 10
#define S_IFMT 0170000
#define S_IFSOCK 0140000
#define S_IFREG 0100000
#define S_IFCHR 0020000
#define S_IFIFO 0010000
#define O_TRUNC 01000
#define FMODE_WRITE 2
#define PTRACE_MODE_ATTACH 2
#define EPERM 1

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 4 << 20);
} events SEC(".maps");

/* Events lost because the ring buffer was full. Reported, never hidden. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, u64);
} drops SEC(".maps");

struct name_key {
	char s[NAME_LEN];
};

/* File names whose *reads* are interesting (shadow, id_rsa...). */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, struct name_key);
	__type(value, u8);
} watched_names SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, struct name_key);
	__type(value, u8);
} shell_names SEC(".maps");

static __always_inline void *reserve(u64 size)
{
	return bpf_ringbuf_reserve(&events, size, 0);
}

static __always_inline void count_drop(void)
{
	u32 zero = 0;
	u64 *n = bpf_map_lookup_elem(&drops, &zero);

	if (n)
		(*n)++;
}

static __always_inline void fill_base(struct base *b, u32 type)
{
	struct task_struct *task = (void *)bpf_get_current_task();

	b->ts = bpf_ktime_get_boot_ns();
	b->type = type;
	b->pid = bpf_get_current_pid_tgid() >> 32;
	b->ppid = BPF_CORE_READ(task, real_parent, tgid);
	b->uid = BPF_CORE_READ(task, cred, uid.val);
	b->euid = BPF_CORE_READ(task, cred, euid.val);
	bpf_get_current_comm(b->comm, sizeof(b->comm));
}

/* Classify fd `n` of the current task; fill `peer` for inet sockets. */
static __always_inline u32 fd_kind(u32 n, struct endpoint *peer)
{
	struct task_struct *task = (void *)bpf_get_current_task();
	struct fdtable *fdt = BPF_CORE_READ(task, files, fdt);
	struct file **table, *file = NULL;
	struct socket *sock;
	struct sock *sk;
	u16 mode, family;

	if (!fdt || n >= BPF_CORE_READ(fdt, max_fds))
		return FD_NONE;
	table = BPF_CORE_READ(fdt, fd);
	bpf_probe_read_kernel(&file, sizeof(file), table + n);
	if (!file)
		return FD_NONE;

	mode = BPF_CORE_READ(file, f_inode, i_mode) & S_IFMT;
	if (mode == S_IFREG)
		return FD_FILE;
	if (mode == S_IFCHR)
		return FD_CHAR;
	if (mode == S_IFIFO)
		return FD_PIPE;
	if (mode != S_IFSOCK)
		return FD_OTHER;

	sock = BPF_CORE_READ(file, private_data);
	sk = BPF_CORE_READ(sock, sk);
	family = BPF_CORE_READ(sk, __sk_common.skc_family);
	if (family == AF_UNIX)
		return FD_UNIX;
	if (family != AF_INET && family != AF_INET6)
		return FD_OTHER;
	if (peer) {
		peer->family = family;
		peer->port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
		if (family == AF_INET)
			BPF_CORE_READ_INTO((u32 *)peer->addr, sk, __sk_common.skc_daddr);
		else
			BPF_CORE_READ_INTO((struct in6_addr *)peer->addr, sk,
					   __sk_common.skc_v6_daddr);
	}
	return FD_INET;
}

/* ---- process lifecycle ------------------------------------------------- */

SEC("tp_btf/sched_process_fork")
int BPF_PROG(on_fork, struct task_struct *parent, struct task_struct *child)
{
	struct ev_fork *e;

	if (child->pid != child->tgid) /* a thread, not a process */
		return 0;
	e = reserve(sizeof(*e));
	if (!e) {
		count_drop();
		return 0;
	}
	fill_base(&e->b, EV_FORK);
	e->child = child->tgid;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(on_exec, struct task_struct *p, pid_t old_pid, struct linux_binprm *bprm)
{
	unsigned long start, end, len;
	struct mm_struct *mm;
	struct ev_exec *e;

	e = reserve(sizeof(*e));
	if (!e) {
		count_drop();
		return 0;
	}
	fill_base(&e->b, EV_EXEC);
	__builtin_memset(&e->peer, 0, sizeof(e->peer));
	e->fileless = BPF_CORE_READ(bprm, file, f_inode, i_nlink) == 0;
	e->stdin_kind = fd_kind(0, &e->peer);
	e->stdout_kind = fd_kind(1, NULL);
	bpf_probe_read_kernel_str(e->name, sizeof(e->name),
				  BPF_CORE_READ(bprm, file, f_path.dentry, d_name.name));
	bpf_probe_read_kernel_str(e->path, sizeof(e->path), BPF_CORE_READ(bprm, filename));

	mm = BPF_CORE_READ(p, mm);
	start = BPF_CORE_READ(mm, arg_start);
	end = BPF_CORE_READ(mm, arg_end);
	len = end - start;
	if (len > ARGS_LEN - 1)
		len = ARGS_LEN - 1;
	e->args_len = 0;
	if (!bpf_probe_read_user(e->args, len & (ARGS_LEN - 1), (void *)start))
		e->args_len = len;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(on_exit, struct task_struct *p)
{
	struct base *e;

	if (p->pid != p->tgid)
		return 0;
	e = reserve(sizeof(*e));
	if (!e) {
		count_drop();
		return 0;
	}
	fill_base(e, EV_EXIT);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* ---- network ----------------------------------------------------------- */

SEC("fentry/security_socket_connect")
int BPF_PROG(on_connect, struct socket *sock, struct sockaddr *address, int addrlen)
{
	struct ev_net *e;
	u16 family = 0;

	bpf_probe_read_kernel(&family, sizeof(family), &address->sa_family);
	if (family != AF_INET && family != AF_INET6)
		return 0;
	e = reserve(sizeof(*e));
	if (!e) {
		count_drop();
		return 0;
	}
	fill_base(&e->b, EV_CONNECT);
	__builtin_memset(&e->ep, 0, sizeof(e->ep));
	e->ep.family = family;
	if (family == AF_INET) {
		struct sockaddr_in in = {};

		bpf_probe_read_kernel(&in, sizeof(in), address);
		e->ep.port = bpf_ntohs(in.sin_port);
		__builtin_memcpy(e->ep.addr, &in.sin_addr, 4);
	} else {
		struct sockaddr_in6 in6 = {};

		bpf_probe_read_kernel(&in6, sizeof(in6), address);
		e->ep.port = bpf_ntohs(in6.sin6_port);
		__builtin_memcpy(e->ep.addr, &in6.sin6_addr, 16);
	}
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("fentry/security_socket_listen")
int BPF_PROG(on_listen, struct socket *sock, int backlog)
{
	struct sock *sk = BPF_CORE_READ(sock, sk);
	u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
	struct ev_net *e;

	if (family != AF_INET && family != AF_INET6)
		return 0;
	e = reserve(sizeof(*e));
	if (!e) {
		count_drop();
		return 0;
	}
	fill_base(&e->b, EV_LISTEN);
	__builtin_memset(&e->ep, 0, sizeof(e->ep));
	e->ep.family = family;
	e->ep.port = BPF_CORE_READ(sk, __sk_common.skc_num);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* ---- files ------------------------------------------------------------- */

/* Directories where a write can mean persistence or tampering. */
static __always_inline bool write_matters(const char *p)
{
	if (p[0] != '/')
		return false;
	return (p[1] == 'e' && p[2] == 't' && p[3] == 'c' && p[4] == '/') ||
	       (p[1] == 'r' && p[2] == 'o' && p[3] == 'o' && p[4] == 't') ||
	       (p[1] == 'h' && p[2] == 'o' && p[3] == 'm' && p[4] == 'e') ||
	       (p[1] == 'u' && p[2] == 's' && p[3] == 'r' && p[4] == '/') ||
	       (p[1] == 'v' && p[2] == 'a' && p[3] == 'r' && p[4] == '/') ||
	       (p[1] == 'l' && p[2] == 'i' && p[3] == 'b');
}

SEC("fentry/security_file_open")
int BPF_PROG(on_file_open, struct file *file)
{
	bool write = file->f_mode & FMODE_WRITE;
	struct name_key key = {};
	struct ev_file *e;

	if ((BPF_CORE_READ(file, f_inode, i_mode) & S_IFMT) != S_IFREG)
		return 0;
	if (!write) {
		/* Reads are the hot path: one hash lookup, then out. */
		bpf_probe_read_kernel_str(key.s, sizeof(key.s),
					  BPF_CORE_READ(file, f_path.dentry, d_name.name));
		if (!bpf_map_lookup_elem(&watched_names, &key))
			return 0;
	}
	e = reserve(sizeof(*e));
	if (!e) {
		count_drop();
		return 0;
	}
	if (bpf_d_path((struct path *)&file->f_path, e->path, sizeof(e->path)) < 0 ||
	    (write && !write_matters(e->path))) {
		bpf_ringbuf_discard(e, 0);
		return 0;
	}
	fill_base(&e->b, EV_FILE);
	e->write = write;
	e->trunc = !!(file->f_flags & O_TRUNC);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* ---- tampering --------------------------------------------------------- */

SEC("fentry/security_ptrace_access_check")
int BPF_PROG(on_ptrace, struct task_struct *child, unsigned int mode)
{
	struct ev_ptrace *e;

	if (!(mode & PTRACE_MODE_ATTACH) ||
	    child->tgid == (u32)(bpf_get_current_pid_tgid() >> 32))
		return 0;
	e = reserve(sizeof(*e));
	if (!e) {
		count_drop();
		return 0;
	}
	fill_base(&e->b, EV_PTRACE);
	e->target = child->tgid;
	bpf_probe_read_kernel_str(e->target_comm, sizeof(e->target_comm), child->comm);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/module_load")
int BPF_PROG(on_module, struct module *mod)
{
	struct ev_name *e = reserve(sizeof(*e));

	if (!e) {
		count_drop();
		return 0;
	}
	fill_base(&e->b, EV_MODULE);
	e->reason = 0;
	bpf_probe_read_kernel_str(e->name, sizeof(e->name), mod->name);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* ---- prevention (only loaded with --enforce) --------------------------- */

SEC("lsm/bprm_check_security")
int BPF_PROG(guard_exec, struct linux_binprm *bprm, int ret)
{
	struct name_key key = {};
	struct ev_name *e;
	u32 reason = 0;

	if (ret) /* somebody else already said no */
		return ret;
	bpf_probe_read_kernel_str(key.s, sizeof(key.s),
				  BPF_CORE_READ(bprm, file, f_path.dentry, d_name.name));
	if (BPF_CORE_READ(bprm, file, f_inode, i_nlink) == 0)
		reason = BLOCK_FILELESS;
	else if (bpf_map_lookup_elem(&shell_names, &key) && fd_kind(0, NULL) == FD_INET)
		reason = BLOCK_SOCKET_SHELL;
	if (!reason)
		return 0;

	e = reserve(sizeof(*e));
	if (e) {
		fill_base(&e->b, EV_BLOCKED);
		e->reason = reason;
		__builtin_memcpy(e->name, key.s, sizeof(e->name));
		bpf_ringbuf_submit(e, 0);
	} else {
		count_drop();
	}
	return -EPERM;
}
