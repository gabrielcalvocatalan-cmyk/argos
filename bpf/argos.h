/* SPDX-License-Identifier: GPL-2.0 OR MIT */
/* Wire format shared by the BPF programs and the userspace agent. */
#ifndef ARGOS_H
#define ARGOS_H

#define ARGS_LEN 512
#define PATH_LEN 256
#define NAME_LEN 32
#define COMM_LEN 16

enum event_type {
	EV_FORK = 1,
	EV_EXEC,
	EV_EXIT,
	EV_CONNECT,
	EV_LISTEN,
	EV_FILE,
	EV_PTRACE,
	EV_MODULE,
	EV_BLOCKED,
};

/* What a file descriptor points at. FD_INET on stdin is how a remote shell looks. */
enum fd_kind { FD_NONE, FD_FILE, FD_CHAR, FD_PIPE, FD_UNIX, FD_INET, FD_OTHER };

enum block_reason { BLOCK_FILELESS = 1, BLOCK_SOCKET_SHELL };

struct endpoint {
	unsigned char addr[16]; /* IPv4 uses the first four bytes */
	unsigned short port;    /* host byte order */
	unsigned short family;
};

struct base {
	unsigned long long ts; /* CLOCK_BOOTTIME, ns */
	unsigned int type;
	unsigned int pid;
	unsigned int ppid;
	unsigned int uid;
	unsigned int euid;
	char comm[COMM_LEN];
};

struct ev_fork {
	struct base b;
	unsigned int child;
};

struct ev_exec {
	struct base b;
	unsigned int fileless; /* binary has no name on any filesystem */
	unsigned int stdin_kind;
	unsigned int stdout_kind;
	unsigned int args_len;
	struct endpoint peer; /* set when stdin is an inet socket */
	char name[NAME_LEN];
	char path[PATH_LEN];
	char args[ARGS_LEN];
};

struct ev_net {
	struct base b;
	struct endpoint ep;
};

struct ev_file {
	struct base b;
	unsigned int write;
	unsigned int trunc;
	char path[PATH_LEN];
};

struct ev_ptrace {
	struct base b;
	unsigned int target;
	char target_comm[COMM_LEN];
};

struct ev_name { /* EV_MODULE, EV_BLOCKED */
	struct base b;
	unsigned int reason;
	char name[NAME_LEN];
};

#endif
