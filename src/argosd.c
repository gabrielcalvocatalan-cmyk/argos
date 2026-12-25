// SPDX-License-Identifier: MIT
/*
 * argosd: loads the BPF sensor and turns its events into JSON lines on stdout.
 * It holds the privileges and does nothing clever; detection lives elsewhere.
 */
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "argos.h"
#include "argos.skel.h"

static const char *WATCHED[] = {
	"shadow", "shadow-", "gshadow", "id_rsa", "id_ecdsa", "id_ed25519",
	"id_dsa", "credentials", ".git-credentials", ".netrc", ".pgpass",
};
/* Names as they appear on disk: /bin/sh is usually a link to dash. */
static const char *SHELLS[] = {
	"sh", "bash", "dash", "zsh", "ksh", "ksh93", "mksh", "fish", "ash", "busybox",
};
static const char *KINDS[] = { "none", "file", "char", "pipe", "unix", "inet", "other" };

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

static volatile sig_atomic_t running = 1;
static double boot_offset; /* wall clock minus boot clock */

static void stop(int sig)
{
	(void)sig;
	running = 0;
}

static double clock_s(clockid_t id)
{
	struct timespec t;

	clock_gettime(id, &t);
	return t.tv_sec + t.tv_nsec / 1e9;
}

/* Everything here is attacker controlled, so escape every non-printable byte. */
static void put_str(const char *key, const char *s, size_t max)
{
	printf(",\"%s\":\"", key);
	for (size_t i = 0; i < max && s[i]; i++) {
		unsigned char c = s[i];

		if (c == '"' || c == '\\')
			printf("\\%c", c);
		else if (c < 0x20 || c >= 0x7f)
			printf("\\u%04x", c);
		else
			putchar(c);
	}
	putchar('"');
}

static void put_base(const struct base *b, const char *type)
{
	printf("{\"type\":\"%s\",\"ts\":%.6f,\"pid\":%u,\"ppid\":%u,\"uid\":%u,\"euid\":%u",
	       type, b->ts / 1e9 + boot_offset, b->pid, b->ppid, b->uid, b->euid);
	put_str("comm", b->comm, sizeof(b->comm));
}

static void put_endpoint(const struct endpoint *ep)
{
	char ip[INET6_ADDRSTRLEN] = "?";

	inet_ntop(ep->family, ep->addr, ip, sizeof(ip));
	put_str("ip", ip, sizeof(ip));
	printf(",\"port\":%u", ep->port);
}

/*
 * The kernel gives us the path as it was typed, possibly relative. /proc has
 * the resolved one, but only while the process is still alive.
 */
static void put_exe(const struct ev_exec *e)
{
	char link[64], exe[PATH_MAX];
	ssize_t n;

	snprintf(link, sizeof(link), "/proc/%u/exe", e->b.pid);
	n = readlink(link, exe, sizeof(exe) - 1);
	if (n > 0) {
		const char *base;

		exe[n] = 0;
		base = strrchr(exe, '/');
		/* Same process, but did it exec again in the meantime? */
		if (base && !strncmp(base + 1, e->name, strnlen(e->name, NAME_LEN - 1))) {
			put_str("exe", exe, sizeof(exe));
			return;
		}
	}
	put_str("exe", e->path, sizeof(e->path));
}

static int on_event(void *ctx, void *data, size_t size)
{
	const struct base *b = data;

	(void)ctx;
	(void)size;
	switch (b->type) {
	case EV_FORK:
		put_base(b, "fork");
		printf(",\"child\":%u", ((struct ev_fork *)data)->child);
		break;
	case EV_EXEC: {
		const struct ev_exec *e = data;
		unsigned int n = e->args_len < ARGS_LEN ? e->args_len : ARGS_LEN - 1;
		char args[ARGS_LEN]; /* the ring buffer itself is mapped read-only */

		for (unsigned int i = 0; i < n; i++) /* argv is NUL separated */
			args[i] = e->args[i] ? e->args[i] : ' ';
		while (n && args[n - 1] == ' ')
			n--;
		put_base(b, "exec");
		put_exe(e);
		put_str("name", e->name, sizeof(e->name));
		put_str("path", e->path, sizeof(e->path)); /* as requested: a script, not its interpreter */
		put_str("args", args, n);
		printf(",\"fileless\":%s,\"stdin\":\"%s\",\"stdout\":\"%s\"",
		       e->fileless ? "true" : "false", KINDS[e->stdin_kind],
		       KINDS[e->stdout_kind]);
		if (e->stdin_kind == FD_INET)
			put_endpoint(&e->peer);
		break;
	}
	case EV_EXIT:
		put_base(b, "exit");
		break;
	case EV_CONNECT:
	case EV_LISTEN:
		put_base(b, b->type == EV_CONNECT ? "connect" : "listen");
		put_endpoint(&((struct ev_net *)data)->ep);
		break;
	case EV_FILE: {
		const struct ev_file *e = data;

		put_base(b, "file");
		printf(",\"write\":%s,\"trunc\":%s", e->write ? "true" : "false",
		       e->trunc ? "true" : "false");
		put_str("path", e->path, sizeof(e->path));
		break;
	}
	case EV_PTRACE: {
		const struct ev_ptrace *e = data;

		put_base(b, "ptrace");
		printf(",\"target\":%u", e->target);
		put_str("target_comm", e->target_comm, sizeof(e->target_comm));
		break;
	}
	case EV_MODULE:
	case EV_BLOCKED: {
		const struct ev_name *e = data;

		put_base(b, b->type == EV_MODULE ? "module" : "blocked");
		put_str("name", e->name, sizeof(e->name));
		if (b->type == EV_BLOCKED)
			printf(",\"reason\":\"%s\"", e->reason == BLOCK_FILELESS ?
			       "fileless" : "socket_shell");
		break;
	}
	default:
		return 0;
	}
	puts("}");
	return 0;
}

static int fill_names(struct bpf_map *map, const char **names, size_t count)
{
	for (size_t i = 0; i < count; i++) {
		char key[NAME_LEN] = {};
		unsigned char one = 1;

		strncpy(key, names[i], sizeof(key) - 1);
		if (bpf_map__update_elem(map, key, sizeof(key), &one, sizeof(one), BPF_ANY))
			return -1;
	}
	return 0;
}

static unsigned long long read_drops(struct bpf_map *map)
{
	int cpus = libbpf_num_possible_cpus();
	unsigned long long total = 0, *per_cpu;
	unsigned int zero = 0;

	if (cpus < 1 || !(per_cpu = calloc(cpus, sizeof(*per_cpu))))
		return 0;
	if (!bpf_map__lookup_elem(map, &zero, sizeof(zero), per_cpu,
				  cpus * sizeof(*per_cpu), 0))
		for (int i = 0; i < cpus; i++)
			total += per_cpu[i];
	free(per_cpu);
	return total;
}

int main(int argc, char **argv)
{
	unsigned long long dropped = 0, now;
	struct ring_buffer *rb = NULL;
	struct argos_bpf *skel;
	bool enforce = false;
	int err = 1;

	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--enforce")) {
			enforce = true;
		} else {
			fprintf(stderr, "usage: argosd [--enforce]\n");
			return 2;
		}
	}
	signal(SIGINT, stop);
	signal(SIGTERM, stop);
	signal(SIGPIPE, SIG_IGN);
	boot_offset = clock_s(CLOCK_REALTIME) - clock_s(CLOCK_BOOTTIME);

	skel = argos_bpf__open();
	if (!skel) {
		fprintf(stderr, "argosd: cannot open BPF object: %s\n", strerror(errno));
		return 1;
	}
	bpf_program__set_autoload(skel->progs.guard_exec, enforce);
	if (argos_bpf__load(skel)) {
		fprintf(stderr, "argosd: cannot load BPF programs (root? BTF? kernel >= 5.11?)\n");
		goto out;
	}
	if (fill_names(skel->maps.watched_names, WATCHED, COUNT(WATCHED)) ||
	    fill_names(skel->maps.shell_names, SHELLS, COUNT(SHELLS))) {
		fprintf(stderr, "argosd: cannot fill maps\n");
		goto out;
	}
	if (argos_bpf__attach(skel)) {
		fprintf(stderr, "argosd: cannot attach BPF programs\n");
		goto out;
	}
	rb = ring_buffer__new(bpf_map__fd(skel->maps.events), on_event, NULL, NULL);
	if (!rb)
		goto out;

	printf("{\"type\":\"ready\",\"ts\":%.6f,\"enforce\":%s}\n",
	       clock_s(CLOCK_REALTIME), enforce ? "true" : "false");
	fflush(stdout);
	err = 0;
	while (running) {
		int n = ring_buffer__poll(rb, 200);

		if (n < 0 && n != -EINTR) {
			err = 1;
			break;
		}
		now = read_drops(skel->maps.drops);
		if (now != dropped) {
			printf("{\"type\":\"drops\",\"ts\":%.6f,\"total\":%llu}\n",
			       clock_s(CLOCK_REALTIME), now);
			dropped = now;
		}
		if (fflush(stdout)) /* reader is gone */
			break;
	}
out:
	ring_buffer__free(rb);
	argos_bpf__destroy(skel);
	return err;
}
