// SPDX-License-Identifier: GPL-2.0

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"

char _license[] SEC("license") = "GPL";

__u32 self_id;
int new_ret;
int nr_progs;
int found_self;
int found_type;
int self_fd = -1;

SEC("syscall")
int walk_progs(void *ctx)
{
	struct bpf_iter_bpf_prog it;
	struct bpf_prog *p;

	new_ret = bpf_iter_bpf_prog_new(&it);
	while ((p = bpf_iter_bpf_prog_next(&it))) {
		nr_progs++;
		if (p->aux->id != self_id)
			continue;

		found_self = 1;
		found_type = p->type;
	}
	bpf_iter_bpf_prog_destroy(&it);
	return 0;
}

/* No lock is held between next() calls, so the walk can call bpf_sys_bpf(). */
SEC("syscall")
int open_while_held(void *ctx)
{
	union bpf_attr attr = {};
	struct bpf_prog *p;

	bpf_for_each(bpf_prog, p) {
		if (p->aux->id != self_id)
			continue;
		attr.prog_id = p->aux->id;
		self_fd = bpf_sys_bpf(BPF_PROG_GET_FD_BY_ID, &attr,
				      offsetofend(union bpf_attr, open_flags));
		break;
	}
	return 0;
}
