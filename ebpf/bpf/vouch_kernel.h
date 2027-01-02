/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/*
 * The few kernel types the Vouch Protocol enforcer reads, declared by hand.
 *
 * Kernel structures carry preserve_access_index, so every field access is
 * relocated against the running kernel's own type information (BTF) when the
 * program loads. Only the fields used here are listed. The bpf_sock_addr
 * context is part of the stable user-space interface and is written out in
 * full.
 */
#ifndef VOUCH_KERNEL_H
#define VOUCH_KERNEL_H

typedef signed char __s8;
typedef unsigned char __u8;
typedef short __s16;
typedef unsigned short __u16;
typedef int __s32;
typedef unsigned int __u32;
typedef long long __s64;
typedef unsigned long long __u64;
typedef __u16 __be16;
typedef __u32 __be32;
typedef __u32 __wsum;
typedef _Bool bool;
#define true 1
#define false 0

typedef unsigned short umode_t;
typedef unsigned int fmode_t;

enum bpf_map_type {
	BPF_MAP_TYPE_HASH = 1,
	BPF_MAP_TYPE_ARRAY = 2,
	BPF_MAP_TYPE_PERCPU_ARRAY = 6,
	BPF_MAP_TYPE_LPM_TRIE = 11,
	BPF_MAP_TYPE_RINGBUF = 27,
	BPF_MAP_TYPE_TASK_STORAGE = 29,
};

#define BPF_ANY 0
#define BPF_F_NO_PREALLOC (1U << 0)
#define BPF_LOCAL_STORAGE_GET_F_CREATE (1ULL << 0)

#define EPERM 1

#define AF_UNSPEC 0
#define AF_UNIX 1
#define AF_INET 2
#define AF_INET6 10
#define AF_NETLINK 16

#define SOCK_STREAM 1
#define SOCK_DGRAM 2
#define SOCK_RAW 3
#define SOCK_TYPE_MASK 0xf

#define IPPROTO_HOPOPTS 0
#define IPPROTO_ICMP 1
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17
#define IPPROTO_ICMPV6 58
#define IPPROTO_MPTCP 262

/* include/uapi/linux/if_ether.h */
#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86DD

/* ICMP echo requests (include/uapi/linux/icmp.h, icmpv6.h) */
#define ICMP_ECHO 8
#define ICMPV6_ECHO_REQUEST 128
/* The IPv6 jumbo payload option (include/net/ipv6.h) */
#define IPV6_TLV_JUMBO 0xC2
#define NETLINK_ROUTE 0

#define FMODE_READ 0x1
#define FMODE_WRITE 0x2

/* include/uapi/asm-generic/fcntl.h (x86-64 and arm64) */
#define O_TRUNC 00001000
#define O_ASYNC 00020000
#define F_SETFL 4
#define F_SETOWN 8
#define F_SETSIG 10
#define F_SETOWN_EX 15

/* ioctl numbers (x86-64 and arm64) */
#define FIOASYNC 0x5452
#define FIOSETOWN 0x8901
#define SIOCSPGRP 0x8902
#define FS_IOC_SETFLAGS 0x40086602
#define FS_IOC32_SETFLAGS 0x40046602
#define FS_IOC_SETVERSION 0x40087602
#define FS_IOC32_SETVERSION 0x40047602
#define FS_IOC_FSSETXATTR 0x401c5820
#define FS_IOC_ENABLE_VERITY 0x40806685
#define FS_IOC_SET_ENCRYPTION_POLICY 0x800c6613
#define FS_IOC_ADD_ENCRYPTION_KEY 0xc0506617
#define FS_IOC_REMOVE_ENCRYPTION_KEY 0xc0406618
#define FS_IOC_REMOVE_ENCRYPTION_KEY_ALL_USERS 0xc0406619
/* fs/ext4/ext4.h */
#define EXT4_IOC_SETVERSION 0x40086604
#define EXT4_IOC32_SETVERSION 0x40046604
/* include/uapi/linux/btrfs.h; the _32 form is struct
 * btrfs_ioctl_received_subvol_args_32 (fs/btrfs/ioctl.c), which 64-bit
 * kernels also accept from 64-bit callers. */
#define BTRFS_IOC_SNAP_CREATE 0x50009401
#define BTRFS_IOC_SUBVOL_CREATE 0x5000940e
#define BTRFS_IOC_SNAP_DESTROY 0x5000940f
#define BTRFS_IOC_SNAP_CREATE_V2 0x50009417
#define BTRFS_IOC_SUBVOL_CREATE_V2 0x50009418
#define BTRFS_IOC_SUBVOL_SETFLAGS 0x4008941a
#define BTRFS_IOC_SET_RECEIVED_SUBVOL 0xc0c89425
#define BTRFS_IOC_SET_RECEIVED_SUBVOL_32 0xc0c09425
#define BTRFS_IOC_SNAP_DESTROY_V2 0x5000943f
/* fs/bcachefs/bcachefs_ioctl.h */
#define BCH_IOCTL_SUBVOLUME_CREATE 0x4020bc10
#define BCH_IOCTL_SUBVOLUME_DESTROY 0x4020bc11
#define BCHFS_IOC_REINHERIT_ATTRS 0x8008bc40

/* include/uapi/asm-generic/socket.h (x86-64 and arm64) */
#define SOL_SOCKET 1
#define SO_PASSCRED 16
#define SOL_IP 0
#define SOL_IPV6 41
#define IP_RECVERR 11
#define IP_RECVERR_RFC4884 26
#define IPV6_RECVERR 25
#define IPV6_RECVERR_RFC4884 31
#define SO_PASSPIDFD 76

/* include/uapi/linux/stat.h */
#define S_IFMT 00170000
#define S_IFLNK 0120000
#define S_IFDIR 0040000

/* include/linux/security.h */
#define LSM_PRLIMIT_WRITE 2

/* include/uapi/linux/magic.h */
#define MQUEUE_MAGIC 0x19800202
#define PIDFS_MAGIC 0x50494446

/* include/linux/ptrace.h */
#define PTRACE_MODE_NOAUDIT 0x04

/* include/uapi/linux/fs.h */
#define RENAME_EXCHANGE (1 << 1)
#define RENAME_WHITEOUT (1 << 2)

/* include/linux/fs.h */
#define ATTR_MODE (1 << 0)
#define ATTR_UID (1 << 1)
#define ATTR_GID (1 << 2)
#define ATTR_SIZE (1 << 3)
#define ATTR_ATIME (1 << 4)
#define ATTR_MTIME (1 << 5)

#define CAP_SYS_ADMIN 21

/* include/uapi/linux/bpf.h: the leading fields of the socket context. */
struct bpf_sock {
	__u32 bound_dev_if;
	__u32 family;
	__u32 type;
	__u32 protocol;
};

/* include/uapi/linux/bpf.h: the leading fields of the packet context. */
struct __sk_buff {
	__u32 len;
	__u32 pkt_type;
	__u32 mark;
	__u32 queue_mapping;
	__u32 protocol;
};

/* include/uapi/linux/bpf.h */
struct bpf_sock_addr {
	__u32 user_family;
	__u32 user_ip4;
	__u32 user_ip6[4];
	__u32 user_port;
	__u32 family;
	__u32 type;
	__u32 protocol;
	__u32 msg_src_ip4;
	__u32 msg_src_ip6[4];
	union {
		struct bpf_sock *sk;
		__u64 :64;
	} __attribute__((aligned(8)));
};

#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)

struct qstr {
	union {
		struct {
			__u32 hash;
			__u32 len;
		};
		__u64 hash_len;
	};
	const unsigned char *name;
};

struct super_block {
	unsigned long s_magic;
};

struct dentry {
	struct dentry *d_parent;
	struct qstr d_name;
	struct super_block *d_sb;
	struct inode *d_inode;
};

struct inode {
	struct super_block *i_sb;
	unsigned short i_mode;
	unsigned int i_nlink;
};

struct vfsmount {
	struct dentry *mnt_root;
};

struct mount {
	struct mount *mnt_parent;
	struct dentry *mnt_mountpoint;
	struct vfsmount mnt;
};

typedef struct {
	__u64 val;
} kernel_cap_t;

struct cred {
	kernel_cap_t cap_effective;
};

struct kernfs_node {
	__u64 id;
};

struct cgroup {
	struct kernfs_node *kn;
};

struct css_set {
	struct cgroup *dfl_cgrp;
};

struct task_struct {
	int tgid;
	struct css_set *cgroups;
	const struct cred *real_cred;
	const struct cred *cred;
};

struct iattr {
	unsigned int ia_valid;
};

struct path {
	struct vfsmount *mnt;
	struct dentry *dentry;
};

struct file {
	struct path f_path;
	fmode_t f_mode;
	unsigned int f_flags;
};

struct sockaddr {
	unsigned short sa_family;
};

struct sock_cgroup_data {
	struct cgroup *cgroup;
};

struct sock_common {
	unsigned short skc_family;
};

struct sock {
	struct sock_common __sk_common;
	struct sock_cgroup_data sk_cgrp_data;
	__u16 sk_protocol;
};

struct socket {
	short type;
	struct sock *sk;
};

struct msghdr {
	void *msg_name;
	int msg_namelen;
};

#pragma clang attribute pop

#endif
