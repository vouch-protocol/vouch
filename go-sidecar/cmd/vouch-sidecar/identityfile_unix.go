//go:build !windows

package main

import "syscall"

// noFollowFlags opens a file without following a link and without blocking
// (a FIFO swapped in after the check would block a plain open).
const noFollowFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
