//go:build windows

package main

// noFollowFlags is empty on Windows, which has no such open flags. The
// reader has already refused anything that is not a regular file (a link
// included) by its Lstat check, and compares the opened file with it.
const noFollowFlags = 0
