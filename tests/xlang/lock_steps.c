/*
 * For tests/test_lock_steps.py: end or stop a program at one step of a change.
 *
 * Loaded before a program (LD_PRELOAD). It counts the calls to the file system
 * that name something in the folder LOCK_STEPS_FOLDER. The file
 * LOCK_STEPS_COUNT holds two numbers: after how many calls to act, and the
 * signal to send. The signal goes out just before that call is made.
 *
 * With LOCK_STEPS_NO_FLOCK, flock() says yes and locks nothing, as on a file
 * system that keeps such locks apart for each computer.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <unistd.h>

static struct {
  _Atomic int left;
  _Atomic int signal;
} *count;
static const char *folder;
static int no_flock;

__attribute__((constructor)) static void start(void) {
  const char *file = getenv("LOCK_STEPS_COUNT");
  folder = getenv("LOCK_STEPS_FOLDER");
  // Not a program that this one starts, such as the flock command.
  const char *me = program_invocation_short_name;
  if (strncmp(me, "node", 4) != 0 && strncmp(me, "python", 6) != 0) return;
  no_flock = getenv("LOCK_STEPS_NO_FLOCK") != NULL;
  if (file == NULL || folder == NULL) return;
  int (*real_open)(const char *, int, ...) = dlsym(RTLD_NEXT, "open");
  int fd = real_open(file, O_RDWR);
  if (fd < 0) return;
  void *at = mmap(NULL, sizeof *count, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  close(fd);
  if (at != MAP_FAILED) count = at;
}

static void step(const char *path) {
  if (count == NULL || path == NULL || strncmp(path, folder, strlen(folder)) != 0) return;
  if (atomic_load(&count->left) > 0 && atomic_fetch_sub(&count->left, 1) == 1) raise(atomic_load(&count->signal));
}

static void step_at(int fd) {
  char link[64], path[PATH_MAX];
  if (count == NULL || atomic_load(&count->left) <= 0) return;
  snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
  ssize_t n = readlink(link, path, sizeof path - 1);
  if (n < 0) return;
  path[n] = 0;
  step(path);
}

#define REAL(name) \
  static __typeof__(&name) real; \
  if (real == NULL) real = (__typeof__(&name))dlsym(RTLD_NEXT, #name)

#define MODE \
  va_list more; \
  va_start(more, flags); \
  mode_t mode = (flags & (O_CREAT | O_TMPFILE)) ? va_arg(more, mode_t) : 0; \
  va_end(more)

int open(const char *path, int flags, ...) {
  MODE;
  REAL(open);
  step(path);
  return real(path, flags, mode);
}
int open64(const char *path, int flags, ...) {
  MODE;
  REAL(open64);
  step(path);
  return real(path, flags, mode);
}
int openat(int at, const char *path, int flags, ...) {
  MODE;
  REAL(openat);
  step(path);
  return real(at, path, flags, mode);
}
int openat64(int at, const char *path, int flags, ...) {
  MODE;
  REAL(openat64);
  step(path);
  return real(at, path, flags, mode);
}
int link(const char *from, const char *to) {
  REAL(link);
  step(to);
  return real(from, to);
}
int linkat(int at, const char *from, int to_at, const char *to, int flags) {
  REAL(linkat);
  step(to);
  return real(at, from, to_at, to, flags);
}
int unlink(const char *path) {
  REAL(unlink);
  step(path);
  return real(path);
}
int unlinkat(int at, const char *path, int flags) {
  REAL(unlinkat);
  step(path);
  return real(at, path, flags);
}
int rename(const char *from, const char *to) {
  REAL(rename);
  step(to);
  return real(from, to);
}
int renameat(int at, const char *from, int to_at, const char *to) {
  REAL(renameat);
  step(to);
  return real(at, from, to_at, to);
}
DIR *opendir(const char *path) {
  REAL(opendir);
  step(path);
  return real(path);
}
int scandir(const char *path, struct dirent ***names, int (*filter)(const struct dirent *),
            int (*compare)(const struct dirent **, const struct dirent **)) {
  REAL(scandir);
  step(path);
  return real(path, names, filter, compare);
}
ssize_t write(int fd, const void *bytes, size_t many) {
  REAL(write);
  step_at(fd);
  return real(fd, bytes, many);
}
int fsync(int fd) {
  REAL(fsync);
  step_at(fd);
  return real(fd);
}
int flock(int fd, int how) {
  REAL(flock);
  step_at(fd);
  if (no_flock) return 0;
  return real(fd, how);
}
