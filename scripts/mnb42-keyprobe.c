/*
 * mnb42-keyprobe.c — R7-F12-P5 controlled keyctl probe (freestanding,
 * static, no libc; same x86_64 discipline as scripts/mnb39-probe.c).
 *
 * Trusted diagnostic instrumentation for the disposable enforcing VM
 * (run by/rooted from the guest diagnostic shell, spawned under a
 * runcon-composed docker_helper_buildkitd_t:s0:cX context through the
 * product's buildkitd_exec_t entrypoint shape). It is NOT a production
 * component and never runs outside the round.
 *
 * Stages (the P13 keyring-leg stage protocol):
 *   selfctx            print /proc/self/attr/current, exit 0
 *   keyself            print /proc/self/attr/keycreate, exit 0
 *   ring <ctx> <name>  write the composed context to keycreate, join a
 *                      named session keyring (the ring is created with
 *                      THAT context), then HANG so the ring stays
 *                      referenced for the harness's /proc/keys handoff;
 *                      exit = errno on any failure
 *   desc <serial>      keyctl(KEYCTL_DESCRIBE=6, serial, buf, bufn);
 *                      exit 0 on success (the description is
 *                      corroborated from /proc/keys by the root
 *                      harness, so nothing is written to fd1), exit
 *                      = errno on failure (113 = EACCES — the silent
 *                      MCS-constraint signature is exit without any
 *                      key AVC), 64 on argument errors
 *
 * The exit code space is the errno value itself (the truncation-safe
 * convention the P13 legs measured: 113 = EACCES, 122 = EINVAL,
 * 13 = EACCES-on-file... 1 = EPERM, 2/9 = file/proc issues); stage
 * identity comes from the argv of the invocation.
 */

typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long u64;
typedef long i64;
typedef unsigned long size_t;

#define O_RDONLY 0
#define O_WRONLY 1
#define O_RDWR 2
#define O_CREAT 0100
#define O_TRUNC 01000

#define SYS_read 0
#define SYS_write 1
#define SYS_open 2
#define SYS_close 3
#define SYS_dup2 33
#define SYS_pause 34
#define SYS_exit_group 231
#define SYS_keyctl 250

#define KEYCTL_JOIN_SESSION_KEYRING 1
#define KEYCTL_DESCRIBE 6

#define KEY_ERR_ARG 64

static void sys_exit_group(long rc) __attribute__((noreturn));

static long syscall6(long n, long a1, long a2, long a3, long a4, long a5, long a6)
{
	long r;
	register long r10 __asm__("r10") = a4;
	register long r8 __asm__("r8") = a5;
	register long r9 __asm__("r9") = a6;
	__asm__ volatile ("syscall"
			  : "=a"(r)
			  : "a"(n), "D"(a1), "S"(a2), "d"(a3),
			    "r"(r10), "r"(r8), "r"(r9)
			  : "rcx", "r11", "memory");
	return r;
}

static long sys_open(const char *p, int fl) { return syscall6(SYS_open, (long)p, fl, 0, 0, 0, 0); }
static long sys_read(int fd, void *b, unsigned long n) { return syscall6(SYS_read, fd, (long)b, (long)n, 0, 0, 0); }
static long sys_write(int fd, const void *b, unsigned long n) { return syscall6(SYS_write, fd, (long)b, (long)n, 0, 0, 0); }
static long sys_close(int fd) { return syscall6(SYS_close, fd, 0, 0, 0, 0, 0); }
static long sys_keyctl(long op, long a2, long a3, long a4)
{
	return syscall6(SYS_keyctl, op, a2, a3, a4, 0, 0);
}
static void sys_pause_forever(void)
{
	for (;;)
		syscall6(SYS_pause, 0, 0, 0, 0, 0, 0);
}
static void sys_exit_group(long rc)
{
	syscall6(SYS_exit_group, rc, 0, 0, 0, 0, 0);
	for (;;)
		;
}

/* ---------------- mini libc ---------------- */

static int strcmp_v(const char *a, const char *b)
{
	while (*a && *a == *b) {
		a++;
		b++;
	}
	return (unsigned char)*a - (unsigned char)*b;
}
#define strcmp strcmp_v

static size_t strlen_v(const char *s)
{
	size_t n = 0;
	while (*s++)
		n++;
	return n;
}
#define strlen strlen_v

static unsigned long parse_ulong(const char *s)
{
	unsigned long v = 0;
	while (*s >= '0' && *s <= '9')
		v = v * 10 + (unsigned long)(*s++ - '0');
	return v;
}

static void out(const char *s)
{
	sys_write(1, s, strlen(s));
}
static void out_i64(const char *pre, long v)
{
	char buf[24];
	unsigned long mag = (v < 0) ? (unsigned long)(-v) : (unsigned long)v;
	int n = 0;
	if (!mag)
		buf[n++] = '0';
	while (mag) {
		buf[n++] = "0123456789"[mag % 10];
		mag /= 10;
	}
	out(pre);
	if (v < 0)
		out("-");
	while (n--)
		sys_write(1, buf + n, 1);
}
static void outln(const char *s)
{
	out(s);
	out("\n");
}

/* one attr/attr file render: the value without the trailing newline */
static long print_attr(const char *path)
{
	long fd = sys_open(path, O_RDONLY);
	if (fd < 0)
		return fd;
	char buf[512];
	long n = sys_read((int)fd, buf, sizeof buf - 1);
	sys_close(fd);
	if (n < 0)
		return n;
	while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == 0))
		n--;
	buf[n < 0 ? 0 : n] = 0;
	outln((n == 0) ? "(empty)" : buf);
	return 0;
}

static long set_keycreate(const char *ctx)
{
	long kfd = sys_open("/proc/self/attr/keycreate", O_RDWR);
	if (kfd < 0)
		return -kfd;
	long wr = sys_write((int)kfd, ctx, strlen(ctx));
	long errc = 0;
	if (wr < 0)
		errc = -wr;
	sys_close(kfd);
	return errc;
}

int probe_main(int argc, char **argv) __attribute__((noreturn));
int probe_main(int argc, char **argv)
{
	if (argc < 2) {
		out("usage: keyprobe [selfctx|keyself|setctx <ctx>|ring <ctx> <name>|desc <serial>]");
		sys_exit_group(KEY_ERR_ARG);
	}
	if (strcmp(argv[1], "selfctx") == 0) {
		long rc = print_attr("/proc/self/attr/current");
		sys_exit_group(rc < 0 ? (long)(unsigned)(-rc) : 0);
	}
	if (strcmp(argv[1], "keyself") == 0) {
		long rc = print_attr("/proc/self/attr/keycreate");
		sys_exit_group(rc < 0 ? (long)(unsigned)(-rc) : 0);
	}
	if (strcmp(argv[1], "setctx") == 0) {
		if (argc < 3) {
			out("setctx needs <ctx>");
			sys_exit_group(KEY_ERR_ARG);
		}
		long err = set_keycreate(argv[2]);
		sys_exit_group(err);
	}
	if (strcmp(argv[1], "ring") == 0) {
		if (argc < 4) {
			out("ring needs <ctx> <name> [serialfile]");
			sys_exit_group(KEY_ERR_ARG);
		}
		/* set the keycreate attribute first: every key this
		 * process CREATES from now on carries the composed
		 * workload context (the attr write is O_RDWR, the
		 * libselinux shape; attr files reject O_TRUNC); the "-"
		 * ctx skips the write (the root visibility canary) */
		if (strcmp(argv[2], "-") != 0) {
			long err = set_keycreate(argv[2]);
			if (err)
				sys_exit_group(err);
		}
		long serial = sys_keyctl(KEYCTL_JOIN_SESSION_KEYRING, (long)argv[3], 0, 0);
		if (serial < 0)
			sys_exit_group(-serial);
		/* the joined serial travels in the probe-labeled serial
		 * file when the round grants that face; fd1 stays the
		 * devnull fallback */
		out("serial=");
		out_i64("", serial);
		out("\n");
		if (argc >= 5) {
			/* the serial file is PRE-CREATED and probe-labeled
			 * by the root harness: O_WRONLY only (no create,
			 * no truncate faces are granted on this domain) */
			long sfd = sys_open(argv[4], O_WRONLY);
			if (sfd >= 0) {
				out_i64("", serial);
				out("\n");
				sys_close(sfd);
			}
		}
		/* the ring stays referenced by this process's session —
		 * hang so the /proc/keys handoff can address it */
		sys_pause_forever();
	}
	if (strcmp(argv[1], "desc") == 0) {
		if (argc < 3) {
			out("desc needs <serial>");
			sys_exit_group(KEY_ERR_ARG);
		}
		char buf[512];
		long rc = sys_keyctl(KEYCTL_DESCRIBE, (long)parse_ulong(argv[2]),
				     (long)buf, (long)sizeof buf);
		if (rc < 0)
			sys_exit_group(-rc);
		/* success: the description lives in buf; the root
		 * harness corroborates the same object from /proc/keys,
		 * so no fd output is needed (devnull-redirected stages
		 * avoid any file-write face on the probe type) */
		buf[sizeof buf - 1] = 0;
		outln("describe-ok");
		sys_exit_group((rc > 1023) ? 1023 : rc);
	}
	out("unknown stage\n");
	sys_exit_group(KEY_ERR_ARG);
}

void _start(void) __attribute__((noreturn));
void _start(void)
{
	__asm__ volatile ("mov (%rsp), %rdi\n"
			  "lea 8(%rsp), %rsi\n"
			  "call probe_main\n"
			  "mov $60, %eax\n"
			  "syscall\n"
			  "mov $60, %eax\n"
			  "syscall\n");
}
