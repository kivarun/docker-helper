/*
 * mnb43-keyprobe.c — R7-F12-P6 controlled keyctl probe (freestanding,
 * static, no libc; the mnb42 stage protocol plus the SETPERM and the
 * description-mask readback stages the session keyring initialization
 * closure needs).
 *
 * Trusted diagnostic instrumentation for the disposable enforcing VM
 * (run by/rooted from the guest diagnostic shell, spawned under a
 * runcon-composed docker_helper_buildkitd_t:s0:cX context through the
 * product's buildkitd_exec_t entrypoint shape). It is NOT a production
 * component and never runs outside the round.
 *
 * Stages (the P13/P5 stage protocol; the exit code is the raw errno on
 * every kernel refusal):
 *   selfctx                    print /proc/self/attr/current, exit 0
 *   keyself                    print /proc/self/attr/keycreate, exit 0
 *   setctx <ctx>               write the context to the keycreate
 *                              attribute, exit 0 / raw errno
 *   ring <ctx> <name> [file]   set the keycreate context (when <ctx>
 *                              is not "-"), join a named session
 *                              keyring (created with THAT context),
 *                              print serial=<n> on fd1, copy it into
 *                              the pre-created probe-labeled file when
 *                              given, then HANG so the ring stays
 *                              referenced
 *   desc <serial>              keyctl(KEYCTL_DESCRIBE); exit = the
 *                              description length on success (the
 *                              bounded positive), exit = raw errno on
 *                              refusal
 *   setp <serial> <maskhex>    keyctl(KEYCTL_SETPERM, serial, mask);
 *                              exit 0 on success, exit = raw errno on
 *                              refusal — the controlled differential
 *                              for the SETPERM permission boundary
 *   setp <serial> <maskhex>    keyctl(KEYCTL_SETPERM, serial, mask);
 *                              exit 0 on success, exit = raw errno on
 *                              refusal — the controlled differential
 *                              for the SETPERM permission boundary
 *   maskget <serial> [file]    keyctl(KEYCTL_DESCRIBE); parse the
 *                              description's permission-mask field
 *                              (the 4th ';'-field) and print
 *                              mask=<hex> on fd1 (and into the
 *                              pre-created probe-labeled file when
 *                              given); exit = the length on success,
 *                              exit = raw errno on refusal — this is
 *                              the kernel-side readback of the
 *                              RESULTING keyring permission mask
 *                              after a successful setperm
 *   init <ctx> <name> [file]   THE CONTROLLED INITIALIZATION LEG: the
 *                              exact runtime op sequence within ONE
 *                              possessing process (set the keycreate
 *                              context, join the named session
 *                              keyring, DESCRIBE, SETPERM with the
 *                              pinned runtime contract value
 *                              (created|0x80000 — runc v1.4.3
 *                              standard_init getSessionRingParams:
 *                              keepperms=0xffffffff, newperms=0x80000
 *                              on the measured non-userns branch),
 *                              and read the resulting mask back).
 *                              Each row prints on fd1:
 *                              serial=<n> created=<hex> setp=0 /
 *                              setp-errno=<n> mask=<hex>; the exit
 *                              code is the FIRST kernel refusal's raw
 *                              errno, 0 on completion. This is the
 *                              controlled A/B for the SETPERM necessity
 *                              and the kernel-side attestation of the
 *                              resulting permission mask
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
#define SYS_pause 34
#define SYS_exit_group 231
#define SYS_keyctl 250

#define KEYCTL_JOIN_SESSION_KEYRING 1
#define KEYCTL_SETPERM 5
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

static unsigned long parse_hex(const char *s)
{
	unsigned long v = 0;
	for (;;) {
		char c = *s;
		int d;
		if (c >= '0' && c <= '9')
			d = c - '0';
		else if (c >= 'a' && c <= 'f')
			d = c - 'a' + 10;
		else if (c >= 'A' && c <= 'F')
			d = c - 'A' + 10;
		else
			break;
		v = (v << 4) | (unsigned long)d;
		s++;
	}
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
static void out_hex(const char *pre, unsigned long v)
{
	char buf[20];
	int n = 0;
	if (!v)
		buf[n++] = '0';
	while (v) {
		buf[n++] = "0123456789abcdef"[v & 0xf];
		v >>= 4;
	}
	out(pre);
	while (n--)
		sys_write(1, buf + n, 1);
}
static void outln(const char *s)
{
	out(s);
	out("\n");
}

/* one attr file render: the value without the trailing newline */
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

/* the description's permission-mask field: the 4th ';'-separated field
 * (uid;gid;perm;type;description) rendered in lowercase hex without
 * the leading zeros — copy it verbatim into out and return 0, or a
 * negative errno-ish offset when absent */
static long emit_mask_field(const char *desc, long len, char *dst, unsigned long dstn)
{
	long i = 0;
	int field = 0;
	/* the kernel describe format is type;uid;gid;perm;description
	 * (the P5 strace render `keyring;0;0;3f130000;_ses.…` and the
	 * P4-source parse both index the permission mask at res[3]):
	 * walk past the THREE leading field separators */
	while (i < len && field < 3) {
		if (desc[i] == ';')
			field++;
		i++;
	}
	if (field < 3)
		return -1;
	long j = i;
	while (j < len && desc[j] != ';')
		j++;
	if (j <= i)
		return -1;
	unsigned long n = (unsigned long)(j - i);
	if (n >= dstn)
		n = dstn - 1;
	for (unsigned long k = 0; k < n; k++)
		dst[k] = desc[i + (long)k];
	dst[n] = 0;
	return 0;
}

int probe_main(int argc, char **argv) __attribute__((noreturn));
int probe_main(int argc, char **argv)
{
	if (argc < 2) {
		out("usage: keyprobe [selfctx|keyself|setctx <ctx>|ring <ctx> <name> [file]|desc <serial>|setp <serial> <maskhex>|maskget <serial> [file]]");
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
		sys_exit_group(set_keycreate(argv[2]));
	}
	if (strcmp(argv[1], "ring") == 0) {
		if (argc < 4) {
			out("ring needs <ctx> <name> [file]");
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
		out("serial=");
		out_i64("", serial);
		out("\n");
		if (argc >= 5) {
			long sfd = sys_open(argv[4], O_WRONLY);
			if (sfd >= 0) {
				out_i64("", serial);
				out("\n");
				sys_close(sfd);
			}
		}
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
		buf[sizeof buf - 1] = 0;
		outln("describe-ok");
		sys_exit_group((rc > 1023) ? 1023 : rc);
	}
	if (strcmp(argv[1], "setp") == 0) {
		if (argc < 4) {
			out("setp needs <serial> <maskhex>");
			sys_exit_group(KEY_ERR_ARG);
		}
		long rc = sys_keyctl(KEYCTL_SETPERM, (long)parse_ulong(argv[2]),
				     (long)parse_hex(argv[3]), 0);
		if (rc < 0)
			sys_exit_group(-rc);
		/* the ring's resulting permission mask is the requested
		 * mask; the readback stage corroborates it from the
		 * kernel */
		sys_exit_group(0);
	}
	if (strcmp(argv[1], "maskget") == 0) {
		if (argc < 3) {
			out("maskget needs <serial> [file]");
			sys_exit_group(KEY_ERR_ARG);
		}
		char buf[512];
		char mask[64];
		long rc = sys_keyctl(KEYCTL_DESCRIBE, (long)parse_ulong(argv[2]),
				     (long)buf, (long)sizeof buf);
		if (rc < 0)
			sys_exit_group(-rc);
		if (emit_mask_field(buf, rc, mask, sizeof mask) < 0)
			sys_exit_group(KEY_ERR_ARG);
		out("mask=");
		outln(mask);
		if (argc >= 4) {
			/* the readback channel: the file is PRE-CREATED
			 * and probe-labeled by the root harness; open
			 * O_WRONLY only (no create/truncate faces are
			 * granted on this domain) */
			long sfd = sys_open(argv[3], O_WRONLY);
			if (sfd >= 0) {
				sys_write((int)sfd, "mask=", 5);
				sys_write((int)sfd, mask, strlen(mask));
				sys_write((int)sfd, "\n", 1);
				sys_close(sfd);
			}
		}
		sys_exit_group((rc > 1023) ? 1023 : rc);
	}
	if (strcmp(argv[1], "init") == 0) {
		if (argc < 4) {
			out("init needs <ctx> <name> [file]");
			sys_exit_group(KEY_ERR_ARG);
		}
		long err = set_keycreate(argv[2]);
		if (err) {
			out_i64("setctx-errno=", err);
			out("\n");
			sys_exit_group(err);
		}
		long serial = sys_keyctl(KEYCTL_JOIN_SESSION_KEYRING, (long)argv[3], 0, 0);
		if (serial < 0) {
			out_i64("join-errno=", -serial);
			out("\n");
			sys_exit_group(-serial);
		}
		out_i64("serial=", serial);
		out("\n");
		char buf[512];
		char mask[64];
		long rc = sys_keyctl(KEYCTL_DESCRIBE, serial, (long)buf, (long)sizeof buf);
		if (rc < 0) {
			out_i64("describe-errno=", -rc);
			out("\n");
			sys_exit_group(-rc);
		}
		if (emit_mask_field(buf, rc, mask, sizeof mask) < 0)
			sys_exit_group(KEY_ERR_ARG);
		out("created=");
		outln(mask);
		/* the pinned runtime's contract: perm=(created&0xffffffff)
		 * | 0x80000 (the measured non-userns branch; the setperm
		 * then writes exactly this value) */
		unsigned long final = parse_hex(mask) | 0x80000UL;
		long sp = sys_keyctl(KEYCTL_SETPERM, serial, (long)final, 0);
		if (sp < 0) {
			out_i64("setp-errno=", -sp);
			out("\n");
			sys_exit_group(-sp);
		}
		outln("setp=0");
		long rc2 = sys_keyctl(KEYCTL_DESCRIBE, serial, (long)buf, (long)sizeof buf);
		if (rc2 < 0) {
			out_i64("describe2-errno=", -rc2);
			out("\n");
			sys_exit_group(-rc2);
		}
		if (emit_mask_field(buf, rc2, mask, sizeof mask) < 0)
			sys_exit_group(KEY_ERR_ARG);
		out("mask=");
		outln(mask);
		if (argc >= 5) {
			/* the readback channel: the file is PRE-CREATED
			 * and probe-labeled by the root harness; open
			 * O_WRONLY only (no create/truncate faces are
			 * granted on this domain) */
			long sfd = sys_open(argv[4], O_WRONLY);
			if (sfd >= 0) {
				sys_write((int)sfd, "mask=", 5);
				sys_write((int)sfd, mask, strlen(mask));
				sys_write((int)sfd, "\n", 1);
				sys_close(sfd);
			}
		}
		sys_exit_group(0);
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
