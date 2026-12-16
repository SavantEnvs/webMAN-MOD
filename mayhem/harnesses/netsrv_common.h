// Shared scaffolding for the ps3netsrv harnesses.
//
// ps3netsrv keeps its protocol handlers `static` in src/main.cpp and its state in file-static
// globals (root_directory, root_len, make_iso), which File.cpp/VIsoFile.cpp also read. So each
// harness pulls main.cpp into its own translation unit (main renamed via -Dmain=ps3netsrv_main)
// and drives the server the way main() does: set the shared root, then run client_thread().
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <ftw.h>

// Path guard for the protocol harness. The server only confines request paths with a "/.."
// substring check, and a merge-dir <DIR>.INI the client can CREATE redirects lookups to any
// directory. A fuzzer must never delete or create files outside its scratch root, so the
// mutating libc calls main.cpp makes are routed through these wrappers (environment mock, not a
// change to server logic): outside the scratch root they fail with EACCES, as a read-only
// filesystem would.
static char g_scratch_real[PATH_MAX];

static int netsrv_inside_scratch(const char *path)
{
	if (!g_scratch_real[0] || !path) return 0;
	char buf[PATH_MAX], real[PATH_MAX];
	snprintf(buf, sizeof(buf), "%s", path);
	size_t n = strlen(buf);
	while (n > 1 && buf[n - 1] == '/') buf[--n] = 0;
	char *slash = strrchr(buf, '/');
	const char *base = slash ? slash + 1 : buf;
	if (!strcmp(base, "..") || !strcmp(base, ".")) return 0;
	if (slash == buf) strcpy(buf, "/");
	else if (slash) *slash = 0;
	else strcpy(buf, ".");
	if (!realpath(buf, real)) return 0;
	size_t rl = strlen(g_scratch_real);
	return !strncmp(real, g_scratch_real, rl) && (real[rl] == '/' || real[rl] == 0);
}

static int netsrv_guard_unlink(const char *p) { if (!netsrv_inside_scratch(p)) { errno = EACCES; return -1; } return unlink(p); }
static int netsrv_guard_rmdir(const char *p)  { if (!netsrv_inside_scratch(p)) { errno = EACCES; return -1; } return rmdir(p); }
static int netsrv_guard_mkdir(const char *p, mode_t m) { if (!netsrv_inside_scratch(p)) { errno = EACCES; return -1; } return mkdir(p, m); }

#define unlink netsrv_guard_unlink
#define rmdir netsrv_guard_rmdir
#define mkdir netsrv_guard_mkdir
#include "../../_Projects_/ps3netsrv/src/main.cpp"
#undef unlink
#undef rmdir
#undef mkdir

// open_file() lives in compat.c, which build.sh compiles with -Dopen_file=ps3netsrv_real_open_file,
// so File/VIsoFile/main.cpp all reach the real one through this guard.
extern "C" file_t ps3netsrv_real_open_file(const char *path, int oflag);
extern "C" file_t open_file(const char *path, int oflag)
{
	if ((oflag & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND)) && !netsrv_inside_scratch(path))
	{
		errno = EACCES;
		return INVALID_FD;
	}
	return ps3netsrv_real_open_file(path, oflag);
}

// ---- scratch tree --------------------------------------------------------------------------

static char g_base[PATH_MAX];   // $TMPDIR/ps3netsrv-fuzz-<pid>   (wiped per input)
static char g_root[PATH_MAX];   // g_base/root                    (the served root)

static int netsrv_rm_cb(const char *p, const struct stat *, int, struct FTW *)
{
	remove(p);
	return 0;
}

static void netsrv_wipe(void)
{
	nftw(g_base, netsrv_rm_cb, 16, FTW_DEPTH | FTW_PHYS);
}

static void netsrv_write_file(const char *rel, const void *data, size_t len)
{
	char p[PATH_MAX];
	snprintf(p, sizeof(p), "%s/%s", g_base, rel);
	int fd = ::open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) { perror(p); abort(); }
	const uint8_t *d = (const uint8_t *)data;
	while (len) { ssize_t w = ::write(fd, d, len); if (w <= 0) { perror("write"); abort(); } d += w; len -= w; }
	::close(fd);
}

static void netsrv_mkdirs(const char *rel)
{
	char p[PATH_MAX];
	snprintf(p, sizeof(p), "%s/%s", g_base, rel);
	for (char *s = p + strlen(g_base) + 1; *s; s++)
		if (*s == '/') { *s = 0; ::mkdir(p, 0755); *s = '/'; }
	::mkdir(p, 0755);
}

// A minimal valid PARAM.SFO with TITLE_ID and TITLE.
static size_t netsrv_make_sfo(uint8_t *out)
{
	static const char keys[] = "TITLE\0TITLE_ID\0";   // 15 bytes incl. both NULs
	const uint32_t nent = 2, key_start = 0x14 + 16 * nent, keylen = 16;
	const uint32_t data_start = key_start + keylen;
	memset(out, 0, 0x100);
	memcpy(out, "\0PSF", 4);
	out[4] = 1; out[5] = 1;
	out[8] = key_start; out[12] = data_start;
	out[16] = nent;
	// entry 0: TITLE, utf8, len 10, max 16, data off 0
	uint8_t *e = out + 0x14;
	e[0] = 0; e[2] = 0x04; e[3] = 0x02; e[4] = 10; e[8] = 16; e[12] = 0;
	// entry 1: TITLE_ID, len 10, max 16, data off 16
	e += 16;
	e[0] = 6; e[2] = 0x04; e[3] = 0x02; e[4] = 10; e[8] = 16; e[12] = 16;
	memcpy(out + key_start, keys, sizeof(keys));
	memcpy(out + data_start, "FUZZ GAME", 10);
	memcpy(out + data_start + 16, "BLES00000", 10);
	return data_start + 32;
}

// Fixed fixtures every protocol input sees: a plain PS3 ISO, a 2352-byte-sector PSX image, a
// game folder (for /***PS3***/ virtual ISOs) and a DVD folder (for /***DVD***/).
static void netsrv_make_fixtures(void)
{
	static uint8_t buf[2352 * 8];
	netsrv_mkdirs("root/PS3ISO");
	netsrv_mkdirs("root/PSXISO");
	netsrv_mkdirs("root/GAMES/GAME1/PS3_GAME/USRDIR");
	netsrv_mkdirs("root/DVDISO/MOVIE/VIDEO_TS");
	for (size_t i = 0; i < sizeof(buf); i++) buf[i] = (uint8_t)(i * 7 + (i >> 11));
	netsrv_write_file("root/PS3ISO/game.iso", buf, 2048 * 8);
	netsrv_write_file("root/PSXISO/game.bin", buf, 2352 * 8);
	uint8_t sfo[0x100];
	size_t n = netsrv_make_sfo(sfo);
	netsrv_write_file("root/GAMES/GAME1/PS3_GAME/PARAM.SFO", sfo, n);
	netsrv_write_file("root/GAMES/GAME1/PS3_GAME/USRDIR/EBOOT.BIN", buf, 3000);
	netsrv_write_file("root/DVDISO/MOVIE/VIDEO_TS/VIDEO_TS.IFO", buf, 4096);
	netsrv_write_file("root/readme.txt", "hello ps3netsrv\n", 16);
}

// Make a fresh, empty g_base and point the server's root at g_root.
static void netsrv_reset_root(void)
{
	netsrv_wipe();
	::mkdir(g_base, 0700);
	::mkdir(g_root, 0700);
	if (!realpath(g_base, g_scratch_real)) { perror("realpath"); abort(); }
	snprintf(root_directory, sizeof(root_directory), "%s", g_root);
	root_len = normalize_path(root_directory, true);
	make_iso = VISO_NONE;
}

static void netsrv_init(void)
{
	signal(SIGPIPE, SIG_IGN);
	// The server logs every request with printf; keep the fuzzer's output readable.
	if (!getenv("NETSRV_FUZZ_VERBOSE")) { int fd = ::open("/dev/null", O_WRONLY); if (fd >= 0) { dup2(fd, 1); ::close(fd); } }
	const char *tmp = getenv("TMPDIR");
	if (!tmp || !*tmp) tmp = "/tmp";
	snprintf(g_base, sizeof(g_base), "%s/ps3netsrv-fuzz-%d", tmp, (int)getpid());
	snprintf(g_root, sizeof(g_root), "%s/root", g_base);
	atexit(netsrv_wipe);
}

// ---- driving client_thread over a socketpair -----------------------------------------------

struct netsrv_peer { int fd; const uint8_t *data; size_t len; };

// Client side: send the request stream, half-close, and drain every reply until the server
// closes its end, so the server never blocks on a full socket buffer.
static void *netsrv_peer_thread(void *arg)
{
	netsrv_peer *pr = (netsrv_peer *)arg;
	static thread_local uint8_t sink[65536];
	size_t off = 0;
	int wr_open = 1;
	fcntl(pr->fd, F_SETFL, fcntl(pr->fd, F_GETFL) | O_NONBLOCK);
	if (pr->len == 0) { shutdown(pr->fd, SHUT_WR); wr_open = 0; }
	for (;;)
	{
		struct pollfd p = { pr->fd, (short)(POLLIN | (wr_open ? POLLOUT : 0)), 0 };
		if (poll(&p, 1, -1) < 0) { if (errno == EINTR) continue; break; }
		if (p.revents & (POLLIN | POLLHUP | POLLERR))
		{
			ssize_t r = recv(pr->fd, sink, sizeof(sink), 0);
			if (r == 0) break;
			if (r < 0 && errno != EAGAIN && errno != EINTR) break;
		}
		if (wr_open && (p.revents & POLLOUT))
		{
			ssize_t w = send(pr->fd, pr->data + off, pr->len - off, MSG_NOSIGNAL);
			if (w > 0) off += w;
			else if (w < 0 && errno != EAGAIN && errno != EINTR) { wr_open = 0; }
			if (off >= pr->len) { shutdown(pr->fd, SHUT_WR); wr_open = 0; }
		}
	}
	return NULL;
}

// Run one client session: `data` is exactly what a PS3 would send on the TCP connection.
static void netsrv_run_session(const uint8_t *data, size_t len)
{
	int sv[2];
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) { perror("socketpair"); abort(); }
	netsrv_peer pr = { sv[0], data, len };
	pthread_t th;
	if (pthread_create(&th, NULL, netsrv_peer_thread, &pr) != 0) { perror("pthread_create"); abort(); }
	static client_t client;
	if (initialize_client(&client) != SUCCEEDED) abort();
	client.s = sv[1];
	client_thread(&client);   // finalize_client() closes sv[1] and frees the client's buffers
	pthread_join(th, NULL);
	::close(sv[0]);
}
