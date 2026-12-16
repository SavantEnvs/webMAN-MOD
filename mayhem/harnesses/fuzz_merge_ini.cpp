// ps3netsrv merge-dir link file: <DIR>.INI in the served root lists extra directories merged into
// /<DIR> (translate_path and READ_DIR, MERGE_DIRS in main.cpp). The fuzz input is the content of
// PS3ISO.INI; a fixed, read-only client session then resolves files through it and lists the
// merged directory.
#include "netsrv_common.h"

static uint8_t g_script[4096];
static size_t g_script_len;

static void add_cmd(uint16_t opcode, const char *path)
{
	uint8_t *c = g_script + g_script_len;
	memset(c, 0, 16);
	c[0] = opcode >> 8; c[1] = opcode & 0xff;
	size_t n = path ? strlen(path) : 0;
	c[2] = n >> 8; c[3] = n & 0xff;
	g_script_len += 16;
	if (n) { memcpy(g_script + g_script_len, path, n); g_script_len += n; }
}

static void add_read(uint32_t bytes, uint64_t off)
{
	uint8_t *c = g_script + g_script_len;
	memset(c, 0, 16);
	c[0] = NETISO_CMD_READ_FILE >> 8; c[1] = NETISO_CMD_READ_FILE & 0xff;
	for (int i = 0; i < 4; i++) c[4 + i] = bytes >> (24 - 8 * i);
	for (int i = 0; i < 8; i++) c[8 + i] = off >> (56 - 8 * i);
	g_script_len += 16;
}

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
	netsrv_init();
	add_cmd(NETISO_CMD_STAT_FILE, "/PS3ISO/merged.iso");
	add_cmd(NETISO_CMD_OPEN_FILE, "/PS3ISO/merged.iso");
	add_read(64, 0);
	add_cmd(NETISO_CMD_STAT_FILE, "/PS3ISO/sub/deep.iso");
	add_cmd(NETISO_CMD_GET_DIR_SIZE, "/PS3ISO");
	add_cmd(NETISO_CMD_OPEN_DIR, "/PS3ISO");
	add_cmd(NETISO_CMD_READ_DIR, NULL);
	add_cmd(NETISO_CMD_OPEN_DIR, "/PS3ISO/sub");
	add_cmd(NETISO_CMD_READ_DIR_ENTRY_V2, NULL);
	add_cmd(NETISO_CMD_READ_DIR_ENTRY, NULL);
	return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	netsrv_reset_root();
	netsrv_make_fixtures();
	// Directories an INI line can name. The scratch base path contains the pid, so the session runs
	// with the base as cwd and seeds name them relatively ("extra", "root/PS3ISO/../../extra");
	// absolute lines work too and the fixed script only stats, lists and reads through them.
	netsrv_mkdirs("extra/sub");
	netsrv_write_file("extra/merged.iso", "MERGED-ISO-CONTENT", 18);
	netsrv_write_file("extra/sub/deep.iso", "DEEP", 4);
	netsrv_write_file("root/PS3ISO.INI", data, size);
	int cwd = ::open(".", O_RDONLY | O_DIRECTORY);
	if (cwd < 0 || chdir(g_base) != 0) abort();
	netsrv_run_session(g_script, g_script_len);
	if (fchdir(cwd) != 0) abort();
	::close(cwd);
	return 0;
}
