// ps3netsrv virtual ISO builder: VIsoFile::open/read (src/VIsoFile.cpp) on a game folder, the
// code behind /***PS3***/ and /***DVD***/ paths and makeiso. The fuzz input describes the folder
// tree the server turns into an ISO9660 + Joliet image (names, nesting, file sizes incl. >4 GiB
// multi-extent files); the image is then built and read across its filesystem and file regions,
// in PS3 mode and DVD mode. PS3_GAME/PARAM.SFO is a fixed valid file here: its parser is reached
// from fuzz_netiso (CREATE/WRITE a PARAM.SFO, then OPEN /***PS3***/<dir>).
//
// Input: a sequence of records, op = byte & 3:
//   0 mkdir <name> and enter it   1 file <name> <u16 size>   2 leave the current dir
//   3 sparse file <name> <u8 GiB> (size = GiB * 1 GiB + 2048, multi-extent past 4 GiB)
// <name> = 1 length byte (1..64) + bytes; '/' and NUL become '_', "." and ".." become "_".
#include "netsrv_common.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
	netsrv_init();
	return 0;
}

static void read_all(AbstractFile *v)
{
	static uint8_t buf[65536];
	file_stat_t st;
	if (v->fstat(&st) != 0) return;
	int64_t sz = st.file_size;
	for (int64_t o = 0; o < sz && o < (1 << 20); o += sizeof(buf))
		if (v->read(buf, sizeof(buf)) <= 0) break;
	if (sz > 4096 && v->seek(sz - 4096, SEEK_SET) >= 0) v->read(buf, 8192);
}

static bool take_name(const uint8_t *&p, const uint8_t *end, char *out)
{
	if (p >= end) return false;
	size_t n = (*p++ % 64) + 1;
	if ((size_t)(end - p) < n) return false;
	for (size_t i = 0; i < n; i++) out[i] = (p[i] == '/' || p[i] == 0) ? '_' : (char)p[i];
	out[n] = 0;
	p += n;
	if (!strcmp(out, ".") || !strcmp(out, "..")) strcpy(out, "_");
	return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	netsrv_reset_root();
	static uint8_t blob[65536];
	for (size_t i = 0; i < sizeof(blob); i++) blob[i] = (uint8_t)i;
	netsrv_mkdirs("root/GAME/PS3_GAME/USRDIR");
	uint8_t sfo[0x100];
	netsrv_write_file("root/GAME/PS3_GAME/PARAM.SFO", sfo, netsrv_make_sfo(sfo));
	netsrv_write_file("root/GAME/PS3_GAME/USRDIR/EBOOT.BIN", blob, 5000);

	// Build the fuzz-described tree under root/GAME.
	char cur[PATH_MAX];
	snprintf(cur, sizeof(cur), "%s/GAME", g_root);
	size_t depth = 0;
	const uint8_t *p = data, *end = data + size;
	for (int rec = 0; rec < 64 && p < end; rec++)
	{
		uint8_t op = *p++ & 3;
		char name[66], path[PATH_MAX];
		if (op == 2)
		{
			if (depth) { *strrchr(cur, '/') = 0; depth--; }
			continue;
		}
		if (!take_name(p, end, name)) break;
		if (snprintf(path, sizeof(path), "%s/%s", cur, name) >= (int)sizeof(path) - 70) break;
		if (op == 0)
		{
			if (::mkdir(path, 0755) != 0 && errno != EEXIST) break;
			struct stat sb;
			if (stat(path, &sb) != 0 || !S_ISDIR(sb.st_mode)) continue;
			strcpy(cur, path);
			depth++;
			continue;
		}
		int fd = ::open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
		if (fd < 0) continue;
		if (op == 1)
		{
			if (end - p < 2) { ::close(fd); break; }
			size_t n = (size_t)p[0] << 8 | p[1];
			p += 2;
			if (::write(fd, blob, n) < 0) { /* ignore */ }
		}
		else
		{
			if (p >= end) { ::close(fd); break; }
			off_t gib = *p++ % 9;
			if (ftruncate(fd, gib * (off_t)1073741824 + 2048) != 0) { /* ignore */ }
		}
		::close(fd);
	}

	char path[PATH_MAX];
	snprintf(path, sizeof(path), "%s/GAME", root_directory);
	for (int ps3 = 1; ps3 >= 0; ps3--)
	{
		VIsoFile *v = new VIsoFile(ps3 != 0);
		if (v->open(path, O_RDONLY) == 0)
		{
			read_all(v);
			v->close();
		}
		delete v;
	}
	return 0;
}
