// ps3netsrv ISO reader: File::open + File::read (src/File.cpp) on a .iso under a PS3ISO folder,
// the code OPEN_FILE and makeiso use. Reaches the sector 0/1 region table parse, the 3k3y
// watermark at 0xF70 and its D1 key, redump .dkey/.key lookup and per-region AES-CBC decrypt.
//
// Input layout: byte 0 picks the companion key file (0 none, 1 = 16 raw bytes as x.dkey,
// 2 = 32 hex chars as x.key, 3 = 32 chars as ../REDKEY/x.dkey); the key takes the next 16 or 32
// bytes; the rest is the ISO image.
#include "netsrv_common.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
	netsrv_init();
	return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 1) return -1;
	netsrv_reset_root();
	netsrv_mkdirs("root/PS3ISO");
	netsrv_mkdirs("root/REDKEY");
	uint8_t mode = data[0] & 3;
	data++; size--;
	size_t klen = mode == 0 ? 0 : mode == 1 ? 16 : 32;
	if (size < klen) return -1;
	if (mode == 1) netsrv_write_file("root/PS3ISO/x.dkey", data, 16);
	else if (mode == 2) netsrv_write_file("root/PS3ISO/x.key", data, 32);
	else if (mode == 3) netsrv_write_file("root/REDKEY/x.dkey", data, 32);
	data += klen; size -= klen;
	netsrv_write_file("root/PS3ISO/x.iso", data, size);

	char path[PATH_MAX];
	snprintf(path, sizeof(path), "%s/PS3ISO/x.iso", root_directory);
	static uint8_t buf[3 * 2048 + 17];
	File *f = new File();
	if (f->open(path, O_RDONLY) == 0)
	{
		file_stat_t st;
		if (f->fstat(&st) == 0)
		{
			int64_t sz = st.file_size;
			const int64_t offs[] = { 0, 0x800, 0x7ff, 0xF70, sz / 2, sz - 2048, sz - 1 };
			for (int64_t o : offs)
			{
				if (o < 0) continue;
				if (f->seek(o, SEEK_SET) < 0) continue;
				f->read(buf, sizeof(buf));
			}
		}
		f->close();
	}
	delete f;
	return 0;
}
