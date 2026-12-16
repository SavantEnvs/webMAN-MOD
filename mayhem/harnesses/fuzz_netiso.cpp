// ps3netsrv netiso protocol: the fuzz input is the byte stream a PS3 client sends over the TCP
// connection (16-byte netiso_cmd headers, each followed by its payload). client_thread() runs
// every command handler (open/read/read_cd_2048/write/create/delete/mkdir/rmdir/open_dir/
// read_dir/read_dir_entry v1+v2/stat/get_dir_size) against a fresh scratch root per input.
#include "netsrv_common.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
	netsrv_init();
	return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	// Write commands mutate the served tree, so every input starts from the same fixtures.
	netsrv_reset_root();
	netsrv_make_fixtures();
	netsrv_run_session(data, size);
	return 0;
}
