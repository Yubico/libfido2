/*
 * Copyright (c) 2019-2024 Yubico AB. All rights reserved.
 * Use of this source code is governed by a BSD-style
 * license that can be found in the LICENSE file.
 * SPDX-License-Identifier: BSD-2-Clause
 */

#undef NDEBUG

#include <assert.h>
#include <string.h>
#include <time.h>

#define _FIDO_INTERNAL

#include <fido.h>

#include "../fuzz/wiredata_fido2.h"
#include "extern.h"

#define REGRESS_WIREDATA_EMPTY_INFO		\
	0x00, 0x22, 0x00, 0x02, 0x90, 0x00, 0x28, 0x00,	\
	0xa5, 0x01, 0x82, 0x60, 0x68, 0x46, 0x49, 0x44,	\
	0x4f, 0x5f, 0x32, 0x5f, 0x31, 0x02, 0x80, 0x03,	\
	0x50, 0xf8, 0xa0, 0x11, 0xf3, 0x8c, 0x0a, 0x4d,	\
	0x15, 0x80, 0x06, 0x17, 0x11, 0x1f, 0x9e, 0xdc,	\
	0x7d, 0x04, 0xa0, 0x05, 0x19, 0x04, 0xb0, 0x00,	\
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,	\
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00

/*
 * authenticatorGetInfo with nothing but a version list: {1: ["FIDO_2_1"]}.
 */
#define REGRESS_WIREDATA_MINIMAL_INFO		\
	0x00, 0x22, 0x00, 0x02, 0x90, 0x00, 0x0d, 0x00,	\
	0xa1, 0x01, 0x81, 0x68, 0x46, 0x49, 0x44, 0x4f,	\
	0x5f, 0x32, 0x5f, 0x31, 0x00, 0x00, 0x00, 0x00,	\
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,	\
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,	\
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,	\
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,	\
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00

/* gh#56 */
static void
open_iff_ok(void)
{
	fido_dev_t	*dev = NULL;

	assert((dev = fido_dev_new()) != NULL);
	setup_dummy_io(dev);
	assert(fido_dev_open(dev, "dummy") == FIDO_ERR_RX);
	assert(fido_dev_close(dev) == FIDO_ERR_INVALID_ARGUMENT);

	fido_dev_free(&dev);
}

static void
reopen(void)
{
	const uint8_t	 cbor_info_data[] = { WIREDATA_CTAP_CBOR_INFO };
	uint8_t		*wiredata;
	fido_dev_t	*dev = NULL;

	wiredata = wiredata_setup(cbor_info_data, sizeof(cbor_info_data));
	assert((dev = fido_dev_new()) != NULL);
	setup_dummy_io(dev);
	assert(fido_dev_open(dev, "dummy") == FIDO_OK);
	assert(fido_dev_close(dev) == FIDO_OK);
	wiredata_clear(&wiredata);

	wiredata = wiredata_setup(cbor_info_data, sizeof(cbor_info_data));
	assert(fido_dev_open(dev, "dummy") == FIDO_OK);
	assert(fido_dev_close(dev) == FIDO_OK);
	fido_dev_free(&dev);
	wiredata_clear(&wiredata);
}

static void
double_open(void)
{
	const uint8_t	 cbor_info_data[] = { WIREDATA_CTAP_CBOR_INFO };
	uint8_t		*wiredata;
	fido_dev_t	*dev = NULL;

	wiredata = wiredata_setup(cbor_info_data, sizeof(cbor_info_data));
	assert((dev = fido_dev_new()) != NULL);
	setup_dummy_io(dev);
	assert(fido_dev_open(dev, "dummy") == FIDO_OK);
	assert(fido_dev_open(dev, "dummy") == FIDO_ERR_INVALID_ARGUMENT);
	assert(fido_dev_close(dev) == FIDO_OK);
	fido_dev_free(&dev);
	wiredata_clear(&wiredata);
}

static void
double_close(void)
{
	const uint8_t	 cbor_info_data[] = { WIREDATA_CTAP_CBOR_INFO };
	uint8_t		*wiredata;
	fido_dev_t	*dev = NULL;

	wiredata = wiredata_setup(cbor_info_data, sizeof(cbor_info_data));
	assert((dev = fido_dev_new()) != NULL);
	assert(fido_dev_close(dev) == FIDO_ERR_INVALID_ARGUMENT);
	setup_dummy_io(dev);
	assert(fido_dev_close(dev) == FIDO_ERR_INVALID_ARGUMENT);
	assert(fido_dev_open(dev, "dummy") == FIDO_OK);
	assert(fido_dev_close(dev) == FIDO_OK);
	assert(fido_dev_close(dev) == FIDO_ERR_INVALID_ARGUMENT);
	fido_dev_free(&dev);
	wiredata_clear(&wiredata);
}

static void
is_fido2(void)
{
	const uint8_t	 cbor_info_data[] = { WIREDATA_CTAP_CBOR_INFO };
	uint8_t		*wiredata;
	fido_dev_t	*dev = NULL;

	wiredata = wiredata_setup(cbor_info_data, sizeof(cbor_info_data));
	assert((dev = fido_dev_new()) != NULL);
	setup_dummy_io(dev);
	assert(fido_dev_open(dev, "dummy") == FIDO_OK);
	assert(fido_dev_is_fido2(dev) == true);
	assert(fido_dev_supports_pin(dev) == true);
	fido_dev_force_u2f(dev);
	assert(fido_dev_is_fido2(dev) == false);
	assert(fido_dev_supports_pin(dev) == false);
	assert(fido_dev_close(dev) == FIDO_OK);
	wiredata_clear(&wiredata);

	wiredata = wiredata_setup(NULL, 0);
	assert(fido_dev_open(dev, "dummy") == FIDO_OK);
	assert(fido_dev_is_fido2(dev) == false);
	assert(fido_dev_supports_pin(dev) == false);
	fido_dev_force_fido2(dev);
	assert(fido_dev_is_fido2(dev) == true);
	assert(fido_dev_supports_pin(dev) == false);
	assert(fido_dev_close(dev) == FIDO_OK);
	fido_dev_free(&dev);
	wiredata_clear(&wiredata);
}

static void
has_pin(void)
{
	const uint8_t	 set_pin_data[] = {
			    WIREDATA_CTAP_CBOR_INFO,
			    WIREDATA_CTAP_CBOR_AUTHKEY,
			    WIREDATA_CTAP_CBOR_STATUS,
			    WIREDATA_CTAP_CBOR_STATUS
			 };
	uint8_t		*wiredata;
	fido_dev_t	*dev = NULL;

	wiredata = wiredata_setup(set_pin_data, sizeof(set_pin_data));
	assert((dev = fido_dev_new()) != NULL);
	setup_dummy_io(dev);
	assert(fido_dev_open(dev, "dummy") == FIDO_OK);
	assert(fido_dev_has_pin(dev) == false);
	assert(fido_dev_set_pin(dev, "top secret", NULL) == FIDO_OK);
	assert(fido_dev_has_pin(dev) == true);
	assert(fido_dev_reset(dev) == FIDO_OK);
	assert(fido_dev_has_pin(dev) == false);
	assert(fido_dev_close(dev) == FIDO_OK);
	fido_dev_free(&dev);
	wiredata_clear(&wiredata);
}

static void
timeout_rx(void)
{
	const uint8_t	 timeout_rx_data[] = {
			    WIREDATA_CTAP_CBOR_INFO,
			    WIREDATA_CTAP_KEEPALIVE,
			    WIREDATA_CTAP_KEEPALIVE,
			    WIREDATA_CTAP_KEEPALIVE,
			    WIREDATA_CTAP_KEEPALIVE,
			    WIREDATA_CTAP_KEEPALIVE,
			    WIREDATA_CTAP_CBOR_STATUS
			 };
	uint8_t		*wiredata;
	fido_dev_t	*dev = NULL;

	wiredata = wiredata_setup(timeout_rx_data, sizeof(timeout_rx_data));
	assert((dev = fido_dev_new()) != NULL);
	setup_dummy_io(dev);
	assert(fido_dev_open(dev, "dummy") == FIDO_OK);
	assert(fido_dev_set_timeout(dev, 3 * 1000) == FIDO_OK);
	set_read_interval(1000);
	assert(fido_dev_reset(dev) == FIDO_ERR_RX);
	assert(fido_dev_close(dev) == FIDO_OK);
	fido_dev_free(&dev);
	wiredata_clear(&wiredata);
	set_read_interval(0);
}

static void
timeout_ok(void)
{
	const uint8_t	 timeout_ok_data[] = {
			    WIREDATA_CTAP_CBOR_INFO,
			    WIREDATA_CTAP_KEEPALIVE,
			    WIREDATA_CTAP_KEEPALIVE,
			    WIREDATA_CTAP_KEEPALIVE,
			    WIREDATA_CTAP_KEEPALIVE,
			    WIREDATA_CTAP_KEEPALIVE,
			    WIREDATA_CTAP_CBOR_STATUS
			 };
	uint8_t		*wiredata;
	fido_dev_t	*dev = NULL;

	wiredata = wiredata_setup(timeout_ok_data, sizeof(timeout_ok_data));
	assert((dev = fido_dev_new()) != NULL);
	setup_dummy_io(dev);
	assert(fido_dev_open(dev, "dummy") == FIDO_OK);
	assert(fido_dev_set_timeout(dev, 30 * 1000) == FIDO_OK);
	set_read_interval(1000);
	assert(fido_dev_reset(dev) == FIDO_OK);
	assert(fido_dev_close(dev) == FIDO_OK);
	fido_dev_free(&dev);
	wiredata_clear(&wiredata);
	set_read_interval(0);
}

static void
timeout_misc(void)
{
	fido_dev_t *dev;

	assert((dev = fido_dev_new()) != NULL);
	assert(fido_dev_set_timeout(dev, -2) == FIDO_ERR_INVALID_ARGUMENT);
	assert(fido_dev_set_timeout(dev, 3 * 1000) == FIDO_OK);
	assert(fido_dev_set_timeout(dev, -1) == FIDO_OK);
	fido_dev_free(&dev);
}

/*
 * authenticatorGetInfo with an empty version string, an empty extensions
 * array and an empty options map: {1: ["", "FIDO_2_1"], 2: [], 3: aaguid,
 * 4: {}, 5: 1200}. libcbor >= 0.15.0 gives the empty array and map no
 * storage; the reply must still parse, and fido_dev_open() must not fall
 * back to U2F.
 */
static void
empty_cbor_info(void)
{
	const uint8_t	 info_data[] = {
			    REGRESS_WIREDATA_EMPTY_INFO,
			    REGRESS_WIREDATA_EMPTY_INFO
			 };
	uint8_t		*wiredata;
	fido_dev_t	*dev = NULL;
	fido_cbor_info_t *ci = NULL;
	char		**versions;

	wiredata = wiredata_setup(info_data, sizeof(info_data));
	assert((dev = fido_dev_new()) != NULL);
	setup_dummy_io(dev);
	assert(fido_dev_open(dev, "dummy") == FIDO_OK);
	assert(fido_dev_is_fido2(dev) == true);
	assert((ci = fido_cbor_info_new()) != NULL);
	assert(fido_dev_get_cbor_info(dev, ci) == FIDO_OK);
	assert(fido_cbor_info_versions_len(ci) == 2);
	versions = fido_cbor_info_versions_ptr(ci);
	assert(strcmp(versions[0], "") == 0);
	assert(strcmp(versions[1], "FIDO_2_1") == 0);
	assert(fido_cbor_info_extensions_len(ci) == 0);
	assert(fido_cbor_info_options_len(ci) == 0);
	assert(fido_cbor_info_maxmsgsiz(ci) == 1200);
	fido_cbor_info_free(&ci);
	assert(fido_dev_close(dev) == FIDO_OK);
	fido_dev_free(&dev);
	wiredata_clear(&wiredata);
}

/*
 * A fido_cbor_info_t may be reused across queries; fido_cbor_info_reset()
 * must clear every field, not only the ones the next reply happens to set.
 * The second reply here carries just a version list, so the aaguid and
 * maxMsgSize read back from the first one must not survive it.
 */
static void
reused_cbor_info(void)
{
	const uint8_t	 info_data[] = {
			    REGRESS_WIREDATA_EMPTY_INFO,
			    REGRESS_WIREDATA_EMPTY_INFO,
			    REGRESS_WIREDATA_MINIMAL_INFO
			 };
	const unsigned char *aaguid;
	uint8_t		*wiredata;
	fido_dev_t	*dev = NULL;
	fido_cbor_info_t *ci = NULL;
	size_t		 i;

	wiredata = wiredata_setup(info_data, sizeof(info_data));
	assert((dev = fido_dev_new()) != NULL);
	setup_dummy_io(dev);
	assert(fido_dev_open(dev, "dummy") == FIDO_OK);
	assert((ci = fido_cbor_info_new()) != NULL);

	assert(fido_dev_get_cbor_info(dev, ci) == FIDO_OK);
	assert(fido_cbor_info_maxmsgsiz(ci) == 1200);
	assert(fido_cbor_info_aaguid_len(ci) == 16);
	aaguid = fido_cbor_info_aaguid_ptr(ci);
	assert(aaguid[0] == 0xf8);

	assert(fido_dev_get_cbor_info(dev, ci) == FIDO_OK);
	assert(fido_cbor_info_versions_len(ci) == 1);
	assert(fido_cbor_info_maxmsgsiz(ci) == 0);
	assert(fido_cbor_info_aaguid_len(ci) == 16);
	aaguid = fido_cbor_info_aaguid_ptr(ci);
	for (i = 0; i < 16; i++)
		assert(aaguid[i] == 0);

	fido_cbor_info_free(&ci);
	assert(fido_dev_close(dev) == FIDO_OK);
	fido_dev_free(&dev);
	wiredata_clear(&wiredata);
}

#define STALE_IO_MAX_FRAMES	96

struct stale_io_ctx {
	uint8_t	frames[STALE_IO_MAX_FRAMES][CTAP_MAX_REPORT_LEN];
	size_t	num_frames;
	size_t	read_idx;
	int	match_frame_idx;
	uint8_t	last_nonce[8];
	int	reads;
	int	writes;
};

static struct stale_io_ctx	 stale_io;
static struct stale_io_ctx	*active_stale_io;
static int			 stale_fake_handle;

static void *
stale_io_open(const char *path)
{
	(void)path;

	return (&stale_fake_handle);
}

static void
stale_io_close(void *handle)
{
	assert(handle == &stale_fake_handle);
}

static int
stale_io_read(void *handle, unsigned char *ptr, size_t len, int ms)
{
	struct stale_io_ctx *ctx = active_stale_io;

	(void)ms;
	assert(handle == &stale_fake_handle);
	assert(ctx != NULL);
	assert(ptr != NULL);
	assert(len == CTAP_MAX_REPORT_LEN);

	if (ctx->read_idx >= ctx->num_frames ||
	    ctx->read_idx >= STALE_IO_MAX_FRAMES)
		return (-1);

	memcpy(ptr, ctx->frames[ctx->read_idx], CTAP_MAX_REPORT_LEN);
	if (ctx->match_frame_idx >= 0 &&
	    ctx->read_idx == (size_t)ctx->match_frame_idx)
		memcpy(ptr + CTAP_INIT_HEADER_LEN, ctx->last_nonce,
		    sizeof(ctx->last_nonce));

	ctx->read_idx++;
	ctx->reads++;

	return ((int)len);
}

static int
stale_io_write(void *handle, const unsigned char *ptr, size_t len)
{
	struct stale_io_ctx *ctx = active_stale_io;

	assert(handle == &stale_fake_handle);
	assert(ctx != NULL);
	assert(ptr != NULL);
	assert(len == CTAP_MAX_REPORT_LEN + 1);

	if (ptr[5] == (CTAP_FRAME_INIT | CTAP_CMD_INIT))
		memcpy(ctx->last_nonce, ptr + 8, sizeof(ctx->last_nonce));

	ctx->writes++;

	return ((int)len);
}

static int
stale_transport_tx(fido_dev_t *dev, uint8_t cmd, const unsigned char *buf,
    size_t count)
{
	struct stale_io_ctx *ctx = active_stale_io;

	assert(dev != NULL);
	assert(ctx != NULL);
	assert(cmd == CTAP_CMD_INIT);
	assert(buf != NULL);
	assert(count == sizeof(ctx->last_nonce));

	memcpy(ctx->last_nonce, buf, sizeof(ctx->last_nonce));
	ctx->writes++;

	return (0);
}

static int
stale_transport_rx(fido_dev_t *dev, uint8_t cmd, unsigned char *buf,
    size_t count, int ms)
{
	struct stale_io_ctx *ctx = active_stale_io;
	fido_ctap_info_t attr;
	uint64_t nonce;

	(void)ms;
	assert(dev != NULL);
	assert(ctx != NULL);
	assert(cmd == CTAP_CMD_INIT);
	assert(buf != NULL);
	assert(count == sizeof(attr));

	memcpy(&nonce, ctx->last_nonce, sizeof(nonce));
	nonce ^= 0xff;
	memset(&attr, 0, sizeof(attr));
	attr.nonce = nonce;
	attr.flags = FIDO_CAP_CBOR;
	memcpy(buf, &attr, sizeof(attr));
	ctx->reads++;

	return ((int)sizeof(attr));
}

static void
stale_io_init(void)
{
	memset(&stale_io, 0, sizeof(stale_io));
	stale_io.match_frame_idx = -1;
	active_stale_io = &stale_io;
}

static void
stale_io_clear(void)
{
	active_stale_io = NULL;
}

static void
stale_io_push_frames(struct stale_io_ctx *ctx, const uint8_t *data, size_t len)
{
	size_t nframes = (len + CTAP_MAX_REPORT_LEN - 1) / CTAP_MAX_REPORT_LEN;
	size_t offset = 0;

	assert(nframes <= STALE_IO_MAX_FRAMES);
	assert(ctx->num_frames <= STALE_IO_MAX_FRAMES - nframes);
	for (size_t i = 0; i < nframes; i++) {
		size_t chunk = len - offset;
		if (chunk > CTAP_MAX_REPORT_LEN)
			chunk = CTAP_MAX_REPORT_LEN;
		assert(ctx->num_frames < STALE_IO_MAX_FRAMES);
		memcpy(ctx->frames[ctx->num_frames], data + offset, chunk);
		ctx->num_frames++;
		offset += chunk;
	}
}

static void
setup_stale_io(fido_dev_t *dev)
{
	fido_dev_io_t io;

	memset(&io, 0, sizeof(io));
	io.open = stale_io_open;
	io.close = stale_io_close;
	io.read = stale_io_read;
	io.write = stale_io_write;

	assert(fido_dev_set_io_functions(dev, &io) == FIDO_OK);
}

static void
stale_init_nonce_ok(void)
{
	const uint8_t	 init_data[] = { WIREDATA_CTAP_INIT };
	const uint8_t	 cbor_info_data[] = { WIREDATA_CTAP_CBOR_INFO };
	uint8_t		 stale_frame[CTAP_MAX_REPORT_LEN];
	fido_dev_t	*dev = NULL;

	stale_io_init();
	memcpy(stale_frame, init_data, sizeof(stale_frame));
	stale_frame[CTAP_INIT_HEADER_LEN] ^= 0xff;
	stale_io_push_frames(&stale_io, stale_frame, sizeof(stale_frame));
	stale_frame[CTAP_INIT_HEADER_LEN] ^= 0x01;
	stale_io_push_frames(&stale_io, stale_frame, sizeof(stale_frame));
	stale_io.match_frame_idx = (int)stale_io.num_frames;
	stale_io_push_frames(&stale_io, init_data, sizeof(init_data));
	stale_io_push_frames(&stale_io, cbor_info_data, sizeof(cbor_info_data));

	dev = fido_dev_new();
	assert(dev != NULL);
	setup_stale_io(dev);
	assert(fido_dev_open(dev, "dummy") == FIDO_OK);
	assert(fido_dev_is_fido2(dev) == true);
	assert(stale_io.writes == 2);
	assert(stale_io.reads >= 3);
	assert(fido_dev_close(dev) == FIDO_OK);
	fido_dev_free(&dev);
	stale_io_clear();
}

static void
stale_init_nonce_exact_cap(void)
{
	const uint8_t	 init_data[] = { WIREDATA_CTAP_INIT };
	const uint8_t	 cbor_info_data[] = { WIREDATA_CTAP_CBOR_INFO };
	uint8_t		 stale_frame[CTAP_MAX_REPORT_LEN];
	fido_dev_t	*dev = NULL;

	stale_io_init();
	memcpy(stale_frame, init_data, sizeof(stale_frame));
	stale_frame[CTAP_INIT_HEADER_LEN] ^= 0xff;
	for (int i = 0; i < 32; i++)
		stale_io_push_frames(&stale_io, stale_frame,
		    sizeof(stale_frame));
	stale_io.match_frame_idx = (int)stale_io.num_frames;
	stale_io_push_frames(&stale_io, init_data, sizeof(init_data));
	stale_io_push_frames(&stale_io, cbor_info_data, sizeof(cbor_info_data));

	dev = fido_dev_new();
	assert(dev != NULL);
	setup_stale_io(dev);
	assert(fido_dev_open(dev, "dummy") == FIDO_OK);
	assert(fido_dev_is_fido2(dev) == true);
	assert(stale_io.writes == 2);
	assert(stale_io.reads >= 33);
	assert(fido_dev_close(dev) == FIDO_OK);
	fido_dev_free(&dev);
	stale_io_clear();
}

static void
stale_init_nonce_cap(void)
{
	const uint8_t	 init_data[] = { WIREDATA_CTAP_INIT };
	uint8_t		 stale_frame[CTAP_MAX_REPORT_LEN];
	fido_dev_t	*dev = NULL;

	stale_io_init();
	memcpy(stale_frame, init_data, sizeof(stale_frame));
	stale_frame[CTAP_INIT_HEADER_LEN] ^= 0xff;
	for (int i = 0; i < 40; i++)
		stale_io_push_frames(&stale_io, stale_frame,
		    sizeof(stale_frame));

	dev = fido_dev_new();
	assert(dev != NULL);
	setup_stale_io(dev);
	assert(fido_dev_open(dev, "dummy") == FIDO_ERR_RX);
	assert(stale_io.reads == 33);
	assert(stale_io.writes == 1);
	assert(fido_dev_close(dev) == FIDO_ERR_INVALID_ARGUMENT);
	fido_dev_free(&dev);
	stale_io_clear();
}

static void
stale_init_nonce_short(void)
{
	const uint8_t	 init_data[] = { WIREDATA_CTAP_INIT };
	uint8_t		 short_frame[CTAP_MAX_REPORT_LEN];
	fido_dev_t	*dev = NULL;

	stale_io_init();
	memcpy(short_frame, init_data, sizeof(short_frame));
	short_frame[6] = 8; /* payload_len = 8 != sizeof(dev->attr) */
	stale_io.match_frame_idx = 0;
	stale_io_push_frames(&stale_io, short_frame, sizeof(short_frame));

	dev = fido_dev_new();
	assert(dev != NULL);
	setup_stale_io(dev);
	assert(fido_dev_open(dev, "dummy") == FIDO_ERR_RX);
	assert(stale_io.reads == 1);
	assert(fido_dev_close(dev) == FIDO_ERR_INVALID_ARGUMENT);
	fido_dev_free(&dev);
	stale_io_clear();
}

static void
stale_init_nonce_zero_timeout(void)
{
	const uint8_t	 init_data[] = { WIREDATA_CTAP_INIT };
	uint8_t		 stale_frame[CTAP_MAX_REPORT_LEN];
	fido_dev_t	*dev = NULL;

	stale_io_init();
	memcpy(stale_frame, init_data, sizeof(stale_frame));
	stale_frame[CTAP_INIT_HEADER_LEN] ^= 0xff;
	stale_io_push_frames(&stale_io, stale_frame, sizeof(stale_frame));
	stale_io_push_frames(&stale_io, stale_frame, sizeof(stale_frame));
	stale_io.match_frame_idx = (int)stale_io.num_frames;
	stale_io_push_frames(&stale_io, init_data, sizeof(init_data));

	dev = fido_dev_new();
	assert(dev != NULL);
	setup_stale_io(dev);
	assert(fido_dev_set_timeout(dev, 0) == FIDO_OK);
	assert(fido_dev_open(dev, "dummy") == FIDO_ERR_RX);
	assert(stale_io.reads == 1);
	assert(fido_dev_close(dev) == FIDO_ERR_INVALID_ARGUMENT);
	fido_dev_free(&dev);
	stale_io_clear();
}

static void
stale_init_nonce_custom_transport(void)
{
	fido_dev_transport_t	 t;
	fido_dev_t		*dev = NULL;

	stale_io_init();
	memset(&t, 0, sizeof(t));
	t.rx = stale_transport_rx;
	t.tx = stale_transport_tx;

	dev = fido_dev_new();
	assert(dev != NULL);
	setup_stale_io(dev);
	assert(fido_dev_set_transport_functions(dev, &t) == FIDO_OK);
	assert(fido_dev_open(dev, "dummy") == FIDO_ERR_RX);
	assert(stale_io.writes == 1);
	assert(stale_io.reads == 1);
	assert(fido_dev_close(dev) == FIDO_ERR_INVALID_ARGUMENT);
	fido_dev_free(&dev);
	stale_io_clear();
}

int
main(void)
{
	fido_init(0);

	open_iff_ok();
	reopen();
	double_open();
	double_close();
	is_fido2();
	has_pin();
	timeout_rx();
	timeout_ok();
	timeout_misc();
	empty_cbor_info();
	reused_cbor_info();
	stale_init_nonce_ok();
	stale_init_nonce_exact_cap();
	stale_init_nonce_cap();
	stale_init_nonce_short();
	stale_init_nonce_zero_timeout();
	stale_init_nonce_custom_transport();

	exit(0);
}
