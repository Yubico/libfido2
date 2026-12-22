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

/*
 * A CTAPHID_ERROR frame on the request's channel ends a touch poll with its
 * code, instead of being ignored like a read that timed out.
 */
static void
touch_ctaphid_error(void)
{
	const uint8_t	 touch_error_data[] = {
			    WIREDATA_CTAP_CBOR_INFO,
			    WIREDATA_CTAP_KEEPALIVE,
			    /* CTAPHID_ERROR, one byte: 0x2f */
			    0x00, 0x22, 0x00, 0x02, 0xbf, 0x00, 0x01, 0x2f,
			    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
			 };
	uint8_t		*wiredata;
	fido_dev_t	*dev = NULL;
	int		 touched = -1;

	wiredata = wiredata_setup(touch_error_data, sizeof(touch_error_data));
	assert((dev = fido_dev_new()) != NULL);
	setup_dummy_io(dev);
	assert(fido_dev_open(dev, "dummy") == FIDO_OK);
	assert(fido_dev_get_touch_begin(dev) == FIDO_OK);
	assert(fido_dev_get_touch_status(dev, &touched, -1) ==
	    FIDO_ERR_USER_ACTION_TIMEOUT);
	assert(touched == 0);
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
	touch_ctaphid_error();
	timeout_misc();
	empty_cbor_info();
	reused_cbor_info();

	exit(0);
}
