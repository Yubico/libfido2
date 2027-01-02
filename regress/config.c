/*
 * Copyright (c) 2027 Yubico AB. All rights reserved.
 * Use of this source code is governed by a BSD-style
 * license that can be found in the LICENSE file.
 * SPDX-License-Identifier: BSD-2-Clause
 */

#undef NDEBUG

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>

#define _FIDO_INTERNAL

#include <fido.h>
#include <fido/config.h>

#include "../fuzz/wiredata_fido2.h"
#include "extern.h"

#define CMD_ENABLE_ENTATTEST	0x01
#define CMD_TOGGLE_ALWAYS_UV	0x02
#define CMD_SET_PIN_MINLEN	0x03

/*
 * Minimal CTAP 2.1 authenticatorGetInfo reply:
 *   0x00 || {1: ["FIDO_2_1"], 4: {"pinUvAuthToken": true}, 6: [2]}
 */
static const unsigned char getinfo_reply[] = {
	0x00, 0xa3,
	0x01, 0x81, 0x68, 0x46, 0x49, 0x44, 0x4f, 0x5f, 0x32, 0x5f, 0x31,
	0x04, 0xa1, 0x6e, 0x70, 0x69, 0x6e, 0x55, 0x76, 0x41, 0x75, 0x74,
	0x68, 0x54, 0x6f, 0x6b, 0x65, 0x6e, 0xf5,
	0x06, 0x81, 0x02,
};

static const unsigned char dummy_puat[32] = {
	0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
	0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
	0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
	0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
};

/*
 * 8 RP IDs whose CBOR subCommandParams map {2: [...]} serialises to 163 bytes,
 * exceeding the historical 128-byte fixed stack buffer in config_prepare_hmac.
 */
static const char * const large_rpids[] = {
	"rpid-01.example.com",
	"rpid-02.example.com",
	"rpid-03.example.com",
	"rpid-04.example.com",
	"rpid-05.example.com",
	"rpid-06.example.com",
	"rpid-07.example.com",
	"rpid-08.example.com",
};

static uint8_t		 tx_cmd;
static unsigned char	 tx_buf[4096];
static size_t		 tx_len;
static unsigned char	 init_nonce[8];

static int
capture_tx(fido_dev_t *dev, uint8_t cmd, const unsigned char *buf, size_t count)
{
	(void)dev;

	if (count > sizeof(tx_buf))
		abort();
	tx_cmd = cmd;
	tx_len = count;
	if (count > 0) {
		if (buf == NULL)
			abort();
		memcpy(tx_buf, buf, count);
	}
	if (cmd == CTAP_CMD_INIT) {
		if (count != sizeof(init_nonce))
			abort();
		memcpy(init_nonce, tx_buf, sizeof(init_nonce));
	}

	return 0;
}

static int
capture_rx(fido_dev_t *dev, uint8_t cmd, unsigned char *buf, size_t count,
    int ms)
{
	fido_ctap_info_t attr;

	(void)dev;
	(void)ms;

	if (cmd == CTAP_CMD_INIT) {
		memset(&attr, 0, sizeof(attr));
		memcpy(&attr.nonce, init_nonce, sizeof(attr.nonce));
		attr.cid = 0x02002200;
		attr.flags = FIDO_CAP_CBOR;
		if (count < sizeof(attr) || buf == NULL)
			abort();
		memcpy(buf, &attr, sizeof(attr));
		return (int)sizeof(attr);
	}

	if (cmd == CTAP_CMD_CBOR && tx_len >= 1) {
		if (tx_buf[0] == CTAP_CBOR_GETINFO) {
			if (count < sizeof(getinfo_reply) || buf == NULL)
				abort();
			memcpy(buf, getinfo_reply, sizeof(getinfo_reply));
			return (int)sizeof(getinfo_reply);
		}
		if (tx_buf[0] == CTAP_CBOR_CONFIG) {
			if (count < 1 || buf == NULL)
				abort();
			buf[0] = FIDO_OK;
			return 1;
		}
	}

	return -1;
}

static void
assert_rpid_array(const cbor_item_t *params, const char * const *expected,
    size_t expected_n)
{
	struct cbor_pair *pairs;
	const cbor_item_t *arr = NULL;
	cbor_item_t **items;

	assert(cbor_isa_map(params));
	assert(cbor_map_is_definite(params));
	assert(cbor_map_size(params) == 1);
	pairs = cbor_map_handle(params);
	assert(pairs != NULL);
	assert(cbor_isa_uint(pairs[0].key));
	assert(cbor_get_uint8(pairs[0].key) == 2);
	arr = pairs[0].value;
	assert(cbor_isa_array(arr));
	assert(cbor_array_is_definite(arr));
	assert(cbor_array_size(arr) == expected_n);

	items = cbor_array_handle(arr);
	if (expected_n > 0) {
		assert(items != NULL);
		assert(expected != NULL);
		for (size_t i = 0; i < expected_n; i++) {
			const unsigned char *str;

			assert(items[i] != NULL);
			assert(expected[i] != NULL);
			assert(cbor_isa_string(items[i]));
			assert(cbor_string_length(items[i]) ==
			    strlen(expected[i]));
			assert((str = cbor_string_handle(items[i])) != NULL);
			assert(memcmp(str, expected[i],
			    strlen(expected[i])) == 0);
		}
	}
}

static void
assert_config_frame(uint8_t expected_subcmd, bool expect_params,
    size_t min_params_cbor_len, bool check_rpids,
    const char * const *expected_rpids, size_t expected_n,
    const unsigned char *puat, size_t puat_len)
{
	static unsigned char hmac_input[32 + 2 + sizeof(tx_buf)];
	struct cbor_load_result res;
	cbor_item_t *map = NULL;
	struct cbor_pair *pairs;
	const cbor_item_t *subcmd_item = NULL;
	const cbor_item_t *params_item = NULL;
	const cbor_item_t *prot_item = NULL;
	const cbor_item_t *auth_item = NULL;
	unsigned char *params_cbor = NULL;
	size_t params_cbor_len = 0, params_alloc_len = 0;
	unsigned char expected_hmac[SHA256_DIGEST_LENGTH];
	unsigned int dgst_len = 0;

	assert(tx_cmd == CTAP_CMD_CBOR);
	if (tx_len <= 1 || tx_len > sizeof(tx_buf))
		abort();
	assert(tx_buf[0] == CTAP_CBOR_CONFIG);

	assert((map = cbor_load(tx_buf + 1, tx_len - 1, &res)) != NULL);
	assert(res.read == tx_len - 1);
	assert(cbor_isa_map(map));
	assert(cbor_map_is_definite(map));

	pairs = cbor_map_handle(map);
	assert(pairs != NULL);
	for (size_t i = 0; i < cbor_map_size(map); i++) {
		uint8_t k;

		assert(cbor_isa_uint(pairs[i].key));
		assert(cbor_int_get_width(pairs[i].key) == CBOR_INT_8);
		k = cbor_get_uint8(pairs[i].key);
		switch (k) {
		case 1:
			assert(subcmd_item == NULL);
			subcmd_item = pairs[i].value;
			break;
		case 2:
			assert(params_item == NULL);
			params_item = pairs[i].value;
			break;
		case 3:
			assert(prot_item == NULL);
			prot_item = pairs[i].value;
			break;
		case 4:
			assert(auth_item == NULL);
			auth_item = pairs[i].value;
			break;
		default:
			abort();
		}
	}

	assert(subcmd_item != NULL);
	assert(cbor_isa_uint(subcmd_item));
	assert(cbor_get_uint8(subcmd_item) == expected_subcmd);

	if (expect_params) {
		assert(params_item != NULL);
		params_cbor_len = cbor_serialize_alloc(params_item,
		    &params_cbor, &params_alloc_len);
		assert(params_cbor_len >= min_params_cbor_len);
		if (check_rpids)
			assert_rpid_array(params_item, expected_rpids,
			    expected_n);
	} else {
		assert(params_item == NULL);
	}

	if (puat != NULL) {
		const unsigned char *auth_ptr;

		assert(prot_item != NULL);
		assert(cbor_isa_uint(prot_item));
		assert(cbor_get_uint8(prot_item) == CTAP_PIN_PROTOCOL2);
		assert(auth_item != NULL);
		assert(cbor_isa_bytestring(auth_item));
		assert(cbor_bytestring_length(auth_item) ==
		    SHA256_DIGEST_LENGTH);

		if (params_cbor_len > sizeof(tx_buf))
			abort();
		memset(hmac_input, 0xff, 32);
		hmac_input[32] = CTAP_CBOR_CONFIG;
		hmac_input[33] = expected_subcmd;
		if (params_cbor_len > 0) {
			if (params_cbor == NULL)
				abort();
			memcpy(hmac_input + 32 + 2, params_cbor,
			    params_cbor_len);
		}

		assert(HMAC(EVP_sha256(), puat, (int)puat_len, hmac_input,
		    32 + 2 + params_cbor_len, expected_hmac,
		    &dgst_len) != NULL);
		assert(dgst_len == SHA256_DIGEST_LENGTH);
		assert((auth_ptr = cbor_bytestring_handle(auth_item)) != NULL);
		assert(memcmp(auth_ptr, expected_hmac,
		    SHA256_DIGEST_LENGTH) == 0);
	} else {
		assert(prot_item == NULL);
		assert(auth_item == NULL);
	}

	free(params_cbor);
	cbor_decref(&map);
}

/*
 * Setting an RP ID list whose CBOR subCommandParams exceeds 128 bytes must
 * succeed over HID with a client-supplied PUAT.
 */
static void
set_pin_minlen_rpid_large_hid(void)
{
	const uint8_t	 wiredata_data[] = {
			    WIREDATA_CTAP_CBOR_INFO,
			    WIREDATA_CTAP_CBOR_STATUS
			 };
	uint8_t		*wiredata;
	fido_dev_t	*dev = NULL;

	wiredata = wiredata_setup(wiredata_data, sizeof(wiredata_data));
	assert((dev = fido_dev_new()) != NULL);
	setup_dummy_io(dev);
	assert(fido_dev_open(dev, "dummy") == FIDO_OK);
	assert(fido_dev_set_puat(dev, dummy_puat,
	    sizeof(dummy_puat)) == FIDO_OK);
	assert(fido_dev_set_pin_minlen_rpid(dev, large_rpids,
	    nitems(large_rpids), NULL) == FIDO_OK);
	assert(fido_dev_close(dev) == FIDO_OK);
	fido_dev_free(&dev);
	wiredata_clear(&wiredata);
}

/*
 * Same >128-byte RP ID list when authenticating with a PIN (the path used by
 * fido2-token -S -m).
 */
static void
set_pin_minlen_rpid_large_pin(void)
{
	const uint8_t	 wiredata_data[] = {
			    WIREDATA_CTAP_CBOR_INFO,
			    WIREDATA_CTAP_CBOR_AUTHKEY,
			    WIREDATA_CTAP_CBOR_PINTOKEN,
			    WIREDATA_CTAP_CBOR_STATUS
			 };
	uint8_t		*wiredata;
	fido_dev_t	*dev = NULL;

	wiredata = wiredata_setup(wiredata_data, sizeof(wiredata_data));
	assert((dev = fido_dev_new()) != NULL);
	setup_dummy_io(dev);
	assert(fido_dev_open(dev, "dummy") == FIDO_OK);
	assert(fido_dev_set_pin_minlen_rpid(dev, large_rpids,
	    nitems(large_rpids), "1234") == FIDO_OK);
	assert(fido_dev_close(dev) == FIDO_OK);
	fido_dev_free(&dev);
	wiredata_clear(&wiredata);
}

/*
 * Verify the exact transmitted CTAP2 authenticatorConfig frame and its
 * pinUvAuthParam HMAC across >128-byte RP IDs, small/empty RP IDs, no-auth,
 * and subcommands with and without subCommandParams.
 */
static void
config_hmac_verification(void)
{
	const char * const	 short_rpid[] = { "example.com" };
	fido_dev_transport_t	 transport;
	fido_dev_t		*dev = NULL;

	memset(&transport, 0, sizeof(transport));
	transport.tx = capture_tx;
	transport.rx = capture_rx;

	assert((dev = fido_dev_new()) != NULL);
	setup_dummy_io(dev);
	assert(fido_dev_set_transport_functions(dev, &transport) == FIDO_OK);
	assert(fido_dev_open(dev, "dummy") == FIDO_OK);
	assert(fido_dev_set_puat(dev, dummy_puat,
	    sizeof(dummy_puat)) == FIDO_OK);

	/* >128-byte CBOR subCommandParams */
	assert(fido_dev_set_pin_minlen_rpid(dev, large_rpids,
	    nitems(large_rpids), NULL) == FIDO_OK);
	assert_config_frame(CMD_SET_PIN_MINLEN, true, 129, true, large_rpids,
	    nitems(large_rpids), dummy_puat, sizeof(dummy_puat));

	/* small RP ID list */
	assert(fido_dev_set_pin_minlen_rpid(dev, short_rpid,
	    nitems(short_rpid), NULL) == FIDO_OK);
	assert_config_frame(CMD_SET_PIN_MINLEN, true, 1, true, short_rpid,
	    nitems(short_rpid), dummy_puat, sizeof(dummy_puat));

	/* empty RP ID list (clears minPinLengthRPIDs) */
	assert(fido_dev_set_pin_minlen_rpid(dev, NULL, 0, NULL) == FIDO_OK);
	assert_config_frame(CMD_SET_PIN_MINLEN, true, 1, true, NULL, 0,
	    dummy_puat, sizeof(dummy_puat));

	/* subcommands without subCommandParams (item == NULL) */
	assert(fido_dev_enable_entattest(dev, NULL) == FIDO_OK);
	assert_config_frame(CMD_ENABLE_ENTATTEST, false, 0, false, NULL, 0,
	    dummy_puat, sizeof(dummy_puat));

	assert(fido_dev_toggle_always_uv(dev, NULL) == FIDO_OK);
	assert_config_frame(CMD_TOGGLE_ALWAYS_UV, false, 0, false, NULL, 0,
	    dummy_puat, sizeof(dummy_puat));

	/* remaining CMD_SET_PIN_MINLEN callers */
	assert(fido_dev_set_pin_minlen(dev, 8, NULL) == FIDO_OK);
	assert_config_frame(CMD_SET_PIN_MINLEN, true, 1, false, NULL, 0,
	    dummy_puat, sizeof(dummy_puat));

	assert(fido_dev_force_pin_change(dev, NULL) == FIDO_OK);
	assert_config_frame(CMD_SET_PIN_MINLEN, true, 1, false, NULL, 0,
	    dummy_puat, sizeof(dummy_puat));

	/* unauthenticated path (no PUAT, no PIN) */
	assert(fido_dev_set_puat(dev, NULL, 0) == FIDO_OK);
	assert(fido_dev_set_pin_minlen_rpid(dev, large_rpids,
	    nitems(large_rpids), NULL) == FIDO_OK);
	assert_config_frame(CMD_SET_PIN_MINLEN, true, 129, true, large_rpids,
	    nitems(large_rpids), NULL, 0);

	assert(fido_dev_close(dev) == FIDO_OK);
	fido_dev_free(&dev);
}

int
main(void)
{
	fido_init(0);

	set_pin_minlen_rpid_large_hid();
	set_pin_minlen_rpid_large_pin();
	config_hmac_verification();

	exit(0);
}
