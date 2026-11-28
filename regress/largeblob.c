/*
 * Copyright (c) 2026 Yubico AB. All rights reserved.
 * Use of this source code is governed by a BSD-style
 * license that can be found in the LICENSE file.
 * SPDX-License-Identifier: BSD-2-Clause
 */

#undef NDEBUG

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#define _FIDO_INTERNAL

#include <fido.h>

#include "../fuzz/wiredata_fido2.h"
#include "extern.h"

/*
 * authenticatorGetInfo: {1: ["FIDO_2_1"], 3: aaguid, 4: {"largeBlobs": true},
 * 5: 1200}. No pinUvAuthToken, so largeBlobs writes need no token.
 */
#define REGRESS_WIREDATA_LARGEBLOB_INFO		\
	0x00, 0x22, 0x00, 0x02, 0x90, 0x00, 0x31, 0x00,	\
	0xa4, 0x01, 0x81, 0x68, 0x46, 0x49, 0x44, 0x4f,	\
	0x5f, 0x32, 0x5f, 0x31, 0x03, 0x50, 0xf8, 0xa0,	\
	0x11, 0xf3, 0x8c, 0x0a, 0x4d, 0x15, 0x80, 0x06,	\
	0x17, 0x11, 0x1f, 0x9e, 0xdc, 0x7d, 0x04, 0xa1,	\
	0x6a, 0x6c, 0x61, 0x72, 0x67, 0x65, 0x42, 0x6c,	\
	0x6f, 0x62, 0x73, 0xf5, 0x05, 0x19, 0x04, 0xb0,	\
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00

/* authenticatorLargeBlobs reply: {1: h'00 * 17'}, fails the digest check */
#define REGRESS_WIREDATA_STORE_UNINIT		\
	0x00, 0x22, 0x00, 0x02, 0x90, 0x00, 0x15, 0x00,	\
	0xa1, 0x01, 0x51, 0x00, 0x00, 0x00, 0x00, 0x00,	\
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,	\
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,	\
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,	\
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,	\
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,	\
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00

/* authenticatorLargeBlobs reply: {1: h'80' || left(SHA-256(h'80'), 16)} */
#define REGRESS_WIREDATA_STORE_EMPTY		\
	0x00, 0x22, 0x00, 0x02, 0x90, 0x00, 0x15, 0x00,	\
	0xa1, 0x01, 0x51, 0x80, 0x76, 0xbe, 0x8b, 0x52,	\
	0x8d, 0x00, 0x75, 0xf7, 0xaa, 0xe9, 0x8d, 0x6f,	\
	0xa5, 0x7a, 0x6d, 0x3c, 0x00, 0x00, 0x00, 0x00,	\
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,	\
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,	\
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,	\
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00

static const unsigned char key[32] = {
	0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
	0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
	0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
	0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
};

static const unsigned char body[] = "largeblob regress";

/* get from an uninitialised store: nothing to find */
static void
get_uninit(void)
{
	const uint8_t	 wiredata_data[] = {
			    REGRESS_WIREDATA_LARGEBLOB_INFO,
			    REGRESS_WIREDATA_STORE_UNINIT
			 };
	uint8_t		*wiredata;
	unsigned char	*ptr = NULL;
	size_t		 ptr_len = 0;
	fido_dev_t	*dev = NULL;

	wiredata = wiredata_setup(wiredata_data, sizeof(wiredata_data));
	assert((dev = fido_dev_new()) != NULL);
	setup_dummy_io(dev);
	assert(fido_dev_open(dev, "dummy") == FIDO_OK);
	assert(fido_dev_is_fido2(dev) == true);
	assert(fido_dev_largeblob_get(dev, key, sizeof(key), &ptr,
	    &ptr_len) == FIDO_ERR_NOTFOUND);
	assert(ptr == NULL && ptr_len == 0);
	assert(fido_dev_close(dev) == FIDO_OK);
	fido_dev_free(&dev);
	wiredata_clear(&wiredata);
}

/* remove from an uninitialised store: nothing to remove */
static void
remove_uninit(void)
{
	const uint8_t	 wiredata_data[] = {
			    REGRESS_WIREDATA_LARGEBLOB_INFO,
			    REGRESS_WIREDATA_STORE_UNINIT
			 };
	uint8_t		*wiredata;
	fido_dev_t	*dev = NULL;

	wiredata = wiredata_setup(wiredata_data, sizeof(wiredata_data));
	assert((dev = fido_dev_new()) != NULL);
	setup_dummy_io(dev);
	assert(fido_dev_open(dev, "dummy") == FIDO_OK);
	assert(fido_dev_is_fido2(dev) == true);
	assert(fido_dev_largeblob_remove(dev, key, sizeof(key),
	    NULL) == FIDO_ERR_NOTFOUND);
	assert(fido_dev_close(dev) == FIDO_OK);
	fido_dev_free(&dev);
	wiredata_clear(&wiredata);
}

/*
 * set on an uninitialised store: written as a new array, then its digest
 * (one status reply each)
 */
static void
set_uninit(void)
{
	const uint8_t	 wiredata_data[] = {
			    REGRESS_WIREDATA_LARGEBLOB_INFO,
			    REGRESS_WIREDATA_STORE_UNINIT,
			    WIREDATA_CTAP_CBOR_STATUS,
			    WIREDATA_CTAP_CBOR_STATUS
			 };
	uint8_t		*wiredata;
	fido_dev_t	*dev = NULL;

	wiredata = wiredata_setup(wiredata_data, sizeof(wiredata_data));
	assert((dev = fido_dev_new()) != NULL);
	setup_dummy_io(dev);
	assert(fido_dev_open(dev, "dummy") == FIDO_OK);
	assert(fido_dev_is_fido2(dev) == true);
	assert(fido_dev_largeblob_set(dev, key, sizeof(key), body,
	    sizeof(body), NULL) == FIDO_OK);
	assert(fido_dev_close(dev) == FIDO_OK);
	fido_dev_free(&dev);
	wiredata_clear(&wiredata);
}

/* get from a valid empty array (libcbor >= 0.15.0: no storage) */
static void
get_empty(void)
{
	const uint8_t	 wiredata_data[] = {
			    REGRESS_WIREDATA_LARGEBLOB_INFO,
			    REGRESS_WIREDATA_STORE_EMPTY
			 };
	uint8_t		*wiredata;
	unsigned char	*ptr = NULL;
	size_t		 ptr_len = 0;
	fido_dev_t	*dev = NULL;

	wiredata = wiredata_setup(wiredata_data, sizeof(wiredata_data));
	assert((dev = fido_dev_new()) != NULL);
	setup_dummy_io(dev);
	assert(fido_dev_open(dev, "dummy") == FIDO_OK);
	assert(fido_dev_is_fido2(dev) == true);
	assert(fido_dev_largeblob_get(dev, key, sizeof(key), &ptr,
	    &ptr_len) == FIDO_ERR_NOTFOUND);
	assert(ptr == NULL && ptr_len == 0);
	assert(fido_dev_close(dev) == FIDO_OK);
	fido_dev_free(&dev);
	wiredata_clear(&wiredata);
}

/* remove from a valid empty array */
static void
remove_empty(void)
{
	const uint8_t	 wiredata_data[] = {
			    REGRESS_WIREDATA_LARGEBLOB_INFO,
			    REGRESS_WIREDATA_STORE_EMPTY
			 };
	uint8_t		*wiredata;
	fido_dev_t	*dev = NULL;

	wiredata = wiredata_setup(wiredata_data, sizeof(wiredata_data));
	assert((dev = fido_dev_new()) != NULL);
	setup_dummy_io(dev);
	assert(fido_dev_open(dev, "dummy") == FIDO_OK);
	assert(fido_dev_is_fido2(dev) == true);
	assert(fido_dev_largeblob_remove(dev, key, sizeof(key),
	    NULL) == FIDO_ERR_NOTFOUND);
	assert(fido_dev_close(dev) == FIDO_OK);
	fido_dev_free(&dev);
	wiredata_clear(&wiredata);
}

/* set on a valid empty array: the new entry is appended */
static void
set_empty(void)
{
	const uint8_t	 wiredata_data[] = {
			    REGRESS_WIREDATA_LARGEBLOB_INFO,
			    REGRESS_WIREDATA_STORE_EMPTY,
			    WIREDATA_CTAP_CBOR_STATUS,
			    WIREDATA_CTAP_CBOR_STATUS
			 };
	uint8_t		*wiredata;
	fido_dev_t	*dev = NULL;

	wiredata = wiredata_setup(wiredata_data, sizeof(wiredata_data));
	assert((dev = fido_dev_new()) != NULL);
	setup_dummy_io(dev);
	assert(fido_dev_open(dev, "dummy") == FIDO_OK);
	assert(fido_dev_is_fido2(dev) == true);
	assert(fido_dev_largeblob_set(dev, key, sizeof(key), body,
	    sizeof(body), NULL) == FIDO_OK);
	assert(fido_dev_close(dev) == FIDO_OK);
	fido_dev_free(&dev);
	wiredata_clear(&wiredata);
}

int
main(void)
{
	fido_init(0);

	get_uninit();
	remove_uninit();
	set_uninit();
	get_empty();
	remove_empty();
	set_empty();

	exit(0);
}
