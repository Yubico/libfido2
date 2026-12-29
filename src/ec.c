/*
 * Copyright (c) 2018-2026 Yubico AB. All rights reserved.
 * Use of this source code is governed by a BSD-style
 * license that can be found in the LICENSE file.
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <openssl/bn.h>
#include <openssl/ecdsa.h>

#include "fido.h"
#include "fido/es256.h"
#include "fido/es384.h"
#include "fido/es512.h"

struct ec_coords {
	const cbor_item_t *x;
	const cbor_item_t *y;
};

static int
get_coord(const cbor_item_t *key, const cbor_item_t *val, void *arg)
{
	struct ec_coords *coords = arg;

	if (cbor_isa_negint(key) == false ||
	    cbor_int_get_width(key) != CBOR_INT_8)
		return (0); /* ignore */

	switch (cbor_get_uint8(key)) {
	case 1: /* -2 */
		coords->x = val;
		break;
	case 2: /* -3 */
		coords->y = val;
		break;
	}

	return (0);
}

static bool
valid_coord(const cbor_item_t *item, size_t len)
{
	return (item != NULL && cbor_isa_bytestring(item) &&
	    cbor_bytestring_is_definite(item) &&
	    cbor_bytestring_length(item) == len);
}

int
ec_pk_decode(const cbor_item_t *item, unsigned char *x, unsigned char *y,
    size_t len)
{
	struct ec_coords coords = { NULL, NULL };

	if (cbor_isa_map(item) == false ||
	    cbor_map_is_definite(item) == false ||
	    cbor_map_iter(item, &coords, get_coord) < 0 ||
	    !valid_coord(coords.x, len) || !valid_coord(coords.y, len)) {
		fido_log_debug("%s: invalid EC2 key", __func__);
		return (-1);
	}

	memcpy(x, cbor_bytestring_handle(coords.x), len);
	memcpy(y, cbor_bytestring_handle(coords.y), len);

	return (0);
}

const EC_KEY *
ec_get0_key(const EVP_PKEY *pkey)
{
	if (EVP_PKEY_base_id(pkey) != EVP_PKEY_EC)
		return (NULL);
#if OPENSSL_VERSION_NUMBER >= 0x30000000
	return (EVP_PKEY_get0_EC_KEY(pkey));
#else
	return (EVP_PKEY_get0(pkey));
#endif
}

EVP_PKEY *
ec_pk_to_EVP_PKEY(int nid, const unsigned char *xbuf, const unsigned char *ybuf,
    int len)
{
	BN_CTX		*bnctx = NULL;
	EC_KEY		*ec = NULL;
	EC_POINT	*q = NULL;
	EVP_PKEY	*pkey = NULL;
	BIGNUM		*x = NULL;
	BIGNUM		*y = NULL;
	const EC_GROUP	*g = NULL;
	int		 ok = -1;

	if ((bnctx = BN_CTX_new()) == NULL)
		goto fail;

	BN_CTX_start(bnctx);

	if ((x = BN_CTX_get(bnctx)) == NULL ||
	    (y = BN_CTX_get(bnctx)) == NULL)
		goto fail;

	if (BN_bin2bn(xbuf, len, x) == NULL ||
	    BN_bin2bn(ybuf, len, y) == NULL) {
		fido_log_debug("%s: BN_bin2bn", __func__);
		goto fail;
	}

	if ((ec = EC_KEY_new_by_curve_name(nid)) == NULL ||
	    (g = EC_KEY_get0_group(ec)) == NULL) {
		fido_log_debug("%s: EC_KEY init", __func__);
		goto fail;
	}

	if ((q = EC_POINT_new(g)) == NULL ||
	    EC_POINT_set_affine_coordinates_GFp(g, q, x, y, bnctx) == 0 ||
	    EC_KEY_set_public_key(ec, q) == 0) {
		fido_log_debug("%s: EC_KEY_set_public_key", __func__);
		goto fail;
	}

	if ((pkey = EVP_PKEY_new()) == NULL ||
	    EVP_PKEY_assign_EC_KEY(pkey, ec) == 0) {
		fido_log_debug("%s: EVP_PKEY_assign_EC_KEY", __func__);
		goto fail;
	}

	ec = NULL; /* at this point, ec belongs to evp */

	ok = 0;
fail:
	if (bnctx != NULL) {
		BN_CTX_end(bnctx);
		BN_CTX_free(bnctx);
	}

	if (ec != NULL)
		EC_KEY_free(ec);
	if (q != NULL)
		EC_POINT_free(q);

	if (ok < 0 && pkey != NULL) {
		EVP_PKEY_free(pkey);
		pkey = NULL;
	}

	return (pkey);
}

int
ec_pk_from_EC_KEY(int nid, const EC_KEY *ec, unsigned char *xbuf,
    unsigned char *ybuf, int len)
{
	BN_CTX		*bnctx = NULL;
	BIGNUM		*x = NULL;
	BIGNUM		*y = NULL;
	const EC_POINT	*q = NULL;
	EC_GROUP	*g = NULL;
	int		 ok = FIDO_ERR_INTERNAL;

	if ((q = EC_KEY_get0_public_key(ec)) == NULL ||
	    (g = EC_GROUP_new_by_curve_name(nid)) == NULL ||
	    (bnctx = BN_CTX_new()) == NULL)
		goto fail;

	BN_CTX_start(bnctx);

	if ((x = BN_CTX_get(bnctx)) == NULL ||
	    (y = BN_CTX_get(bnctx)) == NULL)
		goto fail;

	if (EC_POINT_is_on_curve(g, q, bnctx) != 1) {
		fido_log_debug("%s: EC_POINT_is_on_curve", __func__);
		ok = FIDO_ERR_INVALID_ARGUMENT;
		goto fail;
	}

	if (EC_POINT_get_affine_coordinates_GFp(g, q, x, y, bnctx) == 0) {
		fido_log_debug("%s: EC_POINT_get_affine_coordinates_GFp",
		    __func__);
		goto fail;
	}
	if (BN_bn2binpad(x, xbuf, len) != len ||
	    BN_bn2binpad(y, ybuf, len) != len) {
		fido_log_debug("%s: BN_bn2binpad", __func__);
		goto fail;
	}

	ok = FIDO_OK;
fail:
	EC_GROUP_free(g);

	if (bnctx != NULL) {
		BN_CTX_end(bnctx);
		BN_CTX_free(bnctx);
	}

	return (ok);
}

int
ecdsa_verify_sig(const fido_blob_t *dgst, EVP_PKEY *pkey,
    const fido_blob_t *sig)
{
	EVP_PKEY_CTX	*pctx = NULL;
	int		 ok = -1;

	if (EVP_PKEY_base_id(pkey) != EVP_PKEY_EC) {
		fido_log_debug("%s: EVP_PKEY_base_id", __func__);
		goto fail;
	}

	if ((pctx = EVP_PKEY_CTX_new(pkey, NULL)) == NULL ||
	    EVP_PKEY_verify_init(pctx) != 1 ||
	    EVP_PKEY_verify(pctx, sig->ptr, sig->len, dgst->ptr,
	    dgst->len) != 1) {
		fido_log_debug("%s: EVP_PKEY_verify", __func__);
		goto fail;
	}

	ok = 0;
fail:
	EVP_PKEY_CTX_free(pctx);

	return (ok);
}

int
ecdsa_pk_verify_sig(int cose_alg, const fido_blob_t *dgst, const void *pk,
    const fido_blob_t *sig)
{
	EVP_PKEY	*pkey;
	int		 ok;

	switch (cose_alg) {
	case COSE_ES256:
		pkey = es256_pk_to_EVP_PKEY(pk);
		break;
	case COSE_ES384:
		pkey = es384_pk_to_EVP_PKEY(pk);
		break;
	case COSE_ES512:
		pkey = es512_pk_to_EVP_PKEY(pk);
		break;
	default:
		return (-1);
	}

	if (pkey == NULL)
		return (-1);
	ok = ecdsa_verify_sig(dgst, pkey, sig);
	EVP_PKEY_free(pkey);

	return (ok);
}
