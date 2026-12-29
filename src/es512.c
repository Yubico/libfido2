/*
 * Copyright (c) 2026 Yubico AB. All rights reserved.
 * Use of this source code is governed by a BSD-style
 * license that can be found in the LICENSE file.
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <openssl/obj_mac.h>

#include "fido.h"
#include "fido/es512.h"

int
es512_pk_decode(const cbor_item_t *item, es512_pk_t *k)
{
	return (ec_pk_decode(item, k->x, k->y, sizeof(k->x)));
}

es512_pk_t *
es512_pk_new(void)
{
	return (calloc(1, sizeof(es512_pk_t)));
}

void
es512_pk_free(es512_pk_t **pkp)
{
	es512_pk_t *pk;

	if (pkp == NULL || (pk = *pkp) == NULL)
		return;

	freezero(pk, sizeof(*pk));
	*pkp = NULL;
}

int
es512_pk_from_ptr(es512_pk_t *pk, const void *ptr, size_t len)
{
	const uint8_t	*p = ptr;
	EVP_PKEY	*pkey;

	if (len == sizeof(*pk))
		memcpy(pk, ptr, sizeof(*pk)); /* libfido2 x||y format */
	else if (len == sizeof(*pk) + 1 && *p == 0x04)
		memcpy(pk, ++p, sizeof(*pk)); /* uncompressed format */
	else
		return (FIDO_ERR_INVALID_ARGUMENT);

	if ((pkey = es512_pk_to_EVP_PKEY(pk)) == NULL) {
		fido_log_debug("%s: es512_pk_to_EVP_PKEY", __func__);
		explicit_bzero(pk, sizeof(*pk));
		return (FIDO_ERR_INVALID_ARGUMENT);
	}

	EVP_PKEY_free(pkey);

	return (FIDO_OK);
}

EVP_PKEY *
es512_pk_to_EVP_PKEY(const es512_pk_t *k)
{
	return (ec_pk_to_EVP_PKEY(NID_secp521r1, k->x, k->y, sizeof(k->x)));
}

int
es512_pk_from_EC_KEY(es512_pk_t *pk, const EC_KEY *ec)
{
	return (ec_pk_from_EC_KEY(NID_secp521r1, ec, pk->x, pk->y,
	    sizeof(pk->x)));
}

int
es512_pk_from_EVP_PKEY(es512_pk_t *pk, const EVP_PKEY *pkey)
{
	const EC_KEY *ec;

	if ((ec = ec_get0_key(pkey)) == NULL)
		return (FIDO_ERR_INVALID_ARGUMENT);

	return (es512_pk_from_EC_KEY(pk, ec));
}
