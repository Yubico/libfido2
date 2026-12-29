/*
 * Copyright (c) 2022 Yubico AB. All rights reserved.
 * Use of this source code is governed by a BSD-style
 * license that can be found in the LICENSE file.
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <openssl/obj_mac.h>

#include "fido.h"
#include "fido/es384.h"

int
es384_pk_decode(const cbor_item_t *item, es384_pk_t *k)
{
	return (ec_pk_decode(item, k->x, k->y, sizeof(k->x)));
}

es384_pk_t *
es384_pk_new(void)
{
	return (calloc(1, sizeof(es384_pk_t)));
}

void
es384_pk_free(es384_pk_t **pkp)
{
	es384_pk_t *pk;

	if (pkp == NULL || (pk = *pkp) == NULL)
		return;

	freezero(pk, sizeof(*pk));
	*pkp = NULL;
}

int
es384_pk_from_ptr(es384_pk_t *pk, const void *ptr, size_t len)
{
	const uint8_t	*p = ptr;
	EVP_PKEY	*pkey;

	if (len < sizeof(*pk))
		return (FIDO_ERR_INVALID_ARGUMENT);

	if (len == sizeof(*pk) + 1 && *p == 0x04)
		memcpy(pk, ++p, sizeof(*pk)); /* uncompressed format */
	else
		memcpy(pk, ptr, sizeof(*pk)); /* libfido2 x||y format */

	if ((pkey = es384_pk_to_EVP_PKEY(pk)) == NULL) {
		fido_log_debug("%s: es384_pk_to_EVP_PKEY", __func__);
		explicit_bzero(pk, sizeof(*pk));
		return (FIDO_ERR_INVALID_ARGUMENT);
	}

	EVP_PKEY_free(pkey);

	return (FIDO_OK);
}

EVP_PKEY *
es384_pk_to_EVP_PKEY(const es384_pk_t *k)
{
	return (ec_pk_to_EVP_PKEY(NID_secp384r1, k->x, k->y, sizeof(k->x)));
}

int
es384_pk_from_EC_KEY(es384_pk_t *pk, const EC_KEY *ec)
{
	return (ec_pk_from_EC_KEY(NID_secp384r1, ec, pk->x, pk->y,
	    sizeof(pk->x)));
}

int
es384_pk_from_EVP_PKEY(es384_pk_t *pk, const EVP_PKEY *pkey)
{
	const EC_KEY *ec;

	if ((ec = ec_get0_key(pkey)) == NULL)
		return (FIDO_ERR_INVALID_ARGUMENT);

	return (es384_pk_from_EC_KEY(pk, ec));
}
