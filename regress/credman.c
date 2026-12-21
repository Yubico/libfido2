/* SPDX-License-Identifier: BSD-2-Clause */

#undef NDEBUG

#include <assert.h>
#include <string.h>

#define _FIDO_INTERNAL
#include <fido.h>
#include <fido/credman.h>

/* SHA-256 of "example.com". */
static const uint8_t rp_id_hash[] = {
	0xa3, 0x79, 0xa6, 0xf6, 0xee, 0xaf, 0xb9, 0xa5,
	0x5e, 0x37, 0x8c, 0x11, 0x80, 0x34, 0xe2, 0x75,
	0x1e, 0x68, 0x2f, 0xab, 0x9f, 0x2d, 0x30, 0xab,
	0x13, 0xd2, 0x12, 0x55, 0x86, 0xce, 0x19, 0x47,
};

static int
tx(fido_dev_t *dev, uint8_t cmd, const unsigned char *buf, size_t len)
{
	/* enumerateCredentialsBegin with a 32-byte rpIDHash. */
	const uint8_t prefix[] = {
		CTAP_CBOR_CRED_MGMT, 0xa4, 0x01, 0x04, 0x02, 0xa1, 0x01,
		0x58, 0x20,
	};

	(void)dev;
	assert(cmd == CTAP_CMD_CBOR);
	assert(len >= sizeof(prefix) + sizeof(rp_id_hash));
	assert(memcmp(buf, prefix, sizeof(prefix)) == 0);
	assert(memcmp(buf + sizeof(prefix), rp_id_hash, sizeof(rp_id_hash)) == 0);

	return (0);
}

static int
rx(fido_dev_t *dev, uint8_t cmd, unsigned char *buf, size_t len, int ms)
{
	/* One credential with ID 0x42. */
	const uint8_t reply[] = {
		0x00, 0xa2, 0x07, 0xa1, 0x62, 'i', 'd', 0x41, 0x42, 0x09, 0x01,
	};

	(void)dev;
	(void)ms;
	assert(cmd == CTAP_CMD_CBOR);
	assert(len >= sizeof(reply));
	memcpy(buf, reply, sizeof(reply));

	return (int)sizeof(reply);
}

static void
check_rk(const fido_credman_rk_t *rk)
{
	const fido_cred_t *cred;

	assert(fido_credman_rk_count(rk) == 1);
	assert((cred = fido_credman_rk(rk, 0)) != NULL);
	assert(fido_cred_id_len(cred) == 1);
	assert(fido_cred_id_ptr(cred)[0] == 0x42);
}

int
main(void)
{
	const fido_dev_transport_t transport = { rx, tx };
	const uint8_t token[32] = { 0 };
	fido_credman_rk_t *rk;
	fido_dev_t *dev;

	fido_init(0);
	assert((dev = fido_dev_new()) != NULL);
	assert((rk = fido_credman_rk_new()) != NULL);
	assert(fido_dev_set_transport_functions(dev, &transport) == FIDO_OK);
	fido_dev_force_fido2(dev);
	dev->flags |= FIDO_DEV_CREDMAN | FIDO_DEV_PIN_PROTOCOL1;
	assert(fido_dev_set_puat(dev, token, sizeof(token)) == FIDO_OK);

	assert(fido_credman_get_dev_rk_by_hash(dev, NULL, 32, rk, NULL) ==
	    FIDO_ERR_INVALID_ARGUMENT);
	assert(fido_credman_get_dev_rk_by_hash(dev, rp_id_hash, 31, rk, NULL) ==
	    FIDO_ERR_INVALID_ARGUMENT);
	assert(fido_credman_get_dev_rk_by_hash(dev, rp_id_hash, 33, rk, NULL) ==
	    FIDO_ERR_INVALID_ARGUMENT);

	assert(fido_credman_get_dev_rk_by_hash(dev, rp_id_hash,
	    sizeof(rp_id_hash), rk, NULL) == FIDO_OK);
	check_rk(rk);
	assert(fido_credman_get_dev_rk(dev, "example.com", rk, NULL) == FIDO_OK);
	check_rk(rk);

	fido_credman_rk_free(&rk);
	fido_dev_free(&dev);

	return (0);
}
