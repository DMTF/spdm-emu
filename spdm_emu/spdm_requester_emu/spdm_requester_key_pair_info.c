/**
 *  Copyright Notice:
 *  Copyright 2024 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/spdm-emu/blob/main/LICENSE.md
 **/

#include "spdm_requester_emu.h"

#if LIBSPDM_ENABLE_CAPABILITY_GET_KEY_PAIR_INFO_CAP

extern void *m_spdm_context;

/**
 * This function executes SPDM get_key_pair_info.
 *
 * @param[in]  spdm_context            The SPDM context for the device.
 **/
libspdm_return_t do_get_key_pair_info_via_spdm(const uint32_t *session_id)
{
    libspdm_return_t status;
    void *spdm_context;

    uint8_t key_pair_id;
    uint8_t total_key_pairs;
    uint16_t capabilities;
    uint16_t key_usage_capabilities;
    uint16_t current_key_usage;
    uint32_t asym_algo_capabilities;
    uint32_t current_asym_algo;
    uint32_t pqc_asym_algo_capabilities;
    uint32_t current_pqc_asym_algo;
    uint16_t public_key_info_len;
    uint8_t assoc_cert_slot_mask;
    uint8_t public_key_info[SPDM_MAX_PUBLIC_KEY_INFO_LEN];

    spdm_context = m_spdm_context;

    key_pair_id = 1;
    public_key_info_len = SPDM_MAX_PUBLIC_KEY_INFO_LEN;

    status = libspdm_get_key_pair_info(spdm_context, session_id,
                                       key_pair_id, &total_key_pairs,
                                       &capabilities,
                                       &key_usage_capabilities,
                                       &current_key_usage,
                                       &asym_algo_capabilities,
                                       &current_asym_algo,
                                       &pqc_asym_algo_capabilities,
                                       &current_pqc_asym_algo,
                                       &assoc_cert_slot_mask,
                                       &public_key_info_len,
                                       public_key_info);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        return status;
    }

    return LIBSPDM_STATUS_SUCCESS;
}

#endif /*LIBSPDM_ENABLE_CAPABILITY_GET_KEY_PAIR_INFO_CAP*/

#if LIBSPDM_ENABLE_CAPABILITY_SET_KEY_PAIR_INFO_CAP

extern void *m_spdm_context;

#if LIBSPDM_ENABLE_CAPABILITY_GET_KEY_PAIR_INFO_CAP
/* The CurrentAsymAlgo bit of KEY_PAIR_INFO for a negotiated BaseAsymAlgo. */
static uint32_t get_key_pair_asym_algo(uint32_t base_asym_algo)
{
    switch (base_asym_algo) {
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048:
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_2048:
        return SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048;
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_3072:
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_3072:
        return SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA3072;
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_4096:
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_4096:
        return SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA4096;
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256:
        return SPDM_KEY_PAIR_ASYM_ALGO_CAP_ECC256;
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P384:
        return SPDM_KEY_PAIR_ASYM_ALGO_CAP_ECC384;
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P521:
        return SPDM_KEY_PAIR_ASYM_ALGO_CAP_ECC521;
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_SM2_ECC_SM2_P256:
        return SPDM_KEY_PAIR_ASYM_ALGO_CAP_SM2;
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_EDDSA_ED25519:
        return SPDM_KEY_PAIR_ASYM_ALGO_CAP_ED25519;
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_EDDSA_ED448:
        return SPDM_KEY_PAIR_ASYM_ALGO_CAP_ED448;
    default:
        return 0;
    }
}

/*
 * Find a key pair that SET_KEY_PAIR_INFO can disconnect from its slots and erase without breaking
 * this connection: no slot uses it as DIGESTS reported, and, as DIGESTS reports KeyPairIDs only on
 * a multi-key connection, its current algorithm is not the negotiated one. The Responder clears
 * the KeyPairID and key usage of every slot that uses the key pair it changes, so changing the key
 * pair of the slot in use leaves that slot with no KeyExUse.
 *
 * Returns LIBSPDM_STATUS_SUCCESS with key_pair_id 0 if every key pair may be in use.
 */
static libspdm_return_t find_unused_key_pair(void *spdm_context, const uint32_t *session_id,
                                             uint8_t *key_pair_id)
{
    libspdm_return_t status;
    libspdm_data_parameter_t parameter;
    size_t data_size;
    uint8_t slot_id;
    uint8_t slot_key_pair_id;
    uint8_t used_key_pair_ids[SPDM_MAX_SLOT_COUNT];
    uint32_t used_asym_algo;
    bool in_use;

    uint8_t id;
    uint8_t total_key_pairs;
    uint16_t capabilities;
    uint16_t key_usage_capabilities;
    uint16_t current_key_usage;
    uint32_t asym_algo_capabilities;
    uint32_t current_asym_algo;
    uint32_t pqc_asym_algo_capabilities;
    uint32_t current_pqc_asym_algo;
    uint16_t public_key_info_len;
    uint8_t assoc_cert_slot_mask;
    uint8_t public_key_info[SPDM_MAX_PUBLIC_KEY_INFO_LEN];

    for (slot_id = 0; slot_id < SPDM_MAX_SLOT_COUNT; slot_id++) {
        libspdm_zero_mem(&parameter, sizeof(parameter));
        parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;
        parameter.additional_data[0] = slot_id;
        slot_key_pair_id = 0;
        data_size = sizeof(slot_key_pair_id);
        if (LIBSPDM_STATUS_IS_ERROR(libspdm_get_data(spdm_context, LIBSPDM_DATA_PEER_KEY_PAIR_ID,
                                                     &parameter, &slot_key_pair_id,
                                                     &data_size))) {
            slot_key_pair_id = 0;
        }
        used_key_pair_ids[slot_id] = slot_key_pair_id;
    }
    used_asym_algo = get_key_pair_asym_algo(m_use_asym_algo);

    *key_pair_id = 0;
    total_key_pairs = 1;
    for (id = 1; id <= total_key_pairs; id++) {
        public_key_info_len = SPDM_MAX_PUBLIC_KEY_INFO_LEN;
        status = libspdm_get_key_pair_info(spdm_context, session_id,
                                           id, &total_key_pairs,
                                           &capabilities,
                                           &key_usage_capabilities,
                                           &current_key_usage,
                                           &asym_algo_capabilities,
                                           &current_asym_algo,
                                           &pqc_asym_algo_capabilities,
                                           &current_pqc_asym_algo,
                                           &assoc_cert_slot_mask,
                                           &public_key_info_len,
                                           public_key_info);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            return status;
        }
        in_use = ((current_asym_algo & used_asym_algo) != 0) ||
                 ((current_pqc_asym_algo & m_use_pqc_asym_algo) != 0);
        for (slot_id = 0; slot_id < SPDM_MAX_SLOT_COUNT; slot_id++) {
            if (used_key_pair_ids[slot_id] == id) {
                in_use = true;
            }
        }
        if (!in_use) {
            *key_pair_id = id;
            break;
        }
    }

    return LIBSPDM_STATUS_SUCCESS;
}
#endif /*LIBSPDM_ENABLE_CAPABILITY_GET_KEY_PAIR_INFO_CAP*/

/**
 * This function executes SPDM set_key_pair_info.
 *
 * @param[in]  spdm_context            The SPDM context for the device.
 **/
libspdm_return_t do_set_key_pair_info_via_spdm(const uint32_t *session_id)
{
    libspdm_return_t status;
    void *spdm_context;

    uint8_t key_pair_id;
    uint8_t operation;
    uint16_t desired_key_usage;
    uint32_t desired_asym_algo;
    uint32_t desired_pqc_asym_algo;
    uint8_t desired_assoc_cert_slot_mask;

    spdm_context = m_spdm_context;

#if LIBSPDM_ENABLE_CAPABILITY_GET_KEY_PAIR_INFO_CAP
    status = find_unused_key_pair(spdm_context, session_id, &key_pair_id);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        return status;
    }
    if (key_pair_id == 0) {
        printf("SET_KEY_PAIR_INFO skipped: every key pair may be in use\n");
        return LIBSPDM_STATUS_SUCCESS;
    }
#else
    key_pair_id = 1;
#endif /*LIBSPDM_ENABLE_CAPABILITY_GET_KEY_PAIR_INFO_CAP*/

    /*change: disconnect the association with the slot*/
    operation = SPDM_SET_KEY_PAIR_INFO_CHANGE_OPERATION;
    desired_key_usage = 0;
    desired_asym_algo = 0;
    desired_pqc_asym_algo = 0;
    desired_assoc_cert_slot_mask = 0;

    status = libspdm_set_key_pair_info(spdm_context, session_id,
                                       key_pair_id, operation,
                                       desired_key_usage,
                                       desired_asym_algo,
                                       desired_pqc_asym_algo,
                                       desired_assoc_cert_slot_mask);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        return status;
    }

    /*erase*/
    operation = SPDM_SET_KEY_PAIR_INFO_ERASE_OPERATION;
    desired_key_usage = 0;
    desired_asym_algo = 0;
    desired_pqc_asym_algo = 0;
    desired_assoc_cert_slot_mask = 0;

    status = libspdm_set_key_pair_info(spdm_context, session_id,
                                       key_pair_id, operation,
                                       desired_key_usage,
                                       desired_asym_algo,
                                       desired_pqc_asym_algo,
                                       desired_assoc_cert_slot_mask);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        return status;
    }

    return LIBSPDM_STATUS_SUCCESS;
}

#endif /*LIBSPDM_ENABLE_CAPABILITY_SET_KEY_PAIR_INFO_CAP*/
