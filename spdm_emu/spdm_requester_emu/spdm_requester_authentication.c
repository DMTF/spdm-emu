/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/spdm-emu/blob/main/LICENSE.md
 **/

#include "spdm_requester_emu.h"

#if (LIBSPDM_ENABLE_CAPABILITY_CERT_CAP && LIBSPDM_ENABLE_CAPABILITY_CHAL_CAP)

extern void *m_spdm_context;

/**
 * This function sends GET_DIGEST, GET_CERTIFICATE, CHALLENGE
 * to authenticate the device.
 *
 * This function is combination of libspdm_get_digest, libspdm_get_certificate, libspdm_challenge.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  slot_mask                     The slots which deploy the CertificateChain.
 * @param  total_digest_buffer            A pointer to a destination buffer to store the digest buffer.
 * @param  slot_id                      The number of slot for the certificate chain.
 * @param  cert_chain_size                On input, indicate the size in bytes of the destination buffer to store the digest buffer.
 *                                     On output, indicate the size in bytes of the certificate chain.
 * @param  cert_chain                    A pointer to a destination buffer to store the certificate chain.
 * @param  measurement_hash_type          The type of the measurement hash.
 * @param  measurement_hash              A pointer to a destination buffer to store the measurement hash.
 *
 * @retval LIBSPDM_STATUS_SUCCESS               The authentication is got successfully.
 * @retval RETURN_DEVICE_ERROR          A device error occurs when communicates with the device.
 * @retval RETURN_SECURITY_VIOLATION    Any verification fails.
 **/
libspdm_return_t
spdm_authentication(void *context, uint8_t *slot_mask,
                    void *total_digest_buffer, uint8_t slot_id,
                    size_t *cert_chain_size, void *cert_chain,
                    uint8_t measurement_hash_type, void *measurement_hash)
{
    libspdm_return_t status;
    size_t cert_chain_buffer_size;
    uint8_t index;
    uint8_t requester_context[SPDM_REQ_CONTEXT_SIZE] = {
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};

    if ((m_exe_connection & EXE_CONNECTION_DIGEST) != 0) {
        status = spdm_requester_get_digest(context, NULL, slot_mask,
                                           total_digest_buffer);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            return status;
        }
        for (index = 1; index < SPDM_MAX_SLOT_COUNT; index++) {
            if ((*slot_mask & (1 << index)) != 0) {
                m_other_slot_id = index;
            }
        }
    }

    cert_chain_buffer_size = *cert_chain_size;

    if ((m_exe_connection & EXE_CONNECTION_CERT) != 0) {
        if (slot_id != 0xFF) {
            if (slot_id == 0) {
                status = spdm_requester_get_certificate_ex(
                    context, NULL, 0,
                    m_use_cert_block_len, cert_chain_size, cert_chain, NULL, NULL);
                if (LIBSPDM_STATUS_IS_ERROR(status)) {
                    return status;
                }
                if (status == LIBSPDM_STATUS_VERIF_NO_AUTHORITY) {
                    EMU_INFO("Slot %d: certificate chain matches no provisioned root "
                             "(LIBSPDM_STATUS_VERIF_NO_AUTHORITY), continuing\n", slot_id);
                }
                if (m_other_slot_id != 0) {
                    *cert_chain_size = cert_chain_buffer_size;
                    libspdm_zero_mem(cert_chain, cert_chain_buffer_size);
                    status = spdm_requester_get_certificate_ex(
                        context, NULL, m_other_slot_id,
                        m_use_cert_block_len, cert_chain_size, cert_chain, NULL, NULL);
                    if (LIBSPDM_STATUS_IS_ERROR(status)) {
                        return status;
                    }
                    if (status == LIBSPDM_STATUS_VERIF_NO_AUTHORITY) {
                        EMU_INFO("Slot %d: certificate chain matches no provisioned root "
                                 "(LIBSPDM_STATUS_VERIF_NO_AUTHORITY), continuing\n",
                                 m_other_slot_id);
                    }
                }
            } else {
                status = spdm_requester_get_certificate_ex(
                    context, NULL, slot_id,
                    m_use_cert_block_len, cert_chain_size, cert_chain, NULL, NULL);
                if (LIBSPDM_STATUS_IS_ERROR(status)) {
                    return status;
                }
                if (status == LIBSPDM_STATUS_VERIF_NO_AUTHORITY) {
                    EMU_INFO("Slot %d: certificate chain matches no provisioned root "
                             "(LIBSPDM_STATUS_VERIF_NO_AUTHORITY), continuing\n", slot_id);
                }
            }
        }
    }

    if ((m_exe_connection & EXE_CONNECTION_CHAL) != 0) {
        status = libspdm_challenge_ex2(context, NULL, slot_id, requester_context,
                                       measurement_hash_type, measurement_hash,
                                       NULL, NULL, NULL, NULL, NULL, NULL);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            return status;
        }
    }

    if ((m_exe_connection & EXE_CONNECTION_DIGEST) != 0) {
        status = spdm_requester_get_digest(context, NULL, slot_mask,
                                           total_digest_buffer);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            return status;
        }
    }

    if ((m_exe_connection & EXE_CONNECTION_CERT) != 0) {
        if (slot_id != 0xFF) {
            *cert_chain_size = cert_chain_buffer_size;
            status = spdm_requester_get_certificate_ex(
                context, NULL, slot_id,
                    m_use_cert_block_len, cert_chain_size, cert_chain, NULL, NULL);
            if (LIBSPDM_STATUS_IS_ERROR(status)) {
                return status;
            }
            if (status == LIBSPDM_STATUS_VERIF_NO_AUTHORITY) {
                EMU_INFO("Slot %d: certificate chain matches no provisioned root "
                         "(LIBSPDM_STATUS_VERIF_NO_AUTHORITY), continuing\n", slot_id);
            }
        }
    }

    if ((m_exe_connection & EXE_CONNECTION_DIGEST) != 0) {
        status = spdm_requester_get_digest(context, NULL, slot_mask,
                                           total_digest_buffer);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            return status;
        }
    }

    return LIBSPDM_STATUS_SUCCESS;
}

/**
 * This function executes SPDM authentication.
 *
 * @param[in]  spdm_context            The SPDM context for the device.
 **/
libspdm_return_t do_authentication_via_spdm(void)
{
    libspdm_return_t status;
    void *spdm_context;
    uint8_t slot_mask;
    uint8_t total_digest_buffer[LIBSPDM_MAX_HASH_SIZE * SPDM_MAX_SLOT_COUNT];
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];
    size_t cert_chain_size;
    uint8_t *cert_chain;

    spdm_context = m_spdm_context;

    cert_chain_size = get_cert_chain_buffer_size(spdm_context);
    cert_chain = (uint8_t *)calloc(1, cert_chain_size);
    if (cert_chain == NULL) {
        return LIBSPDM_STATUS_ACQUIRE_FAIL;
    }

    libspdm_zero_mem(total_digest_buffer, sizeof(total_digest_buffer));
    libspdm_zero_mem(measurement_hash, sizeof(measurement_hash));
    status = spdm_authentication(spdm_context, &slot_mask,
                                 &total_digest_buffer, m_use_slot_id,
                                 &cert_chain_size, cert_chain,
                                 m_use_measurement_summary_hash_type,
                                 measurement_hash);
    free(cert_chain);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        return status;
    }
    return LIBSPDM_STATUS_SUCCESS;
}

#endif /*(LIBSPDM_ENABLE_CAPABILITY_CERT_CAP && LIBSPDM_ENABLE_CAPABILITY_CHAL_CAP)*/
