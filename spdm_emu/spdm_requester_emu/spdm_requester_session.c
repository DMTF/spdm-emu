/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/spdm-emu/blob/main/LICENSE.md
 **/

#include "spdm_requester_emu.h"

extern void *m_spdm_context;

#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP || LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)

extern SOCKET m_socket;

bool communicate_platform_data(SOCKET socket, uint32_t command,
                               const uint8_t *send_buffer, size_t bytes_to_send,
                               uint32_t *response,
                               size_t *bytes_to_receive,
                               uint8_t *receive_buffer);

#if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP
libspdm_return_t do_measurement_via_spdm(const uint32_t *session_id);
#endif /*LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP*/

#if LIBSPDM_ENABLE_CAPABILITY_MEL_CAP
libspdm_return_t do_measurement_mel_via_spdm(const uint32_t *session_id);
#endif /*LIBSPDM_ENABLE_CAPABILITY_MEL_CAP*/

#if LIBSPDM_ENABLE_CAPABILITY_ENDPOINT_INFO_CAP
libspdm_return_t do_get_endpoint_info_via_spdm(const uint32_t *session_id);
#endif /*LIBSPDM_ENABLE_CAPABILITY_ENDPOINT_INFO_CAP*/

#if LIBSPDM_ENABLE_CAPABILITY_GET_KEY_PAIR_INFO_CAP
libspdm_return_t do_get_key_pair_info_via_spdm(const uint32_t *session_id);
#endif /*LIBSPDM_ENABLE_CAPABILITY_GET_KEY_PAIR_INFO_CAP*/

#if LIBSPDM_ENABLE_CAPABILITY_SET_KEY_PAIR_INFO_CAP
libspdm_return_t do_set_key_pair_info_via_spdm(const uint32_t *session_id);
#endif /*LIBSPDM_ENABLE_CAPABILITY_SET_KEY_PAIR_INFO_CAP*/

libspdm_return_t pci_doe_process_session_message(void *spdm_context, uint32_t session_id);
libspdm_return_t mctp_process_session_message(void *spdm_context, uint32_t session_id);
libspdm_return_t do_certificate_provising_via_spdm(uint32_t* session_id);

libspdm_return_t do_app_session_via_spdm(uint32_t session_id)
{
    libspdm_return_t status = LIBSPDM_STATUS_SUCCESS;
    if (m_use_transport_layer == SOCKET_TRANSPORT_TYPE_PCI_DOE) {
        status = pci_doe_process_session_message (m_spdm_context, session_id);
    }

    if (m_use_transport_layer == SOCKET_TRANSPORT_TYPE_MCTP) {
        status = mctp_process_session_message (m_spdm_context, session_id);
    }

    return status;
}

libspdm_return_t get_digest_cert_in_session(const uint32_t *session_id)
{
    libspdm_return_t status;
    void *spdm_context;
    uint8_t slot_mask;
    uint8_t total_digest_buffer[LIBSPDM_MAX_HASH_SIZE * SPDM_MAX_SLOT_COUNT];
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];
    size_t cert_chain_size;
    uint8_t *cert_chain;

    spdm_context = m_spdm_context;
    libspdm_zero_mem(total_digest_buffer, sizeof(total_digest_buffer));
    libspdm_zero_mem(measurement_hash, sizeof(measurement_hash));

    if ((m_exe_session & EXE_SESSION_DIGEST) != 0) {
        status = libspdm_get_digest(spdm_context, session_id, &slot_mask, total_digest_buffer);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            return status;
        }
    }
    if ((m_exe_session & EXE_SESSION_CERT) != 0) {
        if (m_use_slot_id != 0xFF) {
            cert_chain_size = get_cert_chain_buffer_size(spdm_context);
            cert_chain = (uint8_t *)calloc(1, cert_chain_size);
            if (cert_chain == NULL) {
                return LIBSPDM_STATUS_ACQUIRE_FAIL;
            }
            status = libspdm_get_certificate_ex(
                spdm_context, session_id, m_use_slot_id, m_use_cert_block_len,
                &cert_chain_size, cert_chain, NULL, 0);
            free(cert_chain);
            if (LIBSPDM_STATUS_IS_ERROR(status)) {
                return status;
            }
            if (status == LIBSPDM_STATUS_VERIF_NO_AUTHORITY) {
                EMU_INFO("Slot %d: certificate chain matches no provisioned root "
                         "(LIBSPDM_STATUS_VERIF_NO_AUTHORITY), continuing\n", m_use_slot_id);
            }
        }
    }

    return status;
}

libspdm_return_t do_session_via_spdm(bool use_psk)
{
    void *spdm_context;
    libspdm_return_t status;
    uint32_t session_id;
    uint8_t heartbeat_period;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];
    size_t response_size;
    bool result;
    uint32_t response;

    spdm_context = m_spdm_context;

    heartbeat_period = 0;
    libspdm_zero_mem(measurement_hash, sizeof(measurement_hash));
    status = libspdm_start_session(spdm_context, use_psk,
                                   LIBSPDM_TEST_PSK_HINT_STRING,
                                   sizeof(LIBSPDM_TEST_PSK_HINT_STRING),
                                   m_use_measurement_summary_hash_type,
                                   m_use_slot_id, m_session_policy, &session_id,
                                   &heartbeat_period, measurement_hash);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        EMU_ERR("libspdm_start_session - %x\n", (uint32_t)status);
        return status;
    }

    if ((m_exe_session & EXE_SESSION_APP) != 0) {
        status = do_app_session_via_spdm(session_id);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            EMU_ERR("do_app_session_via_spdm - %x\n", (uint32_t)status);
            return status;
        }
    }

    if ((m_exe_session & EXE_SESSION_HEARTBEAT) != 0) {
        status = libspdm_heartbeat(spdm_context, session_id);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            EMU_ERR("libspdm_heartbeat - %x\n", (uint32_t)status);
        }
    }

    if ((m_exe_session & EXE_SESSION_KEY_UPDATE) != 0) {
        switch (m_use_key_update_action) {
        case LIBSPDM_KEY_UPDATE_ACTION_REQUESTER:
            status =
                libspdm_key_update(spdm_context, session_id, true);
            if (LIBSPDM_STATUS_IS_ERROR(status)) {
                EMU_ERR("libspdm_key_update - %x\n",
                       (uint32_t)status);
            }
            break;

        case LIBSPDM_KEY_UPDATE_ACTION_MAX:
            status = libspdm_key_update(spdm_context, session_id,
                                        false);
            if (LIBSPDM_STATUS_IS_ERROR(status)) {
                EMU_ERR("libspdm_key_update - %x\n",
                       (uint32_t)status);
            }
            break;

        case LIBSPDM_KEY_UPDATE_ACTION_RESPONDER:
            response_size = 0;
            result = communicate_platform_data(
                m_socket,
                SOCKET_SPDM_COMMAND_OOB_ENCAP_KEY_UPDATE, (const uint8_t *)&session_id,
                sizeof(session_id), &response, &response_size, NULL);
            if (!result) {
                EMU_ERR("communicate_platform_data - SOCKET_SPDM_COMMAND_OOB_ENCAP_KEY_UPDATE fail\n");
            } else {
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) || (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP)
                status = libspdm_send_receive_encap_request(
                    spdm_context, &session_id);
                if (LIBSPDM_STATUS_IS_ERROR(status)) {
                    EMU_ERR("libspdm_send_receive_encap_request - libspdm_key_update - %x\n",
                           (uint32_t)status);
                }
#endif
            }
            break;

        default:
            LIBSPDM_ASSERT(false);
            break;
        }
    }

#if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP
    if ((m_exe_session & EXE_SESSION_MEAS) != 0) {
        status = do_measurement_via_spdm(&session_id);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            EMU_ERR("do_measurement_via_spdm - %x\n",
                   (uint32_t)status);
        }
    }
#endif /*LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP*/

#if LIBSPDM_ENABLE_CAPABILITY_MEL_CAP
    if (((m_exe_session & EXE_SESSION_MEL) != 0) && (m_use_version >= SPDM_MESSAGE_VERSION_13)) {
        status = do_measurement_mel_via_spdm(&session_id);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            EMU_ERR("do_measurement_mel_via_spdm - %x\n",
                   (uint32_t)status);
        }
    }
#endif /*LIBSPDM_ENABLE_CAPABILITY_MEL_CAP*/

#if LIBSPDM_ENABLE_CAPABILITY_ENDPOINT_INFO_CAP
    if ((m_exe_session & EXE_SESSION_EP_INFO) != 0 &&
        (m_use_version >= SPDM_MESSAGE_VERSION_13)) {
        status = do_get_endpoint_info_via_spdm(&session_id);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            EMU_ERR("do_get_endpoint_info_via_spdm - %x\n",
                   (uint32_t)status);
        }
    }
#endif /*LIBSPDM_ENABLE_CAPABILITY_ENDPOINT_INFO_CAP*/

#if LIBSPDM_ENABLE_CAPABILITY_GET_KEY_PAIR_INFO_CAP
    if (((m_exe_session & EXE_SESSION_GET_KEY_PAIR_INFO) != 0) &&
        (m_use_version >= SPDM_MESSAGE_VERSION_13)) {
        status = do_get_key_pair_info_via_spdm(&session_id);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            EMU_ERR("do_get_key_pair_info_via_spdm - %x\n",
                   (uint32_t)status);
        }
    }
#endif /* LIBSPDM_ENABLE_CAPABILITY_GET_KEY_PAIR_INFO_CAP */

#if LIBSPDM_ENABLE_CAPABILITY_SET_KEY_PAIR_INFO_CAP
    if (((m_exe_session & EXE_SESSION_SET_KEY_PAIR_INFO) != 0) &&
        (m_use_version >= SPDM_MESSAGE_VERSION_13)) {
        status = do_set_key_pair_info_via_spdm(&session_id);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            EMU_ERR("do_set_key_pair_info_via_spdm - %x\n",
                   (uint32_t)status);
        }
    }
#endif /* LIBSPDM_ENABLE_CAPABILITY_SET_KEY_PAIR_INFO_CAP */

#if (LIBSPDM_ENABLE_CAPABILITY_CERT_CAP && LIBSPDM_ENABLE_CAPABILITY_CHAL_CAP)
    status = get_digest_cert_in_session(&session_id);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        EMU_ERR("get_digest_cert_in_session - %x\n",
               (uint32_t)status);
    }
#endif

    if (m_use_version >= SPDM_MESSAGE_VERSION_12) {
        status = do_certificate_provising_via_spdm(&session_id);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            EMU_ERR("do_certificate_provising_via_spdm - %x\n",
                   (uint32_t)status);
            return status;
        }
    }

    if ((m_exe_session & EXE_SESSION_NO_END) == 0) {
        status = libspdm_stop_session(spdm_context, session_id,
                                      m_end_session_attributes);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            EMU_ERR("libspdm_stop_session - %x\n", (uint32_t)status);
            return status;
        }
    }

    return status;
}

#endif /*(LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP || LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)*/

#if LIBSPDM_ENABLE_CAPABILITY_SET_CERT_CAP
/*
 * Return the KeyPairID that DIGESTS reported for the slot. SET_CERTIFICATE names the key pair that
 * the certificate chain belongs to, and the chain set here is the slot's own, so the Responder,
 * which records the KeyPairID for the slot, keeps the slot on its key pair. Return 1, as sent
 * before, if DIGESTS has not reported a KeyPairID for the slot.
 */
static uint8_t get_slot_key_pair_id(void *spdm_context, uint8_t slot_id)
{
    libspdm_data_parameter_t parameter;
    uint8_t key_pair_id;
    size_t data_size;

    libspdm_zero_mem(&parameter, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;
    parameter.additional_data[0] = slot_id;
    key_pair_id = 0;
    data_size = sizeof(key_pair_id);
    if (LIBSPDM_STATUS_IS_ERROR(libspdm_get_data(spdm_context, LIBSPDM_DATA_PEER_KEY_PAIR_ID,
                                                 &parameter, &key_pair_id, &data_size)) ||
        (key_pair_id == 0)) {
        return 1;
    }
    return key_pair_id;
}
#endif /*LIBSPDM_ENABLE_CAPABILITY_SET_CERT_CAP*/

/*
 * These function implements the request and response messages used for provisioning a device with certificate chains.
 * Provisioning of Slot 0 should be only done in a secure environment (such as a secure manufacturing environment)
 */
libspdm_return_t do_certificate_provising_via_spdm(uint32_t* session_id)
{
    void *spdm_context;

#if (LIBSPDM_ENABLE_CAPABILITY_SET_CERT_CAP) || (LIBSPDM_ENABLE_CAPABILITY_CSR_CAP)
    libspdm_data_parameter_t parameter;
    bool multi_key_conn_rsp;
#endif /*(LIBSPDM_ENABLE_CAPABILITY_SET_CERT_CAP) || (LIBSPDM_ENABLE_CAPABILITY_CSR_CAP)*/

#if LIBSPDM_ENABLE_CAPABILITY_SET_CERT_CAP
    void *cert_chain_to_set;
    size_t cert_chain_size_to_set;
    uint8_t slot_id;
    uint8_t set_cert_key_pair_id;
    bool res;
    uint32_t data32;
    size_t  data32_size;

    cert_chain_to_set = NULL;
    cert_chain_size_to_set = 0;
#endif /*LIBSPDM_ENABLE_CAPABILITY_SET_CERT_CAP*/

#if LIBSPDM_ENABLE_CAPABILITY_CSR_CAP
    uint8_t csr_form_get[LIBSPDM_MAX_CSR_SIZE];
    size_t csr_len;
    size_t data_size;
    uint8_t key_pair_id;
    uint8_t request_attribute;
#endif /*LIBSPDM_ENABLE_CAPABILITY_CSR_CAP*/

    libspdm_return_t status;
    spdm_context = m_spdm_context;

#if LIBSPDM_ENABLE_CAPABILITY_CSR_CAP

    /*get csr*/
    csr_len = LIBSPDM_MAX_CSR_SIZE;
    libspdm_zero_mem(csr_form_get, sizeof(csr_form_get));
    if ((m_exe_connection & EXE_CONNECTION_GET_CSR) != 0) {
        libspdm_zero_mem(&parameter, sizeof(parameter));
        parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;
        data_size = sizeof(multi_key_conn_rsp);
        libspdm_get_data(spdm_context, LIBSPDM_DATA_MULTI_KEY_CONN_RSP, &parameter,
                         &multi_key_conn_rsp, &data_size);

        /* In a multi-key connection the request shall carry a KeyPairID and a certificate model;
         * otherwise both shall be 0 (the pre-1.3 GET_CSR behavior). The merged libspdm_get_csr
         * carries the SPDM 1.3 parameters directly. */
        if (!multi_key_conn_rsp) {
            request_attribute = 0;
            key_pair_id = 0;
        } else {
            request_attribute = SPDM_CERTIFICATE_INFO_CERT_MODEL_DEVICE_CERT;
            key_pair_id = 1;
        }
        status = libspdm_get_csr(spdm_context, NULL, NULL, 0, NULL, 0, csr_form_get,
                                 &csr_len, request_attribute, key_pair_id, NULL);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            EMU_ERR("libspdm_get_csr - %x\n", (uint32_t)status);
            return status;
        }
    }

#endif /*LIBSPDM_ENABLE_CAPABILITY_CSR_CAP*/

#if LIBSPDM_ENABLE_CAPABILITY_SET_CERT_CAP
    libspdm_zero_mem(&parameter, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;
    data32_size = sizeof(data32);
    libspdm_get_data(spdm_context, LIBSPDM_DATA_CAPABILITY_FLAGS, &parameter,
                     &data32, &data32_size);

    if (m_use_asym_algo != 0) {
        if ((data32 & SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ALIAS_CERT_CAP) == 0) {
            res = libspdm_read_responder_public_certificate_chain(m_use_hash_algo,
                                                                m_use_asym_algo,
                                                                &cert_chain_to_set,
                                                                &cert_chain_size_to_set,
                                                                NULL, NULL);
        } else {
            res = libspdm_read_responder_public_certificate_chain_alias_cert_till_dev_cert_ca(
                m_use_hash_algo,
                m_use_asym_algo,
                &cert_chain_to_set,
                &cert_chain_size_to_set,
                NULL, NULL);
        }
    }
    if (m_use_pqc_asym_algo != 0) {
        if ((data32 & SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ALIAS_CERT_CAP) == 0) {
            res = libspdm_read_pqc_responder_public_certificate_chain(m_use_hash_algo,
                                                                      m_use_pqc_asym_algo,
                                                                      &cert_chain_to_set,
                                                                      &cert_chain_size_to_set,
                                                                      NULL, NULL);
        } else {
            res = libspdm_read_pqc_responder_public_certificate_chain_alias_cert_till_dev_cert_ca(
                m_use_hash_algo,
                m_use_pqc_asym_algo,
                &cert_chain_to_set,
                &cert_chain_size_to_set,
                NULL, NULL);
        }
    }
    if ((m_use_asym_algo != 0) || (m_use_pqc_asym_algo != 0)) {
        if (!res) {
            EMU_ERR("set certificate :read_responder_public_certificate_chain fail!\n");
            free(cert_chain_to_set);
            return LIBSPDM_STATUS_INVALID_CERT;
        }
    }

    /*set_certificate for slot_id:0 in secure environment*/
    if ((m_exe_connection & EXE_CONNECTION_SET_CERT) != 0) {
        slot_id = 0;

        if (multi_key_conn_rsp) {
            set_cert_key_pair_id = get_slot_key_pair_id(spdm_context, slot_id);
            /* With ALIAS_CERT_CAP the chain is the AliasCert partial chain. */
            status = libspdm_set_certificate_ex(
                spdm_context, NULL, slot_id, cert_chain_to_set, cert_chain_size_to_set,
                (((data32 & SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ALIAS_CERT_CAP) != 0) ?
                 SPDM_CERTIFICATE_INFO_CERT_MODEL_ALIAS_CERT :
                 SPDM_CERTIFICATE_INFO_CERT_MODEL_DEVICE_CERT) <<
                SPDM_SET_CERTIFICATE_REQUEST_ATTRIBUTES_CERT_MODEL_OFFSET, set_cert_key_pair_id);
        } else {
            status = libspdm_set_certificate(spdm_context, NULL, slot_id,
                                             cert_chain_to_set, cert_chain_size_to_set);
        }
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            EMU_ERR("libspdm_set_certificate - %x\n",
                   (uint32_t)status);
            free(cert_chain_to_set);
            return status;
        }
    }

    /*set_certificate for slot_id:m_other_slot_id in secure session*/
    if (session_id != NULL) {
        if ((m_exe_session & EXE_SESSION_SET_CERT) != 0) {
            if (m_other_slot_id != 0) {
                slot_id = m_other_slot_id;

                /* m_other_slot_id may be a slot whose leaf key differs from slot 0 (e.g. slot 4 in
                 * the multi-key example uses end_responder4). Provision that slot with its OWN
                 * certificate chain: a current libspdm refreshes the live served chain on
                 * SET_CERTIFICATE, so writing the slot-0 chain here would leave the served cert
                 * inconsistent with the slot's signing key and break the next KEY_EXCHANGE. */
                free(cert_chain_to_set);
                cert_chain_to_set = NULL;
                cert_chain_size_to_set = 0;
                if (m_use_asym_algo != 0) {
                    if ((data32 & SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ALIAS_CERT_CAP) == 0) {
                        res = libspdm_read_responder_public_certificate_chain_per_slot(
                            slot_id, m_use_hash_algo, m_use_asym_algo,
                            &cert_chain_to_set, &cert_chain_size_to_set, NULL, NULL);
                    } else {
                        res = libspdm_read_responder_public_certificate_chain_alias_cert_till_dev_cert_ca_per_slot(
                            slot_id, m_use_hash_algo, m_use_asym_algo,
                            &cert_chain_to_set, &cert_chain_size_to_set, NULL, NULL);
                    }
                }
                if (m_use_pqc_asym_algo != 0) {
                    if ((data32 & SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ALIAS_CERT_CAP) == 0) {
                        res = libspdm_read_pqc_responder_public_certificate_chain_per_slot(
                            slot_id, m_use_hash_algo, m_use_pqc_asym_algo,
                            &cert_chain_to_set, &cert_chain_size_to_set, NULL, NULL);
                    } else {
                        res = libspdm_read_pqc_responder_public_certificate_chain_alias_cert_till_dev_cert_ca_per_slot(
                            slot_id, m_use_hash_algo, m_use_pqc_asym_algo,
                            &cert_chain_to_set, &cert_chain_size_to_set, NULL, NULL);
                    }
                }
                if (!res) {
                    EMU_ERR("set certificate :read_responder_public_certificate_chain_per_slot "
                            "fail!\n");
                    return LIBSPDM_STATUS_INVALID_CERT;
                }

                if (multi_key_conn_rsp) {
                    set_cert_key_pair_id = get_slot_key_pair_id(spdm_context, slot_id);
                    status = libspdm_set_certificate_ex(
                        spdm_context, session_id, slot_id,
                        cert_chain_to_set, cert_chain_size_to_set,
                        (((data32 & SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ALIAS_CERT_CAP) != 0) ?
                         SPDM_CERTIFICATE_INFO_CERT_MODEL_ALIAS_CERT :
                         SPDM_CERTIFICATE_INFO_CERT_MODEL_DEVICE_CERT) <<
                        SPDM_SET_CERTIFICATE_REQUEST_ATTRIBUTES_CERT_MODEL_OFFSET,
                        set_cert_key_pair_id);
                } else {
                    status = libspdm_set_certificate(spdm_context, session_id, slot_id,
                                                    cert_chain_to_set, cert_chain_size_to_set);
                }

                if (LIBSPDM_STATUS_IS_ERROR(status)) {
                    EMU_ERR("libspdm_set_certificate - %x\n",
                        (uint32_t)status);
                }

                free(cert_chain_to_set);
                return status;
            }
        }
    }

    free(cert_chain_to_set);
#endif /*LIBSPDM_ENABLE_CAPABILITY_SET_CERT_CAP*/
    return LIBSPDM_STATUS_SUCCESS;
}
