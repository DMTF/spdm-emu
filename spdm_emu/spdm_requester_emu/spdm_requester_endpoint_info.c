/**
 *  Copyright Notice:
 *  Copyright 2025 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/spdm-emu/blob/main/LICENSE.md
 **/

#include "spdm_requester_emu.h"

#if LIBSPDM_ENABLE_CAPABILITY_ENDPOINT_INFO_CAP

extern void *m_spdm_context;

#if LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP
extern SOCKET m_socket;

bool communicate_platform_data(SOCKET socket, uint32_t command,
                               const uint8_t *send_buffer, size_t bytes_to_send,
                               uint32_t *response,
                               size_t *bytes_to_receive,
                               uint8_t *receive_buffer);
#endif /*LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP*/

/**
 * This function executes SPDM endpoint info.
 *
 * @param[in]  spdm_context            The SPDM context for the device.
 **/
libspdm_return_t do_get_endpoint_info_via_spdm(const uint32_t *session_id)
{
    libspdm_return_t status;
    void *spdm_context;
    uint8_t sub_code;
    uint8_t request_attributes;
    uint32_t ep_info_length;
    uint8_t ep_info_record[LIBSPDM_MAX_ENDPOINT_INFO_LENGTH];
#if LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP
    libspdm_data_parameter_t parameter;
    uint32_t requester_capabilities_flag;
    uint32_t responder_capabilities_flag;
    size_t data_size;
    uint32_t response;
    size_t response_size;
#endif /*LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP*/

    spdm_context = m_spdm_context;

    sub_code = SPDM_GET_ENDPOINT_INFO_REQUEST_SUBCODE_DEVICE_CLASS_IDENTIFIER;
    request_attributes =
        SPDM_GET_ENDPOINT_INFO_REQUEST_ATTRIBUTE_SIGNATURE_REQUESTED;
    ep_info_length = LIBSPDM_MAX_ENDPOINT_INFO_LENGTH;

    status = libspdm_get_endpoint_info(spdm_context, session_id, request_attributes,
                                       sub_code, m_use_slot_id & SPDM_GET_ENDPOINT_INFO_REQUEST_SLOT_ID_MASK,
                                       &ep_info_length, ep_info_record,
                                       NULL, NULL, NULL);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        return status;
    }

#if LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP
    /* The Responder can send its own GET_ENDPOINT_INFO only in an encapsulated flow,
     * which needs ENCAP_CAP on both sides, and only to a Requester with EP_INFO_CAP. */
    libspdm_zero_mem(&parameter, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_LOCAL;
    data_size = sizeof(requester_capabilities_flag);
    libspdm_get_data(spdm_context, LIBSPDM_DATA_CAPABILITY_FLAGS, &parameter,
                     &requester_capabilities_flag, &data_size);
    parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;
    data_size = sizeof(responder_capabilities_flag);
    libspdm_get_data(spdm_context, LIBSPDM_DATA_CAPABILITY_FLAGS, &parameter,
                     &responder_capabilities_flag, &data_size);
    if (((SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP & requester_capabilities_flag) == 0) ||
        ((SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP & responder_capabilities_flag) == 0) ||
        ((SPDM_GET_CAPABILITIES_REQUEST_FLAGS_EP_INFO_CAP & requester_capabilities_flag) == 0)) {
        return LIBSPDM_STATUS_SUCCESS;
    }

    response_size = 0;
    if (!communicate_platform_data(
            m_socket,
            SOCKET_SPDM_COMMAND_OOB_ENCAP_ENDPOINT_INFO, NULL,
            0, &response, &response_size, NULL)) {
        EMU_ERR("communicate_platform_data - SOCKET_SPDM_COMMAND_OOB_ENCAP_ENDPOINT_INFO fail\n");
        return LIBSPDM_STATUS_RECEIVE_FAIL;
    } else {
        status = libspdm_send_receive_encap_request(spdm_context, session_id);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            EMU_ERR("libspdm_send_receive_encap_request - libspdm_get_endpoint_info - %x\n",
                    (uint32_t)status);
            return status;
        }
    }
#endif /*LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP*/

    return LIBSPDM_STATUS_SUCCESS;
}

#endif /*LIBSPDM_ENABLE_CAPABILITY_ENDPOINT_INFO_CAP*/