/**
 *  Copyright Notice:
 *  Copyright 2021-2022 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/spdm-emu/blob/main/LICENSE.md
 **/

#include "hal/base.h"
#include "hal/library/memlib.h"
#include "hal/library/debuglib.h"
#include "library/spdm_requester_lib.h"
#include "library/spdm_transport_pcidoe_lib.h"
#include "library/pci_ide_km_device_lib.h"

/**
 *  Process the IDE_KM request and return the response.
 *
 *  @param request       the IDE_KM request message, start from pci_ide_km_header_t.
 *  @param request_size  size in bytes of request.
 *  @param response      the IDE_KM response message, start from pci_ide_km_header_t.
 *  @param response_size size in bytes of response.
 *
 *  @retval LIBSPDM_STATUS_SUCCESS The request is processed and the response is returned.
 *  @return ERROR          The request is not processed.
 **/
libspdm_return_t pci_ide_km_get_response_key_prog (const void *pci_doe_context,
                                                   const void *spdm_context,
                                                   const uint32_t *session_id,
                                                   const void *request, size_t request_size,
                                                   void *response, size_t *response_size)
{
    const pci_ide_km_key_prog_t *ide_km_request;
    pci_ide_km_kp_ack_t *ide_km_response;
    libspdm_return_t status;

    ide_km_request = request;
    ide_km_response = response;
    if (request_size < sizeof(pci_ide_km_key_prog_t)) {
        return LIBSPDM_STATUS_INVALID_MSG_SIZE;
    }
    LIBSPDM_ASSERT (*response_size >= sizeof(pci_ide_km_kp_ack_t));
    *response_size = sizeof(pci_ide_km_kp_ack_t);

    libspdm_zero_mem (response, *response_size);
    ide_km_response->header.object_id = PCI_IDE_KM_OBJECT_ID_KP_ACK;

    ide_km_response->stream_id = ide_km_request->stream_id;
    ide_km_response->key_sub_stream = ide_km_request->key_sub_stream;
    ide_km_response->port_index = ide_km_request->port_index;

    /* PCIe 7.1 IDE_KM: a truncated KEY_PROG is acknowledged by KP_ACK with Status
     * Incorrect Length, not by an error. Bytes beyond the expected length are
     * discarded and the expected portion is processed normally. */
    if (request_size <
        sizeof(pci_ide_km_key_prog_t) + sizeof(pci_ide_km_aes_256_gcm_key_buffer_t)) {
        ide_km_response->status = PCI_IDE_KM_KP_ACK_STATUS_INCORRECT_LENGTH;
        libspdm_zero_mem ((void *)(ide_km_request + 1),
                          request_size - sizeof(pci_ide_km_key_prog_t));
        return LIBSPDM_STATUS_SUCCESS;
    }

    status = pci_ide_km_device_key_prog (pci_doe_context, spdm_context, session_id,
                                         ide_km_request->stream_id,
                                         ide_km_request->key_sub_stream,
                                         ide_km_request->port_index,
                                         &ide_km_response->status,
                                         (void *)(ide_km_request + 1)
                                         );
    libspdm_zero_mem ((void *)(ide_km_request + 1), sizeof(pci_ide_km_aes_256_gcm_key_buffer_t));
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        return status;
    }

    return LIBSPDM_STATUS_SUCCESS;
}
