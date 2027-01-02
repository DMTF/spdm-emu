/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/spdm-emu/blob/main/LICENSE.md
 **/

#ifndef __SPDM_REQUESTER_TEST_H__
#define __SPDM_REQUESTER_TEST_H__

#include "hal/base.h"
#include "hal/library/memlib.h"
#include "industry_standard/spdm_tcp_binding.h"
#include "library/spdm_requester_lib.h"
#include "library/spdm_transport_none_lib.h"
#include "library/spdm_transport_mctp_lib.h"
#include "library/spdm_transport_pcidoe_lib.h"
#include "library/spdm_transport_tcp_lib.h"
#include "library/mctp_requester_lib.h"
#include "library/pci_doe_requester_lib.h"
#include "library/pci_ide_km_requester_lib.h"
#include "library/pci_tdisp_requester_lib.h"
#include "library/cxl_ide_km_requester_lib.h"
#include "library/cxl_tsp_requester_lib.h"

#include "os_include.h"
#include "stdio.h"
#include "spdm_emu.h"

extern uint8_t m_other_slot_id;

/**
 * Resolve the Requester's certificate chain buffer size from --cert_buf, and warn if it
 * exceeds what the negotiated version and the Responder's LARGE_RESP_CAP allow.
 */
size_t get_cert_chain_buffer_size(void *spdm_context);

/* The functions below have the parameters of the libspdm function they call. With --async TRUE
 * they run the asynchronous operation of libspdm instead. See spdm_requester_async.c. */

libspdm_return_t spdm_requester_init_connection(void *spdm_context, bool get_version_only);

#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
libspdm_return_t spdm_requester_get_digest(void *spdm_context, const uint32_t *session_id,
                                           uint8_t *slot_mask, void *total_digest_buffer);

libspdm_return_t spdm_requester_get_certificate_ex(void *spdm_context,
                                                   const uint32_t *session_id,
                                                   uint8_t slot_id,
                                                   uint32_t length,
                                                   size_t *cert_chain_size,
                                                   void *cert_chain,
                                                   const void **trust_anchor,
                                                   size_t *trust_anchor_size);
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */

#if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP
libspdm_return_t spdm_requester_get_measurement_ex2(void *spdm_context,
                                                    const uint32_t *session_id,
                                                    uint8_t request_attribute,
                                                    uint8_t measurement_operation,
                                                    uint8_t slot_id,
                                                    const void *requester_context,
                                                    uint8_t *content_changed,
                                                    uint8_t *number_of_blocks,
                                                    uint32_t *measurement_record_length,
                                                    void *measurement_record,
                                                    const void *requester_nonce_in,
                                                    void *requester_nonce,
                                                    void *responder_nonce,
                                                    void *opaque_data,
                                                    size_t *opaque_data_size);
#endif /* LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP */

#if LIBSPDM_ENABLE_ASYNC_REQUESTER
/**
 * Tell the send function that an asynchronous operation of libspdm starts or has ended.
 *
 * While one runs, the send function can return LIBSPDM_STATUS_SEND_PENDING. When it has ended,
 * the send function forgets a send that was pending.
 **/
void spdm_device_set_async(bool async);

/**
 * The response to the last request is not passed to libspdm any more. It is discarded when it
 * arrives.
 **/
void spdm_device_expect_late_response(void);

/**
 * Receive the message that made the socket readable.
 *
 * @param  message_size  On input, the size of message. On output, the size of the message.
 * @param  message       The transport message.
 * @param  late          On output, true if the message was a late response. It was discarded,
 *                       and message does not hold it.
 *
 * @retval true   A message was received.
 * @retval false  The socket reported an error.
 **/
bool spdm_device_async_receive_message(size_t *message_size, void *message, bool *late);

#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
/**
 * --async_test CANCEL: cancel GET_DIGESTS before its response is received.
 *
 * libspdm then requires a new connection: GET_DIGESTS cannot be started again until
 * libspdm_async_init_connection has run.
 *
 * @retval LIBSPDM_STATUS_SUCCESS  GET_DIGESTS was refused before the new connection and
 *                                 succeeded after it.
 **/
libspdm_return_t spdm_requester_async_test_cancel(void *spdm_context);
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
#endif /* LIBSPDM_ENABLE_ASYNC_REQUESTER */

/**
 * Create an AF_MCTP SOCK_DGRAM socket for the SPDM requester (Linux kernel
 * MCTP stack).  See spdm_requester_linux_mctp.c for details.
 *
 * On non-Linux platforms this is a stub that reports the transport is
 * unsupported, so call sites need no compile-time guard.
 */
#ifdef __linux__
bool init_mctp_kernel_client(SOCKET *sock);
#else
static inline bool init_mctp_kernel_client(SOCKET *sock)
{
    (void)sock;
    printf("MCTP_KERNEL transport is only supported on Linux.\n");
    return false;
}
#endif

#endif
