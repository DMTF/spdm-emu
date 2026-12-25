/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/spdm-emu/blob/main/LICENSE.md
 **/

#include "spdm_requester_emu.h"

#include <signal.h>

uint8_t m_receive_buffer[LIBSPDM_MAX_SENDER_RECEIVER_BUFFER_SIZE];

extern SOCKET m_socket;

extern void *m_spdm_context;
#if LIBSPDM_FIPS_MODE
extern void *m_fips_selftest_context;
#endif /*LIBSPDM_FIPS_MODE*/
extern void *m_scratch_buffer;

uint8_t m_other_slot_id = 0;

size_t get_cert_chain_buffer_size(void *spdm_context)
{
    libspdm_data_parameter_t parameter;
    size_t data_size;
    uint32_t responder_flags;
    uint32_t spdm_version;

    if (m_use_cert_buf_size == 0) {
        return LIBSPDM_MAX_CERT_CHAIN_SIZE;
    }

    if (m_use_cert_buf_size > SPDM_MAX_CERTIFICATE_CHAIN_SIZE) {
        libspdm_zero_mem(&parameter, sizeof(parameter));
        parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;
        responder_flags = 0;
        data_size = sizeof(responder_flags);
        libspdm_get_data(spdm_context, LIBSPDM_DATA_CAPABILITY_FLAGS, &parameter,
                         &responder_flags, &data_size);
        spdm_version = 0;
        data_size = sizeof(spdm_version);
        libspdm_get_data(spdm_context, LIBSPDM_DATA_SPDM_VERSION, &parameter,
                         &spdm_version, &data_size);

        /* The certificate chain length is 16 bits before SPDM 1.4 or without LARGE_RESP_CAP. */
        if (((spdm_version >> SPDM_VERSION_NUMBER_SHIFT_BIT) < SPDM_MESSAGE_VERSION_14) ||
            ((responder_flags & SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_LARGE_RESP_CAP) == 0)) {
            EMU_INFO("WARNING: --cert_buf 0x%x exceeds 0x%x, the largest certificate chain "
                     "before SPDM 1.4 or without LARGE_RESP_CAP\n",
                     m_use_cert_buf_size, (uint32_t)SPDM_MAX_CERTIFICATE_CHAIN_SIZE);
        }
    }

    return m_use_cert_buf_size;
}

void *spdm_client_init(void);

libspdm_return_t pci_doe_init_requester(void);

SOCKET CreateSocketAndRoleInquiry(SOCKET *sock, uint16_t port_number);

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

#if (LIBSPDM_ENABLE_CAPABILITY_CERT_CAP && LIBSPDM_ENABLE_CAPABILITY_CHAL_CAP)
libspdm_return_t do_authentication_via_spdm(void);
#endif /*(LIBSPDM_ENABLE_CAPABILITY_CERT_CAP && LIBSPDM_ENABLE_CAPABILITY_CHAL_CAP)*/

libspdm_return_t do_session_via_spdm(bool use_psk);
libspdm_return_t do_certificate_provising_via_spdm(uint32_t* session_id);

bool platform_client_routine(uint16_t port_number)
{
    SOCKET platform_socket;
    bool result;
    uint32_t response;
    size_t response_size;
    libspdm_return_t status;

    if (m_use_transport_layer == SOCKET_TRANSPORT_TYPE_TCP &&
        m_use_tcp_role_inquiry == SOCKET_TCP_ROLE_INQUIRY) {
        m_socket = CreateSocketAndRoleInquiry(&platform_socket, port_number);
        if (m_socket == INVALID_SOCKET) {
            EMU_ERR("Create platform service socket fail\n");
            socket_cleanup();
            return false;
        }

        EMU_LOG("Continuing with SPDM flow...\n");
    }
    else if (m_use_transport_layer == SOCKET_TRANSPORT_TYPE_MCTP_LINUX_KERNEL) {
        result = init_mctp_kernel_client(&platform_socket);
        if (!result) {
            socket_cleanup();
            return false;
        }

        m_socket = platform_socket;
    }
    else {
        result = init_client(&platform_socket, port_number);
        if (!result) {
            socket_cleanup();
            return false;
        }

        m_socket = platform_socket;
    }

    if (m_use_transport_layer != SOCKET_TRANSPORT_TYPE_NONE
        && m_use_transport_layer != SOCKET_TRANSPORT_TYPE_MCTP_LINUX_KERNEL) {
        response_size = sizeof(m_receive_buffer);
        result = communicate_platform_data(
            m_socket,
            SOCKET_SPDM_COMMAND_TEST,
            (uint8_t *)"Client Hello!",
            sizeof("Client Hello!"), &response,
            &response_size, m_receive_buffer);
        if (!result) {
            goto done;
        }
    }

    result = false;

    if (m_use_transport_layer == SOCKET_TRANSPORT_TYPE_PCI_DOE) {
        status = pci_doe_init_requester ();
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            EMU_ERR("pci_doe_init_requester - %x\n", (uint32_t)status);
            goto done;
        }
    }

    m_spdm_context = spdm_client_init();
    if (m_spdm_context == NULL) {
        goto done;
    }

#if LIBSPDM_ENABLE_ASYNC_REQUESTER && LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
    if (m_use_async && ((m_use_async_test & ASYNC_TEST_CANCEL) != 0)) {
        status = spdm_requester_async_test_cancel(m_spdm_context);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            EMU_ERR("spdm_requester_async_test_cancel - %x\n", (uint32_t)status);
            goto done;
        }
    }
#endif /* LIBSPDM_ENABLE_ASYNC_REQUESTER && LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */

    /* Do test - begin*/
#if (LIBSPDM_ENABLE_CAPABILITY_CERT_CAP && LIBSPDM_ENABLE_CAPABILITY_CHAL_CAP)
    status = do_authentication_via_spdm();
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        EMU_ERR("do_authentication_via_spdm - %x\n", (uint32_t)status);
        goto done;
    }
#endif /*(LIBSPDM_ENABLE_CAPABILITY_CERT_CAP && LIBSPDM_ENABLE_CAPABILITY_CHAL_CAP)*/

#if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP
    if ((m_exe_connection & EXE_CONNECTION_MEAS) != 0) {
        status = do_measurement_via_spdm(NULL);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            EMU_ERR("do_measurement_via_spdm - %x\n",
                   (uint32_t)status);
            goto done;
        }
    }
#endif /*LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP*/

#if LIBSPDM_ENABLE_CAPABILITY_MEL_CAP
    if (((m_exe_connection & EXE_CONNECTION_MEL) != 0) && (m_use_version >= SPDM_MESSAGE_VERSION_13)) {
        status = do_measurement_mel_via_spdm(NULL);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            EMU_ERR("do_measurement_mel_via_spdm - %x\n",
                   (uint32_t)status);
            goto done;
        }
    }
#endif /*LIBSPDM_ENABLE_CAPABILITY_MEL_CAP*/

#if LIBSPDM_ENABLE_CAPABILITY_ENDPOINT_INFO_CAP
    if ((m_exe_connection & EXE_CONNECTION_EP_INFO) != 0 &&
        (m_use_version >= SPDM_MESSAGE_VERSION_13)) {
        status = do_get_endpoint_info_via_spdm(NULL);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            EMU_ERR("do_get_endpoint_info_via_spdm - %x\n",
                   (uint32_t)status);
            goto done;
        }
    }
#endif /*LIBSPDM_ENABLE_CAPABILITY_ENDPOINT_INFO_CAP*/

#if LIBSPDM_ENABLE_CAPABILITY_GET_KEY_PAIR_INFO_CAP
    if (((m_exe_connection & EXE_CONNECTION_GET_KEY_PAIR_INFO) != 0) &&
        (m_use_version >= SPDM_MESSAGE_VERSION_13)) {
        status = do_get_key_pair_info_via_spdm(NULL);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            EMU_ERR("do_get_key_pair_info_via_spdm - %x\n",
                   (uint32_t)status);
            goto done;
        }
    }
#endif /* LIBSPDM_ENABLE_CAPABILITY_GET_KEY_PAIR_INFO_CAP */

#if LIBSPDM_ENABLE_CAPABILITY_SET_KEY_PAIR_INFO_CAP
    if (((m_exe_connection & EXE_CONNECTION_SET_KEY_PAIR_INFO) != 0) &&
        (m_use_version >= SPDM_MESSAGE_VERSION_13)) {
        status = do_set_key_pair_info_via_spdm(NULL);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            EMU_ERR("do_set_key_pair_info_via_spdm - %x\n",
                   (uint32_t)status);
            goto done;
        }
    }
#endif /* LIBSPDM_ENABLE_CAPABILITY_SET_KEY_PAIR_INFO_CAP */

    /* when use --trans NONE, skip secure session  */
    if (m_use_transport_layer == SOCKET_TRANSPORT_TYPE_NONE) {
        if (m_use_version >= SPDM_MESSAGE_VERSION_12) {
            status = do_certificate_provising_via_spdm(NULL);
            if (LIBSPDM_STATUS_IS_ERROR(status)) {
                EMU_ERR("do_certificate_provising_via_spdm - %x\n",
                       (uint32_t)status);
                goto done;
            }
        }
    }
    else
    {
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP || LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
        if (m_use_version >= SPDM_MESSAGE_VERSION_11) {
            if ((m_exe_session & EXE_SESSION_KEY_EX) != 0) {
                status = do_session_via_spdm(false);
                if (LIBSPDM_STATUS_IS_ERROR(status)) {
                    EMU_ERR("do_session_via_spdm - %x\n",
                           (uint32_t)status);
                    goto done;
                }
            }

            if ((m_exe_session & EXE_SESSION_PSK) != 0) {
                status = do_session_via_spdm(true);
                if (LIBSPDM_STATUS_IS_ERROR(status)) {
                    EMU_ERR("do_session_via_spdm - %x\n",
                           (uint32_t)status);
                    goto done;
                }
            }
            if ((m_exe_session & EXE_SESSION_KEY_EX) != 0) {
                if (m_other_slot_id != 0) {
                    m_use_slot_id = m_other_slot_id;
                    status = do_session_via_spdm(false);
                    if (LIBSPDM_STATUS_IS_ERROR(status)) {
                        EMU_ERR("do_session_via_spdm - %x\n",
                               (uint32_t)status);
                        goto done;
                    }
                }
            }
        }
#endif /*(LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP || LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)*/
    }
    /* Do test - end*/

    result = true;
done:
    response_size = 0;
    if (m_use_transport_layer != SOCKET_TRANSPORT_TYPE_MCTP_LINUX_KERNEL) {
        if (!communicate_platform_data(
                m_socket, SOCKET_SPDM_COMMAND_SHUTDOWN - m_exe_mode,
                NULL, 0, &response, &response_size, NULL)) {
            return false;
        }
    }

    if (m_spdm_context != NULL) {
#if LIBSPDM_FIPS_MODE
        if (!libspdm_export_fips_selftest_context_from_spdm_context(
                m_spdm_context, m_fips_selftest_context,
                libspdm_get_fips_selftest_context_size())) {
            return false;
        }
#endif /*LIBSPDM_FIPS_MODE*/
        libspdm_deinit_context(m_spdm_context);
        free(m_spdm_context);
        free(m_scratch_buffer);
    }

    closesocket(platform_socket);
    if (m_use_transport_layer == SOCKET_TRANSPORT_TYPE_TCP &&
        m_use_tcp_role_inquiry == SOCKET_TCP_ROLE_INQUIRY) {
        closesocket(m_socket);
    }

    socket_cleanup();

    return result;
}

int main(int argc, char *argv[])
{
    bool result;

#ifndef _MSC_VER
    /* Traces go to stdout, which glibc buffers when it is not a tty (for
     * example a systemd service piping into journald). Line buffer it so traces
     * appear as they are emitted. This must happen before any other operation
     * on stdout. The Microsoft CRT has no line buffered mode and rejects a zero
     * size for buffered modes, so leave Windows on the CRT default. */
    setvbuf(stdout, NULL, _IOLBF, 0);
#endif

    srand((unsigned int)time(NULL));

    process_args("spdm_requester_emu", argc, argv);

#ifdef SIGPIPE
    /* When the Responder has gone away, let send() fail with EPIPE, so that the
     * Requester reports the error, closes its pcap file and exits 1, instead of
     * being ended by the signal. */
    signal(SIGPIPE, SIG_IGN);
#endif /*SIGPIPE*/
    EMU_LOG("%s version 0.1\n", "spdm_requester_emu");

    if (m_use_transport_layer == SOCKET_TRANSPORT_TYPE_TCP) {
        /* Use custom port if specified, otherwise default to 4194 for TCP */
        const uint16_t port = (m_custom_port != 0) ? m_custom_port : TCP_SPDM_PLATFORM_PORT;
        result = platform_client_routine(port);
    }
    else {
        /* Use custom port if specified, otherwise default to 2323 for other transports */
        const uint16_t port = (m_custom_port != 0) ? m_custom_port : DEFAULT_SPDM_PLATFORM_PORT;
        result = platform_client_routine(port);
    }

    EMU_INFO("Client stopped\n");

    close_pcap_packet_file();
    return (!result);
}
