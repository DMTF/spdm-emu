/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/spdm-emu/blob/main/LICENSE.md
 **/

#include "spdm_responder_emu.h"

#include <signal.h>

uint32_t m_command;

SOCKET m_server_socket;

extern void *m_spdm_context;
#if LIBSPDM_FIPS_MODE
extern void *m_fips_selftest_context;
#endif /*LIBSPDM_FIPS_MODE*/
extern void *m_scratch_buffer;
extern void *m_pci_doe_context;

void *spdm_server_init(void);
libspdm_return_t pci_doe_init_responder ();

bool m_send_key_update = false;
bool m_send_get_endpoint_info = false;

bool InitConnectionAndRoleInquiry(SOCKET *sock, uint16_t port_number);

/* This peer's connection is over: either it closed, or the socket broke, or the
 * framing did not make sense. In ONESHOT that ends the process, as it always
 * has. In PERSIST the caller closes this socket and goes back to accept() for
 * the next Requester. */
static bool end_connection(void)
{
    return (m_serve_mode == SERVE_MODE_PERSIST);
}

bool platform_server(const SOCKET socket)
{
    bool result;
    libspdm_return_t status;
    uint8_t response[LIBPCIDOE_MAX_NON_SPDM_MESSAGE_SIZE];
    size_t response_size;
    uint8_t tdisp_response[LIBTDISP_MAX_MESSAGE_SIZE];
    size_t tdisp_response_size;
    uint32_t session_id;
    uint32_t transport_type;

    while (true) {
        result = receive_platform_command(socket, &m_command);
        if (!result) {
            EMU_ERR("Platform port Receive command Error - %x\n", socket_errno());
            return end_connection();
        }

        result = receive_platform_transport_type(socket, &transport_type);
        if (!result) {
            EMU_ERR("Platform port Receive transport_type Error - %x\n", socket_errno());
            return end_connection();
        }
        if (!m_decap_tdisp && transport_type != m_use_transport_layer) {
            EMU_ERR("transport_type mismatch\n");
            return end_connection();
        }

        if (m_command == SOCKET_SPDM_COMMAND_DECAP_TDISP) {
            /*
             * Drain the payload outside of the SPDM handler and then handle
             * it directly.
             */
            m_send_receive_buffer_size = m_send_receive_buffer_capacity;
            result = receive_platform_data(socket, &m_command,
                                           m_send_receive_buffer,
                                           &m_send_receive_buffer_size);
            if (!result) {
                EMU_ERR("receive_platform_data Error - %x\n", socket_errno());
                return true;
            }
        } else { /* Dispatch to the SPDM handler. */
            status = libspdm_responder_dispatch_message(m_spdm_context);
            if (status == LIBSPDM_STATUS_SUCCESS) {
                /* success dispatch SPDM message*/
            }
            if ((status == LIBSPDM_STATUS_SEND_FAIL) ||
                (status == LIBSPDM_STATUS_RECEIVE_FAIL)) {
                EMU_ERR("Server Critical Error - STOP\n");
                return end_connection();
            }
            if (status != LIBSPDM_STATUS_UNSUPPORTED_CAP) {
                continue;
            }
        }

        switch (m_command) {
        case SOCKET_SPDM_COMMAND_TEST:
            result = send_platform_data(socket,
                                        SOCKET_SPDM_COMMAND_TEST,
                                        (uint8_t *)"Server Hello!",
                                        sizeof("Server Hello!"));
            if (!result) {
                EMU_ERR("send_platform_data Error - %x\n", socket_errno());
                return true;
            }
            break;

        case SOCKET_SPDM_COMMAND_OOB_ENCAP_KEY_UPDATE:
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) || (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP)
            if (m_send_receive_buffer_size == sizeof(session_id)) {
                session_id = *(uint32_t *)m_send_receive_buffer;
            } else {
                session_id = 0;
            }

            result = send_platform_data(
                socket,
                SOCKET_SPDM_COMMAND_OOB_ENCAP_KEY_UPDATE, NULL,
                0);
            if (!result) {
                EMU_ERR("send_platform_data Error - %x\n", socket_errno());
                return true;
            }
            m_send_key_update = true;
#endif
            break;

        case SOCKET_SPDM_COMMAND_OOB_ENCAP_ENDPOINT_INFO:
#if (LIBSPDM_ENABLE_CAPABILITY_ENDPOINT_INFO_CAP) || (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP)
            result = send_platform_data(
                socket,
                SOCKET_SPDM_COMMAND_OOB_ENCAP_ENDPOINT_INFO, NULL,
                0);
            if (!result) {
                EMU_ERR("send_platform_data Error - %x\n", socket_errno());
                return true;
            }
            m_send_get_endpoint_info = true;
#endif /*(LIBSPDM_ENABLE_CAPABILITY_ENDPOINT_INFO_CAP) || (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP)*/

            break;

        case SOCKET_SPDM_COMMAND_SHUTDOWN:
            result = send_platform_data(
                socket, SOCKET_SPDM_COMMAND_SHUTDOWN, NULL, 0);
            if (!result) {
                EMU_ERR("send_platform_data Error - %x\n", socket_errno());
                return true;
            }
            return false;
            break;

        case SOCKET_SPDM_COMMAND_CONTINUE:
            result = send_platform_data(
                socket, SOCKET_SPDM_COMMAND_CONTINUE, NULL, 0);
            if (!result) {
                EMU_ERR("send_platform_data Error - %x\n", socket_errno());
                return true;
            }
            return true;
            break;

        case SOCKET_SPDM_COMMAND_NORMAL:
            if (m_use_transport_layer ==
                SOCKET_TRANSPORT_TYPE_PCI_DOE) {
                response_size = sizeof(response);
                status = pci_doe_get_response_doe_request (m_pci_doe_context,
                                                           m_send_receive_buffer,
                                                           m_send_receive_buffer_size, response,
                                                           &response_size);
                if (LIBSPDM_STATUS_IS_ERROR(status)) {
                    /* unknown message*/
                    return true;
                }
                result = send_platform_data(
                    socket, SOCKET_SPDM_COMMAND_NORMAL,
                    response, response_size);
                if (!result) {
                    EMU_ERR("send_platform_data Error - %x\n", socket_errno());
                    return true;
                }
            } else {
                /* unknown message*/
                return true;
            }
            break;

        case SOCKET_SPDM_COMMAND_DECAP_TDISP:
            if (!m_decap_tdisp) {
                return true;
            }
            tdisp_response_size = sizeof(tdisp_response);
            status = pci_tdisp_get_response(m_pci_doe_context,
                                            NULL,   /* No SPDM context */
                                            NULL,   /* No SPDM session ID */
                                            m_send_receive_buffer,
                                            m_send_receive_buffer_size,
                                            tdisp_response,
                                            &tdisp_response_size);
            if (LIBSPDM_STATUS_IS_ERROR(status)) {
                return true;
            }

            result = send_platform_data(socket, SOCKET_SPDM_COMMAND_NORMAL,
                                        tdisp_response, tdisp_response_size);
            if (!result) {
                EMU_ERR("send_platform_data Error - %x\n", socket_errno());
                return true;
            }
            break;

        default:
            EMU_ERR("Unrecognized platform interface command %x\n",
                    m_command);
            result = send_platform_data(
                socket, SOCKET_SPDM_COMMAND_UNKNOWN, NULL, 0);
            if (!result) {
                EMU_ERR("send_platform_data Error - %x\n", socket_errno());
                return true;
            }
            return true;
        }
    }
}

bool platform_server_routine(uint16_t port_number)
{
    SOCKET responder_socket;
    struct sockaddr_in peer_address;
    bool result;
    uint32_t length;
    bool continue_serving;

    if (m_use_transport_layer == SOCKET_TRANSPORT_TYPE_TCP &&
        m_use_tcp_role_inquiry == SOCKET_TCP_ROLE_INQUIRY) {
        result = InitConnectionAndRoleInquiry(&responder_socket, port_number);
        if (!result) {
            return false;
        }
        m_server_socket = responder_socket;
    }
    else if (m_use_transport_layer == SOCKET_TRANSPORT_TYPE_MCTP_LINUX_KERNEL) {
        /*
         * The Linux kernel MCTP stack uses SOCK_DGRAM - there is no listen()
         * or accept().  Create a single bound socket and serve requests in a
         * loop until the SPDM session ends or an error occurs.
         */
        result = create_mctp_kernel_socket(port_number, &responder_socket);
        if (!result) {
            EMU_ERR("Create MCTP kernel socket fail\n");
            return false;
        }
        m_server_socket = responder_socket;
        do {
            continue_serving = platform_server(m_server_socket);
        } while (continue_serving);
        closesocket(m_server_socket);
        return true;
    }
    else {
        result = create_socket(port_number, &responder_socket);
        if (!result) {
            EMU_ERR("Create platform service socket fail\n");
            socket_cleanup();
            return false;
        }
    }

    do {
        if (!(m_use_transport_layer == SOCKET_TRANSPORT_TYPE_TCP &&
              m_use_tcp_role_inquiry == SOCKET_TCP_ROLE_INQUIRY)) {
            EMU_LOG("Platform server listening on port %d\n", port_number);

            length = sizeof(peer_address);
            m_server_socket =
                accept(responder_socket, (struct sockaddr *)&peer_address,
                       (socklen_t *)&length);
            if (m_server_socket == INVALID_SOCKET) {
                closesocket(responder_socket);
                EMU_ERR("Accept error.  Error is 0x%x\n", socket_errno());
                socket_cleanup();
                return false;
            }
            /* Send each SPDM message at once; see the requester side in spdm_emu.c. */
            if (setsockopt(m_server_socket, IPPROTO_TCP, TCP_NODELAY, &(int){1},
                           sizeof(int)) < 0) {
                EMU_ERR("Cannot set TCP_NODELAY.  Error is 0x%x\n", socket_errno());
            }
#ifdef TCP_KEEPIDLE
            /* A requester that vanishes without FIN or RST (link down, power loss)
             * would leave recv() blocked forever, so accept() never runs again.
             * Keepalive fails the recv() after ~25s of silence instead, and PERSIST
             * then waits for the next requester. */
            if (m_serve_mode == SERVE_MODE_PERSIST &&
                (setsockopt(m_server_socket, SOL_SOCKET, SO_KEEPALIVE, &(int){1},
                            sizeof(int)) < 0 ||
                 setsockopt(m_server_socket, IPPROTO_TCP, TCP_KEEPIDLE, &(int){10},
                            sizeof(int)) < 0 ||
                 setsockopt(m_server_socket, IPPROTO_TCP, TCP_KEEPINTVL, &(int){5},
                            sizeof(int)) < 0 ||
                 setsockopt(m_server_socket, IPPROTO_TCP, TCP_KEEPCNT, &(int){3},
                            sizeof(int)) < 0)) {
                EMU_ERR("Cannot enable TCP keepalive.  Error is 0x%x\n", socket_errno());
            }
#endif /*TCP_KEEPIDLE*/
        }
        continue_serving = platform_server(m_server_socket);
        closesocket(m_server_socket);

    } while (continue_serving);

    closesocket(responder_socket);
    socket_cleanup();
    return true;
}

int main(int argc, char *argv[])
{
    libspdm_return_t status;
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

    process_args("spdm_responder_emu", argc, argv);

#ifdef SIGPIPE
    if (m_serve_mode == SERVE_MODE_PERSIST) {
        /* Ignore SIGPIPE in PERSIST so a dead requester yields EPIPE instead of
         * terminating the responder, allowing it to recover and accept() again.
         * Keep default SIGPIPE behavior in ONESHOT for compatibility. */
        signal(SIGPIPE, SIG_IGN);
    }
#endif /*SIGPIPE*/
    EMU_LOG("%s version 0.1\n", "spdm_responder_emu");

    m_spdm_context = spdm_server_init();
    if (m_spdm_context == NULL) {
        return 1;
    }

    if (m_use_transport_layer == SOCKET_TRANSPORT_TYPE_PCI_DOE) {
        status = pci_doe_init_responder ();
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            EMU_ERR("pci_doe_init_responder - %x\n", (uint32_t)status);
            return 1;
        }
    }

    if (m_use_transport_layer == SOCKET_TRANSPORT_TYPE_TCP) {
        /* Use custom port if specified, otherwise default to 4194 for TCP */
        const uint16_t port = (m_custom_port != 0) ? m_custom_port : TCP_SPDM_PLATFORM_PORT;
        result = platform_server_routine(port);
    }
    else {
        /* Use custom port if specified, otherwise default to 2323 for other transports */
        const uint16_t port = (m_custom_port != 0) ? m_custom_port : DEFAULT_SPDM_PLATFORM_PORT;
        result = platform_server_routine(port);
    }

    if (m_spdm_context != NULL) {
#if LIBSPDM_FIPS_MODE
        if (!libspdm_export_fips_selftest_context_from_spdm_context(
                m_spdm_context, m_fips_selftest_context,
                libspdm_get_fips_selftest_context_size())) {
            return 1;
        }
#endif /*LIBSPDM_FIPS_MODE*/
        libspdm_deinit_context(m_spdm_context);
        free(m_spdm_context);
        free(m_scratch_buffer);
    }

    EMU_INFO("SPDM Responder server stopped\n");

    close_pcap_packet_file();
    return (!result);
}
