/**
 *  Copyright Notice:
 *  Copyright 2021-2022 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/spdm-emu/blob/main/LICENSE.md
 **/

#include "spdm_device_validator_sample.h"

#include <signal.h>

uint8_t m_receive_buffer[LIBSPDM_MAX_SENDER_RECEIVER_BUFFER_SIZE];

extern SOCKET m_socket;

extern void *m_spdm_context;
extern void *m_scratch_buffer;

void *spdm_client_init(void);

libspdm_return_t pci_doe_init_request(void);

bool communicate_platform_data(SOCKET socket, uint32_t command,
                               const uint8_t *send_buffer, size_t bytes_to_send,
                               uint32_t *response,
                               size_t *bytes_to_receive,
                               uint8_t *receive_buffer);

bool platform_client_routine(uint16_t port_number)
{
    SOCKET platform_socket;
    bool result;
    uint32_t response;
    size_t response_size;
    libspdm_return_t status;

    result = init_client(&platform_socket, port_number);
    if (!result) {
#ifdef _WIN32
        WSACleanup();
#endif
        return false;
    }

    m_socket = platform_socket;

    if (m_use_transport_layer != SOCKET_TRANSPORT_TYPE_NONE) {
        response_size = sizeof(m_receive_buffer);
        result = communicate_platform_data(
            platform_socket,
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
        status = pci_doe_init_request ();
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            printf("pci_doe_init_request - %x\n", (uint32_t)status);
            goto done;
        }
    }

    /* Do test - begin*/

    m_spdm_context = spdm_client_init ();
    if (m_spdm_context == NULL) {
        printf("spdm_client_init fail\n");
        goto done;
    }
    spdm_responder_conformance_test (m_spdm_context, &m_spdm_responder_validator_config);
    free(m_spdm_context);

    /* Do test - end*/

    result = true;
done:
    response_size = 0;
    if (!communicate_platform_data(
            platform_socket, SOCKET_SPDM_COMMAND_SHUTDOWN - m_exe_mode,
            NULL, 0, &response, &response_size, NULL)) {
        result = false;
    }

    closesocket(platform_socket);

#ifdef _WIN32
    WSACleanup();
#endif

    return result;
}

int main(int argc, char *argv[])
{
    bool result;

    printf("%s version 0.1\n", "spdm_device_validator_sample");
    srand((unsigned int)time(NULL));

    process_args("spdm_device_validator_sample", argc, argv);

#ifdef SIGPIPE
    /* When the Responder has gone away, let send() fail with EPIPE, so that the
     * sample reports the error, closes its pcap file and exits 1, instead of
     * being ended by the signal. */
    signal(SIGPIPE, SIG_IGN);
#endif /*SIGPIPE*/

    /* Use custom port if provided, otherwise default to 2323 */
    const uint16_t port = (m_custom_port != 0) ? m_custom_port : DEFAULT_SPDM_PLATFORM_PORT;
    result = platform_client_routine(port);
    printf("Client stopped\n");

    close_pcap_packet_file();
    return (!result);
}
