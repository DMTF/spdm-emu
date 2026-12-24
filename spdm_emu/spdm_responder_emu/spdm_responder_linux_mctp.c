/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/spdm-emu/blob/main/LICENSE.md
 **/

/**
 * Linux kernel AF_MCTP socket creation for the SPDM responder.
 *
 * This file is only compiled on Linux (CMake if(UNIX)) so it contains no
 * compile-time platform guards.
 **/

#include "spdm_responder_emu.h"
#include "spdm_emu_mctp_kernel.h"

#include <linux/mctp.h>
#include <errno.h>
#include <string.h>

/**
 * Create and bind an AF_MCTP SOCK_DGRAM socket for the SPDM responder.
 *
 * Bind only the selected local EID so responders can share a network.
 * Without --eid, retain the original wildcard binding.
 *
 * The port_number parameter is ignored (MCTP has no port concept); it is
 * accepted for signature compatibility with create_socket().
 **/
bool create_mctp_kernel_socket(uint16_t port_number, SOCKET *mctp_socket)
{
    (void)port_number;

    SOCKET s = socket(AF_MCTP, SOCK_DGRAM, 0);
    if (s == INVALID_SOCKET) {
        printf("Create MCTP socket failed - %d\n", errno);
        return false;
    }

    struct sockaddr_mctp addr = { 0 };
    addr.smctp_family       = AF_MCTP;
    addr.smctp_network      = m_use_net;
    addr.smctp_addr.s_addr  = m_use_eid ? m_use_eid : MCTP_ADDR_ANY;
    addr.smctp_type         = MCTP_MESSAGE_TYPE_SPDM;

    int rc = bind(s, (struct sockaddr *)&addr, sizeof(addr));
    if (rc == -1) {
        printf("MCTP bind failed (net %u, EID 0x%02x) - %s\n",
               m_use_net, addr.smctp_addr.s_addr, strerror(errno));
        closesocket(s);
        return false;
    }

    /*
     * Register the kernel MCTP IO ops and reset any peer address state left
     * over from a previous session.
     */
    spdm_emu_mctp_kernel_register_io_ops();

    printf("MCTP responder socket bound (net %u, EID 0x%02x, type 0x%02x)\n",
           m_use_net, addr.smctp_addr.s_addr, MCTP_MESSAGE_TYPE_SPDM);
    *mctp_socket = s;
    return true;
}
