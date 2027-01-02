/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/spdm-emu/blob/main/LICENSE.md
 **/

/* The CMake build uses -std=c99, under which glibc hides getifaddrs() and the
   IFF_* flags. Request them explicitly, before any header is pulled in. */
#ifndef _WIN32
#define _DEFAULT_SOURCE
#endif

#include "spdm_emu.h"

#ifndef _WIN32
#include <ifaddrs.h>
#endif

/*
 * EXE_MODE_SHUTDOWN
 * EXE_MODE_CONTINUE
 */
uint32_t m_exe_mode = EXE_MODE_SHUTDOWN;

/*
 * SERVE_MODE_ONESHOT
 * SERVE_MODE_PERSIST
 */
uint32_t m_serve_mode = SERVE_MODE_ONESHOT;

bool m_verbose = false;

uint32_t m_exe_connection = (0 |
                             /* EXE_CONNECTION_VERSION_ONLY |*/
                             EXE_CONNECTION_DIGEST | EXE_CONNECTION_CERT |
                             EXE_CONNECTION_CHAL | EXE_CONNECTION_MEAS | EXE_CONNECTION_MEL |
                             EXE_CONNECTION_SET_CERT | EXE_CONNECTION_GET_CSR |
                             EXE_CONNECTION_GET_KEY_PAIR_INFO | EXE_CONNECTION_SET_KEY_PAIR_INFO |
                             EXE_CONNECTION_EP_INFO | 0);

uint32_t m_exe_session =
    (0 | EXE_SESSION_KEY_EX | EXE_SESSION_PSK |
     /* EXE_SESSION_NO_END |*/
     EXE_SESSION_KEY_UPDATE | EXE_SESSION_HEARTBEAT |
     EXE_SESSION_MEAS | EXE_SESSION_MEL |
     EXE_SESSION_SET_CERT | EXE_SESSION_GET_CSR |
     EXE_SESSION_GET_KEY_PAIR_INFO | EXE_SESSION_SET_KEY_PAIR_INFO |
     EXE_SESSION_DIGEST | EXE_SESSION_CERT | EXE_SESSION_APP |
     EXE_SESSION_EP_INFO | 0);

#define IP_ADDRESS "127.0.0.1"

char m_ip_address_string[16] = "127.0.0.1";
uint16_t m_custom_port = 0; /* 0 means use default */
bool m_ip_explicitly_set = false; /* track if user explicitly set IP */
char m_bind_interface[SPDM_EMU_IFNAMSIZ] = ""; /* empty means no interface was requested */

#ifdef _WIN32
struct in_addr m_ip_address = { { { 127, 0, 0, 1 } } };
#else
struct in_addr m_ip_address = { 0x0100007F };
#endif

/*
 * MCTP Endpoint ID (requester: destination; responder: local EID to bind
 * to, or 0 to select MCTP_ADDR_ANY).  EID 0x00 is the Null EID
 * (DSP0236 Section 8.2) and is not valid as a unicast destination address; the
 * requester must supply a valid EID via --eid.
 * Parsed on all platforms; only used when MCTP_KERNEL transport is active.
 */
uint8_t m_use_eid = 0;

/*
 * Linux MCTP network number local to the network namespace.  On send,
 * MCTP_NET_ANY selects the default network (initially 1).  On bind with
 * a specific EID, it can match all networks or just the default network
 * depending on the kernel.  Specify --net explicitly with --eid.
 * Parsed on all platforms; only used when MCTP_KERNEL transport is active.
 */
uint32_t m_use_net = MCTP_NET_ANY;

void print_usage(const char *name)
{
    printf("\n%s [--trans MCTP|PCI_DOE|TCP|MCTP_KERNEL|NONE]\n", name);
    printf("   [--tcp_sub RI|NO_RI]\n");
    printf("   [--ip <ip_address>]\n");
    printf("   [--iface <interface_name>]\n");
    printf("   [--port <port_number>]\n");
    printf("   [--eid <endpoint_id>]  (MCTP_KERNEL: 8~254, requester destination"
           " or responder local EID, default any for responder)\n");
    printf("   [--net <network_id>]   (MCTP_KERNEL: local network number; specify with --eid)\n");
    printf("                          If omitted or 0, the requester uses the Linux default network.\n");
    printf("   [--ver 1.0|1.1|1.2|1.3|1.4]\n");
    printf("   [--sec_ver 1.0|1.1|1.2]\n");
    printf("   [--decap_tdisp\n");
    printf(
        "   [--cap CACHE|CERT|CHAL|MEAS_NO_SIG|MEAS_SIG|MEAS_FRESH|ENCRYPT|MAC|MUT_AUTH|KEY_EX|PSK|PSK_WITH_CONTEXT|ENCAP|HBEAT|KEY_UPD|HANDSHAKE_IN_CLEAR|PUB_KEY_ID|CHUNK|ALIAS_CERT|SET_CERT|CSR|CERT_INSTALL_RESET|EP_INFO_NO_SIG|EP_INFO_SIG|MEL|EVENT|MULTI_KEY_ONLY|MULTI_KEY_NEG|GET_KEY_PAIR_INFO|SET_KEY_PAIR_INFO|SET_KEY_PAIR_RESET|LARGE_RESP]\n");
    printf("   [--hash SHA_256|SHA_384|SHA_512|SHA3_256|SHA3_384|SHA3_512|SM3_256]\n");
    printf("   [--meas_spec DMTF]\n");
    printf("   [--meas_hash RAW_BIT|SHA_256|SHA_384|SHA_512|SHA3_256|SHA3_384|SHA3_512|SM3_256]\n");
    printf("   [--mel_spec DMTF]\n");
    printf(
        "   [--asym NONE|RSASSA_2048|RSASSA_3072|RSASSA_4096|RSAPSS_2048|RSAPSS_3072|RSAPSS_4096|ECDSA_P256|ECDSA_P384|ECDSA_P521|SM2_P256|EDDSA_25519|EDDSA_448]\n");
    printf(
        "   [--req_asym NONE|RSASSA_2048|RSASSA_3072|RSASSA_4096|RSAPSS_2048|RSAPSS_3072|RSAPSS_4096|ECDSA_P256|ECDSA_P384|ECDSA_P521|SM2_P256|EDDSA_25519|EDDSA_448]\n");
    printf(
        "   [--dhe NONE|FFDHE_2048|FFDHE_3072|FFDHE_4096|SECP_256_R1|SECP_384_R1|SECP_521_R1|SM2_P256]\n");
    printf("   [--aead AES_128_GCM|AES_256_GCM|CHACHA20_POLY1305|SM4_128_GCM]\n");
    printf("   [--pqc_asym NONE|ML_DSA_44|ML_DSA_65|ML_DSA_87|SLH_DSA_SHA2_128S|SLH_DSA_SHAKE_128S|SLH_DSA_SHA2_128F|SLH_DSA_SHAKE_128F|SLH_DSA_SHA2_192S|SLH_DSA_SHAKE_192S|SLH_DSA_SHA2_192F|SLH_DSA_SHAKE_192F|SLH_DSA_SHA2_256S|SLH_DSA_SHAKE_256S|SLH_DSA_SHA2_256F|SLH_DSA_SHAKE_256F]\n");
    printf("   [--req_pqc_asym NONE|ML_DSA_44|ML_DSA_65|ML_DSA_87|SLH_DSA_SHA2_128S|SLH_DSA_SHAKE_128S|SLH_DSA_SHA2_128F|SLH_DSA_SHAKE_128F|SLH_DSA_SHA2_192S|SLH_DSA_SHAKE_192S|SLH_DSA_SHA2_192F|SLH_DSA_SHAKE_192F|SLH_DSA_SHA2_256S|SLH_DSA_SHAKE_256S|SLH_DSA_SHA2_256F|SLH_DSA_SHAKE_256F]\n");
    printf("   [--kem NONE|ML_KEM_512|ML_KEM_768|ML_KEM_1024]\n");
    printf("   [--key_schedule HMAC_HASH]\n");
    printf("   [--other_param OPAQUE_FMT_1|MULTI_KEY_CONN]\n");
    printf("   [--pqc_first FALSE|TRUE]\n");
    printf("   [--ct_exponent <0~255>]\n");
    printf("   [--rtt <microseconds>]\n");
    printf(
        "   [--peer_cap CACHE|CERT|CHAL|MEAS_NO_SIG|MEAS_SIG|MEAS_FRESH|ENCRYPT|MAC|MUT_AUTH|KEY_EX|PSK|PSK_WITH_CONTEXT|ENCAP|HBEAT|KEY_UPD|HANDSHAKE_IN_CLEAR|PUB_KEY_ID|CHUNK|ALIAS_CERT|SET_CERT|CSR|CERT_INSTALL_RESET|EP_INFO_NO_SIG|EP_INFO_SIG|MEL|EVENT|MULTI_KEY_ONLY|MULTI_KEY_NEG|GET_KEY_PAIR_INFO|SET_KEY_PAIR_INFO]\n");
    printf("   [--basic_mut_auth NO|BASIC]\n");
    printf("   [--mut_auth NO|WO_ENCAP|W_ENCAP|DIGESTS]\n");
    printf("   [--meas_sum NO|TCB|ALL]\n");
    printf("   [--meas_op ONE_BY_ONE|ALL]\n");
    printf("   [--meas_att HASH|RAW|SIG|NEW]\n");
    printf("   [--key_upd REQ|ALL|RSP]\n");
    printf("   [--slot_id <0~7|0xFF>]\n");
    printf("   [--req_slot_id <0~7|0xFF>]\n");
    printf("   [--cert_buf <bytes>]\n");
    printf("   [--cert_block_len <bytes>]\n");
    printf("   [--async FALSE|TRUE]\n");
    printf("   [--async_send_pending <count>]\n");
    printf("   [--async_test CANCEL|STAT]\n");
    printf("   [--save_state <NegotiateStateFileName>]\n");
    printf("   [--load_state <NegotiateStateFileName>]\n");
    printf("   [--exe_mode SHUTDOWN|CONTINUE]\n");
    printf("   [--serve_mode ONESHOT|PERSIST]\n");
    printf("   [--exe_conn VER_ONLY|VCA|DIGEST|CERT|CHAL|MEAS|MEL|GET_CSR|SET_CERT|GET_KEY_PAIR_INFO|SET_KEY_PAIR_INFO|EP_INFO|SUPPORTED_ALGO]\n");
    printf("   [--exe_session KEY_EX|PSK|NO_END|KEY_UPDATE|HEARTBEAT|MEAS|MEL|DIGEST|CERT|GET_CSR|SET_CERT|GET_KEY_PAIR_INFO|SET_KEY_PAIR_INFO|EP_INFO|APP]\n");
    printf("   [--data_transfer_size <bytes>]\n");
    printf("   [--max_spdm_msg_size <bytes>]\n");
    printf("   [--pcap <pcap_file_name>]\n");
    printf("   [--priv_key_mode PEM|RAW]\n");
    printf("   [--verbose | -v]\n");
    printf("\n");
    printf("NOTE:\n");
    printf("   [--trans] is used to select transport layer message. By default, MCTP is used.\n");
    printf(
        "   [--tcp_sub] is sub-option when transport layer is TCP. By default, NO_RI (No RoleInquiry) is used.\n");
    printf(
        "   [--ip] is the IPv4 address for the connection. By default, 127.0.0.1 is used.\n");
    printf(
        "           For Requester, it is the address to connect to.\n");
    printf(
        "           For Responder, it is the address to bind to. If not specified, the Responder binds to all interfaces.\n");
    printf(
        "   [--port] is the port number for the connection. By default, 2323 is used for MCTP/PCI_DOE and 4194 is used for TCP.\n");
    printf("   [--ver] is version. By default, all are used.\n");
    printf(
        "   [--sec_ver] is secured message version. By default, all are used.\n");
    printf(
        "   [--decap_tdisp] is used to additionally expose TDISP directly, without SPDM encapsulation. This option is useful for emulated devices that need to know the TDISP state.\n");
    printf(
        "   [--cap] is capability flags. Multiple flags can be set together. Please use ',' for them.\n");
    printf(
        "           By default, CERT,CHAL,ENCRYPT,MAC,MUT_AUTH,KEY_EX,PSK,ENCAP,HBEAT,KEY_UPD,HANDSHAKE_IN_CLEAR,CHUNK,MULTI_KEY_NEG,EP_INFO_SIG,LARGE_RESP is used for Requester.\n");
    printf(
        "           By default, CACHE,CERT,CHAL,MEAS_SIG,MEL,MEAS_FRESH,ENCRYPT,MAC,MUT_AUTH,KEY_EX,PSK_WITH_CONTEXT,ENCAP,HBEAT,KEY_UPD,HANDSHAKE_IN_CLEAR,CHUNK,SET_CERT,CSR,MULTI_KEY_NEG,GET_KEY_PAIR_INFO,SET_KEY_PAIR_INFO,EP_INFO_SIG,LARGE_RESP is used for Responder.\n");
    printf("   [--hash] is hash algorithm. By default, SHA_384,SHA_256 is used.\n");
    printf("   [--meas_spec] is measurement hash spec. By default, DMTF is used.\n");
    printf(
        "   [--meas_hash] is measurement hash algorithm. By default, SHA_512,SHA_384,SHA_256 is used.\n");
    printf("   [--mel_spec] is mel spec. By default, DMTF is used.\n");
    printf("   [--asym] is asym algorithm. By default, ECDSA_P384,ECDSA_P256 is used.\n");
    printf(
        "   [--req_asym] is requester asym algorithm. By default, RSAPSS_3072,RSAPSS_2048,RSASSA_3072,RSASSA_2048 is used.\n");
    printf(
        "   [--dhe] is DHE algorithm. By default, SECP_384_R1,SECP_256_R1,FFDHE_3072,FFDHE_2048 is used.\n");
    printf("   [--aead] is AEAD algorithm. By default, AES_256_GCM,CHACHA20_POLY1305 is used.\n");
    printf("   [--pqc_asym] is PQC asym algorithm. By default, ML_DSA_44,ML_DSA_65,ML_DSA_87 is used.\n");
    printf("   [--req_pqc_asym] is requester PQC asym algorithm. By default, ML_DSA_44,ML_DSA_65,ML_DSA_87 is used.\n");
    printf("   [--kem] is KEM algorithm. By default, ML_KEM_512,ML_KEM_768,ML_KEM_1024 is used.\n");
    printf("   [--key_schedule] is key schedule algorithm. By default, HMAC_HASH is used.\n");
    printf("   [--other_param] is other parameter support. By default, OPAQUE_FMT_1,MULTI_KEY_CONN is used.\n");
    printf("           Above algorithms also support multiple flags. Please use ',' for them.\n");
    printf("           Not all the algorithms are supported, especially SHA3, EDDSA, and SMx.\n");
    printf("           Please don't mix NIST algo with SMx algo.\n");
    printf(
        "   [--peer_cap] is capability flags for the peer. It is used only when --exe_conn has VER_ONLY.\n");
    printf(
        "   [--pqc_first] is to control if the responder will use PQC at first, if both PQC and traditional algorithms are supported by the requester and the responder. By default, FALSE is used.\n");
    printf(
        "   [--ct_exponent] is the CTExponent advertised in GET_CAPABILITIES/CAPABILITIES. By default, 0 is used.\n");
    printf(
        "           CT = 2^CTExponent microseconds is the time the endpoint needs to generate a cryptographic response.\n");
    printf(
        "           libspdm peers reject a value above 31; a larger value is only for negative testing.\n");
    printf(
        "           A Responder using slow algorithms, such as SLH_DSA, needs a large value to give the Requester enough time.\n");
    printf(
        "   [--rtt] is the round-trip time in microseconds, up to %u. It applies to the Requester only.\n",
        (unsigned int)UINT32_MAX);
    printf(
        "           When it is set, the Requester fails a request whose response does not arrive in time:\n");
    printf(
        "           RTT + ST1 for a request without cryptographic processing, RTT + 2^CTExponent of the Responder otherwise.\n");
    printf(
        "           By default, 0 is used, and the Requester waits for each response indefinitely.\n");
    printf(
        "   [--basic_mut_auth] is the basic mutual authentication policy. BASIC is used in CHALLENGE_AUTH. By default, BASIC is used.\n");
    printf(
        "   [--mut_auth] is the mutual authentication policy. WO_ENCAP, W_ENCAP or DIGESTS is used in KEY_EXCHANGE_RSP. By default, W_ENCAP is used.\n");
    printf(
        "   [--meas_sum] is the measurement summary hash type in CHALLENGE_AUTH, KEY_EXCHANGE_RSP and PSK_EXCHANGE_RSP. By default, ALL is used.\n");
    printf(
        "   [--meas_op] is the measurement operation in GET_MEASUREMEMT. By default, ONE_BY_ONE is used.\n");
    printf(
        "   [--meas_att] is the measurement attribute in GET_MEASUREMEMT. By default, HASH is used.\n");
    printf(
        "           Multiple flags can be set together. Please use ',' for them, e.g. RAW,SIG,NEW.\n");
    printf("           HASH means request measurement digests.\n");
    printf("           RAW means request raw bit stream (RawBitStreamRequested).\n");
    printf(
        "           SIG means request a signature (SignatureRequested) in every GET_MEASUREMENTS.\n");
    printf(
        "               Without SIG, a signature is requested in the last GET_MEASUREMENTS only, if the Responder supports MEAS_SIG.\n");
    printf(
        "           NEW means request a new measurement (NewMeasurementRequested). It is sent with SPDM 1.3 and above only.\n");
    printf(
        "   [--key_upd] is the key update operation in KEY_UPDATE. By default, ALL is used. RSP will trigger encapsulated KEY_UPDATE.\n");
    printf(
        "   [--slot_id] is to select the responder slot ID in GET_MEASUREMENT, CHALLENGE_AUTH, KEY_EXCHANGE and GET_ENDPOINT_INFO. By default, 0 is used.\n");
    printf(
        "   [--req_slot_id] is to select the requester slot ID in KEY_EXCHANGE_RSP, FINISH and Encapsulate GET_ENDPOINT_INFO. By default, 0 is used.\n");
    printf(
        "           0xFF can be used to indicate provisioned certificate chain. No GET_CERTIFICATE is needed.\n");
    printf(
        "           0xFF must be used to if PUB_KEY_ID is set. No GET_DIGEST/GET_CERTIFICATE is sent.\n");
    printf(
        "   [--cert_buf] is the size of the Requester's buffer for a certificate chain, from 1 to 0xFFFF before SPDM 1.4 or without LARGE_RESP_CAP, or to 0xFFFFFFFF with SPDM 1.4 and LARGE_RESP_CAP.\n");
    printf(
        "           By default, LIBSPDM_MAX_CERT_CHAIN_SIZE (%u) is used. It applies to the Requester only.\n",
        (unsigned int)LIBSPDM_MAX_CERT_CHAIN_SIZE);
    printf(
        "           If LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT is 1, a value above LIBSPDM_MAX_CERT_CHAIN_SIZE is meaningless, because libspdm cannot keep a longer chain in the transcript.\n");
    printf(
        "   [--cert_block_len] is the Length requested in each GET_CERTIFICATE. It applies to the Requester only.\n");
    printf(
        "           By default, 0 is used: each request asks for as much as MaxSPDMmsgSize allows.\n");
    printf(
        "           A value above 0xFFFF requires SPDM 1.4 and the Responder's LARGE_RESP capability.\n");
    printf(
        "   [--async] is to use the asynchronous Requester functions of libspdm. It applies to the Requester only. By default, FALSE is used.\n");
    printf(
        "           With TRUE, the connection, GET_DIGESTS, GET_CERTIFICATE and GET_MEASUREMENTS are asynchronous operations, outside and inside a session.\n");
    printf(
        "           The other requests use the synchronous functions. It requires libspdm built with LIBSPDM_ENABLE_ASYNC_REQUESTER.\n");
    printf(
        "   [--async_send_pending] is for testing --async TRUE. The send function of the Requester returns LIBSPDM_STATUS_SEND_PENDING\n");
    printf(
        "           <count> times for each message before it sends the message. This simulates a transport that is not ready. By default, 0 is used.\n");
    printf(
        "   [--async_test] is for testing --async TRUE. Multiple flags can be set together. Please use ',' for them.\n");
    printf(
        "           CANCEL means cancel a GET_DIGESTS after the connection, and show that libspdm then requires a new connection.\n");
    printf(
        "           STAT means print the number of asynchronous operations and of waits for a pending send when the Requester ends.\n");
    printf("   [--save_state] is to save the current negotiated state to a write-only file.\n");
    printf(
        "           The requester and responder will save state after GET_VERSION/GET_CAPABILLITIES/NEGOTIATE_ALGORITHMS.\n");
    printf(
        "           (negotiated state == ver|cap|hash|meas_spec|meas_hash|asym|req_asym|dhe|aead|key_schedule|other_param)\n");
    printf(
        "           The responder should set CACHE capabilities, otherwise the state will not be saved.\n");
    printf(
        "           The requester will clear PRESERVE_NEGOTIATED_STATE_CLEAR bit in END_SESSION to preserve, otherwise this bit is set.\n");
    printf(
        "           The responder will save empty state, if the requester sets PRESERVE_NEGOTIATED_STATE_CLEAR bit in END_SESSION.\n");
    printf(
        "   [--load_state] is to load the negotiated state to current session from a read-only file.\n");
    printf(
        "           The requester and responder will provision the state just after SPDM context is created.\n");
    printf("           The user need guarantee the state file is generated correctly.\n");
    printf(
        "           The command line input - ver|cap|hash|meas_spec|meas_hash|asym|req_asym|dhe|aead|key_schedule|other_param are ignored.\n");
    printf(
        "           The requester will skip GET_VERSION/GET_CAPABILLITIES/NEGOTIATE_ALGORITHMS.\n");
    printf("   [--exe_mode] is used to control the execution mode. By default, it is SHUTDOWN.\n");
    printf("           SHUTDOWN means the requester asks the responder to stop.\n");
    printf(
        "           CONTINUE means the requester asks the responder to preserve the current SPDM context.\n");
    printf(
        "   [--serve_mode] is used to control the Responder's serving lifetime. It applies to the Responder only.\n");
    printf("           By default, it is ONESHOT.\n");
    printf(
        "           ONESHOT means the Responder exits once the connection ends, however it ends.\n");
    printf(
        "           PERSIST means the Responder keeps listening and waits for the next Requester when a\n");
    printf(
        "               connection drops, so a restarting Requester does not take the Responder down.\n");
    printf(
        "               An explicit shutdown request from the Requester still stops the Responder.\n");
    printf(
        "               It cannot be combined with [--tcp_sub RI], which does not listen for connections.\n");
    printf(
        "   [--exe_conn] is used to control the SPDM connection. By default, it is DIGEST,CERT,CHAL,MEAS,MEL,GET_CSR,SET_CERT,GET_KEY_PAIR_INFO,SET_KEY_PAIR_INFO,EP_INFO.\n");
    printf(
        "           VER_ONLY means REQUESTER does not send GET_CAPABILITIES/NEGOTIATE_ALGORITHMS. It is used for quick symmetric authentication with PSK.\n");
    printf("               The version for responder must be provisioned from ver.\n");
    printf("               The capablities for local and peer are from cap|peer_cap.\n");
    printf(
        "               The negotiated algorithms are from hash|meas_spec|meas_hash|asym|req_asym|dhe|aead|key_schedule|other_param and they shall have at most 1 bit set.\n");
    printf("           VCA can be used when all other commands are skipped.\n");
    printf("           DIGEST means send GET_DIGESTS command.\n");
    printf("           CERT means send GET_CERTIFICATE command.\n");
    printf("           CHAL means send CHALLENGE command.\n");
    printf("           MEAS means send GET_MEASUREMENT command.\n");
    printf("           MEL means send GET_MEL command.\n");
    printf("           GET_CSR means send GET_CSR command.\n");
    printf("           SET_CERT means send SET_CERTIFICATE command.\n");
    printf("           GET_KEY_PAIR_INFO means send GET_KEY_PAIR_INFO command.\n");
    printf("           SET_KEY_PAIR_INFO means send SET_KEY_PAIR_INFO command.\n");
    printf("           EP_INFO means send GET_ENDPOINT_INFO command.\n");
    printf(
        "   [--exe_session] is used to control the SPDM session. By default, it is KEY_EX,PSK,KEY_UPDATE,HEARTBEAT,MEAS,MEL,DIGEST,CERT,GET_CSR,SET_CERT,GET_KEY_PAIR_INFO,SET_KEY_PAIR_INFO,EP_INFO,APP.\n");
    printf("           KEY_EX means to setup KEY_EXCHANGE session.\n");
    printf("           PSK means to setup PSK_EXCHANGE session.\n");
    printf("           NO_END means to not send END_SESSION.\n");
    printf("           KEY_UPDATE means to send KEY_UPDATE in session.\n");
    printf("           HEARTBEAT means to send HEARTBEAT in session.\n");
    printf("           MEAS means send GET_MEASUREMENT command in session.\n");
    printf("           MEL means send GET_MEL command in session.\n");
    printf("           DIGEST means send GET_DIGESTS command in session.\n");
    printf("           CERT means send GET_CERTIFICATE command in session.\n");
    printf("           GET_CSR means send GET_CSR command in session.\n");
    printf("           SET_CERT means send SET_CERTIFICATE command in session.\n");
    printf("           GET_KEY_PAIR_INFO means send GET_KEY_PAIR_INFO command in session.\n");
    printf("           SET_KEY_PAIR_INFO means send SET_KEY_PAIR_INFO command in session.\n");
    printf("           EP_INFO means send GET_ENDPOINT_INFO command in session.\n");
    printf("           APP means send vendor defined message or application message in session.\n");
    printf("   [--data_transfer_size] is the DataTransferSize this endpoint advertises, from %u to %u.\n",
           (unsigned int)SPDM_MIN_DATA_TRANSFER_SIZE_VERSION_12,
           (unsigned int)SPDM_EMU_MAX_BUFFER_SIZE);
    printf("           By default, it is derived from the receiver buffer size (%u).\n",
           (unsigned int)LIBSPDM_DATA_TRANSFER_SIZE);
    printf("           A larger value lets a large message, such as MEASUREMENTS, be sent without chunking.\n");
    printf("   [--max_spdm_msg_size] is the MaxSPDMmsgSize this endpoint advertises, from %u to %u.\n",
           (unsigned int)SPDM_MIN_DATA_TRANSFER_SIZE_VERSION_12,
           (unsigned int)SPDM_EMU_MAX_BUFFER_SIZE);
    printf("           By default, it is %u with CHUNK capability, or raised to DataTransferSize if that is larger.\n",
           (unsigned int)LIBSPDM_MAX_SPDM_MSG_SIZE);
    printf("           With CHUNK capability, it shall be greater than or equal to DataTransferSize.\n");
    printf("           Without CHUNK capability, it always equals DataTransferSize, so it cannot be set.\n");
    printf("   [--pcap] is used to generate PCAP dump file for offline analysis.\n");
    printf(
        "   [--priv_key_mode] is uesed to confirm private key mode with LIBSPDM_PRIVATE_KEY_USE_PEM.\n");
    printf(
        "   [--verbose | -v] enables additional traces. By default, traces are suppressed.\n");
}

typedef struct {
    uint32_t value;
    char *name;
} value_string_entry_t;

value_string_entry_t m_transport_value_string_table[] = {
    { SOCKET_TRANSPORT_TYPE_NONE, "NONE"},
    { SOCKET_TRANSPORT_TYPE_MCTP, "MCTP" },
    { SOCKET_TRANSPORT_TYPE_PCI_DOE, "PCI_DOE" },
    { SOCKET_TRANSPORT_TYPE_TCP, "TCP"},
    { SOCKET_TRANSPORT_TYPE_MCTP_LINUX_KERNEL, "MCTP_KERNEL" },
};

value_string_entry_t m_tcp_subtype_string_table[] = {
    { SOCKET_TCP_NO_ROLE_INQUIRY, "NO_RI"},
    { SOCKET_TCP_ROLE_INQUIRY, "RI" }
};

value_string_entry_t m_version_value_string_table[] = {
    { SPDM_MESSAGE_VERSION_10, "1.0" },
    { SPDM_MESSAGE_VERSION_11, "1.1" },
    { SPDM_MESSAGE_VERSION_12, "1.2" },
    { SPDM_MESSAGE_VERSION_13, "1.3" },
    { SPDM_MESSAGE_VERSION_14, "1.4" },
};

value_string_entry_t m_secured_message_version_value_string_table[] = {
    { SECURED_SPDM_VERSION_10, "1.0" },
    { SECURED_SPDM_VERSION_11, "1.1" },
    { SECURED_SPDM_VERSION_12, "1.2" },
};

value_string_entry_t m_spdm_requester_capabilities_string_table[] = {
    { SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP, "CERT" },
    { SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHAL_CAP, "CHAL" },
    { SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP, "ENCRYPT" },
    { SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP, "MAC" },
    { SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MUT_AUTH_CAP, "MUT_AUTH" },
    { SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP, "KEY_EX" },
    { SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PSK_CAP_REQUESTER, "PSK" },
    { SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP, "ENCAP" },
    { SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HBEAT_CAP, "HBEAT" },
    { SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_UPD_CAP, "KEY_UPD" },
    { SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP,
      "HANDSHAKE_IN_CLEAR" },
    { SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PUB_KEY_ID_CAP, "PUB_KEY_ID" },
    { SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP, "CHUNK" },
    { SPDM_GET_CAPABILITIES_REQUEST_FLAGS_EP_INFO_CAP_NO_SIG, "EP_INFO_NO_SIG" },
    { SPDM_GET_CAPABILITIES_REQUEST_FLAGS_EP_INFO_CAP_SIG, "EP_INFO_SIG" },
    { SPDM_GET_CAPABILITIES_REQUEST_FLAGS_EVENT_CAP, "EVENT" },
    { SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MULTI_KEY_CAP_ONLY, "MULTI_KEY_ONLY" },
    { SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MULTI_KEY_CAP_NEG, "MULTI_KEY_NEG" },
    { SPDM_GET_CAPABILITIES_REQUEST_FLAGS_LARGE_RESP_CAP, "LARGE_RESP" },
};

value_string_entry_t m_spdm_responder_capabilities_string_table[] = {
    { SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CACHE_CAP, "CACHE" },
    { SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_CAP, "CERT" },
    { SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP, "CHAL" },
    { SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_NO_SIG, "MEAS_NO_SIG" },
    { SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG, "MEAS_SIG" },
    { SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_FRESH_CAP, "MEAS_FRESH" },
    { SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP, "ENCRYPT" },
    { SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP, "MAC" },
    { SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP, "MUT_AUTH" },
    { SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP, "KEY_EX" },
    { SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP_RESPONDER, "PSK" },
    { SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP_RESPONDER_WITH_CONTEXT,
      "PSK_WITH_CONTEXT" },
    { SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP, "ENCAP" },
    { SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HBEAT_CAP, "HBEAT" },
    { SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_UPD_CAP, "KEY_UPD" },
    { SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP,
      "HANDSHAKE_IN_CLEAR" },
    { SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PUB_KEY_ID_CAP, "PUB_KEY_ID" },
    { SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP, "CHUNK" },
    { SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ALIAS_CERT_CAP, "ALIAS_CERT" },
    { SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_CERT_CAP, "SET_CERT" },
    { SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CSR_CAP, "CSR" },
    { SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_INSTALL_RESET_CAP, "CERT_INSTALL_RESET" },
    { SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_EP_INFO_CAP_NO_SIG, "EP_INFO_NO_SIG" },
    { SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_EP_INFO_CAP_SIG, "EP_INFO_SIG" },
    { SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEL_CAP, "MEL" },
    { SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_EVENT_CAP, "EVENT" },
    { SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MULTI_KEY_CAP_ONLY, "MULTI_KEY_ONLY" },
    { SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MULTI_KEY_CAP_NEG, "MULTI_KEY_NEG" },
    { SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_GET_KEY_PAIR_INFO_CAP, "GET_KEY_PAIR_INFO" },
    { SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_KEY_PAIR_INFO_CAP, "SET_KEY_PAIR_INFO" },
    { SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_KEY_PAIR_RESET_CAP, "SET_KEY_PAIR_RESET" },
    { SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_LARGE_RESP_CAP, "LARGE_RESP" },
};

value_string_entry_t m_hash_value_string_table[] = {
    { SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256, "SHA_256" },
    { SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_384, "SHA_384" },
    { SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_512, "SHA_512" },
    { SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA3_256, "SHA3_256" },
    { SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA3_384, "SHA3_384" },
    { SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA3_512, "SHA3_512" },
    { SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SM3_256, "SM3_256" },
};

value_string_entry_t m_measurement_spec_value_string_table[] = {
    { SPDM_MEASUREMENT_SPECIFICATION_DMTF, "DMTF" },
};

value_string_entry_t m_mel_spec_value_string_table[] = {
    { SPDM_MEL_SPECIFICATION_DMTF, "DMTF" },
};

value_string_entry_t m_measurement_hash_value_string_table[] = {
    { SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_RAW_BIT_STREAM_ONLY,
      "RAW_BIT" },
    { SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256, "SHA_256" },
    { SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_384, "SHA_384" },
    { SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_512, "SHA_512" },
    { SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA3_256, "SHA3_256" },
    { SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA3_384, "SHA3_384" },
    { SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA3_512, "SHA3_512" },
    { SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SM3_256, "SM3_256" },
};

value_string_entry_t m_asym_value_string_table[] = {
    { 0, "NONE" },
    { SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048, "RSASSA_2048" },
    { SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_3072, "RSASSA_3072" },
    { SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_4096, "RSASSA_4096" },
    { SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_2048, "RSAPSS_2048" },
    { SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_3072, "RSAPSS_3072" },
    { SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_4096, "RSAPSS_4096" },
    { SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256,
      "ECDSA_P256" },
    { SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P384,
      "ECDSA_P384" },
    { SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P521,
      "ECDSA_P521" },
    { SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_SM2_ECC_SM2_P256, "SM2_P256" },
    { SPDM_ALGORITHMS_BASE_ASYM_ALGO_EDDSA_ED25519, "EDDSA_25519" },
    { SPDM_ALGORITHMS_BASE_ASYM_ALGO_EDDSA_ED448, "EDDSA_448" },
};

value_string_entry_t m_dhe_value_string_table[] = {
    { 0, "NONE" },
    { SPDM_ALGORITHMS_DHE_NAMED_GROUP_FFDHE_2048, "FFDHE_2048" },
    { SPDM_ALGORITHMS_DHE_NAMED_GROUP_FFDHE_3072, "FFDHE_3072" },
    { SPDM_ALGORITHMS_DHE_NAMED_GROUP_FFDHE_4096, "FFDHE_4096" },
    { SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_256_R1, "SECP_256_R1" },
    { SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_384_R1, "SECP_384_R1" },
    { SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_521_R1, "SECP_521_R1" },
    { SPDM_ALGORITHMS_DHE_NAMED_GROUP_SM2_P256, "SM2_P256" },
};

value_string_entry_t m_aead_value_string_table[] = {
    { SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AES_128_GCM, "AES_128_GCM" },
    { SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AES_256_GCM, "AES_256_GCM" },
    { SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_CHACHA20_POLY1305,
      "CHACHA20_POLY1305" },
    { SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AEAD_SM4_GCM, "SM4_128_GCM" },
};

value_string_entry_t m_pqc_asym_value_string_table[] = {
    { 0, "NONE" },
    { SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_44, "ML_DSA_44" },
    { SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_65, "ML_DSA_65" },
    { SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_87, "ML_DSA_87" },
    { SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_128S, "SLH_DSA_SHA2_128S" },
    { SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_128S, "SLH_DSA_SHAKE_128S" },
    { SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_128F, "SLH_DSA_SHA2_128F" },
    { SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_128F, "SLH_DSA_SHAKE_128F" },
    { SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_192S, "SLH_DSA_SHA2_192S" },
    { SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_192S, "SLH_DSA_SHAKE_192S" },
    { SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_192F, "SLH_DSA_SHA2_192F" },
    { SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_192F, "SLH_DSA_SHAKE_192F" },
    { SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_256S, "SLH_DSA_SHA2_256S" },
    { SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_256S, "SLH_DSA_SHAKE_256S" },
    { SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_256F, "SLH_DSA_SHA2_256F" },
    { SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_256F, "SLH_DSA_SHAKE_256F" },
};

value_string_entry_t m_kem_value_string_table[] = {
    { 0, "NONE" },
    { SPDM_ALGORITHMS_KEM_ALG_ML_KEM_512, "ML_KEM_512" },
    { SPDM_ALGORITHMS_KEM_ALG_ML_KEM_768, "ML_KEM_768" },
    { SPDM_ALGORITHMS_KEM_ALG_ML_KEM_1024, "ML_KEM_1024" },
};

value_string_entry_t m_key_schedule_value_string_table[] = {
    { SPDM_ALGORITHMS_KEY_SCHEDULE_SPDM, "HMAC_HASH" },
};

value_string_entry_t m_other_param_value_string_table[] = {
    { SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1, "OPAQUE_FMT_1" },
    { SPDM_ALGORITHMS_MULTI_KEY_CONN, "MULTI_KEY_CONN" },
};

value_string_entry_t m_pqc_first_policy_string_table[] = {
    { false, "FALSE" },
    { true, "TRUE" },
};

value_string_entry_t m_async_test_string_table[] = {
    { ASYNC_TEST_CANCEL, "CANCEL" },
    { ASYNC_TEST_STAT, "STAT" },
};

value_string_entry_t m_basic_mut_auth_policy_string_table[] = {
    { 0, "NO" },
    { 1, "BASIC" },
};

value_string_entry_t m_mut_auth_policy_string_table[] = {
    { 0, "NO" },
    { SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED, "WO_ENCAP" },
    { SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST,
      "W_ENCAP" },
    { SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_GET_DIGESTS,
      "DIGESTS" },
};

value_string_entry_t m_measurement_summary_hash_type_string_table[] = {
    { SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH, "NO" },
    { SPDM_CHALLENGE_REQUEST_TCB_COMPONENT_MEASUREMENT_HASH, "TCB" },
    { SPDM_CHALLENGE_REQUEST_ALL_MEASUREMENTS_HASH, "ALL" },
};

value_string_entry_t m_measurement_operation_string_table[] = {
    { SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_TOTAL_NUMBER_OF_MEASUREMENTS,
      "ONE_BY_ONE" },
    { SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_ALL_MEASUREMENTS,
      "ALL" },
};

value_string_entry_t m_measurement_attribute_string_table[] = {
    { 0,
      "HASH" },
    { SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_RAW_BIT_STREAM_REQUESTED,
      "RAW" },
    { SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE,
      "SIG" },
    { SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_NEW_MEASUREMENT_REQUESTED,
      "NEW" },
};

value_string_entry_t m_key_update_action_string_table[] = {
    { LIBSPDM_KEY_UPDATE_ACTION_REQUESTER, "REQ" },
    { LIBSPDM_KEY_UPDATE_ACTION_RESPONDER, "RSP" },
    { LIBSPDM_KEY_UPDATE_ACTION_MAX, "ALL" },
};

value_string_entry_t m_slot_id_string_table[] = {
    { 0x0, "0" }, { 0x1, "1" }, { 0x2, "2" },
    { 0x3, "3" }, { 0x4, "4" }, { 0x5, "5" },
    { 0x6, "6" }, { 0x7, "7" }, { 0xFF, "0xFF" },
};

value_string_entry_t m_exe_mode_string_table[] = {
    { EXE_MODE_SHUTDOWN, "SHUTDOWN" },
    { EXE_MODE_CONTINUE, "CONTINUE" },
};

value_string_entry_t m_serve_mode_string_table[] = {
    { SERVE_MODE_ONESHOT, "ONESHOT" },
    { SERVE_MODE_PERSIST, "PERSIST" },
};

value_string_entry_t m_exe_connection_string_table[] = {
    { EXE_CONNECTION_VERSION_ONLY, "VER_ONLY" },
    { 0, "VCA" },
    { EXE_CONNECTION_DIGEST, "DIGEST" },
    { EXE_CONNECTION_CERT, "CERT" },
    { EXE_CONNECTION_CHAL, "CHAL" },
    { EXE_CONNECTION_MEAS, "MEAS" },
    { EXE_CONNECTION_MEL, "MEL" },
    { EXE_CONNECTION_SET_CERT, "SET_CERT" },
    { EXE_CONNECTION_GET_CSR, "GET_CSR" },
    { EXE_CONNECTION_GET_KEY_PAIR_INFO, "GET_KEY_PAIR_INFO" },
    { EXE_CONNECTION_SET_KEY_PAIR_INFO, "SET_KEY_PAIR_INFO" },
    { EXE_CONNECTION_EP_INFO, "EP_INFO" },
    { EXE_CONNECTION_SUPPORTED_ALGO, "SUPPORTED_ALGO" },
};

value_string_entry_t m_exe_session_string_table[] = {
    { EXE_SESSION_KEY_EX, "KEY_EX" },
    { EXE_SESSION_PSK, "PSK" },
    { EXE_SESSION_NO_END, "NO_END" },
    { EXE_SESSION_KEY_UPDATE, "KEY_UPDATE" },
    { EXE_SESSION_HEARTBEAT, "HEARTBEAT" },
    { EXE_SESSION_MEAS, "MEAS" },
    { EXE_SESSION_MEL, "MEL" },
    { EXE_SESSION_GET_KEY_PAIR_INFO, "GET_KEY_PAIR_INFO" },
    { EXE_SESSION_SET_KEY_PAIR_INFO, "SET_KEY_PAIR_INFO" },
    { EXE_SESSION_DIGEST, "DIGEST" },
    { EXE_SESSION_CERT, "CERT" },
    { EXE_SESSION_SET_CERT, "SET_CERT" },
    { EXE_SESSION_GET_CSR, "GET_CSR" },
    { EXE_SESSION_APP, "APP" },
    { EXE_SESSION_EP_INFO, "EP_INFO" },
};

bool get_value_from_name(const value_string_entry_t *table,
                         size_t entry_count, const char *name,
                         uint32_t *value)
{
    size_t index;

    for (index = 0; index < entry_count; index++) {
        if (strcmp(name, table[index].name) == 0) {
            *value = table[index].value;
            return true;
        }
    }
    return false;
}

bool get_flags_from_name(const value_string_entry_t *table,
                         size_t entry_count, const char *name,
                         uint32_t *flags)
{
    uint32_t value;
    char *flag_name;
    char *local_name;
    bool ret;

    local_name = (void *)malloc(strlen(name) + 1);
    if (local_name == NULL) {
        return false;
    }
    strcpy(local_name, name);


    /* name = Flag1,Flag2,...,FlagN*/

    *flags = 0;
    flag_name = strtok(local_name, ",");
    while (flag_name != NULL) {
        if (!get_value_from_name(table, entry_count, flag_name,
                                 &value)) {
            printf("unsupported flag - %s\n", flag_name);
            ret = false;
            goto done;
        }
        *flags |= value;
        flag_name = strtok(NULL, ",");
    }
    /* allow *flags to be 0 */
    ret = true;
done:
    free(local_name);
    return ret;
}

/* Print the names of every bit set in "flags", looked up in "table". Bits without a
 * matching table entry are printed as their raw hex value. Prints "NONE" if no bit is set. */
static void dump_flag_names(const value_string_entry_t *table, size_t entry_count,
                            uint32_t flags)
{
    size_t index;
    uint32_t remaining;
    bool first;

    if (flags == 0) {
        printf("NONE");
        return;
    }

    remaining = flags;
    first = true;
    for (index = 0; index < entry_count; index++) {
        if (table[index].value != 0 &&
            (flags & table[index].value) == table[index].value) {
            printf("%s%s", first ? "" : ",", table[index].name);
            first = false;
            remaining &= ~table[index].value;
        }
    }
    if (remaining != 0) {
        printf("%s0x%08x", first ? "" : ",", remaining);
    }
}

void dump_supported_algorithms(const void *buffer, size_t buffer_size)
{
    const spdm_supported_algorithms_block_t *block;
    const spdm_negotiate_algorithms_common_struct_table_t *alg_struct;
    size_t index;

    if (buffer_size < sizeof(spdm_supported_algorithms_block_t)) {
        printf("SupportedAlgorithms: truncated (%u bytes)\n", (uint32_t)buffer_size);
        return;
    }
    block = buffer;

    printf("SupportedAlgorithms:\n");
    printf("  AlgStructCount        - %d\n", block->param1);
    printf("  Length                - %d\n", block->length);
    printf("  MeasurementSpec       - ");
    dump_flag_names(m_measurement_spec_value_string_table,
                    LIBSPDM_ARRAY_SIZE(m_measurement_spec_value_string_table),
                    block->measurement_specification);
    printf("\n");
    printf("  OtherParams           - ");
    dump_flag_names(m_other_param_value_string_table,
                    LIBSPDM_ARRAY_SIZE(m_other_param_value_string_table),
                    block->other_params_support);
    printf("\n");
    printf("  BaseAsymAlgo          - ");
    dump_flag_names(m_asym_value_string_table,
                    LIBSPDM_ARRAY_SIZE(m_asym_value_string_table),
                    block->base_asym_algo);
    printf("\n");
    printf("  BaseHashAlgo          - ");
    dump_flag_names(m_hash_value_string_table,
                    LIBSPDM_ARRAY_SIZE(m_hash_value_string_table),
                    block->base_hash_algo);
    printf("\n");
    printf("  PqcAsymAlgo           - ");
    dump_flag_names(m_pqc_asym_value_string_table,
                    LIBSPDM_ARRAY_SIZE(m_pqc_asym_value_string_table),
                    block->pqc_asym_algo);
    printf("\n");
    printf("  MelSpec               - ");
    dump_flag_names(m_mel_spec_value_string_table,
                    LIBSPDM_ARRAY_SIZE(m_mel_spec_value_string_table),
                    block->mel_specification);
    printf("\n");

    alg_struct = (const spdm_negotiate_algorithms_common_struct_table_t *)(block + 1);
    for (index = 0; index < block->param1; index++) {
        /* Bounds-check each fixed-size AlgStruct table against the buffer. */
        if ((const uint8_t *)(&alg_struct[index + 1]) >
            ((const uint8_t *)buffer + buffer_size)) {
            printf("  AlgStruct[%u]           - truncated\n", (uint32_t)index);
            break;
        }
        switch (alg_struct[index].alg_type) {
        case SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_DHE:
            printf("  DHE                   - ");
            dump_flag_names(m_dhe_value_string_table,
                            LIBSPDM_ARRAY_SIZE(m_dhe_value_string_table),
                            alg_struct[index].alg_supported);
            break;
        case SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_AEAD:
            printf("  AEAD                  - ");
            dump_flag_names(m_aead_value_string_table,
                            LIBSPDM_ARRAY_SIZE(m_aead_value_string_table),
                            alg_struct[index].alg_supported);
            break;
        case SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_REQ_BASE_ASYM_ALG:
            printf("  ReqBaseAsymAlg        - ");
            dump_flag_names(m_asym_value_string_table,
                            LIBSPDM_ARRAY_SIZE(m_asym_value_string_table),
                            alg_struct[index].alg_supported);
            break;
        case SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_KEY_SCHEDULE:
            printf("  KeySchedule           - ");
            dump_flag_names(m_key_schedule_value_string_table,
                            LIBSPDM_ARRAY_SIZE(m_key_schedule_value_string_table),
                            alg_struct[index].alg_supported);
            break;
        case SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_REQ_PQC_ASYM_ALG:
            printf("  ReqPqcAsymAlg         - ");
            dump_flag_names(m_pqc_asym_value_string_table,
                            LIBSPDM_ARRAY_SIZE(m_pqc_asym_value_string_table),
                            alg_struct[index].alg_supported);
            break;
        case SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_KEM_ALG:
            printf("  KEM                   - ");
            dump_flag_names(m_kem_value_string_table,
                            LIBSPDM_ARRAY_SIZE(m_kem_value_string_table),
                            alg_struct[index].alg_supported);
            break;
        default:
            printf("  AlgType(0x%02x)          - 0x%04x",
                   alg_struct[index].alg_type, alg_struct[index].alg_supported);
            break;
        }
        printf("\n");
    }
}

/* libspdm derives the DataTransferSize an endpoint advertises from the receiver
 * buffer size, minus the transport header and tail registered for the transport
 * in use. Those are LIBSPDM_TRANSPORT_HEADER_SIZE and LIBSPDM_TRANSPORT_TAIL_SIZE
 * for every transport except NONE, which registers neither. So advertising a
 * smaller DataTransferSize means registering a smaller receiver buffer. */
uint32_t spdm_emu_get_receiver_buffer_size(void)
{
    if (m_use_data_transfer_size == 0) {
        return LIBSPDM_RECEIVER_BUFFER_SIZE;
    }
    if (m_use_transport_layer == SOCKET_TRANSPORT_TYPE_NONE) {
        return m_use_data_transfer_size;
    }
    return m_use_data_transfer_size + LIBSPDM_TRANSPORT_ADDITIONAL_SIZE;
}

static uint32_t spdm_emu_max_u32(uint32_t a, uint32_t b)
{
    return (a > b) ? a : b;
}

/* Without chunking no message can be larger than DataTransferSize, so the sender
 * buffer follows the receiver buffer. A DataTransferSize above the build's sender
 * buffer also enlarges it, so that the endpoint can send a message of that size
 * in one piece too. */
uint32_t spdm_emu_get_sender_buffer_size(bool chunk_cap)
{
    if (m_use_data_transfer_size == 0) {
        return LIBSPDM_SENDER_BUFFER_SIZE;
    }
    if (!chunk_cap || (m_use_data_transfer_size > LIBSPDM_SENDER_DATA_TRANSFER_SIZE)) {
        return spdm_emu_get_receiver_buffer_size();
    }
    return LIBSPDM_SENDER_BUFFER_SIZE;
}

/* Returns the MaxSPDMmsgSize to register, or 0 if --max_spdm_msg_size conflicts with
 * DataTransferSize. DSP0274 requires MaxSPDMmsgSize to equal DataTransferSize without
 * CHUNK_CAP, and to be at least DataTransferSize with it. */
uint32_t spdm_emu_get_max_spdm_msg_size(bool chunk_cap)
{
    uint32_t data_transfer_size;
    uint32_t sender_data_transfer_size;

    data_transfer_size = spdm_emu_get_receiver_buffer_size();
    sender_data_transfer_size = spdm_emu_get_sender_buffer_size(chunk_cap);
    if (m_use_transport_layer != SOCKET_TRANSPORT_TYPE_NONE) {
        data_transfer_size -= LIBSPDM_TRANSPORT_ADDITIONAL_SIZE;
        sender_data_transfer_size -= LIBSPDM_TRANSPORT_ADDITIONAL_SIZE;
    }

    if (!chunk_cap) {
        if ((m_use_max_spdm_msg_size != 0) && (m_use_max_spdm_msg_size != data_transfer_size)) {
            EMU_ERR("--max_spdm_msg_size (%u) must equal DataTransferSize (%u) without CHUNK_CAP\n",
                    m_use_max_spdm_msg_size, data_transfer_size);
            return 0;
        }
        return data_transfer_size;
    }

    if (m_use_max_spdm_msg_size != 0) {
        if ((m_use_max_spdm_msg_size < data_transfer_size) ||
            (m_use_max_spdm_msg_size < sender_data_transfer_size)) {
            EMU_ERR("--max_spdm_msg_size (%u) must be greater than or equal to DataTransferSize (%u)\n",
                    m_use_max_spdm_msg_size,
                    spdm_emu_max_u32(data_transfer_size, sender_data_transfer_size));
            return 0;
        }
        return m_use_max_spdm_msg_size;
    }
    return spdm_emu_max_u32(LIBSPDM_MAX_SPDM_MSG_SIZE,
                            spdm_emu_max_u32(data_transfer_size, sender_data_transfer_size));
}

void process_args(char *program_name, int argc, char *argv[])
{
    uint32_t data32;
    char *pcap_file_name;

    pcap_file_name = NULL;

    if (argc == 1) {
        return;
    }

    argc--;
    argv++;

    if ((strcmp(argv[0], "-h") == 0) || (strcmp(argv[0], "--help") == 0)) {
        print_usage(program_name);
        exit(0);
    }

    while (argc > 0) {
        if (strcmp(argv[0], "--trans") == 0) {
            if (argc >= 2) {
                if (!get_value_from_name(
                        m_transport_value_string_table,
                        LIBSPDM_ARRAY_SIZE(
                            m_transport_value_string_table),
                        argv[1], &m_use_transport_layer)) {
                    printf("invalid --trans %s\n", argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                printf("trans - 0x%x\n", m_use_transport_layer);
#ifdef _MSC_VER
                if (m_use_transport_layer ==
                        SOCKET_TRANSPORT_TYPE_MCTP_LINUX_KERNEL) {
                    printf("MCTP_KERNEL transport is only supported on Linux.\n");
                    exit(1);
                }
#endif
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --trans\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--tcp_sub") == 0) {
            if (argc >= 2) {
                if (!get_value_from_name(
                        m_tcp_subtype_string_table,
                        LIBSPDM_ARRAY_SIZE(
                            m_tcp_subtype_string_table),
                        argv[1], &m_use_tcp_role_inquiry)) {
                    printf("invalid --tcp_sub %s\n", argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                printf("tcp_sub - 0x%x\n", m_use_tcp_role_inquiry);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --tcp_sub\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--ip") == 0) {
            if (argc >= 2) {
                if (strlen(argv[1]) >= sizeof(m_ip_address_string)) {
                    printf("invalid --ip %s (too long)\n", argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                strncpy(m_ip_address_string, argv[1], sizeof(m_ip_address_string) - 1);
                m_ip_address_string[sizeof(m_ip_address_string) - 1] = '\0';
                m_ip_explicitly_set = true;
                printf("ip - %s\n", m_ip_address_string);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --ip\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--iface") == 0) {
            if (argc >= 2) {
                if (argv[1][0] == '\0' || strlen(argv[1]) >= sizeof(m_bind_interface)) {
                    printf("invalid --iface %s\n", argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                strncpy(m_bind_interface, argv[1], sizeof(m_bind_interface) - 1);
                m_bind_interface[sizeof(m_bind_interface) - 1] = '\0';
                printf("iface - %s\n", m_bind_interface);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --iface\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--port") == 0) {
            if (argc >= 2) {
                m_custom_port = (uint16_t)atoi(argv[1]);
                if (m_custom_port == 0) {
                    printf("invalid --port %s\n", argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                printf("port - %d\n", m_custom_port);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --port\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--ver") == 0) {
            if (argc >= 2) {
                if (!get_value_from_name(
                        m_version_value_string_table,
                        LIBSPDM_ARRAY_SIZE(
                            m_version_value_string_table),
                        argv[1], &data32)) {
                    printf("invalid --ver %s\n", argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                m_use_version = (uint8_t)data32;
                printf("ver - 0x%02x\n", m_use_version);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --ver\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--sec_ver") == 0) {
            if (argc >= 2) {
                if (!get_value_from_name(
                        m_secured_message_version_value_string_table,
                        LIBSPDM_ARRAY_SIZE(
                            m_secured_message_version_value_string_table),
                        argv[1], &data32)) {
                    printf("invalid --sec_ver %s\n",
                           argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                m_use_secured_message_version = (uint8_t)data32;
                printf("sec_ver - 0x%02x\n",
                       m_use_secured_message_version);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --sec_ver\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--decap_tdisp") == 0) {
            m_decap_tdisp = true;
            argc -= 1;
            argv += 1;
            continue;
        }

        if (strcmp(argv[0], "--cap") == 0) {
            if (argc >= 2) {
                value_string_entry_t *CapabilitiesStringTable;
                size_t count;

                if (strcmp(program_name,
                           "spdm_requester_emu") == 0) {
                    CapabilitiesStringTable =
                        m_spdm_requester_capabilities_string_table;
                    count = LIBSPDM_ARRAY_SIZE(
                        m_spdm_requester_capabilities_string_table);
                } else if (strcmp(program_name,
                                  "spdm_responder_emu") == 0) {
                    CapabilitiesStringTable =
                        m_spdm_responder_capabilities_string_table;
                    count = LIBSPDM_ARRAY_SIZE(
                        m_spdm_responder_capabilities_string_table);
                } else {
                    LIBSPDM_ASSERT(false);
                    printf("unsupported --cap\n");
                    print_usage(program_name);
                    exit(1);
                }
                if (!get_flags_from_name(
                        CapabilitiesStringTable, count,
                        argv[1], &m_use_capability_flags)) {
                    printf("invalid --cap %s\n", argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                printf("cap - 0x%08x\n",
                       m_use_capability_flags);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --cap\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--peer_cap") == 0) {
            if (argc >= 2) {
                value_string_entry_t *CapabilitiesStringTable;
                size_t count;

                if (strcmp(program_name,
                           "spdm_responder_emu") == 0) {
                    CapabilitiesStringTable =
                        m_spdm_requester_capabilities_string_table;
                    count = LIBSPDM_ARRAY_SIZE(
                        m_spdm_requester_capabilities_string_table);
                } else if (strcmp(program_name,
                                  "spdm_requester_emu") == 0) {
                    CapabilitiesStringTable =
                        m_spdm_responder_capabilities_string_table;
                    count = LIBSPDM_ARRAY_SIZE(
                        m_spdm_responder_capabilities_string_table);
                } else {
                    LIBSPDM_ASSERT(false);
                    printf("unsupported --peer_cap\n");
                    print_usage(program_name);
                    exit(1);
                }
                if (!get_flags_from_name(
                        CapabilitiesStringTable, count,
                        argv[1], &m_use_peer_capability_flags)) {
                    printf("invalid --peer_cap %s\n", argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                printf("peer_cap - 0x%08x\n",
                       m_use_peer_capability_flags);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --peer_cap\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--hash") == 0) {
            if (argc >= 2) {
                if (!get_flags_from_name(
                        m_hash_value_string_table,
                        LIBSPDM_ARRAY_SIZE(
                            m_hash_value_string_table),
                        argv[1], &m_support_hash_algo)) {
                    printf("invalid --hash %s\n", argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                printf("hash - 0x%08x\n", m_support_hash_algo);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --hash\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--meas_spec") == 0) {
            if (argc >= 2) {
                if (!get_flags_from_name(
                        m_measurement_spec_value_string_table,
                        LIBSPDM_ARRAY_SIZE(
                            m_measurement_spec_value_string_table),
                        argv[1], &data32)) {
                    printf("invalid --meas_spec %s\n",
                           argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                m_support_measurement_spec = (uint8_t)data32;
                printf("meas_spec - 0x%02x\n",
                       m_support_measurement_spec);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --meas_spec\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--mel_spec") == 0) {
            if (argc >= 2) {
                if (!get_flags_from_name(
                        m_mel_spec_value_string_table,
                        LIBSPDM_ARRAY_SIZE(
                            m_mel_spec_value_string_table),
                        argv[1], &data32)) {
                    printf("invalid --mel_spec %s\n",
                           argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                m_support_mel_spec = (uint8_t)data32;
                printf("mel_spec - 0x%02x\n",
                       m_support_mel_spec);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --mel_spec\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--meas_hash") == 0) {
            if (argc >= 2) {
                if (!get_flags_from_name(
                        m_measurement_hash_value_string_table,
                        LIBSPDM_ARRAY_SIZE(
                            m_measurement_hash_value_string_table),
                        argv[1],
                        &m_support_measurement_hash_algo)) {
                    printf("invalid --meas_hash %s\n",
                           argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                printf("meas_hash - 0x%08x\n",
                       m_support_measurement_hash_algo);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --meas_hash\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--asym") == 0) {
            if (argc >= 2) {
                if (!get_flags_from_name(
                        m_asym_value_string_table,
                        LIBSPDM_ARRAY_SIZE(
                            m_asym_value_string_table),
                        argv[1], &m_support_asym_algo)) {
                    printf("invalid --asym %s\n", argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                printf("asym - 0x%08x\n", m_support_asym_algo);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --asym\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--req_asym") == 0) {
            if (argc >= 2) {
                if (!get_flags_from_name(
                        m_asym_value_string_table,
                        LIBSPDM_ARRAY_SIZE(
                            m_asym_value_string_table),
                        argv[1], &data32)) {
                    printf("invalid --req_asym %s\n",
                           argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                m_support_req_asym_algo = (uint16_t)data32;
                printf("req_asym - 0x%04x\n",
                       m_support_req_asym_algo);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --req_asym\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--dhe") == 0) {
            if (argc >= 2) {
                if (!get_flags_from_name(
                        m_dhe_value_string_table,
                        LIBSPDM_ARRAY_SIZE(m_dhe_value_string_table),
                        argv[1], &data32)) {
                    printf("invalid --dhe %s\n", argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                m_support_dhe_algo = (uint16_t)data32;
                printf("dhe - 0x%04x\n", m_support_dhe_algo);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --dhe\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--aead") == 0) {
            if (argc >= 2) {
                if (!get_flags_from_name(
                        m_aead_value_string_table,
                        LIBSPDM_ARRAY_SIZE(
                            m_aead_value_string_table),
                        argv[1], &data32)) {
                    printf("invalid --aead %s\n", argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                m_support_aead_algo = (uint16_t)data32;
                printf("aead - 0x%04x\n", m_support_aead_algo);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --aead\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--pqc_asym") == 0) {
            if (argc >= 2) {
                if (!get_flags_from_name(
                        m_pqc_asym_value_string_table,
                        LIBSPDM_ARRAY_SIZE(
                            m_pqc_asym_value_string_table),
                        argv[1], &m_support_pqc_asym_algo)) {
                    printf("invalid --pqc_asym %s\n", argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                printf("pqc_asym - 0x%08x\n", m_support_pqc_asym_algo);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --pqc_asym\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--req_pqc_asym") == 0) {
            if (argc >= 2) {
                if (!get_flags_from_name(
                        m_pqc_asym_value_string_table,
                        LIBSPDM_ARRAY_SIZE(
                            m_pqc_asym_value_string_table),
                        argv[1], &data32)) {
                    printf("invalid --req_pqc_asym %s\n",
                           argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                m_support_req_pqc_asym_algo = data32;
                printf("req_pqc_asym - 0x%08x\n",
                       m_support_req_pqc_asym_algo);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --req_pqc_asym\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--kem") == 0) {
            if (argc >= 2) {
                if (!get_flags_from_name(
                        m_kem_value_string_table,
                        LIBSPDM_ARRAY_SIZE(m_kem_value_string_table),
                        argv[1], &data32)) {
                    printf("invalid --kem %s\n", argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                m_support_kem_algo = data32;
                printf("kem - 0x%08x\n", m_support_kem_algo);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --kem\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--key_schedule") == 0) {
            if (argc >= 2) {
                if (!get_flags_from_name(
                        m_key_schedule_value_string_table,
                        LIBSPDM_ARRAY_SIZE(
                            m_key_schedule_value_string_table),
                        argv[1], &data32)) {
                    printf("invalid --key_schedule %s\n",
                           argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                m_support_key_schedule_algo = (uint16_t)data32;
                printf("key_schedule - 0x%04x\n",
                       m_support_key_schedule_algo);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --key_schedule\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--other_param") == 0) {
            if (argc >= 2) {
                if (!get_flags_from_name(
                        m_other_param_value_string_table,
                        LIBSPDM_ARRAY_SIZE(
                            m_other_param_value_string_table),
                        argv[1], &data32)) {
                    printf("invalid --other_param %s\n",
                           argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                m_support_other_params_support = (uint8_t)data32;
                printf("other_param - 0x%04x\n",
                       m_support_other_params_support);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --other_param\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--pqc_first") == 0) {
            if (argc >= 2) {
                if (!get_value_from_name(
                        m_pqc_first_policy_string_table,
                        LIBSPDM_ARRAY_SIZE(m_pqc_first_policy_string_table),
                        argv[1], &data32)) {
                    printf("invalid --pqc_first %s\n", argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                m_support_pqc_first = (bool)data32;
                printf("pqc_first - 0x%02x\n", m_support_pqc_first);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --pqc_first\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--ct_exponent") == 0) {
            if (argc >= 2) {
                char *end;
                unsigned long value;

                value = strtoul(argv[1], &end, 0);
                if ((end == argv[1]) || (*end != '\0') || (argv[1][0] == '-') ||
                    (value > UINT8_MAX)) {
                    printf("invalid --ct_exponent %s\n", argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                m_use_ct_exponent = (uint8_t)value;
                printf("ct_exponent - 0x%02x\n", m_use_ct_exponent);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --ct_exponent\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--rtt") == 0) {
            if (argc >= 2) {
                char *end;
                unsigned long long value;

                value = strtoull(argv[1], &end, 0);
                if ((end == argv[1]) || (*end != '\0') || (argv[1][0] == '-') ||
                    (value > UINT32_MAX)) {
                    printf("invalid --rtt %s\n", argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                m_use_rtt_us = (uint64_t)value;
                printf("rtt - %llu us\n", (unsigned long long)m_use_rtt_us);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --rtt\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--basic_mut_auth") == 0) {
            if (argc >= 2) {
                if (!get_value_from_name(
                        m_basic_mut_auth_policy_string_table,
                        LIBSPDM_ARRAY_SIZE(
                            m_basic_mut_auth_policy_string_table),
                        argv[1], &data32)) {
                    printf("invalid --basic_mut_auth %s\n",
                           argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                m_use_basic_mut_auth = (uint8_t)data32;
                printf("basic_mut_auth - 0x%02x\n",
                       m_use_basic_mut_auth);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --basic_mut_auth\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--mut_auth") == 0) {
            if (argc >= 2) {
                if (!get_value_from_name(
                        m_mut_auth_policy_string_table,
                        LIBSPDM_ARRAY_SIZE(
                            m_mut_auth_policy_string_table),
                        argv[1], &data32)) {
                    printf("invalid --mut_auth %s\n",
                           argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                m_use_mut_auth = (uint8_t)data32;
                printf("mut_auth - 0x%02x\n", m_use_mut_auth);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --mut_auth\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--meas_sum") == 0) {
            if (argc >= 2) {
                if (!get_value_from_name(
                        m_measurement_summary_hash_type_string_table,
                        LIBSPDM_ARRAY_SIZE(
                            m_measurement_summary_hash_type_string_table),
                        argv[1], &data32)) {
                    printf("invalid --meas_sum %s\n",
                           argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                m_use_measurement_summary_hash_type =
                    (uint8_t)data32;
                printf("meas_sum - 0x%02x\n",
                       m_use_measurement_summary_hash_type);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --meas_sum\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--meas_op") == 0) {
            if (argc >= 2) {
                if (!get_value_from_name(
                        m_measurement_operation_string_table,
                        LIBSPDM_ARRAY_SIZE(
                            m_measurement_operation_string_table),
                        argv[1], &data32)) {
                    printf("invalid --meas_op %s\n",
                           argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                m_use_measurement_operation = (uint8_t)data32;
                printf("meas_op - 0x%02x\n",
                       m_use_measurement_operation);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --meas_op\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--meas_att") == 0) {
            if (argc >= 2) {
                if (!get_flags_from_name(
                        m_measurement_attribute_string_table,
                        LIBSPDM_ARRAY_SIZE(
                            m_measurement_attribute_string_table),
                        argv[1], &data32)) {
                    printf("invalid --meas_att %s\n",
                           argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                m_use_measurement_attribute = (uint8_t)data32;
                printf("meas_att - 0x%02x\n",
                       m_use_measurement_attribute);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --meas_att\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--key_upd") == 0) {
            if (argc >= 2) {
                if (!get_value_from_name(
                        m_key_update_action_string_table,
                        LIBSPDM_ARRAY_SIZE(
                            m_key_update_action_string_table),
                        argv[1], &data32)) {
                    printf("invalid --key_upd %s\n",
                           argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                m_use_key_update_action = data32;
                printf("key_upd - 0x%08x\n",
                       m_use_key_update_action);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --key_upd\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--slot_id") == 0) {
            if (argc >= 2) {
                if (!get_value_from_name(
                        m_slot_id_string_table,
                        LIBSPDM_ARRAY_SIZE(m_slot_id_string_table),
                        argv[1], &data32)) {
                    printf("invalid --slot_id %s\n",
                           argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                m_use_slot_id = (uint8_t)data32;
                printf("slot_id - 0x%02x\n", m_use_slot_id);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --slot_id\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--req_slot_id") == 0) {
            if (argc >= 2) {
                if (!get_value_from_name(
                        m_slot_id_string_table,
                        LIBSPDM_ARRAY_SIZE(m_slot_id_string_table),
                        argv[1], &data32)) {
                    printf("invalid --req_slot_id %s\n",
                           argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                m_use_req_slot_id = (uint8_t)data32;
                printf("req_slot_id - 0x%02x\n", m_use_req_slot_id);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --req_slot_id\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--cert_buf") == 0) {
            if (argc >= 2) {
                char *end;
                unsigned long long value;

                value = strtoull(argv[1], &end, 0);
                if ((end == argv[1]) || (*end != '\0') || (argv[1][0] == '-') ||
                    (value == 0) || (value > UINT32_MAX)) {
                    printf("invalid --cert_buf %s\n", argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
                /* libspdm keeps the chain in a LIBSPDM_MAX_CERT_CHAIN_SIZE transcript buffer. */
                if (value > LIBSPDM_MAX_CERT_CHAIN_SIZE) {
                    printf("--cert_buf 0x%llx is larger than LIBSPDM_MAX_CERT_CHAIN_SIZE 0x%x, "
                           "which is meaningless when LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT is 1\n",
                           value, (unsigned int)LIBSPDM_MAX_CERT_CHAIN_SIZE);
                }
#endif
                m_use_cert_buf_size = (uint32_t)value;
                printf("cert_buf - 0x%08x\n", m_use_cert_buf_size);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --cert_buf\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--cert_block_len") == 0) {
            if (argc >= 2) {
                char *end;
                unsigned long long value;

                value = strtoull(argv[1], &end, 0);
                if ((end == argv[1]) || (*end != '\0') || (argv[1][0] == '-') ||
                    (value > UINT32_MAX)) {
                    printf("invalid --cert_block_len %s\n", argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                m_use_cert_block_len = (uint32_t)value;
                printf("cert_block_len - 0x%08x\n", m_use_cert_block_len);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --cert_block_len\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--async") == 0) {
            if (argc >= 2) {
                if (!get_value_from_name(
                        m_pqc_first_policy_string_table,
                        LIBSPDM_ARRAY_SIZE(m_pqc_first_policy_string_table),
                        argv[1], &data32)) {
                    printf("invalid --async %s\n", argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
#if !LIBSPDM_ENABLE_ASYNC_REQUESTER
                if (data32 != 0) {
                    printf("--async TRUE requires LIBSPDM_ENABLE_ASYNC_REQUESTER\n");
                    exit(1);
                }
#endif /* !LIBSPDM_ENABLE_ASYNC_REQUESTER */
                m_use_async = (bool)data32;
                printf("async - 0x%02x\n", m_use_async);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --async\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--async_send_pending") == 0) {
            if (argc >= 2) {
                char *end;
                unsigned long long value;

                value = strtoull(argv[1], &end, 0);
                if ((end == argv[1]) || (*end != '\0') || (argv[1][0] == '-') ||
                    (value > UINT32_MAX)) {
                    printf("invalid --async_send_pending %s\n", argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                m_use_async_send_pending = (uint32_t)value;
                printf("async_send_pending - %u\n", m_use_async_send_pending);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --async_send_pending\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--async_test") == 0) {
            if (argc >= 2) {
                if (!get_flags_from_name(
                        m_async_test_string_table,
                        LIBSPDM_ARRAY_SIZE(m_async_test_string_table),
                        argv[1], &m_use_async_test)) {
                    printf("invalid --async_test %s\n", argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                printf("async_test - 0x%08x\n", m_use_async_test);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --async_test\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--save_state") == 0) {
            if (argc >= 2) {
                m_save_state_file_name = argv[1];
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --save_state\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--load_state") == 0) {
            if (argc >= 2) {
                m_load_state_file_name = argv[1];
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --load_state\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--exe_mode") == 0) {
            if (argc >= 2) {
                if (!get_value_from_name(
                        m_exe_mode_string_table,
                        LIBSPDM_ARRAY_SIZE(m_exe_mode_string_table),
                        argv[1], &m_exe_mode)) {
                    printf("invalid --exe_mode %s\n",
                           argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                printf("exe_mode - 0x%08x\n", m_exe_mode);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --exe_mode\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--serve_mode") == 0) {
            if (argc >= 2) {
                if (!get_value_from_name(
                        m_serve_mode_string_table,
                        LIBSPDM_ARRAY_SIZE(m_serve_mode_string_table),
                        argv[1], &m_serve_mode)) {
                    printf("invalid --serve_mode %s\n",
                           argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                printf("serve_mode - 0x%08x\n", m_serve_mode);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --serve_mode\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--exe_conn") == 0) {
            if (argc >= 2) {
                if (!get_flags_from_name(
                        m_exe_connection_string_table,
                        LIBSPDM_ARRAY_SIZE(
                            m_exe_connection_string_table),
                        argv[1], &m_exe_connection)) {
                    printf("invalid --exe_conn %s\n",
                           argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                printf("exe_conn - 0x%08x\n", m_exe_connection);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --exe_conn\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--exe_session") == 0) {
            if (argc >= 2) {
                if (!get_flags_from_name(
                        m_exe_session_string_table,
                        LIBSPDM_ARRAY_SIZE(
                            m_exe_session_string_table),
                        argv[1], &m_exe_session)) {
                    printf("invalid --exe_session %s\n",
                           argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                printf("exe_session - 0x%08x\n", m_exe_session);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --exe_session\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--data_transfer_size") == 0) {
            if (argc >= 2) {
                char *end;
                unsigned long value;

                value = strtoul(argv[1], &end, 0);
                if ((end == argv[1]) || (*end != '\0') ||
                    (value < SPDM_MIN_DATA_TRANSFER_SIZE_VERSION_12) ||
                    (value > SPDM_EMU_MAX_BUFFER_SIZE)) {
                    printf("invalid --data_transfer_size %s\n", argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                m_use_data_transfer_size = (uint32_t)value;
                printf("data_transfer_size - 0x%08x\n", m_use_data_transfer_size);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --data_transfer_size\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--max_spdm_msg_size") == 0) {
            if (argc >= 2) {
                char *end;
                unsigned long value;

                value = strtoul(argv[1], &end, 0);
                if ((end == argv[1]) || (*end != '\0') || (argv[1][0] == '-') ||
                    (value < SPDM_MIN_DATA_TRANSFER_SIZE_VERSION_12) ||
                    (value > SPDM_EMU_MAX_BUFFER_SIZE)) {
                    printf("invalid --max_spdm_msg_size %s\n", argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                m_use_max_spdm_msg_size = (uint32_t)value;
                printf("max_spdm_msg_size - 0x%08x\n", m_use_max_spdm_msg_size);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --max_spdm_msg_size\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--pcap") == 0) {
            if (argc >= 2) {
                pcap_file_name = argv[1];
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --pcap\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--priv_key_mode") == 0) {
            if (argc >= 2) {
                if ((strcmp(argv[1], "PEM") != 0) && (strcmp(argv[1], "RAW") != 0)) {
                    printf("invalid --priv_key_mode %s\n", argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                if (strcmp(argv[1], "PEM") == 0) {
                    g_private_key_mode = 1;
                }

                if (strcmp(argv[1], "RAW") == 0) {
                    g_private_key_mode = 0;
                }

                printf("priv_key_mode - %s\n", argv[1]);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --priv_key_mode\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--verbose") == 0 || strcmp(argv[0], "-v") == 0) {
            m_verbose = true;
            argc--;
            argv++;
            continue;
        }

        if (strcmp(argv[0], "--eid") == 0) {
            if (argc >= 2) {
                char *end;
                long val = strtol(argv[1], &end, 0);
                /*
                 * DSP0236 Table 2: 0 is the Null EID, 1-7 are reserved,
                 * and 255 is the Broadcast EID.
                 */
                if ((end == argv[1]) || (*end != '\0') || (val < 0x08) || (val > 0xFE)) {
                    printf("invalid --eid %s (valid unicast range: 8-254)\n",
                           argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                m_use_eid = (uint8_t)val;
                printf("eid - 0x%02x\n", m_use_eid);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --eid\n");
                print_usage(program_name);
                exit(1);
            }
        }

        if (strcmp(argv[0], "--net") == 0) {
            if (argc >= 2) {
                char *end;
                long long val = strtoll(argv[1], &end, 0);
                if ((end == argv[1]) || (*end != '\0') || (val < 0) || (val > UINT32_MAX)) {
                    printf("invalid --net %s\n", argv[1]);
                    print_usage(program_name);
                    exit(1);
                }
                m_use_net = (uint32_t)val;
                printf("net - %u\n", m_use_net);
                argc -= 2;
                argv += 2;
                continue;
            } else {
                printf("invalid --net\n");
                print_usage(program_name);
                exit(1);
            }
        }

        printf("invalid %s\n", argv[0]);
        print_usage(program_name);
        exit(1);
    }

    if (m_bind_interface[0] != '\0') {
        /* --iface selects a local address to bind to.  For the Requester --ip is
         * the remote address to connect to, and no local address is bound at all,
         * so there is nothing for --iface to select. */
        if (strcmp(program_name, "spdm_requester_emu") == 0) {
            printf("ERROR: --iface applies to the Responder only\n");
            print_usage(program_name);
            exit(1);
        }
        /* --iface and --ip both select the address the Responder binds to.
         * Accepting both would mean silently honouring one and ignoring the
         * other, so reject the combination rather than defining a precedence. */
        if (m_ip_explicitly_set) {
            printf("ERROR: --iface and --ip are mutually exclusive\n");
            print_usage(program_name);
            exit(1);
        }
    }

    if (m_serve_mode != SERVE_MODE_ONESHOT) {
        /* PERSIST governs what the responder does when a connection drops. The
         * requester never listens for connections, so it has nothing to serve
         * persistently. */
        if (strcmp(program_name, "spdm_requester_emu") == 0) {
            printf("ERROR: --serve_mode applies to the Responder only\n");
            print_usage(program_name);
            exit(1);
        }
        /* With TCP RoleInquiry the responder connects out instead of listening,
         * so there is no accept() to return to once a connection ends. */
        if (m_use_transport_layer == SOCKET_TRANSPORT_TYPE_TCP &&
            m_use_tcp_role_inquiry == SOCKET_TCP_ROLE_INQUIRY) {
            printf("ERROR: --serve_mode PERSIST and --tcp_sub RI are mutually exclusive\n");
            print_usage(program_name);
            exit(1);
        }
    }

    /* The send/receive buffer is sized after the transport type is known. */
    if (!spdm_emu_init_send_receive_buffer(spdm_emu_get_receiver_buffer_size())) {
        printf("ERROR: cannot allocate the send/receive buffer\n");
        exit(1);
    }

    /* Open PCAP file as last option, after the user indicates transport type.*/

    if (pcap_file_name != NULL) {
        if (!open_pcap_packet_file(pcap_file_name)) {
            print_usage(program_name);
            exit(1);
        }
    }

    return;
}

bool convert_ip_to_addr(const char *ip_string, struct in_addr *addr)
{
#ifdef _WIN32
    /* Use inet_pton for Windows MSVC compatibility */
    return (inet_pton(AF_INET, ip_string, addr) == 1);
#else
    /* Fallback to inet_addr for non-Windows platforms */
    addr->s_addr = inet_addr(ip_string);
    return (addr->s_addr != INADDR_NONE);
#endif
}

/**
 * Look up the current IPv4 address of a named network interface.
 *
 * The address is resolved at startup rather than baked into the command line so
 * that a DHCP-assigned address can change across reboots without the static
 * service arguments needing to be rewritten.
 *
 * @param  if_name  Interface name, for example "eth0".
 * @param  addr     Receives the interface address on success.
 *
 * @retval true   The interface exists, is up, and has an IPv4 address.
 * @retval false  No usable IPv4 address was found.
 **/
bool get_interface_ipv4(const char *if_name, struct in_addr *addr)
{
#ifdef _WIN32
    printf("--iface is not supported on this platform, use --ip instead\n");
    return false;
#else
    struct ifaddrs *if_list;
    struct ifaddrs *if_entry;
    bool found = false;

    if (getifaddrs(&if_list) != 0) {
        printf("Cannot enumerate network interfaces.  Error is %d\n", errno);
        return false;
    }

    for (if_entry = if_list; if_entry != NULL; if_entry = if_entry->ifa_next) {
        if (if_entry->ifa_addr == NULL || if_entry->ifa_addr->sa_family != AF_INET) {
            continue;
        }
        if (strcmp(if_entry->ifa_name, if_name) != 0) {
            continue;
        }
        if ((if_entry->ifa_flags & IFF_UP) == 0) {
            continue;
        }
        libspdm_copy_mem(addr, sizeof(struct in_addr),
                         &((struct sockaddr_in *)if_entry->ifa_addr)->sin_addr,
                         sizeof(struct in_addr));
        found = true;
        break;
    }

    freeifaddrs(if_list);
    return found;
#endif
}

/* A platform message goes out in four send() calls. With Nagle's algorithm on,
 * the later ones wait for the ACK of the first, which the peer delays. Call
 * this on every connected socket, whether it comes from connect() or accept(). */
void set_tcp_nodelay(SOCKET socket)
{
    if (setsockopt(socket, IPPROTO_TCP, TCP_NODELAY, &(int){1}, sizeof(int)) < 0) {
        printf("Cannot set TCP_NODELAY - %x\n", socket_errno());
    }
}

bool init_client(SOCKET *sock, uint16_t port)
{
    SOCKET client_socket;

    struct sockaddr_in server_addr;
    struct in_addr ip_addr;
    int32_t ret_val;

#ifdef _WIN32
    WSADATA ws;
    if (WSAStartup(MAKEWORD(2, 2), &ws) != 0) {
        printf("Init Windows socket Failed - %x\n", WSAGetLastError());
        return false;
    }
#endif

    client_socket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (client_socket == INVALID_SOCKET) {
        printf("Create socket Failed - %x\n", socket_errno());
        return false;
    }

    server_addr.sin_family = AF_INET;
    
    /* Use custom IP if provided, otherwise use default */
    if (strcmp(m_ip_address_string, "127.0.0.1") != 0) {
        if (!convert_ip_to_addr(m_ip_address_string, &ip_addr)) {
            printf("Invalid IP address: %s\n", m_ip_address_string);
            closesocket(client_socket);
            return false;
        }
        libspdm_copy_mem(&server_addr.sin_addr.s_addr, sizeof(struct in_addr), &ip_addr,
                         sizeof(struct in_addr));
    } else {
        libspdm_copy_mem(&server_addr.sin_addr.s_addr, sizeof(struct in_addr), &m_ip_address,
                         sizeof(struct in_addr));
    }
    
    /* Use custom port if provided */
    if (m_custom_port != 0) {
        server_addr.sin_port = htons(m_custom_port);
    } else {
        server_addr.sin_port = htons(port);
    }
    
    libspdm_zero_mem(server_addr.sin_zero, sizeof(server_addr.sin_zero));

    ret_val = connect(client_socket, (struct sockaddr *)&server_addr,
                      sizeof(server_addr));
    if (ret_val == SOCKET_ERROR) {
        printf("Connect Error - %x\n", socket_errno());
        closesocket(client_socket);
        return false;
    }

    printf("connect success!\n");

    set_tcp_nodelay(client_socket);

    *sock = client_socket;
    return true;
}

bool create_socket(uint16_t port_number, SOCKET *listen_socket)
{
    struct sockaddr_in my_address;
    int32_t res;

    /* Initialize Winsock*/
#ifdef _WIN32
    WSADATA ws;
    res = WSAStartup(MAKEWORD(2, 2), &ws);
    if (res != 0) {
        printf("WSAStartup failed with error: %d\n", res);
        return false;
    }
#endif

    *listen_socket = socket(PF_INET, SOCK_STREAM, 0);
    if (INVALID_SOCKET == *listen_socket) {
        printf("Cannot create server listen socket.  Error is 0x%x\n", socket_errno());
        return false;
    }

    /* When the program stops unexpectedly the used port will stay in the TIME_WAIT
     * state which prevents other programs from binding to this port until a timeout
     * triggers. This timeout may be 30s to 120s. In this state the responder cannot
     * be restarted since it cannot bind to its port.
     * To prevent this SO_REUSEADDR is applied to the socket which allows the
     * responder to bind to this port even if it is still in the TIME_WAIT state.*/
    if (setsockopt(*listen_socket, SOL_SOCKET, SO_REUSEADDR, &(int){1}, sizeof(int)) < 0) {
        printf("Cannot configure server listen socket.  Error is 0x%x\n", socket_errno());
        closesocket(*listen_socket);
        return false;
    }

    libspdm_zero_mem(&my_address, sizeof(my_address));
    my_address.sin_port = htons((short)port_number);
    my_address.sin_family = AF_INET;
    
    /* Bind to the address currently assigned to the requested interface, so that
     * the IP address does not have to be known when the service arguments are
     * written.  --iface and --ip are mutually exclusive, rejected in process_args. */
    if (m_bind_interface[0] != '\0') {
        struct in_addr if_addr;
        char if_addr_string[INET_ADDRSTRLEN];

        if (!get_interface_ipv4(m_bind_interface, &if_addr)) {
            printf("No IPv4 address on interface %s (is it up yet?)\n", m_bind_interface);
            closesocket(*listen_socket);
            return false;
        }
        libspdm_copy_mem(&my_address.sin_addr.s_addr, sizeof(struct in_addr), &if_addr,
                         sizeof(struct in_addr));
        if (inet_ntop(AF_INET, &if_addr, if_addr_string, sizeof(if_addr_string)) != NULL) {
            printf("Binding to %s:%d on interface %s\n", if_addr_string, port_number,
                   m_bind_interface);
        }
    } else if (m_ip_explicitly_set) {
        /* User explicitly set IP - bind to that specific address */
        struct in_addr ip_addr;
        if (!convert_ip_to_addr(m_ip_address_string, &ip_addr)) {
            printf("Invalid IP address for binding: %s\n", m_ip_address_string);
            closesocket(*listen_socket);
            return false;
        }
        libspdm_copy_mem(&my_address.sin_addr.s_addr, sizeof(struct in_addr), &ip_addr,
                         sizeof(struct in_addr));
    } else {
        /* No IP explicitly set - bind to all interfaces for maximum compatibility */
        my_address.sin_addr.s_addr = htonl(INADDR_ANY);
    }

    res = bind(*listen_socket, (struct sockaddr *)&my_address,
               sizeof(my_address));
    if (res == SOCKET_ERROR) {
        printf("Bind error.  Error is 0x%x\n", socket_errno());
        closesocket(*listen_socket);
        return false;
    }

    res = listen(*listen_socket, 3);
    if (res == SOCKET_ERROR) {
        printf("Listen error.  Error is 0x%x\n", socket_errno());
        closesocket(*listen_socket);
        return false;
    }

    return true;
}
