# spdm_emu Tool

This document describes spdm_requester_emu and spdm_responder_emu tool. It can be used to test the SPDM communication in the OS.

## Spdm OS tool user guide

   ```
      spdm_requester_emu|spdm_responder_emu [--trans MCTP|PCI_DOE|TCP|MCTP_KERNEL|NONE]
         [--tcp_sub RI|NO_RI]
         [--ip <ip_address>]
         [--iface <interface_name>]
         [--port <port_number>]
         [--eid <MCTP endpoint identifier>]
         [--net <MCTP network identifier>]
         [--ver 1.0|1.1|1.2|1.3|1.4]
         [--sec_ver 1.0|1.1|1.2]
         [--cap CACHE|CERT|CHAL|MEAS_NO_SIG|MEAS_SIG|MEAS_FRESH|ENCRYPT|MAC|MUT_AUTH|KEY_EX|PSK|PSK_WITH_CONTEXT|ENCAP|HBEAT|KEY_UPD|HANDSHAKE_IN_CLEAR|PUB_KEY_ID|CHUNK|ALIAS_CERT|SET_CERT|CSR|CERT_INSTALL_RESET|EP_INFO_NO_SIG|EP_INFO_SIG|MEL|EVENT|MULTI_KEY_ONLY|MULTI_KEY_NEG|GET_KEY_PAIR_INFO|SET_KEY_PAIR_INFO|SET_KEY_PAIR_RESET|LARGE_RESP]
         [--hash SHA_256|SHA_384|SHA_512|SHA3_256|SHA3_384|SHA3_512|SM3_256]
         [--meas_spec DMTF]
         [--meas_hash RAW_BIT|SHA_256|SHA_384|SHA_512|SHA3_256|SHA3_384|SHA3_512|SM3_256]
         [--mel_spec DMTF]
         [--asym NONE|RSASSA_2048|RSASSA_3072|RSASSA_4096|RSAPSS_2048|RSAPSS_3072|RSAPSS_4096|ECDSA_P256|ECDSA_P384|ECDSA_P521|SM2_P256|EDDSA_25519|EDDSA_448]
         [--req_asym NONE|RSASSA_2048|RSASSA_3072|RSASSA_4096|RSAPSS_2048|RSAPSS_3072|RSAPSS_4096|ECDSA_P256|ECDSA_P384|ECDSA_P521|SM2_P256|EDDSA_25519|EDDSA_448]
         [--dhe NONE|FFDHE_2048|FFDHE_3072|FFDHE_4096|SECP_256_R1|SECP_384_R1|SECP_521_R1|SM2_P256]
         [--aead AES_128_GCM|AES_256_GCM|CHACHA20_POLY1305|SM4_128_GCM]
         [--pqc_asym NONE|ML_DSA_44|ML_DSA_65|ML_DSA_87|SLH_DSA_SHA2_128S|SLH_DSA_SHAKE_128S|SLH_DSA_SHA2_128F|SLH_DSA_SHAKE_128F|SLH_DSA_SHA2_192S|SLH_DSA_SHAKE_192S|SLH_DSA_SHA2_192F|SLH_DSA_SHAKE_192F|SLH_DSA_SHA2_256S|SLH_DSA_SHAKE_256S|SLH_DSA_SHA2_256F|SLH_DSA_SHAKE_256F]
         [--req_pqc_asym NONE|ML_DSA_44|ML_DSA_65|ML_DSA_87|SLH_DSA_SHA2_128S|SLH_DSA_SHAKE_128S|SLH_DSA_SHA2_128F|SLH_DSA_SHAKE_128F|SLH_DSA_SHA2_192S|SLH_DSA_SHAKE_192S|SLH_DSA_SHA2_192F|SLH_DSA_SHAKE_192F|SLH_DSA_SHA2_256S|SLH_DSA_SHAKE_256S|SLH_DSA_SHA2_256F|SLH_DSA_SHAKE_256F]
         [--kem NONE|ML_KEM_512|ML_KEM_768|ML_KEM_1024]
         [--key_schedule HMAC_HASH]
         [--other_param OPAQUE_FMT_1|MULTI_KEY_CONN]
         [--pqc_first FALSE|TRUE]
         [--ct_exponent <0~255>]
         [--rtt <microseconds>]
         [--peer_cap CACHE|CERT|CHAL|MEAS_NO_SIG|MEAS_SIG|MEAS_FRESH|ENCRYPT|MAC|MUT_AUTH|KEY_EX|PSK|PSK_WITH_CONTEXT|ENCAP|HBEAT|KEY_UPD|HANDSHAKE_IN_CLEAR|PUB_KEY_ID|CHUNK|ALIAS_CERT|SET_CERT|CSR|CERT_INSTALL_RESET|EP_INFO_NO_SIG|EP_INFO_SIG|MEL|EVENT|MULTI_KEY_ONLY|MULTI_KEY_NEG|GET_KEY_PAIR_INFO|SET_KEY_PAIR_INFO|SET_KEY_PAIR_RESET|LARGE_RESP]
         [--basic_mut_auth NO|BASIC]
         [--mut_auth NO|WO_ENCAP|W_ENCAP|DIGESTS]
         [--meas_sum NO|TCB|ALL]
         [--meas_op ONE_BY_ONE|ALL]
         [--meas_att HASH|RAW|SIG|NEW]
         [--key_upd REQ|ALL|RSP]
         [--slot_id <0~7|0xFF>]
         [--req_slot_id <0~7|0xFF>]
         [--cert_buf <bytes>]
         [--cert_block_len <bytes>]
         [--async FALSE|TRUE]
         [--async_send_pending <count>]
         [--async_test CANCEL|STAT]
         [--save_state <NegotiateStateFileName>]
         [--load_state <NegotiateStateFileName>]
         [--exe_mode SHUTDOWN|CONTINUE]
         [--serve_mode ONESHOT|PERSIST]
         [--exe_conn VER_ONLY|VCA|DIGEST|CERT|CHAL|MEAS|MEL|GET_CSR|SET_CERT|GET_KEY_PAIR_INFO|SET_KEY_PAIR_INFO|EP_INFO|SUPPORTED_ALGO]
         [--exe_session KEY_EX|PSK|NO_END|KEY_UPDATE|HEARTBEAT|MEAS|DIGEST|CERT|GET_CSR|SET_CERT|GET_KEY_PAIR_INFO|SET_KEY_PAIR_INFO|EP_INFO|APP]
         [--data_transfer_size <bytes>]
         [--max_spdm_msg_size <bytes>]
         [--pcap <PcapFileName>]
         [--priv_key_mode PEM|RAW]
         [--verbose | -v]

      NOTE:
         [--trans] is used to select transport layer message. By default, MCTP is used.
                 MCTP_KERNEL uses the Linux kernel AF_MCTP socket (CONFIG_MCTP) instead of
                 the emulated TCP-based transport. Selecting MCTP_KERNEL on non-Linux
                 platforms is rejected at runtime.
         [--tcp_sub] is sub-option when transport layer is TCP. By default, NO_RI (No RoleInquiry) is used.
         [--ip] is the IPv4 address for the connection. By default, 127.0.0.1 is used.
                 For Requester, it is the address to connect to.
                 For Responder, it is the address to bind to. If not specified, the Responder binds to all interfaces.
         [--iface] is the name of a network interface, such as eth0. It applies to the Responder only,
                 and the Requester rejects it.
                 The Responder resolves the IPv4 address currently assigned to that interface and binds to it.
                 The address is resolved at startup, so a DHCP-assigned address can change across reboots
                 without the command line needing to be updated. This is useful when the Responder runs as a
                 service whose arguments come from a static configuration file.
                 It is mutually exclusive with --ip. If neither is given, the Responder binds to all interfaces.
                 If the interface has no IPv4 address yet, the bind fails and the Responder exits with a
                 non-zero status, which lets a service manager retry until the network is up.
                 It is not supported on Windows, where --ip should be used instead.
         [--port] is the port number for the connection. By default, 2323 is used for MCTP/PCI_DOE and 4194 is used for TCP.
         [--eid] is the MCTP Endpoint Identifier used with MCTP_KERNEL transport (Linux only).
                 For Requester, it is the destination EID of the remote SPDM responder.
                 For Responder, it is the local EID to bind. Omit it to listen on all local EIDs.
                 Binding does not assign an EID to an interface.
                 Valid unicast range: 8~254. EID 0 is Null, 1~7 are reserved, and 255 is
                 Broadcast (DMTF DSP0236, Table 2).
         [--net] selects the local Linux MCTP network number for MCTP_KERNEL transport.
                 This number is local to the network namespace, not the Network ID (UUID)
                 defined in DSP0236. Two hosts on the same MCTP network may use different
                 numbers. On the Requester, use its local number and the Responder's EID.
                 Specify a nonzero --net with --eid to avoid kernel-dependent behavior.
                 If --net is omitted or 0:
                   The Requester uses the Linux default network (initially 1).
                   A Responder without --eid listens on all networks.
                   A Responder with --eid listens for that EID on all networks or only
                   on the default network, depending on the kernel.
                 For concurrent Responders, use a distinct (network, EID) pair per process:
                   spdm_responder_emu --trans MCTP_KERNEL --net 1 --eid 9
                   spdm_responder_emu --trans MCTP_KERNEL --net 2 --eid 10
                 Binding controls which requests a Responder receives, not the source EID
                 of its replies. Linux uses the first EID of the outgoing interface.
                 Responders in the same network namespace replying to the same remote
                 Requester EID on one network share a return route. Only the Responder
                 whose EID matches that interface's first EID will reply with the expected
                 source EID. To avoid this, use a separate MCTP network for each Responder
                 interface and configure the Responder's EID first on that interface.
         [--ver] is version. By default, all are used.
         [--sec_ver] is secured message version. By default, all are used.
         [--cap] is capability flags. Multiple flags can be set together. Please use ',' for them.
                 By default, CERT,CHAL,ENCRYPT,MAC,MUT_AUTH,KEY_EX,PSK,ENCAP,HBEAT,KEY_UPD,HANDSHAKE_IN_CLEAR,MULTI_KEY_NEG,LARGE_RESP is used for Requester.
                 By default, CACHE,CERT,CHAL,MEAS_SIG,MEAS_FRESH,ENCRYPT,MAC,MUT_AUTH,KEY_EX,PSK_WITH_CONTEXT,ENCAP,HBEAT,KEY_UPD,HANDSHAKE_IN_CLEAR,SET_CERT,CSR,MULTI_KEY_NEG,GET_KEY_PAIR_INFO,SET_KEY_PAIR_INFO,LARGE_RESP is used for Responder.
         [--hash] is hash algorithm. By default, SHA_384,SHA_256 is used.
         [--meas_spec] is measurement hash spec. By default, DMTF is used.
         [--meas_hash] is measurement hash algorithm. By default, SHA_512,SHA_384,SHA_256 is used.
         [--mel_spec] is MEL spec. By default, DMTF is used.
         [--asym] is asym algorithm. By default, ECDSA_P384,ECDSA_P256 is used.
         [--req_asym] is requester asym algorithm. By default, RSAPSS_3072,RSAPSS_2048,RSASSA_3072,RSASSA_2048 is used.
         [--dhe] is DHE algorithm. By default, SECP_384_R1,SECP_256_R1,FFDHE_3072,FFDHE_2048 is used.
         [--aead] is AEAD algorithm. By default, AES_256_GCM,CHACHA20_POLY1305 is used.
         [--pqc_asym] is PQC asym algorithm. By default, ML_DSA_44,ML_DSA_65,ML_DSA_87 is used.
         [--req_pqc_asym] is requester PQC asym algorithm. By default, ML_DSA_44,ML_DSA_65,ML_DSA_87 is used.
         [--kem] is KEM algorithm. By default, ML_KEM_512,ML_KEM_768,ML_KEM_1024 is used.
         [--key_schedule] is key schedule algorithm. By default, HMAC_HASH is used.
         [--other_param] is other parameter support. By default, OPAQUE_FMT_1,MULTI_KEY_CONN is used.
                 Above algorithms also support multiple flags. Please use ',' for them.
                 Not all the algorithms are supported, especially SHA3, EDDSA, and SMx.
                 Please don't mix NIST algo with SMx algo.
         [--pqc_first] is to control if the responder will use PQC at first, if both PQC and traditional algorithms are supported by the requester and the responder. By default, FALSE is used.
         [--ct_exponent] is the CTExponent advertised in GET_CAPABILITIES/CAPABILITIES. By default, 0 is used.
                 CT = 2^CTExponent microseconds is the time the endpoint needs to generate a cryptographic response.
                 libspdm peers reject a value above 31; a larger value is only for negative testing.
                 A Responder using slow algorithms, such as SLH_DSA, needs a large value to give the Requester enough time.
         [--rtt] is the round-trip time in microseconds, up to 4294967295. It applies to the Requester only.
                 When it is set, the Requester fails a request whose response does not arrive in time:
                 RTT + ST1 for a request without cryptographic processing, RTT + 2^CTExponent of the Responder otherwise.
                 By default, 0 is used, and the Requester waits for each response indefinitely.
         [--peer_cap] is capability flags for the peer. It is used only when --exe_conn has VER_ONLY.
         [--basic_mut_auth] is the basic mutual authentication policy. BASIC is used in CHALLENGE_AUTH. By default, BASIC is used.
         [--mut_auth] is the mutual authentication policy. WO_ENCAP, W_ENCAP or DIGESTS is used in KEY_EXCHANGE_RSP. By default, W_ENCAP is used.
         [--meas_sum] is the measurement summary hash type in CHALLENGE_AUTH, KEY_EXCHANGE_RSP and PSK_EXCHANGE_RSP. By default, ALL is used.
         [--meas_op] is the measurement operation in GET_MEASUREMENT. By default, ONE_BY_ONE is used.
         [--meas_att] is the measurement attribute in GET_MEASUREMENT. By default, HASH is used.
                 Multiple flags can be set together. Please use ',' for them, e.g. RAW,SIG,NEW.
                 HASH means request measurement digests.
                 RAW means request raw bit stream (RawBitStreamRequested).
                 SIG means request a signature (SignatureRequested) in every GET_MEASUREMENTS.
                     Without SIG, a signature is requested in the last GET_MEASUREMENTS only, if the Responder supports MEAS_SIG.
                 NEW means request a new measurement (NewMeasurementRequested). It is sent with SPDM 1.3 and above only.
         [--key_upd] is the key update operation in KEY_UPDATE. By default, ALL is used. RSP will trigger encapsulated KEY_UPDATE.
         [--slot_id] is to select the responder slot ID in GET_MEASUREMENT, CHALLENGE_AUTH and KEY_EXCHANGE. By default, 0 is used.
         [--req_slot_id] is to select the requester slot ID in KEY_EXCHANGE_RSP and FINISH. By default, 0 is used.
                 0xFF can be used to indicate provisioned certificate chain. No GET_CERTIFICATE is needed.
         [--cert_buf] is the size of the Requester's buffer for a certificate chain, from 1 to 0xFFFF before SPDM 1.4 or without LARGE_RESP_CAP, or from 1 to 0xFFFFFFFF with SPDM 1.4 and LARGE_RESP_CAP. By default, LIBSPDM_MAX_CERT_CHAIN_SIZE is used.
                It applies to the Requester only. Increase it to retrieve a large certificate chain (such as a PQC chain).
                If LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT is 1, libspdm copies the chain into a LIBSPDM_MAX_CERT_CHAIN_SIZE buffer,
                so setting --cert_buf above LIBSPDM_MAX_CERT_CHAIN_SIZE is meaningless. If it is below the chain size, GET_CERTIFICATE fails with BUFFER_TOO_SMALL.
         [--cert_block_len] is the Length requested in each GET_CERTIFICATE. It applies to the Requester only.
                By default, 0 is used: each request asks for as much as MaxSPDMmsgSize allows.
                A value above 0xFFFF requires SPDM 1.4 and the Responder's LARGE_RESP capability.
         [--async] is to use the asynchronous Requester functions of libspdm. It applies to the Requester only. By default, FALSE is used.
                With TRUE, the connection, GET_DIGESTS, GET_CERTIFICATE and GET_MEASUREMENTS are asynchronous operations, outside and inside a session.
                The other requests use the synchronous functions. It requires libspdm built with LIBSPDM_ENABLE_ASYNC_REQUESTER.
         [--async_send_pending] is for testing --async TRUE. The send function of the Requester returns LIBSPDM_STATUS_SEND_PENDING
                <count> times for each message before it sends the message. This simulates a transport that is not ready. By default, 0 is used.
         [--async_test] is for testing --async TRUE. Multiple flags can be set together. Please use ',' for them.
                CANCEL means cancel a GET_DIGESTS after the connection, and show that libspdm then requires a new connection.
                STAT means print the number of asynchronous operations and of waits for a pending send when the Requester ends.
         [--save_state] is to save the current negotiated state to a write-only file.
                 The requester and responder will save state after GET_VERSION/GET_CAPABILITIES /NEGOTIATE_ALGORITHMS.
                 (negotiated state == ver|cap|hash|meas_spec|meas_hash|asym|req_asym|dhe|aead|key_schedule|other_param)
                 The responder should set CACHE capabilities, otherwise the state will not be saved.
                 The requester will clear PRESERVE_NEGOTIATED_STATE_CLEAR bit in END_SESSION to preserve, otherwise this bit is set.
                 The responder will save empty state, if the requester sets PRESERVE_NEGOTIATED_STATE_CLEAR bit in END_SESSION.
         [--load_state] is to load the negotiated state to current session from a read-only file.
                 The requester and responder will provision the state just after SPDM context is created.
                 The user need guarantee the state file is generated correctly.
                 The command line input - ver|cap|hash|meas_spec|meas_hash|asym|req_asym|dhe|aead|key_schedule|other_param are ignored.
                 The requester will skip GET_VERSION/GET_CAPABILITIES/NEGOTIATE_ALGORITHMS.
         [--exe_mode] is used to control the execution mode. By default, it is SHUTDOWN.
                 SHUTDOWN means the requester asks the responder to stop.
                 CONTINUE means the requester asks the responder to preserve the current SPDM context.
         [--serve_mode] is used to control the Responder's serving lifetime. It applies to the Responder only.
                 By default, it is ONESHOT.
                 ONESHOT means the Responder exits once the connection ends, however it ends. A Requester
                         that disconnects, restarts, or dies therefore takes the Responder down with it.
                 PERSIST means the Responder closes that connection, keeps its listening socket open and
                         waits for the next Requester. A Requester may then be restarted freely.
                         An explicit shutdown request from the Requester still stops the Responder.
                         The SPDM context is reused; its connection and session state are reset when
                         the next Requester sends GET_VERSION.
                         It cannot be combined with [--tcp_sub RI], which connects out instead of listening.
         [--exe_conn] is used to control the SPDM connection. By default, it is DIGEST,CERT,CHAL,MEAS,MEL,GET_CSR,SET_CERT, GET_KEY_PAIR_INFO,SET_KEY_PAIR_INFO,EP_INFO.
                 VER_ONLY means REQUESTER does not send GET_CAPABILITIES/NEGOTIATE_ALGORITHMS. It is used for quick symmetric authentication with PSK.
                     The version for responder must be provisioned from ver.
                     The capabilities for local and peer are from cap|peer_cap.
                     The negotiated algorithms are from hash|meas_spec|meas_hash|asym|req_asym|dhe|aead|key_schedule|other_param and they shall have at most 1 bit set.
                 VCA can be used when all other commands are skipped.
                 DIGEST means send GET_DIGESTS command.
                 CERT means send GET_CERTIFICATE command.
                 CHAL means send CHALLENGE command.
                 MEAS means send GET_MEASUREMENT command.
                 MEL means send GET_MEL command.
                 GET_CSR means send GET_CSR command.
                 SET_CERT means send SET_CERTIFICATE command.
                 GET_KEY_PAIR_INFO means send GET_KEY_PAIR_INFO command.
                 SET_KEY_PAIR_INFO means send SET_KEY_PAIR_INFO command.
                 EP_INFO means send GET_ENDPOINT_INFO command.
                 SUPPORTED_ALGO means request the Responder's SupportedAlgorithms block
                     (DSP0274 1.3, GET_CAPABILITIES Param1[0] set) and print it, before
                     continuing with the rest of the connection. Requires CHUNK_CAP on both sides.
         [--exe_session] is used to control the SPDM session. By default, it is KEY_EX,PSK,KEY_UPDATE,HEARTBEAT,MEAS,MEL,DIGEST,CERT,GET_CSR,SET_CERT,GET_KEY_PAIR_INFO,SET_KEY_PAIR_INFO,EP_INFO,APP.
                 KEY_EX means to setup KEY_EXCHANGE session.
                 PSK means to setup PSK_EXCHANGE session.
                 NO_END means to not send END_SESSION.
                 KEY_UPDATE means to send KEY_UPDATE in session.
                 HEARTBEAT means to send HEARTBEAT in session.
                 MEAS means send GET_MEASUREMENT command in session.
                 MEL means send GET_MEL command in session.
                 DIGEST means send GET_DIGESTS command in session.
                 CERT means send GET_CERTIFICATE command in session.
                 GET_CSR means send GET_CSR command in session.
                 SET_CERT means send SET_CERTIFICATE command in session.
                 GET_KEY_PAIR_INFO means send GET_KEY_PAIR_INFO command in session.
                 SET_KEY_PAIR_INFO means send SET_KEY_PAIR_INFO command in session.
                 EP_INFO means send GET_ENDPOINT_INFO command in session.
                 APP means send vendor defined message or application message in session.
         [--data_transfer_size] is the DataTransferSize this endpoint advertises, from 42 (the minimum from SPDM 1.2) to 1048576.
                 By default, it is derived from the receiver buffer size.
                 A larger value lets a large message, such as MEASUREMENTS, be sent without chunking.
         [--max_spdm_msg_size] is the MaxSPDMmsgSize this endpoint advertises, from 42 to 1048576.
                 By default, it is LIBSPDM_MAX_SPDM_MSG_SIZE with CHUNK capability, or raised to DataTransferSize if that is larger.
                 With CHUNK capability, it shall be greater than or equal to DataTransferSize.
                 Without CHUNK capability, it always equals DataTransferSize, so it cannot be set.
                 The upper bound 1048576 is not an SPDM limit; it keeps the emulator from allocating excessive memory.
         [--pcap] is used to generate PCAP dump file for offline analysis.
         [--priv_key_mode] is used to confirm private key mode with LIBSPDM_PRIVATE_KEY_USE_PEM.
         [--verbose | -v] is used to enable verbose output. By default, only errors and essential messages are printed. When enabled, detailed platform transport traces and hex dumps are shown.
   ```

   Take spdm_requester_emu or spdm_responder_emu as an example, a user may use `spdm_requester_emu --pcap SpdmRequester.pcap > SpdmRequester.log` or `spdm_responder_emu --pcap SpdmResponder.pcap > SpdmResponder.log` to get the PCAP file and the log file.

   To test PCI_DOE, a user may use `spdm_requester_emu --trans PCI_DOE --pcap SpdmRequester.pcap > SpdmRequester.log` or `spdm_responder_emu  --trans PCI_DOE --pcap SpdmResponder.pcap > SpdmResponder.log` to get the PCAP file and the log file.

   To have the Responder listen on a specific interface instead of all interfaces, a user may use `spdm_responder_emu --trans TCP --iface eth0 --port 4194`. The Responder then binds to the address currently assigned to eth0 rather than to 0.0.0.0.

   To keep the Responder available across Requester restarts, a user may use `spdm_responder_emu --trans TCP --port 4194 --serve_mode PERSIST`. Without it the Responder exits as soon as the Requester disconnects, which is the historical behaviour.

   [spdm_dump](https://github.com/DMTF/spdm-dump/blob/main/doc/spdm_dump.md) tool can be used to parse the pcap file for offline analysis.

   NOTE: Not all combination is supported. Please file issue or submit patch for them if you find something is not expected.
