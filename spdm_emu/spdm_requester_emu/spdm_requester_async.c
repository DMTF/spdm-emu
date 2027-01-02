/**
 *  Copyright Notice:
 *  Copyright 2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/spdm-emu/blob/main/LICENSE.md
 **/

/* The CMake build uses -std=c99, under which glibc hides clock_gettime(). */
#ifndef _WIN32
#define _DEFAULT_SOURCE
#endif

#include "spdm_requester_emu.h"
#include "hal/library/requester/timelib.h"

#ifndef _WIN32
#include <sys/select.h>
#endif

/* With --async TRUE the connection, GET_DIGESTS, GET_CERTIFICATE and GET_MEASUREMENTS are
 * asynchronous operations of libspdm. A start function of libspdm sends the first request and
 * returns. The event loop then waits for the socket or for a time, and for each event
 * spdm_async_handle_event calls libspdm once, until libspdm reports that the operation has ended.
 *
 * The emulator has one Responder, and its callers need the result of an operation before they
 * go on, so the event loop runs until the operation has ended. An Integrator with many
 * Responders has one event loop for all of them, and one spdm_async_operation_t for each. */

#if LIBSPDM_ENABLE_ASYNC_REQUESTER

extern SOCKET m_socket;

/* The limit for a pending send when libspdm reports none, which is when --rtt is not set. */
#define SPDM_EMU_ASYNC_SEND_TIMEOUT_US 60000000

/* The events of the event loop. */
#define SPDM_ASYNC_EVENT_READABLE 0
#define SPDM_ASYNC_EVENT_WRITABLE 1
#define SPDM_ASYNC_EVENT_TIMER 2

/* An asynchronous operation of libspdm, and what the Integrator keeps for it between two calls
 * of libspdm. */
typedef struct {
    void *spdm_context;
    /* What libspdm waits for. LIBSPDM_ASYNC_WAIT_NONE: the operation has ended. */
    libspdm_async_wait_t wait;
    /* The result of the operation, when it has ended. */
    libspdm_return_t status;
    /* When the time of a RESPONSE wait or of a SEND wait started. */
    uint64_t wait_start_us;
    /* When the last message was received. The times after Busy and ResponseNotReady count from
     * it. */
    uint64_t message_time_us;
    /* The message that is passed to libspdm. libspdm uses the receiver buffer while it processes
     * a message, so the message is received into a buffer of its own. */
    void *message;
    size_t message_capacity;
} spdm_async_operation_t;

/* --async_test STAT */
static uint32_t m_async_operation_count = 0;
static uint32_t m_async_send_wait_count = 0;

static void spdm_async_print_stat(void)
{
    printf("async stat: %u operations, %u waits for a pending send\n",
           m_async_operation_count, m_async_send_wait_count);
}

/* The time of a clock that only goes forward, in microseconds. */
static uint64_t spdm_async_now_us(void)
{
#ifdef _WIN32
    return (uint64_t)GetTickCount64() * 1000;
#else
    struct timespec now;

    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * 1000000 + (uint64_t)now.tv_nsec / 1000;
#endif
}

/* The time at which the wait of the operation is over. libspdm has no clock: it reports the
 * times, and the Integrator keeps the timers. */
static uint64_t spdm_async_wait_end_us(const spdm_async_operation_t *operation)
{
    const libspdm_async_wait_t *wait;
    uint64_t end_us;

    wait = &operation->wait;

    switch (wait->kind) {
    case LIBSPDM_ASYNC_WAIT_RESPONSE:
        /* As in spdm_device_receive_message, the timeout is only enforced when --rtt is set. */
        if (m_use_rtt_us == 0) {
            return UINT64_MAX;
        }
        return operation->wait_start_us + wait->time_us;
    case LIBSPDM_ASYNC_WAIT_SEND:
        /* time_us is RTT, the time for the whole send. It is 0 when --rtt is not set. */
        end_us = operation->wait_start_us +
                 ((wait->time_us != 0) ? wait->time_us : SPDM_EMU_ASYNC_SEND_TIMEOUT_US);
        if (wait->deadline_valid &&
            (operation->message_time_us + wait->deadline_us < end_us)) {
            /* The send of RESPOND_IF_READY is pending. WTMax ends before the time for the send. */
            end_us = operation->message_time_us + wait->deadline_us;
        }
        return end_us;
    default:
        /* LIBSPDM_ASYNC_WAIT_TIME: the retry delay after Busy, or RDT after ResponseNotReady. */
        return operation->message_time_us + wait->time_us;
    }
}

/**
 * The wait of the event loop. It returns when the socket is readable or writable, or when the
 * time of the wait is over.
 *
 * An Integrator with many Responders waits here for the sockets and the timers of all of them.
 *
 * @return SPDM_ASYNC_EVENT_*
 **/
static uint8_t spdm_async_wait_event(const spdm_async_operation_t *operation)
{
    fd_set fds;
    struct timeval timeout;
    uint64_t end_us;
    uint64_t now_us;
    int result;

    end_us = spdm_async_wait_end_us(operation);
    now_us = spdm_async_now_us();
    if (now_us >= end_us) {
        return SPDM_ASYNC_EVENT_TIMER;
    }
    if (operation->wait.kind == LIBSPDM_ASYNC_WAIT_TIME) {
        libspdm_sleep(end_us - now_us);
        return SPDM_ASYNC_EVENT_TIMER;
    }

    FD_ZERO(&fds);
    FD_SET(m_socket, &fds);
    timeout.tv_sec = (long)((end_us - now_us) / 1000000);
    timeout.tv_usec = (long)((end_us - now_us) % 1000000);

    /* nfds is ignored on Windows. */
    if (operation->wait.kind == LIBSPDM_ASYNC_WAIT_RESPONSE) {
        result = select((int)(m_socket + 1), &fds, NULL, NULL,
                        (end_us == UINT64_MAX) ? NULL : &timeout);
        if (result > 0) {
            return SPDM_ASYNC_EVENT_READABLE;
        }
    } else {
        result = select((int)(m_socket + 1), NULL, &fds, NULL, &timeout);
        if (result > 0) {
            return SPDM_ASYNC_EVENT_WRITABLE;
        }
    }
    if (result < 0) {
        EMU_ERR("select Error - %x\n", socket_errno());
    }
    return SPDM_ASYNC_EVENT_TIMER;
}

/* End the operation before libspdm has ended it. Unless the Responder has answered the last
 * request, libspdm then requires a new connection: every start function but
 * libspdm_async_init_connection fails. */
static void spdm_async_cancel(spdm_async_operation_t *operation, libspdm_return_t status)
{
    libspdm_async_cancel(operation->spdm_context);
    operation->wait.kind = LIBSPDM_ASYNC_WAIT_NONE;
    operation->status = status;
}

/**
 * Handle one event of the operation.
 *
 * The function does not wait. It calls libspdm once, records what libspdm waits for next, and
 * returns to the event loop.
 *
 * @param  operation  The operation. On output, wait and status are what libspdm reported.
 * @param  event      SPDM_ASYNC_EVENT_*
 **/
static void spdm_async_handle_event(spdm_async_operation_t *operation, uint8_t event)
{
    libspdm_return_t status;
    size_t message_size;
    uint8_t kind;
    bool late;

    kind = operation->wait.kind;

    switch (event) {
    case SPDM_ASYNC_EVENT_READABLE:
        /* libspdm does not call the receive function. The Integrator receives the response and
         * passes it to libspdm, which validates it and sends the next request of the
         * operation. */
        message_size = operation->message_capacity;
        if (!spdm_device_async_receive_message(&message_size, operation->message, &late)) {
            EMU_ERR("receive_platform_data Error - %x\n", socket_errno());
            spdm_async_cancel(operation, LIBSPDM_STATUS_RECEIVE_FAIL);
            return;
        }
        if (late) {
            /* The response to a request of an operation that was canceled. It is not passed to
             * libspdm, which would take it as the response to the current request. */
            return;
        }
        operation->message_time_us = spdm_async_now_us();
        status = libspdm_async_process_message(operation->spdm_context, message_size,
                                               operation->message, &operation->wait);
        break;
    case SPDM_ASYNC_EVENT_WRITABLE:
        /* The send can go on. libspdm gives the same message to the send function again. */
        m_async_send_wait_count++;
        status = libspdm_async_continue(operation->spdm_context, &operation->wait);
        break;
    default:
        /* SPDM_ASYNC_EVENT_TIMER */
        if (kind == LIBSPDM_ASYNC_WAIT_RESPONSE) {
            EMU_ERR("no response within the timeout (%llu us)\n",
                    (unsigned long long)operation->wait.time_us);
            /* The Responder can still send the response. */
            spdm_device_expect_late_response();
            spdm_async_cancel(operation, LIBSPDM_STATUS_RECEIVE_FAIL);
            return;
        }
        if (operation->wait.deadline_valid &&
            (spdm_async_now_us() - operation->message_time_us >= operation->wait.deadline_us)) {
            /* WTMax has passed since ResponseNotReady, and RESPOND_IF_READY is not sent. The
             * Responder is allowed to drop the response, so the emulator gives up. */
            EMU_ERR("RESPOND_IF_READY was not sent before WTMax (%llu us)\n",
                    (unsigned long long)operation->wait.deadline_us);
            spdm_async_cancel(operation, LIBSPDM_STATUS_NOT_READY_PEER);
            return;
        }
        if (kind == LIBSPDM_ASYNC_WAIT_SEND) {
            EMU_ERR("the request was not sent within the timeout (%llu us)\n",
                    (unsigned long long)(spdm_async_wait_end_us(operation) -
                                         operation->wait_start_us));
            spdm_async_cancel(operation, LIBSPDM_STATUS_SEND_FAIL);
            return;
        }
        /* LIBSPDM_ASYNC_WAIT_TIME. libspdm sends the request again after Busy, or
         * RESPOND_IF_READY after ResponseNotReady. */
        EMU_LOG("async: continue %llu us after the response (time %llu us, deadline %llu us)\n",
                (unsigned long long)(spdm_async_now_us() - operation->message_time_us),
                (unsigned long long)operation->wait.time_us,
                (unsigned long long)operation->wait.deadline_us);
        status = libspdm_async_continue(operation->spdm_context, &operation->wait);
        break;
    }

    if (LIBSPDM_STATUS_IS_ERROR(status) &&
        (operation->wait.kind != LIBSPDM_ASYNC_WAIT_NONE)) {
        /* libspdm rejected the call, and the operation still runs. */
        spdm_async_cancel(operation, status);
        return;
    }
    operation->status = status;

    if ((operation->wait.kind != LIBSPDM_ASYNC_WAIT_SEND) ||
        (kind != LIBSPDM_ASYNC_WAIT_SEND)) {
        /* A new wait. The time for a send counts from the first LIBSPDM_ASYNC_WAIT_SEND of the
         * message, so the timer is kept when libspdm reports it again. */
        operation->wait_start_us = spdm_async_now_us();
    }
}

/* An operation can end while its exchange with the Responder is not complete. libspdm then sets
 * the connection state to LIBSPDM_CONNECTION_STATE_NOT_STARTED: the next operation of this
 * connection is libspdm_async_init_connection. */
static void spdm_async_report_connection(void *spdm_context, libspdm_return_t status)
{
    libspdm_data_parameter_t parameter;
    libspdm_connection_state_t connection_state;
    size_t data_size;

    libspdm_zero_mem(&parameter, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;
    data_size = sizeof(connection_state);
    if (LIBSPDM_STATUS_IS_ERROR(libspdm_get_data(spdm_context, LIBSPDM_DATA_CONNECTION_STATE,
                                                 &parameter, &connection_state, &data_size))) {
        return;
    }
    if (connection_state == LIBSPDM_CONNECTION_STATE_NOT_STARTED) {
        EMU_INFO("async: the operation ended with 0x%x, and libspdm requires a new connection\n",
                 (uint32_t)status);
    }
}

/**
 * Run the event loop until the operation that a start function of libspdm started has ended.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  status        The return value of the start function.
 * @param  wait          The wait output of the start function.
 *
 * @return The result of the operation, as the synchronous function returns it.
 **/
static libspdm_return_t spdm_async_run_operation(void *spdm_context, libspdm_return_t status,
                                                 const libspdm_async_wait_t *wait)
{
    spdm_async_operation_t operation;

    if ((m_async_operation_count == 0) && ((m_use_async_test & ASYNC_TEST_STAT) != 0)) {
        atexit(spdm_async_print_stat);
    }
    m_async_operation_count++;

    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        /* No operation of this call runs: libspdm rejected the call, or could not build or send
         * the first request. */
        spdm_device_set_async(false);
        spdm_async_report_connection(spdm_context, status);
        return status;
    }

    operation.spdm_context = spdm_context;
    libspdm_copy_mem(&operation.wait, sizeof(operation.wait), wait, sizeof(*wait));
    operation.status = status;
    operation.wait_start_us = spdm_async_now_us();
    operation.message_time_us = 0;
    operation.message_capacity = spdm_emu_get_receiver_buffer_size();
    operation.message = malloc(operation.message_capacity);
    if (operation.message == NULL) {
        spdm_async_cancel(&operation, LIBSPDM_STATUS_ACQUIRE_FAIL);
    }

    while (operation.wait.kind != LIBSPDM_ASYNC_WAIT_NONE) {
        spdm_async_handle_event(&operation, spdm_async_wait_event(&operation));
    }

    free(operation.message);
    spdm_device_set_async(false);
    if (LIBSPDM_STATUS_IS_ERROR(operation.status)) {
        spdm_async_report_connection(spdm_context, operation.status);
    }
    return operation.status;
}

#endif /* LIBSPDM_ENABLE_ASYNC_REQUESTER */

libspdm_return_t spdm_requester_init_connection(void *spdm_context, bool get_version_only)
{
#if LIBSPDM_ENABLE_ASYNC_REQUESTER
    if (m_use_async) {
        libspdm_return_t status;
        libspdm_async_wait_t wait;

        spdm_device_set_async(true);
        status = libspdm_async_init_connection(spdm_context, get_version_only, &wait);
        return spdm_async_run_operation(spdm_context, status, &wait);
    }
#endif /* LIBSPDM_ENABLE_ASYNC_REQUESTER */

    return libspdm_init_connection(spdm_context, get_version_only);
}

#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT

libspdm_return_t spdm_requester_get_digest(void *spdm_context, const uint32_t *session_id,
                                           uint8_t *slot_mask, void *total_digest_buffer)
{
#if LIBSPDM_ENABLE_ASYNC_REQUESTER
    if (m_use_async) {
        libspdm_return_t status;
        libspdm_async_wait_t wait;

        spdm_device_set_async(true);
        status = libspdm_async_get_digest(spdm_context, session_id, slot_mask,
                                          total_digest_buffer, &wait);
        return spdm_async_run_operation(spdm_context, status, &wait);
    }
#endif /* LIBSPDM_ENABLE_ASYNC_REQUESTER */

    return libspdm_get_digest(spdm_context, session_id, slot_mask, total_digest_buffer);
}

libspdm_return_t spdm_requester_get_certificate_ex(void *spdm_context,
                                                   const uint32_t *session_id,
                                                   uint8_t slot_id,
                                                   uint32_t length,
                                                   size_t *cert_chain_size,
                                                   void *cert_chain,
                                                   const void **trust_anchor,
                                                   size_t *trust_anchor_size)
{
#if LIBSPDM_ENABLE_ASYNC_REQUESTER
    if (m_use_async) {
        libspdm_return_t status;
        libspdm_async_wait_t wait;

        spdm_device_set_async(true);
        /* One operation for the whole certificate chain: libspdm sends GET_CERTIFICATE for each
         * portion and verifies the chain after the last one. */
        status = libspdm_async_get_certificate_ex(spdm_context, session_id, slot_id, length,
                                                  cert_chain_size, cert_chain,
                                                  trust_anchor, trust_anchor_size, &wait);
        return spdm_async_run_operation(spdm_context, status, &wait);
    }
#endif /* LIBSPDM_ENABLE_ASYNC_REQUESTER */

    return libspdm_get_certificate_ex(spdm_context, session_id, slot_id, length,
                                      cert_chain_size, cert_chain,
                                      trust_anchor, trust_anchor_size);
}

#if LIBSPDM_ENABLE_ASYNC_REQUESTER
libspdm_return_t spdm_requester_async_test_cancel(void *spdm_context)
{
    libspdm_return_t status;
    libspdm_async_wait_t wait;
    uint8_t slot_mask;
    uint8_t total_digest_buffer[LIBSPDM_MAX_HASH_SIZE * SPDM_MAX_SLOT_COUNT];

    spdm_device_set_async(true);
    status = libspdm_async_get_digest(spdm_context, NULL, &slot_mask, total_digest_buffer,
                                      &wait);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        spdm_device_set_async(false);
        return status;
    }
    EMU_INFO("async test: GET_DIGESTS is canceled in wait %u\n", wait.kind);
    if (wait.kind == LIBSPDM_ASYNC_WAIT_RESPONSE) {
        /* GET_DIGESTS is sent, so the Responder still sends DIGESTS. */
        spdm_device_expect_late_response();
    }
    libspdm_async_cancel(spdm_context);
    spdm_device_set_async(false);

    /* The Responder has not answered GET_DIGESTS, so libspdm requires a new connection. */
    status = spdm_requester_get_digest(spdm_context, NULL, &slot_mask, total_digest_buffer);
    if (!LIBSPDM_STATUS_IS_ERROR(status)) {
        EMU_ERR("GET_DIGESTS was started without a new connection\n");
        return LIBSPDM_STATUS_INVALID_STATE_LOCAL;
    }
    EMU_INFO("async test: GET_DIGESTS before a new connection - 0x%x\n", (uint32_t)status);

    status = spdm_requester_init_connection(spdm_context, false);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        return status;
    }
    status = spdm_requester_get_digest(spdm_context, NULL, &slot_mask, total_digest_buffer);
    EMU_INFO("async test: GET_DIGESTS after a new connection - 0x%x\n", (uint32_t)status);

    return status;
}
#endif /* LIBSPDM_ENABLE_ASYNC_REQUESTER */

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
                                                    size_t *opaque_data_size)
{
#if LIBSPDM_ENABLE_ASYNC_REQUESTER
    if (m_use_async) {
        libspdm_return_t status;
        libspdm_async_wait_t wait;

        spdm_device_set_async(true);
        status = libspdm_async_get_measurement_ex2(spdm_context, session_id, request_attribute,
                                                   measurement_operation, slot_id,
                                                   requester_context,
                                                   content_changed, number_of_blocks,
                                                   measurement_record_length, measurement_record,
                                                   requester_nonce_in, requester_nonce,
                                                   responder_nonce, opaque_data,
                                                   opaque_data_size, &wait);
        return spdm_async_run_operation(spdm_context, status, &wait);
    }
#endif /* LIBSPDM_ENABLE_ASYNC_REQUESTER */

    return libspdm_get_measurement_ex2(spdm_context, session_id, request_attribute,
                                       measurement_operation, slot_id, requester_context,
                                       content_changed, number_of_blocks,
                                       measurement_record_length, measurement_record,
                                       requester_nonce_in, requester_nonce,
                                       responder_nonce, opaque_data, opaque_data_size);
}

#endif /* LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP */
