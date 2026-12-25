/* Ending a capture without cutting off a callback that is still writing.
 * Shared by the CUPTI and ROCm Agents; not a separate translation unit. */

/* Wait up to 1 s until no callback is writing capture storage. */
static int wait_for_capture_writers(void)
{
    uint64_t now_ns = 0U;
    uint64_t deadline_ns;

    if (monotonic_timestamp_ns(&now_ns) != XPROBE_CUPTI_AGENT_READY) {
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    deadline_ns = now_ns + 1000000000U;
    while (atomic_load_explicit(&capture_writers, memory_order_seq_cst) != 0) {
        if (monotonic_timestamp_ns(&now_ns) != XPROBE_CUPTI_AGENT_READY ||
            now_ns > deadline_ns) {
            return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
        }
        sched_yield();
    }
    return XPROBE_CUPTI_AGENT_READY;
}

/* Leave the active state and wait until no callback can still be writing
 * capture storage. ARM frees that storage next, and STOP reads it: a record
 * claimed but not yet written would end the capture early. */
static int quiesce_capture_writers(void)
{
    int state = atomic_load_explicit(&capture_state, memory_order_seq_cst);

    /* A callback may be ending the capture itself, full or failed; its state
     * stays. The write also happens then: together with the callbacks' own
     * seq_cst accesses, either they see that the capture ended or the wait
     * below sees them. */
    while (!atomic_compare_exchange_weak_explicit(
        &capture_state, &state,
        state == XPROBE_CUPTI_CAPTURE_ACTIVE ? XPROBE_CUPTI_CAPTURE_STOPPED : state,
        memory_order_seq_cst, memory_order_seq_cst)) {
    }
    if (wait_for_capture_writers() != XPROBE_CUPTI_AGENT_READY) {
        fprintf(stderr, XPROBE_AGENT_LOG "a callback kept writing the capture for "
                        "1 s after it stopped\n");
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    if (state == XPROBE_CUPTI_CAPTURE_ACTIVE &&
        atomic_load_explicit(&capture_state, memory_order_relaxed) ==
            XPROBE_CUPTI_CAPTURE_STOPPED) {
        atomic_store_explicit(&stop_reason, XPROBE_CUPTI_STOP_REQUESTED,
                              memory_order_relaxed);
    }
    return XPROBE_CUPTI_AGENT_READY;
}

/* End a capture whose callbacks are off. Callbacks already running finish
 * while it is still active, so a buffer being read is read to its end. */
static int finish_capture(void)
{
    (void)wait_for_capture_writers();
    return quiesce_capture_writers();
}
