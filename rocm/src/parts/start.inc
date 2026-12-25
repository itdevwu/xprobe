/* The entry point xprobe calls, and process exit.
 * Included by rocm_agent.c; not a separate translation unit. */

static void finalize_agent(void)
{
    if (getpid() == agent_pid) {
        stop_snapshot_server();
    }
}

static int restart_agent(const char *socket_path, uint64_t capacity)
{
    size_t length = strlen(socket_path);

    stop_snapshot_server();
    if (stop_contexts() == 0) {
        return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
    }
    if (quiesce_capture_writers() != XPROBE_CUPTI_AGENT_READY) {
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    if (length >= sizeof(snapshot_socket_path)) {
        fprintf(stderr, XPROBE_AGENT_LOG "snapshot socket path is too long\n");
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    memcpy(snapshot_socket_path, socket_path, length + 1U);
    capture_mode = XPROBE_CUPTI_CAPTURE_EXACT;
    if (allocate_capture(capacity) == 0) {
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    reset_capture();
    if (agent_pid == 0) {
        agent_pid = getpid();
        if (atexit(finalize_agent) != 0) {
            return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
        }
    }
    return start_snapshot_server();
}

/*
 * Serve captures on `socket_path`. xprobe calls this through ptrace on a
 * borrowed target thread, so it only opens the socket and starts the control
 * thread; loading rocprofiler-sdk waits for that thread's first ARM.
 */
int xprobe_rocm_agent_start(const char *socket_path, uint64_t capacity)
{
    int busy;
    int status;

    if (socket_path == NULL ||
        (snapshot_thread_started != 0 && pthread_equal(pthread_self(), snapshot_thread))) {
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    if (pthread_mutex_lock(&flush_mutex) != 0) {
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    busy = owned_by_another_session(0, 0U);
    if (busy == 0) {
        restarting = 1;
    }
    (void)pthread_mutex_unlock(&flush_mutex);
    if (busy != 0) {
        return XPROBE_CUPTI_AGENT_BUSY;
    }
    status = restart_agent(socket_path, capacity);
    if (pthread_mutex_lock(&flush_mutex) != 0) {
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    restarting = 0;
    (void)pthread_mutex_unlock(&flush_mutex);
    return status;
}
