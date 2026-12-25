/* Which xprobe session owns the capture.
 * Shared by the CUPTI and ROCm Agents; not a separate translation unit. */

/* Field 22 of /proc/<pid>/stat, after the parenthesized command name. */
static int process_start_time(pid_t pid, unsigned long long *start_time)
{
    char path[64];
    char buffer[1024];
    ssize_t length;
    int descriptor;
    const char *field;

    (void)snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid);
    descriptor = open(path, O_RDONLY | O_CLOEXEC);
    if (descriptor < 0) {
        return -1;
    }
    length = read(descriptor, buffer, sizeof(buffer) - 1U);
    (void)close(descriptor);
    if (length <= 0) {
        return -1;
    }
    buffer[length] = '\0';
    field = strrchr(buffer, ')');
    if (field == NULL) {
        return -1;
    }
    /* Field 3 starts two bytes after ')'; skip to field 22. */
    field += 2;
    for (int index = 3; index < 22; ++index) {
        field = strchr(field, ' ');
        if (field == NULL) {
            return -1;
        }
        ++field;
    }
    *start_time = strtoull(field, NULL, 10);
    return 0;
}

/* The process on the other end of a control connection; PID 0 when the
 * kernel cannot name it in the target's PID namespace. */
static void peer_identity(int client, pid_t *pid, unsigned long long *start_time)
{
    struct ucred credentials;
    socklen_t length = sizeof(credentials);

    *pid = 0;
    *start_time = 0U;
    if (getsockopt(client, SOL_SOCKET, SO_PEERCRED, &credentials, &length) == 0 &&
        credentials.pid > 0 &&
        process_start_time(credentials.pid, start_time) == 0) {
        *pid = credentials.pid;
    }
}

/* Whether a session other than `pid` owns the capture and is still running.
 * An owner that exited without STOP gives way. Called with flush_mutex. */
static int owned_by_another_session(pid_t pid, unsigned long long start_time)
{
    unsigned long long current;

    if (restarting != 0) {
        return 1;
    }
    if (owner_pid == 0 || (owner_pid == pid && owner_start_time == start_time)) {
        return 0;
    }
    if (process_start_time(owner_pid, &current) == 0 &&
        current == owner_start_time) {
        return 1;
    }
    fprintf(stderr,
            XPROBE_AGENT_LOG "session of PID %d exited without STOP; "
            "another session takes over\n",
            (int)owner_pid);
    owner_pid = 0;
    owner_start_time = 0U;
    return 0;
}

/* A header without records telling a session that another one owns the
 * capture. Nothing in the capture changes. */
static int write_busy_reply(int descriptor)
{
    struct xprobe_cupti_output_header header;

    memset(&header, 0, sizeof(header));
    memcpy(header.magic, XPROBE_CUPTI_OUTPUT_MAGIC, sizeof(header.magic));
    header.abi_version = XPROBE_CUPTI_AGENT_ABI_VERSION;
    header.header_size = sizeof(header);
    header.record_size = sizeof(records[0]);
    header.capture_state =
        (uint32_t)atomic_load_explicit(&capture_state, memory_order_acquire);
    header.stop_reason = XPROBE_CUPTI_STOP_SESSION_BUSY;
    return send_all(descriptor, &header, sizeof(header));
}
