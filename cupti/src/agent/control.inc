/* ARM and STOP, and the snapshot control server.
 * Included by cupti_agent.c; not a separate translation unit. */

static int valid_filter(const struct xprobe_cupti_filter *filter)
{
    if (filter->record_kind > XPROBE_CUPTI_GPU_GRAPH_END ||
        filter->api_domain > CUPTI_CB_DOMAIN_RUNTIME_API ||
        filter->memcpy_kind > 5U ||
        filter->name_match > XPROBE_CUPTI_NAME_CONTAINS) {
        return 0;
    }
    return filter->name_match == XPROBE_CUPTI_NAME_ANY ||
           bounded_name_length(filter->name) < XPROBE_CUPTI_NAME_LENGTH;
}

static int valid_aggregate_filters(
    const struct xprobe_cupti_filter filters[XPROBE_CUPTI_FILTER_COUNT],
    uint32_t filter_count)
{
    uint32_t start = filters[0].record_kind;
    uint32_t end = filters[1].record_kind;

    if (filter_count != 2U) {
        return 0;
    }
    if (!((start == XPROBE_CUPTI_GPU_KERNEL_START &&
           end == XPROBE_CUPTI_GPU_KERNEL_END) ||
          (start == XPROBE_CUPTI_GPU_MEMCPY_START &&
           end == XPROBE_CUPTI_GPU_MEMCPY_END) ||
          (start == XPROBE_CUPTI_GPU_MEMSET_START &&
           end == XPROBE_CUPTI_GPU_MEMSET_END))) {
        return 0;
    }
    return filters[0].api_domain == filters[1].api_domain &&
           filters[0].memcpy_kind == filters[1].memcpy_kind &&
           filters[0].name_match == filters[1].name_match &&
           memcmp(filters[0].name, filters[1].name,
                  XPROBE_CUPTI_NAME_LENGTH) == 0;
}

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
        fprintf(stderr, "xprobe CUPTI: a callback kept writing the capture for "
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

static int arm_capture(const struct xprobe_cupti_control_request *request)
{
    uint32_t previous_mode;
    int status;
    int needs_nvtx = 0;

    if (request->filter_count == 0U ||
        request->filter_count > XPROBE_CUPTI_FILTER_COUNT) {
        fprintf(stderr, "xprobe CUPTI: invalid capture filter count\n");
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    for (size_t index = 0U; index < XPROBE_CUPTI_FILTER_COUNT; ++index) {
        if (valid_filter(&request->filters[index]) == 0 ||
            (index >= request->filter_count &&
             request->filters[index].record_kind != 0U)) {
            fprintf(stderr, "xprobe CUPTI: invalid capture filter\n");
            remember_output_error();
            return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
        }
        if (request->filters[index].record_kind ==
                XPROBE_CUPTI_NVTX_RANGE_START ||
            request->filters[index].record_kind ==
                XPROBE_CUPTI_NVTX_RANGE_END) {
            needs_nvtx = 1;
        }
    }
    if (request->capture_mode == XPROBE_CUPTI_CAPTURE_AGGREGATE &&
        valid_aggregate_filters(request->filters, request->filter_count) == 0) {
        fprintf(stderr,
                "xprobe CUPTI: aggregate capture requires one matching "
                "activity start/end pair\n");
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    if (subscriber_active != 0 || enabled_activity_mask != 0U) {
        status = shutdown_agent();
        if (status != XPROBE_CUPTI_AGENT_READY) {
            return status;
        }
    }
    if (quiesce_capture_writers() != XPROBE_CUPTI_AGENT_READY) {
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    previous_mode = capture_mode;
    capture_mode = request->capture_mode;
    if (allocate_capture(request->record_capacity, needs_nvtx) !=
        XPROBE_CUPTI_AGENT_READY) {
        /* The reply still describes the earlier capture's storage. */
        capture_mode = previous_mode;
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    reset_capture();
    memcpy(capture_filters, request->filters, sizeof(capture_filters));
    capture_filter_count = request->filter_count;
    atomic_store_explicit(&capture_filter_enabled, 1, memory_order_release);
    return activate_capture();
}

/* Activity records reach this capture: the kinds it enabled, or graph
 * tracing it turned on. */
static int capture_uses_activity(void)
{
    return enabled_activity_mask != 0U || graph_trace_capture != 0;
}

static int stop_capture(void)
{
    int status = XPROBE_CUPTI_AGENT_READY;

    atomic_store_explicit(&callbacks_stopped, 1, memory_order_relaxed);
    /* A second STOP or a CLOSE after STOP has nothing left to deliver. */
    if (capture_uses_activity() != 0 &&
        atomic_load_explicit(&stop_timestamp_ns, memory_order_relaxed) == 0U) {
        uint64_t now_ns = 0U;

        if (monotonic_timestamp_ns(&now_ns) != XPROBE_CUPTI_AGENT_READY) {
            return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
        }
        atomic_store_explicit(&kept_while_stopping, 0U, memory_order_relaxed);
        atomic_store_explicit(&stop_timestamp_ns, now_ns, memory_order_relaxed);
        /* Stop new activity before delivering what was recorded: under
         * sustained GPU work the buffers never go quiet otherwise, and the
         * capture keeps filling while it flushes. */
        status = disable_activities(disable_kernel_activity_between_graph_launches());
        if (status == XPROBE_CUPTI_AGENT_READY) {
            status = flush_activity_buffers(1, 1);
        }
        if (status == XPROBE_CUPTI_AGENT_READY) {
            check_activity_clock_offset();
        }
    }
    {
        uint64_t invalid = atomic_exchange_explicit(&invalid_activity_buffers, 0U,
                                                    memory_order_relaxed);

        if (invalid != 0U) {
            fprintf(stderr,
                    "xprobe CUPTI: %llu activity buffers held an unreadable record; "
                    "their remaining records count as dropped\n",
                    (unsigned long long)invalid);
        }
    }
    /* Disable callbacks and activity even after a failed flush; the failed
     * capture state already tells the caller the records are incomplete. */
    if (subscriber_active != 0 || enabled_activity_mask != 0U) {
        int shutdown_status = shutdown_agent();

        if (shutdown_status != XPROBE_CUPTI_AGENT_READY) {
            atomic_store_explicit(&capture_state, XPROBE_CUPTI_CAPTURE_FAILED,
                                  memory_order_release);
            atomic_store_explicit(&stop_reason, XPROBE_CUPTI_STOP_CLEANUP_ERROR,
                                  memory_order_relaxed);
        }
        if (status == XPROBE_CUPTI_AGENT_READY) {
            status = shutdown_status;
        }
    }
    if (finish_capture() != XPROBE_CUPTI_AGENT_READY &&
        status == XPROBE_CUPTI_AGENT_READY) {
        status = XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    return status;
}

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
            "xprobe CUPTI: session of PID %d exited without STOP; "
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

static void *serve_snapshots(void *unused)
{
    (void)unused;
    while (atomic_load_explicit(&snapshot_thread_stop, memory_order_acquire) == 0) {
        struct pollfd poll_descriptor = {
            .fd = atomic_load_explicit(&snapshot_listener, memory_order_acquire),
            .events = POLLIN,
        };
        int poll_result = poll(&poll_descriptor, 1U, 100);
        int client;
        struct xprobe_cupti_control_request request;
        int close_requested = 0;

        if (poll_result < 0 && errno == EINTR) {
            continue;
        }
        if (poll_result < 0) {
            if (atomic_load_explicit(&snapshot_thread_stop, memory_order_acquire) == 0) {
                fprintf(stderr, "xprobe CUPTI: snapshot poll failed: %s\n",
                        strerror(errno));
            }
            break;
        }
        if (poll_result == 0 || (poll_descriptor.revents & POLLIN) == 0) {
            continue;
        }
        client = accept4(poll_descriptor.fd, NULL, NULL, SOCK_CLOEXEC);
        if (client < 0 && errno == EINTR) {
            continue;
        }
        if (client < 0) {
            if (atomic_load_explicit(&snapshot_thread_stop, memory_order_acquire) == 0) {
                fprintf(stderr, "xprobe CUPTI: snapshot accept failed: %s\n",
                        strerror(errno));
            }
            continue;
        }

        /* A client that stops sending or reading must not hold
         * flush_mutex: bound every recv and send. */
        const struct timeval io_timeout = {
            .tv_sec = XPROBE_CUPTI_CLIENT_IO_TIMEOUT_S,
            .tv_usec = 0,
        };
        if (setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &io_timeout,
                       sizeof(io_timeout)) != 0 ||
            setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &io_timeout,
                       sizeof(io_timeout)) != 0) {
            fprintf(stderr, "xprobe CUPTI: failed to bound snapshot socket I/O: %s\n",
                    strerror(errno));
            close(client);
            continue;
        }

        pid_t peer_pid;
        unsigned long long peer_start_time;

        peer_identity(client, &peer_pid, &peer_start_time);
        if (receive_all(client, &request, sizeof(request)) != 0 ||
            memcmp(request.magic, XPROBE_CUPTI_CONTROL_MAGIC,
                   sizeof(request.magic)) != 0 ||
            request.version != XPROBE_CUPTI_CONTROL_VERSION ||
            (request.command < XPROBE_CUPTI_CONTROL_ARM ||
             request.command > XPROBE_CUPTI_CONTROL_CLOSE) ||
            request.capture_mode > XPROBE_CUPTI_CAPTURE_RING ||
            (request.command != XPROBE_CUPTI_CONTROL_ARM &&
             request.filter_count != 0U)) {
            fprintf(stderr, "xprobe CUPTI: invalid snapshot control request\n");
        } else if ((read_device_table(),
                    prepare_nvtx_for_arm(&request, peer_pid, peer_start_time),
                    pthread_mutex_lock(&flush_mutex)) != 0) {
            /* The device table is read before the lock, so a driver call
             * never holds up a flush or a callback waiting on it. */
            fprintf(stderr, "xprobe CUPTI: failed to lock snapshot flush mutex\n");
        } else if (owned_by_another_session(peer_pid, peer_start_time) != 0) {
            if (write_busy_reply(client) != 0) {
                fprintf(stderr, "xprobe CUPTI: failed to send busy reply: %s\n",
                        strerror(errno));
            }
            if (pthread_mutex_unlock(&flush_mutex) != 0) {
                fprintf(stderr, "xprobe CUPTI: failed to unlock snapshot flush mutex\n");
            }
        } else {
            int command_status = XPROBE_CUPTI_AGENT_READY;

            if (request.command == XPROBE_CUPTI_CONTROL_ARM &&
                request.record_offset != 0U) {
                fprintf(stderr,
                        "xprobe CUPTI: ARM record offset must be zero\n");
                command_status = XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
            } else if (request.command == XPROBE_CUPTI_CONTROL_ARM) {
                command_status = arm_capture(&request);
                if (atomic_load_explicit(&capture_state, memory_order_acquire) ==
                    XPROBE_CUPTI_CAPTURE_ACTIVE) {
                    owner_pid = peer_pid;
                    owner_start_time = peer_start_time;
                }
            } else if (request.command == XPROBE_CUPTI_CONTROL_SNAPSHOT) {
                if (atomic_load_explicit(&capture_state, memory_order_acquire) ==
                    XPROBE_CUPTI_CAPTURE_ACTIVE) {
                    command_status = deliver_completed_buffers();
                }
            } else {
                command_status = stop_capture();
                owner_pid = 0;
                owner_start_time = 0U;
                /* Keep serving after a failed cleanup so CLOSE can retry. */
                close_requested =
                    request.command == XPROBE_CUPTI_CONTROL_CLOSE &&
                    atomic_load_explicit(&stop_reason, memory_order_relaxed) !=
                        XPROBE_CUPTI_STOP_CLEANUP_ERROR;
            }
            /* The reply's capture state and stop reason carry the outcome. */
            (void)command_status;
            if (write_capture(client, 1, request.record_offset) != 0) {
                fprintf(stderr, "xprobe CUPTI: failed to send snapshot: %s\n",
                        strerror(errno));
            }
            if (pthread_mutex_unlock(&flush_mutex) != 0) {
                fprintf(stderr, "xprobe CUPTI: failed to unlock snapshot flush mutex\n");
            }
        }
        /* A dlclose that drops a library's last reference runs its
         * destructors: never under an Agent lock. */
        release_prepared_nvtx();
        if (close(client) != 0) {
            fprintf(stderr, "xprobe CUPTI: failed to close snapshot client: %s\n",
                    strerror(errno));
        }
        if (close_requested != 0) {
            atomic_store_explicit(&snapshot_thread_stop, 1, memory_order_release);
        }
    }
    {
        int descriptor = atomic_exchange_explicit(&snapshot_listener, -1,
                                                  memory_order_acq_rel);
        if (descriptor >= 0) {
            (void)shutdown(descriptor, SHUT_RDWR);
            (void)close(descriptor);
        }
    }
    if (snapshot_socket_path[0] != '\0') {
        (void)unlink(snapshot_socket_path);
    }
    return NULL;
}

static int start_snapshot_server(void)
{
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    int descriptor;
    int thread_result;

    if (snapshot_socket_path[0] == '\0') {
        return XPROBE_CUPTI_AGENT_READY;
    }
    descriptor = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (descriptor < 0) {
        fprintf(stderr, "xprobe CUPTI: failed to create snapshot socket: %s\n",
                strerror(errno));
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    memcpy(address.sun_path, snapshot_socket_path,
           strlen(snapshot_socket_path) + 1U);
    if (bind(descriptor, (const struct sockaddr *)&address, sizeof(address)) != 0 ||
        chmod(snapshot_socket_path, 0600) != 0 || listen(descriptor, 4) != 0) {
        fprintf(stderr, "xprobe CUPTI: failed to initialize snapshot socket %s: %s\n",
                snapshot_socket_path, strerror(errno));
        close(descriptor);
        unlink(snapshot_socket_path);
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    atomic_store_explicit(&snapshot_thread_stop, 0, memory_order_release);
    atomic_store_explicit(&snapshot_listener, descriptor, memory_order_release);
    thread_result = pthread_create(&snapshot_thread, NULL, serve_snapshots, NULL);
    if (thread_result != 0) {
        fprintf(stderr, "xprobe CUPTI: failed to create snapshot thread: %s\n",
                strerror(thread_result));
        atomic_store_explicit(&snapshot_listener, -1, memory_order_release);
        close(descriptor);
        unlink(snapshot_socket_path);
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    /* xprobe never runs injected calls on a thread with this name. */
    (void)pthread_setname_np(snapshot_thread, "xprobe-agent");
    snapshot_thread_started = 1;
    return XPROBE_CUPTI_AGENT_READY;
}

static void stop_snapshot_server(void)
{
    int descriptor;

    if (snapshot_thread_started == 0) {
        return;
    }
    atomic_store_explicit(&snapshot_thread_stop, 1, memory_order_release);
    descriptor = atomic_exchange_explicit(&snapshot_listener, -1,
                                          memory_order_acq_rel);
    if (descriptor >= 0) {
        (void)shutdown(descriptor, SHUT_RDWR);
        if (close(descriptor) != 0) {
            fprintf(stderr, "xprobe CUPTI: failed to close snapshot socket: %s\n",
                    strerror(errno));
        }
    }
    if (pthread_join(snapshot_thread, NULL) != 0) {
        fprintf(stderr, "xprobe CUPTI: failed to join snapshot thread\n");
    }
    snapshot_thread_started = 0;
    if (unlink(snapshot_socket_path) != 0 && errno != ENOENT) {
        fprintf(stderr, "xprobe CUPTI: failed to remove snapshot socket: %s\n",
                strerror(errno));
    }
}
