/* The control socket and the thread that serves it. Each Agent provides
 * before_command(), after_command(), arm_capture(),
 * deliver_completed_buffers(), stop_capture(), and write_capture().
 * Shared by the CUPTI and ROCm Agents; not a separate translation unit. */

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
                fprintf(stderr, XPROBE_AGENT_LOG "snapshot poll failed: %s\n",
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
                fprintf(stderr, XPROBE_AGENT_LOG "snapshot accept failed: %s\n",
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
            fprintf(stderr, XPROBE_AGENT_LOG "failed to bound snapshot socket I/O: %s\n",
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
            fprintf(stderr, XPROBE_AGENT_LOG "invalid snapshot control request\n");
        } else if ((before_command(&request, peer_pid, peer_start_time),
                    pthread_mutex_lock(&flush_mutex)) != 0) {
            fprintf(stderr, XPROBE_AGENT_LOG "failed to lock snapshot flush mutex\n");
        } else if (owned_by_another_session(peer_pid, peer_start_time) != 0) {
            if (write_busy_reply(client) != 0) {
                fprintf(stderr, XPROBE_AGENT_LOG "failed to send busy reply: %s\n",
                        strerror(errno));
            }
            if (pthread_mutex_unlock(&flush_mutex) != 0) {
                fprintf(stderr, XPROBE_AGENT_LOG "failed to unlock snapshot flush mutex\n");
            }
        } else {
            int command_status = XPROBE_CUPTI_AGENT_READY;

            if (request.command == XPROBE_CUPTI_CONTROL_ARM &&
                request.record_offset != 0U) {
                fprintf(stderr,
                        XPROBE_AGENT_LOG "ARM record offset must be zero\n");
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
                fprintf(stderr, XPROBE_AGENT_LOG "failed to send snapshot: %s\n",
                        strerror(errno));
            }
            if (pthread_mutex_unlock(&flush_mutex) != 0) {
                fprintf(stderr, XPROBE_AGENT_LOG "failed to unlock snapshot flush mutex\n");
            }
        }
        after_command();
        if (close(client) != 0) {
            fprintf(stderr, XPROBE_AGENT_LOG "failed to close snapshot client: %s\n",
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
        fprintf(stderr, XPROBE_AGENT_LOG "failed to create snapshot socket: %s\n",
                strerror(errno));
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    memcpy(address.sun_path, snapshot_socket_path,
           strlen(snapshot_socket_path) + 1U);
    if (bind(descriptor, (const struct sockaddr *)&address, sizeof(address)) != 0 ||
        chmod(snapshot_socket_path, 0600) != 0 || listen(descriptor, 4) != 0) {
        fprintf(stderr, XPROBE_AGENT_LOG "failed to initialize snapshot socket %s: %s\n",
                snapshot_socket_path, strerror(errno));
        close(descriptor);
        unlink(snapshot_socket_path);
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    atomic_store_explicit(&snapshot_thread_stop, 0, memory_order_release);
    atomic_store_explicit(&snapshot_listener, descriptor, memory_order_release);
    thread_result = pthread_create(&snapshot_thread, NULL, serve_snapshots, NULL);
    if (thread_result != 0) {
        fprintf(stderr, XPROBE_AGENT_LOG "failed to create snapshot thread: %s\n",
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
            fprintf(stderr, XPROBE_AGENT_LOG "failed to close snapshot socket: %s\n",
                    strerror(errno));
        }
    }
    if (pthread_join(snapshot_thread, NULL) != 0) {
        fprintf(stderr, XPROBE_AGENT_LOG "failed to join snapshot thread\n");
    }
    snapshot_thread_started = 0;
    if (unlink(snapshot_socket_path) != 0 && errno != ENOENT) {
        fprintf(stderr, XPROBE_AGENT_LOG "failed to remove snapshot socket: %s\n",
                strerror(errno));
    }
}
