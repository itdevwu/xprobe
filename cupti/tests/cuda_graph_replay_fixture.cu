// Replays a CUDA Graph of empty kernels in a tight loop until <stop> exists,
// writing the replay count to <heartbeat> every 1000 replays. A target that
// stops advancing its heartbeat is hung. Before it reports ready, it forks a
// child that exits through atexit, as a fork-based worker pool would; the
// Agent in the parent must keep its control socket. With a fifth argument N,
// it instantiates a fresh executable graph every N replays, rotating through
// cudaGraphInstantiate, cudaGraphInstantiateWithFlags, and
// cudaGraphInstantiateWithParams, so graphs appear while captures come and go.
//
//   cuda_graph_replay_fixture <ready> <stop> <heartbeat> <nodes> [reinstantiate-every]
#include <cuda_runtime.h>

#include <cstdio>
#include <cstdlib>
#include <sys/wait.h>
#include <unistd.h>

namespace {

__global__ void xprobe_graph_node_kernel() {}

void check(cudaError_t status, const char *operation) {
    if (status != cudaSuccess) {
        std::fprintf(stderr, "%s failed: %s\n", operation, cudaGetErrorString(status));
        std::exit(1);
    }
}

void touch(const char *path) {
    FILE *file = std::fopen(path, "w");
    if (file == nullptr) {
        std::perror(path);
        std::exit(1);
    }
    std::fclose(file);
}

// Write then rename, so a reader never sees a truncated heartbeat.
void beat(const char *path, unsigned long long replays) {
    char partial[4096];
    std::snprintf(partial, sizeof(partial), "%s.partial", path);
    FILE *file = std::fopen(partial, "w");
    if (file == nullptr) {
        std::perror(partial);
        std::exit(1);
    }
    std::fprintf(file, "%llu\n", replays);
    std::fclose(file);
    if (std::rename(partial, path) != 0) {
        std::perror(path);
        std::exit(1);
    }
}

void fork_and_exit_child() {
    std::fflush(nullptr);
    const pid_t child = fork();
    if (child < 0) {
        std::perror("fork");
        std::exit(1);
    }
    if (child == 0) {
        std::exit(0);
    }
    int status = 0;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 0) {
        std::fprintf(stderr, "forked child did not exit cleanly: status %d\n", status);
        std::exit(1);
    }
}

}  // namespace

int main(int argc, char **argv) {
    if (argc != 5 && argc != 6) {
        std::fprintf(stderr,
                     "usage: %s <ready> <stop> <heartbeat> <nodes> [reinstantiate-every]\n",
                     argv[0]);
        return 2;
    }
    const int nodes = std::atoi(argv[4]);
    const unsigned long long reinstantiate_every =
        argc == 6 ? std::strtoull(argv[5], nullptr, 10) : 0ULL;
    cudaStream_t stream;
    check(cudaStreamCreateWithFlags(&stream, cudaStreamNonBlocking), "cudaStreamCreate");
    cudaGraph_t graph;
    cudaGraphExec_t exec;
    check(cudaStreamBeginCapture(stream, cudaStreamCaptureModeGlobal), "cudaStreamBeginCapture");
    for (int node = 0; node < nodes; ++node) {
        xprobe_graph_node_kernel<<<1, 1, 0, stream>>>();
    }
    check(cudaStreamEndCapture(stream, &graph), "cudaStreamEndCapture");
    check(cudaGraphInstantiate(&exec, graph, 0), "cudaGraphInstantiate");
    check(cudaGraphLaunch(exec, stream), "cudaGraphLaunch");
    check(cudaStreamSynchronize(stream), "cudaStreamSynchronize");
    fork_and_exit_child();
    touch(argv[1]);

    unsigned long long replays = 0;
    while (access(argv[2], F_OK) != 0) {
        check(cudaGraphLaunch(exec, stream), "cudaGraphLaunch");
        check(cudaStreamSynchronize(stream), "cudaStreamSynchronize");
        if (++replays % 1000 == 0) {
            beat(argv[3], replays);
        }
        if (reinstantiate_every != 0 && replays % reinstantiate_every == 0) {
            check(cudaGraphExecDestroy(exec), "cudaGraphExecDestroy");
            switch ((replays / reinstantiate_every) % 3) {
            case 0:
                check(cudaGraphInstantiate(&exec, graph, 0), "cudaGraphInstantiate");
                break;
            case 1:
                check(cudaGraphInstantiateWithFlags(&exec, graph, 0),
                      "cudaGraphInstantiateWithFlags");
                break;
            default: {
                cudaGraphInstantiateParams params = {};
                params.flags = cudaGraphInstantiateFlagUpload;
                params.uploadStream = stream;
                check(cudaGraphInstantiateWithParams(&exec, graph, &params),
                      "cudaGraphInstantiateWithParams");
                break;
            }
            }
        }
    }
    check(cudaGraphExecDestroy(exec), "cudaGraphExecDestroy");
    check(cudaGraphDestroy(graph), "cudaGraphDestroy");
    check(cudaStreamDestroy(stream), "cudaStreamDestroy");
    return 0;
}
