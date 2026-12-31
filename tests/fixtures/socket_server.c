/*
 * Tiny single-connection TCP server fixture for the socket-flag test suite.
 *
 * The server creates a listening socket on a fixed compile-time port, accepts
 * exactly one connection, performs a single recv(), and dispatches on the
 * first received byte to one of three handler functions. A fourth function
 * (not_reachable) is never called from any socket path and must therefore
 * show up as "not socket-reachable" in the static reachability report.
 *
 * The binary is only ever analyzed statically/symbolically -- it is never
 * run against a real network, so the fixed port is fine. No loops, no epoll,
 * no threads, no TLS: keep angr tractable.
 *
 * Build: gcc -O0 -o socket_server socket_server.c
 */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* Compile-time constant port; the binary is never actually run. */
#define SERVER_PORT 8080

static int handle_alpha(void) {
    return 1;
}

static int handle_beta(void) {
    return 2;
}

static int handle_gamma(void) {
    return 3;
}

/* Never called from any socket path: must be reported as not reachable. */
static int not_reachable(void) {
    return 4;
}

int main(void) {
    int listen_fd;
    int client_fd;
    struct sockaddr_in addr;
    char buf[16];
    ssize_t n;

    listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(SERVER_PORT);
    (void)bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr));
    (void)listen(listen_fd, 1);

    client_fd = accept(listen_fd, NULL, NULL);

    /* One socket read; the first received byte selects the handler. */
    n = recv(client_fd, buf, sizeof(buf), 0);
    if (n > 0) {
        switch (buf[0]) {
            case 'a':
                handle_alpha();
                break;
            case 'b':
                handle_beta();
                break;
            case 'c':
                handle_gamma();
                break;
            default:
                break;
        }
    }

    return 0;
}
