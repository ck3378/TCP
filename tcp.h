#ifndef TCP_LITE_TCP_H
#define TCP_LITE_TCP_H

// TCP "lite" shared header, constants, and UDP helpers.
//
// The wire header is the RFC 793 TCP header with the first 32 bits (source
// and destination ports) omitted, because UDP already carries ports.
// Checksum, window, and urgent pointer are always zero.
//
//   0                   1                   2                   3
//   0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |                        Sequence Number                        |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |                    Acknowledgment Number                      |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |  Data |           |U|A|P|R|S|F|                               |
//  | Offset| Reserved  |R|C|S|S|Y|I|            Window             |
//  |       |           |G|K|H|T|N|N|                               |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |           Checksum            |         Urgent Pointer        |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//
// Data offset is 4 (this 16-byte header is four 32-bit words).

#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <deque>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <iostream>
#include <netinet/in.h>
#include <poll.h>
#include <cstdlib>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

static const int MSS = 1024;
static const int WINDOW_SEGMENTS = 4;
static const int TIMEOUT_MS = 1500;
static const int RECEIVER_PORT = 8080;
static const int HEADER_SIZE = 16;
static const uint32_t SEND_ISN = 0;
static const uint32_t RECV_ISN = 0;

static const uint8_t FLAG_FIN = 0x01;
static const uint8_t FLAG_SYN = 0x02;
static const uint8_t FLAG_RST = 0x04;
static const uint8_t FLAG_PSH = 0x08;
static const uint8_t FLAG_ACK = 0x10;
static const uint8_t FLAG_URG = 0x20;

struct Segment {
    uint32_t seq;
    uint32_t ack;
    uint8_t flags;
    std::vector<uint8_t> payload;
};

inline std::string flags_to_string(uint8_t flags) {
    std::string s;
    if (flags & FLAG_SYN) s += "SYN|";
    if (flags & FLAG_ACK) s += "ACK|";
    if (flags & FLAG_FIN) s += "FIN|";
    if (flags & FLAG_RST) s += "RST|";
    if (flags & FLAG_PSH) s += "PSH|";
    if (flags & FLAG_URG) s += "URG|";
    if (s.empty()) return "none";
    s.erase(s.size() - 1);
    return s;
}

inline std::vector<uint8_t> pack_segment(uint32_t seq, uint32_t ack, uint8_t flags,
                                        const uint8_t* data, size_t len) {
    std::vector<uint8_t> buf(HEADER_SIZE + len, 0);
    uint32_t net_seq = htonl(seq);
    uint32_t net_ack = htonl(ack);
    std::memcpy(&buf[0], &net_seq, 4);
    std::memcpy(&buf[4], &net_ack, 4);
    buf[8] = static_cast<uint8_t>(4 << 4);  // data offset = 4 words
    buf[9] = static_cast<uint8_t>(flags & 0x3f);
    if (len > 0 && data != NULL) {
        std::memcpy(&buf[HEADER_SIZE], data, len);
    }
    return buf;
}

inline bool unpack_segment(const uint8_t* buf, size_t len, Segment& out) {
    if (len < static_cast<size_t>(HEADER_SIZE)) return false;
    uint32_t net_seq = 0;
    uint32_t net_ack = 0;
    std::memcpy(&net_seq, buf, 4);
    std::memcpy(&net_ack, buf + 4, 4);
    out.seq = ntohl(net_seq);
    out.ack = ntohl(net_ack);
    out.flags = static_cast<uint8_t>(buf[9] & 0x3f);
    out.payload.assign(buf + HEADER_SIZE, buf + len);
    return true;
}


inline int loss_percent() {
    static int pct = -1;
    if (pct >= 0) return pct;
    const char* env = std::getenv("TCPLITE_LOSS");
    pct = (env != NULL && env[0] != '\0') ? std::atoi(env) : 0;
    if (pct < 0) pct = 0;
    if (pct > 100) pct = 100;
    if (pct > 0) {
        unsigned seed = static_cast<unsigned>(std::time(NULL)) ^
                        static_cast<unsigned>(getpid());
        std::srand(seed);
    }
    return pct;
}

inline bool should_drop() {
    int pct = loss_percent();
    if (pct <= 0) return false;
    if (pct >= 100) return true;
    return (std::rand() % 100) < pct;
}

inline void log_send(const char* role, uint32_t seq, uint32_t ack, uint8_t flags, size_t len) {
    std::cerr << "[" << role << "] send " << flags_to_string(flags)
              << " seq=" << seq << " ack=" << ack << " len=" << len << "\n";
}

// Step 6 timer: every packet sent schedules a log message 500 ms later.
// No threads: receive_segment() wakes up when a message is due and prints it.
static const int LOG_TIMER_MS = 500;

struct TimerLog {
    std::chrono::steady_clock::time_point due;
    std::string text;
};

inline std::deque<TimerLog>& timer_logs() {
    static std::deque<TimerLog> q;  // sorted by due time: all use the same delay
    return q;
}

inline void schedule_timer_log(const char* role, uint32_t seq, uint8_t flags, size_t len) {
    TimerLog t;
    t.due = std::chrono::steady_clock::now() + std::chrono::milliseconds(LOG_TIMER_MS);
    t.text = std::string("[") + role + "] timer: " + std::to_string(LOG_TIMER_MS) +
             " ms since " + flags_to_string(flags) + " seq=" + std::to_string(seq) +
             " len=" + std::to_string(len);
    timer_logs().push_back(t);
}

inline void fire_due_timer_logs() {
    std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now();
    while (!timer_logs().empty() && timer_logs().front().due <= now) {
        std::cerr << timer_logs().front().text << "\n";
        timer_logs().pop_front();
    }
}

// Milliseconds until the next timer log is due (rounded up), or -1 if none.
inline int ms_until_next_timer_log() {
    if (timer_logs().empty()) return -1;
    std::chrono::steady_clock::duration left =
        timer_logs().front().due - std::chrono::steady_clock::now();
    if (left <= std::chrono::steady_clock::duration::zero()) return 0;
    return static_cast<int>(
        std::chrono::duration_cast<std::chrono::milliseconds>(left).count()) + 1;
}

// Before exiting: wait for and print any timer logs still pending.
inline void drain_timer_logs() {
    for (;;) {
        int ms = ms_until_next_timer_log();
        if (ms < 0) return;
        if (ms > 0) ::poll(NULL, 0, ms);
        fire_due_timer_logs();
    }
}

inline bool udp_send(int sock, const sockaddr_in& to, uint32_t seq, uint32_t ack,
                     uint8_t flags, const uint8_t* data, size_t len, const char* role) {
    schedule_timer_log(role, seq, flags, len);
    if (should_drop()) {
        std::cerr << "[" << role << "] drop " << flags_to_string(flags)
                  << " seq=" << seq << " ack=" << ack << " len=" << len << "\n";
        return true;
    }
    log_send(role, seq, ack, flags, len);
    std::vector<uint8_t> pkt = pack_segment(seq, ack, flags, data, len);
    ssize_t n = sendto(sock, pkt.data(), pkt.size(), 0,
                       reinterpret_cast<const sockaddr*>(&to), sizeof(to));
    return n == static_cast<ssize_t>(pkt.size());
}

inline int wait_readable(int fd, int timeout_ms) {
    pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    for (;;) {
        int rc = ::poll(&pfd, 1, timeout_ms);
        if (rc < 0 && errno == EINTR) continue;
        return rc;
    }
}


// timeout_ms < 0 blocks. Returns false on timeout or a hard socket error.
// Malformed datagrams are skipped. Due Step 6 timer logs are printed while
// waiting, so the wait is split at each log's due time.
inline bool receive_segment(int sock, Segment& out, sockaddr_in& from, int timeout_ms) {
    const std::chrono::steady_clock::time_point start = std::chrono::steady_clock::now();
    for (;;) {
        fire_due_timer_logs();
        int remaining = -1;  // -1 = wait forever
        if (timeout_ms >= 0) {
            long long elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                                    std::chrono::steady_clock::now() - start).count();
            remaining = elapsed >= timeout_ms ? 0 : static_cast<int>(timeout_ms - elapsed);
        }
        int wait = remaining;
        int next_log = ms_until_next_timer_log();
        if (next_log >= 0 && (wait < 0 || next_log < wait)) wait = next_log;

        int rc = wait_readable(sock, wait);
        if (rc < 0) return false;
        if (rc == 0) {
            if (remaining == 0 || (remaining > 0 && wait == remaining)) {
                fire_due_timer_logs();
                return false;  // caller's timeout expired
            }
            continue;  // woke only to print a timer log
        }
        uint8_t buf[65536];
        socklen_t from_len = sizeof(from);
        ssize_t n = recvfrom(sock, buf, sizeof(buf), 0,
                             reinterpret_cast<sockaddr*>(&from), &from_len);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return false;
            return false;
        }
        if (!unpack_segment(buf, static_cast<size_t>(n), out)) continue;
        return true;
    }
}

inline bool same_peer(const sockaddr_in& a, const sockaddr_in& b) {
    return a.sin_addr.s_addr == b.sin_addr.s_addr && a.sin_port == b.sin_port;
}

inline int make_udp_socket() {
    int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        std::perror("socket");
        std::exit(1);
    }
    int bufsize = 1 << 20;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bufsize, sizeof(bufsize));
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bufsize, sizeof(bufsize));
    return fd;
}

#endif
