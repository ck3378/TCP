// TCP-lite sender: connection setup, Go-Back-N data transfer, connection close.
//
// Usage: ./sender <destination_ip> <filename>
//
// Sequence numbers are byte-oriented, as in TCP. SYN and FIN each consume
// one sequence number. The send window is 4 segments (MSS = 1024). A single
// timer runs on the oldest unacknowledged segment and is restarted whenever
// that lower edge moves. On expiry every outstanding segment is resent.
// Duplicate ACKs are ignored (no fast retransmit).

#include "tcp.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <deque>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace {

using clock_type = std::chrono::steady_clock;

struct Outstanding {
    uint32_t seq;
    size_t offset;
    size_t len;
};

void die_perror(const char* what) {
    std::perror(what);
    std::exit(1);
}

std::vector<uint8_t> read_file(const char* path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        std::cerr << "sender: cannot open " << path << "\n";
        std::exit(1);
    }
    in.seekg(0, std::ios::end);
    std::streamoff sz = in.tellg();
    if (sz < 0) {
        std::cerr << "sender: cannot read " << path << "\n";
        std::exit(1);
    }
    in.seekg(0, std::ios::beg);
    std::vector<uint8_t> data(static_cast<size_t>(sz));
    if (sz > 0) {
        in.read(reinterpret_cast<char*>(data.data()), sz);
        if (!in) {
            std::cerr << "sender: short read of " << path << "\n";
            std::exit(1);
        }
    }
    return data;
}

sockaddr_in resolve_dest(const char* ip) {
    sockaddr_in dest;
    std::memset(&dest, 0, sizeof(dest));
    dest.sin_family = AF_INET;
    dest.sin_port = htons(static_cast<uint16_t>(RECEIVER_PORT));
    if (inet_pton(AF_INET, ip, &dest.sin_addr) != 1) {
        std::cerr << "sender: invalid IPv4 address " << ip << "\n";
        std::exit(1);
    }
    return dest;
}

bool send_or_die(int sock, const sockaddr_in& dest, uint32_t seq, uint32_t ack,
                 uint8_t flags, const uint8_t* data, size_t len) {
    if (!udp_send(sock, dest, seq, ack, flags, data, len, "sender")) {
        die_perror("sendto");
    }
    return true;
}

// Block until deadline. false means the deadline passed with no datagram.
bool recv_until(int sock, Segment& seg, clock_type::time_point deadline) {
    for (;;) {
        clock_type::time_point now = clock_type::now();
        if (now >= deadline) return false;
        std::chrono::milliseconds left =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
        int timeout = static_cast<int>(left.count());
        if (timeout < 1) timeout = 1;
        sockaddr_in from;
        std::memset(&from, 0, sizeof(from));
        if (!receive_segment(sock, seg, from, timeout)) {
            if (clock_type::now() >= deadline) return false;
            // Spurious wake or a malformed datagram that was skipped after the
            // socket was already drained. Wait out the rest of the timer.
            continue;
        }
        return true;
    }
}

uint32_t handshake(int sock, const sockaddr_in& dest) {
    const uint32_t syn_seq = SEND_ISN;
    for (;;) {
        send_or_die(sock, dest, syn_seq, 0, FLAG_SYN, NULL, 0);
        clock_type::time_point deadline =
            clock_type::now() + std::chrono::milliseconds(TIMEOUT_MS);
        for (;;) {
            Segment seg;
            if (!recv_until(sock, seg, deadline)) {
                std::cerr << "[sender] timeout waiting for SYN-ACK, retransmit SYN\n";
                break;
            }
            if ((seg.flags & FLAG_SYN) && (seg.flags & FLAG_ACK) && seg.ack == syn_seq + 1) {
                std::cerr << "[sender] got SYN-ACK seq=" << seg.seq << " ack=" << seg.ack << "\n";
                uint32_t recv_isn = seg.seq;
                // Third handshake step. Data segments also carry this ack.
                send_or_die(sock, dest, syn_seq + 1, recv_isn + 1, FLAG_ACK, NULL, 0);
                return recv_isn;
            }
        }
    }
}

void retransmit_window(int sock, const sockaddr_in& dest,
                       const std::deque<Outstanding>& window,
                       const std::vector<uint8_t>& data, uint32_t ack_num) {
    std::cerr << "[sender] timeout, retransmit " << window.size()
              << " segment(s) from seq=" << window.front().seq << "\n";
    for (size_t i = 0; i < window.size(); ++i) {
        const Outstanding& seg = window[i];
        send_or_die(sock, dest, seg.seq, ack_num, FLAG_ACK,
                    data.data() + seg.offset, seg.len);
    }
}

void transfer(int sock, const sockaddr_in& dest, const std::vector<uint8_t>& data,
              uint32_t recv_isn) {
    const uint32_t ack_num = recv_isn + 1;
    const uint32_t data_seq0 = SEND_ISN + 1;
    size_t next_off = 0;
    std::deque<Outstanding> window;
    bool have_timer = false;
    clock_type::time_point deadline = clock_type::now();

    while (next_off < data.size() || !window.empty()) {
        while (window.size() < static_cast<size_t>(WINDOW_SEGMENTS) && next_off < data.size()) {
            size_t len = std::min(static_cast<size_t>(MSS), data.size() - next_off);
            uint32_t seq = data_seq0 + static_cast<uint32_t>(next_off);
            send_or_die(sock, dest, seq, ack_num, FLAG_ACK, data.data() + next_off, len);
            Outstanding item;
            item.seq = seq;
            item.offset = next_off;
            item.len = len;
            window.push_back(item);
            next_off += len;
            // Timer tracks only the oldest unacked segment. Later sends in
            // the same window must not push the deadline out.
            if (!have_timer) {
                have_timer = true;
                deadline = clock_type::now() + std::chrono::milliseconds(TIMEOUT_MS);
            }
        }

        if (window.empty()) break;

        Segment seg;
        if (!recv_until(sock, seg, deadline)) {
            retransmit_window(sock, dest, window, data, ack_num);
            deadline = clock_type::now() + std::chrono::milliseconds(TIMEOUT_MS);
            have_timer = true;
            continue;
        }

        if ((seg.flags & FLAG_ACK) == 0) continue;

     
        uint32_t base = window.front().seq;
        if (seg.ack <= base) continue;

        while (!window.empty() &&
               window.front().seq + static_cast<uint32_t>(window.front().len) <= seg.ack) {
            window.pop_front();
        }
        if (window.empty()) {
            have_timer = false;
        } else {
            have_timer = true;
            deadline = clock_type::now() + std::chrono::milliseconds(TIMEOUT_MS);
        }
        std::cerr << "[sender] ack=" << seg.ack
                  << " window=" << window.size() << "\n";
    }
}

void close_connection(int sock, const sockaddr_in& dest, size_t nbytes, uint32_t recv_isn) {
    const uint32_t fin_seq = SEND_ISN + 1 + static_cast<uint32_t>(nbytes);
    const uint32_t ack_num = recv_isn + 1;
    bool fin_acked = false;
    bool peer_fin_acked = false;

    send_or_die(sock, dest, fin_seq, ack_num, FLAG_FIN | FLAG_ACK, NULL, 0);
    clock_type::time_point deadline =
        clock_type::now() + std::chrono::milliseconds(TIMEOUT_MS);

    // Every data byte is already acked, so the receiver has the whole file.
    // If it has exited and nothing answers our FIN, stop after this many
    // consecutive silent timeouts (longer than the receiver's own give-up).
    const int MAX_FIN_RETRIES = 12;
    int silent_timeouts = 0;

    while (!fin_acked || !peer_fin_acked) {
        Segment seg;
        if (!recv_until(sock, seg, deadline)) {
            if (++silent_timeouts >= MAX_FIN_RETRIES) {
                std::cerr << "[sender] no reply to FIN after " << MAX_FIN_RETRIES
                          << " tries, assuming receiver closed\n";
                return;
            }
            std::cerr << "[sender] timeout waiting for FIN handshake, retransmit FIN\n";
            send_or_die(sock, dest, fin_seq, ack_num, FLAG_FIN | FLAG_ACK, NULL, 0);
            deadline = clock_type::now() + std::chrono::milliseconds(TIMEOUT_MS);
            continue;
        }
        silent_timeouts = 0;
        if ((seg.flags & FLAG_ACK) && seg.ack >= fin_seq + 1) {
            fin_acked = true;
            std::cerr << "[sender] FIN acked (ack=" << seg.ack << ")\n";
        }
        if (seg.flags & FLAG_FIN) {
            uint32_t peer_ack = seg.seq + 1;
            // Pure ACK: sequence is the first unused byte after our FIN.
            send_or_die(sock, dest, fin_seq + 1, peer_ack, FLAG_ACK, NULL, 0);
            peer_fin_acked = true;
            std::cerr << "[sender] acked peer FIN seq=" << seg.seq << "\n";
        }
    }

 
    clock_type::time_point quiet_until =
        clock_type::now() + std::chrono::milliseconds(4 * TIMEOUT_MS);
    while (clock_type::now() < quiet_until) {
        Segment seg;
        if (!recv_until(sock, seg, quiet_until)) break;
        if (seg.flags & FLAG_FIN) {
            send_or_die(sock, dest, fin_seq + 1, seg.seq + 1, FLAG_ACK, NULL, 0);
            quiet_until = clock_type::now() + std::chrono::milliseconds(4 * TIMEOUT_MS);
        }
    }
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 3) {
        std::cerr << "usage: ./sender <destination_ip> <filename>\n";
        return 1;
    }

    std::vector<uint8_t> data = read_file(argv[2]);
    int sock = make_udp_socket();
    sockaddr_in dest = resolve_dest(argv[1]);

    std::cerr << "[sender] file " << argv[2] << " (" << data.size()
              << " bytes) -> " << argv[1] << ":" << RECEIVER_PORT << "\n";

    uint32_t recv_isn = handshake(sock, dest);
    transfer(sock, dest, data, recv_isn);
    std::cerr << "[sender] all data acked, closing\n";
    close_connection(sock, dest, data.size(), recv_isn);
    std::cerr << "[sender] connection closed\n";

    drain_timer_logs();
    ::close(sock);
    return 0;
}
