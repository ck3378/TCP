// TCP-lite receiver: handshake, in-order data, cumulative ACKs, FIN close.
//
// Usage: ./receiver <filename>
//
// Listens on UDP port 8080. Only the next expected byte sequence is accepted;
// anything else is discarded and a duplicate cumulative ACK is sent. The file
// is written once an in-order FIN arrives (every preceding byte is present).

#include "tcp.h"

#include <chrono>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace {

using clock_type = std::chrono::steady_clock;

void die_perror(const char* what) {
    std::perror(what);
    std::exit(1);
}

bool recv_until(int sock, Segment& seg, sockaddr_in& from, clock_type::time_point deadline) {
    for (;;) {
        clock_type::time_point now = clock_type::now();
        if (now >= deadline) return false;
        std::chrono::milliseconds left =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
        int timeout = static_cast<int>(left.count());
        if (timeout < 1) timeout = 1;
        if (!receive_segment(sock, seg, from, timeout)) {
            if (clock_type::now() >= deadline) return false;
            continue;
        }
        return true;
    }
}

void send_or_die(int sock, const sockaddr_in& to, uint32_t seq, uint32_t ack, uint8_t flags) {
    if (!udp_send(sock, to, seq, ack, flags, NULL, 0, "receiver")) {
        die_perror("sendto");
    }
}

void log_recv(const Segment& seg) {
    std::cerr << "[receiver] recv " << flags_to_string(seg.flags)
              << " seq=" << seg.seq << " ack=" << seg.ack
              << " len=" << seg.payload.size() << "\n";
}

bool write_file(const char* path, const std::vector<uint8_t>& data) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
        std::cerr << "receiver: cannot write " << path << "\n";
        return false;
    }
    if (!data.empty()) {
        out.write(reinterpret_cast<const char*>(data.data()),
                  static_cast<std::streamsize>(data.size()));
    }
    out.flush();
    if (!out) {
        std::cerr << "receiver: failed while writing " << path << "\n";
        return false;
    }
    return true;
}

int bind_receiver() {
    int sock = make_udp_socket();
    int yes = 1;
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    sockaddr_in addr;
    std::memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(static_cast<uint16_t>(RECEIVER_PORT));
    if (bind(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        die_perror("bind");
    }
    return sock;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "usage: ./receiver <filename>\n";
        return 1;
    }
    const char* out_path = argv[1];

    int sock = bind_receiver();
    std::cerr << "[receiver] listening on UDP port " << RECEIVER_PORT << "\n";

    sockaddr_in peer;
    std::memset(&peer, 0, sizeof(peer));
    bool have_peer = false;
    bool started = false;  // true after the first in-order data byte or FIN
    uint32_t expected = 0;
    std::vector<uint8_t> file;
    bool fin_accepted = false;

    // Our SYN consumes RECV_ISN. We send no data, so our FIN uses the next number.
    const uint32_t my_fin_seq = RECV_ISN + 1;

    while (!fin_accepted) {
        Segment seg;
        sockaddr_in from;
        std::memset(&from, 0, sizeof(from));
        if (!receive_segment(sock, seg, from, -1)) {
            die_perror("recvfrom");
        }
        log_recv(seg);

        if ((seg.flags & FLAG_SYN) && !(seg.flags & FLAG_ACK)) {
            if (!started) {
                peer = from;
                have_peer = true;
                expected = seg.seq + 1;
                send_or_die(sock, peer, RECV_ISN, expected, FLAG_SYN | FLAG_ACK);
            }
            continue;
        }

        if (!have_peer || !same_peer(from, peer)) continue;

        // Third handshake message: ACK of our SYN, no payload.
        if (seg.payload.empty() && (seg.flags & FLAG_ACK) &&
            !(seg.flags & FLAG_FIN) && !(seg.flags & FLAG_SYN)) {
            continue;
        }

        if (!seg.payload.empty()) {
            if (seg.seq == expected) {
                file.insert(file.end(), seg.payload.begin(), seg.payload.end());
                expected += static_cast<uint32_t>(seg.payload.size());
                started = true;
            }
            // ACK every data segment, in order or not. ack is the next byte we want.
            send_or_die(sock, peer, my_fin_seq, expected, FLAG_ACK);
        }

        if (seg.flags & FLAG_FIN) {
            // FIN is its own segment (empty payload) and must be the next byte.
            if (seg.payload.empty() && seg.seq == expected) {
                expected += 1;
                fin_accepted = true;
                started = true;
            } else {
                send_or_die(sock, peer, my_fin_seq, expected, FLAG_ACK);
            }
        }
    }

    if (!write_file(out_path, file)) {
        ::close(sock);
        return 1;
    }
    std::cerr << "[receiver] wrote " << file.size() << " bytes to " << out_path << "\n";

    // ACK the sender's FIN and send our own FIN (piggybacked).
    send_or_die(sock, peer, my_fin_seq, expected, FLAG_FIN | FLAG_ACK);
    clock_type::time_point deadline =
        clock_type::now() + std::chrono::milliseconds(TIMEOUT_MS);

    // If the sender's final ACK is lost after the sender has already exited,
    // nothing will ever answer our FIN. The file is already saved, so give up
    // after this many consecutive timeouts with no word from the sender.
    const int MAX_FIN_RETRIES = 8;
    int silent_timeouts = 0;

    for (;;) {
        Segment seg;
        sockaddr_in from;
        std::memset(&from, 0, sizeof(from));
        if (!recv_until(sock, seg, from, deadline)) {
            if (++silent_timeouts >= MAX_FIN_RETRIES) {
                std::cerr << "[receiver] no reply to FIN after " << MAX_FIN_RETRIES
                          << " tries, assuming sender closed\n";
                break;
            }
            std::cerr << "[receiver] timeout waiting for ACK of FIN, retransmit FIN\n";
            send_or_die(sock, peer, my_fin_seq, expected, FLAG_FIN | FLAG_ACK);
            deadline = clock_type::now() + std::chrono::milliseconds(TIMEOUT_MS);
            continue;
        }
        if (!same_peer(from, peer)) continue;
        log_recv(seg);
        silent_timeouts = 0;

        // Sender retransmitted its FIN, or retransmitted data we already have.
        if ((seg.flags & FLAG_FIN) || !seg.payload.empty()) {
            send_or_die(sock, peer, my_fin_seq, expected, FLAG_FIN | FLAG_ACK);
        }

        // Sender's ACK of our FIN. Data ACKs from us use ack==expected on the
        // sender side; the packet we are matching here is incoming, and its
        // ack field acknowledges our sequence space. Our FIN occupies my_fin_seq.
        if ((seg.flags & FLAG_ACK) && seg.ack >= my_fin_seq + 1) {
            std::cerr << "[receiver] our FIN acked, closing\n";
            break;
        }
    }

    drain_timer_logs();
    ::close(sock);
    return 0;
}
