# TCP-lite

A minimal TCP built on top of UDP, written in C++ . A sender transfers a file to a receiver across a mininet network with emulated delay and packet loss. Lost packets are recovered with Go-Back-N: only timeouts trigger retransmission.

## Files

| File | Purpose |
|---|---|
| `Makefile` | Builds `sender` and `receiver` |
| `tcp.h` | Shared constants, header packing, UDP helpers, and the Step 6 log timer |
| `sender.cpp` | Connection setup, Go-Back-N data transfer, connection close |
| `receiver.cpp` | Listens on port 8080, ACKs every packet, writes the file when the FIN arrives |
| `test_mininet.py` | Automated edge-case test on mininet (not part of the submission) |

## Build and run

```bash
make
./receiver <output_file>                 # on the receiving host, listens on UDP port 8080
./sender <receiver_ip> <input_file>      # on the sending host
```

Start the receiver first. Both programs log to stderr. When the transfer finishes, the receiver writes the file and both programs exit by themselves.

## Design

**Header.** This is the RFC 793 TCP header without the first 32 bits (source and destination ports, which UDP already carries). That leaves 16 bytes: sequence number, acknowledgment number, data offset (4 words), and flags, followed by window, checksum and urgent pointer, which are always zero. Fields are in network byte order.

**Parameters.** MSS is 1024 bytes, the window is fixed at 4 segments, the retransmission timeout is fixed at 1500 ms, and the receiver uses port 8080.

**Connection setup.** SYN, then SYN/ACK, then ACK. Both sides use the initial sequence number 0. If no SYN/ACK arrives within the timeout, the sender resends its SYN.

**Data transfer (Go-Back-N).**
- Sequence numbers count bytes, as in TCP. SYN and FIN each take up one sequence number.
- The sender keeps up to 4 unacknowledged segments in flight.
- The receiver accepts only the next in-order byte and discards anything else. It ACKs every data packet with a cumulative ACK, meaning the next byte it expects.
- The sender ignores duplicate ACKs (no fast retransmit). A new ACK advances the window's lower edge and lets more segments be sent.
- One timer runs on the oldest unacknowledged segment. It is cancelled and restarted whenever the lower edge moves. When it expires, every outstanding segment is resent.

**Connection close.**
1. Once all data is acknowledged, the sender sends a FIN.
2. The receiver writes the file, then replies with a combined FIN and ACK.
3. The sender acknowledges the receiver's FIN and stays up a little longer in case that ACK is lost.
4. Both sides resend their FIN on timeout. Each gives up after repeated silence (receiver after about 12 s, sender after about 18 s), so neither program can hang if the other has already exited.

**Step 6 timer.** Every packet sent schedules a log message 500 ms later, for example `[sender] timer: 500 ms since ACK seq=1025 len=1024`. This uses no threads: the socket wait also wakes up when a log message is due.

## Testing

### Local (no mininet)

Set `TCPLITE_LOSS` to a percentage to make both programs randomly drop that share of their outgoing packets. If it is unset, nothing is dropped.

```bash
make
head -c 50000 /dev/urandom > in.bin
TCPLITE_LOSS=20 ./receiver out.bin 2> recv.log &
TCPLITE_LOSS=20 ./sender 127.0.0.1 in.bin
cmp in.bin out.bin && echo SAME
```

### Mininet

```bash
sudo mn --arp --link tc,delay='800ms',loss=15,max_queue_size=3
mininet> h1 ./receiver out.bin 2> recv.log &
mininet> h2 ./sender 10.0.0.1 in.bin
mininet> h1 cmp in.bin out.bin && echo SAME
```

`--arp` pre-fills the hosts' ARP tables. Without it, the 3.4 s round trip on this link is longer than Linux waits for an ARP reply, so the hosts can't find each other and `ping` reports "Destination Host Unreachable".

To run every edge case automatically (empty file, 1 B, 1024 B, 1025 B, 4 KB, 10 KB binary, text):

```bash
make
sudo python3 test_mininet.py
```

### Results

Tested locally at 0%, 20%, 30% and 50% loss with files of 0 B, 1 B, 1024 B, 1025 B, 4 KB, 30 KB, 60 KB, 100 KB and 678 KB. Every received file was byte-identical to the original, and both programs exited cleanly. A 5 KB transfer on mininet with 800 ms delay and 15% loss also arrived identical.

## Not implemented (as the assignment allows)

Checksums, RST/URG/PSH flags, options, the urgent pointer, two-way data transfer, out-of-order buffering, fast retransmit, sequence number wrap-around, adaptive timeouts, flow control and congestion control.
