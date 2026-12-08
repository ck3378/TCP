#!/usr/bin/env python3
"""Run TCP-lite edge cases on mininet. NOT part of the submission.

Usage (inside the mininet VM, in the folder with the code):
    make
    sudo python3 test_mininet.py

Topology matches: sudo mn --arp --link tc,delay='800ms',loss=15,max_queue_size=3
h1 (10.0.0.1) runs the receiver, h2 runs the sender.
"""
import os
import time

from mininet.link import TCLink
from mininet.log import setLogLevel
from mininet.net import Mininet
from mininet.topo import SingleSwitchTopo

DIR = os.path.abspath(os.path.dirname(__file__))
T = os.path.join(DIR, "mn_test")

CASES = [
    ("empty", "true > {f}"),
    ("one_byte", "head -c 1 /dev/urandom > {f}"),
    ("exact_1024", "head -c 1024 /dev/urandom > {f}"),
    ("1025", "head -c 1025 /dev/urandom > {f}"),
    ("exact_4096", "head -c 4096 /dev/urandom > {f}"),
    ("random_10k", "head -c 10001 /dev/urandom > {f}"),
    ("text", "head -c 20000 /etc/services > {f}"),
]


def main():
    os.makedirs(T, exist_ok=True)
    topo = SingleSwitchTopo(k=2, lopts=dict(delay="800ms", loss=15, max_queue_size=3))
    net = Mininet(topo=topo, link=TCLink, autoStaticArp=True)
    net.start()
    h1, h2 = net.get("h1", "h2")
    results = []
    try:
        for name, make_cmd in CASES:
            src = os.path.join(T, name + ".in")
            dst = os.path.join(T, name + ".out")
            os.system(make_cmd.format(f=src))
            if os.path.exists(dst):
                os.remove(dst)
            print("=== %s (%d bytes) ..." % (name, os.path.getsize(src)), flush=True)
            start = time.time()
            pid = h1.cmd("%s/receiver %s 2> %s/%s.recv.log & echo $!"
                         % (DIR, dst, T, name)).strip().split()[-1]
            time.sleep(0.5)
            h2.cmd("timeout 900 %s/sender 10.0.0.1 %s 2> %s/%s.send.log; echo $? > %s/%s.rc"
                   % (DIR, src, T, name, T, name))
            send_rc = open(os.path.join(T, name + ".rc")).read().strip()
            # Receiver should exit by itself shortly after the sender.
            recv_exited = False
            for _ in range(60):
                if h1.cmd("kill -0 %s 2>/dev/null && echo up" % pid).strip() != "up":
                    recv_exited = True
                    break
                time.sleep(0.5)
            if not recv_exited:
                h1.cmd("kill %s" % pid)
            same = os.path.exists(dst) and open(src, "rb").read() == open(dst, "rb").read()
            ok = same and send_rc == "0" and recv_exited
            line = "%-11s %-4s file=%-9s sender_exit=%s receiver_exited=%s (%.0fs)" % (
                name, "PASS" if ok else "FAIL", "SAME" if same else "DIFFERENT",
                send_rc, recv_exited, time.time() - start)
            print(line, flush=True)
            results.append(line)
    finally:
        net.stop()
    print("\n===== SUMMARY =====")
    for line in results:
        print(line)
    print("ALL PASS" if all(" PASS " in l for l in results) else "SOME FAILED - logs in mn_test/")


if __name__ == "__main__":
    setLogLevel("warning")
    main()
