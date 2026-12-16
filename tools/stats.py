#!/usr/bin/env python3
"""Prints Burrow's per-syscall statistics: the file given with -s.

    tools/stats.py FILE [N]             # the N syscalls taking the most time (20)
    tools/stats.py A B [N]              # the same for B minus A: two snapshots of one file
    tools/stats.py FILE [A] --paths [N] # the N guest paths (20) most sampled, by time and by count

"total" is the whole handler, stack switching included; "emulated" the
emulation alone, real syscalls included. The kernel's signal delivery and
return are in neither (about 0.4 us a trap on a Cortex-A715).

--paths: every 16th trap of the syscalls taking a path is sampled into a ring
(1024 entries: the oldest go first). Times are of the emulation, "slow" is the
share that took the slow walk. Paths are grouped as they are, then with digits
collapsed to N. With two files (A then B), only the samples taken between them.
"""
import os
import re
import struct
import sys

SYSCALLS = 512
MAGIC = 0x31737473776F7262
STEPS = {500: "(path probe)", 501: "(path walk)", 502: "(path direct open)", 503: "(path cache)",
         504: "(leaf shortcut)", 505: "(shm growth scan)", 506: "(shm space scan)"}
SHM_PEAK = 507
COUNTERS = 16 + 3 * 8 * SYSCALLS
RING, SAMPLE = 1024, 128  # entries; bytes each: seq, nr, walk, ticks, path[104]


def names():
    header = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../src/burrow.h")
    found = {int(n): name for name, n in re.findall(r"NR_(\w+) = (\d+)", open(header).read())}
    found.update({61: "getdents64", 46: "ftruncate", 98: "futex"})
    found.update(STEPS)
    return found


def load(name):
    data = open(name, "rb").read()
    if len(data) < COUNTERS or struct.unpack_from("<Q", data)[0] != MAGIC:
        sys.exit("no statistics in " + name)
    frequency = struct.unpack_from("<Q", data, 8)[0]
    count, total, emulated = (list(struct.unpack_from("<%dQ" % SYSCALLS, data, 16 + i * 8 * SYSCALLS)) for i in range(3))
    head, ring = 0, []  # an old file has no ring
    if len(data) >= COUNTERS + 8 + RING * SAMPLE:
        head = struct.unpack_from("<Q", data, COUNTERS)[0]
        for slot in range(RING):
            seq, nr, walk, ticks, path = struct.unpack_from("<QIIQ104s", data, COUNTERS + 8 + slot * SAMPLE)
            if seq and (seq - 1) % RING == slot:  # whole: not being written, not of another lap
                ring.append((seq - 1, nr, walk, ticks, path.split(b"\0")[0].decode("utf-8", "replace")))
    return frequency, count, total, emulated, head, ring


args = sys.argv[1:]
paths = None
if "--paths" in args:
    i = args.index("--paths")
    paths = 20
    if i + 1 < len(args) and args[i + 1].isdigit():
        paths = int(args[i + 1])
        del args[i + 1]
    del args[i]
numbers = [int(a) for a in args if a.isdigit()]
files = [a for a in args if not a.isdigit()]
if not 1 <= len(files) <= 2:
    sys.exit(__doc__)
top = numbers[0] if numbers else 20
frequency, count, total, emulated, head, ring = load(files[-1])
if len(files) == 2:
    _, count0, total0, emulated0, head0, _ = load(files[0])
    count, total, emulated = ([b - a for a, b in zip(x, y)] for x, y in ((count0, count), (total0, total), (emulated0, emulated)))
    ring = [e for e in ring if e[0] >= head0]
    if head - head0 > RING:
        print("note: %d samples between the snapshots, the ring kept the last %d" % (head - head0, RING))
us = 1e6 / frequency
label = names()

if paths is not None:
    if not ring:
        sys.exit("no path samples")
    print("%d samples (every 16th trap), %.1f ms in the emulation" % (len(ring), sum(e[3] for e in ring) * us / 1000))
    for title, key in (("exact", lambda p: p), ("digits collapsed", lambda p: re.sub(r"\d+", "N", p))):
        groups = {}
        for _, nr, walk, ticks, path in ring:
            g = groups.setdefault((label.get(nr, str(nr)), key(path)), [0, 0, 0])
            g[0] += 1
            g[1] += ticks
            g[2] += walk
        for order, pick in (("time", lambda kv: -kv[1][1]), ("count", lambda kv: -kv[1][0])):
            print("\n%s, by %s" % (title, order))
            print("%-12s %7s %9s %7s %7s  %s" % ("syscall", "samples", "ms", "us each", "slow %", "path"))
            for (name, path), (n, ticks, slow) in sorted(groups.items(), key=pick)[:paths]:
                print("%-12s %7d %9.2f %7.1f %7.0f  %s" % (name, n, ticks * us / 1000, ticks * us / n, 100.0 * slow / n, path))
    sys.exit()

traps = sum(count[:500])  # past 500: Burrow's own steps, inside the traps
print("%d traps, %.1f ms in the handler (%.1f ms emulating)" %
      (traps, sum(total[:500]) * us / 1000, sum(emulated[:500]) * us / 1000))
if len(files) == 1 and total[SHM_PEAK]:
    print("shm scan peaks: entries=%d time=%.2f us" % (emulated[SHM_PEAK], total[SHM_PEAK] * us))
print("%-18s %10s %10s %9s %9s" % ("syscall", "traps", "total ms", "us/trap", "emul us"))
for i in sorted((i for i in range(SYSCALLS) if count[i]), key=lambda i: -total[i])[:top]:
    print("%-18s %10d %10.1f %9.2f %9.2f" % (label.get(i, str(i)), count[i], total[i] * us / 1000,
                                             total[i] * us / count[i], emulated[i] * us / count[i]))
