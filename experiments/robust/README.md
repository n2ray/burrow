# Guest robust mutex experiment

Run inside a glibc guest from a private directory. This experiment interposes public pthread calls for dynamically linked clients that explicitly initialize a normal robust mutex. It does not implement the kernel robust-list ABI. Load it only in disposable tests. The ordinary Burrow build does not include it.

```sh
gcc -Wall -Wextra -Werror -shared -fPIC mutex.c -o libmutex.so -ldl -pthread
gcc -O2 -Wall -Wextra -Werror owner-death.c -o owner-death -pthread
mkdir -m 700 locks
./owner-death thread 0 1
./owner-death kill 0 1
export BURROW_ROBUST_DIR="$PWD/locks" LD_PRELOAD="$PWD/libmutex.so"
for owner in thread kill; do
    for early in 0 1; do
        for repair in 0 1; do
            ./owner-death "$owner" "$early" "$repair" || exit 1
        done
    done
done
```

On the Xiaomi guest the two baseline cases timed out. The same executable with the library loaded passed all eight combinations ten times each. An early waiter confirms contention with trylock before the owner exits. The scheduling of its subsequent timedlock is unspecified. On the repair path a different thread reacquires the lock and verifies the repaired payload. The other path checks ENOTRECOVERABLE.

The lock backing files must live on a local filesystem in a directory private to the experiment and shared among its participants. Each held mutex consumes a descriptor. Holding a lock across fork, asynchronous cancellation, aliases at different addresses in one thread, process-shared condition variables, non-default mutex types, and guest libc internal calls are outside this experiment. Keep this library out of the global preload configuration.

The native Steam ARM64 public-beta client exited with status 139 on this device even with the library in its launch environment. Its log still reported that the futex robust list was uninitialized. The experiment is not a Steam runtime fix.

## Direct Linux ABI control

Build raw-owner.c with gcc -static -pthread -O2. Run the same binary with the argument thread and then kill. The owner publishes one lock from the test's shared mapping in a per-thread list. After confirmed owner death the survivor checks the futex owner-died bit, takes ownership, repairs a payload, releases and reacquires. This test checks state after death. Add the argument queued to either case to first put a waiter to sleep. The test requeues one sleeping waiter onto the shared lock before it lets the owner die. A positive requeue count confirms actual kernel queue membership. The awakened thread must repair the payload and release the lock; main then verifies reuse.

On the Xiaomi, both registration and self-query returned ENOSYS in the ordinary Burrow guest in both cases. The same ELF in the ADB shell registered and queried successfully and observed owner death and reuse in both cases. A raw futex exposes FUTEX_OWNER_DIED; EOWNERDEAD is the higher-level pthread return value.

Static inspection of the tested ARM64 steamclient.so shows a self-query via syscall followed by checks for a non-null head and the expected list-head size. The installed glibc also contains the corresponding registration syscall. No dynamic Steam trace was collected for this experiment. Burrow's supervisor reaps processes with wait4; at that point it cannot depend on the dead process's private thread list still being mapped. Remembering its address alone would not provide robust cleanup.

On Xiaomi, the four timing/owner combinations passed three times each in the ADB shell control. In Burrow both queued waiters timed out after two seconds and neither late arrival found OWNER_DIED. A waiter-only recovery scheme would also miss the late case, where the program inspects the shared word without any intervening futex call. These are test results for the existing backend, not a runtime fix.

## Exit-time observation on the Xiaomi

Build exit-snapshot.c with gcc -static -pthread -Wall -Wextra -Werror -O2 and run it as the ordinary guest user. Only the test child opts in to tracing. It publishes a fresh random cookie and pauses in one of three defined ABI states. The parent requests exit events only. After SIGKILL, it checks a single fixed private fixture at the exit stop, before final reap. Both pending-operation cases represent the boundary at which the owner still holds the lock and the target is outside the linked list. They are deterministic fixtures, not an asynchronous stress test of glibc.

The snapshot-only trial verified all 90 cookies and snapshots. In the recovery experiment the parent may update only one lock in a shared mapping allocated by the test before fork. No child-chosen address is a write destination. A positive futex requeue count establishes the queued waiter before SIGKILL. The waiter must wake and repair the payload. The late case starts recovery after reap. Both require a subsequent clean acquisition. All 180 combinations passed (30 per phase and timing) under untrusted_app with zero effective capabilities. This does not discover arbitrary guest mappings, observe every thread of a general process, or provide the set/get syscalls to an unchanged guest. Production Burrow and its lock path are unchanged.

## Backing identity and lifecycle cost on Xiaomi

Compile thread-cost.c, exit-backing.c and backing-wake.c with gcc -O2 -pthread -Wall -Wextra -Werror -static. Run them individually as xdesk. exit-backing returns 1 if the ordinary guest cannot reopen its own child's new shared mapping at the exit stop; the device returned EPERM. Reading an exit snapshot alone does not give the supervisor the corresponding futex queue.

backing-wake transfers a test-owned memfd at creation. An independent waiter maps it at a different address. Verified queue membership precedes SIGKILL. All 30 queued and 30 late cases repaired and reused the data. This is an opt-in fixture, not registration by an unmodified binary. It does not enable system-wide tracing or install a preload library.

thread-cost alternates the order of tracing and baseline conditions across eight batches, with 30 warmups and 300 measured pthread_create + pthread_join pairs per condition per batch. It forwards guest signals unchanged except synthetic tracing stops. Per-condition medians of batch averages (microseconds): baseline create 40.41, join 52.70, pair 94.77; lifecycle tracing create 284.58, join 283.76, pair 568.36. Pair batch averages ranged from 68 to 154 and 297 to 725 respectively. No lock traversal is included; join includes scheduling and waiting for the worker. This measures one device and workload, not Steam latency.

The unchanged raw-queued executable still reported ENOSYS from both interfaces in all four cases; both queued waits timed out. No Steam launch was attempted. A shared-backing representation/spatial lookup for actual guest mappings and full per-thread registration/cleanup remain unimplemented.

Compile backing-wake.c together with held-mapping.c. The fixture retains a sealed memfd and tests local owner-death marking with object/generation matching, bounds/alignment checks and an atomic owner comparison. The caller serializes retire/unmap with recovery; the function does not itself register guest mappings or observe their lifetime. Old generation, incorrect object, wrong owner and invalid addresses must leave the original word unchanged. This component currently runs in the experiment only.
