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
