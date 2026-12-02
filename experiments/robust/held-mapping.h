/* Supervisor-side only. Call with the mapping table locked against retire,
 * remap and replacement; each live view has its own pinned fd and local alias.
 * Guest virtual addresses are never used as local pointers. */
#ifndef BURROW_HELD_MAPPING_H
#define BURROW_HELD_MAPPING_H
#include <stddef.h>
#include <stdint.h>

struct held_mapping {
    uint64_t object;
    uint64_t generation;
    uintptr_t guest_start;
    size_t size;
    void *alias;
};

struct mapped_lock {
    uint64_t object;
    uint64_t generation;
    uintptr_t address;
};

enum recovery_action { RECOVERY_SKIP, RECOVERY_MARKED, RECOVERY_WAKE };
enum recovery_action mark_held_owner(const struct held_mapping *live,
                                     const struct mapped_lock *lock,
                                     uint32_t tid, uint32_t **wake_word);
#endif
