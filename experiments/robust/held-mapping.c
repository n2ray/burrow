#include "held-mapping.h"

enum recovery_action mark_held_owner(const struct held_mapping *live,
                                     const struct mapped_lock *lock,
                                     uint32_t tid, uint32_t **wake_word) {
    const uint32_t tid_mask=0x3fffffffU, died=0x40000000U, waiters=0x80000000U;
    *wake_word=NULL;
    if (!tid || tid>tid_mask || !live->alias || !live->object || !live->generation ||
        live->object!=lock->object || live->generation!=lock->generation ||
        live->size<sizeof(uint32_t) || lock->address<live->guest_start)
        return RECOVERY_SKIP;
    uintptr_t offset=lock->address-live->guest_start;
    if (offset>live->size-sizeof(uint32_t) || (lock->address % _Alignof(uint32_t)) ||
        (offset % _Alignof(uint32_t)))
        return RECOVERY_SKIP;
    uint32_t *word=(uint32_t *)((char *)live->alias+offset);
    uint32_t before=__atomic_load_n(word,__ATOMIC_ACQUIRE);
    while ((before & tid_mask)==tid && !(before & died)) {
        uint32_t after=(before & waiters)|died;
        if (__atomic_compare_exchange_n(word,&before,after,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE)) {
            if (!(after & waiters)) return RECOVERY_MARKED;
            *wake_word=word;
            return RECOVERY_WAKE;
        }
    }
    return RECOVERY_SKIP;
}
