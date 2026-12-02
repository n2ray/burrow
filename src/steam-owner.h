#pragma once
#include "burrow.h"

struct steam_tcp_endpoint {
    uint32_t local_addr, remote_addr, uid;
    uint16_t local_port, remote_port;
    uint64_t inode;
};

int steam_verified_pair(struct steam_tcp_endpoint endpoints[2]);
