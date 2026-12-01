/* SPDX-License-Identifier: GPL-3.0-only */
/* Host-only bridge: supplied module states, not authenticated PS3 evidence. */
#include <stddef.h>
#include "guardian.h"
#if CS3_FIRMWARE_WRITE_ALLOWED || CS3_FIRMWARE_INSTALL_ALLOWED
#error Firmware operations must remain disabled
#endif
#define CS3_MODULE_COUNT 14u
cs3_state cs3_bridge(const cs3_state *states, size_t count, cs3_result independent)
{
    size_t i;
    cs3_state result = CS3_LAB_PASS;
    if (!states || count != CS3_MODULE_COUNT || independent != CS3_PASS)
        return CS3_LOCKED;
    for (i=0; i<count; ++i) {
        if (states[i] == CS3_LOCKED || states[i] < CS3_LOCKED || states[i] > CS3_ERP_REQUIRED)
            return CS3_LOCKED;
        if (states[i] > result) result = states[i];
    }
    return result;
}
#ifdef CS3_GUARDIAN_BRIDGE_SELFTEST
#include <assert.h>
int main(void) {
    cs3_state s[CS3_MODULE_COUNT];
    size_t i;
    for(i=0;i<CS3_MODULE_COUNT;++i) s[i]=CS3_LAB_PASS;
    assert(cs3_bridge(s,14,CS3_PASS)==CS3_LAB_PASS);
    assert(cs3_bridge(NULL,14,CS3_PASS)==CS3_LOCKED);
    assert(cs3_bridge(s,13,CS3_PASS)==CS3_LOCKED);
    assert(cs3_bridge(s,14,CS3_UNKNOWN)==CS3_LOCKED);
    for(i=0;i<CS3_MODULE_COUNT;++i){
        s[i]=CS3_SAFE_MODE; assert(cs3_bridge(s,14,CS3_PASS)==CS3_SAFE_MODE);
        s[i]=CS3_ERP_REQUIRED; assert(cs3_bridge(s,14,CS3_PASS)==CS3_ERP_REQUIRED);
        s[i]=CS3_LOCKED; assert(cs3_bridge(s,14,CS3_PASS)==CS3_LOCKED);
        s[i]=CS3_LAB_PASS;
    }
    return 0;
}
#endif

/* Actual foundation evaluator, with explicitly synthetic CVP evidence. */
#ifdef CS3_INTEGRATED_LAB
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(void) {
    cs3_audit a = {{{0}}}, b = {{{0}}};
    cs3_state states[14];
    unsigned e,s,i;
    for(e=0;e<CS3_EDGES;++e) for(s=0;s<cs3_required(e);++s)
        a.result[e][s]=b.result[e][s]=CS3_PASS;
    for(i=0;i<14u;++i) states[i]=CS3_LAB_PASS;
    states[0]=cs3_evaluate(&a,&b,CS3_PASS);
    if(cs3_bridge(states,14,CS3_PASS)!=CS3_LAB_PASS) return 1;
    for(e=0;e<CS3_EDGES;++e) for(s=0;s<cs3_required(e);++s) {
        b.result[e][s]=CS3_UNKNOWN;
        states[0]=cs3_evaluate(&a,&b,CS3_PASS);
        if(cs3_bridge(states,14,CS3_PASS)==CS3_LAB_PASS) return 2;
        b.result[e][s]=CS3_PASS;
    }
    if(cs3_firmware_write_allowed()) return 3;
    puts("PASS: foundation-to-bridge synthetic CVP fault propagation (155 slots)");
    return 0;
}
#endif
