/* SPDX-License-Identifier: GPL-3.0-only */
/* Host laboratory only. Evidence is supplied, not authenticated here.
 * No native PS3 access, firmware writes, installation or live repair. */
#include "../guardian.h"
#include <stddef.h>
#include <stdint.h>
#if CS3_FIRMWARE_WRITE_ALLOWED != 0 || CS3_FIRMWARE_INSTALL_ALLOWED != 0
#error "Laboratory locks required"
#endif

#if CS3_SK_CHECKS != 100u
#error "SK requires 100 evidence slots"
#endif
typedef struct { unsigned id, category, result; uint64_t epoch, evidence_id; } sk_record;
typedef struct {
    unsigned kernel, critical, common, independent, assets, tools, isolated;
    unsigned native_write, confirmed_unrecoverable, repair_attempts;
    uint64_t epoch;
} sk_context;
/* PASS indicates a completed isolated diagnostic, not permission to unlock.
 * Ten categories of ten slots are a contract, not proof of distinct tests. */
cs3_state cs3_sk_evaluate(const sk_context *c, const sk_record *r, size_t n)
{
    size_t i,j;
    if (!c || !r || n != CS3_SK_CHECKS) return CS3_LOCKED;
    if (c->kernel != CS3_FAIL || c->critical != CS3_PASS || c->common != CS3_PASS ||
        c->independent != CS3_PASS || c->assets != CS3_PASS || c->tools != CS3_PASS ||
        c->isolated != 1u || c->native_write != 0u || !c->epoch ||
        c->confirmed_unrecoverable > 1u || c->repair_attempts > 3u) return CS3_LOCKED;
    for(i=0;i<n;++i) {
        if(r[i].id != (unsigned)i+1u || r[i].category != (unsigned)i/10u+1u ||
           r[i].result != CS3_PASS || r[i].epoch != c->epoch || !r[i].evidence_id)
            return CS3_SAFE_MODE;
        for(j=0;j<i;++j) if(r[i].evidence_id==r[j].evidence_id) return CS3_SAFE_MODE;
    }
    if(c->confirmed_unrecoverable==1u) return CS3_ERP_REQUIRED;
    if(c->repair_attempts>=3u) return CS3_SAFE_MODE;
    return CS3_LAB_PASS;
}

#ifdef CS3_SUB_KERNEL_SELFTEST
#include <stdio.h>
#include <stdlib.h>
static unsigned long checks;
#define CHECK(x) do { ++checks; if (!(x)) { fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#x); exit(1); } } while (0)

int main(void) {
    sk_context c={CS3_FAIL,CS3_PASS,CS3_PASS,CS3_PASS,CS3_PASS,CS3_PASS,1u,0u,0u,0u,71u};
    sk_record r[CS3_SK_CHECKS]; size_t i,j; unsigned k;
    for(i=0;i<CS3_SK_CHECKS;++i) r[i]=(sk_record){(unsigned)i+1u,(unsigned)i/10u+1u,CS3_PASS,71u,(uint64_t)i+1u};
    CHECK(cs3_sk_evaluate(&c,r,CS3_SK_CHECKS)==CS3_LAB_PASS);
    CHECK(cs3_sk_evaluate(NULL,r,CS3_SK_CHECKS)==CS3_LOCKED);
    CHECK(cs3_sk_evaluate(&c,NULL,CS3_SK_CHECKS)==CS3_LOCKED);
    for(i=0;i<CS3_SK_CHECKS;++i) {
        sk_record old=r[i];
        CHECK(cs3_sk_evaluate(&c,r,i)==CS3_LOCKED);
        for(k=0;k<6u;++k) {
            r[i]=old;
            switch(k){case 0:r[i].id=0;break;case 1:r[i].category=0;break;case 2:r[i].result=CS3_UNKNOWN;break;case 3:r[i].result=CS3_FAIL;break;case 4:r[i].epoch=72u;break;default:r[i].evidence_id=0;break;}
            CHECK(cs3_sk_evaluate(&c,r,CS3_SK_CHECKS)==CS3_SAFE_MODE);
        }
        for(j=0;j<i;++j){r[i]=old;r[i].evidence_id=r[j].evidence_id;CHECK(cs3_sk_evaluate(&c,r,CS3_SK_CHECKS)==CS3_SAFE_MODE);}
        r[i]=old;
    }
    c.kernel=CS3_PASS;CHECK(cs3_sk_evaluate(&c,r,100u)==CS3_LOCKED);c.kernel=CS3_FAIL;
    c.critical=CS3_UNKNOWN;CHECK(cs3_sk_evaluate(&c,r,100u)==CS3_LOCKED);c.critical=CS3_PASS;
    c.common=CS3_FAIL;CHECK(cs3_sk_evaluate(&c,r,100u)==CS3_LOCKED);c.common=CS3_PASS;
    c.native_write=1u;CHECK(cs3_sk_evaluate(&c,r,100u)==CS3_LOCKED);c.native_write=0u;
    c.repair_attempts=3u;CHECK(cs3_sk_evaluate(&c,r,100u)==CS3_SAFE_MODE);
    c.confirmed_unrecoverable=1u;CHECK(cs3_sk_evaluate(&c,r,100u)==CS3_ERP_REQUIRED);
    c.repair_attempts=4u;CHECK(cs3_sk_evaluate(&c,r,100u)==CS3_LOCKED);
    printf("PASS: %lu Sub-Kernel laboratory assertions\n",checks);return 0;
}
#endif
