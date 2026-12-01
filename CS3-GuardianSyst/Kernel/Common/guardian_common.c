/* SPDX-License-Identifier: GPL-3.0-only */
/* Guardian Common: offline evidence admission and cross-check reporting.
 * This module accepts synthetic evidence; it does not collect, authenticate,
 * repair or alter native PS3 state. No PASS here authorizes firmware operations.
 * Case IDs and categories are a laboratory contract, not proof of distinct tests.
 */
#include "../guardian.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#if CS3_FIRMWARE_WRITE_ALLOWED != 0 || CS3_FIRMWARE_INSTALL_ALLOWED != 0
#error "Laboratory write and install locks required"
#endif
#if CS3_COMMON_CHECKS != 50u
#error "Unexpected validation threshold"
#endif
#define COMMON_SLOTS (2u * CS3_COMMON_CHECKS)
#define COMMON_GROUP_SIZE 10u

typedef enum { COMMON_TEXT = 1, COMMON_SYNTAX = 2, COMMON_ENCODING = 3, COMMON_STRUCTURE = 4, COMMON_UNKNOWN_SCAN = 5 } common_category;
typedef struct {
    unsigned edge;
    unsigned case_id;
    unsigned category;
    unsigned phase; /* 1 before, 2 after; coordinator must verify continuity. */
    uint64_t epoch;
    uint64_t evidence_id; /* Nonzero; distinct within this pass, not a signature. */
    unsigned source_verified; /* Supplied laboratory assertion, not authentication. */
    unsigned verdict;
} common_evidence;

static unsigned common_edge(size_t i)
{
    return i < CS3_COMMON_CHECKS ? CS3_COMMON_TO_K : CS3_COMMON_TO_CRITICAL;
}

static unsigned common_case(size_t i)
{
    return (unsigned)(i % CS3_COMMON_CHECKS) + 1u;
}

static unsigned common_group(size_t i)
{
    return (common_case(i) - 1u) / COMMON_GROUP_SIZE + 1u;
}

/* Output must be separate from input and point to a valid cs3_audit object.
 * Only this module's two rows are modified. On any failure both are cleared.
 * No repair or emergency action is executed; a state is only a recommendation.
 */
cs3_state cs3_common_collect(const common_evidence *records, size_t count,
                           uint64_t epoch, unsigned phase, cs3_audit *out)
{
    size_t i, j;
    if (!out) return CS3_LOCKED;
    memset(out->result[CS3_COMMON_TO_K], CS3_UNKNOWN, CS3_MAX_CHECKS);
    memset(out->result[CS3_COMMON_TO_CRITICAL], CS3_UNKNOWN, CS3_MAX_CHECKS);
    if (!records || count != COMMON_SLOTS || !epoch || (phase != 1u && phase != 2u))
        return CS3_SAFE_MODE;
    for (i = 0; i < count; ++i) {
        const common_evidence *r = &records[i];
        if (r->edge != common_edge(i) || r->case_id != common_case(i) ||
            r->category != common_group(i) || r->phase != phase || r->epoch != epoch ||
            !r->evidence_id || r->source_verified != 1u || r->verdict != CS3_PASS)
            return CS3_SAFE_MODE;
        for (j = 0; j < i; ++j)
            if (records[j].evidence_id == r->evidence_id) return CS3_SAFE_MODE;
    }
    for (i = 0; i < count; ++i)
        out->result[common_edge(i)][common_case(i) - 1u] = CS3_PASS;
    return CS3_LAB_PASS;
}

#ifdef CS3_GUARDIAN_COMMON_SELFTEST
#include <stdio.h>
#include <stdlib.h>
static unsigned long checks;
#define CHECK(x) do { ++checks; if (!(x)) { fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#x); exit(1); } } while (0)

static void fixture(common_evidence *r, unsigned phase)
{
    size_t i;
    for (i = 0; i < COMMON_SLOTS; ++i) {
        unsigned c = (unsigned)(i % 50u);
        r[i] = (common_evidence){i < 50u ? CS3_COMMON_TO_K : CS3_COMMON_TO_CRITICAL,
            c+1u, c/10u+1u, phase, UINT64_C(71), (uint64_t)i+UINT64_C(1), 1u, CS3_PASS};
    }
}
static void verify(const cs3_audit *a, unsigned pass)
{
    unsigned e,s;
    for(e=0;e<CS3_EDGES;++e) for(s=0;s<CS3_MAX_CHECKS;++s) {
        unsigned owned = (e==CS3_COMMON_TO_K || e==CS3_COMMON_TO_CRITICAL);
        unsigned want = owned ? ((pass && s<50u) ? CS3_PASS : CS3_UNKNOWN) : 0xa5u;
        CHECK(a->result[e][s]==want);
    }
}
static void trial(common_evidence *r, size_t n, uint64_t epoch, unsigned phase, cs3_state want)
{
    cs3_audit a;
    memset(&a,0xa5,sizeof a);
    CHECK(cs3_common_collect(r,n,epoch,phase,&a)==want);
    verify(&a,want==CS3_LAB_PASS ? 1u : 0u);
}
int main(void)
{
    common_evidence r[COMMON_SLOTS];
    size_t i,j;
    unsigned phase,k;
    for(phase=1;phase<=2u;++phase) {
        fixture(r,phase);
        trial(r,COMMON_SLOTS,71u,phase,CS3_LAB_PASS);
        for(i=0;i<COMMON_SLOTS;++i) trial(r,i,71u,phase,CS3_SAFE_MODE);
        trial(r,COMMON_SLOTS+1u,71u,phase,CS3_SAFE_MODE);
        trial(NULL,COMMON_SLOTS,71u,phase,CS3_SAFE_MODE);
        trial(r,COMMON_SLOTS,0u,phase,CS3_SAFE_MODE);
        trial(r,COMMON_SLOTS,72u,phase,CS3_SAFE_MODE);
        trial(r,COMMON_SLOTS,71u,0u,CS3_SAFE_MODE);
        trial(r,COMMON_SLOTS,71u,3u,CS3_SAFE_MODE);
        trial(r,COMMON_SLOTS,71u,3u-phase,CS3_SAFE_MODE);
        CHECK(cs3_common_collect(r,COMMON_SLOTS,71u,phase,NULL)==CS3_LOCKED);
        for(i=0;i<COMMON_SLOTS;++i) {
            for(k=0;k<11u;++k) {
                fixture(r,phase);
                switch(k) {
                case 0:r[i].edge=CS3_EDGES;break;
                case 1:r[i].case_id=0u;break;
                case 2:r[i].case_id=50u+1u;break;
                case 3:r[i].category=0u;break;
                case 4:r[i].phase=3u-phase;break;
                case 5:r[i].epoch=72u;break;
                case 6:r[i].evidence_id=0u;break;
                case 7:r[i].source_verified=0u;break;
                case 8:r[i].source_verified=2u;break;
                case 9:r[i].verdict=CS3_UNKNOWN;break;
                default:r[i].verdict=CS3_FAIL;break;
                }
                trial(r,COMMON_SLOTS,71u,phase,CS3_SAFE_MODE);
            }
            for(j=0;j<i;++j) {
                fixture(r,phase);r[i].evidence_id=r[j].evidence_id;
                trial(r,COMMON_SLOTS,71u,phase,CS3_SAFE_MODE);
            }
        }
        fixture(r,phase);
        trial(r,COMMON_SLOTS,71u,phase,CS3_LAB_PASS);
    }
    printf("PASS: %lu Guardian Common laboratory assertions\n",checks);
    return 0;
}
#endif
