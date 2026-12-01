/* SPDX-License-Identifier: GPL-3.0-only */
/* Guardian Critical: offline evidence admission and cross-check reporting.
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
#if CS3_CRITICAL_CHECKS != 20u
#error "Unexpected validation threshold"
#endif
#define CRITICAL_SLOTS (2u * CS3_CRITICAL_CHECKS)
#define CRITICAL_GROUP_SIZE 5u

typedef enum { CRITICAL_INTEGRITY = 1, CRITICAL_DEPENDENCY = 2, CRITICAL_REPAIR = 3, CRITICAL_REGRESSION = 4 } critical_category;
typedef struct {
    unsigned edge;
    unsigned case_id;
    unsigned category;
    unsigned phase; /* 1 before, 2 after; coordinator must verify continuity. */
    uint64_t epoch;
    uint64_t evidence_id; /* Nonzero; distinct within this pass, not a signature. */
    unsigned source_verified; /* Supplied laboratory assertion, not authentication. */
    unsigned verdict;
} critical_evidence;

static unsigned critical_edge(size_t i)
{
    return i < CS3_CRITICAL_CHECKS ? CS3_CRITICAL_TO_K : CS3_CRITICAL_TO_COMMON;
}

static unsigned critical_case(size_t i)
{
    return (unsigned)(i % CS3_CRITICAL_CHECKS) + 1u;
}

static unsigned critical_group(size_t i)
{
    return (critical_case(i) - 1u) / CRITICAL_GROUP_SIZE + 1u;
}

/* Output must be separate from input and point to a valid cs3_audit object.
 * Only this module's two rows are modified. On any failure both are cleared.
 * No repair or emergency action is executed; a state is only a recommendation.
 */
cs3_state cs3_critical_collect(const critical_evidence *records, size_t count,
                           uint64_t epoch, unsigned phase, cs3_audit *out)
{
    size_t i, j;
    if (!out) return CS3_LOCKED;
    memset(out->result[CS3_CRITICAL_TO_K], CS3_UNKNOWN, CS3_MAX_CHECKS);
    memset(out->result[CS3_CRITICAL_TO_COMMON], CS3_UNKNOWN, CS3_MAX_CHECKS);
    if (!records || count != CRITICAL_SLOTS || !epoch || (phase != 1u && phase != 2u))
        return CS3_SAFE_MODE;
    for (i = 0; i < count; ++i) {
        const critical_evidence *r = &records[i];
        if (r->edge != critical_edge(i) || r->case_id != critical_case(i) ||
            r->category != critical_group(i) || r->phase != phase || r->epoch != epoch ||
            !r->evidence_id || r->source_verified != 1u || r->verdict != CS3_PASS)
            return CS3_SAFE_MODE;
        for (j = 0; j < i; ++j)
            if (records[j].evidence_id == r->evidence_id) return CS3_SAFE_MODE;
    }
    for (i = 0; i < count; ++i)
        out->result[critical_edge(i)][critical_case(i) - 1u] = CS3_PASS;
    return CS3_LAB_PASS;
}

#ifdef CS3_GUARDIAN_CRITICAL_SELFTEST
#include <stdio.h>
#include <stdlib.h>
static unsigned long checks;
#define CHECK(x) do { ++checks; if (!(x)) { fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#x); exit(1); } } while (0)

static void fixture(critical_evidence *r, unsigned phase)
{
    size_t i;
    for (i = 0; i < CRITICAL_SLOTS; ++i) {
        unsigned c = (unsigned)(i % 20u);
        r[i] = (critical_evidence){i < 20u ? CS3_CRITICAL_TO_K : CS3_CRITICAL_TO_COMMON,
            c+1u, c/5u+1u, phase, UINT64_C(71), (uint64_t)i+UINT64_C(1), 1u, CS3_PASS};
    }
}
static void verify(const cs3_audit *a, unsigned pass)
{
    unsigned e,s;
    for(e=0;e<CS3_EDGES;++e) for(s=0;s<CS3_MAX_CHECKS;++s) {
        unsigned owned = (e==CS3_CRITICAL_TO_K || e==CS3_CRITICAL_TO_COMMON);
        unsigned want = owned ? ((pass && s<20u) ? CS3_PASS : CS3_UNKNOWN) : 0xa5u;
        CHECK(a->result[e][s]==want);
    }
}
static void trial(critical_evidence *r, size_t n, uint64_t epoch, unsigned phase, cs3_state want)
{
    cs3_audit a;
    memset(&a,0xa5,sizeof a);
    CHECK(cs3_critical_collect(r,n,epoch,phase,&a)==want);
    verify(&a,want==CS3_LAB_PASS ? 1u : 0u);
}
int main(void)
{
    critical_evidence r[CRITICAL_SLOTS];
    size_t i,j;
    unsigned phase,k;
    for(phase=1;phase<=2u;++phase) {
        fixture(r,phase);
        trial(r,CRITICAL_SLOTS,71u,phase,CS3_LAB_PASS);
        for(i=0;i<CRITICAL_SLOTS;++i) trial(r,i,71u,phase,CS3_SAFE_MODE);
        trial(r,CRITICAL_SLOTS+1u,71u,phase,CS3_SAFE_MODE);
        trial(NULL,CRITICAL_SLOTS,71u,phase,CS3_SAFE_MODE);
        trial(r,CRITICAL_SLOTS,0u,phase,CS3_SAFE_MODE);
        trial(r,CRITICAL_SLOTS,72u,phase,CS3_SAFE_MODE);
        trial(r,CRITICAL_SLOTS,71u,0u,CS3_SAFE_MODE);
        trial(r,CRITICAL_SLOTS,71u,3u,CS3_SAFE_MODE);
        trial(r,CRITICAL_SLOTS,71u,3u-phase,CS3_SAFE_MODE);
        CHECK(cs3_critical_collect(r,CRITICAL_SLOTS,71u,phase,NULL)==CS3_LOCKED);
        for(i=0;i<CRITICAL_SLOTS;++i) {
            for(k=0;k<11u;++k) {
                fixture(r,phase);
                switch(k) {
                case 0:r[i].edge=CS3_EDGES;break;
                case 1:r[i].case_id=0u;break;
                case 2:r[i].case_id=20u+1u;break;
                case 3:r[i].category=0u;break;
                case 4:r[i].phase=3u-phase;break;
                case 5:r[i].epoch=72u;break;
                case 6:r[i].evidence_id=0u;break;
                case 7:r[i].source_verified=0u;break;
                case 8:r[i].source_verified=2u;break;
                case 9:r[i].verdict=CS3_UNKNOWN;break;
                default:r[i].verdict=CS3_FAIL;break;
                }
                trial(r,CRITICAL_SLOTS,71u,phase,CS3_SAFE_MODE);
            }
            for(j=0;j<i;++j) {
                fixture(r,phase);r[i].evidence_id=r[j].evidence_id;
                trial(r,CRITICAL_SLOTS,71u,phase,CS3_SAFE_MODE);
            }
        }
        fixture(r,phase);
        trial(r,CRITICAL_SLOTS,71u,phase,CS3_LAB_PASS);
    }
    printf("PASS: %lu Guardian Critical laboratory assertions\n",checks);
    return 0;
}
#endif
