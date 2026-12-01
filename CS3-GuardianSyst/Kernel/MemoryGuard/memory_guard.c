/* SPDX-License-Identifier: GPL-3.0-only */
/* MemoryGuard: offline validation of synthetic allocation snapshots.
 * No native address dereference, memory mapping or PS3 privilege.
 * Two independent 256 MiB logical pools; not a PS3 memory map. */
#include "../guardian.h"
#include <stddef.h>
#include <stdint.h>
#if CS3_FIRMWARE_WRITE_ALLOWED != 0 || CS3_FIRMWARE_INSTALL_ALLOWED != 0
#error "Laboratory firmware locks must remain enabled"
#endif
#define MG_CAPACITY UINT64_C(268435456)
#define MG_MAX_REGIONS 128u
#define MG_R 1u
#define MG_W 2u
#define MG_X 4u
typedef struct { uint64_t offset, length; unsigned pool, permissions; } mg_region;
typedef enum { MG_OK, MG_TRUST, MG_INPUT, MG_RANGE, MG_PERMISSIONS, MG_OVERLAP } mg_reason;
typedef struct { cs3_state state; mg_reason reason; size_t index; } mg_report;
static mg_report mg_result(cs3_state s, mg_reason r, size_t i) { mg_report v={s,r,i}; return v; }
/* Snapshot completeness and provenance must be established independently.
 * W^X is a conservative LAB policy, not a claim about native PS3 permissions. */
mg_report mg_check(const mg_region *regions, size_t count, cs3_result reference,
                   cs3_result review, cs3_result complete)
{
    size_t i,j;
    if(reference!=CS3_PASS || review!=CS3_PASS || complete!=CS3_PASS)
        return mg_result(CS3_LOCKED,MG_TRUST,0u);
    if(count>MG_MAX_REGIONS || (count!=0u && !regions)) return mg_result(CS3_SAFE_MODE,MG_INPUT,0u);
    for(i=0;i<count;++i) {
        const mg_region *r=&regions[i];
        if(r->pool>1u || r->length==0u || r->offset>=MG_CAPACITY || r->length>MG_CAPACITY-r->offset)
            return mg_result(CS3_SAFE_MODE,MG_RANGE,i);
        if((r->permissions & ~7u)!=0u || (r->permissions & MG_R)==0u ||
           (r->permissions & (MG_W|MG_X))==(MG_W|MG_X))
            return mg_result(CS3_SAFE_MODE,MG_PERMISSIONS,i);
        for(j=0;j<i;++j) {
            const mg_region *p=&regions[j];
            if(p->pool==r->pool && r->offset<p->offset+p->length && p->offset<r->offset+r->length)
                return mg_result(CS3_SAFE_MODE,MG_OVERLAP,i);
        }
    }
    return mg_result(CS3_LAB_PASS,MG_OK,count);
}
int mg_firmware_write_allowed(void) { return 0; }
#ifdef CS3_MEMORY_GUARD_SELFTEST
#include <stdio.h>
#include <stdlib.h>
static unsigned long checks;
#define EXPECT(x) do { ++checks; if(!(x)) { fprintf(stderr,"MemoryGuard failure line %d\n",__LINE__); exit(EXIT_FAILURE); } } while(0)
int main(void) {
    mg_region r[2]={{0u,16u,0u,MG_R|MG_W},{16u,16u,0u,MG_R|MG_X}};
    unsigned p,i,j,k;
    EXPECT(mg_check(r,2u,CS3_PASS,CS3_PASS,CS3_PASS).state==CS3_LAB_PASS);
    EXPECT(mg_check(NULL,1u,CS3_PASS,CS3_PASS,CS3_PASS).reason==MG_INPUT);
    EXPECT(mg_check(r,MG_MAX_REGIONS+1u,CS3_PASS,CS3_PASS,CS3_PASS).reason==MG_INPUT);
    EXPECT(mg_check(NULL,0u,CS3_PASS,CS3_PASS,CS3_PASS).state==CS3_LAB_PASS);
    for(i=0;i<5u;++i) for(j=0;j<5u;++j) for(k=0;k<5u;++k)
        EXPECT((mg_check(r,2u,(cs3_result)i,(cs3_result)j,(cs3_result)k).state==CS3_LAB_PASS)==(i==1u&&j==1u&&k==1u));
    for(p=0;p<32u;++p) { r[0].permissions=p; EXPECT((mg_check(r,2u,CS3_PASS,CS3_PASS,CS3_PASS).state==CS3_LAB_PASS)==(p==1u||p==3u||p==5u)); }
    r[0].permissions=MG_R;
    for(i=0;i<64u;++i) for(j=1;j<32u;++j) {
        r[1].offset=i; r[1].length=j;
        EXPECT((mg_check(r,2u,CS3_PASS,CS3_PASS,CS3_PASS).state==CS3_LAB_PASS)==(i>=16u));
        r[1].pool=1u; EXPECT(mg_check(r,2u,CS3_PASS,CS3_PASS,CS3_PASS).state==CS3_LAB_PASS); r[1].pool=0u;
    }
    r[1].offset=MG_CAPACITY-1u; r[1].length=1u; EXPECT(mg_check(r,2u,CS3_PASS,CS3_PASS,CS3_PASS).state==CS3_LAB_PASS);
    r[1].length=2u; EXPECT(mg_check(r,2u,CS3_PASS,CS3_PASS,CS3_PASS).reason==MG_RANGE);
    r[1].offset=UINT64_MAX; EXPECT(mg_check(r,2u,CS3_PASS,CS3_PASS,CS3_PASS).reason==MG_RANGE);
    r[1].offset=16u; r[1].length=0u; EXPECT(mg_check(r,2u,CS3_PASS,CS3_PASS,CS3_PASS).reason==MG_RANGE);
    r[1].length=1u; r[1].pool=2u; EXPECT(mg_check(r,2u,CS3_PASS,CS3_PASS,CS3_PASS).reason==MG_RANGE);
    EXPECT(mg_firmware_write_allowed()==0);
    printf("PASS: %lu MemoryGuard laboratory assertions\n",checks); return EXIT_SUCCESS;
}
#endif
