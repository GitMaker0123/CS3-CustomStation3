/* SPDX-License-Identifier: GPL-3.0-only */
/* FlashGuard: read-only validation of synthetic flash block evidence.
 * No device access, firmware extraction, native geometry or flash writing.
 * Digest values are supplied by an independent evidence collector. */
#include "../guardian.h"
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#if CS3_FIRMWARE_WRITE_ALLOWED != 0 || CS3_FIRMWARE_INSTALL_ALLOWED != 0
#error "Laboratory firmware locks must remain enabled"
#endif
#define FG_MAX_BLOCKS 256u
#define FG_DIGEST 32u
typedef struct { uint64_t offset, length; unsigned char digest[FG_DIGEST]; } fg_block;
typedef enum { FG_OK, FG_TRUST, FG_WRITE, FG_INPUT, FG_LAYOUT, FG_MISMATCH } fg_reason;
typedef struct { cs3_state state; fg_reason reason; size_t index; } fg_report;
static fg_report fg_result(cs3_state s,fg_reason r,size_t i) { fg_report v={s,r,i}; return v; }
/* kind: 1 NOR, 2 NAND, solely labels in this model. Exact expected coverage
 * is established by an independent manifest; no actual hardware geometry. */
fg_report fg_check(unsigned kind, uint64_t capacity, const fg_block *expected,
                   const fg_block *observed, size_t n, size_t observed_n,
                   cs3_result trust, cs3_result review, cs3_result read_only)
{
    size_t i; uint64_t end=0u;
    if(trust!=CS3_PASS || review!=CS3_PASS) return fg_result(CS3_LOCKED,FG_TRUST,0u);
    if(read_only!=CS3_PASS) return fg_result(CS3_SAFE_MODE,FG_WRITE,0u);
    if((kind!=1u&&kind!=2u)||capacity==0u||n==0u||n>FG_MAX_BLOCKS||n!=observed_n||!expected||!observed)
        return fg_result(CS3_SAFE_MODE,FG_INPUT,0u);
    for(i=0;i<n;++i) {
        const fg_block *e=&expected[i], *o=&observed[i];
        if(e->offset!=end || e->length==0u || e->length>capacity-end)
            return fg_result(CS3_LOCKED,FG_LAYOUT,i);
        if(o->offset!=e->offset || o->length!=e->length || memcmp(o->digest,e->digest,FG_DIGEST)!=0)
            return fg_result(CS3_SAFE_MODE,FG_MISMATCH,i);
        end+=e->length;
    }
    if(end!=capacity) return fg_result(CS3_LOCKED,FG_LAYOUT,n);
    return fg_result(CS3_LAB_PASS,FG_OK,n);
}
int fg_firmware_write_allowed(void) { return 0; }
#ifdef CS3_FLASH_GUARD_SELFTEST
#include <stdio.h>
#include <stdlib.h>
static unsigned long checks;
#define EXPECT(x) do { ++checks; if(!(x)) { fprintf(stderr,"FlashGuard failure line %d\n",__LINE__); exit(EXIT_FAILURE); } } while(0)
int main(void) {
    fg_block e[2]={{0u,64u,{1u}},{64u,64u,{2u}}},o[2]; unsigned i,j,k,b;
    memcpy(o,e,sizeof o);
    for(i=0;i<5u;++i) for(j=0;j<5u;++j) for(k=0;k<5u;++k)
        EXPECT((fg_check(1u,128u,e,o,2u,2u,(cs3_result)i,(cs3_result)j,(cs3_result)k).state==CS3_LAB_PASS)==(i==1u&&j==1u&&k==1u));
    for(i=0;i<5u;++i) EXPECT((fg_check(i,128u,e,o,2u,2u,CS3_PASS,CS3_PASS,CS3_PASS).state==CS3_LAB_PASS)==(i==1u||i==2u));
    for(i=0;i<2u;++i) for(j=0;j<FG_DIGEST;++j) for(b=0;b<8u;++b) {
        o[i].digest[j]^=(unsigned char)(1u<<b);
        EXPECT(fg_check(1u,128u,e,o,2u,2u,CS3_PASS,CS3_PASS,CS3_PASS).reason==FG_MISMATCH);
        o[i].digest[j]^=(unsigned char)(1u<<b);
    }
    EXPECT(fg_check(1u,128u,e,o,2u,1u,CS3_PASS,CS3_PASS,CS3_PASS).reason==FG_INPUT);
    EXPECT(fg_check(1u,128u,NULL,o,2u,2u,CS3_PASS,CS3_PASS,CS3_PASS).reason==FG_INPUT);
    EXPECT(fg_check(1u,128u,e,o,FG_MAX_BLOCKS+1u,FG_MAX_BLOCKS+1u,CS3_PASS,CS3_PASS,CS3_PASS).reason==FG_INPUT);
    for(i=0;i<128u;++i) { o[1].offset=i; EXPECT((fg_check(1u,128u,e,o,2u,2u,CS3_PASS,CS3_PASS,CS3_PASS).state==CS3_LAB_PASS)==(i==64u)); }
    memcpy(o,e,sizeof o); e[1].length=UINT64_MAX;
    EXPECT(fg_check(1u,128u,e,o,2u,2u,CS3_PASS,CS3_PASS,CS3_PASS).reason==FG_LAYOUT);
    e[1].length=64u; EXPECT(fg_check(1u,129u,e,o,2u,2u,CS3_PASS,CS3_PASS,CS3_PASS).reason==FG_LAYOUT);
    EXPECT(fg_firmware_write_allowed()==0);
    printf("PASS: %lu FlashGuard laboratory assertions\n",checks); return EXIT_SUCCESS;
}
#endif
