/* SPDX-License-Identifier: GPL-3.0-only */
/* SelfGuard: compare synthetic Guardian evidence against an independent manifest.
 * No live executable rewriting or trusted boot claim. Digests are supplied by
 * an independent collector, not computed by this module. */
#include "../guardian.h"
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#if CS3_FIRMWARE_WRITE_ALLOWED != 0 || CS3_FIRMWARE_INSTALL_ALLOWED != 0
#error "Laboratory firmware locks must remain enabled"
#endif
#define SELF_MAX 128u
#define SELF_DIGEST 32u
typedef struct { uint32_t id; unsigned char digest[SELF_DIGEST]; } self_reference;
typedef struct { uint32_t id; unsigned char digest[SELF_DIGEST]; uint64_t session; cs3_result audit; } self_evidence;
typedef enum { SELF_OK, SELF_TRUST, SELF_INPUT, SELF_REFERENCE, SELF_UNKNOWN, SELF_DUPLICATE, SELF_EVIDENCE } self_reason;
typedef struct { cs3_state state; self_reason reason; size_t index; } self_report;
static self_report self_result(cs3_state s,self_reason r,size_t i) { self_report v={s,r,i}; return v; }
self_report self_check(const self_reference *refs,size_t n,const self_evidence *obs,size_t m,
                      uint64_t session,cs3_result trust,cs3_result independent)
{
    size_t i,j; unsigned char seen[SELF_MAX]={0u};
    if(trust!=CS3_PASS||independent!=CS3_PASS||session==0u) return self_result(CS3_LOCKED,SELF_TRUST,0u);
    if(!refs||!obs||n==0u||n>SELF_MAX||n!=m) return self_result(CS3_LOCKED,SELF_INPUT,0u);
    for(i=0;i<n;++i) {
        if(refs[i].id==0u) return self_result(CS3_LOCKED,SELF_REFERENCE,i);
        for(j=0;j<i;++j) if(refs[j].id==refs[i].id) return self_result(CS3_LOCKED,SELF_REFERENCE,i);
    }
    for(i=0;i<m;++i) {
        for(j=0;j<n;++j) if(refs[j].id==obs[i].id) break;
        if(j==n) return self_result(CS3_SAFE_MODE,SELF_UNKNOWN,i);
        if(seen[j]) return self_result(CS3_SAFE_MODE,SELF_DUPLICATE,i);
        if(obs[i].session!=session||obs[i].audit!=CS3_PASS||memcmp(refs[j].digest,obs[i].digest,SELF_DIGEST)!=0)
            return self_result(CS3_SAFE_MODE,SELF_EVIDENCE,i);
        seen[j]=1u;
    }
    return self_result(CS3_LAB_PASS,SELF_OK,m);
}
int self_firmware_write_allowed(void) { return 0; }
#ifdef CS3_SELF_GUARD_SELFTEST
#include <stdio.h>
#include <stdlib.h>
static unsigned long checks;
#define EXPECT(x) do { ++checks; if(!(x)) { fprintf(stderr,"SelfGuard failure line %d\n",__LINE__); exit(EXIT_FAILURE); } } while(0)
int main(void) {
    self_reference r[2]={{1u,{5u}},{2u,{6u}}};
    self_evidence o[2]={{1u,{5u},7u,CS3_PASS},{2u,{6u},7u,CS3_PASS}},tmp;
    unsigned i,j,b;
    for(i=0;i<5u;++i) for(j=0;j<5u;++j)
        EXPECT((self_check(r,2u,o,2u,7u,(cs3_result)i,(cs3_result)j).state==CS3_LAB_PASS)==(i==1u&&j==1u));
    EXPECT(self_check(r,2u,o,2u,0u,CS3_PASS,CS3_PASS).reason==SELF_TRUST);
    EXPECT(self_check(r,2u,o,1u,7u,CS3_PASS,CS3_PASS).reason==SELF_INPUT);
    EXPECT(self_check(r,SELF_MAX+1u,o,SELF_MAX+1u,7u,CS3_PASS,CS3_PASS).reason==SELF_INPUT);
    EXPECT(self_check(NULL,2u,o,2u,7u,CS3_PASS,CS3_PASS).reason==SELF_INPUT);
    for(i=0;i<2u;++i) for(j=0;j<SELF_DIGEST;++j) for(b=0;b<8u;++b) {
        o[i].digest[j]^=(unsigned char)(1u<<b); EXPECT(self_check(r,2u,o,2u,7u,CS3_PASS,CS3_PASS).reason==SELF_EVIDENCE);
        o[i].digest[j]^=(unsigned char)(1u<<b);
    }
    for(i=0;i<16u;++i) { o[1].session=i; EXPECT((self_check(r,2u,o,2u,7u,CS3_PASS,CS3_PASS).state==CS3_LAB_PASS)==(i==7u)); }
    o[1].session=7u;
    for(i=0;i<5u;++i) { o[1].audit=(cs3_result)i; EXPECT((self_check(r,2u,o,2u,7u,CS3_PASS,CS3_PASS).state==CS3_LAB_PASS)==(i==1u)); }
    o[1].audit=CS3_PASS; o[1].id=1u; EXPECT(self_check(r,2u,o,2u,7u,CS3_PASS,CS3_PASS).reason==SELF_DUPLICATE);
    o[1].id=3u; EXPECT(self_check(r,2u,o,2u,7u,CS3_PASS,CS3_PASS).reason==SELF_UNKNOWN);
    o[1].id=2u; tmp=o[0]; o[0]=o[1]; o[1]=tmp; EXPECT(self_check(r,2u,o,2u,7u,CS3_PASS,CS3_PASS).state==CS3_LAB_PASS);
    r[1].id=1u; EXPECT(self_check(r,2u,o,2u,7u,CS3_PASS,CS3_PASS).reason==SELF_REFERENCE);
    EXPECT(self_firmware_write_allowed()==0);
    printf("PASS: %lu SelfGuard laboratory assertions\n",checks); return EXIT_SUCCESS;
}
#endif
