/* SPDX-License-Identifier: GPL-3.0-only */
/* Host laboratory only. Evidence is supplied, not authenticated here.
 * No native PS3 access, firmware writes, installation or live repair. */
#include "../guardian.h"
#include <stddef.h>
#include <stdint.h>
#if CS3_FIRMWARE_WRITE_ALLOWED != 0 || CS3_FIRMWARE_INSTALL_ALLOWED != 0
#error "Laboratory locks required"
#endif

#if CS3_CVP_CHECKS != 155u || CS3_RVP_CHECKS != 75u
#error "Unexpected protocol thresholds"
#endif
typedef struct { unsigned edge, slot, phase, verdict; uint64_t epoch, evidence_id; } gib_record;
typedef struct { uint64_t epoch; unsigned independent, isolated, unresolved, unknown, repaired, rvp, svp; } gib_context;
static unsigned gib_required(unsigned e){return e<3u?5u:e<5u?20u:e<7u?50u:0u;}
/* Validates 155 records before and 155 after, including cross-phase uniqueness.
 * RVP/SVP are supplied results: actual semantic checks and integration are pending. */
cs3_state cs3_gib_evaluate(const gib_context *c,const gib_record *r,size_t n)
{
    unsigned phase,e,s;size_t i=0,j;
    if(!c||!r||n!=2u*CS3_CVP_CHECKS||!c->epoch||c->independent!=CS3_PASS||c->isolated!=1u||
       c->unresolved||c->unknown||c->repaired>1u||c->svp!=CS3_PASS||
       (c->repaired==1u?c->rvp!=CS3_PASS:c->rvp!=CS3_UNKNOWN))return CS3_SAFE_MODE;
    for(phase=1u;phase<=2u;++phase)for(e=0;e<CS3_EDGES;++e)for(s=0;s<gib_required(e);++s,++i){
        if(r[i].edge!=e||r[i].slot!=s||r[i].phase!=phase||r[i].verdict!=CS3_PASS||r[i].epoch!=c->epoch||!r[i].evidence_id)return CS3_SAFE_MODE;
        for(j=0;j<i;++j)if(r[i].evidence_id==r[j].evidence_id)return CS3_SAFE_MODE;
    }
    return CS3_LAB_PASS;
}

#ifdef CS3_GUARDIAN_GIB_SELFTEST
#include <stdio.h>
#include <stdlib.h>
static unsigned long checks;
#define CHECK(x) do { ++checks; if (!(x)) { fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#x); exit(1); } } while (0)

int main(void){
    gib_context c={1u,CS3_PASS,1u,0u,0u,0u,CS3_UNKNOWN,CS3_PASS};
    gib_record r[2u*CS3_CVP_CHECKS];unsigned p,e,s,k;size_t i=0,j;
    for(p=1u;p<=2u;++p)for(e=0;e<7u;++e)for(s=0;s<gib_required(e);++s,++i)r[i]=(gib_record){e,s,p,CS3_PASS,1u,(uint64_t)i+1u};
    CHECK(i==310u);CHECK(cs3_gib_evaluate(&c,r,310u)==CS3_LAB_PASS);
    CHECK(cs3_gib_evaluate(NULL,r,310u)==CS3_SAFE_MODE);
    for(i=0;i<310u;++i){gib_record old=r[i];CHECK(cs3_gib_evaluate(&c,r,i)==CS3_SAFE_MODE);
        for(k=0;k<6u;++k){r[i]=old;switch(k){case 0:r[i].edge=7u;break;case 1:r[i].slot=50u;break;case 2:r[i].phase=3u;break;case 3:r[i].verdict=CS3_FAIL;break;case 4:r[i].epoch=2u;break;default:r[i].evidence_id=0;break;}CHECK(cs3_gib_evaluate(&c,r,310u)==CS3_SAFE_MODE);}
        r[i]=old;
        if(i>0u){j=i-1u;r[i].evidence_id=r[j].evidence_id;CHECK(cs3_gib_evaluate(&c,r,310u)==CS3_SAFE_MODE);r[i]=old;}
    }
    r[155].evidence_id=r[0].evidence_id;CHECK(cs3_gib_evaluate(&c,r,310u)==CS3_SAFE_MODE);r[155].evidence_id=156u;
    c.repaired=1u;CHECK(cs3_gib_evaluate(&c,r,310u)==CS3_SAFE_MODE);c.rvp=CS3_PASS;CHECK(cs3_gib_evaluate(&c,r,310u)==CS3_LAB_PASS);
    c.unknown=1u;CHECK(cs3_gib_evaluate(&c,r,310u)==CS3_SAFE_MODE);c.unknown=0u;c.unresolved=1u;CHECK(cs3_gib_evaluate(&c,r,310u)==CS3_SAFE_MODE);
    printf("PASS: %lu GIB laboratory assertions\n",checks);return 0;
}
#endif
