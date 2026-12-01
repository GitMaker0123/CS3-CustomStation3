/* SPDX-License-Identifier: GPL-3.0-only */
/* Host laboratory only. Evidence is supplied, not authenticated here.
 * No native PS3 access, firmware writes, installation or live repair. */
#include "../guardian.h"
#include <stddef.h>
#include <stdint.h>
#if CS3_FIRMWARE_WRITE_ALLOWED != 0 || CS3_FIRMWARE_INSTALL_ALLOWED != 0
#error "Laboratory locks required"
#endif

typedef struct {
    uint64_t epoch;
    unsigned found, fixed, unknown, completed, total;
    unsigned counters_verified, independent, cvp, rvp, svp, native_recovery;
} sm_report;
typedef struct { unsigned lock_cs3_input, allow_native_recovery, remaining, progress; cs3_state state; } sm_status;
/* Default locks CS3 only. Native recovery is never disabled by this model.
 * Caller must separately enforce lock; no hardware/UI operation is performed. */
sm_status cs3_safe_mode(const sm_report *r)
{
    sm_status s={1u,1u,0u,0u,CS3_SAFE_MODE};
    if(!r || !r->epoch || r->counters_verified!=CS3_PASS || !r->total ||
       r->completed>r->total || r->fixed>r->found || r->native_recovery!=CS3_PASS) return s;
    s.remaining=r->found-r->fixed;
    s.progress=(unsigned)((uint64_t)r->completed*100u/r->total);
    if(s.remaining || r->unknown || r->completed!=r->total || r->independent!=CS3_PASS ||
       r->cvp!=CS3_PASS || r->rvp!=CS3_PASS || r->svp!=CS3_PASS) return s;
    s.state=CS3_LAB_PASS; s.lock_cs3_input=0u;return s;
}

#ifdef CS3_SAFE_MODE_SELFTEST
#include <stdio.h>
#include <stdlib.h>
static unsigned long checks;
#define CHECK(x) do { ++checks; if (!(x)) { fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#x); exit(1); } } while (0)

int main(void) {
    sm_report r={1u,4u,4u,0u,310u,310u,CS3_PASS,CS3_PASS,CS3_PASS,CS3_PASS,CS3_PASS,CS3_PASS};
    sm_status s; unsigned i,j;
    CHECK(cs3_safe_mode(NULL).lock_cs3_input==1u);
    for(i=0;i<=4u;++i) for(j=0;j<=310u;++j){
        r.fixed=i;r.completed=j;s=cs3_safe_mode(&r);
        CHECK(s.allow_native_recovery==1u);CHECK(s.remaining==4u-i);
        CHECK(s.progress==j*100u/310u);
        CHECK(s.lock_cs3_input==((i==4u && j==310u)?0u:1u));
    }
    r.unknown=1u;CHECK(cs3_safe_mode(&r).lock_cs3_input==1u);r.unknown=0u;
    r.fixed=5u;CHECK(cs3_safe_mode(&r).lock_cs3_input==1u);r.fixed=4u;
    r.completed=311u;CHECK(cs3_safe_mode(&r).lock_cs3_input==1u);r.completed=310u;
    r.native_recovery=CS3_FAIL;CHECK(cs3_safe_mode(&r).allow_native_recovery==1u);CHECK(cs3_safe_mode(&r).lock_cs3_input==1u);r.native_recovery=CS3_PASS;
    r.independent=CS3_UNKNOWN;CHECK(cs3_safe_mode(&r).lock_cs3_input==1u);r.independent=CS3_PASS;
    r.cvp=CS3_FAIL;CHECK(cs3_safe_mode(&r).lock_cs3_input==1u);r.cvp=CS3_PASS;
    r.rvp=CS3_UNKNOWN;CHECK(cs3_safe_mode(&r).lock_cs3_input==1u);r.rvp=CS3_PASS;
    r.svp=CS3_FAIL;CHECK(cs3_safe_mode(&r).lock_cs3_input==1u);
    printf("PASS: %lu SafeMode laboratory assertions\n",checks);return 0;
}
#endif
