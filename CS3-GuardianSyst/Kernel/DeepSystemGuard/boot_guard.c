/* SPDX-License-Identifier: GPL-3.0-only */
/* BootGuard: offline validation of a synthetic ordered boot trace.
 * These checkpoints are a LAB model, not the PS3's exact boot chain.
 * No bootloader, flash, native recovery or live console access.
 * A PASS means a consistent simulated trace, not a bootable firmware. */
#include "../guardian.h"
#include <stddef.h>
#include <stdint.h>

#if CS3_FIRMWARE_WRITE_ALLOWED != 0 || CS3_FIRMWARE_INSTALL_ALLOWED != 0
#error "Laboratory firmware locks must remain enabled"
#endif

typedef enum { BG_REFERENCE=1, BG_COREOS, BG_PRIVILEGED_RUNTIME,
               BG_SYSTEM_RUNTIME, BG_RECOVERY_AVAILABLE, BG_READY } bg_stage;
#define BG_STAGE_COUNT 6u

typedef enum { BG_OK=0, BG_UNTRUSTED, BG_INVALID, BG_MISSING,
               BG_ORDER, BG_EVIDENCE, BG_STALE, BG_INTERRUPTED,
               BG_WRITE_ATTEMPT } bg_reason;
typedef struct { uint32_t stage, sequence; uint64_t session;
                 cs3_result integrity, dependencies; } bg_event;
typedef struct { cs3_state state; bg_reason reason; size_t index; } bg_report;

static bg_report bg_result(cs3_state state, bg_reason reason, size_t index)
{
    bg_report r={state,reason,index}; return r;
}

/* Caller provides an independently established expected session ID and valid
 * array bounds. Sequence is local to the trace, not a hardware timestamp.
 * The flags are evidence verdicts, not cryptographic authentication. */
bg_report bg_check(const bg_event *events, size_t count, uint64_t session,
                   cs3_result reference_trust, cs3_result independent_review,
                   cs3_result uninterrupted, cs3_result read_only)
{
    size_t i;
    if (reference_trust!=CS3_PASS || independent_review!=CS3_PASS || session==0u)
        return bg_result(CS3_LOCKED,BG_UNTRUSTED,0u);
    if (read_only!=CS3_PASS) return bg_result(CS3_SAFE_MODE,BG_WRITE_ATTEMPT,0u);
    if (uninterrupted!=CS3_PASS) return bg_result(CS3_SAFE_MODE,BG_INTERRUPTED,0u);
    if (count>BG_STAGE_COUNT || (!events && count!=0u))
        return bg_result(CS3_SAFE_MODE,BG_INVALID,0u);
    for(i=0;i<count;++i) {
        if(events[i].session!=session) return bg_result(CS3_SAFE_MODE,BG_STALE,i);
        if(events[i].stage!=(uint32_t)(i+1u) || events[i].sequence!=(uint32_t)(i+1u))
            return bg_result(CS3_SAFE_MODE,BG_ORDER,i);
        if(events[i].integrity!=CS3_PASS || events[i].dependencies!=CS3_PASS)
            return bg_result(CS3_SAFE_MODE,BG_EVIDENCE,i);
    }
    if(count!=BG_STAGE_COUNT) return bg_result(CS3_SAFE_MODE,BG_MISSING,count);
    return bg_result(CS3_LAB_PASS,BG_OK,count);
}

int bg_firmware_write_allowed(void) { return 0; }

#ifdef CS3_BOOT_GUARD_SELFTEST
#include <stdio.h>
#include <stdlib.h>
static unsigned long checks;
static void expect(int condition, unsigned line)
{
    ++checks;
    if(!condition) { fprintf(stderr,"BootGuard failure at line %u, assertion %lu\n",line,checks); exit(EXIT_FAILURE); }
}
#define CHECK(x) expect((x), __LINE__)
#define VERIFY(e,n) bg_check((e),(n),UINT64_C(42),CS3_PASS,CS3_PASS,CS3_PASS,CS3_PASS)
int main(void)
{
    bg_event events[BG_STAGE_COUNT];
    bg_event saved;
    unsigned i,j,k;
    bg_report r;
    for(i=0;i<BG_STAGE_COUNT;++i) {
        events[i]=(bg_event){i+1u,i+1u,UINT64_C(42),CS3_PASS,CS3_PASS};
    }
    CHECK(VERIFY(events,BG_STAGE_COUNT).state==CS3_LAB_PASS);
    for(i=0;i<256u;++i) for(j=0;j<256u;++j) {
        r=bg_check(events,BG_STAGE_COUNT,42u,(cs3_result)i,(cs3_result)j,CS3_PASS,CS3_PASS);
        CHECK(r.state==((i==CS3_PASS && j==CS3_PASS)?CS3_LAB_PASS:CS3_LOCKED));
        r=bg_check(events,BG_STAGE_COUNT,42u,CS3_PASS,CS3_PASS,(cs3_result)i,(cs3_result)j);
        CHECK(r.state==((i==CS3_PASS && j==CS3_PASS)?CS3_LAB_PASS:CS3_SAFE_MODE));
    }
    for(k=0;k<BG_STAGE_COUNT;++k) {
        saved=events[k];
        for(i=0;i<256u;++i) for(j=0;j<256u;++j) {
            events[k].integrity=(cs3_result)i; events[k].dependencies=(cs3_result)j;
            r=VERIFY(events,BG_STAGE_COUNT);
            CHECK(r.state==((i==CS3_PASS && j==CS3_PASS)?CS3_LAB_PASS:CS3_SAFE_MODE));
        }
        events[k]=saved;
        for(i=0;i<256u;++i) {
            events[k].stage=i;
            CHECK(VERIFY(events,BG_STAGE_COUNT).state==(i==saved.stage?CS3_LAB_PASS:CS3_SAFE_MODE));
            events[k]=saved; events[k].sequence=i;
            CHECK(VERIFY(events,BG_STAGE_COUNT).state==(i==saved.sequence?CS3_LAB_PASS:CS3_SAFE_MODE));
            events[k]=saved;
        }
        for(i=0;i<64u;++i) {
            events[k].session=saved.session ^ (UINT64_C(1)<<i);
            CHECK(VERIFY(events,BG_STAGE_COUNT).reason==BG_STALE);
        }
        events[k]=saved;
        CHECK(VERIFY(events,k).reason==BG_MISSING);
    }
    for(i=0;i<BG_STAGE_COUNT;++i) for(j=i+1u;j<BG_STAGE_COUNT;++j) {
        saved=events[i]; events[i]=events[j]; events[j]=saved;
        CHECK(VERIFY(events,BG_STAGE_COUNT).reason==BG_ORDER);
        saved=events[i]; events[i]=events[j]; events[j]=saved;
    }
    CHECK(VERIFY(NULL,0).reason==BG_MISSING);
    CHECK(VERIFY(NULL,1).reason==BG_INVALID);
    CHECK(VERIFY(events,BG_STAGE_COUNT+1u).reason==BG_INVALID);
    CHECK(bg_check(events,BG_STAGE_COUNT,0,CS3_PASS,CS3_PASS,CS3_PASS,CS3_PASS).state==CS3_LOCKED);
    CHECK(bg_firmware_write_allowed()==0);
    CHECK(VERIFY(events,BG_STAGE_COUNT).state==CS3_LAB_PASS);
    printf("PASS: %lu BootGuard laboratory assertions\n",checks);
    return EXIT_SUCCESS;
}
#endif
