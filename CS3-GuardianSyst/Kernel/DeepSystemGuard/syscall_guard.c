/* SPDX-License-Identifier: GPL-3.0-only */
/* SyscallGuard: offline, read-only comparison of synthetic syscall records.
 * IDs, domains and permission bits below are LAB abstractions, not PS3 ABI.
 * No syscall execution, table patching, kernel access or firmware writes.
 * Trust verdicts must come from a separate authenticated evidence provider. */
#include "../guardian.h"
#include <stddef.h>
#include <stdint.h>

#if CS3_FIRMWARE_WRITE_ALLOWED != 0 || CS3_FIRMWARE_INSTALL_ALLOWED != 0
#error "Laboratory firmware locks must remain enabled"
#endif

#define SG_MAX_RECORDS 1024u
#define SG_ALLOWED_MASK UINT32_C(7)

typedef enum { SG_DOMAIN_USER=1, SG_DOMAIN_KERNEL=2, SG_DOMAIN_HYPERVISOR=3 } sg_domain;
typedef enum { SG_DISABLED=1, SG_ENABLED=2 } sg_status;
typedef enum { SG_OK=0, SG_UNTRUSTED, SG_INVALID, SG_DUPLICATE,
               SG_UNKNOWN, SG_MISSING, SG_MISMATCH } sg_reason;
typedef struct { uint32_t id, domain, status, permissions; } sg_record;
typedef struct { cs3_state state; sg_reason reason; uint32_t id; } sg_report;

static sg_report sg_result(cs3_state state, sg_reason reason, uint32_t id)
{
    sg_report r = {state, reason, id};
    return r;
}

static int sg_valid(const sg_record *r)
{
    return r->domain >= SG_DOMAIN_USER && r->domain <= SG_DOMAIN_HYPERVISOR &&
           (r->status == SG_DISABLED || r->status == SG_ENABLED) &&
           (r->permissions & ~SG_ALLOWED_MASK) == 0u &&
           (r->status != SG_DISABLED || r->permissions == 0u);
}

/* Counts must describe actual readable arrays; zero is a valid synthetic ID.
 * Untrusted/malformed reference => LOCKED; bad observed evidence => SAFE_MODE.
 * Matching snapshots permit LAB_PASS only, never an actual syscall. */
sg_report sg_check(const sg_record *reference, size_t nr,
                   const sg_record *observed, size_t no,
                   cs3_result reference_trust, cs3_result independent_review)
{
    size_t i, j;
    if (reference_trust != CS3_PASS || independent_review != CS3_PASS)
        return sg_result(CS3_LOCKED, SG_UNTRUSTED, 0u);
    if (!reference || nr == 0u || nr > SG_MAX_RECORDS)
        return sg_result(CS3_LOCKED, SG_INVALID, 0u);
    for (i=0; i<nr; ++i) {
        if (!sg_valid(&reference[i])) return sg_result(CS3_LOCKED, SG_INVALID, reference[i].id);
        for (j=0; j<i; ++j)
            if (reference[j].id == reference[i].id)
                return sg_result(CS3_LOCKED, SG_DUPLICATE, reference[i].id);
    }
    if (no > SG_MAX_RECORDS || (!observed && no != 0u))
        return sg_result(CS3_SAFE_MODE, SG_INVALID, 0u);
    for (i=0; i<no; ++i) {
        if (!sg_valid(&observed[i])) return sg_result(CS3_SAFE_MODE, SG_INVALID, observed[i].id);
        for (j=0; j<i; ++j)
            if (observed[j].id == observed[i].id)
                return sg_result(CS3_SAFE_MODE, SG_DUPLICATE, observed[i].id);
        for (j=0; j<nr; ++j) if (reference[j].id == observed[i].id) break;
        if (j == nr) return sg_result(CS3_SAFE_MODE, SG_UNKNOWN, observed[i].id);
        if (reference[j].domain != observed[i].domain ||
            reference[j].status != observed[i].status ||
            reference[j].permissions != observed[i].permissions)
            return sg_result(CS3_SAFE_MODE, SG_MISMATCH, observed[i].id);
    }
    for (i=0; i<nr; ++i) {
        for (j=0; j<no; ++j) if (reference[i].id == observed[j].id) break;
        if (j == no) return sg_result(CS3_SAFE_MODE, SG_MISSING, reference[i].id);
    }
    return sg_result(CS3_LAB_PASS, SG_OK, 0u);
}

int sg_firmware_write_allowed(void) { return 0; }

#ifdef CS3_SYSCALL_GUARD_SELFTEST
#include <stdio.h>
#include <stdlib.h>
static unsigned long checks;
static void expect(int condition, unsigned line)
{
    ++checks;
    if (!condition) { fprintf(stderr,"SyscallGuard failure at line %u, assertion %lu\n",line,checks); exit(EXIT_FAILURE); }
}
#define CHECK(x) expect((x), __LINE__)
int main(void)
{
    sg_record ref[3]={{0u,SG_DOMAIN_USER,SG_ENABLED,1u},
                      {10u,SG_DOMAIN_KERNEL,SG_ENABLED,3u},
                      {20u,SG_DOMAIN_HYPERVISOR,SG_DISABLED,0u}};
    sg_record obs[3]={ref[0],ref[1],ref[2]};
    unsigned i,j,k,t;
    sg_report r;
    CHECK(sg_check(ref,3,obs,3,CS3_PASS,CS3_PASS).state==CS3_LAB_PASS);
    for(i=0;i<256u;++i) for(j=0;j<256u;++j) {
        r=sg_check(ref,3,obs,3,(cs3_result)i,(cs3_result)j);
        CHECK(r.state==((i==CS3_PASS && j==CS3_PASS)?CS3_LAB_PASS:CS3_LOCKED));
    }
    for(t=0;t<3u;++t) {
        for(i=0;i<8u;++i) for(j=0;j<8u;++j) for(k=0;k<256u;++k) {
            obs[t].domain=i; obs[t].status=j; obs[t].permissions=k;
            r=sg_check(ref,3,obs,3,CS3_PASS,CS3_PASS);
            CHECK(r.state==((i==ref[t].domain && j==ref[t].status && k==ref[t].permissions)?CS3_LAB_PASS:CS3_SAFE_MODE));
        }
        obs[t]=ref[t];
        for(i=0;i<32u;++i) {
            obs[t].permissions=ref[t].permissions ^ (UINT32_C(1)<<i);
            CHECK(sg_check(ref,3,obs,3,CS3_PASS,CS3_PASS).state==CS3_SAFE_MODE);
        }
        obs[t]=ref[t];
    }
    obs[0]=ref[2]; obs[2]=ref[0];
    CHECK(sg_check(ref,3,obs,3,CS3_PASS,CS3_PASS).state==CS3_LAB_PASS);
    obs[0]=ref[0]; obs[2]=ref[2];
    CHECK(sg_check(ref,3,obs,2,CS3_PASS,CS3_PASS).reason==SG_MISSING);
    CHECK(sg_check(ref,3,NULL,0,CS3_PASS,CS3_PASS).reason==SG_MISSING);
    CHECK(sg_check(ref,3,NULL,1,CS3_PASS,CS3_PASS).reason==SG_INVALID);
    CHECK(sg_check(NULL,3,obs,3,CS3_PASS,CS3_PASS).state==CS3_LOCKED);
    CHECK(sg_check(ref,0,obs,3,CS3_PASS,CS3_PASS).state==CS3_LOCKED);
    CHECK(sg_check(ref,SG_MAX_RECORDS+1u,obs,3,CS3_PASS,CS3_PASS).state==CS3_LOCKED);
    CHECK(sg_check(ref,3,obs,SG_MAX_RECORDS+1u,CS3_PASS,CS3_PASS).reason==SG_INVALID);
    obs[1]=obs[0]; CHECK(sg_check(ref,3,obs,3,CS3_PASS,CS3_PASS).reason==SG_DUPLICATE);
    obs[1]=ref[1]; obs[1].id=UINT32_MAX;
    CHECK(sg_check(ref,3,obs,3,CS3_PASS,CS3_PASS).reason==SG_UNKNOWN);
    obs[1]=ref[1]; obs[1].domain=SG_DOMAIN_USER;
    CHECK(sg_check(ref,3,obs,3,CS3_PASS,CS3_PASS).reason==SG_MISMATCH);
    obs[1]=ref[1]; ref[1]=ref[0];
    CHECK(sg_check(ref,3,obs,3,CS3_PASS,CS3_PASS).state==CS3_LOCKED);
    CHECK(sg_firmware_write_allowed()==0);
    printf("PASS: %lu SyscallGuard laboratory assertions\n",checks);
    return EXIT_SUCCESS;
}
#endif
