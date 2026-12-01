/* SPDX-License-Identifier: GPL-3.0-only */
/* Host laboratory only. Evidence is supplied, not authenticated here.
 * No native PS3 access, firmware writes, installation or live repair. */
#include "../guardian.h"
#include <stddef.h>
#include <stdint.h>
#if CS3_FIRMWARE_WRITE_ALLOWED != 0 || CS3_FIRMWARE_INSTALL_ALLOWED != 0
#error "Laboratory locks required"
#endif

#define ERP_PRESERVE_ALL 127u /* games, saves, trophies, profiles, files, licenses, logs */
typedef struct {
    unsigned sk_diagnostics, unrecoverable, backup, package, isolated, data_integrity;
    unsigned preserve_mask, cs3_only, format, downgrade, flash_write, prior_attempts;
    unsigned repeated_fingerprint, package_failed, report_ready, post_validation;
    uint64_t epoch, fingerprint;
} erp_context;
/* Only recommends an isolated CS3 rollback plan. No operation is performed.
 * No automatic retry, formatting, downgrade, upload or native write. */
cs3_state cs3_erp_plan(const erp_context *c)
{
    if(!c || !c->epoch || !c->fingerprint || c->sk_diagnostics!=CS3_PASS ||
       c->unrecoverable!=1u || c->backup!=CS3_PASS || c->package!=CS3_PASS ||
       c->isolated!=1u || c->data_integrity!=CS3_PASS || c->preserve_mask!=ERP_PRESERVE_ALL ||
       c->cs3_only!=1u || c->format || c->downgrade || c->flash_write || c->prior_attempts ||
       c->repeated_fingerprint || c->package_failed || c->report_ready!=CS3_PASS) return CS3_SAFE_MODE;
    return CS3_ERP_REQUIRED;
}
/* A recorded successful simulation still requires separate GIB validation. */
cs3_state cs3_erp_verify(const erp_context *c)
{
    erp_context copy;
    if(!c || c->prior_attempts!=1u || c->post_validation!=CS3_PASS) return CS3_SAFE_MODE;
    copy=*c;copy.prior_attempts=0u;
    return cs3_erp_plan(&copy)==CS3_ERP_REQUIRED?CS3_LAB_PASS:CS3_SAFE_MODE;
}

#ifdef CS3_ERP_SELFTEST
#include <stdio.h>
#include <stdlib.h>
static unsigned long checks;
#define CHECK(x) do { ++checks; if (!(x)) { fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#x); exit(1); } } while (0)

int main(void) {
    erp_context c={CS3_PASS,1u,CS3_PASS,CS3_PASS,1u,CS3_PASS,ERP_PRESERVE_ALL,1u,0u,0u,0u,0u,0u,0u,CS3_PASS,CS3_UNKNOWN,1u,123u};
    unsigned i,j,k;erp_context x;
    CHECK(cs3_erp_plan(&c)==CS3_ERP_REQUIRED);CHECK(cs3_erp_plan(NULL)==CS3_SAFE_MODE);
    for(i=0;i<256u;++i){x=c;x.preserve_mask=i;CHECK(cs3_erp_plan(&x)==(i==127u?CS3_ERP_REQUIRED:CS3_SAFE_MODE));}
    for(i=0;i<4u;++i)for(j=0;j<4u;++j)for(k=0;k<4u;++k){x=c;x.format=i;x.downgrade=j;x.flash_write=k;CHECK(cs3_erp_plan(&x)==((i|j|k)?CS3_SAFE_MODE:CS3_ERP_REQUIRED));}
    x=c;x.backup=CS3_UNKNOWN;CHECK(cs3_erp_plan(&x)==CS3_SAFE_MODE);
    x=c;x.package_failed=1u;CHECK(cs3_erp_plan(&x)==CS3_SAFE_MODE);
    x=c;x.repeated_fingerprint=1u;CHECK(cs3_erp_plan(&x)==CS3_SAFE_MODE);
    x=c;x.prior_attempts=1u;CHECK(cs3_erp_plan(&x)==CS3_SAFE_MODE);CHECK(cs3_erp_verify(&x)==CS3_SAFE_MODE);
    x.post_validation=CS3_PASS;CHECK(cs3_erp_verify(&x)==CS3_LAB_PASS);
    x.prior_attempts=2u;CHECK(cs3_erp_verify(&x)==CS3_SAFE_MODE);
    x=c;x.unrecoverable=0u;CHECK(cs3_erp_plan(&x)==CS3_SAFE_MODE);
    x=c;x.report_ready=CS3_FAIL;CHECK(cs3_erp_plan(&x)==CS3_SAFE_MODE);
    printf("PASS: %lu ERP laboratory assertions\n",checks);return 0;
}
#endif
