/* SPDX-License-Identifier: GPL-3.0-only */
#include "guardian.h"
#include <stdio.h>
#include <stdlib.h>

static unsigned long checks;
#define CHECK(expr) do { ++checks; if (!(expr)) { \
    fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #expr); \
    exit(EXIT_FAILURE); } } while (0)

/* Independent expected values, not derived from the function under test. */
static const unsigned counts[7] = {5, 5, 5, 20, 20, 50, 50};
static cs3_audit good(void)
{
    cs3_audit a = {{{0}}};
    unsigned e, i;
    for (e = 0; e < 7; ++e)
        for (i = 0; i < counts[e]; ++i) a.result[e][i] = CS3_PASS;
    return a;
}

int main(void)
{
    cs3_audit a = good(), b = good(), empty = {{{0}}};
    unsigned e, i, v, p, k, t;
    CHECK(CS3_CVP_CHECKS == 155u);
    CHECK(CS3_RVP_CHECKS == 75u);
    CHECK(CS3_FIRMWARE_INSTALL_ALLOWED == 0u);
    CHECK(!cs3_firmware_write_allowed());
    for (e = 0; e < 7; ++e) CHECK(cs3_required(e) == counts[e]);
    CHECK(cs3_required(7) == 0u);
    CHECK(cs3_required(UINT_MAX) == 0u);
    CHECK(cs3_evaluate(&a, &b, CS3_PASS) == CS3_LAB_PASS);
    CHECK(cs3_evaluate(&a, &a, CS3_PASS) == CS3_LOCKED);
    CHECK(cs3_evaluate(NULL, &b, CS3_PASS) == CS3_LOCKED);
    CHECK(cs3_evaluate(&a, NULL, CS3_PASS) == CS3_LOCKED);
    CHECK(cs3_evaluate(NULL, NULL, CS3_PASS) == CS3_LOCKED);
    CHECK(cs3_evaluate(&empty, &b, CS3_PASS) == CS3_SAFE_MODE);
    for (v = 0; v < 256; ++v)
        CHECK(cs3_evaluate(&a, &b, (cs3_result)v) ==
              (v == 1 ? CS3_LAB_PASS : CS3_SAFE_MODE));
    for (p = 0; p < 2; ++p)
        for (e = 0; e < 7; ++e)
            for (i = 0; i < 50; ++i)
                for (v = 0; v < 256; ++v) {
                    cs3_audit *x = p ? &b : &a;
                    unsigned char old = x->result[e][i];
                    if (v == old) continue;
                    x->result[e][i] = (unsigned char)v;
                    CHECK(cs3_evaluate(&a, &b, CS3_PASS) == CS3_SAFE_MODE);
                    x->result[e][i] = old;
                }
    for (k = 0; k < 6; ++k)
        for (i = 0; i < 1000; ++i)
            for (t = 489; t < 497; ++t) {
                int expected = t == 493 && k >= 1 && k <= 3 &&
                    i >= (k == 3 ? 490u : 450u) && i <= 492;
                CHECK(cs3_version_allowed(i, t, k) == expected);
            }
    CHECK(!cs3_version_allowed(UINT_MAX, 493, CS3_OFW));
    CHECK(!cs3_version_allowed(490, UINT_MAX, CS3_OFW));
    CHECK(!cs3_version_allowed(490, 493, UINT_MAX));
    for (e = 0; e < 4; ++e)
        for (i = 0; i < 4; ++i)
            for (v = 0; v < 4; ++v)
                for (p = 0; p < 4; ++p) {
                    cs3_state expected = CS3_SAFE_MODE;
                    if (e != 1 || i != 1) expected = CS3_LOCKED;
                    else if (p == 1 && v == 1) expected = CS3_LAB_PASS;
                    else if (p == 1 && v == 2) expected = CS3_ERP_REQUIRED;
                    CHECK(cs3_recovery((cs3_result)e, (cs3_result)i,
                          (cs3_result)v, (cs3_result)p) == expected);
                }
    CHECK(cs3_evaluate(&a, &b, CS3_PASS) == CS3_LAB_PASS);
    CHECK(!cs3_firmware_write_allowed());
    printf("PASS: %lu assertions; synthetic laboratory data only.\n", checks);
    return EXIT_SUCCESS;
}
