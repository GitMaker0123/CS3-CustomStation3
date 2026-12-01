/* SPDX-License-Identifier: GPL-3.0-only */
/* CS3 Alpha 1.0: read-only laboratory decision model, not a PS3 kernel module.
 * Declarations, implementation and conditional self-tests in one file.
 * No privileged operations, flash access, or firmware installation. */
#include <stdint.h>
#include "../guardian.h"

#if CS3_FIRMWARE_WRITE_ALLOWED != 0 || CS3_FIRMWARE_INSTALL_ALLOWED != 0
#error "Firmware operations must remain disabled"
#endif

enum kg_component {
    KG_COREOS, KG_LV0, KG_LV1, KG_LV2, KG_SYSCALLS,
    KG_BOOT, KG_NOR, KG_NAND, KG_VSH, KG_COUNT
};

typedef struct {
    unsigned char evidence[KG_COUNT];
    unsigned char trusted_reference;
    unsigned char independent_review;
    unsigned char read_only;
    unsigned char unknown_detected;
} kg_snapshot;

/* Caller supplies evidence; this function does not collect or authenticate it. */
cs3_state kg_evaluate(const kg_snapshot *snapshot);
int kg_firmware_write_allowed(void);

cs3_state kg_evaluate(const kg_snapshot *snapshot)
{
    unsigned i;
    if (!snapshot) return CS3_LOCKED;
    if (snapshot->trusted_reference != CS3_PASS ||
        snapshot->independent_review != CS3_PASS ||
        snapshot->read_only != 1u || snapshot->unknown_detected != 0u)
        return CS3_SAFE_MODE;
    for (i = 0; i < KG_COUNT; ++i) {
        if (snapshot->evidence[i] != CS3_PASS) return CS3_SAFE_MODE;
    }
    return CS3_LAB_PASS;
}

int kg_firmware_write_allowed(void)
{
    return 0;
}

#ifdef CS3_KERNEL_GUARD_SELFTEST
#include <stdio.h>
#include <stdlib.h>

static unsigned long checks;
static void expect(int condition)
{
    ++checks;
    if (!condition) {
        fprintf(stderr, "FAIL: KernelGuard check %lu\n", checks);
        exit(EXIT_FAILURE);
    }
}

static kg_snapshot good_snapshot(void)
{
    kg_snapshot s = {{0}, 0, 0, 0, 0};
    unsigned i;
    for (i = 0; i < KG_COUNT; ++i) s.evidence[i] = CS3_PASS;
    s.trusted_reference = CS3_PASS;
    s.independent_review = CS3_PASS;
    s.read_only = 1u;
    return s;
}

int main(void)
{
    unsigned i, v, j, w;
    kg_snapshot s = good_snapshot();
    kg_snapshot zero = {{0}, 0, 0, 0, 0};
    expect(kg_evaluate(&s) == CS3_LAB_PASS);
    expect(kg_evaluate(NULL) == CS3_LOCKED);
    expect(kg_evaluate(&zero) == CS3_SAFE_MODE);
    expect(kg_firmware_write_allowed() == 0);
    for (i = 0; i < KG_COUNT; ++i) {
        for (v = 0; v <= 255u; ++v) {
            s = good_snapshot();
            s.evidence[i] = (unsigned char)v;
            expect(kg_evaluate(&s) == (v == CS3_PASS ? CS3_LAB_PASS : CS3_SAFE_MODE));
        }
    }
    for (v = 0; v <= 255u; ++v) {
        s = good_snapshot(); s.trusted_reference = (unsigned char)v;
        expect(kg_evaluate(&s) == (v == CS3_PASS ? CS3_LAB_PASS : CS3_SAFE_MODE));
        s = good_snapshot(); s.independent_review = (unsigned char)v;
        expect(kg_evaluate(&s) == (v == CS3_PASS ? CS3_LAB_PASS : CS3_SAFE_MODE));
        s = good_snapshot(); s.read_only = (unsigned char)v;
        expect(kg_evaluate(&s) == (v == 1u ? CS3_LAB_PASS : CS3_SAFE_MODE));
        s = good_snapshot(); s.unknown_detected = (unsigned char)v;
        expect(kg_evaluate(&s) == (v == 0u ? CS3_LAB_PASS : CS3_SAFE_MODE));
    }
    for (i = 0; i < KG_COUNT; ++i) {
        for (j = i + 1u; j < KG_COUNT; ++j) {
            for (v = 0; v < 3u; ++v) {
                for (w = 0; w < 3u; ++w) {
                    s = good_snapshot();
                    s.evidence[i] = (unsigned char)v;
                    s.evidence[j] = (unsigned char)w;
                    expect(kg_evaluate(&s) == ((v == CS3_PASS && w == CS3_PASS) ? CS3_LAB_PASS : CS3_SAFE_MODE));
                }
            }
        }
    }
    printf("PASS: %lu laboratory assertions\n", checks);
    return EXIT_SUCCESS;
}
#endif
