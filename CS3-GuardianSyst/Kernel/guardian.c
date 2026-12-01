/* SPDX-License-Identifier: GPL-3.0-only */
#include "guardian.h"

#if CS3_FIRMWARE_WRITE_ALLOWED != 0 || CS3_FIRMWARE_INSTALL_ALLOWED != 0
#error "Laboratory firmware operations must remain disabled"
#endif
#if CS3_CVP_CHECKS != 155 || CS3_RVP_CHECKS != 75
#error "Unexpected validation policy"
#endif

unsigned cs3_required(unsigned edge)
{
    switch (edge) {
    case CS3_K_TO_K:
    case CS3_K_TO_CRITICAL:
    case CS3_K_TO_COMMON:
        return CS3_KERNEL_CHECKS;
    case CS3_CRITICAL_TO_K:
    case CS3_CRITICAL_TO_COMMON:
        return CS3_CRITICAL_CHECKS;
    case CS3_COMMON_TO_K:
    case CS3_COMMON_TO_CRITICAL:
        return CS3_COMMON_CHECKS;
    default:
        return 0u;
    }
}

static int audit_pass(const cs3_audit *audit)
{
    unsigned edge, slot;
    if (!audit) return 0;
    for (edge = 0; edge < CS3_EDGES; ++edge) {
        unsigned required = cs3_required(edge);
        if (!required || required > CS3_MAX_CHECKS) return 0;
        for (slot = 0; slot < CS3_MAX_CHECKS; ++slot) {
            unsigned expected = slot < required ? CS3_PASS : CS3_UNKNOWN;
            if (audit->result[edge][slot] != expected) return 0;
        }
    }
    return 1;
}

/* A LAB_PASS is a simulated decision, never proof of authentic evidence. */
cs3_state cs3_evaluate(const cs3_audit *before, const cs3_audit *after,
                       cs3_result independent)
{
    if (!before || !after || before == after) return CS3_LOCKED;
    if (independent != CS3_PASS || !audit_pass(before) || !audit_pass(after))
        return CS3_SAFE_MODE;
    return CS3_LAB_PASS;
}

/* ERP_REQUIRED is a recommendation for investigation, not a write action. */
cs3_state cs3_recovery(cs3_result common, cs3_result critical,
                       cs3_result sk, cs3_result independent)
{
    if (common != CS3_PASS || critical != CS3_PASS) return CS3_LOCKED;
    if (independent != CS3_PASS) return CS3_SAFE_MODE;
    if (sk == CS3_FAIL) return CS3_ERP_REQUIRED;
    if (sk != CS3_PASS) return CS3_SAFE_MODE;
    return CS3_LAB_PASS;
}

/* Numeric eligibility only: actual firmware identification is external. */
int cs3_version_allowed(unsigned installed, unsigned target, unsigned kind)
{
    if (target != 493u || installed >= target) return 0;
    switch (kind) {
    case CS3_OFW:
    case CS3_HFW:
        return installed >= 450u;
    case CS3_CFW:
        return installed >= 490u;
    default:
        return 0;
    }
}

int cs3_firmware_write_allowed(void)
{
    return 0;
}
