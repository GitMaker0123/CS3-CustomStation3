/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef CS3_GUARDIAN_H
#define CS3_GUARDIAN_H

#include <limits.h>
#if CHAR_BIT != 8
#error "Guardian requires eight-bit bytes"
#endif

#define CS3_POLICY_VERSION 2u
#define CS3_KERNEL_CHECKS 5u
#define CS3_CRITICAL_CHECKS 20u
#define CS3_COMMON_CHECKS 50u
#define CS3_SVP_CHECKS 50u
#define CS3_SK_CHECKS 100u
#define CS3_EDGES 7u
#define CS3_MAX_CHECKS CS3_COMMON_CHECKS
#define CS3_CVP_CHECKS (3u * CS3_KERNEL_CHECKS + 2u * CS3_CRITICAL_CHECKS + 2u * CS3_COMMON_CHECKS)
#define CS3_RVP_CHECKS (CS3_KERNEL_CHECKS + CS3_CRITICAL_CHECKS + CS3_COMMON_CHECKS)
#define CS3_FIRMWARE_WRITE_ALLOWED 0u
#define CS3_FIRMWARE_INSTALL_ALLOWED 0u

typedef enum {
    CS3_UNKNOWN = 0, CS3_PASS = 1, CS3_FAIL = 2
} cs3_result;

typedef enum {
    CS3_LOCKED = 0, CS3_LAB_PASS = 1,
    CS3_SAFE_MODE = 2, CS3_ERP_REQUIRED = 3
} cs3_state;

typedef enum {
    CS3_K_TO_K = 0, CS3_K_TO_CRITICAL = 1, CS3_K_TO_COMMON = 2,
    CS3_CRITICAL_TO_K = 3, CS3_CRITICAL_TO_COMMON = 4,
    CS3_COMMON_TO_K = 5, CS3_COMMON_TO_CRITICAL = 6
} cs3_edge;

typedef enum {
    CS3_OFW = 1, CS3_HFW = 2, CS3_CFW = 3
} cs3_firmware_kind;

/* Zero initialization means UNKNOWN. Results alone are not audit evidence. */
typedef struct {
    unsigned char result[CS3_EDGES][CS3_MAX_CHECKS];
} cs3_audit;

#ifdef __cplusplus
extern "C" {
#endif
unsigned cs3_required(unsigned edge);
cs3_state cs3_evaluate(const cs3_audit *before, const cs3_audit *after,
                       cs3_result independent);
cs3_state cs3_recovery(cs3_result common, cs3_result critical,
                       cs3_result sk, cs3_result independent);
int cs3_version_allowed(unsigned installed, unsigned target, unsigned kind);
int cs3_firmware_write_allowed(void);
#ifdef __cplusplus
}
#endif

#endif /* CS3_GUARDIAN_H */
