CS3-GuardianSyst — Alpha 1.0.0
CustomStation3 | MCE1809 | GPL-3.0-only (original project code)
Status
Laboratory prototype only. Not a PS3 firmware, PUP, native executable, or installation authorization.
Foundation
Configurations/policy.json: V2 security policy.
Configurations/policy.schema.json: exact approved policy reference.
Configurations/policy_validator.py: strict local policy and pinned schema validation.
Kernel/guardian.h and Kernel/guardian.c: portable C99 decision logic.
Tests/test_guardian.c: independent synthetic assertions.
.github/workflows/guardian.yml (repository root): CI policy checks and GCC/Clang sanitizer tests.
Security design
Fail closed on unknown, missing or invalid results. Protect original CoreOS, kernel, bootloader and flash; no firmware installation or flash writes are permitted in this laboratory prototype. No proprietary Sony firmware is distributed.
Planned architecture: Kernel (5 checks per target), Critical (20), Common (50); seven cross-validation relationships, 155 checks per pass and 310 before/after a correction. SVP-50 per folder, RVP, SK emergency recovery, ERP, independent evidence validation and InterLayer Bridge remain development requirements, not completed capabilities. Never automatically repair unknown critical components.
Run locally from this directory
python3 Configurations/policy_validator.py
cc -std=c99 -Wall -Wextra -Werror -pedantic -IKernel Kernel/guardian.c Tests/test_guardian.c -o /tmp/cs3-test
/tmp/cs3-test
A passing CI run only establishes results for the tested host code and synthetic inputs. It does not validate PS3 hardware, firmware authenticity, native compilation, recovery, or absence of brick risk. No release or installation is authorized.
Compatibility targets (not verified)
OFW/HFW 4.50–4.92, CFW 4.90–4.92, target 4.93. Same or lower target versions are blocked. Actual compatibility remains unverified.
