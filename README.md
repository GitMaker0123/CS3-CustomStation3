# CS3-CustomStation3
CS3 GuardianSyst — Alpha 1.0
WARNING: EXPERIMENTAL SOFTWARE — NOT SAFE FOR PS3 INSTALLATION.
GuardianSyst is a host-side laboratory model. It is not a PS3 kernel module, an installable PUP, or a demonstrated brick-prevention mechanism. Firmware installation and flash writes remain disabled. Do not execute these tests on a real PS3. No proprietary Sony firmware is included.
Current components
Foundation: policy, decision states, and recovery rules.
KernelGuard: synthetic evidence validation for critical system components.
CoreOS Guard (deep_system_guard.c): SHA-256 checks on supplied laboratory data.
SyscallGuard and BootGuard: separate synthetic record and boot-trace validation.
MemoryGuard: simulated independent 256 MiB RAM and VRAM pools.
FlashGuard and SelfGuard: supplied integrity evidence; trusted collection is not yet implemented.
Development and audit
GitHub Actions discovers C modules, builds them using GCC and Clang, and runs laboratory tests with AddressSanitizer and UndefinedBehaviorSanitizer. A new standalone C module must provide CS3_<UPPERCASE_FILE_STEM>_SELFTEST via #ifdef, or an independent Tests/test_<file_stem>.c. Multi-file linkage requires a reviewed extension to the build rules. A candidate passing its tests is not automatically a required module. After review, add its repository-relative path (relative to this directory) to Configurations/required_modules.json; never remove an approved module without a reviewed migration. The workflow pins the initial eight C modules independently of the inventory. Protect workflow and inventory changes through review; a contributor able to modify both can defeat these checks.
A green CI result is not proof of native compatibility. The Critical, Common, Sub-Kernel, SafeMode, ERP, GIB, independent audits and full PRS simulation remain pending. PRS is planned to combine RPCS3-supported behavior with explicitly labeled models for unsupported hardware and processes, with 118 GB logical storage. Any future native integration requires separate evidence of supported interfaces and compatibility; no stock CoreOS, bootloader, or flash modifications are authorized by this project stage.
License: GPL-3.0-only for original GuardianSyst code. Third-party components retain their own licenses.
