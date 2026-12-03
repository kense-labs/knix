#!/bin/sh
set -eu

if [ "$#" -lt 3 ] || [ "$#" -gt 4 ] || { [ "$#" -eq 4 ] && [ "$4" != --execution ]; }; then
    printf 'Usage: %s OPTEE_OS_SOURCE TF_A_SOURCE BUILD_DIRECTORY [--execution]\n' "$0" >&2
    exit 2
fi

optee=$(CDPATH= cd -- "$1" && pwd)
tfa=$(CDPATH= cd -- "$2" && pwd)
build=$(CDPATH= cd -- "$3" && pwd)
cross=${CROSS_COMPILE:-aarch64-linux-gnu-}
jobs=${KNIX_BUILD_JOBS:-4}
early_ta=ec7c55b1-f48f-4129-b102-27954988f3bc.stripped.elf
probe=admission.bin
runner=
if [ "$#" -eq 4 ]; then
    probe=execution.bin
    runner="$build/runner"
    if [ ! -f "$runner/libknix_runner.a" ] || [ ! -f "$runner/embedded.S" ]; then
        printf '%s requires the generated Knix runner and embedded execution fixtures\n' "$build" >&2
        exit 2
    fi
fi

if [ ! -f "$build/ta/libadmission.a" ] || [ ! -f "$build/$probe" ]; then
    printf '%s requires the generated TA sources and BL33 admission probe\n' "$build" >&2
    exit 2
fi

build_optee() {
    if [ -n "$runner" ]; then
        set -- CFG_CALLOUT=n CFG_CORE_ASYNC_NOTIF=n "$@"
    fi
    env "core-platform-subdirs=$runner" make -C "$optee" "-j$jobs" "O=$build/optee-os" PLATFORM=vexpress-qemu_armv8a \
        "CROSS_COMPILE64=$cross" CFG_ARM64_core=y CFG_ARM_GICV3=y CFG_USER_TA_TARGETS=ta_arm64 "$@"
}

build_optee CFG_EARLY_TA=y ta_dev_kit
make -C "$build/ta" "-j$jobs" "TA_DEV_KIT_DIR=$build/optee-os/export-ta_arm64" "CROSS_COMPILE=$cross"
build_optee "EARLY_TA_PATHS=$build/ta/$early_ta"

make -C "$tfa" "-j$jobs" "BUILD_BASE=$build/tfa" "CROSS_COMPILE=$cross" PLAT=qemu \
    QEMU_USE_GIC_DRIVER=QEMU_GICV3 BL32_RAM_LOCATION=tdram SPD=opteed \
    "BL32=$build/optee-os/core/tee-header_v2.bin" \
    "BL32_EXTRA1=$build/optee-os/core/tee-pager_v2.bin" \
    "BL32_EXTRA2=$build/optee-os/core/tee-pageable_v2.bin" \
    "BL33=$build/$probe" all fip
