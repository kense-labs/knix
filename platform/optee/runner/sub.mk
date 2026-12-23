incdirs-y += .
srcs-y += sdk.c
srcs-y += native.S
srcs-y += runtime.S
cppflags-runtime.S-y += -DKNIX_OPTEE_CORE
srcs-y += embedded.S
aflags-embedded.S-y := -Wa,-I,$(sub-dir)
libdeps := $(libdeps) $(sub-dir)/libknix_runner.a
