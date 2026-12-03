incdirs-y += .
srcs-y += execution_pta.c
srcs-y += deadline.c
srcs-y += runtime.c
cppflags-runtime.c-y += -DKNIX_OPTEE_CORE
srcs-y += embedded.S
aflags-embedded.S-y := -Wa,-I,$(sub-dir)
libdeps := $(libdeps) $(sub-dir)/libknix_runner.a
