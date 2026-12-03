#define _GNU_SOURCE
#include "slices.h"

#include <errno.h>

#if defined(__linux__) && defined(__x86_64__)
#include <fcntl.h>
#include <linux/sev-guest.h>
#include <stddef.h>
#include <sys/ioctl.h>
#include <sys/stat.h>

_Static_assert(sizeof(struct snp_report_req) == 96 && offsetof(struct snp_report_req, user_data) == 0 &&
               offsetof(struct snp_report_req, vmpl) == 64 && offsetof(struct snp_report_req, rsvd) == 68,
               "K SNP request layout");
_Static_assert(sizeof(struct snp_report_resp) == 4000 && S_IFCHR == 0x2000, "K SNP response and device ABI");

int32_t knix_snp_open(struct knix_bytes path) {
    int fd = open((const char *)path.data, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    return fd < 0 ? -errno : fd;
}

int32_t knix_snp_device_mode(int32_t fd) {
    struct stat info;
    return fstat(fd, &info) < 0 ? -errno : (int32_t)(info.st_mode & S_IFMT);
}

int32_t knix_snp_get_report(int32_t fd, uint8_t version, struct knix_bytes request, struct knix_bytes response) {
    if (request.len != (int64_t)sizeof(struct snp_report_req) ||
        response.len != (int64_t)sizeof(struct snp_report_resp)) return -EINVAL;
    struct snp_guest_request_ioctl io = {
        .msg_version = version,
        .req_data = (uintptr_t)request.data,
        .resp_data = (uintptr_t)response.data,
    };
    return ioctl(fd, SNP_GET_REPORT, &io) < 0 ? -errno : 0;
}
#else
int32_t knix_snp_open(struct knix_bytes path) {
    (void)path;
    return -ENOSYS;
}

int32_t knix_snp_device_mode(int32_t fd) {
    (void)fd;
    return -ENOSYS;
}

int32_t knix_snp_get_report(int32_t fd, uint8_t version, struct knix_bytes request, struct knix_bytes response) {
    (void)fd; (void)version; (void)request; (void)response;
    return -ENOSYS;
}
#endif
