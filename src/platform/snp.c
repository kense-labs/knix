#define _GNU_SOURCE
#include "slices.h"

#include <errno.h>

#if defined(__linux__) && defined(__x86_64__)
#include <fcntl.h>
#include <linux/sev-guest.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

int32_t knix_snp_request(struct knix_bytes challenge, struct knix_bytes response) {
    struct snp_report_req request = {0};
    struct snp_report_resp reply = {0};
    if (!challenge.data || !response.data || challenge.len != (int64_t)sizeof(request.user_data) ||
        response.len != (int64_t)sizeof(reply.data)) return -EINVAL;
    memcpy(request.user_data, challenge.data, sizeof(request.user_data));
    struct snp_guest_request_ioctl io = {
        .msg_version = 1,
        .req_data = (uintptr_t)&request,
        .resp_data = (uintptr_t)&reply,
    };
    int fd = open("/dev/sev-guest", O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -errno;
    struct stat info;
    int status = 0;
    if (fstat(fd, &info) < 0) status = -errno;
    else if (!S_ISCHR(info.st_mode)) status = -ENODEV;
    else if (ioctl(fd, SNP_GET_REPORT, &io) < 0) status = -errno;
    close(fd);
    if (status == 0) memcpy(response.data, reply.data, sizeof(reply.data));
    return status;
}
#else
int32_t knix_snp_request(struct knix_bytes challenge, struct knix_bytes response) {
    (void)challenge;
    (void)response;
    return -ENOSYS;
}
#endif
