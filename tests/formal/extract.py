"""Extract complete generated definitions, retaining their K source locations."""
from pathlib import Path
import re
import sys

controller = sys.argv[2:] == ["--controller"]
source = Path(sys.argv[1]).read_text()


def unique(pattern):
    matches = re.findall(pattern, source, re.M | re.S)
    if len(matches) != 1:
        raise ValueError(f"expected one match for {pattern}, found {len(matches)}")
    return matches[0]


print("""
typedef unsigned char uint8_t, k_u8;
typedef unsigned short uint16_t, k_u16;
typedef unsigned int uint32_t, k_u32;
typedef unsigned long long uint64_t, k_u64;
typedef long long int64_t, k_i64;
typedef struct { uint8_t d[32]; } a32_u8;
#define K_INLINE inline
#define K_UNREACHABLE(...) __CPROVER_assert(0,"unreachable")
#define k_abort(...) __CPROVER_assert(0,"capacity abort")
""")
if not controller:
    print("""
#define K_RANGE_U(v, hi, ...) checked_range((v), (hi))
static uint64_t checked_range(uint64_t v, uint64_t hi) {
    __CPROVER_assert(v <= hi, "unsigned conversion in range");
    return v;
}
""")
for op in ("add", "sub", "shl", "shr"):
    print(unique(rf"^static uint64_t k_{op}_u64\([^\n]+"))
for module, types in {
    "limit_calls": "SchedulingGrant",
    "execution": "GuestAddress LoadSegment PageRange LoadPlan",
    "limits": "Resource LimitError Limit Limits",
    "policy": "GrantSet CredentialIds Credentials CredentialOperation CredentialChange CredentialResult",
    "snapshot_domain": "SnapshotError SnapshotHeader",
}.items():
    if controller and module == "snapshot_domain":
        continue
    for name in types.split():
        symbol = unique(rf"^struct (knix_{module}_{name}_g\d+) \{{")
        print(f"#define {name} {symbol}")
        if name in ("Resource", "LimitError", "CredentialOperation", "CredentialResult", "SnapshotError"):
            print(unique(rf"^enum \{{\n    {symbol}_[^}}]+\}};"))
        if name == "LoadPlan":
            print(unique(r"^typedef struct \{ [^\n]+ l32_knix_execution_LoadSegment_g\d+;"))
        print(f"typedef struct {symbol} {symbol};")
        print(unique(rf"^struct {symbol} \{{.*?^\}};"))
        print(f"typedef {symbol} *r_{symbol};")

for name in (
    "knix_limit_calls_pack_grant", "knix_limit_calls_unpack_grant",
    "k_eq_knix_policy_CredentialIds", "k_eq_knix_policy_CredentialOperation",
    "knix_policy_values_contain", "knix_policy_update_ids", "knix_policy_change_credentials",
    "knix_policy_permits_stream", "k_eq_knix_limits_Resource",
    "knix_limits_current", "knix_limits_change",
    "knix_execution_within", "knix_execution_valid_permissions",
    "knix_execution_page_range", "knix_execution_overlaps", "knix_execution_add_segment",
    "knix_snapshot_domain_is_supported_arch", "knix_snapshot_domain_validate_header",
    "knix_snapshot_domain_validate_page_entry", "knix_snapshot_domain_validate_fd_kind",
    "knix_snapshot_domain_validate_restore_order",
):
    if controller and name in {
        "knix_limit_calls_pack_grant", "knix_limit_calls_unpack_grant",
        "knix_policy_values_contain", "knix_policy_permits_stream",
        "k_eq_knix_limits_Resource", "knix_limits_current", "knix_limits_change",
        "knix_execution_valid_permissions", "knix_execution_overlaps",
        "knix_snapshot_domain_is_supported_arch", "knix_snapshot_domain_validate_header",
        "knix_snapshot_domain_validate_page_entry", "knix_snapshot_domain_validate_fd_kind",
        "knix_snapshot_domain_validate_restore_order",
    }:
        continue  # Inlined or absent in optimized controllers.
    symbol = unique(rf"^static (?:K_INLINE )?\w+ ({name}_g\d+)\([^\n]*\) \{{")
    print(f"#define {name} {symbol}")
    print(unique(rf"^static (?:K_INLINE )?\w+ {symbol}\([^\n]*\) \{{.*?^\}}"))
