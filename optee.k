import knix_core from "./src";
import knix_core.application.optee_admission;
import knix_core.shim.optee;

export "TA_CreateEntryPoint" fn create() -> u32 { return 0; }
export "TA_DestroyEntryPoint" fn destroy() {}
export "TA_CloseSessionEntryPoint" fn close_session(session: u64) {}

export "TA_OpenSessionEntryPoint" fn open_session(types: u32, params: const knix_tee_abi::AdmissionParams&,
                                                 session: u64&) -> u32 {
    session = 0;
    if types != 0 { return knix_tee_abi::BAD_PARAMETERS; }
    return 0;
}

export "TA_InvokeCommandEntryPoint" fn invoke(session: u64, command: u32, types: u32,
                                              params: knix_tee_abi::AdmissionParams&) -> u32 {
    return knix_tee_admission::admit(command, types, params);
}
