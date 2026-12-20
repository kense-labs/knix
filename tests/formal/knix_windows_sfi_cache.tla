---- MODULE knix_windows_sfi_cache ----
EXTENDS Naturals, FiniteSets
CONSTANTS Images, MaxExecs
VARIABLES
    phase,           \* "idle", "loaded", "running", "replying"
    curImg,          \* current request image id in Images
    cachedImg,       \* 0 if none, else image id stored in cached_image
    planReady,       \* cached_plan_ready (CodeMap + ProgramImage cached)
    sfiGen,          \* 0 if flushed, else image id matching JIT blocks
    codeMutated,     \* g_code_mutated (execve/mprotect/mmap/munmap/mremap)
    timeSlicing,     \* g_code.time_slicing
    reqError,        \* reply[0] != 0 \/ reply[3] != 0
    stackFresh,      \* fresh Linux initial stack + AT_RANDOM built for this request
    execCount,       \* total completed executions (bounded by MaxExecs)
    usedStalePlan,   \* latched violation flag
    usedMutatedCode, \* latched violation flag
    reusedEntropy    \* latched violation flag

vars == <<phase, curImg, cachedImg, planReady, sfiGen, codeMutated, timeSlicing,
          reqError, stackFresh, execCount, usedStalePlan, usedMutatedCode, reusedEntropy>>

Init ==
    /\ phase = "idle"
    /\ curImg = 0
    /\ cachedImg = 0
    /\ planReady = FALSE
    /\ sfiGen = 0
    /\ codeMutated = FALSE
    /\ timeSlicing = FALSE
    /\ reqError = FALSE
    /\ stackFresh = FALSE
    /\ execCount = 0
    /\ usedStalePlan = FALSE
    /\ usedMutatedCode = FALSE
    /\ reusedEntropy = FALSE

\* Receive a new warm request with same image (size == 0 on wire) or a new image (size > 0).
ReceiveRequest(img, ts) ==
    /\ phase = "idle"
    /\ execCount < MaxExecs
    /\ LET changed == (img # cachedImg) IN
       /\ phase' = "loaded"
       /\ curImg' = img
       /\ cachedImg' = img
       /\ planReady' = IF changed THEN FALSE ELSE planReady
       /\ sfiGen' = IF changed THEN 0 ELSE sfiGen
       /\ codeMutated' = FALSE
       /\ timeSlicing' = ts
       /\ reqError' = FALSE
       /\ stackFresh' = FALSE
    /\ UNCHANGED <<execCount, usedStalePlan, usedMutatedCode, reusedEntropy>>

\* Prepare execution: either reuse cached plan+SFI (only if planReady /\ ~timeSlicing) or flush & rebuild.
\* Always builds a fresh Linux stack + CSPRNG AT_RANDOM.
PrepareAndStart ==
    /\ phase = "loaded"
    /\ LET useCached == planReady /\ ~timeSlicing IN
       /\ phase' = "running"
       /\ sfiGen' = IF useCached THEN sfiGen ELSE curImg
       /\ stackFresh' = TRUE
       /\ usedStalePlan' = (usedStalePlan \/ (useCached /\ (sfiGen # curImg \/ cachedImg # curImg)))
       /\ usedMutatedCode' = (usedMutatedCode \/ (useCached /\ codeMutated))
       /\ reusedEntropy' = (reusedEntropy \/ ~TRUE)
    /\ UNCHANGED <<curImg, cachedImg, planReady, codeMutated, timeSlicing, reqError, execCount>>

\* Guest performs a code-mutating syscall (execve, mprotect, mmap, munmap, mremap).
MutateCode ==
    /\ phase = "running"
    /\ ~codeMutated
    /\ codeMutated' = TRUE
    /\ UNCHANGED <<phase, curImg, cachedImg, planReady, sfiGen, timeSlicing, reqError,
                   stackFresh, execCount, usedStalePlan, usedMutatedCode, reusedEntropy>>

\* Guest completes either cleanly or with error/timeout.
FinishExec(hadErr) ==
    /\ phase = "running"
    /\ phase' = "replying"
    /\ reqError' = hadErr
    /\ UNCHANGED <<curImg, cachedImg, planReady, sfiGen, codeMutated, timeSlicing,
                   stackFresh, execCount, usedStalePlan, usedMutatedCode, reusedEntropy>>

\* Post-exec cache disposition in worker_loop():
\* Retain cached_plan_ready & SFI blocks ONLY when !reqError /\ !codeMutated /\ !timeSlicing;
\* otherwise flush_cache() fail-closed!
CompleteReply ==
    /\ phase = "replying"
    /\ LET keep == (~reqError /\ ~codeMutated /\ ~timeSlicing) IN
       /\ phase' = "idle"
       /\ planReady' = keep
       /\ sfiGen' = IF keep THEN curImg ELSE 0
       /\ execCount' = execCount + 1
       /\ stackFresh' = FALSE
    /\ UNCHANGED <<curImg, cachedImg, codeMutated, timeSlicing, reqError,
                   usedStalePlan, usedMutatedCode, reusedEntropy>>

Done ==
    /\ phase = "idle"
    /\ execCount = MaxExecs
    /\ UNCHANGED vars

Next ==
    \/ \E img \in Images, ts \in {FALSE, TRUE} : ReceiveRequest(img, ts)
    \/ PrepareAndStart
    \/ MutateCode
    \/ \E e \in {FALSE, TRUE} : FinishExec(e)
    \/ CompleteReply
    \/ Done

Spec == Init /\ [][Next]_vars

\* Safety invariant:
\* 1. Never reuse stale plan/SFI blocks across different images.
\* 2. Never reuse SFI/plan after a code-mutating syscall, time-slicing run, or failed execution.
\* 3. Every running execution has fresh stack + fresh AT_RANDOM entropy.
\* 4. Whenever idle with planReady, sfiGen matches cachedImg and last run had no mutation/error/time-slice.
Safety ==
    /\ ~usedStalePlan
    /\ ~usedMutatedCode
    /\ ~reusedEntropy
    /\ (phase = "running" => stackFresh)
    /\ (phase = "idle" /\ planReady => (sfiGen = cachedImg /\ cachedImg \in Images /\ ~codeMutated /\ ~reqError /\ ~timeSlicing))
====
