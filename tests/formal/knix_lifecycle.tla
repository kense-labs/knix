---- MODULE knix_lifecycle ----
EXTENDS Naturals, FiniteSets

(*
 * Formal TLA+ state machine for knix execution lifecycle & warm worker safety:
 *  - Serialized guest thread execution (at most 1 running thread per address space
 *    so futex compare-and-park and guest memory validation have a single ordering).
 *  - CLONE_PARENT / process-group reaping: controller is sole parent/tracer; zero
 *    orphan or zombie tasks survive after controller teardown.
 *  - KNIXW1 warm worker sealing: once sealed to a sandbox profile, a worker NEVER
 *    executes a request with a mismatched profile or stale ELF generation.
 *)

CONSTANTS Threads, Profiles

VARIABLES
    ctrl_state,     \* "idle" | "running" | "teardown" | "done"
    sealed_profile, \* 0 (unsealed) or element of Profiles
    active_profile, \* 0 or element of Profiles
    disk_gen,       \* Nat: 1..2
    worker_gen,     \* Nat: 0..2
    thr_state,      \* [Threads -> "none" | "runnable" | "running" | "parked" | "zombie" | "reaped"]
    timeout_fired   \* BOOLEAN

vars == <<ctrl_state, sealed_profile, active_profile, disk_gen, worker_gen, thr_state, timeout_fired>>

Init ==
    /\ ctrl_state = "idle"
    /\ sealed_profile = 0
    /\ active_profile = 0
    /\ disk_gen = 1
    /\ worker_gen = 0
    /\ thr_state = [t \in Threads |-> "none"]
    /\ timeout_fired = FALSE

StartJob(p, t0) ==
    /\ ctrl_state = "idle"
    /\ p \in Profiles
    /\ t0 \in Threads
    /\ (sealed_profile = 0 \/ sealed_profile = p)
    /\ (worker_gen = 0 \/ worker_gen = disk_gen)
    /\ ctrl_state' = "running"
    /\ sealed_profile' = IF sealed_profile = 0 THEN p ELSE sealed_profile
    /\ active_profile' = p
    /\ worker_gen' = IF worker_gen = 0 THEN disk_gen ELSE worker_gen
    /\ thr_state' = [t \in Threads |-> IF t = t0 THEN "runnable" ELSE "none"]
    /\ timeout_fired' = FALSE
    /\ UNCHANGED <<disk_gen>>

BumpDiskElf ==
    /\ disk_gen < 2
    /\ disk_gen' = disk_gen + 1
    /\ UNCHANGED <<ctrl_state, sealed_profile, active_profile, worker_gen, thr_state, timeout_fired>>

\* Respawn worker when sealed profile or disk generation no longer matches.
RespawnIdleWorker ==
    /\ ctrl_state = "idle"
    /\ sealed_profile # 0
    /\ sealed_profile' = 0
    /\ worker_gen' = 0
    /\ UNCHANGED <<ctrl_state, active_profile, disk_gen, thr_state, timeout_fired>>

\* Scheduler resumes at most ONE runnable guest thread at a time.
ScheduleThread(t) ==
    /\ ctrl_state = "running"
    /\ thr_state[t] = "runnable"
    /\ \A other \in Threads : thr_state[other] # "running"
    /\ thr_state' = [thr_state EXCEPT ![t] = "running"]
    /\ UNCHANGED <<ctrl_state, sealed_profile, active_profile, disk_gen, worker_gen, timeout_fired>>

PreemptThread(t) ==
    /\ ctrl_state = "running"
    /\ thr_state[t] = "running"
    /\ thr_state' = [thr_state EXCEPT ![t] = "runnable"]
    /\ UNCHANGED <<ctrl_state, sealed_profile, active_profile, disk_gen, worker_gen, timeout_fired>>

ParkOnFutex(t) ==
    /\ ctrl_state = "running"
    /\ thr_state[t] = "running"
    /\ thr_state' = [thr_state EXCEPT ![t] = "parked"]
    /\ UNCHANGED <<ctrl_state, sealed_profile, active_profile, disk_gen, worker_gen, timeout_fired>>

WakeFutex(t) ==
    /\ ctrl_state = "running"
    /\ thr_state[t] = "parked"
    /\ thr_state' = [thr_state EXCEPT ![t] = "runnable"]
    /\ UNCHANGED <<ctrl_state, sealed_profile, active_profile, disk_gen, worker_gen, timeout_fired>>

CloneThread(parent, child) ==
    /\ ctrl_state = "running"
    /\ thr_state[parent] = "running"
    /\ child # parent
    /\ thr_state[child] = "none"
    /\ thr_state' = [thr_state EXCEPT ![child] = "runnable"]
    /\ UNCHANGED <<ctrl_state, sealed_profile, active_profile, disk_gen, worker_gen, timeout_fired>>

ThreadExit(t) ==
    /\ ctrl_state = "running"
    /\ thr_state[t] = "running"
    /\ thr_state' = [thr_state EXCEPT ![t] = "zombie"]
    /\ UNCHANGED <<ctrl_state, sealed_profile, active_profile, disk_gen, worker_gen, timeout_fired>>

ReapZombie(t) ==
    /\ ctrl_state \in {"running", "teardown"}
    /\ thr_state[t] = "zombie"
    /\ thr_state' = [thr_state EXCEPT ![t] = "reaped"]
    /\ UNCHANGED <<ctrl_state, sealed_profile, active_profile, disk_gen, worker_gen, timeout_fired>>

TriggerTimeout ==
    /\ ctrl_state = "running"
    /\ timeout_fired' = TRUE
    /\ ctrl_state' = "teardown"
    /\ thr_state' = [t \in Threads |->
        IF thr_state[t] \in {"runnable", "running", "parked"} THEN "zombie" ELSE thr_state[t]]
    /\ UNCHANGED <<sealed_profile, active_profile, disk_gen, worker_gen>>

BeginNaturalTeardown ==
    /\ ctrl_state = "running"
    /\ \A t \in Threads : thr_state[t] \in {"none", "zombie", "reaped"}
    /\ ctrl_state' = "teardown"
    /\ UNCHANGED <<sealed_profile, active_profile, disk_gen, worker_gen, thr_state, timeout_fired>>

FinishTeardown ==
    /\ ctrl_state = "teardown"
    /\ \A t \in Threads : thr_state[t] \in {"none", "reaped"}
    /\ ctrl_state' = "idle"
    /\ active_profile' = 0
    /\ thr_state' = [t \in Threads |-> "none"]
    /\ timeout_fired' = FALSE
    /\ UNCHANGED <<sealed_profile, disk_gen, worker_gen>>

Next ==
    \/ BumpDiskElf
    \/ RespawnIdleWorker
    \/ TriggerTimeout
    \/ BeginNaturalTeardown
    \/ FinishTeardown
    \/ \E p \in Profiles, t0 \in Threads : StartJob(p, t0)
    \/ \E t \in Threads : ScheduleThread(t) \/ PreemptThread(t) \/ ParkOnFutex(t) \/ WakeFutex(t) \/ ThreadExit(t) \/ ReapZombie(t)
    \/ \E p, c \in Threads : CloneThread(p, c)

Spec == Init /\ [][Next]_vars

\* --- SAFETY INVARIANTS ---

\* 1. At most one guest thread runs concurrently (guarantees serialized futex & memory validation).
InvSingleRunningThread ==
    Cardinality({t \in Threads : thr_state[t] = "running"}) <= 1

\* 2. Sealed worker NEVER executes a mismatched sandbox profile.
InvSealedProfileMatch ==
    (ctrl_state = "running") => (sealed_profile = active_profile /\ active_profile # 0)

\* 3. Idle controller has zero live or zombie guest threads (zero orphan/zombie leaks).
InvZeroLeaksWhenIdle ==
    (ctrl_state = "idle") => (\A t \in Threads : thr_state[t] = "none")

\* 4. Timeout teardown kills all active/parked threads before reaping.
InvTeardownNoLiveThreads ==
    (ctrl_state = "teardown") => (\A t \in Threads : thr_state[t] \notin {"runnable", "running", "parked"})

Safety ==
    /\ InvSingleRunningThread
    /\ InvSealedProfileMatch
    /\ InvZeroLeaksWhenIdle
    /\ InvTeardownNoLiveThreads
====
