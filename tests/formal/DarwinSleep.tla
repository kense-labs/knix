---- MODULE DarwinSleep ----
EXTENDS Naturals
\* Equal priority, one sibling ready to run, clock advances at dispatch.
Limit == 3
VARIABLES clock, deadline, ran, woke
vars == <<clock,deadline,ran,woke>>
Init == /\ clock = 0 /\ deadline \in 1..Limit /\ ran = FALSE /\ woke = FALSE
Step ==
    /\ ~woke
    /\ IF ~ran THEN
          /\ ran' = TRUE /\ UNCHANGED <<clock,deadline,woke>>
       ELSE IF clock >= deadline THEN
          /\ woke' = TRUE /\ UNCHANGED <<clock,deadline,ran>>
       ELSE
          /\ clock' = clock + 1 /\ UNCHANGED <<ran,deadline,woke>>
Spec == Init /\ [][Step \/ (woke /\ UNCHANGED vars)]_vars /\ WF_vars(Step)
NoEarlyWake == woke => clock >= deadline
SiblingProgress == clock > 0 => ran
Resume == <>woke
====
