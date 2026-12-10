---
"@authtempo/core": minor
---

The signal of a canary trip is now sent at least one time. In 0.6.0 a stop of the process after the writes of a trip, and before its signal, lost that signal. The signal is the receipt, the event, the hook call, and the mail.

Breaking: `SweepResult` gains the required keys `agentTripSignals` and `agentTripSignalsLeft`. A test double of `SweepResult` needs them.

A trip writes the signal that it owes on its grant row before its action: `tripDueAt` and `tripOwed`. After its last signal step, it clears both. This applies to each credential trip that is not a repeat. It applies to a decoy call with `onTrip` `"end"` or `"read-only"` when the action can still change the grant. Each other decoy call signals at most one time, as in 0.6.0. A second trip on a grant that already owes a signal writes nothing owed, and it signals as in 0.6.0. So when two trips on one grant come inside the resend time, a stop of the process can lose the signal of the second.

A new sweep step sends each owed signal past its due time. It takes the row with a lease, runs the action of the trip again, and runs the signal steps. The action is the `onTrip` that the trip applied, not the `onTrip` of the config at the sweep. The hook gets the time of the trip, and the mark of a canary gets the time of the trip too. The sweep sends the mail of each owed trip, also of a decoy call. The step runs while `agents` and `agents.canary` are on. With `agents.canary: false`, the owed rows stay until their grant rows go. `agentTripSignals` counts the signals that the step sent. `agentTripSignalsLeft` is true when the step had no room in `callBudget`, read a full page, or stopped. It is false while `agents` or `agents.canary` is off. The `sweep` event gets the same two fields. A storage fault of the step emits `sweep.agent_trip_signals_stopped`, and the later steps still run.

Each signal step runs at least one time. A step that runs and fails emits its fault event, and it does not run again. So a mail that the mail port refuses is lost, as in 0.6.0, and `notice.mail_failed` counts it. The owed fields guard a stop of the process and a storage fault between the steps. So after a fault, a receipt, a hook call, or a mail of a trip can come two times. A hook or a mail port that runs longer than the resend time can also cause a second signal. Make `hooks.agents.tripped` fast, and key its work on `grantId` and `at`.

In the sweep, the hook and each step of the mail have a wait bound of 10 seconds. Past it, the step counts as a fault, and the sweep goes on. The trip of a request keeps its wait, as in 0.6.0. When the person cleared the taint before the signal came, a resend with `"read-only"` taints the grant again. A row whose owed fields have an unknown form gets the two fields cleared, with the event `agents.trip_failed`.

Each trip that owes its signal sends two more updates of the grant row: the owed write and the clear. While `agents.canary` is on, each sweep sends one more read.
