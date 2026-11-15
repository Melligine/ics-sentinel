# Detection rules
The detection module compares parsed Modbus requests against the data stored in the baseline in order to identify unusual or potentially malicious activity. It contains 3 different rules: unauthorised sources, unexpected function code, and malformed frames. Each rule either returns an alert when triggered or returns a `None` if it didn't detect anything. The detection rules only detect requests and not responses.

The reasoning behind the selection of detection rules is in ADR-007 (`docs/decisions.md`).

## Unauthorised source
Checks if the source IP address of a request is saved in the baselines `sources` list. If not, it then generates an alert explaining why.

## Unexpected function code
Checks if the function code used within the request is saved in the baseline for that communication pair. If not it then generates an alert explaining why. The rule skips communication pairs that are not found in the baseline.

## Malformed frame
Checks if the Modbus request contains a malformed frame and if so it then generates an alert explaining why along with the specific malformed reason.

## Alert format
Each detection rule alert contains four separate fields for the alerts:

- rule: States the detection rule that was triggered.
- severity: Indicates how severe the threat is.
- message: The parsed message that triggered the alert.
- reason: Explains why the alert was generated.

## Limitations
- An attacker could use a source IP that is already in the baseline list and therefore would be able to bypass the unauthorised source detection rule.
- An attacker could use a function code that is already in the baseline list and therefore would be able to bypass the unexpected function code rule.
- Sending a well-formed message wouldn't activate the malformed frame rule even if it contains malicious activity.
- There are only 3 detection rules and therefore many unusual and malicious activities can bypass detection by avoiding one of the 3 rules.
- Detection depends entirely on the quality and how extensive the baseline itself is since a small baseline could allow traffic that should otherwise be detected.
- The baseline was trained using only a short capture. Using a bigger baseline would be able to detect more unusual activity and therefore reduce the amount of false positives.