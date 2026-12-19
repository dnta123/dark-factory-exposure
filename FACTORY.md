# Factory Design

## Seats & Ownership
- **coordinator**: Sequences stages, pastes full specifications into handoffs, and tracks completion.
- **implementer**: Builds and extends each stage folder, maintains container builds, and commits changes.
- **reviewer**: Independently executes the verification harness and rejects regressions with log evidence.

## Design Choices & Failure Handling
- Each stage is built by copying the prior stage forward so earlier stages remain immutable.
- Failed checks are routed back from reviewer to implementer with concrete failure logs before advancing.
- Containerized isolated checks are used to verify zero runtime external network dependencies.
