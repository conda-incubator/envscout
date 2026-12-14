// Package progress carries optional work updates without formatting or I/O policy.
package progress

import "context"

// Phase names a step in a scan, discovery, or lint operation.
type Phase string

// Phases are shared across directory and image operations.
const (
	Load       Phase = "load"
	Discovery  Phase = "discovery"
	SBOM       Phase = "sbom"
	Inspection Phase = "inspection"
	Evaluation Phase = "evaluation"
)

// Counts measures completed attempts against a known total.
type Counts struct{ Completed, Total int }

// Reporter receives synchronous updates from the operation that owns the work.
type Reporter func(phase Phase, counts *Counts)

type reporterKey struct{}

// WithReporter attaches a reporter to the operation's context.
func WithReporter(ctx context.Context, report Reporter) context.Context {
	return context.WithValue(ctx, reporterKey{}, report)
}

// FromContext returns the optional reporter; a nil reporter ignores updates.
func FromContext(ctx context.Context) Reporter {
	report, _ := ctx.Value(reporterKey{}).(Reporter)
	return report
}

// Start reports a phase with no known total.
func (r Reporter) Start(phase Phase) {
	if r != nil {
		r(phase, nil)
	}
}

// Count reports a phase with a known total, including the initial zero count.
func (r Reporter) Count(phase Phase, completed, total int) {
	if r != nil {
		r(phase, &Counts{Completed: completed, Total: total})
	}
}
