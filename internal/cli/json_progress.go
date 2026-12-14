package cli

import (
	"encoding/json"
	"io"

	"github.com/conda-incubator/envscout/internal/progress"
)

const progressPrefix = "ENVSCOUT_PROGRESS "

func jsonProgress(out io.Writer) progress.Reporter {
	p := newPrinter(out)
	return func(phase progress.Phase, counts *progress.Counts) {
		if p.Err() != nil {
			return
		}
		event := struct {
			Version   int            `json:"v"`
			Phase     progress.Phase `json:"phase"`
			Completed *int           `json:"completed"`
			Total     *int           `json:"total"`
		}{Version: 1, Phase: phase}
		if counts != nil {
			event.Completed, event.Total = &counts.Completed, &counts.Total
		}
		data, _ := json.Marshal(event) // The event contains only strings and integers.
		// Progress is best effort. A write failure stops events, not the operation.
		p.write(progressPrefix + string(data) + "\n")
	}
}
