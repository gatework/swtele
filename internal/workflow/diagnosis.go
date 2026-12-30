package workflow

import (
	"github.com/gatework/swtele/diagnosis"
)

// DiagnosticSamples carries the same current and previous coverage masks as
// the rule engine. An empty port requests a device-level assessment.
func (a *App) DiagnosticSamples(assessments []DeviceAssessment, scope map[string][]string) []diagnosis.Sample {
	var samples []diagnosis.Sample
	for _, da := range assessments {
		d := da.Device
		s := diagnosis.Sample{Device: d, Previous: da.Prev, Coverage: da.coverage}
		if a.Dimensions != nil {
			s.Profile = a.Dimensions(d.Identity.Platform)
		}
		for _, port := range scope[d.Identity.Mgmt.String()] {
			s.Port = port
			samples = append(samples, s)
		}
	}
	return samples
}
