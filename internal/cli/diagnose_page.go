package cli

// The page can contain no checks, or just one normal check despite a gap
// elsewhere. Preserve the status of the full observation on every page.
type diagnosisPage struct {
	diagnosticResult
	status string
}

func (p diagnosisPage) ResultStatus() string { return p.status }

// Page all unbounded details in a single, stable order. Summary, endpoint
// conclusions and next steps remain available on every page.
func (a *app) writeDiagnosis(o *outFlags, d diagnosticResult) error {
	if !o.paged() {
		return a.invocation.WriteResult(d, a.freshness)
	}
	status := d.ResultStatus()
	total := len(d.Issues) + len(d.Checks)
	if d.Review != nil {
		total += len(d.Review.Changes)
	}
	if d.Path != nil {
		total += len(d.Path.Hops) + len(d.Path.FromBranches) + len(d.Path.Routes) + len(d.Path.ToBranches)
	}
	for _, l := range d.Locations {
		total += len(l.Candidates)
	}
	start, end, page := o.page(total, true)
	window := func(n int) (int, int) {
		i, j := min(start, n), min(end, n)
		start -= i
		end -= j
		return i, j
	}
	i, j := window(len(d.Issues))
	d.Issues = d.Issues[i:j]
	if d.Review != nil {
		i, j = window(len(d.Review.Changes))
		d.Review.Changes = d.Review.Changes[i:j]
	}
	for idx, l := range d.Locations {
		i, j = window(len(l.Candidates))
		d.Locations[idx].Candidates = l.Candidates[i:j]
	}
	if d.Path != nil {
		i, j = window(len(d.Path.Hops))
		d.Path.Hops = d.Path.Hops[i:j]
		i, j = window(len(d.Path.FromBranches))
		d.Path.FromBranches = d.Path.FromBranches[i:j]
		i, j = window(len(d.Path.Routes))
		d.Path.Routes = d.Path.Routes[i:j]
		i, j = window(len(d.Path.ToBranches))
		d.Path.ToBranches = d.Path.ToBranches[i:j]
	}
	i, j = window(len(d.Checks))
	d.Checks = d.Checks[i:j]
	return a.invocation.WriteResult(diagnosisPage{d, status}, struct {
		*queryFreshness
		Page pageMetadata `json:"page"`
	}{a.freshness, page})
}
