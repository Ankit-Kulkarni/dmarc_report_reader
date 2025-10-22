// analyzer/analysis.go
package analyzer

import dmarc "DMARCReportAnalyzer/schema"

// AnalyzeExtractMetadata builds an AnalysisSummary with reporter & policy metadata populated.
func AnalyzeExtractMetadata(report *dmarc.FeedbackReport) *AnalysisSummary {
	s := &AnalysisSummary{
		Reporter: ReportMetadata{
			OrgName:        report.Reportmetadata.Orgname,
			OrgEmail:       report.Reportmetadata.Email,
			ReportID:       report.Reportmetadata.Reportid,
			Domain:         report.Policypublished.Domain,
			DateRangeBegin: report.Reportmetadata.Daterange.Begin,
			DateRangeEnd:   report.Reportmetadata.Daterange.End,
		},
		Policy: PolicyMetadata{
			Domain:          report.Policypublished.Domain,
			AlignmentDKIM:   string(report.Policypublished.Adkim),
			AlignmentSPF:    string(report.Policypublished.Aspf),
			Policy:          string(report.Policypublished.P),
			SubdomainPolicy: string(report.Policypublished.Sp),
			Percent:         report.Policypublished.Pct,
		},
		IPStats:       make(map[string]*IPStat),
		DomainStats:   make(map[string]*DomainStat),
		Categories:    make(map[MessageCategory]*CategoryStats),
		Dispositions:  DispositionCounts{},
		AuthResults:   AuthResultsStats{},
		TotalRecords:  0,
		UniqueIPs:     0,
		UniqueDomains: 0,
	}
	return s
}

// AnalyzeAggregateBasics iterates records and builds basic per-IP and per-domain aggregates.
// It updates TotalRecords, IPStats (message counts + domain set), and DomainStats (message counts + IP set).
func AnalyzeAggregateBasics(report *dmarc.FeedbackReport, sum *AnalysisSummary) {
	if report == nil || sum == nil {
		return
	}
	for _, rec := range report.Record {
		sum.TotalRecords++

		ip := string(rec.Row.Sourceip)
		domain := rec.Identifiers.Headerfrom
		msgCount := rec.Row.Count

		// IP-level
		ipStat := ensureIPStat(sum.IPStats, ip)
		ipStat.Count += msgCount
		if ipStat.Domains == nil {
			ipStat.Domains = make(StringSet)
		}
		ipStat.Domains[domain] = struct{}{}
		if ipStat.Dispositions == nil {
			ipStat.Dispositions = make(map[string]int)
		}

		// Domain-level
		dStat := ensureDomainStat(sum.DomainStats, domain)
		dStat.RecordCount += msgCount
		if dStat.IPs == nil {
			dStat.IPs = make(StringSet)
		}
		dStat.IPs[ip] = struct{}{}
		if dStat.Dispositions == nil {
			dStat.Dispositions = make(map[string]int)
		}
	}

	// Derive uniques
	sum.UniqueIPs = len(sum.IPStats)
	sum.UniqueDomains = len(sum.DomainStats)
}

func ensureIPStat(m map[string]*IPStat, ip string) *IPStat {
	if s, ok := m[ip]; ok {
		return s
	}
	ns := &IPStat{
		Domains:      make(StringSet),
		Dispositions: make(map[string]int),
	}
	m[ip] = ns
	return ns
}

func ensureDomainStat(m map[string]*DomainStat, domain string) *DomainStat {
	if s, ok := m[domain]; ok {
		return s
	}
	ns := &DomainStat{
		IPs:          make(StringSet),
		Dispositions: make(map[string]int),
	}
	m[domain] = ns
	return ns
}

// We derive overall summary metrics after main aggregation.
// It ensures counts are consistent, computes unique IP/domain totals, and prepares
// derived statistics like percentages or coverage ratios (reserved for later).
func AnalyzeFinalize(sum *AnalysisSummary) {
	if sum == nil {
		return
	}

	// Derive unique counts
	sum.UniqueIPs = len(sum.IPStats)
	sum.UniqueDomains = len(sum.DomainStats)

	// Sync convenience counts with Dispositions
	sum.NoneCount = sum.Dispositions.None
	sum.RejectCount = sum.Dispositions.Reject
	sum.QuarantineCount = sum.Dispositions.Quarantine

	// (Optional) sanity normalization for missing maps
	if sum.Categories == nil {
		sum.Categories = make(map[MessageCategory]*CategoryStats)
	}
	if sum.IPStats == nil {
		sum.IPStats = make(map[string]*IPStat)
	}
	if sum.DomainStats == nil {
		sum.DomainStats = make(map[string]*DomainStat)
	}
}

// Analyze runs the full DMARC report analysis workflow.
func Analyze(report *AnalysisResult) *AnalysisSummary {
	if report == nil || report.Report == nil {
		return nil
	}

	summary := AnalyzeExtractMetadata(report.Report)
	AnalyzeAggregateBasics(report.Report, summary)
	AnalyzeAuthAndPolicy(report.Report, summary)
	AnalyzeFinalize(summary)

	report.Summary = *summary
	return summary
}
