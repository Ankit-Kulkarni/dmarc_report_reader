package utils_test

import (
	"DMARCReportAnalyzer/analyzer"
	dmarc "DMARCReportAnalyzer/schema"
	"DMARCReportAnalyzer/utils"
	"testing"
)

func TestPrintReportSummary(t *testing.T) {
	tests := []struct {
		name string // description of this test case
		// Named input parameters for target function.
		report *dmarc.FeedbackReport
	}{
		{
			name: "valid report with single record",
			report: &dmarc.FeedbackReport{
				Reportmetadata: dmarc.ReportMetadataType{
					Orgname:  "Example Corp",
					Email:    "dmarc@example.com",
					Reportid: "12345",
					Daterange: dmarc.DateRangeType{
						Begin: 1640995200,
						End:   1641081600,
					},
				},
				Policypublished: dmarc.PolicyPublishedType{
					Domain: "example.com",
					Adkim:  "r",
					Aspf:   "r",
					P:      "quarantine",
					Sp:     "quarantine",
					Pct:    100,
				},
				Record: []dmarc.RecordType{
					{
						Row: dmarc.RowType{
							Sourceip: "192.168.1.1",
							Count:    5,
							Policyevaluated: dmarc.PolicyEvaluatedType{
								Disposition: "none",
								Dkim:        "pass",
								Spf:         "pass",
							},
						},
						Identifiers: dmarc.IdentifierType{
							Headerfrom: "example.com",
						},
						Authresults: dmarc.AuthResultType{
							Spf: []dmarc.SPFAuthResultType{
								{
									Domain: "example.com",
									Result: "pass",
								},
							},
							Dkim: []dmarc.DKIMAuthResultType{
								{
									Domain: "example.com",
									Result: "pass",
								},
							},
						},
					},
				},
			},
		},
		{
			name: "valid report with multiple records",
			report: &dmarc.FeedbackReport{
				Reportmetadata: dmarc.ReportMetadataType{
					Orgname:  "Test Organization",
					Email:    "reports@test.org",
					Reportid: "67890",
					Daterange: dmarc.DateRangeType{
						Begin: 1640995200,
						End:   1641081600,
					},
				},
				Policypublished: dmarc.PolicyPublishedType{
					Domain: "test.org",
					Adkim:  "s",
					Aspf:   "s",
					P:      "reject",
					Sp:     "reject",
					Pct:    100,
				},
				Record: []dmarc.RecordType{
					{
						Row: dmarc.RowType{
							Sourceip: "10.0.0.1",
							Count:    3,
							Policyevaluated: dmarc.PolicyEvaluatedType{
								Disposition: "quarantine",
								Dkim:        "fail",
								Spf:         "pass",
							},
						},
						Identifiers: dmarc.IdentifierType{
							Headerfrom: "test.org",
						},
						Authresults: dmarc.AuthResultType{
							Spf: []dmarc.SPFAuthResultType{
								{
									Domain: "test.org",
									Result: "pass",
								},
							},
							Dkim: []dmarc.DKIMAuthResultType{
								{
									Domain: "test.org",
									Result: "fail",
								},
							},
						},
					},
					{
						Row: dmarc.RowType{
							Sourceip: "172.16.0.1",
							Count:    7,
							Policyevaluated: dmarc.PolicyEvaluatedType{
								Disposition: "none",
								Dkim:        "pass",
								Spf:         "pass",
							},
						},
						Identifiers: dmarc.IdentifierType{
							Headerfrom: "test.org",
						},
						Authresults: dmarc.AuthResultType{
							Spf: []dmarc.SPFAuthResultType{
								{
									Domain: "test.org",
									Result: "pass",
								},
							},
							Dkim: []dmarc.DKIMAuthResultType{
								{
									Domain: "test.org",
									Result: "pass",
								},
							},
						},
					},
				},
			},
		},
		{
			name: "report with no records",
			report: &dmarc.FeedbackReport{
				Reportmetadata: dmarc.ReportMetadataType{
					Orgname:  "Empty Report Corp",
					Email:    "empty@example.com",
					Reportid: "empty123",
					Daterange: dmarc.DateRangeType{
						Begin: 1640995200,
						End:   1641081600,
					},
				},
				Policypublished: dmarc.PolicyPublishedType{
					Domain: "empty.com",
					Adkim:  "r",
					Aspf:   "r",
					P:      "none",
					Sp:     "none",
					Pct:    100,
				},
				Record: []dmarc.RecordType{},
			},
		},
		{
			name: "report with record missing DKIM results",
			report: &dmarc.FeedbackReport{
				Reportmetadata: dmarc.ReportMetadataType{
					Orgname:  "Minimal Corp",
					Email:    "minimal@example.com",
					Reportid: "minimal456",
					Daterange: dmarc.DateRangeType{
						Begin: 1640995200,
						End:   1641081600,
					},
				},
				Policypublished: dmarc.PolicyPublishedType{
					Domain: "minimal.com",
					Adkim:  "r",
					Aspf:   "r",
					P:      "none",
					Sp:     "none",
					Pct:    50,
				},
				Record: []dmarc.RecordType{
					{
						Row: dmarc.RowType{
							Sourceip: "203.0.113.1",
							Count:    1,
							Policyevaluated: dmarc.PolicyEvaluatedType{
								Disposition: "none",
								Dkim:        "fail",
								Spf:         "pass",
							},
						},
						Identifiers: dmarc.IdentifierType{
							Headerfrom: "minimal.com",
						},
						Authresults: dmarc.AuthResultType{
							Spf: []dmarc.SPFAuthResultType{
								{
									Domain: "minimal.com",
									Result: "pass",
								},
							},
							// No DKIM results
						},
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Since PrintReportSummary only prints to stdout and doesn't return anything,
			// we're mainly testing that it doesn't panic with various input scenarios
			utils.PrintReportSummary(tt.report)
		})
	}
}
func TestPrintAnalysisSummary(t *testing.T) {
	tests := []struct {
		name string
		sum  *analyzer.AnalysisSummary
	}{
		{
			name: "valid analysis summary",
			sum: &analyzer.AnalysisSummary{
				Reporter: analyzer.ReportMetadata{
					OrgName:        "Google Inc.",
					OrgEmail:       "noreply-dmarc-support@google.com",
					ReportID:       "15169_1640995200_1641081600",
					Domain:         "example.com",
					DateRangeBegin: 1640995200,
					DateRangeEnd:   1641081600,
				},
				Policy: analyzer.PolicyMetadata{
					Domain:          "example.com",
					AlignmentDKIM:   "r",
					AlignmentSPF:    "r",
					Policy:          "quarantine",
					SubdomainPolicy: "quarantine",
					Percent:         100,
				},
				TotalRecords:    10,
				UniqueIPs:       3,
				UniqueDomains:   2,
				ForwarderCount:  1,
				QuarantineCount: 2,
				RejectCount:     1,
				NoneCount:       7,
				AuthResults: analyzer.AuthResultsStats{
					SPFPass:   8,
					SPFFail:   2,
					DKIMPass:  7,
					DKIMFail:  3,
					DMARCPass: 6,
					DMARCFail: 4,
				},
				Dispositions: analyzer.DispositionCounts{
					None:       7,
					Quarantine: 2,
					Reject:     1,
				},
			},
		},
		{
			name: "nil analysis summary",
			sum:  nil,
		},
		{
			name: "empty analysis summary",
			sum: &analyzer.AnalysisSummary{
				Reporter: analyzer.ReportMetadata{
					OrgName:  "Empty Corp",
					OrgEmail: "empty@example.com",
					ReportID: "empty123",
				},
				Policy: analyzer.PolicyMetadata{
					Domain: "empty.com",
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Since PrintAnalysisSummary only prints to stdout and doesn't return anything,
			// we're mainly testing that it doesn't panic with various input scenarios
			utils.PrintAnalysisSummary(tt.sum)
		})
	}
}

func TestPrintAnalysisTable(t *testing.T) {
	// Create sample data for testing
	ipStats := map[string]*analyzer.IPStat{
		"192.168.1.1": {
			Count:    5,
			SPFPass:  4,
			SPFFail:  1,
			DKIMPass: 3,
			DKIMFail: 2,
			Domains:  map[string]struct{}{"example.com": {}},
		},
		"10.0.0.1": {
			Count:    3,
			SPFPass:  2,
			SPFFail:  1,
			DKIMPass: 1,
			DKIMFail: 2,
			Domains:  map[string]struct{}{"test.org": {}},
		},
	}

	domainStats := map[string]*analyzer.DomainStat{
		"example.com": {
			RecordCount: 5,
			SPFPass:     4,
			SPFFail:     1,
			DKIMPass:    3,
			DKIMFail:    2,
			IPs:         map[string]struct{}{"192.168.1.1": {}},
		},
		"test.org": {
			RecordCount: 3,
			SPFPass:     2,
			SPFFail:     1,
			DKIMPass:    1,
			DKIMFail:    2,
			IPs:         map[string]struct{}{"10.0.0.1": {}},
		},
	}

	categories := map[analyzer.MessageCategory]*analyzer.CategoryStats{
		analyzer.CategoryNormal: {
			Count:     7,
			SPFPass:   5,
			SPFFail:   2,
			DKIMPass:  4,
			DKIMFail:  3,
			DMARCPass: 4,
			DMARCFail: 3,
		},
		analyzer.CategoryForward: {
			Count:     1,
			SPFPass:   1,
			SPFFail:   0,
			DKIMPass:  0,
			DKIMFail:  1,
			DMARCPass: 0,
			DMARCFail: 1,
		},
	}

	tests := []struct {
		name string
		sum  *analyzer.AnalysisSummary
		topN int
	}{
		{
			name: "valid analysis with data",
			sum: &analyzer.AnalysisSummary{
				IPStats:     ipStats,
				DomainStats: domainStats,
				Categories:  categories,
			},
			topN: 5,
		},
		{
			name: "nil analysis summary",
			sum:  nil,
			topN: 5,
		},
		{
			name: "empty analysis summary",
			sum: &analyzer.AnalysisSummary{
				IPStats:     make(map[string]*analyzer.IPStat),
				DomainStats: make(map[string]*analyzer.DomainStat),
				Categories:  make(map[analyzer.MessageCategory]*analyzer.CategoryStats),
			},
			topN: 5,
		},
		{
			name: "topN larger than data",
			sum: &analyzer.AnalysisSummary{
				IPStats:     ipStats,
				DomainStats: domainStats,
				Categories:  categories,
			},
			topN: 100,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Since PrintAnalysisTable only prints to stdout and doesn't return anything,
			// we're mainly testing that it doesn't panic with various input scenarios
			utils.PrintAnalysisTable(tt.sum, tt.topN)
		})
	}
}

func TestPrintDomainIPBreakdown(t *testing.T) {
	// Create sample data for testing
	ipStats := map[string]*analyzer.IPStat{
		"192.168.1.1": {
			Count:    5,
			SPFPass:  4,
			SPFFail:  1,
			DKIMPass: 3,
			DKIMFail: 2,
		},
		"10.0.0.1": {
			Count:    3,
			SPFPass:  2,
			SPFFail:  1,
			DKIMPass: 1,
			DKIMFail: 2,
		},
	}

	domainStats := map[string]*analyzer.DomainStat{
		"example.com": {
			RecordCount: 5,
			SPFPass:     4,
			SPFFail:     1,
			DKIMPass:    3,
			DKIMFail:    2,
			IPs:         map[string]struct{}{"192.168.1.1": {}, "10.0.0.1": {}},
		},
		"test.org": {
			RecordCount: 3,
			SPFPass:     2,
			SPFFail:     1,
			DKIMPass:    1,
			DKIMFail:    2,
			IPs:         map[string]struct{}{"10.0.0.1": {}},
		},
	}

	tests := []struct {
		name string
		sum  *analyzer.AnalysisSummary
		topN int
	}{
		{
			name: "valid analysis with domain breakdown",
			sum: &analyzer.AnalysisSummary{
				IPStats:     ipStats,
				DomainStats: domainStats,
			},
			topN: 5,
		},
		{
			name: "nil analysis summary",
			sum:  nil,
			topN: 5,
		},
		{
			name: "empty analysis summary",
			sum: &analyzer.AnalysisSummary{
				IPStats:     make(map[string]*analyzer.IPStat),
				DomainStats: make(map[string]*analyzer.DomainStat),
			},
			topN: 5,
		},
		{
			name: "topN zero",
			sum: &analyzer.AnalysisSummary{
				IPStats:     ipStats,
				DomainStats: domainStats,
			},
			topN: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Since PrintDomainIPBreakdown only prints to stdout and doesn't return anything,
			// we're mainly testing that it doesn't panic with various input scenarios
			utils.PrintDomainIPBreakdown(tt.sum, tt.topN)
		})
	}
}

func TestPrintIPDomainBreakdown(t *testing.T) {
	// Create sample data for testing
	ipStats := map[string]*analyzer.IPStat{
		"192.168.1.1": {
			Count:    5,
			SPFPass:  4,
			SPFFail:  1,
			DKIMPass: 3,
			DKIMFail: 2,
			Domains:  map[string]struct{}{"example.com": {}, "test.org": {}},
		},
		"10.0.0.1": {
			Count:    3,
			SPFPass:  2,
			SPFFail:  1,
			DKIMPass: 1,
			DKIMFail: 2,
			Domains:  map[string]struct{}{"test.org": {}},
		},
	}

	domainStats := map[string]*analyzer.DomainStat{
		"example.com": {
			RecordCount: 5,
			SPFPass:     4,
			SPFFail:     1,
			DKIMPass:    3,
			DKIMFail:    2,
		},
		"test.org": {
			RecordCount: 3,
			SPFPass:     2,
			SPFFail:     1,
			DKIMPass:    1,
			DKIMFail:    2,
		},
	}

	tests := []struct {
		name string
		sum  *analyzer.AnalysisSummary
		topN int
	}{
		{
			name: "valid analysis with IP breakdown",
			sum: &analyzer.AnalysisSummary{
				IPStats:     ipStats,
				DomainStats: domainStats,
			},
			topN: 5,
		},
		{
			name: "nil analysis summary",
			sum:  nil,
			topN: 5,
		},
		{
			name: "empty analysis summary",
			sum: &analyzer.AnalysisSummary{
				IPStats:     make(map[string]*analyzer.IPStat),
				DomainStats: make(map[string]*analyzer.DomainStat),
			},
			topN: 5,
		},
		{
			name: "single IP with multiple domains",
			sum: &analyzer.AnalysisSummary{
				IPStats: map[string]*analyzer.IPStat{
					"192.168.1.1": {
						Count:    10,
						SPFPass:  8,
						SPFFail:  2,
						DKIMPass: 7,
						DKIMFail: 3,
						Domains: map[string]struct{}{
							"example.com": {},
							"test.org":    {},
							"sample.net":  {},
						},
					},
				},
				DomainStats: map[string]*analyzer.DomainStat{
					"example.com": {
						RecordCount: 5,
						SPFPass:     4,
						SPFFail:     1,
						DKIMPass:    3,
						DKIMFail:    2,
					},
					"test.org": {
						RecordCount: 3,
						SPFPass:     2,
						SPFFail:     1,
						DKIMPass:    1,
						DKIMFail:    2,
					},
					"sample.net": {
						RecordCount: 2,
						SPFPass:     2,
						SPFFail:     0,
						DKIMPass:    2,
						DKIMFail:    0,
					},
				},
			},
			topN: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Since PrintIPDomainBreakdown only prints to stdout and doesn't return anything,
			// we're mainly testing that it doesn't panic with various input scenarios
			utils.PrintIPDomainBreakdown(tt.sum, tt.topN)
		})
	}
}
