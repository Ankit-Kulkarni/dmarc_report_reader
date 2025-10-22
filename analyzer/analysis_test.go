package analyzer

import (
	dmarc "DMARCReportAnalyzer/schema"
	"reflect"
	"testing"
)

func TestAnalyzeExtractMetadata(t *testing.T) {
	tests := []struct {
		name   string
		report *dmarc.FeedbackReport
		want   *AnalysisSummary
	}{
		{
			name: "complete report metadata",
			report: &dmarc.FeedbackReport{
				Reportmetadata: dmarc.ReportMetadataType{
					Orgname:  "Google Inc.",
					Email:    "noreply-dmarc-support@google.com",
					Reportid: "12345678901234567890",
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
			},
			want: &AnalysisSummary{
				Reporter: ReportMetadata{
					OrgName:        "Google Inc.",
					OrgEmail:       "noreply-dmarc-support@google.com",
					ReportID:       "12345678901234567890",
					Domain:         "example.com",
					DateRangeBegin: 1640995200,
					DateRangeEnd:   1641081600,
				},
				Policy: PolicyMetadata{
					Domain:          "example.com",
					AlignmentDKIM:   "r",
					AlignmentSPF:    "r",
					Policy:          "quarantine",
					SubdomainPolicy: "quarantine",
					Percent:         100,
				},
			},
		},
		{
			name: "minimal report metadata",
			report: &dmarc.FeedbackReport{
				Reportmetadata: dmarc.ReportMetadataType{
					Orgname:  "Test Org",
					Email:    "test@example.com",
					Reportid: "test123",
				},
				Policypublished: dmarc.PolicyPublishedType{
					Domain: "test.com",
					P:      "none",
				},
			},
			want: &AnalysisSummary{
				Reporter: ReportMetadata{
					OrgName:  "Test Org",
					OrgEmail: "test@example.com",
					ReportID: "test123",
					Domain:   "test.com",
				},
				Policy: PolicyMetadata{
					Domain: "test.com",
					Policy: "none",
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := AnalyzeExtractMetadata(tt.report)

			// Check reporter metadata
			if got.Reporter.OrgName != tt.want.Reporter.OrgName {
				t.Errorf("Reporter.OrgName = %s, want %s", got.Reporter.OrgName, tt.want.Reporter.OrgName)
			}
			if got.Reporter.OrgEmail != tt.want.Reporter.OrgEmail {
				t.Errorf("Reporter.OrgEmail = %s, want %s", got.Reporter.OrgEmail, tt.want.Reporter.OrgEmail)
			}
			if got.Reporter.ReportID != tt.want.Reporter.ReportID {
				t.Errorf("Reporter.ReportID = %s, want %s", got.Reporter.ReportID, tt.want.Reporter.ReportID)
			}
			if got.Reporter.Domain != tt.want.Reporter.Domain {
				t.Errorf("Reporter.Domain = %s, want %s", got.Reporter.Domain, tt.want.Reporter.Domain)
			}
			if got.Reporter.DateRangeBegin != tt.want.Reporter.DateRangeBegin {
				t.Errorf("Reporter.DateRangeBegin = %d, want %d", got.Reporter.DateRangeBegin, tt.want.Reporter.DateRangeBegin)
			}
			if got.Reporter.DateRangeEnd != tt.want.Reporter.DateRangeEnd {
				t.Errorf("Reporter.DateRangeEnd = %d, want %d", got.Reporter.DateRangeEnd, tt.want.Reporter.DateRangeEnd)
			}

			// Check policy metadata
			if got.Policy.Domain != tt.want.Policy.Domain {
				t.Errorf("Policy.Domain = %s, want %s", got.Policy.Domain, tt.want.Policy.Domain)
			}
			if got.Policy.AlignmentDKIM != tt.want.Policy.AlignmentDKIM {
				t.Errorf("Policy.AlignmentDKIM = %s, want %s", got.Policy.AlignmentDKIM, tt.want.Policy.AlignmentDKIM)
			}
			if got.Policy.AlignmentSPF != tt.want.Policy.AlignmentSPF {
				t.Errorf("Policy.AlignmentSPF = %s, want %s", got.Policy.AlignmentSPF, tt.want.Policy.AlignmentSPF)
			}
			if got.Policy.Policy != tt.want.Policy.Policy {
				t.Errorf("Policy.Policy = %s, want %s", got.Policy.Policy, tt.want.Policy.Policy)
			}
			if got.Policy.SubdomainPolicy != tt.want.Policy.SubdomainPolicy {
				t.Errorf("Policy.SubdomainPolicy = %s, want %s", got.Policy.SubdomainPolicy, tt.want.Policy.SubdomainPolicy)
			}
			if got.Policy.Percent != tt.want.Policy.Percent {
				t.Errorf("Policy.Percent = %d, want %d", got.Policy.Percent, tt.want.Policy.Percent)
			}

			// Check that maps are initialized
			if got.IPStats == nil {
				t.Error("IPStats map not initialized")
			}
			if got.DomainStats == nil {
				t.Error("DomainStats map not initialized")
			}
			if got.Categories == nil {
				t.Error("Categories map not initialized")
			}
		})
	}
}

func TestAnalyzeAggregateBasics(t *testing.T) {
	tests := []struct {
		name   string
		report *dmarc.FeedbackReport
		sum    *AnalysisSummary
		want   struct {
			totalRecords  int
			uniqueIPs     int
			uniqueDomains int
		}
	}{
		{
			name:   "nil report",
			report: nil,
			sum:    &AnalysisSummary{},
			want:   struct{ totalRecords, uniqueIPs, uniqueDomains int }{0, 0, 0},
		},
		{
			name:   "nil summary",
			report: &dmarc.FeedbackReport{},
			sum:    nil,
			want:   struct{ totalRecords, uniqueIPs, uniqueDomains int }{0, 0, 0},
		},
		{
			name: "single record",
			report: &dmarc.FeedbackReport{
				Record: []dmarc.RecordType{
					{
						Row: dmarc.RowType{
							Sourceip: "192.168.1.1",
							Count:    5,
						},
						Identifiers: dmarc.IdentifierType{
							Headerfrom: "example.com",
						},
					},
				},
			},
			sum: &AnalysisSummary{
				IPStats:     make(map[string]*IPStat),
				DomainStats: make(map[string]*DomainStat),
			},
			want: struct{ totalRecords, uniqueIPs, uniqueDomains int }{1, 1, 1},
		},
		{
			name: "multiple records same IP different domains",
			report: &dmarc.FeedbackReport{
				Record: []dmarc.RecordType{
					{
						Row: dmarc.RowType{
							Sourceip: "192.168.1.1",
							Count:    3,
						},
						Identifiers: dmarc.IdentifierType{
							Headerfrom: "example.com",
						},
					},
					{
						Row: dmarc.RowType{
							Sourceip: "192.168.1.1",
							Count:    2,
						},
						Identifiers: dmarc.IdentifierType{
							Headerfrom: "test.org",
						},
					},
				},
			},
			sum: &AnalysisSummary{
				IPStats:     make(map[string]*IPStat),
				DomainStats: make(map[string]*DomainStat),
			},
			want: struct{ totalRecords, uniqueIPs, uniqueDomains int }{2, 1, 2},
		},
		{
			name: "multiple records different IPs same domain",
			report: &dmarc.FeedbackReport{
				Record: []dmarc.RecordType{
					{
						Row: dmarc.RowType{
							Sourceip: "192.168.1.1",
							Count:    4,
						},
						Identifiers: dmarc.IdentifierType{
							Headerfrom: "example.com",
						},
					},
					{
						Row: dmarc.RowType{
							Sourceip: "10.0.0.1",
							Count:    6,
						},
						Identifiers: dmarc.IdentifierType{
							Headerfrom: "example.com",
						},
					},
				},
			},
			sum: &AnalysisSummary{
				IPStats:     make(map[string]*IPStat),
				DomainStats: make(map[string]*DomainStat),
			},
			want: struct{ totalRecords, uniqueIPs, uniqueDomains int }{2, 2, 1},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			AnalyzeAggregateBasics(tt.report, tt.sum)

			if tt.sum == nil {
				return // nil case
			}

			if tt.sum.TotalRecords != tt.want.totalRecords {
				t.Errorf("TotalRecords = %d, want %d", tt.sum.TotalRecords, tt.want.totalRecords)
			}
			if tt.sum.UniqueIPs != tt.want.uniqueIPs {
				t.Errorf("UniqueIPs = %d, want %d", tt.sum.UniqueIPs, tt.want.uniqueIPs)
			}
			if tt.sum.UniqueDomains != tt.want.uniqueDomains {
				t.Errorf("UniqueDomains = %d, want %d", tt.sum.UniqueDomains, tt.want.uniqueDomains)
			}

			// Verify IP stats
			if len(tt.sum.IPStats) != tt.want.uniqueIPs {
				t.Errorf("len(IPStats) = %d, want %d", len(tt.sum.IPStats), tt.want.uniqueIPs)
			}

			// Verify domain stats
			if len(tt.sum.DomainStats) != tt.want.uniqueDomains {
				t.Errorf("len(DomainStats) = %d, want %d", len(tt.sum.DomainStats), tt.want.uniqueDomains)
			}

			// Verify that IP and domain stats have proper message counts
			if tt.report != nil {
				for _, rec := range tt.report.Record {
					ip := string(rec.Row.Sourceip)
					domain := rec.Identifiers.Headerfrom
					msgCount := rec.Row.Count

					if ipStat, exists := tt.sum.IPStats[ip]; exists {
						if ipStat.Count < msgCount {
							t.Errorf("IPStats[%s].Count = %d, expected at least %d", ip, ipStat.Count, msgCount)
						}
						if ipStat.Domains == nil {
							t.Errorf("IPStats[%s].Domains not initialized", ip)
						}
						if ipStat.Dispositions == nil {
							t.Errorf("IPStats[%s].Dispositions not initialized", ip)
						}
					}

					if dStat, exists := tt.sum.DomainStats[domain]; exists {
						if dStat.RecordCount < msgCount {
							t.Errorf("DomainStats[%s].RecordCount = %d, expected at least %d", domain, dStat.RecordCount, msgCount)
						}
						if dStat.IPs == nil {
							t.Errorf("DomainStats[%s].IPs not initialized", domain)
						}
						if dStat.Dispositions == nil {
							t.Errorf("DomainStats[%s].Dispositions not initialized", domain)
						}
					}
				}
			}
		})
	}
}

func TestEnsureIPStat(t *testing.T) {
	tests := []struct {
		name     string
		m        map[string]*IPStat
		ip       string
		wantNew  bool
		wantSame bool
	}{
		{
			name:    "new IP",
			m:       make(map[string]*IPStat),
			ip:      "192.168.1.1",
			wantNew: true,
		},
		{
			name: "existing IP",
			m: map[string]*IPStat{
				"192.168.1.1": {Count: 5},
			},
			ip:       "192.168.1.1",
			wantSame: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var existing *IPStat
			if tt.wantSame {
				existing = tt.m[tt.ip]
			}

			got := ensureIPStat(tt.m, tt.ip)

			if got == nil {
				t.Fatal("ensureIPStat returned nil")
			}

			if tt.wantNew {
				if got.Domains == nil {
					t.Error("Domains map not initialized")
				}
				if got.Dispositions == nil {
					t.Error("Dispositions map not initialized")
				}
			}

			if tt.wantSame && got != existing {
				t.Error("ensureIPStat should return existing stat")
			}

			// Verify it's in the map
			if tt.m[tt.ip] != got {
				t.Error("IPStat not properly stored in map")
			}
		})
	}
}

func TestEnsureDomainStat(t *testing.T) {
	tests := []struct {
		name     string
		m        map[string]*DomainStat
		domain   string
		wantNew  bool
		wantSame bool
	}{
		{
			name:    "new domain",
			m:       make(map[string]*DomainStat),
			domain:  "example.com",
			wantNew: true,
		},
		{
			name: "existing domain",
			m: map[string]*DomainStat{
				"example.com": {RecordCount: 3},
			},
			domain:   "example.com",
			wantSame: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var existing *DomainStat
			if tt.wantSame {
				existing = tt.m[tt.domain]
			}

			got := ensureDomainStat(tt.m, tt.domain)

			if got == nil {
				t.Fatal("ensureDomainStat returned nil")
			}

			if tt.wantNew {
				if got.IPs == nil {
					t.Error("IPs map not initialized")
				}
				if got.Dispositions == nil {
					t.Error("Dispositions map not initialized")
				}
			}

			if tt.wantSame && got != existing {
				t.Error("ensureDomainStat should return existing stat")
			}

			// Verify it's in the map
			if tt.m[tt.domain] != got {
				t.Error("DomainStat not properly stored in map")
			}
		})
	}
}

func TestAnalyzeFinalize(t *testing.T) {
	tests := []struct {
		name string
		sum  *AnalysisSummary
		want *AnalysisSummary
	}{
		{
			name: "nil summary",
			sum:  nil,
			want: nil,
		},
		{
			name: "empty summary",
			sum:  &AnalysisSummary{},
			want: &AnalysisSummary{
				Categories:  make(map[MessageCategory]*CategoryStats),
				IPStats:     make(map[string]*IPStat),
				DomainStats: make(map[string]*DomainStat),
			},
		},
		{
			name: "summary with data",
			sum: &AnalysisSummary{
				IPStats: map[string]*IPStat{
					"192.168.1.1": {Count: 5},
					"10.0.0.1":    {Count: 3},
				},
				DomainStats: map[string]*DomainStat{
					"example.com": {RecordCount: 4},
					"test.org":    {RecordCount: 2},
					"sample.net":  {RecordCount: 1},
				},
				Dispositions: DispositionCounts{
					None:       10,
					Quarantine: 5,
					Reject:     2,
				},
			},
			want: &AnalysisSummary{
				UniqueIPs:       2,
				UniqueDomains:   3,
				NoneCount:       10,
				QuarantineCount: 5,
				RejectCount:     2,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			AnalyzeFinalize(tt.sum)

			if tt.want == nil {
				return // nil case
			}

			if tt.sum.UniqueIPs != tt.want.UniqueIPs {
				t.Errorf("UniqueIPs = %d, want %d", tt.sum.UniqueIPs, tt.want.UniqueIPs)
			}
			if tt.sum.UniqueDomains != tt.want.UniqueDomains {
				t.Errorf("UniqueDomains = %d, want %d", tt.sum.UniqueDomains, tt.want.UniqueDomains)
			}
			if tt.sum.NoneCount != tt.want.NoneCount {
				t.Errorf("NoneCount = %d, want %d", tt.sum.NoneCount, tt.want.NoneCount)
			}
			if tt.sum.QuarantineCount != tt.want.QuarantineCount {
				t.Errorf("QuarantineCount = %d, want %d", tt.sum.QuarantineCount, tt.want.QuarantineCount)
			}
			if tt.sum.RejectCount != tt.want.RejectCount {
				t.Errorf("RejectCount = %d, want %d", tt.sum.RejectCount, tt.want.RejectCount)
			}

			// Check that maps are initialized
			if tt.sum.Categories == nil {
				t.Error("Categories map not initialized")
			}
			if tt.sum.IPStats == nil {
				t.Error("IPStats map not initialized")
			}
			if tt.sum.DomainStats == nil {
				t.Error("DomainStats map not initialized")
			}
		})
	}
}

func TestAnalyze(t *testing.T) {
	tests := []struct {
		name   string
		report *AnalysisResult
		want   *AnalysisSummary
	}{
		{
			name:   "nil report",
			report: nil,
			want:   nil,
		},
		{
			name: "nil inner report",
			report: &AnalysisResult{
				Report: nil,
			},
			want: nil,
		},
		{
			name: "complete analysis",
			report: &AnalysisResult{
				Report: &dmarc.FeedbackReport{
					Reportmetadata: dmarc.ReportMetadataType{
						Orgname:  "Test Org",
						Email:    "test@example.com",
						Reportid: "test123",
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
						},
					},
				},
			},
			want: &AnalysisSummary{
				Reporter: ReportMetadata{
					OrgName:        "Test Org",
					OrgEmail:       "test@example.com",
					ReportID:       "test123",
					Domain:         "example.com",
					DateRangeBegin: 1640995200,
					DateRangeEnd:   1641081600,
				},
				Policy: PolicyMetadata{
					Domain:          "example.com",
					AlignmentDKIM:   "r",
					AlignmentSPF:    "r",
					Policy:          "quarantine",
					SubdomainPolicy: "quarantine",
					Percent:         100,
				},
				TotalRecords:  1,
				UniqueIPs:     1,
				UniqueDomains: 1,
				NoneCount:     5,
				Dispositions: DispositionCounts{
					None: 5,
				},
				AuthResults: AuthResultsStats{
					SPFPass:   5,
					DKIMPass:  5,
					DMARCPass: 10, // SPF pass adds 5, then both pass adds another 5
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Analyze(tt.report)

			if tt.want == nil {
				if got != nil {
					t.Errorf("Analyze() = %v, want nil", got)
				}
				return
			}

			if got == nil {
				t.Fatal("Analyze() returned nil, want non-nil")
			}

			// Check key fields
			if !reflect.DeepEqual(got.Reporter, tt.want.Reporter) {
				t.Errorf("Reporter = %+v, want %+v", got.Reporter, tt.want.Reporter)
			}
			if !reflect.DeepEqual(got.Policy, tt.want.Policy) {
				t.Errorf("Policy = %+v, want %+v", got.Policy, tt.want.Policy)
			}
			if got.TotalRecords != tt.want.TotalRecords {
				t.Errorf("TotalRecords = %d, want %d", got.TotalRecords, tt.want.TotalRecords)
			}
			if got.UniqueIPs != tt.want.UniqueIPs {
				t.Errorf("UniqueIPs = %d, want %d", got.UniqueIPs, tt.want.UniqueIPs)
			}
			if got.UniqueDomains != tt.want.UniqueDomains {
				t.Errorf("UniqueDomains = %d, want %d", got.UniqueDomains, tt.want.UniqueDomains)
			}

			// Verify that the report's Summary field was updated
			if tt.report != nil && tt.report.Report != nil {
				if !reflect.DeepEqual(tt.report.Summary.Reporter, got.Reporter) {
					t.Error("AnalysisResult.Summary was not properly updated")
				}
			}
		})
	}
}
