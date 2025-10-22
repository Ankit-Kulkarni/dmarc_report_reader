package analyzer

import (
	dmarc "DMARCReportAnalyzer/schema"
	"testing"
)

func TestAnalyzeAuthAndPolicy(t *testing.T) {
	tests := []struct {
		name   string
		report *dmarc.FeedbackReport
		sum    *AnalysisSummary
		want   *AnalysisSummary
	}{
		{
			name:   "nil report",
			report: nil,
			sum:    &AnalysisSummary{},
			want:   &AnalysisSummary{},
		},
		{
			name:   "nil summary",
			report: &dmarc.FeedbackReport{},
			sum:    nil,
			want:   nil,
		},
		{
			name: "single record with pass results",
			report: &dmarc.FeedbackReport{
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
			sum: &AnalysisSummary{
				IPStats:     make(map[string]*IPStat),
				DomainStats: make(map[string]*DomainStat),
				Categories:  make(map[MessageCategory]*CategoryStats),
			},
			want: &AnalysisSummary{
				Dispositions: DispositionCounts{
					None: 5,
				},
				NoneCount: 5,
				AuthResults: AuthResultsStats{
					SPFPass:   5,
					DKIMPass:  5,
					DMARCPass: 10, // SPF pass adds to DMARC, then both pass adds again
				},
			},
		},
		{
			name: "single record with fail results",
			report: &dmarc.FeedbackReport{
				Record: []dmarc.RecordType{
					{
						Row: dmarc.RowType{
							Sourceip: "10.0.0.1",
							Count:    3,
							Policyevaluated: dmarc.PolicyEvaluatedType{
								Disposition: "quarantine",
								Dkim:        "fail",
								Spf:         "fail",
							},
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
				Categories:  make(map[MessageCategory]*CategoryStats),
			},
			want: &AnalysisSummary{
				Dispositions: DispositionCounts{
					Quarantine: 3,
				},
				QuarantineCount: 3,
				AuthResults: AuthResultsStats{
					SPFFail:   3,
					DKIMFail:  3,
					DMARCFail: 3,
				},
			},
		},
		{
			name: "record with forwarded reason",
			report: &dmarc.FeedbackReport{
				Record: []dmarc.RecordType{
					{
						Row: dmarc.RowType{
							Sourceip: "172.16.0.1",
							Count:    2,
							Policyevaluated: dmarc.PolicyEvaluatedType{
								Disposition: "quarantine",
								Dkim:        "fail",
								Spf:         "pass",
								Reason: []dmarc.PolicyOverrideReason{
									{
										Type:    "forwarded",
										Comment: "Message appears to be forwarded",
									},
								},
							},
						},
						Identifiers: dmarc.IdentifierType{
							Headerfrom: "forward.com",
						},
					},
				},
			},
			sum: &AnalysisSummary{
				IPStats:     make(map[string]*IPStat),
				DomainStats: make(map[string]*DomainStat),
				Categories:  make(map[MessageCategory]*CategoryStats),
			},
			want: &AnalysisSummary{
				Dispositions: DispositionCounts{
					Quarantine: 2,
				},
				QuarantineCount: 2,
				ForwarderCount:  2,
				AuthResults: AuthResultsStats{
					SPFPass:   2,
					DKIMFail:  2,
					DMARCPass: 2, // SPF pass adds to DMARC
					DMARCFail: 2, // Mixed results add to fail
				},
			},
		},
		{
			name: "multiple records with mixed results",
			report: &dmarc.FeedbackReport{
				Record: []dmarc.RecordType{
					{
						Row: dmarc.RowType{
							Sourceip: "192.168.1.1",
							Count:    4,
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
					{
						Row: dmarc.RowType{
							Sourceip: "10.0.0.1",
							Count:    2,
							Policyevaluated: dmarc.PolicyEvaluatedType{
								Disposition: "reject",
								Dkim:        "fail",
								Spf:         "fail",
							},
						},
						Identifiers: dmarc.IdentifierType{
							Headerfrom: "malicious.com",
						},
					},
				},
			},
			sum: &AnalysisSummary{
				IPStats:     make(map[string]*IPStat),
				DomainStats: make(map[string]*DomainStat),
				Categories:  make(map[MessageCategory]*CategoryStats),
			},
			want: &AnalysisSummary{
				Dispositions: DispositionCounts{
					None:   4,
					Reject: 2,
				},
				NoneCount:   4,
				RejectCount: 2,
				AuthResults: AuthResultsStats{
					SPFPass:   4,
					SPFFail:   2,
					DKIMPass:  4,
					DKIMFail:  2,
					DMARCPass: 8, // 4 from SPF pass + 4 from both pass
					DMARCFail: 2,
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			AnalyzeAuthAndPolicy(tt.report, tt.sum)

			if tt.want == nil {
				return // nil case
			}

			// Check dispositions
			if tt.sum.Dispositions.None != tt.want.Dispositions.None {
				t.Errorf("Dispositions.None = %d, want %d", tt.sum.Dispositions.None, tt.want.Dispositions.None)
			}
			if tt.sum.Dispositions.Quarantine != tt.want.Dispositions.Quarantine {
				t.Errorf("Dispositions.Quarantine = %d, want %d", tt.sum.Dispositions.Quarantine, tt.want.Dispositions.Quarantine)
			}
			if tt.sum.Dispositions.Reject != tt.want.Dispositions.Reject {
				t.Errorf("Dispositions.Reject = %d, want %d", tt.sum.Dispositions.Reject, tt.want.Dispositions.Reject)
			}

			// Check convenience counts
			if tt.sum.NoneCount != tt.want.NoneCount {
				t.Errorf("NoneCount = %d, want %d", tt.sum.NoneCount, tt.want.NoneCount)
			}
			if tt.sum.QuarantineCount != tt.want.QuarantineCount {
				t.Errorf("QuarantineCount = %d, want %d", tt.sum.QuarantineCount, tt.want.QuarantineCount)
			}
			if tt.sum.RejectCount != tt.want.RejectCount {
				t.Errorf("RejectCount = %d, want %d", tt.sum.RejectCount, tt.want.RejectCount)
			}
			if tt.sum.ForwarderCount != tt.want.ForwarderCount {
				t.Errorf("ForwarderCount = %d, want %d", tt.sum.ForwarderCount, tt.want.ForwarderCount)
			}

			// Check auth results
			if tt.sum.AuthResults.SPFPass != tt.want.AuthResults.SPFPass {
				t.Errorf("AuthResults.SPFPass = %d, want %d", tt.sum.AuthResults.SPFPass, tt.want.AuthResults.SPFPass)
			}
			if tt.sum.AuthResults.SPFFail != tt.want.AuthResults.SPFFail {
				t.Errorf("AuthResults.SPFFail = %d, want %d", tt.sum.AuthResults.SPFFail, tt.want.AuthResults.SPFFail)
			}
			if tt.sum.AuthResults.DKIMPass != tt.want.AuthResults.DKIMPass {
				t.Errorf("AuthResults.DKIMPass = %d, want %d", tt.sum.AuthResults.DKIMPass, tt.want.AuthResults.DKIMPass)
			}
			if tt.sum.AuthResults.DKIMFail != tt.want.AuthResults.DKIMFail {
				t.Errorf("AuthResults.DKIMFail = %d, want %d", tt.sum.AuthResults.DKIMFail, tt.want.AuthResults.DKIMFail)
			}
		})
	}
}

func TestAddToCategory(t *testing.T) {
	tests := []struct {
		name     string
		sum      *AnalysisSummary
		cat      MessageCategory
		domain   string
		ip       string
		count    int
		spfRes   string
		dkimRes  string
		wantStat *CategoryStats
	}{
		{
			name: "add to new category",
			sum: &AnalysisSummary{
				Categories: make(map[MessageCategory]*CategoryStats),
			},
			cat:     CategoryNormal,
			domain:  "example.com",
			ip:      "192.168.1.1",
			count:   5,
			spfRes:  "pass",
			dkimRes: "pass",
			wantStat: &CategoryStats{
				Count:     5,
				SPFPass:   5,
				DKIMPass:  5,
				DMARCPass: 5,
				Domains:   map[string]int{"example.com": 5},
				IPs:       map[string]int{"192.168.1.1": 5},
			},
		},
		{
			name: "add to existing category",
			sum: &AnalysisSummary{
				Categories: map[MessageCategory]*CategoryStats{
					CategoryNormal: {
						Count:     3,
						SPFPass:   2,
						SPFFail:   1,
						DKIMPass:  1,
						DKIMFail:  2,
						DMARCPass: 1,
						DMARCFail: 2,
						Domains:   map[string]int{"test.org": 3},
						IPs:       map[string]int{"10.0.0.1": 3},
					},
				},
			},
			cat:     CategoryNormal,
			domain:  "example.com",
			ip:      "192.168.1.1",
			count:   2,
			spfRes:  "fail",
			dkimRes: "fail",
			wantStat: &CategoryStats{
				Count:     5,
				SPFPass:   2,
				SPFFail:   3,
				DKIMPass:  1,
				DKIMFail:  4,
				DMARCPass: 1,
				DMARCFail: 4,
				Domains:   map[string]int{"test.org": 3, "example.com": 2},
				IPs:       map[string]int{"10.0.0.1": 3, "192.168.1.1": 2},
			},
		},
		{
			name: "add forwarder category",
			sum: &AnalysisSummary{
				Categories: make(map[MessageCategory]*CategoryStats),
			},
			cat:     CategoryForward,
			domain:  "forward.com",
			ip:      "172.16.0.1",
			count:   1,
			spfRes:  "pass",
			dkimRes: "fail",
			wantStat: &CategoryStats{
				Count:     1,
				SPFPass:   1,
				DKIMFail:  1,
				DMARCFail: 1,
				Domains:   map[string]int{"forward.com": 1},
				IPs:       map[string]int{"172.16.0.1": 1},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addToCategory(tt.sum, tt.cat, tt.domain, tt.ip, tt.count, tt.spfRes, tt.dkimRes)

			catStat := tt.sum.Categories[tt.cat]
			if catStat == nil {
				t.Fatal("Category stat not created")
			}

			if catStat.Count != tt.wantStat.Count {
				t.Errorf("Count = %d, want %d", catStat.Count, tt.wantStat.Count)
			}
			if catStat.SPFPass != tt.wantStat.SPFPass {
				t.Errorf("SPFPass = %d, want %d", catStat.SPFPass, tt.wantStat.SPFPass)
			}
			if catStat.SPFFail != tt.wantStat.SPFFail {
				t.Errorf("SPFFail = %d, want %d", catStat.SPFFail, tt.wantStat.SPFFail)
			}
			if catStat.DKIMPass != tt.wantStat.DKIMPass {
				t.Errorf("DKIMPass = %d, want %d", catStat.DKIMPass, tt.wantStat.DKIMPass)
			}
			if catStat.DKIMFail != tt.wantStat.DKIMFail {
				t.Errorf("DKIMFail = %d, want %d", catStat.DKIMFail, tt.wantStat.DKIMFail)
			}
			if catStat.DMARCPass != tt.wantStat.DMARCPass {
				t.Errorf("DMARCPass = %d, want %d", catStat.DMARCPass, tt.wantStat.DMARCPass)
			}
			if catStat.DMARCFail != tt.wantStat.DMARCFail {
				t.Errorf("DMARCFail = %d, want %d", catStat.DMARCFail, tt.wantStat.DMARCFail)
			}

			// Check domains and IPs maps
			for domain, count := range tt.wantStat.Domains {
				if catStat.Domains[domain] != count {
					t.Errorf("Domains[%s] = %d, want %d", domain, catStat.Domains[domain], count)
				}
			}
			for ip, count := range tt.wantStat.IPs {
				if catStat.IPs[ip] != count {
					t.Errorf("IPs[%s] = %d, want %d", ip, catStat.IPs[ip], count)
				}
			}
		})
	}
}
