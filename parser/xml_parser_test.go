package parser

import (
	"DMARCReportAnalyzer/internal/testutil"
	dmarc "DMARCReportAnalyzer/schema"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Expected mirrors what we want to validate per fixture.
// You can add/remove fields as needed.
type Expected struct {
	Domain         string `json:"domain"`
	Policy         string `json:"policy"`
	SubPolicy      string `json:"sub_policy"`
	Adkim          string `json:"adkim"`
	Aspf           string `json:"aspf"`
	Pct            int    `json:"pct"`
	OrgName        string `json:"org_name"`
	TotalRecords   int    `json:"total_records"`
	TotalMessages  int    `json:"total_messages"`
	TotalBoth      int    `json:"total_both"`
	TotalSPF       int    `json:"total_spf"`
	TotalForwarded int    `json:"total_forwarded"`

	Records []struct {
		SourceIP    string `json:"source_ip"`
		Count       int    `json:"count"`
		Disposition string `json:"disposition"`
		DkimResult  string `json:"dkim_result"`
		SpfResult   string `json:"spf_result"`
		Reasons     []struct {
			Type    string `json:"type"`
			Comment string `json:"comment,omitempty"`
		} `json:"reasons,omitempty"`
		IdentifierHeaderFromResult string `json:"header_from_result"`
		AuthResults                struct {
			DKIM []struct {
				Domain   string `json:"domain"`
				Selector string `json:"selector"`
				Result   string `json:"result"`
			} `json:"dkim,omitempty"`
			SPF []struct {
				Domain string `json:"domain"`
				Result string `json:"result"`
			} `json:"spf,omitempty"`
		} `json:"auth_results,omitempty"`
	} `json:"records,omitempty"`
	Errors []string `json:"errors,omitempty"`
}

// loadExpected loads JSON expectations for a fixture.
func loadExpected(t *testing.T, jsonPath string) Expected {
	t.Helper()
	data, err := os.ReadFile(jsonPath)
	require.NoError(t, err, "failed to read expectation file: %s", jsonPath)

	var exp Expected
	require.NoError(t, json.Unmarshal(data, &exp))
	return exp
}

// loadAndParseDMARC reads and parses an XML report.
func loadAndParseDMARC(t *testing.T, xmlPath string) *dmarc.FeedbackReport {
	t.Helper()
	data, err := os.ReadFile(xmlPath)
	require.NoError(t, err, "failed to read fixture: %s", xmlPath)

	report, err := ParseDMARC(data)
	require.NoError(t, err, "failed to parse fixture: %s", xmlPath)
	return report
}

func assertPolicyPublished(t *testing.T, got dmarc.PolicyPublishedType, want Expected) {
	assert.Equal(t, want.Domain, got.Domain)
	assert.Equal(t, want.Policy, string(got.P))
	assert.Equal(t, want.SubPolicy, string(got.Sp))
	assert.Equal(t, want.Adkim, string(got.Adkim))
	assert.Equal(t, want.Aspf, string(got.Aspf))
	assert.Equal(t, want.Pct, got.Pct)
}

func assertMetadata(t *testing.T, got dmarc.ReportMetadataType, want Expected) {
	assert.Equal(t, want.OrgName, got.Orgname)
	require.NotEmpty(t, got.Reportid, "report id should not be empty") // stops immediately if empty
	assert.True(t, got.Daterange.Begin <= got.Daterange.End)
}

// assertRecords validates the <record> sections of a parsed DMARC report
// against expected values defined in the fixture JSON.
//
// It performs two levels of validation:
//  1. Aggregate stats – total records, message counts, SPF/DKIM coverage, and forwarded counts.
//  2. Optional per-record checks – if the JSON contains a "records" array,
//     the corresponding entries are compared in order to verify specific record details.
//
// Each record validation includes checks for source IP, policy evaluation results,
// identifiers, DKIM/SPF auth results, and policy override reasons.
//
// Reference for expected field meanings:
// https://us.dmarcian.com/xml-to-human-converter/
func assertRecords(t *testing.T, got *dmarc.FeedbackReport, want Expected) {
	//To know what should a test report stats looks like go to
	// https://us.dmarcian.com/xml-to-human-converter/?_ga=2.68454231.732522890.1651697392-171961328.1651439979
	// upload your test xml and see what would be the right values to configure in json
	assert.Len(t, got.Record, want.TotalRecords)
	totalMessages := 0
	totalBoth, totalSPF, totalForwarded := 0, 0, 0

	for i, rec := range got.Record {
		totalMessages += rec.Row.Count
		hasDKIM := len(rec.Authresults.Dkim) > 0
		hasSPF := len(rec.Authresults.Spf) > 0
		if hasSPF {
			totalSPF += rec.Row.Count
		}
		if hasSPF && hasDKIM {
			totalBoth += rec.Row.Count
		}
		for _, reason := range rec.Row.Policyevaluated.Reason {
			if reason.Type == "forwarded" {
				totalForwarded += rec.Row.Count
				break
			}
		}

		// Optional per-record checks if JSON includes them
		if i < len(want.Records) {
			exp := want.Records[i]
			assert.Equal(t, exp.SourceIP, string(rec.Row.Sourceip))
			assert.Equal(t, exp.Count, rec.Row.Count)
			assert.Equal(t, exp.Disposition, string(rec.Row.Policyevaluated.Disposition))
			assert.Equal(t, exp.DkimResult, string(rec.Row.Policyevaluated.Dkim))
			assert.Equal(t, exp.SpfResult, string(rec.Row.Policyevaluated.Spf))
			if len(exp.Reasons) > 0 {
				assert.Equal(t, len(exp.Reasons), len(rec.Row.Policyevaluated.Reason))
				assert.Equal(t, exp.Reasons[0].Type, string(rec.Row.Policyevaluated.Reason[0].Type))
				if len(exp.Reasons[0].Comment) > 0 {
					assert.Equal(t, exp.Reasons[0].Comment, string(rec.Row.Policyevaluated.Reason[0].Comment))
				}
			}
			assert.Equal(t, exp.IdentifierHeaderFromResult, string(rec.Identifiers.Headerfrom))
			if len(exp.AuthResults.DKIM) > 0 {
				assert.Equal(t, exp.AuthResults.DKIM[0].Domain, string(rec.Authresults.Dkim[0].Domain))
				assert.Equal(t, exp.AuthResults.DKIM[0].Selector, string(rec.Authresults.Dkim[0].Selector))
				assert.Equal(t, exp.AuthResults.DKIM[0].Result, string(rec.Authresults.Dkim[0].Result))
			}
			if len(exp.AuthResults.SPF) > 0 {
				assert.Equal(t, exp.AuthResults.SPF[0].Domain, string(rec.Authresults.Spf[0].Domain))
				assert.Equal(t, exp.AuthResults.SPF[0].Result, string(rec.Authresults.Spf[0].Result))
			}
		}
	}

	assert.Equal(t, want.TotalMessages, totalMessages)
	assert.Equal(t, want.TotalBoth, totalBoth)
	assert.Equal(t, want.TotalSPF, totalSPF)
	assert.Equal(t, want.TotalForwarded, totalForwarded)
}

// TestParseDMARCFixtures discovers all DMARC report fixtures under ./data/,
// automatically pairing each XML file with its corresponding JSON expectation file.
// For every fixture, it:
//
//   - Parses the DMARC XML into a FeedbackReport struct.
//   - Loads the expected results from the matching JSON.
//   - Runs validation for the published policy, metadata, and record data.
//
// To add new test cases, drop <name>.xml and <name>.json files into the data/ directory.
// The test runner will pick them up automatically on the next run.
func TestParseDMARCFixtures(t *testing.T) {
	dataDir := testutil.FixturePath("dmarc_reports")

	entries, err := os.ReadDir(dataDir)
	if !assert.NoError(t, err, "failed to read data dir") {
		return
	}

	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".xml") {
			continue
		}

		base := strings.TrimSuffix(e.Name(), ".xml")
		xmlPath := filepath.Join(dataDir, e.Name())
		jsonPath := filepath.Join(dataDir, base+".json")

		t.Run(base, func(t *testing.T) {
			exp := loadExpected(t, jsonPath)
			report := loadAndParseDMARC(t, xmlPath)
			if report == nil {
				t.FailNow()
			}
			assertPolicyPublished(t, report.Policypublished, exp)
			assertMetadata(t, report.Reportmetadata, exp)
			assertRecords(t, report, exp)
		})
	}
}

func TestParseDMARCInvalidXML(t *testing.T) {
	tests := []struct {
		name    string
		payload string
	}{
		{name: "missing close", payload: "<feedback>"},
		{name: "garbage data", payload: "<xml><broken></noend"},
	}

	for _, tt := range tests {
		tc := tt
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseDMARC([]byte(tc.payload))
			assert.Error(t, err)
		})
	}
}
