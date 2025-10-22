// analyzer/analysis_auth_policy.go
package analyzer

import (
	"strings"

	dmarc "DMARCReportAnalyzer/schema"
)

// AnalyzeAuthAndPolicy processes each record to compute authentication outcomes,
// DMARC pass/fail, policy disposition stats, and forwarder detection.
func AnalyzeAuthAndPolicy(report *dmarc.FeedbackReport, sum *AnalysisSummary) {
	if report == nil || sum == nil {
		return
	}

	for _, rec := range report.Record {
		ip := string(rec.Row.Sourceip)
		domain := rec.Identifiers.Headerfrom
		msgCount := rec.Row.Count

		pEval := rec.Row.Policyevaluated
		disposition := strings.ToLower(string(pEval.Disposition))
		dkimRes := strings.ToLower(string(pEval.Dkim))
		spfRes := strings.ToLower(string(pEval.Spf))

		// Count dispositions
		switch disposition {
		case "none":
			sum.Dispositions.None += msgCount
			sum.NoneCount += msgCount
		case "quarantine":
			sum.Dispositions.Quarantine += msgCount
			sum.QuarantineCount += msgCount
		case "reject":
			sum.Dispositions.Reject += msgCount
			sum.RejectCount += msgCount
		}

		// Aggregate SPF/DKIM results
		if spfRes == "pass" {
			sum.AuthResults.SPFPass += msgCount
			sum.AuthResults.DMARCPass += msgCount // potential DMARC pass candidate
		} else {
			sum.AuthResults.SPFFail += msgCount
		}
		if dkimRes == "pass" {
			sum.AuthResults.DKIMPass += msgCount
		} else {
			sum.AuthResults.DKIMFail += msgCount
		}

		// Determine DMARC pass/fail (both must pass)
		if spfRes == "pass" && dkimRes == "pass" {
			sum.AuthResults.DMARCPass += msgCount
		} else {
			sum.AuthResults.DMARCFail += msgCount
		}

		// Update IP-level stats
		ipStat := ensureIPStat(sum.IPStats, ip)
		if spfRes == "pass" {
			ipStat.SPFPass += msgCount
		} else {
			ipStat.SPFFail += msgCount
		}
		if dkimRes == "pass" {
			ipStat.DKIMPass += msgCount
		} else {
			ipStat.DKIMFail += msgCount
		}
		ipStat.Dispositions[disposition] += msgCount

		// Update domain-level stats
		dStat := ensureDomainStat(sum.DomainStats, domain)
		if spfRes == "pass" {
			dStat.SPFPass += msgCount
		} else {
			dStat.SPFFail += msgCount
		}
		if dkimRes == "pass" {
			dStat.DKIMPass += msgCount
		} else {
			dStat.DKIMFail += msgCount
		}
		dStat.Dispositions[disposition] += msgCount

		// Forwarder detection
		for _, reason := range pEval.Reason {
			if strings.ToLower(string(reason.Type)) == "forwarded" {
				sum.ForwarderCount += msgCount
				addToCategory(sum, CategoryForward, domain, ip, msgCount, spfRes, dkimRes)
				goto nextRecord
			}
		}

		// Normal message if not forwarded
		addToCategory(sum, CategoryNormal, domain, ip, msgCount, spfRes, dkimRes)

	nextRecord:
		continue
	}
}

// addToCategory increments category-level counters for domain/IP combinations.
func addToCategory(sum *AnalysisSummary, cat MessageCategory, domain, ip string, count int, spfRes, dkimRes string) {
	catStat, ok := sum.Categories[cat]
	if !ok {
		catStat = &CategoryStats{
			Domains: make(map[string]int),
			IPs:     make(map[string]int),
		}
		sum.Categories[cat] = catStat
	}
	catStat.Count += count
	if spfRes == "pass" {
		catStat.SPFPass += count
	} else {
		catStat.SPFFail += count
	}
	if dkimRes == "pass" {
		catStat.DKIMPass += count
	} else {
		catStat.DKIMFail += count
	}
	if spfRes == "pass" && dkimRes == "pass" {
		catStat.DMARCPass += count
	} else {
		catStat.DMARCFail += count
	}
	catStat.Domains[domain] += count
	catStat.IPs[ip] += count
}
