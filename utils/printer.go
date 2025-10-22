// utils/printer.go
package utils

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"

	"github.com/fatih/color"
	"github.com/olekukonko/tablewriter"
	"github.com/olekukonko/tablewriter/renderer"
	"github.com/olekukonko/tablewriter/tw"

	"DMARCReportAnalyzer/analyzer"
	dmarc "DMARCReportAnalyzer/schema"
)

// PrintReportSummary prints key metadata from the DMARC report.
func PrintReportSummary(report *dmarc.FeedbackReport) {
	fmt.Println("=== DMARC Report Summary ===")
	fmt.Printf("Organization: %s\n", report.Reportmetadata.Orgname)
	fmt.Printf("Domain: %s\n", report.Policypublished.Domain)
	fmt.Printf("Records: %d\n", len(report.Record))

	if len(report.Record) == 0 {
		fmt.Println("No records found.")
		return
	}

	first := report.Record[0]
	fmt.Printf("First Source IP: %s\n", first.Row.Sourceip)
	fmt.Printf("SPF Result: %s\n", first.Authresults.Spf[0].Result)

	if len(first.Authresults.Dkim) > 0 {
		fmt.Printf("DKIM Result: %s\n", first.Authresults.Dkim[0].Result)
	}
	fmt.Println("============================")
}

// PrettyPrint pretty-prints any JSON-serializable value.
func PrettyPrint(v interface{}) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(b))
	return nil
}

// PrintAnalysisSummary prints summary text (unchanged logic)
func PrintAnalysisSummary(sum *analyzer.AnalysisSummary) {
	if sum == nil {
		fmt.Println("No analysis data.")
		return
	}
	fmt.Println("=== DMARC Analysis Summary ===")
	fmt.Printf("Reporter: %s (%s)\n", sum.Reporter.OrgName, sum.Reporter.OrgEmail)
	fmt.Printf("Report ID: %s\n", sum.Reporter.ReportID)
	fmt.Printf("Date Range: %d – %d\n", sum.Reporter.DateRangeBegin, sum.Reporter.DateRangeEnd)
	fmt.Printf("Domain Policy: %s (p=%s, sp=%s, adkim=%s, aspf=%s, pct=%d)\n",
		sum.Policy.Domain,
		sum.Policy.Policy,
		sum.Policy.SubdomainPolicy,
		sum.Policy.AlignmentDKIM,
		sum.Policy.AlignmentSPF,
		sum.Policy.Percent,
	)
	fmt.Println()
	fmt.Printf("Total Records: %d\n", sum.TotalRecords)
	fmt.Printf("Unique IPs: %d\n", sum.UniqueIPs)
	fmt.Printf("Unique Domains: %d\n", sum.UniqueDomains)
	fmt.Printf("Forwarders: %d\n", sum.ForwarderCount)
	fmt.Println()
	fmt.Println("Disposition:")
	fmt.Printf("  none: %d\n", sum.Dispositions.None)
	fmt.Printf("  quarantine: %d\n", sum.Dispositions.Quarantine)
	fmt.Printf("  reject: %d\n", sum.Dispositions.Reject)
	fmt.Println()
	fmt.Println("Authentication Results:")
	fmt.Printf("  SPF   pass: %d  fail: %d\n", sum.AuthResults.SPFPass, sum.AuthResults.SPFFail)
	fmt.Printf("  DKIM  pass: %d  fail: %d\n", sum.AuthResults.DKIMPass, sum.AuthResults.DKIMFail)
	fmt.Printf("  DMARC pass: %d  fail: %d\n", sum.AuthResults.DMARCPass, sum.AuthResults.DMARCFail)
	fmt.Println("==============================")
}

// color theme shared by all colorized tables
var colorCfg = renderer.ColorizedConfig{
	Header: renderer.Tint{
		FG: renderer.Colors{color.FgGreen, color.Bold},
		BG: renderer.Colors{color.BgHiWhite},
	},
	Column: renderer.Tint{
		FG: renderer.Colors{color.FgCyan},
		Columns: []renderer.Tint{
			{FG: renderer.Colors{color.FgMagenta}},
			{},
			{FG: renderer.Colors{color.FgHiRed}},
		},
	},
	Footer: renderer.Tint{
		FG: renderer.Colors{color.FgYellow, color.Bold},
	},
	Border:    renderer.Tint{FG: renderer.Colors{color.FgWhite}},
	Separator: renderer.Tint{FG: renderer.Colors{color.FgWhite}},
}

// PrintAnalysisTable → colorized
func PrintAnalysisTable(sum *analyzer.AnalysisSummary, topN int) {
	if sum == nil {
		fmt.Println("No analysis data.")
		return
	}
	fmt.Println("=== DMARC Analysis (Tabular View) ===")

	table := tablewriter.NewTable(os.Stdout,
		tablewriter.WithRenderer(renderer.NewColorized(colorCfg)),
		tablewriter.WithConfig(tablewriter.Config{
			Header: tw.CellConfig{Alignment: tw.CellAlignment{Global: tw.AlignCenter}},
			Row:    tw.CellConfig{Alignment: tw.CellAlignment{Global: tw.AlignRight}},
		}),
	)

	table.Header("Category", "Count", "SPF Pass", "SPF Fail", "DKIM Pass", "DKIM Fail", "DMARC Pass", "DMARC Fail")
	var rows [][]any
	cats := []analyzer.MessageCategory{analyzer.CategoryNormal, analyzer.CategoryForward, analyzer.CategoryThreat}
	for _, c := range cats {
		if stat, ok := sum.Categories[c]; ok {
			rows = append(rows, []any{
				c, stat.Count, stat.SPFPass, stat.SPFFail, stat.DKIMPass, stat.DKIMFail, stat.DMARCPass, stat.DMARCFail,
			})
		}
	}
	table.Bulk(rows)
	table.Render()

	// Domains
	fmt.Println("\nTop Domains by Record Count:")
	type dom struct {
		Name  string
		Count int
	}
	var doms []dom
	for k, v := range sum.DomainStats {
		doms = append(doms, dom{k, v.RecordCount})
	}
	sort.Slice(doms, func(i, j int) bool { return doms[i].Count > doms[j].Count })
	if topN > len(doms) {
		topN = len(doms)
	}

	domainTable := tablewriter.NewTable(os.Stdout,
		tablewriter.WithRenderer(renderer.NewColorized(colorCfg)))
	domainTable.Header("Domain", "Records")
	var drows [][]any
	for i := 0; i < topN; i++ {
		drows = append(drows, []any{doms[i].Name, doms[i].Count})
	}
	domainTable.Bulk(drows)
	domainTable.Render()

	// IPs
	fmt.Println("\nTop Source IPs by Message Count:")
	type ip struct {
		Addr  string
		Count int
	}
	var ips []ip
	for k, v := range sum.IPStats {
		ips = append(ips, ip{k, v.Count})
	}
	sort.Slice(ips, func(i, j int) bool { return ips[i].Count > ips[j].Count })
	if topN > len(ips) {
		topN = len(ips)
	}

	ipTable := tablewriter.NewTable(os.Stdout,
		tablewriter.WithRenderer(renderer.NewColorized(colorCfg)))
	ipTable.Header("IP Address", "Messages")
	var irows [][]any
	for i := 0; i < topN; i++ {
		irows = append(irows, []any{ips[i].Addr, ips[i].Count})
	}
	ipTable.Bulk(irows)
	ipTable.Render()

	fmt.Println("==============================")
}

// PrintDomainIPBreakdown → hierarchical + colorized
func PrintDomainIPBreakdown(sum *analyzer.AnalysisSummary, topN int) {
	if sum == nil {
		fmt.Println("No analysis data.")
		return
	}

	type dom struct {
		Name  string
		Count int
	}
	var domains []dom
	for name, stat := range sum.DomainStats {
		domains = append(domains, dom{name, stat.RecordCount})
	}
	sort.Slice(domains, func(i, j int) bool { return domains[i].Count > domains[j].Count })
	if topN > len(domains) {
		topN = len(domains)
	}

	fmt.Println("=== Top Domains with IP Breakdown ===")
	for _, d := range domains[:topN] {
		dStat := sum.DomainStats[d.Name]
		fmt.Printf("\nDomain: %s (Records: %d, Unique IPs: %d)\n",
			d.Name, dStat.RecordCount, len(dStat.IPs))

		t := tablewriter.NewTable(os.Stdout,
			tablewriter.WithRenderer(renderer.NewColorized(colorCfg)),
			tablewriter.WithConfig(tablewriter.Config{
				Header: tw.CellConfig{Alignment: tw.CellAlignment{Global: tw.AlignCenter}},
				Row: tw.CellConfig{
					Formatting: tw.CellFormatting{MergeMode: tw.MergeHierarchical},
					Alignment:  tw.CellAlignment{Global: tw.AlignLeft},
				},
			}),
		)
		t.Header("IP Address", "Count", "SPF(pass/fail)", "DKIM(pass/fail)", "DMARC(pass/fail)")

		var totalSPFPass, totalSPFFail, totalDKIMPass, totalDKIMFail, totalDMARCPass, totalDMARCFail, totalCount int
		var rows [][]any

		for ip := range dStat.IPs {
			ipStat := sum.IPStats[ip]
			totalCount += ipStat.Count
			spfPass, spfFail := ipStat.SPFPass, ipStat.SPFFail
			dkimPass, dkimFail := ipStat.DKIMPass, ipStat.DKIMFail
			dmarcPass, dmarcFail := min(spfPass, dkimPass), max(spfFail, dkimFail)
			totalSPFPass += spfPass
			totalSPFFail += spfFail
			totalDKIMPass += dkimPass
			totalDKIMFail += dkimFail
			totalDMARCPass += dmarcPass
			totalDMARCFail += dmarcFail
			rows = append(rows, []any{
				ip, ipStat.Count,
				fmt.Sprintf("%d/%d", spfPass, spfPass+spfFail),
				fmt.Sprintf("%d/%d", dkimPass, dkimPass+dkimFail),
				fmt.Sprintf("%d/%d", dmarcPass, dmarcPass+dmarcFail),
			})
		}
		t.Bulk(rows)
		t.Footer([]any{
			"TOTAL", totalCount,
			fmt.Sprintf("%d/%d", totalSPFPass, totalSPFPass+totalSPFFail),
			fmt.Sprintf("%d/%d", totalDKIMPass, totalDKIMPass+totalDKIMFail),
			fmt.Sprintf("%d/%d", totalDMARCPass, totalDMARCPass+totalDMARCFail),
		})
		t.Render()
	}
	fmt.Println("======================================")
}

// PrintIPDomainBreakdown → hierarchical + colorized
func PrintIPDomainBreakdown(sum *analyzer.AnalysisSummary, topN int) {
	if sum == nil {
		fmt.Println("No analysis data.")
		return
	}

	type ipentry struct {
		Addr  string
		Count int
	}
	var ips []ipentry
	for addr, stat := range sum.IPStats {
		ips = append(ips, ipentry{addr, stat.Count})
	}
	sort.Slice(ips, func(i, j int) bool { return ips[i].Count > ips[j].Count })
	if topN > len(ips) {
		topN = len(ips)
	}

	fmt.Println("=== Top Source IPs with Domain Breakdown ===")
	for _, i := range ips[:topN] {
		ipStat := sum.IPStats[i.Addr]
		fmt.Printf("\nSource IP: %s (Records: %d, Unique Domains: %d)\n",
			i.Addr, ipStat.Count, len(ipStat.Domains))

		t := tablewriter.NewTable(os.Stdout,
			tablewriter.WithRenderer(renderer.NewColorized(colorCfg)),
			tablewriter.WithConfig(tablewriter.Config{
				Header: tw.CellConfig{Alignment: tw.CellAlignment{Global: tw.AlignCenter}},
				Row: tw.CellConfig{
					Formatting: tw.CellFormatting{MergeMode: tw.MergeHierarchical},
					Alignment:  tw.CellAlignment{Global: tw.AlignLeft},
				},
			}),
		)
		t.Header("Domain", "Count", "SPF(pass/fail)", "DKIM(pass/fail)", "DMARC(pass/fail)")

		var totalSPFPass, totalSPFFail, totalDKIMPass, totalDKIMFail, totalDMARCPass, totalDMARCFail, totalCount int
		var rows [][]any
		for domain := range ipStat.Domains {
			dStat := sum.DomainStats[domain]
			totalCount += dStat.RecordCount
			spfPass, spfFail := dStat.SPFPass, dStat.SPFFail
			dkimPass, dkimFail := dStat.DKIMPass, dStat.DKIMFail
			dmarcPass, dmarcFail := min(spfPass, dkimPass), max(spfFail, dkimFail)
			totalSPFPass += spfPass
			totalSPFFail += spfFail
			totalDKIMPass += dkimPass
			totalDKIMFail += dkimFail
			totalDMARCPass += dmarcPass
			totalDMARCFail += dmarcFail
			rows = append(rows, []any{
				domain, dStat.RecordCount,
				fmt.Sprintf("%d/%d", spfPass, spfPass+spfFail),
				fmt.Sprintf("%d/%d", dkimPass, dkimPass+dkimFail),
				fmt.Sprintf("%d/%d", dmarcPass, dmarcPass+dmarcFail),
			})
		}
		t.Bulk(rows)
		t.Footer([]any{
			"TOTAL", totalCount,
			fmt.Sprintf("%d/%d", totalSPFPass, totalSPFPass+totalSPFFail),
			fmt.Sprintf("%d/%d", totalDKIMPass, totalDKIMPass+totalDKIMFail),
			fmt.Sprintf("%d/%d", totalDMARCPass, totalDMARCPass+totalDMARCFail),
		})
		t.Render()
	}
	fmt.Println("============================================")
}

// helper math
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
