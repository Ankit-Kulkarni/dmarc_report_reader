// main.go
package main

import (
	"fmt"
	"os"

	"DMARCReportAnalyzer/analyzer"
	"DMARCReportAnalyzer/parser"
	"DMARCReportAnalyzer/utils"
)

func main() {
	args := utils.ParseArgs()
	filename := args.File

	data, err := parser.ReadFile(filename)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading file: %v\n", err)
		os.Exit(1)
	}

	report, err := parser.ParseDMARC(data)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing DMARC XML: %v\n", err)
		os.Exit(1)
	}
	// utils.PrettyPrint(report)

	// utils.PrintReportSummary(report)

	// Build analysis result
	result := &analyzer.AnalysisResult{Report: report}
	analyzer.Analyze(result)

	// Print outputs
	utils.PrintAnalysisSummary(&result.Summary)
	fmt.Println("")
	fmt.Println("")
	utils.PrintAnalysisTable(&result.Summary, 10)
	// Detailed drilldowns
	utils.PrintDomainIPBreakdown(&result.Summary, 3)
	utils.PrintIPDomainBreakdown(&result.Summary, 3)
}
