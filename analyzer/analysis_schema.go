// analyzer/analysis_types.go
package analyzer

import dmarc "DMARCReportAnalyzer/schema"

// MessageCategory represents logical grouping of messages.
type MessageCategory string

const (
	CategoryNormal  MessageCategory = "normal"
	CategoryForward MessageCategory = "forwarder"
	CategoryThreat  MessageCategory = "threat"
)

// StringSet is a simple set of strings (used for unique domains/IPs).
type StringSet map[string]struct{}

// ReportMetadata represents report generator metadata.
type ReportMetadata struct {
	OrgName        string
	OrgEmail       string
	ReportID       string
	Domain         string
	DateRangeBegin int
	DateRangeEnd   int
}

// PolicyMetadata represents DMARC policy details of the reported domain.
type PolicyMetadata struct {
	Domain          string
	AlignmentDKIM   string
	AlignmentSPF    string
	Policy          string
	SubdomainPolicy string
	Percent         int
}

// AuthResultsStats holds authentication result counters.
type AuthResultsStats struct {
	SPFPass   int
	SPFFail   int
	DKIMPass  int
	DKIMFail  int
	DMARCPass int
	DMARCFail int
}

// DispositionCounts tracks final DMARC policy actions.
type DispositionCounts struct {
	None       int
	Quarantine int
	Reject     int
}

// IPStat aggregates stats per source IP.
type IPStat struct {
	Count        int
	Domains      StringSet // unique domains this IP sent for
	SPFPass      int
	SPFFail      int
	DKIMPass     int
	DKIMFail     int
	Dispositions map[string]int // none/quarantine/reject
	ReverseDNS   string         // optional enrichment
}

// DomainStat aggregates stats per domain (header_from).
type DomainStat struct {
	IPs          StringSet // unique source IPs for this domain
	RecordCount  int
	SPFPass      int
	SPFFail      int
	DKIMPass     int
	DKIMFail     int
	Dispositions map[string]int
}

// CategoryStats summarizes counts and ratios for message categories.
type CategoryStats struct {
	Count     int
	SPFPass   int
	SPFFail   int
	DKIMPass  int
	DKIMFail  int
	DMARCPass int
	DMARCFail int
	Domains   map[string]int
	IPs       map[string]int
}

// AnalysisSummary holds aggregated insights from a DMARC report.
type AnalysisSummary struct {
	// Reporter and policy metadata
	Reporter ReportMetadata
	Policy   PolicyMetadata

	// Aggregate counts
	TotalRecords    int
	UniqueIPs       int
	UniqueDomains   int
	ForwarderCount  int
	QuarantineCount int
	RejectCount     int
	NoneCount       int

	// Authentication and disposition stats
	AuthResults  AuthResultsStats
	Dispositions DispositionCounts

	// Grouped stats
	IPStats     map[string]*IPStat
	DomainStats map[string]*DomainStat

	// Message categories logical groupings of senders/messages
	Categories map[MessageCategory]*CategoryStats
}

// AnalysisResult holds the result of an analysis.
type AnalysisResult struct {
	Summary AnalysisSummary
	Report  *dmarc.FeedbackReport
}
