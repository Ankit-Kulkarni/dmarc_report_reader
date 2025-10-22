// parser/xml_parser.go
package parser

import (
	"encoding/xml"

	dmarc "DMARCReportAnalyzer/schema"
)

// ParseDMARC parses raw XML bytes into FeedbackReport struct.
func ParseDMARC(data []byte) (*dmarc.FeedbackReport, error) {
	var report dmarc.FeedbackReport
	if err := xml.Unmarshal(data, &report); err != nil {
		return nil, err
	}
	return &report, nil
}
