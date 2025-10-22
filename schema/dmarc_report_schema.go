package dmarc

// May be one of r, s
type AlignmentType string

type AuthResultType struct {
	Dkim []DKIMAuthResultType `xml:"dkim,omitempty"`
	Spf  []SPFAuthResultType  `xml:"spf"`
}

type DKIMAuthResultType struct {
	Domain      string         `xml:"domain"`
	Selector    string         `xml:"selector,omitempty"`
	Result      DKIMResultType `xml:"result"`
	Humanresult string         `xml:"human_result,omitempty"`
}

// May be one of none, pass, fail, policy, neutral, temperror, permerror
type DKIMResultType string

// May be one of pass, fail
type DMARCResultType string

type DateRangeType struct {
	Begin int `xml:"begin"`
	End   int `xml:"end"`
}

// May be one of none, quarantine, reject
type DispositionType string

type FeedbackReport struct {
	Reportmetadata  ReportMetadataType  `xml:"report_metadata"`
	Policypublished PolicyPublishedType `xml:"policy_published"`
	Record          []RecordType        `xml:"record"`
}

// Must match the pattern ((1?[0-9]?[0-9]|2[0-4][0-9]|25[0-5]).){3}(1?[0-9]?[0-9]|2[0-4][0-9]|25[0-5])|([A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}
type IPAddress string

type IdentifierType struct {
	Envelopeto string `xml:"envelope_to,omitempty"`
	Headerfrom string `xml:"header_from"`
}

type PolicyEvaluatedType struct {
	Disposition DispositionType        `xml:"disposition"`
	Dkim        DMARCResultType        `xml:"dkim"`
	Spf         DMARCResultType        `xml:"spf"`
	Reason      []PolicyOverrideReason `xml:"reason,omitempty"`
}

type PolicyOverrideReason struct {
	Type    PolicyOverrideType `xml:"type"`
	Comment string             `xml:"comment,omitempty"`
}

// May be one of forwarded, sampled_out, trusted_forwarder, mailing_list, local_policy, other
type PolicyOverrideType string

type PolicyPublishedType struct {
	Domain string          `xml:"domain"`
	Adkim  AlignmentType   `xml:"adkim"`
	Aspf   AlignmentType   `xml:"aspf"`
	P      DispositionType `xml:"p"`
	Sp     DispositionType `xml:"sp"`
	Pct    int             `xml:"pct"`
}

type RecordType struct {
	Row         RowType        `xml:"row"`
	Identifiers IdentifierType `xml:"identifiers"`
	Authresults AuthResultType `xml:"auth_results"`
}

type ReportMetadataType struct {
	Orgname          string        `xml:"org_name"`
	Email            string        `xml:"email"`
	Extracontactinfo string        `xml:"extra_contact_info,omitempty"`
	Reportid         string        `xml:"report_id"`
	Daterange        DateRangeType `xml:"date_range"`
	Error            []string      `xml:"error,omitempty"`
}

type RowType struct {
	Sourceip        IPAddress           `xml:"source_ip"`
	Count           int                 `xml:"count"`
	Policyevaluated PolicyEvaluatedType `xml:"policy_evaluated,omitempty"`
}

type SPFAuthResultType struct {
	Domain string        `xml:"domain"`
	Result SPFResultType `xml:"result"`
}

// May be one of none, neutral, pass, fail, softfail, temperror, permerror
type SPFResultType string
