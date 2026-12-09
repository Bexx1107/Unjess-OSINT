package osint

import (
	"encoding/json"
	"sort"
	"strings"
)

// BreachHit is one breach exposure extracted from a captured breach artifact.
type BreachHit struct {
	CaseID      string   `json:"case_id"`
	Subject     string   `json:"subject"`
	Source      string   `json:"source"`
	BreachName  string   `json:"breach_name"`
	Domain      string   `json:"domain,omitempty"`
	BreachDate  string   `json:"breach_date,omitempty"`
	DataClasses []string `json:"data_classes,omitempty"`
	Verified    *bool    `json:"is_verified,omitempty"`
	Evidence    string   `json:"evidence_sha256"`
	CapturedAt  string   `json:"captured_at"`
}

// BreachSummary aggregates captured breach artifacts across a set of cases.
type BreachSummary struct {
	Hits        []BreachHit    `json:"hits"`
	BySubject   map[string]int `json:"by_subject"`
	ByDataClass map[string]int `json:"by_data_class"`
	Artifacts   int            `json:"artifacts"`
	Note        string         `json:"note"`
}

// CollectBreachSummary reads captured KindBreach artifacts for caseIDs.
func CollectBreachSummary(home string, caseIDs []string) *BreachSummary {
	out := &BreachSummary{
		Hits:        []BreachHit{},
		BySubject:   map[string]int{},
		ByDataClass: map[string]int{},
		Note:        "Derived strictly from captured breach-lookup artifacts in this workspace. Presence in a breach index does not prove account takeover or attribution. No passwords or raw records are collected.",
	}
	for _, id := range caseIDs {
		s, err := OpenStore(home, id)
		if err != nil {
			continue
		}
		st, err := s.Load()
		if err != nil {
			continue
		}
		seen := map[string]bool{}
		for _, rec := range st.Evidence {
			if rec.Kind != KindBreach || seen[rec.SHA256] {
				continue
			}
			seen[rec.SHA256] = true
			out.Artifacts++
			data, err := s.ReadEvidence(rec.SHA256)
			if err != nil {
				continue
			}
			var doc any
			if json.Unmarshal(data, &doc) != nil {
				continue
			}
			switch d := doc.(type) {
			case []any: // HIBP array
				for _, item := range d {
					m, _ := item.(map[string]any)
					if m == nil {
						continue
					}
					h := BreachHit{
						CaseID:     id,
						Subject:    rec.Subject,
						Source:     "HIBP",
						BreachName: sOf(m["Name"]),
						Domain:     sOf(m["Domain"]),
						BreachDate: sOf(m["BreachDate"]),
						Evidence:   rec.SHA256,
						CapturedAt: rec.CapturedAt,
					}
					if v, ok := m["IsVerified"].(bool); ok {
						h.Verified = &v
					}
					if dc, ok := m["DataClasses"].([]any); ok {
						for _, x := range dc {
							if str := sOf(x); str != "" {
								h.DataClasses = append(h.DataClasses, str)
								out.ByDataClass[str]++
							}
						}
					}
					if h.BreachName != "" {
						out.Hits = append(out.Hits, h)
						out.BySubject[rec.Subject]++
					}
				}
			case map[string]any: // LeakCheck public
				var fields []string
				if fl, ok := d["fields"].([]any); ok {
					for _, x := range fl {
						if str := sOf(x); str != "" {
							fields = append(fields, str)
						}
					}
				}
				if srcs, ok := d["sources"].([]any); ok {
					for _, item := range srcs {
						m, _ := item.(map[string]any)
						if m == nil {
							continue
						}
						h := BreachHit{
							CaseID:      id,
							Subject:     rec.Subject,
							Source:      "LeakCheck",
							BreachName:  sOf(m["name"]),
							BreachDate:  sOf(m["date"]),
							DataClasses: fields,
							Evidence:    rec.SHA256,
							CapturedAt:  rec.CapturedAt,
						}
						for _, f := range fields {
							out.ByDataClass[f]++
						}
						if h.BreachName != "" {
							out.Hits = append(out.Hits, h)
							out.BySubject[rec.Subject]++
						}
					}
				}
			}
		}
	}
	sort.Slice(out.Hits, func(i, j int) bool {
		if out.Hits[i].BreachDate != out.Hits[j].BreachDate {
			return out.Hits[i].BreachDate > out.Hits[j].BreachDate
		}
		return out.Hits[i].BreachName < out.Hits[j].BreachName
	})
	return out
}

// PaymentItem is one payment or crypto artifact summarized for the intel view.
type PaymentItem struct {
	CaseID     string         `json:"case_id"`
	Kind       string         `json:"kind"` // iban | bic | card_bin | bitcoin | ethereum
	Subject    string         `json:"subject"`
	Summary    string         `json:"summary"`
	Details    map[string]any `json:"details"`
	Evidence   string         `json:"evidence_sha256"`
	CapturedAt string         `json:"captured_at"`
}

// PaymentSummary aggregates payment and crypto artifacts across cases.
type PaymentSummary struct {
	Items []PaymentItem `json:"items"`
	Note  string        `json:"note"`
}

// CollectPaymentSummary reads KindPayment and KindCrypto artifacts for caseIDs.
func CollectPaymentSummary(home string, caseIDs []string) *PaymentSummary {
	out := &PaymentSummary{
		Items: []PaymentItem{},
		Note:  "Derived strictly from captured payment and blockchain artifacts. Structural validity or on-chain activity never identifies an account holder on its own. Full card numbers are blocked.",
	}
	for _, id := range caseIDs {
		s, err := OpenStore(home, id)
		if err != nil {
			continue
		}
		st, err := s.Load()
		if err != nil {
			continue
		}
		seen := map[string]bool{}
		for _, rec := range st.Evidence {
			if (rec.Kind != KindPayment && rec.Kind != KindCrypto) || seen[rec.SHA256] {
				continue
			}
			seen[rec.SHA256] = true
			data, err := s.ReadEvidence(rec.SHA256)
			if err != nil {
				continue
			}
			var m map[string]any
			if json.Unmarshal(data, &m) != nil || m == nil {
				continue
			}
			item := PaymentItem{
				CaseID:     id,
				Subject:    rec.Subject,
				Details:    map[string]any{},
				Evidence:   rec.SHA256,
				CapturedAt: rec.CapturedAt,
			}
			switch {
			case rec.Kind == KindPayment && sOf(m["iban"]) != "":
				item.Kind = "iban"
				valid, _ := m["valid"].(bool)
				item.Details["country"] = sOf(m["country"])
				item.Details["bank_code"] = sOf(m["bank_code"])
				item.Details["valid"] = valid
				if valid {
					item.Summary = "Valid IBAN (" + sOf(m["country"]) + ") bank code " + sOf(m["bank_code"])
				} else {
					item.Summary = "Invalid IBAN checksum (" + sOf(m["country"]) + ")"
				}
			case rec.Kind == KindPayment && sOf(m["bic"]) != "":
				item.Kind = "bic"
				valid, _ := m["valid_format"].(bool)
				item.Details["country"] = sOf(m["country"])
				item.Details["institution"] = sOf(m["institution_code"])
				item.Details["valid"] = valid
				item.Summary = "BIC " + sOf(m["institution_code"]) + " (" + sOf(m["country"]) + ")"
			case rec.Kind == KindPayment && (m["scheme"] != nil || m["bank"] != nil):
				item.Kind = "card_bin"
				bank, _ := m["bank"].(map[string]any)
				country, _ := m["country"].(map[string]any)
				parts := []string{}
				if s := sOf(m["scheme"]); s != "" {
					parts = append(parts, strings.ToUpper(s))
					item.Details["scheme"] = s
				}
				if s := sOf(m["type"]); s != "" {
					parts = append(parts, s)
					item.Details["type"] = s
				}
				if bank != nil && sOf(bank["name"]) != "" {
					parts = append(parts, sOf(bank["name"]))
					item.Details["bank"] = sOf(bank["name"])
				}
				if country != nil && sOf(country["name"]) != "" {
					parts = append(parts, sOf(country["name"]))
					item.Details["country"] = sOf(country["name"])
				}
				item.Summary = strings.Join(parts, " · ")
			case rec.Kind == KindCrypto && m["chain_stats"] != nil:
				item.Kind = "bitcoin"
				cs, _ := m["chain_stats"].(map[string]any)
				item.Details["chain_stats"] = cs
				item.Summary = "Bitcoin address (Blockstream)"
			case rec.Kind == KindCrypto && m["coin_balance"] != nil:
				item.Kind = "ethereum"
				item.Details["coin_balance"] = m["coin_balance"]
				item.Details["is_contract"] = m["is_contract"]
				item.Summary = "Ethereum address (Blockscout)"
			default:
				item.Kind = rec.Kind
				item.Summary = rec.Name
			}
			out.Items = append(out.Items, item)
		}
	}
	return out
}
