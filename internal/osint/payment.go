package osint

import (
	"crypto/sha256"
	"math/big"
	"regexp"
	"strings"
)

// ibanLengths is the registered IBAN length per country (SWIFT IBAN registry).
var ibanLengths = map[string]int{
	"AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22, "BH": 22, "BR": 29,
	"BY": 28, "CH": 21, "CR": 22, "CY": 28, "CZ": 24, "DE": 22, "DK": 18, "DO": 28, "EE": 20, "EG": 29,
	"ES": 24, "FI": 18, "FO": 18, "FR": 27, "GB": 22, "GE": 22, "GI": 23, "GL": 18, "GR": 27, "GT": 28,
	"HR": 21, "HU": 28, "IE": 22, "IL": 23, "IQ": 23, "IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20,
	"LB": 28, "LC": 32, "LI": 21, "LT": 20, "LU": 20, "LV": 21, "LY": 25, "MC": 27, "MD": 24, "ME": 22,
	"MK": 19, "MR": 27, "MT": 31, "MU": 30, "NL": 18, "NO": 15, "PK": 24, "PL": 28, "PS": 29, "PT": 25,
	"QA": 29, "RO": 24, "RS": 22, "SA": 24, "SC": 31, "SD": 18, "SE": 24, "SI": 19, "SK": 24, "SM": 27,
	"ST": 25, "SV": 28, "TL": 23, "TN": 24, "TR": 26, "UA": 29, "VA": 22, "VG": 24, "XK": 20,
}

// bankCodeLen is the length of the national bank identifier after the check digits.
var bankCodeLen = map[string]int{
	"AT": 5, "BE": 3, "CH": 5, "CZ": 4, "DE": 8, "DK": 4, "ES": 4, "FI": 3, "FR": 5, "GB": 4, "HR": 7,
	"HU": 3, "IE": 4, "IT": 6, "LI": 5, "LT": 5, "LU": 3, "LV": 4, "NL": 4, "NO": 4, "PL": 8, "PT": 4,
	"RO": 4, "SE": 3, "SI": 5, "SK": 4, "EE": 2, "BG": 4, "GR": 3, "CY": 3, "MT": 4,
}

// CleanIBAN removes spaces and upper-cases.
func CleanIBAN(s string) string {
	return strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(s), " ", ""))
}

// ValidIBAN checks length and the ISO 13616 mod-97 checksum.
func ValidIBAN(s string) bool {
	iban := CleanIBAN(s)
	if len(iban) < 15 || len(iban) > 34 {
		return false
	}
	if n, ok := ibanLengths[iban[:2]]; !ok || n != len(iban) {
		return false
	}
	re := regexp.MustCompile(`^[A-Z]{2}\d{2}[A-Z0-9]+$`)
	if !re.MatchString(iban) {
		return false
	}
	rearr := iban[4:] + iban[:4]
	var sb strings.Builder
	for _, r := range rearr {
		if r >= 'A' && r <= 'Z' {
			sb.WriteString(big.NewInt(int64(r - 'A' + 10)).String())
		} else {
			sb.WriteRune(r)
		}
	}
	n, ok := new(big.Int).SetString(sb.String(), 10)
	if !ok {
		return false
	}
	return new(big.Int).Mod(n, big.NewInt(97)).Int64() == 1
}

// IBANInfo is the offline analysis of an IBAN.
type IBANInfo struct {
	IBAN        string `json:"iban"`
	Valid       bool   `json:"valid"`
	Country     string `json:"country"`
	CheckDigits string `json:"check_digits"`
	BankCode    string `json:"bank_code,omitempty"`
	BBAN        string `json:"bban"`
	Note        string `json:"note"`
}

// AnalyzeIBAN parses an IBAN without contacting anyone.
func AnalyzeIBAN(s string) IBANInfo {
	iban := CleanIBAN(s)
	info := IBANInfo{IBAN: iban, Valid: ValidIBAN(iban), Note: "Offline structural analysis (length and ISO 13616 mod-97). A valid checksum does not show that the account exists or who holds it."}
	if len(iban) >= 4 {
		info.Country, info.CheckDigits, info.BBAN = iban[:2], iban[2:4], iban[4:]
		if n, ok := bankCodeLen[info.Country]; ok && len(info.BBAN) >= n {
			info.BankCode = info.BBAN[:n]
		}
	}
	return info
}

// BICInfo is the offline analysis of a BIC / SWIFT code.
type BICInfo struct {
	BIC      string `json:"bic"`
	Valid    bool   `json:"valid_format"`
	Bank     string `json:"institution_code"`
	Country  string `json:"country"`
	Location string `json:"location"`
	Branch   string `json:"branch,omitempty"`
	Test     bool   `json:"test_bic"`
	Note     string `json:"note"`
}

// AnalyzeBIC parses a BIC.
func AnalyzeBIC(s string) BICInfo {
	b := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(s), " ", ""))
	info := BICInfo{BIC: b, Note: "Offline structural analysis (ISO 9362). Format validity does not confirm the institution."}
	if regexp.MustCompile(`^[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}([A-Z0-9]{3})?$`).MatchString(b) {
		info.Valid = true
		info.Bank, info.Country, info.Location = b[:4], b[4:6], b[6:8]
		if len(b) == 11 {
			info.Branch = b[8:]
		}
		info.Test = b[7] == '0'
	}
	return info
}

const b58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// IsBTCAddress validates legacy (Base58Check) and bech32 Bitcoin addresses.
func IsBTCAddress(a string) bool {
	a = strings.TrimSpace(a)
	if strings.HasPrefix(strings.ToLower(a), "bc1") {
		return regexp.MustCompile(`^(bc1|BC1)[02-9ac-hj-np-zAC-HJ-NP-Z]{11,71}$`).MatchString(a) && (a == strings.ToLower(a) || a == strings.ToUpper(a))
	}
	if len(a) < 26 || len(a) > 35 || (a[0] != '1' && a[0] != '3') {
		return false
	}
	n := new(big.Int)
	for _, r := range a {
		i := strings.IndexRune(b58, r)
		if i < 0 {
			return false
		}
		n.Mul(n, big.NewInt(58))
		n.Add(n, big.NewInt(int64(i)))
	}
	raw := n.Bytes()
	lead := 0
	for lead < len(a) && a[lead] == '1' {
		lead++
	}
	raw = append(make([]byte, lead), raw...)
	if len(raw) != 25 {
		return false
	}
	h1 := sha256.Sum256(raw[:21])
	h2 := sha256.Sum256(h1[:])
	return string(h2[:4]) == string(raw[21:])
}

// IsETHAddress validates the shape of an Ethereum address.
func IsETHAddress(a string) bool {
	return regexp.MustCompile(`^0x[0-9a-fA-F]{40}$`).MatchString(strings.TrimSpace(a))
}
