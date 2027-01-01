// Package countries gives the English names of country codes.
package countries

import (
	"strings"

	"golang.org/x/text/language"
	"golang.org/x/text/language/display"
)

// Names implements ports.CountryNames with the data of golang.org/x/text.
type Names struct{}

// corrections replaces names that are outdated or longer than what people write.
var corrections = map[string]string{
	"hk": "Hong Kong",
	"mk": "North Macedonia",
}

// Name implements ports.CountryNames.
func (Names) Name(code string) string {
	if name, ok := corrections[strings.ToLower(code)]; ok {
		return name
	}
	region, err := language.ParseRegion(code)
	if err != nil || !region.IsCountry() {
		return code
	}
	if name := display.English.Regions().Name(region); name != "" {
		return name
	}
	return code
}

// Same implements ports.CountryNames.
func (Names) Same(a, b string) bool { return canonical(a) == canonical(b) }

// canonical maps the code that NordVPN uses for the United Kingdom to ISO 3166.
func canonical(code string) string {
	code = strings.ToLower(code)
	if code == "uk" {
		return "gb"
	}
	return code
}
