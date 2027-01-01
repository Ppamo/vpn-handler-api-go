package application

import (
	"context"
	"strings"

	"github.com/Ppamo/vpn-handler-api-go/mcp/internal/domain"
)

// resolve finds the country of the selection that input names.
func (s *Service) resolve(ctx context.Context, input string) (domain.Country, error) {
	available, err := s.ListCountries(ctx)
	if err != nil {
		return domain.Country{}, err
	}
	matches, err := s.match(input, available)
	if err != nil {
		return domain.Country{}, err
	}
	return matches[0], nil
}

// resolveFilters turns both lists into codes of the selection. One input that is
// not in the selection fails it all: ignoring a typing mistake in exclude would
// let an unwanted country through.
func (s *Service) resolveFilters(ctx context.Context, countries, exclude []string) (domain.CountryFilters, error) {
	var filters domain.CountryFilters
	if len(countries) == 0 && len(exclude) == 0 {
		return filters, nil
	}
	available, err := s.ListCountries(ctx)
	if err != nil {
		return filters, err
	}
	for _, list := range []struct {
		inputs []string
		codes  *[]string
	}{{countries, &filters.Countries}, {exclude, &filters.Exclude}} {
		for _, input := range list.inputs {
			matches, err := s.match(input, available)
			if err != nil {
				return domain.CountryFilters{}, err
			}
			for _, c := range matches {
				*list.codes = append(*list.codes, c.Code)
			}
		}
	}
	return filters, nil
}

// match finds input by code or by English name. It can find more than one code if
// the selection lists a country twice, as uk and as gb. The code that was asked
// for comes first.
func (s *Service) match(input string, available []domain.CountryServers) ([]domain.Country, error) {
	wanted := strings.TrimSpace(input)
	var matches []domain.Country
	for _, c := range available {
		switch {
		case strings.EqualFold(wanted, c.Code):
			matches = append([]domain.Country{c.Country}, matches...)
		case strings.EqualFold(wanted, c.Name) || s.names.Same(wanted, c.Code):
			matches = append(matches, c.Country)
		}
	}
	if len(matches) == 0 {
		return nil, domain.CountryNotAvailable(input, available)
	}
	return matches, nil
}
