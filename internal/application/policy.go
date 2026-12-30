package application

import (
	"math/rand/v2"
	"slices"

	"github.com/Ppamo/vpn-handler-api-go/internal/domain"
)

// UniformPolicy chooses uniformly among countries, then uniformly among the
// servers of the chosen country, so large countries are not favored.
type UniformPolicy struct {
	// IntN returns a number in [0, n). Nil means math/rand/v2.
	IntN func(n int) int
}

// Select implements ports.RotationPolicy.
func (p UniformPolicy) Select(current domain.Connection, available []domain.Server, filters domain.RotationFilters) (domain.Server, error) {
	byCountry := map[string][]domain.Server{}
	var countries []string
	for _, s := range available {
		if current.Status == domain.StatusConnected && s.Country == current.Country {
			continue
		}
		if !filters.Allows(s.Country) {
			continue
		}
		if _, seen := byCountry[s.Country]; !seen {
			countries = append(countries, s.Country)
		}
		byCountry[s.Country] = append(byCountry[s.Country], s)
	}
	if len(countries) == 0 {
		return domain.Server{}, domain.ErrNoAlternativeCountry
	}
	slices.Sort(countries)

	intN := p.IntN
	if intN == nil {
		intN = rand.IntN
	}
	servers := byCountry[countries[intN(len(countries))]]
	return servers[intN(len(servers))], nil
}
