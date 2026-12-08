package core

import (
	"slices"
	"time"

	"github.com/Nagato-Yuzuru/ifbound/internal/configstore"
	"github.com/Nagato-Yuzuru/ifbound/internal/logattr"
	"github.com/Nagato-Yuzuru/ifbound/internal/matcher"
	"github.com/Nagato-Yuzuru/ifbound/internal/policy"
)

// Config is the configuration state: exactly one of Unconfigured and
// Configured. Every Configured state converges. While its book is not
// loaded, the convergence is add-only.
//
//sumtype:decl
type Config interface{ isConfig() }

// Unconfigured: the daemon has no configuration. It does not converge,
// so it keeps the platform state that it found. Err is the error of the
// load of the stored configuration, or nil before that load.
type Unconfigured struct{ Err error }

// Configured: the daemon has the configuration Active, and the address
// book is in the state Book.
type Configured struct {
	Active Active
	Book   Book
}

func (Unconfigured) isConfig() {}
func (Configured) isConfig()   {}

// Active is the configuration that the daemon uses, with what the daemon
// derives from it. A new configuration replaces it as a whole. Do not
// change its fields.
type Active struct {
	Config policy.Config
	// Digest is the digest of the stored file of Config, or zero.
	Digest  configstore.Digest
	Matcher *matcher.Matcher
	Apexes  []policy.Domain
	// Upstream is the error of the upstream check for Config, or nil.
	Upstream error
	Warnings []policy.Warning
	// Gen counts the configurations from 1. A warm-up and a host file
	// mapping belong to the generation that they started with.
	Gen uint64
}

// ConfigRead is the result of a read of the configuration: the load of
// the stored file at start, or a configuration that Apply stored. Err is
// the error of the load at start; the daemon then has no configuration.
// Digest is the digest of the stored file, or zero when no file holds
// Config.
type ConfigRead struct {
	At     time.Time
	Config policy.Config
	Digest configstore.Digest
	Err    error
}

func (e ConfigRead) at() time.Time { return e.At }

// Config returns the configuration state.
func (s State) Config() Config {
	if s.config == nil {
		return Unconfigured{}
	}
	return s.config
}

// Retain returns the retain of the book: the retain of the first good
// configuration. It is zero before that configuration.
func (s State) Retain() time.Duration { return s.retain }

// applyConfig makes the configuration of ev the active one. A good read
// asks for a convergence in every book state, and for a read of the
// accounts that its scopes name. A configured daemon keeps its book: the
// book keeps the entries of removed policies until a convergence
// installs the new ruleset. A failed read changes only a daemon without
// a configuration. A good read starts a new probe epoch. It returns the
// trigger of the convergence, or "".
func (s State) applyConfig(ev ConfigRead, out []Effect) (State, []Effect, string) {
	before := s.Config()
	if ev.Err != nil {
		if _, ok := before.(Unconfigured); ok {
			s.config = Unconfigured{Err: ev.Err}
		}
		return s, out, ""
	}
	trigger := logattr.TriggerConfig
	var book Book = BookLoading{}
	switch c := before.(type) {
	case Unconfigured:
		if c.Err == nil && s.gen == 0 {
			trigger = logattr.TriggerStart
		}
	case Configured:
		book = c.Book
	}
	if s.gen == 0 {
		s.retain = ev.Config.AddrBook.Retain
	}
	s.gen++
	m := matcher.New(ev.Config.Policies)
	s.config = Configured{
		Active: Active{
			Config:   ev.Config,
			Digest:   ev.Digest,
			Matcher:  m,
			Apexes:   m.Apexes(),
			Upstream: ev.Config.CheckUpstreams(),
			Warnings: ev.Config.Warnings(),
			Gen:      s.gen,
		},
		Book: book,
	}
	s = s.retarget().newProbeEpoch()
	s, out = s.readAccounts(out)
	return s, out, trigger
}

// WarmUpNames returns the names that the warm-up resolves: each exact
// destination and the domain of each suffix destination, once each, in
// the order of the configuration.
func WarmUpNames(cfg policy.Config) []policy.Domain {
	var out []policy.Domain
	seen := make(map[policy.Domain]bool)
	for _, p := range cfg.Policies {
		for _, dest := range p.To {
			var name policy.Domain
			switch d := dest.(type) {
			case policy.ExactDomain:
				name = d.Domain()
			case policy.DomainSuffix:
				name = d.Domain()
			case policy.IPAddr, policy.CIDR:
				continue // not a name
			}
			if !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
	}
	return out
}

// scopeNames returns the user names and the group names that the scopes
// of the policies list, each sorted and without duplicates.
func scopeNames(policies []policy.Policy) (users, groups []string) {
	for _, p := range policies {
		for _, u := range p.Scope.Users() {
			users = append(users, u.String())
		}
		for _, g := range p.Scope.Groups() {
			groups = append(groups, g.String())
		}
	}
	slices.Sort(users)
	slices.Sort(groups)
	return slices.Compact(users), slices.Compact(groups)
}
